"""Rooted planner records, with one nonblocking writer per run directory."""
from contextlib import ExitStack, contextmanager
from contextvars import ContextVar
import errno
import os
from pathlib import Path
import stat
from uuid import uuid4

from ..common import CAP, QAError, safe_rel, write_all


# All writer-owned records, including the final aggregate projection, must
# still descend from the directory in which this invocation holds its lock.
_locked_roots = ContextVar("planner_locked_roots", default=())


def _checked(path, *, directory=False, dir_fd=None):
    info = os.lstat(path.name, dir_fd=dir_fd) if dir_fd is not None else path.lstat()
    if stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT:
        raise QAError("Planner record links are not accepted.", code="symlink_rejected")
    if not (stat.S_ISDIR(info.st_mode) if directory else stat.S_ISREG(info.st_mode) and info.st_nlink == 1):
        raise QAError("Invalid planner record path.", code="unsafe_path")
    return info


def checked_directory(path):
    return _checked(path, directory=True)


def _pin_windows_directory(path, stack):
    # Permit ordinary I/O, but deny renaming/deleting this directory until
    # its child has been opened and checked. Do not traverse reparse points.
    import ctypes
    from ctypes import wintypes
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    create = kernel.CreateFileW
    create.argtypes = (wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, wintypes.LPVOID,
                       wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE)
    create.restype = wintypes.HANDLE
    share_read_write, open_existing = 3, 3
    backup_semantics, open_reparse_point = 0x02000000, 0x00200000
    handle = create(str(path), 0, share_read_write, None, open_existing,
                    backup_semantics | open_reparse_point, None)
    if handle == wintypes.HANDLE(-1).value:
        raise ctypes.WinError(ctypes.get_last_error())
    stack.callback(kernel.CloseHandle, wintypes.HANDLE(handle))


@contextmanager
def _parent(root, path, *, create=False):
    """Descend from the original root without following a substituted parent."""
    root = Path(root)
    rel = path.relative_to(root)
    if not safe_rel(rel.as_posix()) or not rel.parts:
        raise QAError("Invalid planner record path.", code="unsafe_path")
    with ExitStack() as stack:
        directory = None
        current = root
        identities = []
        for part in (None, *rel.parts[:-1]):
            if part is not None:
                current = current / part
                if create:
                    try:
                        os.mkdir(current if directory is None else part, 0o700, dir_fd=directory)
                    except FileExistsError:
                        pass
            expected = checked_directory(current)
            if os.name == "nt":
                _pin_windows_directory(current, stack)
                actual = checked_directory(current)
            else:
                directory = os.open(current if part is None else part,
                                    os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=directory)
                stack.callback(os.close, directory)
                actual = os.fstat(directory)
            if not os.path.samestat(expected, actual):
                raise QAError("Planner parent changed.", code="unsafe_path")
            if part is None:
                for locked_root, origin in _locked_roots.get():
                    if root == locked_root and not os.path.samestat(origin, actual):
                        raise QAError("Planner writer directory changed.", code="unsafe_path")
            identities.append((current, actual))
        # Keep the identity of the opened root, even when the record is nested.
        yield directory, identities[0][1]
        for current, actual in identities:
            if not os.path.samestat(checked_directory(current), actual):
                raise QAError("Planner parent changed.", code="unsafe_path")


@contextmanager
def _open_record(path, root, *, admit_lock=None):
    with _parent(root, path) as (directory, origin):
        lock = admit_lock is not None
        if lock:
            admit_lock(origin)
        try:
            before = _checked(path)
        except FileNotFoundError:
            if not lock:
                raise
            before = None
        flags = (os.O_RDWR | os.O_CREAT) if lock else os.O_RDONLY
        flags |= os.O_BINARY if os.name == "nt" else os.O_NOFOLLOW | os.O_NONBLOCK
        fd = os.open(path if directory is None else path.name, flags, 0o600, dir_fd=directory)
        try:
            actual = os.fstat(fd)
            if (not stat.S_ISREG(actual.st_mode) or actual.st_nlink != 1
                    or (before is not None and not os.path.samestat(before, actual))
                    or not os.path.samestat(_checked(path), actual)):
                raise QAError("Planner record changed.", code="unsafe_path")
            yield fd, origin
        finally:
            os.close(fd)


@contextmanager
def pinned_directory(root, rel_dir):
    """Pin an existing directory chain from root without following symlinks.

    Yields (directory_path, dir_fd) on POSIX, (directory_path, None) on Windows,
    or (None, None) when a component below root does not exist.
    """
    root = Path(root)
    rel = Path(rel_dir)
    if not safe_rel(rel.as_posix()) or not rel.parts:
        raise QAError("Invalid planner record path.", code="unsafe_path")
    with ExitStack() as stack:
        directory = None
        current = root
        identities = []
        for part in (None, *rel.parts):
            if part is not None:
                current = current / part
            try:
                expected = _checked(current, directory=True, dir_fd=directory)
            except FileNotFoundError:
                if part is None:
                    raise
                for pinned_path, pinned_id in identities:
                    if not os.path.samestat(checked_directory(pinned_path), pinned_id):
                        raise QAError("Planner parent changed.", code="unsafe_path")
                yield None, None
                return
            if os.name == "nt":
                _pin_windows_directory(current, stack)
                actual = checked_directory(current)
            else:
                directory = os.open(current if part is None else part,
                                    os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=directory)
                stack.callback(os.close, directory)
                actual = os.fstat(directory)
            if not os.path.samestat(expected, actual):
                raise QAError("Planner parent changed.", code="unsafe_path")
            if part is None:
                for locked_root, origin in _locked_roots.get():
                    if root == locked_root and not os.path.samestat(origin, actual):
                        raise QAError("Planner writer directory changed.", code="unsafe_path")
            identities.append((current, actual))
        yield current, directory
        for pinned_path, pinned_id in identities:
            if not os.path.samestat(checked_directory(pinned_path), pinned_id):
                raise QAError("Planner parent changed.", code="unsafe_path")


def read_record_in_dir(directory, dir_fd, name, *, limit=CAP):
    """Read one regular, single-link record directly from a pinned directory."""
    path = Path(directory) / name
    before = _checked(path, dir_fd=dir_fd)
    flags = os.O_RDONLY | (os.O_BINARY if os.name == "nt" else os.O_NOFOLLOW | os.O_NONBLOCK)
    fd = os.open(path if dir_fd is None else name, flags, 0o600, dir_fd=dir_fd)
    try:
        actual = os.fstat(fd)
        if (not stat.S_ISREG(actual.st_mode) or actual.st_nlink != 1
                or not os.path.samestat(before, actual)
                or not os.path.samestat(_checked(path, dir_fd=dir_fd), actual)):
            raise QAError("Planner record changed.", code="unsafe_path")
        with os.fdopen(fd, "rb", closefd=False) as stream:
            data = stream.read(limit + 1)
    finally:
        os.close(fd)
    if len(data) > limit:
        raise QAError("Planner record exceeds the byte limit.", code="byte_limit_exceeded")
    return data


def read_planner_record(path, *, root, limit=CAP):
    with _open_record(Path(path), root) as (fd, _), os.fdopen(fd, "rb", closefd=False) as stream:
        data = stream.read(limit + 1)
    if len(data) > limit:
        raise QAError("Planner record exceeds the byte limit.", code="byte_limit_exceeded")
    return data


@contextmanager
def writer_lock(root, *, admit):
    with _open_record(root / ".qa-planner-writer.lock", root, admit_lock=admit) as (fd, origin):
        try:
            if os.name == "nt":
                import msvcrt
                # Windows permits a range past EOF. All writers select byte
                # zero without modifying or extending a competing lock file.
                os.lseek(fd, 0, os.SEEK_SET)
                msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
            else:
                import fcntl
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except ImportError as exc:
            raise QAError("No local writer lock.", code="planner_writer_unavailable") from exc
        except OSError as exc:
            if exc.errno not in (errno.EACCES, errno.EAGAIN, errno.EDEADLK):
                raise
            raise QAError("Another process owns the planner run writer lock.",
                          code="concurrent_writer_conflict") from exc
        token = _locked_roots.set((*_locked_roots.get(), (root, origin)))
        try:
            yield
        finally:
            _locked_roots.reset(token)
            if os.name == "nt":
                os.lseek(fd, 0, os.SEEK_SET)
                msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
            # POSIX flock follows the open file description until close.


def _publish_windows(tmp, target, replace):
    # Windows cannot fsync a directory through os.open. Flush the staged
    # file first, then commit the same-directory rename with write-through.
    import ctypes
    from ctypes import wintypes
    move = ctypes.WinDLL("kernel32", use_last_error=True).MoveFileExW
    move.argtypes = wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.DWORD
    move.restype = wintypes.BOOL
    write_through, replace_existing = 8, 1
    if not move(str(tmp), str(target), write_through | (replace_existing if replace else 0)):
        raise ctypes.WinError(ctypes.get_last_error())


def _publish(path, data, *, mode, root, replace):
    path = Path(path)
    with _parent(root, path, create=True) as (directory, _):
        if os.path.lexists(path):
            _checked(path)
            if not replace:
                raise QAError("Planner output already exists.", code="output_exists")
        name = ".tmp-" + uuid4().hex
        temp = path.with_name(name) if directory is None else name
        flags = os.O_CREAT | os.O_EXCL | os.O_WRONLY | getattr(os, "O_BINARY", 0)
        fd = os.open(temp, flags, mode, dir_fd=directory)
        moved = False
        try:
            try:
                write_all(fd, data)
                os.fsync(fd)
            finally:
                os.close(fd)
            if directory is None:
                _publish_windows(temp, path, replace)
                moved = True
            elif replace:
                os.replace(temp, path.name, src_dir_fd=directory, dst_dir_fd=directory)
                moved = True
            else:
                os.link(temp, path.name, src_dir_fd=directory, dst_dir_fd=directory, follow_symlinks=False)
        except FileExistsError as exc:
            raise QAError("Planner output already exists.", code="output_exists") from exc
        finally:
            # A successful rename consumed our name. An entry which later
            # appears there belongs to someone else. Only a link or a failed
            # publication leaves the original staging name to clean up.
            if not moved:
                try:
                    os.unlink(temp, dir_fd=directory)
                except FileNotFoundError:
                    pass
        if directory is not None:
            os.fsync(directory)


def write_atomic(path, data, mode=0o600, *, root):
    _publish(path, data, mode=mode, root=root, replace=True)


def write_exclusive(path, data, mode=0o600, *, root):
    _publish(path, data, mode=mode, root=root, replace=False)
