"""Pure-stdlib deterministic wheel builder for the disposable `notes-cli` v2 fixture.

Supports variants:
- good: durable JSON-file-backed notes store (`NOTES_DATA_DIR`).
- wrong_output: exits 0 on `show`, returns corrupted text.
- broken_entry: console entry point references nonexistent attribute.
- missing_dep: imports undeclared package (`nonexistent_ambient_dep_xyz`).
- timeout: sleeps past op deadline during `notes add`.
- lingering_child: spawns a detached background child ignoring SIGTERM during `notes add`.
- volatile_memory: `add` returns ID/text in memory; separate-process `show` returns healthy missing note.
"""
import argparse
import base64
import hashlib
from pathlib import Path
import re
import zipfile

FIXED_ZIP_TIME = (1980, 1, 1, 0, 0, 0)
VARIANTS = (
    "good",
    "wrong_output",
    "broken_entry",
    "missing_dep",
    "timeout",
    "lingering_child",
    "volatile_memory",
)


def _normalize_dist_name(name):
    return re.sub(r"[-_.]+", "_", name).lower()


def _record_digest(data):
    digest = hashlib.sha256(data).digest()
    encoded = base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")
    return f"sha256={encoded},{len(data)}"


def _render_init_py(variant, version):
    extra_import = "import nonexistent_ambient_dep_xyz  # noqa: F401\n" if variant == "missing_dep" else ""
    return (
        f'"""Disposable notes-cli fixture package (variant: {variant})."""\n'
        f"{extra_import}"
        f'__version__ = "{version}"\n'
        "from .cli import main\n"
        '\n__all__ = ["__version__", "main"]\n'
    )


def _render_cli_py(variant, version):
    return f'''"""CLI implementation for disposable notes-cli fixture (variant: {variant})."""
import argparse
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import time

VERSION = {version!r}
VARIANT = {variant!r}


def _store_path():
    raw = os.environ.get("NOTES_DATA_DIR")
    if not raw:
        raise RuntimeError("NOTES_DATA_DIR environment variable is required")
    return Path(raw) / "notes.json"


def _load_notes():
    path = _store_path()
    if not path.exists():
        return {{}}
    return json.loads(path.read_text(encoding="utf-8"))


def _save_notes(notes):
    path = _store_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = json.dumps(notes, sort_keys=True, separators=(",", ":")).encode("utf-8")
    fd, tmp = tempfile.mkstemp(dir=str(path.parent), prefix=".notes-")
    try:
        os.write(fd, payload)
        os.fsync(fd)
        os.close(fd)
        fd = None
        os.replace(tmp, path)
    finally:
        if fd is not None:
            os.close(fd)
        if os.path.exists(tmp):
            try:
                os.unlink(tmp)
            except OSError:
                pass


def _spawn_lingering_child():
    code = "import signal, time; signal.signal(signal.SIGTERM, signal.SIG_IGN); time.sleep(60)"
    subprocess.Popen(
        [sys.executable, "-c", code],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        start_new_session=True,
        close_fds=True,
    )


def _cmd_add(text, as_json):
    if VARIANT == "timeout":
        time.sleep(30)
    if VARIANT == "volatile_memory":
        result = {{"id": "note-1", "text": text}}
    else:
        notes = _load_notes()
        note_id = f"note-{{len(notes) + 1}}"
        notes[note_id] = {{"id": note_id, "text": text}}
        _save_notes(notes)
        result = notes[note_id]
        if VARIANT == "lingering_child":
            _spawn_lingering_child()
    if as_json:
        print(json.dumps(result, sort_keys=True, separators=(",", ":")))
    else:
        print(f"{{result['id']}}: {{result['text']}}")
    return 0


def _cmd_show(note_id, as_json):
    if VARIANT == "volatile_memory":
        payload = {{"found": False, "id": None, "text": None}}
        print(json.dumps(payload, sort_keys=True, separators=(",", ":")) if as_json else "not found")
        return 0
    notes = _load_notes()
    entry = notes.get(note_id)
    if entry is None:
        payload = {{"found": False, "id": None, "text": None}}
        print(json.dumps(payload, sort_keys=True, separators=(",", ":")) if as_json else "not found")
        return 1
    text = f"WRONG:{{entry['text']}}" if VARIANT == "wrong_output" else entry["text"]
    payload = {{"id": entry["id"], "text": text}}
    print(json.dumps(payload, sort_keys=True, separators=(",", ":")) if as_json else f"{{entry['id']}}: {{text}}")
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(prog="notes")
    parser.add_argument("--version", action="store_true")
    sub = parser.add_subparsers(dest="command")

    add_p = sub.add_parser("add")
    add_p.add_argument("--text", required=True)
    add_p.add_argument("--json", action="store_true")

    show_p = sub.add_parser("show")
    show_p.add_argument("note_id")
    show_p.add_argument("--json", action="store_true")

    args = parser.parse_args(argv)
    if args.version:
        print(f"notes-cli {{VERSION}}")
        return 0
    if args.command == "add":
        return _cmd_add(args.text, args.json)
    if args.command == "show":
        return _cmd_show(args.note_id, args.json)
    parser.error("expected --version, add, or show")
    return 2
'''


def _wheel_files(variant, version, dist_name):
    dist_norm = _normalize_dist_name(dist_name)
    dist_info = f"{dist_norm}-{version}.dist-info"
    entry_target = "notes_cli:missing_main" if variant == "broken_entry" else "notes_cli:main"

    metadata = (
        "Metadata-Version: 2.1\n"
        f"Name: {dist_name}\n"
        f"Version: {version}\n"
        "Summary: Disposable QA-Sensei installed-package notes CLI fixture\n"
        "Requires-Python: >=3.9\n"
    )
    wheel_meta = (
        "Wheel-Version: 1.0\n"
        "Generator: qasensei-notes-cli-v2-builder\n"
        "Root-Is-Purelib: true\n"
        "Tag: py3-none-any\n"
    )
    entry_points = f"[console_scripts]\nnotes = {entry_target}\n"

    return {
        "notes_cli/__init__.py": _render_init_py(variant, version).encode("utf-8"),
        "notes_cli/cli.py": _render_cli_py(variant, version).encode("utf-8"),
        f"{dist_info}/METADATA": metadata.encode("utf-8"),
        f"{dist_info}/WHEEL": wheel_meta.encode("utf-8"),
        f"{dist_info}/entry_points.txt": entry_points.encode("utf-8"),
    }, f"{dist_info}/RECORD"


def build_notes_wheel(out_dir, variant="good", version="1.0.0", dist_name="notes-cli"):
    """Build a deterministic local wheel for `notes-cli` and return its Path."""
    if variant not in VARIANTS:
        raise ValueError(f"unknown notes-cli variant: {variant!r} (expected one of {VARIANTS})")
    out_path = Path(out_dir)
    out_path.mkdir(parents=True, exist_ok=True)

    dist_norm = _normalize_dist_name(dist_name)
    wheel_name = f"{dist_norm}-{version}-py3-none-any.whl"
    wheel_path = out_path / wheel_name

    files, record_name = _wheel_files(variant, version, dist_name)
    record_lines = [f"{name},{_record_digest(files[name])}" for name in sorted(files)]
    record_lines.append(f"{record_name},,")
    files[record_name] = ("\n".join(record_lines) + "\n").encode("utf-8")

    with zipfile.ZipFile(wheel_path, mode="w", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as zf:
        for name in sorted(files):
            info = zipfile.ZipInfo(filename=name, date_time=FIXED_ZIP_TIME)
            info.compress_type = zipfile.ZIP_DEFLATED
            info.create_system = 3
            info.external_attr = 0o644 << 16
            zf.writestr(info, files[name])

    return wheel_path


def _read_wheel_identity(wheel_path):
    dist_name = None
    version = None
    with zipfile.ZipFile(wheel_path, mode="r") as zf:
        meta_names = [n for n in zf.namelist() if n.endswith(".dist-info/METADATA") and n.count("/") == 1]
        if len(meta_names) != 1:
            raise ValueError(f"expected exactly 1 dist-info/METADATA in {wheel_path}, found {len(meta_names)}")
        text = zf.read(meta_names[0]).decode("utf-8")
        for line in text.splitlines():
            if line.startswith("Name:") and dist_name is None:
                dist_name = line.split(":", 1)[1].strip()
            elif line.startswith("Version:") and version is None:
                version = line.split(":", 1)[1].strip()
    if not dist_name or not version:
        raise ValueError(f"missing Name/Version in METADATA of {wheel_path}")
    return dist_name, version


def write_wheel_lock(wheel_path, out_lock, *, dist_name=None, version=None):
    """Write a pip `--require-hashes` lock file pinned to the SHA-256 of `wheel_path`."""
    wheel = Path(wheel_path)
    if dist_name is None or version is None:
        meta_name, meta_version = _read_wheel_identity(wheel)
        dist_name = dist_name or meta_name
        version = version or meta_version
    digest = hashlib.sha256(wheel.read_bytes()).hexdigest()
    lock_path = Path(out_lock)
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    content = f"{dist_name}=={version} --hash=sha256:{digest}\n"
    lock_path.write_text(content, encoding="utf-8")
    return lock_path


def main(argv=None):
    parser = argparse.ArgumentParser(description="Build deterministic notes-cli v2 wheel fixture.")
    parser.add_argument("--variant", choices=VARIANTS, default="good")
    parser.add_argument("--version", default="1.0.0")
    parser.add_argument("--dist-name", default="notes-cli")
    parser.add_argument("--out-dir", required=True)
    parser.add_argument("--write-lock", action="store_true")
    parser.add_argument("--lock-out", default=None)
    args = parser.parse_args(argv)

    wheel = build_notes_wheel(args.out_dir, variant=args.variant, version=args.version, dist_name=args.dist_name)
    print(str(wheel))
    if args.write_lock or args.lock_out:
        lock_target = args.lock_out or str(Path(args.out_dir) / "requirements.lock")
        lock = write_wheel_lock(wheel, lock_target)
        print(str(lock))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
