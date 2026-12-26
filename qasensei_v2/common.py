"""Shared stdlib-only utilities, bounds, strict JSON, and safe I/O helpers for QA-Sensei v2."""
from datetime import datetime, timezone
import hashlib
import json
import math
import os
import re
import stat
import sys
import tempfile

from .local_sanitizer import active_sanitizer

CAP = 1048576  # 1 MiB
PLAN_CAP = 262144  # 256 KiB
OBS_CAP = 16384  # 16 KiB
DESIGN_CAP = 1048576  # 1 MiB
MAX_CHECKS = 32
MAX_INDEXED = 66
MAX_TOP_LEVEL_REFS = 16
MAX_CRITERIA = 64
MAX_OBLIGATIONS = 64
MAX_CAPTURES = 8
MAX_CAPTURE_BYTES = 16 * 1024 * 1024  # 16 MiB
MAX_CAPTURE_TOTAL_BYTES = 64 * 1024 * 1024  # 64 MiB

OUTCOMES = ("passed", "failed", "blocked", "skipped", "flaky", "not_run")
VERDICTS = ("passed", "failed", "incomplete")
CRITERION_PLAN_STATUSES = ("mapped", "deferred", "unmapped")
CRITERION_RESULTS = ("passed", "failed", "not_verified")
SCOPES = ("story", "integrated_feature", "release")
STAGES = ("baseline", "pre_merge", "landed")
LINEAGE_STATUSES = ("verified", "unverified", "mismatch")
CLEANUP_STATUSES = ("clean", "unresolved")
CAPTURE_STATUSES = ("complete", "absent", "tampered")

S40 = re.compile(r"^[0-9a-f]{40}$")
S64 = re.compile(r"^[0-9a-f]{64}$")
LOOPBACK_ORIGIN = re.compile(r"^http://127\.0\.0\.1:([1-9][0-9]{0,4})$")


class QAError(Exception):
    """Typed v2 operational/validation refusal carrying a stable code and detail."""

    def __init__(self, message, *, code="invalid_input", details=None):
        super().__init__(message)
        self.code = code
        self.details = details or {}


def check_prerequisites(check):
    """Return all predecessor IDs for a frozen check or its bound representation."""
    if not isinstance(check, dict):
        raise QAError("check must be an object", code="invalid_dependency")
    deps = check.get("depends_on", [])
    inputs = check.get("inputs", [])
    if not isinstance(deps, list):
        raise QAError("depends_on must be a list", code="invalid_dependency")
    if not isinstance(inputs, list):
        raise QAError("inputs must be a list", code="invalid_dependency")
    ids = set()
    for index, cid in enumerate(deps):
        if not isinstance(cid, str) or not cid:
            raise QAError(f"invalid depends_on[{index}]", code="invalid_dependency")
        ids.add(cid)
    for index, item in enumerate(inputs):
        cid = item.get("source_check_id") if isinstance(item, dict) else None
        if not isinstance(cid, str) or not cid:
            raise QAError(f"invalid inputs[{index}].source_check_id", code="invalid_dependency")
        ids.add(cid)
    return ids


def now_iso():
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def is_int(value):
    return type(value) is int


def canon_no_lf(obj):
    return json.dumps(
        obj,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")


def canon(obj):
    return canon_no_lf(obj) + b"\n"


def sha256_bytes(data):
    return hashlib.sha256(data).hexdigest()


def normalized_sha(obj):
    return sha256_bytes(canon_no_lf(obj))


def _no_dup(pairs):
    out = {}
    for key, val in pairs:
        if key in out:
            raise ValueError(f"duplicate JSON field: {key}")
        out[key] = val
    return out


def _finite_float(token):
    number = float(token)
    if not math.isfinite(number):
        raise ValueError(f"nonfinite JSON number: {token}")
    return number


def loads_strict(raw):
    try:
        text = raw.decode("utf-8") if isinstance(raw, (bytes, bytearray)) else raw
        if not isinstance(text, str):
            raise ValueError("JSON input must be bytes or str")
        return json.loads(
            text,
            object_pairs_hook=_no_dup,
            parse_float=_finite_float,
            parse_constant=_finite_float,
        )
    except QAError:
        raise
    except Exception as exc:
        raise QAError(f"invalid JSON: {exc}", code="invalid_json") from exc


def fsync_dir(directory):
    try:
        fd = os.open(directory, os.O_RDONLY)
    except OSError:
        return
    try:
        os.fsync(fd)
    except OSError:
        pass
    finally:
        os.close(fd)


def write_all(fd, data):
    view = memoryview(data)
    while view:
        written = os.write(fd, view)
        if written <= 0:
            raise OSError("short write")
        view = view[written:]


def emit(obj):
    write_all(sys.stdout.fileno(), canon(obj))


def write_atomic(path, data, mode=0o600):
    parent = os.path.dirname(os.path.abspath(path))
    fd, tmp = tempfile.mkstemp(dir=parent, prefix=".tmp-")
    try:
        os.fchmod(fd, mode)
        write_all(fd, data)
        os.fsync(fd)
        os.close(fd)
        fd = None
        os.replace(tmp, path)
        fsync_dir(parent)
    finally:
        if fd is not None:
            os.close(fd)
        try:
            os.unlink(tmp)
        except OSError:
            pass


def write_exclusive(path, data, mode=0o600):
    if os.path.lexists(path):
        raise QAError(f"output already exists: {path}", code="output_exists")
    parent = os.path.dirname(os.path.abspath(path))
    if not os.path.isdir(parent):
        raise QAError(f"output parent does not exist: {parent}", code="missing_parent")
    fd, tmp = tempfile.mkstemp(dir=parent, prefix=".tmp-")
    try:
        os.fchmod(fd, mode)
        write_all(fd, data)
        os.fsync(fd)
        os.close(fd)
        fd = None
        os.link(tmp, path)
        fsync_dir(parent)
    except FileExistsError as exc:
        raise QAError(f"output already exists: {path}", code="output_exists") from exc
    finally:
        if fd is not None:
            os.close(fd)
        try:
            os.unlink(tmp)
        except OSError:
            pass


def ensure_dir_0700(path):
    if os.path.lexists(path):
        raise QAError(f"directory already exists: {path}", code="output_exists")
    parent = os.path.dirname(os.path.abspath(path))
    if not os.path.isdir(parent):
        raise QAError(f"parent directory does not exist: {parent}", code="missing_parent")
    os.mkdir(path, 0o700)
    fsync_dir(parent)


def fp(path):
    st = os.lstat(path)
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        raise QAError(f"not a regular file: {path}", code="unsafe_path")
    hasher = hashlib.sha256()
    total = 0
    with open(path, "rb") as stream:
        while True:
            chunk = stream.read(65536)
            if not chunk:
                break
            hasher.update(chunk)
            total += len(chunk)
    return hasher.hexdigest(), total


def read_regular(path, limit=CAP):
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        raise
    except OSError as exc:
        raise QAError(f"cannot stat file: {path}: {exc}", code="io_error") from exc
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        raise QAError(f"not a regular file: {path}", code="unsafe_path")
    with open(path, "rb") as stream:
        data = stream.read(limit + 1)
    if len(data) > limit:
        raise QAError(
            f"input exceeds byte limit ({limit})",
            code="byte_limit_exceeded",
            details={"limit": limit},
        )
    return data


def safe_rel(path):
    if not isinstance(path, str) or not path:
        return False
    if os.path.isabs(path) or "\x00" in path or "\\" in path:
        return False
    return all(part not in ("", ".", "..") for part in path.split("/"))


def check_path_no_symlink(root, rel):
    if not safe_rel(rel):
        raise QAError(f"unsafe relative path: {rel!r}", code="unsafe_path")
    real_root = os.path.realpath(root)
    current = real_root
    for part in rel.split("/"):
        current = os.path.join(current, part)
        if os.path.islink(current):
            raise QAError(f"symlink rejected: {rel}", code="symlink_rejected")
    resolved = os.path.realpath(current)
    if os.path.commonpath([real_root, resolved]) != real_root:
        raise QAError(f"path escapes root: {rel}", code="path_escape")
    return resolved


def sanitize_bytes(data):
    data = re.sub(
        rb'(?i)(authorization["\']?\s*[:=]\s*["\']?(?:bearer|basic)?\s*)[^\s,;}"\']+',
        rb"\1[REDACTED]",
        data,
    )
    data = re.sub(
        rb'(?i)(\b(?:api[-_ ]?key|access[-_ ]?token|token|password|passwd|secret|cookie|set-cookie)["\']?\s*[:=]\s*["\']?)[^\s,;}"\']+',
        rb"\1[REDACTED]",
        data,
    )
    data = re.sub(rb"(?i)(bearer\s+)[A-Za-z0-9._~+/=-]+", rb"\1[REDACTED]", data)
    try:
        text = data.decode("utf-8")
    except UnicodeError:
        return b"[SENSEI_FIELD_REMOVED]" + b"\n" * data.count(b"\n")
    return active_sanitizer().text(text).text.encode("utf-8")


def valid_loopback_origin(origin):
    if not isinstance(origin, str):
        return False
    match = LOOPBACK_ORIGIN.fullmatch(origin)
    if not match:
        return False
    port = int(match.group(1))
    return 1 <= port <= 65535


def counts_of(checks):
    return {status: sum(1 for c in checks if c["status"] == status) for status in OUTCOMES}


def is_witnessed_mismatch(check):
    """Per #19: equal-key canonical difference with healthy prerequisites and exit 0."""
    expected = check.get("expected")
    observed = check.get("observed")
    if (
        check.get("status") != "failed"
        or not isinstance(expected, dict)
        or not isinstance(observed, dict)
        or not expected
        or set(observed.keys()) != set(expected.keys())
        or canon_no_lf(observed) == canon_no_lf(expected)
        or check.get("timeout")
        or check.get("output_capped")
    ):
        return False
    if check.get("reported_status") == "passed":
        return check.get("reason") == "expected_mismatch" and check.get("exit_code") == 0
    return check.get("reported_status") == "failed" and (
        (check.get("reason") == "reported_failed" and check.get("exit_code") == 0)
        or (check.get("reason") == "nonzero_exit" and check.get("exit_code") == 1)
    )
