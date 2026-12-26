"""Isolated offline wheel execution profile (`installed-package/1`) for QA-Sensei v2."""
from copy import deepcopy
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import platform
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
import uuid
import zipfile

from ..common import (
    CAP,
    MAX_CAPTURES,
    MAX_CHECKS,
    OBS_CAP,
    QAError,
    S64,
    canon,
    canon_no_lf,
    counts_of,
    fp,
    is_int,
    loads_strict,
    normalized_sha,
    now_iso,
    read_regular,
    sanitize_bytes,
    sha256_bytes,
    write_atomic,
    write_exclusive,
)
from ..contracts import validate_v2

PROFILE_ID = "installed-package/1"
PROFILE_VERSION = "1.0.0"
CORE_PROBES = {
    "core-candidate-schema/1": ["schema", "candidate"],
    "core-observation-schema/1": ["schema", "observation"],
    "core-status/1": ["status", "--json"],
    "core-capabilities/1": ["capabilities", "--json"],
}
JOURNAL_SCHEMA = "sensei.qa.installed-package-journal/1.0"
MAX_WHEEL_BYTES = 64 * 1024 * 1024  # 64 MiB
MAX_LOCK_BYTES = 256 * 1024  # 256 KiB

DEFAULT_INSTALL_TIMEOUT = 60
DEFAULT_BOOT_TIMEOUT = 10
DEFAULT_OP_TIMEOUT = 15
DEFAULT_TEARDOWN_TIMEOUT = 15
DEFAULT_WALL_TIMEOUT = 120

_PRIVATE_ROOT_PREFIX = "qasensei-pkg-"
_DIST_NAME_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?$")
_MODULE_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*$")
_ENTRY_POINT_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")
_PINNED_LOCK_RE = re.compile(
    r"^([A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?)==([^\s;\\]+)(?:\s+--hash=sha256:([0-9a-f]{64}))+$"
)
_HASH_TOKEN_RE = re.compile(r"--hash=sha256:([0-9a-f]{64})")
_BAD_SCHEME_RE = re.compile(r"^(?:git|hg|svn|bzr)\+|^[a-zA-Z][a-zA-Z0-9+.-]*://", re.IGNORECASE)
_SHELL_META_RE = re.compile(r"[;&|`$<>]|\b(?:sh|bash|zsh)\s+-c\b")
_DISALLOWED_LOCK_FLAGS = (
    "-e",
    "--editable",
    "--index-url",
    "-i",
    "--extra-index-url",
    "--find-links",
    "-f",
    "--trusted-host",
    "-r",
    "--requirement",
    "-c",
    "--constraint",
    "--no-binary",
    "--only-binary",
    "--pre",
    "--config-settings",
    "--global-option",
    "--install-option",
)
_ALLOWED_CONFIG_KEYS = frozenset(
    {
        "wheel_path",
        "lock_path",
        "dist_name",
        "version",
        "module_name",
        "entry_point",
        "expected_wheel_sha256",
        "expected_wheel_size",
        "extra_wheels",
        "install_timeout_seconds",
        "boot_timeout_seconds",
        "op_timeout_seconds",
        "teardown_timeout_seconds",
        "wall_timeout_seconds",
        "private_root_parent",
        "journal_path",
        "allow_shell",
    }
)


def _detect_prerequisites():
    missing = []
    if sys.platform not in ("darwin", "linux"):
        missing.append("unsupported_platform")
    for mod in ("venv", "ensurepip", "pip"):
        if importlib.util.find_spec(mod) is None:
            missing.append(f"{mod}_missing")
    return missing


def build_profile_descriptor():
    missing = _detect_prerequisites()
    ok = not missing
    return {
        "id": PROFILE_ID,
        "version": PROFILE_VERSION,
        "installed": ok,
        "qualified": ok,
        "available": ok,
        "supported_operations": ["plan", "run", "replay", "export", "verify"],
        "missing_prerequisites": missing,
        "effects": ["isolated_venv", "subprocess", "bundle_write"],
        "limits": {
            "install_timeout_seconds": DEFAULT_INSTALL_TIMEOUT,
            "boot_timeout_seconds": DEFAULT_BOOT_TIMEOUT,
            "op_timeout_seconds": DEFAULT_OP_TIMEOUT,
            "teardown_timeout_seconds": DEFAULT_TEARDOWN_TIMEOUT,
            "wall_timeout_seconds": DEFAULT_WALL_TIMEOUT,
            "timeout_seconds_per_check": DEFAULT_OP_TIMEOUT,
            "max_checks": MAX_CHECKS,
            "max_combined_output_bytes": CAP,
            "max_wheel_bytes": MAX_WHEEL_BYTES,
        },
        "platforms": ["darwin", "linux"],
    }


PROFILE_DESCRIPTOR = build_profile_descriptor()

PROFILE_SCHEMA_DEF = {
    "type": "object",
    "properties": {
        "wheel_path": {"type": "string", "pattern": "^/"},
        "lock_path": {"type": "string", "pattern": "^/"},
        "dist_name": {"type": "string", "pattern": _DIST_NAME_RE.pattern},
        "version": {"type": "string", "minLength": 1},
        "module_name": {"type": "string", "pattern": _MODULE_NAME_RE.pattern},
        "entry_point": {"type": "string", "pattern": _ENTRY_POINT_RE.pattern},
        "expected_wheel_sha256": {"type": "string", "maxLength": 64, "pattern": "^[0-9a-f]{64}$"},
        "expected_wheel_size": {"type": "integer", "minimum": 1, "maximum": MAX_WHEEL_BYTES},
        "extra_wheels": {
            "type": "array",
            "items": {"type": "string", "pattern": "^/"},
            "maxItems": 16,
        },
        "install_timeout_seconds": {"type": "number", "minimum": 0.1, "maximum": DEFAULT_INSTALL_TIMEOUT},
        "boot_timeout_seconds": {"type": "number", "minimum": 0.1, "maximum": DEFAULT_BOOT_TIMEOUT},
        "op_timeout_seconds": {"type": "number", "minimum": 0.1, "maximum": DEFAULT_OP_TIMEOUT},
        "teardown_timeout_seconds": {"type": "number", "minimum": 0.1, "maximum": DEFAULT_TEARDOWN_TIMEOUT},
        "wall_timeout_seconds": {"type": "number", "minimum": 1.0, "maximum": DEFAULT_WALL_TIMEOUT},
        "private_root_parent": {"type": "string", "pattern": "^/"},
        "journal_path": {"type": "string", "pattern": "^/"},
        "allow_shell": {"const": False},
    },
    "required": ["wheel_path", "lock_path", "dist_name", "version", "module_name", "entry_point"],
    "additionalProperties": False,
}


def _runner_sha256():
    return sha256_bytes(Path(__file__).read_bytes())


def _refuse(message, reason=None, details=None):
    info = dict(details or {})
    if reason:
        info["reason"] = reason
    raise QAError(message, code="pre_dispatch_refusal", details=info)


def _norm_pep503(name):
    return re.sub(r"[-_.]+", "-", name).lower()


def _is_inside(path, parent):
    real_parent = os.path.realpath(parent)
    real_path = os.path.realpath(path)
    try:
        return os.path.commonpath([real_parent, real_path]) == real_parent
    except ValueError:
        return False


def _validate_timeout(cfg, key, default, maximum):
    val = cfg.get(key, default)
    if type(val) not in (int, float) or val <= 0 or val > maximum:
        _refuse(f"{key} must be in (0, {maximum}]", reason="invalid_timeout")
    return float(val)


def _validate_wheel_path(raw_path, label="wheel_path"):
    if not isinstance(raw_path, str) or not raw_path.strip():
        _refuse(f"{label} must be a non-empty string", reason="invalid_wheel_path")
    stripped = raw_path.strip()
    if _BAD_SCHEME_RE.search(stripped):
        _refuse(f"{label} rejects VCS/URL installs: {stripped}", reason="disallowed_install_source")
    if stripped.startswith("-") or stripped in (".", ".."):
        _refuse(f"{label} rejects editable/option install spec", reason="disallowed_install_source")
    if not os.path.isabs(stripped):
        _refuse(f"{label} must be an absolute path to a local wheel", reason="non_absolute_wheel_path")
    lower = stripped.lower()
    if lower.endswith((".tar.gz", ".tgz", ".tar.bz2", ".tar.xz", ".zip", ".egg")):
        _refuse(f"{label} rejects source archive/non-wheel: {stripped}", reason="source_build_rejected")
    if os.path.isdir(stripped):
        _refuse(f"{label} rejects directory/editable install: {stripped}", reason="source_build_rejected")
    if not lower.endswith(".whl"):
        _refuse(f"{label} must point to a .whl file: {stripped}", reason="not_a_wheel")
    try:
        digest, size = fp(stripped)
    except FileNotFoundError:
        _refuse(f"{label} does not exist: {stripped}", reason="missing_wheel")
    except QAError as exc:
        _refuse(f"{label} rejected: {exc}", reason="unsafe_wheel_path")
    if size <= 0 or size > MAX_WHEEL_BYTES:
        _refuse(f"{label} size {size} out of bounds", reason="wheel_size_out_of_bounds")
    return stripped, digest, size


def _parse_and_validate_lock(lock_path):
    if not isinstance(lock_path, str) or not lock_path.strip():
        _refuse("lock_path is required", reason="missing_lock")
    stripped = lock_path.strip()
    if _BAD_SCHEME_RE.search(stripped) or not os.path.isabs(stripped):
        _refuse("lock_path must be an absolute local file path", reason="invalid_lock_path")
    try:
        raw = read_regular(stripped, limit=MAX_LOCK_BYTES)
    except FileNotFoundError:
        _refuse(f"lock_path does not exist: {stripped}", reason="missing_lock")
    except QAError as exc:
        _refuse(f"lock_path rejected: {exc}", reason="unsafe_lock_path")

    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        _refuse("lock file must be valid UTF-8", reason="invalid_lock_encoding")

    pins = {}
    for lineno, raw_line in enumerate(text.splitlines(), start=1):
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if "\\" in line:
            _refuse(f"lock line {lineno} must be single-line pinned entry with hash", reason="invalid_lock_syntax")
        if _BAD_SCHEME_RE.search(line) or " @ " in line:
            _refuse(f"lock line {lineno} rejects URL/VCS requirement", reason="disallowed_install_source")
        first_tok = line.split()[0]
        if first_tok in _DISALLOWED_LOCK_FLAGS or first_tok.startswith("-"):
            _refuse(f"lock line {lineno} rejects option/editable directive", reason="disallowed_lock_option")
        if "--hash=" not in line:
            _refuse(f"lock line {lineno} missing required --hash=sha256:...", reason="missing_lock_hash")
        match = _PINNED_LOCK_RE.fullmatch(line)
        if not match:
            _refuse(f"lock line {lineno} must pin exact name==version with sha256 hash", reason="invalid_lock_entry")
        pkg_name = _norm_pep503(match.group(1))
        pkg_ver = match.group(2)
        hashes = _HASH_TOKEN_RE.findall(line)
        if pkg_name in pins:
            _refuse(f"duplicate lock entry for {pkg_name}", reason="duplicate_lock_entry")
        pins[pkg_name] = (pkg_ver, tuple(hashes))

    if not pins:
        _refuse("lock file contains no hash-pinned requirements", reason="missing_lock_hash")
    return stripped, raw, pins


def _read_wheel_dist_identity(wheel_path):
    try:
        with zipfile.ZipFile(wheel_path, mode="r") as zf:
            meta_names = [n for n in zf.namelist() if n.endswith(".dist-info/METADATA") and n.count("/") == 1]
            if len(meta_names) != 1:
                _refuse("wheel must contain exactly one .dist-info/METADATA", reason="invalid_wheel_metadata")
            text = zf.read(meta_names[0]).decode("utf-8")
    except QAError:
        raise
    except Exception as exc:
        _refuse(f"cannot inspect wheel metadata: {exc}", reason="invalid_wheel_archive")

    dist_name = None
    version = None
    for line in text.splitlines():
        if line.startswith("Name:") and dist_name is None:
            dist_name = line.split(":", 1)[1].strip()
        elif line.startswith("Version:") and version is None:
            version = line.split(":", 1)[1].strip()
    if not dist_name or not version:
        _refuse("wheel METADATA missing Name or Version", reason="invalid_wheel_metadata")
    return dist_name, version


def _validate_check_actions(check):
    setup = check.get("setup") if isinstance(check.get("setup"), dict) else {}
    if setup.get("shell") or setup.get("allow_shell") or check.get("shell"):
        _refuse(f"check {check.get('id')} requests disallowed shell execution", reason="shell_rejected")
    raw_actions = check.get("actions")
    if not raw_actions:
        raw_actions = setup.get("steps")
    if not isinstance(raw_actions, list) or not raw_actions:
        _refuse(f"check {check.get('id')} must declare structured actions", reason="missing_check_actions")

    normalized = []
    observation_ids = set()
    seed_declared = False
    for idx, act in enumerate(raw_actions):
        if isinstance(act, str):
            if _SHELL_META_RE.search(act):
                _refuse(f"check {check.get('id')} action {idx} rejects shell string", reason="shell_rejected")
            _refuse(f"check {check.get('id')} action {idx} must be a structured object", reason="invalid_action")
        if not isinstance(act, dict):
            _refuse(f"check {check.get('id')} action {idx} must be an object", reason="invalid_action")
        if act.get("shell"):
            _refuse(f"check {check.get('id')} action {idx} rejects shell=True", reason="shell_rejected")
        op = act.get("op")
        if op == "version":
            normalized.append({"op": "version", "args": ["--version"], "parse_json": False, "phase": "boot"})
        elif op == "add":
            text = act.get("text")
            if not isinstance(text, str):
                _refuse(f"check {check.get('id')} add action requires string text", reason="invalid_action")
            normalized.append({"op": "add", "args": ["add", "--text", text, "--json"], "parse_json": True, "phase": "op"})
        elif op == "show":
            note_id = act.get("note_id")
            if not isinstance(note_id, str) or not note_id:
                _refuse(f"check {check.get('id')} show action requires note_id", reason="invalid_action")
            normalized.append({"op": "show", "note_id": note_id, "parse_json": True, "phase": "op"})
        elif op == "argv":
            args = act.get("args")
            if not isinstance(args, list) or not args or not all(isinstance(a, str) for a in args):
                _refuse(f"check {check.get('id')} argv action requires non-empty string list", reason="invalid_action")
            phase = act.get("phase", "op")
            if phase not in ("boot", "op"):
                _refuse(f"check {check.get('id')} argv phase must be 'boot' or 'op'", reason="invalid_action")
            normalized.append(
                {
                    "op": "argv",
                    "args": list(args),
                    "parse_json": bool(act.get("parse_json", False)),
                    "phase": phase,
                }
            )
        else:
            _refuse(f"check {check.get('id')} has unsupported action op {op!r}", reason="unsupported_action_op")
        if "capture_seed" in act:
            if op != "add" or seed_declared or act["capture_seed"] is not True:
                _refuse("invalid seed capture", reason="invalid_action")
            seed_declared = True
            normalized[-1]["capture_seed"] = True
        if "observe_as" in act:
            key = act["observe_as"]
            if (op != "show" or not isinstance(key, str) or not key.strip()
                    or key in observation_ids or act["note_id"] not in ("$last_id", "$seed_id")):
                _refuse("invalid or duplicate integration observation", reason="invalid_action")
            observation_ids.add(key)
            normalized[-1]["observe_as"] = key

    if seed_declared and not observation_ids:
        _refuse("captured seed needs a named observation", reason="invalid_action")
    if observation_ids:
        _validate_named_reads(normalized, check.get("expected"), observation_ids)
    return normalized


def _validate_named_reads(actions, expected, observation_ids):
    """A named read must observe this check's append, never an earlier check or an earlier write."""
    if (not isinstance(expected, dict) or set(expected) != {"observations"}
            or not isinstance(expected["observations"], dict)
            or set(expected["observations"]) != observation_ids):
        _refuse("each read needs one expectation", reason="invalid_action")
    written, seen = set(), set()
    for act in actions:
        if act["op"] == "add":
            row = "$seed_id" if act.get("capture_seed") else "$last_id"
            if row in written or "$last_id" in written:
                _refuse("named reads require one append after any seed", reason="invalid_action")
            written.add(row)
        elif act["op"] == "show":
            row = act["note_id"]
            if "observe_as" not in act or row in seen or row not in written or "$last_id" not in written:
                _refuse("named read needs a distinct row after the append", reason="invalid_action")
            seen.add(row)
            want = expected["observations"][act["observe_as"]]
            if not isinstance(want, dict) or want.get("id") != row or not isinstance(want.get("text"), str):
                _refuse("invalid read expectation", reason="invalid_action")
        elif act["op"] != "version" or seen:
            _refuse("unexpected operation in named reads", reason="invalid_action")


def _validate_and_extract_config(plan, bundle_dir):
    if not isinstance(plan, dict):
        _refuse("plan must be an object", reason="invalid_plan")
    checks = plan.get("checks")
    if not isinstance(checks, list) or not (1 <= len(checks) <= MAX_CHECKS):
        _refuse(f"plan must contain 1..{MAX_CHECKS} checks", reason="invalid_plan")

    cfg = plan.get("runtime_profile")
    if not isinstance(cfg, dict):
        _refuse("runtime_profile object is required for installed-package/1", reason="missing_runtime_profile")

    unknown = sorted(set(cfg.keys()) - _ALLOWED_CONFIG_KEYS)
    if unknown:
        _refuse(f"undeclared runtime_profile keys: {unknown}", reason="undeclared_input")

    if cfg.get("allow_shell") not in (None, False):
        _refuse("allow_shell must be false", reason="shell_rejected")

    for req_key in ("wheel_path", "lock_path", "dist_name", "version", "module_name", "entry_point"):
        if req_key not in cfg:
            _refuse(f"missing required runtime_profile.{req_key}", reason="missing_config_field")

    dist_name = cfg["dist_name"]
    version = cfg["version"]
    module_name = cfg["module_name"]
    entry_point = cfg["entry_point"]
    if not isinstance(dist_name, str) or not _DIST_NAME_RE.fullmatch(dist_name):
        _refuse(f"invalid dist_name: {dist_name!r}", reason="invalid_dist_name")
    if not isinstance(version, str) or not version.strip():
        _refuse(f"invalid version: {version!r}", reason="invalid_version")
    if not isinstance(module_name, str) or not _MODULE_NAME_RE.fullmatch(module_name):
        _refuse(f"invalid module_name: {module_name!r}", reason="invalid_module_name")
    if not isinstance(entry_point, str) or not _ENTRY_POINT_RE.fullmatch(entry_point):
        _refuse(f"invalid entry_point: {entry_point!r}", reason="invalid_entry_point")

    wheel_path, wheel_sha, wheel_size = _validate_wheel_path(cfg["wheel_path"], "wheel_path")
    w_dist, w_ver = _read_wheel_dist_identity(wheel_path)
    if _norm_pep503(w_dist) != _norm_pep503(dist_name) or w_ver != version:
        _refuse(
            f"wheel identity {w_dist}=={w_ver} does not match expected {dist_name}=={version}",
            reason="wheel_identity_mismatch",
        )

    lock_path, lock_bytes, lock_pins = _parse_and_validate_lock(cfg["lock_path"])
    norm_dist = _norm_pep503(dist_name)
    if norm_dist not in lock_pins:
        _refuse(f"lock file missing entry for {dist_name}", reason="missing_lock_hash")
    lock_ver, lock_hashes = lock_pins[norm_dist]
    if lock_ver != version:
        _refuse(f"lock version {lock_ver} != expected {version}", reason="lock_version_mismatch")
    if wheel_sha not in lock_hashes:
        _refuse("wheel SHA-256 does not match lock file hash", reason="wheel_hash_mismatch")

    subject = plan.get("subject") if isinstance(plan.get("subject"), dict) else {}
    subj_artifact = subject.get("artifact") if isinstance(subject.get("artifact"), dict) else {}
    expected_sha = cfg.get("expected_wheel_sha256")
    subj_sha = subj_artifact.get("expected_sha256")
    if expected_sha is not None:
        if not isinstance(expected_sha, str) or not S64.fullmatch(expected_sha):
            _refuse("expected_wheel_sha256 must be 64-hex sha256", reason="invalid_expected_sha")
        if expected_sha != wheel_sha:
            _refuse("wheel SHA-256 does not match expected_wheel_sha256", reason="expected_sha_mismatch")
    if isinstance(subj_sha, str) and S64.fullmatch(subj_sha) and subj_sha != wheel_sha:
        _refuse("wheel SHA-256 does not match subject.artifact.expected_sha256", reason="expected_sha_mismatch")

    expected_size = cfg.get("expected_wheel_size")
    if expected_size is not None:
        if not is_int(expected_size) or expected_size != wheel_size:
            _refuse(f"wheel size {wheel_size} does not match expected_wheel_size {expected_size}", reason="expected_size_mismatch")

    extra_wheels = []
    raw_extras = cfg.get("extra_wheels", [])
    if not isinstance(raw_extras, list):
        _refuse("extra_wheels must be a list", reason="invalid_extra_wheels")
    expected_dists = {norm_dist: version}
    for idx, ew in enumerate(raw_extras):
        ew_path, ew_sha, ew_size = _validate_wheel_path(ew, f"extra_wheels[{idx}]")
        ew_dist, ew_ver = _read_wheel_dist_identity(ew_path)
        ew_norm = _norm_pep503(ew_dist)
        if ew_norm not in lock_pins or lock_pins[ew_norm][0] != ew_ver or ew_sha not in lock_pins[ew_norm][1]:
            _refuse(f"extra wheel {ew_dist}=={ew_ver} missing or mismatched in lock file", reason="wheel_hash_mismatch")
        expected_dists[ew_norm] = ew_ver
        extra_wheels.append((ew_path, ew_sha, ew_size))

    if set(lock_pins.keys()) != set(expected_dists.keys()):
        extra_lock = sorted(set(lock_pins.keys()) - set(expected_dists.keys()))
        _refuse(f"undeclared packages in lock file: {extra_lock}", reason="undeclared_input")

    timeouts = {
        "install": _validate_timeout(cfg, "install_timeout_seconds", DEFAULT_INSTALL_TIMEOUT, DEFAULT_INSTALL_TIMEOUT),
        "boot": _validate_timeout(cfg, "boot_timeout_seconds", DEFAULT_BOOT_TIMEOUT, DEFAULT_BOOT_TIMEOUT),
        "op": _validate_timeout(cfg, "op_timeout_seconds", DEFAULT_OP_TIMEOUT, DEFAULT_OP_TIMEOUT),
        "teardown": _validate_timeout(cfg, "teardown_timeout_seconds", DEFAULT_TEARDOWN_TIMEOUT, DEFAULT_TEARDOWN_TIMEOUT),
        "wall": _validate_timeout(cfg, "wall_timeout_seconds", DEFAULT_WALL_TIMEOUT, DEFAULT_WALL_TIMEOUT),
    }

    candidate = plan.get("candidate") if isinstance(plan.get("candidate"), dict) else {}
    candidate_repo = candidate.get("repository") if isinstance(candidate.get("repository"), str) else None

    private_root_parent = cfg.get("private_root_parent")
    if private_root_parent is not None:
        if not isinstance(private_root_parent, str) or not os.path.isabs(private_root_parent) or not os.path.isdir(private_root_parent):
            _refuse("private_root_parent must be an existing absolute directory", reason="invalid_private_root")
        if candidate_repo and _is_inside(private_root_parent, candidate_repo):
            _refuse("private_root_parent must be outside candidate checkout", reason="root_inside_checkout")
        if _is_inside(private_root_parent, bundle_dir):
            _refuse("private_root_parent must be outside bundle_dir", reason="root_inside_bundle")

    journal_path = cfg.get("journal_path")
    if journal_path is not None:
        if not isinstance(journal_path, str) or not os.path.isabs(journal_path):
            _refuse("journal_path must be an absolute path", reason="invalid_journal_path")
        if candidate_repo and _is_inside(journal_path, candidate_repo):
            _refuse("journal_path must be outside candidate checkout", reason="journal_inside_checkout")
        if _is_inside(journal_path, bundle_dir):
            _refuse("journal_path must be outside bundle_dir", reason="journal_inside_bundle")

    check_actions = [_validate_check_actions(c) for c in checks]

    return {
        "wheel_path": wheel_path,
        "wheel_sha": wheel_sha,
        "wheel_size": wheel_size,
        "extra_wheels": extra_wheels,
        "lock_path": lock_path,
        "lock_bytes": lock_bytes,
        "dist_name": dist_name,
        "norm_dist": norm_dist,
        "version": version,
        "module_name": module_name,
        "entry_point": entry_point,
        "expected_dists": expected_dists,
        "timeouts": timeouts,
        "private_root_parent": private_root_parent,
        "journal_path": journal_path,
        "candidate_repo": candidate_repo,
        "check_actions": check_actions,
    }


def _sanitized_env(venv_dir, home_dir, tmp_dir, data_dir, run_owner_token):
    venv_bin = os.path.join(venv_dir, "bin")
    return {
        "PATH": f"{venv_bin}:/usr/bin:/bin",
        "HOME": home_dir,
        "TMPDIR": tmp_dir,
        "TEMP": tmp_dir,
        "TMP": tmp_dir,
        "NOTES_DATA_DIR": data_dir,
        "LANG": "C",
        "LC_ALL": "C",
        "PYTHONUTF8": "1",
        "PYTHONDONTWRITEBYTECODE": "1",
        "PYTHONNOUSERSITE": "1",
        "PIP_CONFIG_FILE": "/dev/null",
        "PIP_NO_INDEX": "1",
        "PIP_DISABLE_PIP_VERSION_CHECK": "1",
        "PIP_NO_CACHE_DIR": "1",
        "QASENSEI_RUN_OWNER": run_owner_token,
    }


def _read_bounded_stream(stream, limit_state, lock, buf):
    try:
        while True:
            chunk = stream.read(8192)
            if not chunk:
                break
            with lock:
                remaining = CAP - limit_state["total"]
                if remaining <= 0:
                    limit_state["capped"] = True
                elif len(chunk) > remaining:
                    buf.extend(chunk[:remaining])
                    limit_state["total"] += remaining
                    limit_state["capped"] = True
                else:
                    buf.extend(chunk)
                    limit_state["total"] += len(chunk)
    finally:
        try:
            stream.close()
        except OSError:
            pass


def _ps_info(pid):
    try:
        out = subprocess.check_output(
            ["ps", "-p", str(pid), "-o", "pid=,pgid=,lstart="],
            stderr=subprocess.DEVNULL,
            text=True,
            timeout=5,
        ).strip()
    except (subprocess.SubprocessError, OSError):
        return None
    if not out:
        return None
    parts = out.split(None, 6)
    if len(parts) < 7:
        return None
    try:
        return int(parts[0]), int(parts[1]), " ".join(parts[2:7])
    except ValueError:
        return None


def _process_matches_owner(pid, run_owner_token, venv_dir):
    if sys.platform.startswith("linux"):
        try:
            env_bytes = Path(f"/proc/{pid}/environ").read_bytes()
            if f"QASENSEI_RUN_OWNER={run_owner_token}".encode("utf-8") in env_bytes.split(b"\x00"):
                return True
        except OSError:
            return False
    try:
        out = subprocess.check_output(
            ["ps", "eww", "-p", str(pid), "-o", "command="],
            stderr=subprocess.DEVNULL,
            text=True,
            timeout=5,
        )
    except (subprocess.SubprocessError, OSError):
        return False
    owner_pat = re.compile(rf"(?:^|\s)QASENSEI_RUN_OWNER={re.escape(run_owner_token)}(?:\s|$)")
    if owner_pat.search(out):
        return True
    venv_py = os.path.realpath(os.path.join(venv_dir, "bin", "python"))
    launcher_pat = re.compile(rf"(?:^|\s)__PYVENV_LAUNCHER__=(?:{re.escape(os.path.join(venv_dir, 'bin', 'python'))}|{re.escape(venv_py)})(?:\s|$)")
    return bool(launcher_pat.search(out))


def _scan_owned_processes(run_owner_token, venv_dir, exclude_pids=()):
    """Discover live processes carrying this run's ownership token or venv launcher."""
    found = []
    self_pid = os.getpid()
    excluded = set(exclude_pids) | {self_pid}
    owner_pat = re.compile(rf"(?:^|\s)QASENSEI_RUN_OWNER={re.escape(run_owner_token)}(?:\s|$)")
    venv_py_raw = os.path.join(venv_dir, "bin", "python")
    venv_py_real = os.path.realpath(venv_py_raw)
    launcher_pat = re.compile(
        rf"(?:^|\s)__PYVENV_LAUNCHER__=(?:{re.escape(venv_py_raw)}|{re.escape(venv_py_real)})(?:\s|$)"
    )

    if sys.platform.startswith("linux") and os.path.isdir("/proc"):
        target = f"QASENSEI_RUN_OWNER={run_owner_token}".encode("utf-8")
        for entry in os.listdir("/proc"):
            if not entry.isdigit():
                continue
            pid = int(entry)
            if pid in excluded:
                continue
            try:
                env_bytes = Path(f"/proc/{pid}/environ").read_bytes()
            except OSError:
                continue
            if target in env_bytes.split(b"\x00"):
                info = _ps_info(pid)
                if info is not None:
                    found.append({"pid": info[0], "pgid": info[1], "start_time": info[2]})
        return found

    try:
        out = subprocess.check_output(
            ["ps", "eww", "-axo", "pid=,pgid=,lstart=,command="],
            stderr=subprocess.DEVNULL,
            text=True,
            timeout=5,
        )
    except (subprocess.SubprocessError, OSError):
        return found

    for line in out.splitlines():
        parts = line.strip().split(None, 7)
        if len(parts) < 8:
            continue
        try:
            pid = int(parts[0])
            pgid = int(parts[1])
        except ValueError:
            continue
        if pid in excluded:
            continue
        cmd = parts[7]
        if owner_pat.search(cmd) or launcher_pat.search(cmd):
            found.append({"pid": pid, "pgid": pgid, "start_time": " ".join(parts[2:7])})
    return found


def _kill_group_or_pid(pid, pgid, timeout_sec):
    def _send(sig):
        try:
            if pgid == pid:
                os.killpg(pgid, sig)
            else:
                os.kill(pid, sig)
        except ProcessLookupError:
            pass
        except PermissionError:
            pass

    def _alive():
        try:
            os.kill(pid, 0)
            return True
        except ProcessLookupError:
            return False
        except PermissionError:
            return True

    if not _alive():
        return True
    _send(signal.SIGTERM)
    deadline = time.monotonic() + max(0.2, min(timeout_sec, 2.0))
    while time.monotonic() < deadline:
        if not _alive():
            return True
        time.sleep(0.05)
    _send(signal.SIGKILL)
    kill_deadline = time.monotonic() + max(0.2, min(timeout_sec, 2.0))
    while time.monotonic() < kill_deadline:
        if not _alive():
            return True
        time.sleep(0.05)
    return not _alive()


def _write_journal(journal_path, journal):
    journal["updated_at"] = now_iso()
    write_atomic(journal_path, canon(journal), mode=0o600)


def _run_subprocess(cmd, *, cwd, env, timeout_sec, journal, journal_path, role):
    """Run a subprocess in its own session with bounded stdout/stderr and durable journaling."""
    proc = subprocess.Popen(
        cmd,
        cwd=cwd,
        env=env,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        start_new_session=True,
        close_fds=True,
    )
    info = _ps_info(proc.pid)
    entry = {
        "pid": proc.pid,
        "pgid": info[1] if info else proc.pid,
        "start_time": info[2] if info else "",
        "role": role,
        "state": "spawned",
    }
    journal["owned_processes"].append(entry)
    _write_journal(journal_path, journal)

    out_buf = bytearray()
    err_buf = bytearray()
    state = {"total": 0, "capped": False}
    lock = threading.Lock()
    t_out = threading.Thread(target=_read_bounded_stream, args=(proc.stdout, state, lock, out_buf), daemon=True)
    t_err = threading.Thread(target=_read_bounded_stream, args=(proc.stderr, state, lock, err_buf), daemon=True)
    t_out.start()
    t_err.start()

    timed_out = False
    try:
        exit_code = proc.wait(timeout=max(0.05, timeout_sec))
    except subprocess.TimeoutExpired:
        timed_out = True
        exit_code = None
        _kill_group_or_pid(entry["pid"], entry["pgid"], timeout_sec=1.0)
        try:
            proc.wait(timeout=2.0)
        except subprocess.TimeoutExpired:
            pass
    finally:
        t_out.join(timeout=2.0)
        t_err.join(timeout=2.0)

    alive_after = _ps_info(entry["pid"]) is not None
    if alive_after and timed_out:
        entry["state"] = "unresolved"
    elif timed_out:
        entry["state"] = "terminated"
    else:
        entry["state"] = "exited"
    _write_journal(journal_path, journal)
    return exit_code, bytes(out_buf), bytes(err_buf), timed_out, state["capped"]


def _verify_installed_venv(venv_dir, venv_python, cfg, env, cwd, timeout_sec, journal, journal_path):
    """Verify isolated venv contents, single expected dist/version, no editable/escaping links, and import origin."""
    pyvenv_cfg = Path(venv_dir) / "pyvenv.cfg"
    if pyvenv_cfg.exists():
        cfg_text = pyvenv_cfg.read_text(encoding="utf-8", errors="replace")
        if "include-system-site-packages = true" in cfg_text.lower():
            return False, "system_site_packages_enabled", {}

    launcher_path = os.path.join(venv_dir, "bin", cfg["entry_point"])
    if not os.path.exists(launcher_path) or os.path.islink(launcher_path):
        return False, "missing_or_symlink_launcher", {}
    real_venv = os.path.realpath(venv_dir)
    real_launcher = os.path.realpath(launcher_path)
    if os.path.commonpath([real_venv, real_launcher]) != real_venv:
        return False, "launcher_escapes_venv", {}

    probe = (
        "import hashlib, importlib.metadata, importlib.util, json, os, re, sys\n"
        f"norm = lambda s: re.sub(r'[-_.]+', '-', s).lower()\n"
        f"expected = {cfg['expected_dists']!r}\n"
        f"venv_real = os.path.realpath({venv_dir!r})\n"
        f"mod_name = {cfg['module_name']!r}\n"
        f"dist_norm = {cfg['norm_dist']!r}\n"
        "dists = {}\n"
        "bad = []\n"
        "meta_sha = None\n"
        "for d in importlib.metadata.distributions():\n"
        "    name = norm(d.metadata.get('Name', ''))\n"
        "    ver = d.version\n"
        "    dists.setdefault(name, []).append(ver)\n"
        "    du = d.read_text('direct_url.json')\n"
        "    if du and json.loads(du).get('dir_info', {}).get('editable'):\n"
        "        bad.append(f'editable_dist:{name}')\n"
        "    if name == dist_norm:\n"
        "        meta_txt = (d.read_text('METADATA') or '').encode('utf-8')\n"
        "        meta_sha = hashlib.sha256(meta_txt).hexdigest()\n"
        "if len(dists.get(dist_norm, [])) != 1:\n"
        "    bad.append(f'dist_count:{len(dists.get(dist_norm, []))}')\n"
        "for k, v in expected.items():\n"
        "    if dists.get(k) != [v]:\n"
        "        bad.append(f'dist_mismatch:{k}:{dists.get(k)}')\n"
        "site_dirs = [p for p in sys.path if os.path.isdir(p) and os.path.commonpath([venv_real, os.path.realpath(p)]) == venv_real]\n"
        "for sd in site_dirs:\n"
        "    for root, dirs, files in os.walk(sd, followlinks=False):\n"
        "        for nm in dirs + files:\n"
        "            full = os.path.join(root, nm)\n"
        "            if os.path.islink(full):\n"
        "                tgt = os.path.realpath(full)\n"
        "                if os.path.commonpath([venv_real, tgt]) != venv_real:\n"
        "                    bad.append(f'escaping_symlink:{nm}')\n"
        "            if nm.endswith('.pth'):\n"
        "                txt = open(full, 'r', encoding='utf-8', errors='replace').read()\n"
        "                if '__editable__' in txt or any(ln.strip().startswith('/') for ln in txt.splitlines()):\n"
        "                    bad.append(f'editable_pth:{nm}')\n"
        "spec = importlib.util.find_spec(mod_name)\n"
        "mod_file = os.path.realpath(spec.origin) if (spec and spec.origin) else None\n"
        "mod_digests = {}\n"
        "if not mod_file:\n"
        "    bad.append('module_not_found')\n"
        "elif os.path.commonpath([venv_real, mod_file]) != venv_real:\n"
        "    bad.append(f'module_escapes_venv:{mod_file}')\n"
        "else:\n"
        "    pkg_dir = os.path.dirname(mod_file) if os.path.basename(mod_file) == '__init__.py' else None\n"
        "    targets = [mod_file]\n"
        "    if pkg_dir:\n"
        "        targets = sorted(os.path.join(pkg_dir, f) for f in os.listdir(pkg_dir) if f.endswith('.py'))\n"
        "    for t in targets:\n"
        "        rel = os.path.relpath(t, venv_real)\n"
        "        mod_digests[rel] = hashlib.sha256(open(t, 'rb').read()).hexdigest()\n"
        "print(json.dumps({'ok': not bad, 'bad': bad, 'module_file': mod_file, 'meta_sha256': meta_sha, 'module_file_digests': mod_digests, 'distributions': dists}, sort_keys=True))\n"
    )
    code, out, err, timed_out, _ = _run_subprocess(
        [venv_python, "-I", "-c", probe],
        cwd=cwd,
        env=env,
        timeout_sec=timeout_sec,
        journal=journal,
        journal_path=journal_path,
        role="verify_install",
    )
    if timed_out:
        return False, "verify_timeout", {}
    if code != 0:
        return False, f"verify_failed:{err.decode('utf-8', 'replace').strip()[:200]}", {}
    try:
        info = json.loads(out.decode("utf-8"))
    except ValueError:
        return False, "verify_invalid_json", {}
    launcher_sha, _ = fp(launcher_path)
    info["launcher_sha256"] = launcher_sha
    info["launcher_path"] = launcher_path
    if not info.get("ok"):
        return False, ",".join(info.get("bad") or ["verify_failed"]), info
    return True, None, info


def _write_log(evidence_dir, raw_bytes, suffix):
    sanitized = sanitize_bytes(raw_bytes)
    digest = sha256_bytes(sanitized)
    rel = f"evidence/{digest}.{suffix}"
    target = os.path.join(evidence_dir, f"{digest}.{suffix}")
    if not os.path.lexists(target):
        write_exclusive(target, sanitized, mode=0o600)
    return {"path": rel, "sha256": digest, "size": len(sanitized)}


def _compute_verdict(check_receipts, cleanup_status):
    if not check_receipts:
        return "incomplete"
    required = [c for c in check_receipts if c["required"]]
    if any(c["status"] == "failed" for c in required):
        return "failed"
    if cleanup_status == "unresolved":
        return "incomplete"
    if any(c["status"] != "passed" for c in required):
        return "incomplete"
    if any(c["status"] == "not_run" for c in check_receipts):
        return "incomplete"
    return "passed"


def _resolve_expected(expected, last_id):
    out = deepcopy(expected)
    for k, v in list(out.items()):
        if v == "$last_id" and last_id is not None:
            out[k] = last_id
    return out


def _make_check_receipt(
    spec,
    *,
    started_at,
    ended_at,
    exit_code,
    timeout,
    output_capped,
    expected,
    observed,
    effects,
    reported_status,
    status,
    reason,
    stdout_bytes,
    stderr_bytes,
    evidence_dir,
    evidence_by_path,
):
    if len(canon_no_lf([observed, effects])) > OBS_CAP:
        observed = {"_truncated": True}
        if status == "passed":
            status = "blocked"
            reason = "observation_truncated"
    if len(stdout_bytes) + len(stderr_bytes) > CAP:
        keep_err = min(len(stderr_bytes), CAP // 4)
        stderr_bytes = stderr_bytes[:keep_err]
        stdout_bytes = stdout_bytes[: CAP - keep_err]
        output_capped = True

    stdout_file = _write_log(evidence_dir, stdout_bytes, "stdout.log")
    stderr_file = _write_log(evidence_dir, stderr_bytes, "stderr.log")
    evidence_by_path[stdout_file["path"]] = stdout_file
    evidence_by_path[stderr_file["path"]] = stderr_file

    receipt = validate_v2(
        "check-receipt-v2",
        {
            "id": spec.get("id") or spec.get("check_id"),
            "check_spec_sha256": normalized_sha(spec),
            "criterion_ids": list(spec.get("criterion_ids", [])),
            "required": bool(spec.get("required", True)),
            "started_at": started_at,
            "ended_at": ended_at,
            "exit_code": exit_code,
            "timeout": bool(timeout),
            "output_capped": bool(output_capped),
            "expected": expected if isinstance(expected, dict) else {},
            "observed": observed if isinstance(observed, dict) else {},
            "effects": effects,
            "reported_status": reported_status,
            "status": status,
            "reason": reason,
            "stdout": stdout_file,
            "stderr": stderr_file,
        },
    )
    meta = dict(receipt)
    meta["profile_id"] = PROFILE_ID
    meta["evidence_refs"] = [stdout_file["sha256"]]
    return meta


def _blocked_all_checks(checks, reason, started_at, ended_at, evidence_dir, evidence_by_path, stderr_bytes=b""):
    return [
        _make_check_receipt(
            spec,
            started_at=started_at,
            ended_at=ended_at,
            exit_code=None,
            timeout=False,
            output_capped=False,
            expected=spec.get("expected") if isinstance(spec.get("expected"), dict) else {},
            observed={},
            effects=[],
            reported_status="blocked",
            status="blocked",
            reason=reason,
            stdout_bytes=b"",
            stderr_bytes=stderr_bytes or f"{reason}\n".encode("utf-8"),
            evidence_dir=evidence_dir,
            evidence_by_path=evidence_by_path,
        )
        for spec in checks
    ]


def _finalize_cleanup(journal, journal_path, private_root, venv_dir, run_owner_token, teardown_timeout):
    """Terminate owned groups, detect detached survivors, and remove private root only if clean."""
    for entry in journal.get("owned_processes", []):
        if entry.get("state") in ("spawned", "unresolved"):
            pid = entry["pid"]
            pgid = entry["pgid"]
            if _ps_info(pid) is not None and _process_matches_owner(pid, run_owner_token, venv_dir):
                ok = _kill_group_or_pid(pid, pgid, teardown_timeout)
                entry["state"] = "terminated" if ok else "unresolved"
            else:
                entry["state"] = "exited"

    survivors = _scan_owned_processes(run_owner_token, venv_dir)
    recorded_pids = {e["pid"] for e in journal.get("owned_processes", [])}
    for surv in survivors:
        if surv["pid"] not in recorded_pids:
            journal["owned_processes"].append(
                {
                    "pid": surv["pid"],
                    "pgid": surv["pgid"],
                    "start_time": surv["start_time"],
                    "role": "detached_child",
                    "state": "unresolved",
                }
            )
            recorded_pids.add(surv["pid"])
        else:
            for e in journal["owned_processes"]:
                if e["pid"] == surv["pid"]:
                    e["state"] = "unresolved"

    unresolved = []
    if survivors:
        journal["status"] = "unresolved"
        journal["unresolved_reason"] = f"{len(survivors)}_surviving_owned_processes"
        _write_journal(journal_path, journal)
        unresolved.append(
            {
                "kind": "owned_process",
                "count": len(survivors),
                "status": "unresolved",
                "recovery_ref": f"journal:{journal_path}",
            }
        )
        return "unresolved", unresolved

    if private_root and os.path.lexists(private_root):
        try:
            shutil.rmtree(private_root)
        except OSError as exc:
            journal["status"] = "unresolved"
            journal["unresolved_reason"] = f"prefix_removal_failed:{exc}"
            _write_journal(journal_path, journal)
            unresolved.append(
                {
                    "kind": "owned_prefix",
                    "count": 1,
                    "status": "unresolved",
                    "recovery_ref": f"journal:{journal_path}",
                }
            )
            return "unresolved", unresolved

    if private_root and os.path.lexists(private_root):
        journal["status"] = "unresolved"
        journal["unresolved_reason"] = "prefix_still_exists"
        _write_journal(journal_path, journal)
        unresolved.append(
            {
                "kind": "owned_prefix",
                "count": 1,
                "status": "unresolved",
                "recovery_ref": f"journal:{journal_path}",
            }
        )
        return "unresolved", unresolved

    journal["status"] = "clean"
    journal["unresolved_reason"] = None
    _write_journal(journal_path, journal)
    return "clean", []


def reconcile_installed_package(journal_path):
    """Safely terminate only verified owned processes and remove the owned private root."""
    path = str(journal_path)
    raw = read_regular(path, limit=MAX_LOCK_BYTES)
    journal = loads_strict(raw)
    if not isinstance(journal, dict) or journal.get("schema") != JOURNAL_SCHEMA:
        raise QAError("invalid installed-package journal schema", code="invalid_journal")

    run_owner_token = journal.get("run_owner_token")
    private_root = journal.get("private_root")
    venv_dir = journal.get("venv_dir")
    if not all(isinstance(x, str) and x for x in (run_owner_token, private_root, venv_dir)):
        raise QAError("journal missing required ownership fields", code="invalid_journal")
    if not os.path.basename(private_root).startswith(_PRIVATE_ROOT_PREFIX):
        raise QAError("journal private_root does not match owned prefix pattern", code="unsafe_path")
    if os.path.islink(private_root) or os.path.islink(venv_dir):
        raise QAError("journal private_root or venv_dir must not be a symlink", code="unsafe_path")
    real_root = os.path.realpath(private_root)
    real_venv = os.path.realpath(venv_dir)
    if os.path.commonpath([real_root, real_venv]) != real_root:
        raise QAError("journal venv_dir escapes private_root", code="unsafe_path")

    terminated = []
    skipped = []
    remaining = []

    def _try_reap(entry):
        pid = entry.get("pid")
        pgid = entry.get("pgid")
        recorded_start = entry.get("start_time")
        if not is_int(pid) or not is_int(pgid):
            skipped.append(pid)
            return
        live = _ps_info(pid)
        if live is None:
            entry["state"] = "exited"
            skipped.append(pid)
            return
        live_pid, live_pgid, live_start = live
        if (recorded_start and live_start != recorded_start) or live_pgid != pgid:
            # PID reuse guard: never touch a process whose identity drifted.
            entry["state"] = "exited"
            skipped.append(pid)
            return
        if not _process_matches_owner(live_pid, run_owner_token, venv_dir):
            entry["state"] = "exited"
            skipped.append(pid)
            return
        if _kill_group_or_pid(live_pid, live_pgid, timeout_sec=2.0):
            entry["state"] = "terminated"
            terminated.append(live_pid)
        else:
            entry["state"] = "unresolved"
            remaining.append(live_pid)

    for entry in journal.get("owned_processes", []):
        if entry.get("state") in ("spawned", "unresolved"):
            _try_reap(entry)

    for surv in _scan_owned_processes(run_owner_token, venv_dir):
        if surv["pid"] in remaining:
            continue
        if _kill_group_or_pid(surv["pid"], surv["pgid"], timeout_sec=2.0):
            terminated.append(surv["pid"])
            journal["owned_processes"].append({**surv, "role": "reconciled_child", "state": "terminated"})
        else:
            remaining.append(surv["pid"])
            journal["owned_processes"].append({**surv, "role": "reconciled_child", "state": "unresolved"})

    prefix_removed = False
    if not remaining and os.path.lexists(private_root):
        st = os.lstat(private_root)
        if not os.path.isdir(private_root) or os.path.islink(private_root):
            raise QAError("private_root is not a real directory", code="unsafe_path")
        shutil.rmtree(private_root)
        prefix_removed = not os.path.lexists(private_root)
    elif not os.path.lexists(private_root):
        prefix_removed = True

    if remaining or not prefix_removed:
        journal["status"] = "unresolved"
    else:
        journal["status"] = "reconciled"
        journal["unresolved_reason"] = None
    _write_journal(path, journal)

    return {
        "journal_path": path,
        "status": journal["status"],
        "terminated_pids": sorted(set(terminated)),
        "skipped_pids": skipped,
        "remaining_pids": sorted(set(remaining)),
        "prefix_removed": prefix_removed,
    }


def _build_observed_artifact(plan, cfg, staged_wheel_sha, staged_wheel_size, details):
    subject = plan.get("subject") if isinstance(plan.get("subject"), dict) else {}
    artifact = subject.get("artifact") if isinstance(subject.get("artifact"), dict) else {}
    return validate_v2(
        "observed-artifact",
        {
            "kind": artifact.get("kind") or "wheel",
            "os_arch": f"{sys.platform}/{platform.machine()}",
            "algorithm": "sha256",
            "digest_scope": "wheel_archive",
            "observed_artifact_sha256": staged_wheel_sha,
            "reason": None if staged_wheel_sha else "wheel_not_staged",
            "image_details": {
                "dist_name": cfg["dist_name"],
                "version": cfg["version"],
                "wheel_filename": os.path.basename(cfg["wheel_path"]),
                "wheel_size": staged_wheel_size,
                **details,
            },
        },
    )


def _remaining(deadline, cap):
    return min(cap, max(0.05, deadline - time.monotonic()))


def run_installed_package_plan(plan, bundle_dir, captures_dir=None):
    """Execute a v2 plan against a local hash-verified wheel inside a disposable isolated venv."""
    del captures_dir
    cfg = _validate_and_extract_config(plan, bundle_dir)
    checks = plan["checks"]
    timeouts = cfg["timeouts"]

    bundle_path = Path(bundle_dir)
    evidence_dir = bundle_path / "evidence"
    evidence_dir.mkdir(parents=True, exist_ok=True)
    evidence_by_path = {}

    run_t0 = time.monotonic()
    wall_deadline = run_t0 + timeouts["wall"]
    run_started_at = now_iso()

    run_id = uuid.uuid4().hex
    run_owner_token = f"qasensei-{run_id}"
    bundle_parent = os.path.dirname(os.path.abspath(bundle_dir))
    journal_path = cfg["journal_path"] or os.path.join(bundle_parent, f".qasensei-journal-{run_id}.json")
    private_root = tempfile.mkdtemp(prefix=_PRIVATE_ROOT_PREFIX, dir=cfg["private_root_parent"])
    os.chmod(private_root, 0o700)

    staged_dir = os.path.join(private_root, "staged")
    venv_dir = os.path.join(private_root, "venv")
    cwd_dir = os.path.join(private_root, "cwd")
    home_dir = os.path.join(private_root, "home")
    tmp_dir = os.path.join(private_root, "tmp")
    data_dir = os.path.join(private_root, "data")
    for sub in (staged_dir, cwd_dir, home_dir, tmp_dir, data_dir):
        os.mkdir(sub, 0o700)

    journal = {
        "schema": JOURNAL_SCHEMA,
        "run_id": run_id,
        "run_owner_token": run_owner_token,
        "profile_id": PROFILE_ID,
        "private_root": private_root,
        "venv_dir": venv_dir,
        "status": "active",
        "created_at": run_started_at,
        "updated_at": run_started_at,
        "owned_processes": [],
        "unresolved_reason": None,
    }
    _write_journal(journal_path, journal)

    check_receipts = []
    staged_wheel_sha = None
    staged_wheel_size = 0
    image_details = {}
    cleanup_status = "clean"
    unresolved_obligations = []

    try:
        # Stage immutable copies of wheel(s) and lock file and hash the staged bytes actually consumed.
        primary_bytes = read_regular(cfg["wheel_path"], limit=MAX_WHEEL_BYTES)
        staged_wheel_sha = sha256_bytes(primary_bytes)
        staged_wheel_size = len(primary_bytes)
        if staged_wheel_sha != cfg["wheel_sha"] or staged_wheel_size != cfg["wheel_size"]:
            _refuse("wheel changed between validation and staging", reason="wheel_mutated")
        staged_wheel_path = os.path.join(staged_dir, os.path.basename(cfg["wheel_path"]))
        write_exclusive(staged_wheel_path, primary_bytes, mode=0o400)

        for ew_path, ew_sha, ew_size in cfg["extra_wheels"]:
            ew_bytes = read_regular(ew_path, limit=MAX_WHEEL_BYTES)
            if sha256_bytes(ew_bytes) != ew_sha or len(ew_bytes) != ew_size:
                _refuse("extra wheel changed between validation and staging", reason="wheel_mutated")
            write_exclusive(os.path.join(staged_dir, os.path.basename(ew_path)), ew_bytes, mode=0o400)

        staged_lock_path = os.path.join(staged_dir, "requirements.lock")
        write_exclusive(staged_lock_path, cfg["lock_bytes"], mode=0o400)

        env = _sanitized_env(venv_dir, home_dir, tmp_dir, data_dir, run_owner_token)
        install_deadline = min(wall_deadline, time.monotonic() + timeouts["install"])

        # Create clean venv with no system site-packages.
        missing = _detect_prerequisites()
        if missing:
            check_receipts = _blocked_all_checks(
                checks, "missing_installer", run_started_at, now_iso(), str(evidence_dir), evidence_by_path,
                stderr_bytes=f"missing prerequisites: {missing}\n".encode("utf-8"),
            )
        else:
            v_code, _, v_err, v_to, _ = _run_subprocess(
                [sys.executable, "-m", "venv", venv_dir],
                cwd=cwd_dir,
                env=env,
                timeout_sec=_remaining(install_deadline, timeouts["install"]),
                journal=journal,
                journal_path=journal_path,
                role="venv_create",
            )
            venv_python = os.path.join(venv_dir, "bin", "python")
            venv_pip = os.path.join(venv_dir, "bin", "pip")
            if v_to:
                check_receipts = _blocked_all_checks(
                    checks, "timeout", run_started_at, now_iso(), str(evidence_dir), evidence_by_path, v_err
                )
            elif v_code != 0 or not os.path.exists(venv_python) or not os.path.exists(venv_pip):
                check_receipts = _blocked_all_checks(
                    checks, "missing_installer", run_started_at, now_iso(), str(evidence_dir), evidence_by_path, v_err
                )
            else:
                interp_sha, _ = fp(os.path.realpath(venv_python))
                inst_sha, _ = fp(os.path.realpath(venv_pip))
                image_details["interpreter_sha256"] = interp_sha
                image_details["installer_sha256"] = inst_sha

                # Offline hash-verified install from staged immutable wheels only.
                install_cmd = [
                    venv_python,
                    "-I",
                    "-m",
                    "pip",
                    "install",
                    "--no-index",
                    "--find-links",
                    staged_dir,
                    "--no-deps",
                    "--no-cache-dir",
                    "--disable-pip-version-check",
                    "--only-binary",
                    ":all:",
                    "--require-hashes",
                    "-r",
                    staged_lock_path,
                ]
                i_code, i_out, i_err, i_to, _ = _run_subprocess(
                    install_cmd,
                    cwd=cwd_dir,
                    env=env,
                    timeout_sec=_remaining(install_deadline, timeouts["install"]),
                    journal=journal,
                    journal_path=journal_path,
                    role="pip_install",
                )
                if i_to:
                    check_receipts = _blocked_all_checks(
                        checks, "timeout", run_started_at, now_iso(), str(evidence_dir), evidence_by_path, i_err
                    )
                elif i_code != 0:
                    check_receipts = _blocked_all_checks(
                        checks, "install_failed", run_started_at, now_iso(), str(evidence_dir), evidence_by_path, i_out + i_err
                    )
                else:
                    ok, verify_err, verify_info = _verify_installed_venv(
                        venv_dir,
                        venv_python,
                        cfg,
                        env,
                        cwd_dir,
                        _remaining(install_deadline, timeouts["boot"]),
                        journal,
                        journal_path,
                    )
                    if verify_info:
                        for k in ("launcher_sha256", "meta_sha256", "module_file_digests"):
                            if verify_info.get(k) is not None:
                                target_k = "dist_metadata_sha256" if k == "meta_sha256" else k
                                image_details[target_k] = verify_info[k]
                    if not ok:
                        status_reason = verify_err or "post_install_verification_failed"
                        check_receipts = [
                            _make_check_receipt(
                                spec,
                                started_at=run_started_at,
                                ended_at=now_iso(),
                                exit_code=1,
                                timeout=status_reason == "verify_timeout",
                                output_capped=False,
                                expected=spec.get("expected") if isinstance(spec.get("expected"), dict) else {},
                                observed={},
                                effects=[],
                                reported_status="failed",
                                status="failed",
                                reason=status_reason,
                                stdout_bytes=b"",
                                stderr_bytes=f"{status_reason}\n".encode("utf-8"),
                                evidence_dir=str(evidence_dir),
                                evidence_by_path=evidence_by_path,
                            )
                            for spec in checks
                        ]
                    else:
                        launcher_path = verify_info["launcher_path"]
                        last_id = None
                        for spec, actions in zip(checks, cfg["check_actions"]):
                            c_started = now_iso()
                            expected_raw = spec.get("expected") if isinstance(spec.get("expected"), dict) else {}
                            expected = deepcopy(_resolve_expected(expected_raw, last_id))
                            observations = {}
                            seed_id = None
                            collect_reads = any("observe_as" in action for action in actions)
                            if collect_reads:
                                last_id = None  # Never borrow a row from an earlier check.
                            combined_out = bytearray()
                            combined_err = bytearray()
                            exit_code = 0
                            timed_out = False
                            output_capped = False
                            observed = {}
                            reported_status = "passed"
                            status = "passed"
                            reason = None

                            for act in actions:
                                if time.monotonic() >= wall_deadline:
                                    timed_out = True
                                    exit_code = None
                                    reported_status = None
                                    status = "blocked"
                                    reason = "timeout"
                                    break
                                op = act["op"]
                                if op == "show":
                                    nid = last_id if act["note_id"] == "$last_id" else act["note_id"]
                                    if "observe_as" in act and act["note_id"] == "$seed_id":
                                        nid = seed_id
                                    if not isinstance(nid, str) or not nid:
                                        status = "blocked"
                                        reported_status = "blocked"
                                        exit_code = None
                                        reason = "missing_note_id"
                                        break
                                    args = ["show", nid, "--json"]
                                else:
                                    args = list(act["args"])

                                phase_cap = timeouts["boot"] if act["phase"] == "boot" else timeouts["op"]
                                cmd = [venv_python, "-I", launcher_path, *args]
                                code, out, err, to, capped = _run_subprocess(
                                    cmd,
                                    cwd=cwd_dir,
                                    env=env,
                                    timeout_sec=_remaining(wall_deadline, phase_cap),
                                    journal=journal,
                                    journal_path=journal_path,
                                    role=f"check:{spec.get('id')}:{op}",
                                )
                                combined_out.extend(out)
                                combined_err.extend(err)
                                output_capped = output_capped or capped
                                if to:
                                    timed_out = True
                                    exit_code = None
                                    reported_status = None
                                    status = "blocked"
                                    reason = "timeout"
                                    break
                                if capped:
                                    exit_code = code
                                    reported_status = None
                                    status = "blocked"
                                    reason = "output_capped"
                                    break
                                exit_code = code
                                if code != 0:
                                    reported_status = "failed"
                                    status = "failed"
                                    reason = "nonzero_exit"
                                    break
                                if act["parse_json"]:
                                    try:
                                        parsed = loads_strict(out.decode("utf-8").strip())
                                    except (UnicodeDecodeError, QAError):
                                        reported_status = "passed"
                                        status = "failed"
                                        reason = "invalid_json_output"
                                        break
                                    if not isinstance(parsed, dict):
                                        reported_status = "passed"
                                        status = "failed"
                                        reason = "invalid_json_output"
                                        break
                                    observed = parsed
                                    if "observe_as" in act:
                                        key = act["observe_as"]
                                        observations[key] = parsed
                                        expected["observations"][key]["id"] = nid
                                    elif op == "add" and collect_reads:
                                        row_id = parsed.get("id")
                                        if not isinstance(row_id, str) or not row_id:
                                            status, reason = "failed", "missing_note_id"
                                            break
                                        if act.get("capture_seed"):
                                            seed_id = row_id
                                        else:
                                            last_id = row_id
                                    elif op == "add" and isinstance(parsed.get("id"), str):
                                        last_id = parsed["id"]
                                        expected = _resolve_expected(expected_raw, last_id)
                                else:
                                    observed = {"stdout": out.decode("utf-8", "replace").strip()}

                            if collect_reads:
                                observed = {"observations": observations}
                                if status == "passed" and seed_id is not None and seed_id == last_id:
                                    status, reason = "failed", "reused_note_id"
                            if status == "passed":
                                from . import validate_required_observations

                                obs_ok, obs_status, obs_reason = validate_required_observations(spec, expected, observed)
                                if not obs_ok:
                                    reported_status = "passed" if obs_status == "failed" else reported_status
                                    status = obs_status
                                    exit_code = 0 if obs_status == "failed" else exit_code
                                    reason = obs_reason

                            check_receipts.append(
                                _make_check_receipt(
                                    spec,
                                    started_at=c_started,
                                    ended_at=now_iso(),
                                    exit_code=exit_code,
                                    timeout=timed_out,
                                    output_capped=output_capped,
                                    expected=expected,
                                    observed=observed,
                                    effects=[],
                                    reported_status=reported_status,
                                    status=status,
                                    reason=reason,
                                    stdout_bytes=bytes(combined_out),
                                    stderr_bytes=bytes(combined_err),
                                    evidence_dir=str(evidence_dir),
                                    evidence_by_path=evidence_by_path,
                                )
                            )
    finally:
        try:
            cleanup_status, unresolved_obligations = _finalize_cleanup(
                journal,
                journal_path,
                private_root,
                venv_dir,
                run_owner_token,
                timeouts["teardown"],
            )
        except Exception:
            cleanup_status = "unresolved"
            unresolved_obligations = [
                {
                    "kind": "owned_prefix",
                    "count": 1,
                    "status": "unresolved",
                    "recovery_ref": f"journal:{journal_path}",
                }
            ]
            if sys.exc_info()[0] is None:
                raise

    if unresolved_obligations and check_receipts:
        last_check = check_receipts[-1]
        effects = list(last_check["effects"]) + deepcopy(unresolved_obligations)
        last_check["effects"] = effects

    run_ended_at = now_iso()
    run_elapsed = max(0.0, time.monotonic() - run_t0)
    counts = validate_v2("counts", counts_of(check_receipts))
    observed_artifact = _build_observed_artifact(plan, cfg, staged_wheel_sha, staged_wheel_size, image_details)
    execution_status = "not_run" if all(c["status"] == "not_run" for c in check_receipts) else "completed"
    verdict = _compute_verdict(check_receipts, cleanup_status)

    return {
        "checks": check_receipts,
        "observed_artifact": observed_artifact,
        "cleanup_status": cleanup_status,
        "unresolved_obligations": unresolved_obligations,
        "captures": [],
        "counts": counts,
        "verdict": verdict,
        "execution_status": execution_status,
        "runner_sha256": _runner_sha256(),
        "started_at": run_started_at,
        "ended_at": run_ended_at,
        "elapsed_seconds": run_elapsed,
        "candidate_unchanged": True,
        "evidence_files": [evidence_by_path[p] for p in sorted(evidence_by_path)],
    }


__all__ = [
    "JOURNAL_SCHEMA",
    "PROFILE_DESCRIPTOR",
    "PROFILE_ID",
    "PROFILE_SCHEMA_DEF",
    "PROFILE_VERSION",
    "build_profile_descriptor",
    "reconcile_installed_package",
    "run_installed_package_plan",
]
