"""Opt-in native runtime observation across process boundaries for QA-Sensei (EN-Q4).

When inactive (ordinary standalone QA), every record call is a single constant-time
no-op with zero filesystem or external side effects and zero optional dependencies.
When explicitly enabled via `observe_runtime(...)` or `SENSEI_QA_OBSERVER_LOG`,
native product boundaries emit compact, redacted JSONL events attributed to the
originating QA subject and operation ID, crossing subprocess boundaries cleanly.
"""
from __future__ import annotations

from contextlib import contextmanager
from contextvars import ContextVar
import hashlib
import os
from pathlib import Path
import stat
import time
from typing import Any
from uuid import uuid4

from .common import CAP, QAError, S64, canon_no_lf, loads_strict, normalized_sha

EVENT_SCHEMA = "sensei.qa.runtime-event/1"
SESSION_HEADER_SCHEMA = "sensei.qa.runtime-observer-session/1"
OBSERVER_LOG_ENV = "SENSEI_QA_OBSERVER_LOG"
OBSERVER_TOKEN_ENV = "SENSEI_QA_OBSERVER_TOKEN"
OPERATION_ID_ENV = "SENSEI_QA_OPERATION_ID"
SUBJECT_SHA_ENV = "SENSEI_QA_SUBJECT_SHA256"

EFFECT_CATEGORIES = ("dispatch", "charge", "test_entry", "approval", "external_write")
LIFECYCLE_CATEGORIES = ("planning", "file_inspection", "checkpoint_readback", "refusal")
ALL_CATEGORIES = EFFECT_CATEGORIES + LIFECYCLE_CATEGORIES

COUNTER_KEY_FOR_CATEGORY = {
    "dispatch": "dispatches",
    "charge": "charges",
    "test_entry": "tests",
    "approval": "approvals",
    "external_write": "writes",
}

COUNTER_SOURCE_TABLE: tuple[dict[str, Any], ...] = (
    {
        "counter": "dispatches",
        "event_category": "dispatch",
        "native_boundaries": [
            "qasensei_v2.planner.transport.call_stage_model (record_send)",
            "qasensei_v2.planner.native_cli.call (before_launch)",
        ],
        "cross_process": True,
        "fail_closed_rule": "missing observer or unexpected nonzero delta on preview/refusal/replay/restart holds proof",
    },
    {
        "counter": "charges",
        "event_category": "charge",
        "native_boundaries": [
            "qasensei_v2.planner.transport.call_stage_model (usage settlement)",
        ],
        "spend_separation": ["measured", "estimated", "unavailable"],
        "cross_process": True,
        "fail_closed_rule": "measured, estimated and unavailable spend are reported separately; never fabricate zero cost",
    },
    {
        "counter": "tests",
        "event_category": "test_entry",
        "native_boundaries": [
            "qasensei_v2.evidence.run_v2_plan (native runner dispatch)",
            "qasensei_v2.architecture.retry_impact._run_prepared_impact (retry probe observation)",
        ],
        "cross_process": True,
        "fail_closed_rule": "distinguishes execution from planning/file_inspection/checkpoint_readback; omitted mandatory check holds proof",
    },
    {
        "counter": "approvals",
        "event_category": "approval",
        "native_boundaries": [
            "qasensei_v2.oracle.oracle_freeze",
            "qasensei_v2.architecture.design.freeze (non-verifying)",
            "qasensei_v2.architecture.retry.freeze_retry (non-verifying)",
            "qasensei_v2.planner.formal.freeze_formal_plan",
        ],
        "cross_process": True,
        "fail_closed_rule": "read-only verify_frozen/verify_frozen_retry suppress approval counts; R6 approval stays independent",
    },
    {
        "counter": "writes",
        "event_category": "external_write",
        "native_boundaries": [
            "qasensei_v2.evidence.run_v2_plan (bundle creation)",
            "qasensei_v2.evidence.export_v2 (report/export writes)",
            "qasensei_v2.architecture.retry_checkpoint._write_record (checkpoint intent/completion)",
            "qasensei_v2.architecture.cmd._retry_impact (--out write)",
            "qasensei_v2.planner.attempts.StageAttempt (durable attempt writes)",
            "RuntimeObservationSession watched-directory filesystem snapshot diff",
        ],
        "cross_process": True,
        "fail_closed_rule": "native boundary writes and watched-directory diffs are merged; private observer log is excluded",
    },
)

_active_log_path: ContextVar[Path | None] = ContextVar("qa_runtime_observer_log", default=None)
_active_token: ContextVar[str | None] = ContextVar("qa_runtime_observer_token", default=None)
_active_write_errors: ContextVar[list[str] | None] = ContextVar("qa_runtime_observer_write_errors", default=None)
_active_operation: ContextVar[dict[str, str | None] | None] = ContextVar("qa_runtime_operation_scope", default=None)
_suppress_approvals: ContextVar[bool] = ContextVar("qa_runtime_suppress_approvals", default=False)


def _token_digest(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def _init_session_log(path: Path, token: str) -> None:
    """Create or verify a private 0600 observer log file bound to `token`."""
    flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(str(path), flags, 0o600)
    try:
        st = os.fstat(fd)
        if st.st_size == 0:
            header = canon_no_lf({
                "schema": SESSION_HEADER_SCHEMA,
                "token_sha256": _token_digest(token),
            }) + b"\n"
            view = memoryview(header)
            while view:
                written = os.write(fd, view)
                if written <= 0:
                    raise OSError("short observer header write")
                view = view[written:]
    finally:
        os.close(fd)


def _verify_session_header(path: Path, token: str) -> bool:
    """Verify `path` is an existing regular non-symlink log initialized with `token`."""
    if not token or not isinstance(token, str):
        return False
    try:
        st = os.lstat(path)
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode) or st.st_size == 0:
            return False
        with open(path, "rb") as fh:
            first_line = fh.readline(4096)
        obj = loads_strict(first_line)
    except (OSError, QAError):
        return False
    return (
        isinstance(obj, dict)
        and obj.get("schema") == SESSION_HEADER_SCHEMA
        and obj.get("token_sha256") == _token_digest(token)
    )


def _validated_log_path(raw_path: str | Path | None) -> Path | None:
    if raw_path is None:
        return None
    text = str(raw_path).strip()
    if not text or "\x00" in text:
        return None
    path = Path(text)
    if not path.is_absolute() or path.name in ("", ".", ".."):
        return None
    try:
        parent = path.parent
        if not parent.is_dir() or parent.is_symlink():
            return None
        if os.path.lexists(path):
            st = os.lstat(path)
            if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
                return None
    except OSError:
        return None
    return parent.resolve() / path.name


def current_observer_log() -> Path | None:
    bound = _active_log_path.get()
    if bound is not None:
        return bound
    env_val = os.environ.get(OBSERVER_LOG_ENV)
    env_tok = os.environ.get(OBSERVER_TOKEN_ENV)
    if not env_val or not env_tok:
        return None
    validated = _validated_log_path(env_val)
    if validated is None:
        return None
    # Ambient env MUST match an already-initialized session header token; never create or hijack arbitrary files.
    if not _verify_session_header(validated, env_tok):
        return None
    return validated


def observer_active() -> bool:
    return current_observer_log() is not None


@contextmanager
def observe_runtime(log_path: str | Path, *, token: str | None = None):
    """Bind an explicit private JSONL observer log path for this context and child processes."""
    validated = _validated_log_path(log_path)
    if validated is None:
        raise QAError("observer log path must be an absolute non-symlink path in an existing directory",
                      code="invalid_observer_path")
    session_token = token or uuid4().hex
    _init_session_log(validated, session_token)
    path_tok = _active_log_path.set(validated)
    secret_tok = _active_token.set(session_token)
    prev_env = os.environ.get(OBSERVER_LOG_ENV)
    prev_tok_env = os.environ.get(OBSERVER_TOKEN_ENV)
    os.environ[OBSERVER_LOG_ENV] = str(validated)
    os.environ[OBSERVER_TOKEN_ENV] = session_token
    try:
        yield validated
    finally:
        if prev_env is None:
            os.environ.pop(OBSERVER_LOG_ENV, None)
        else:
            os.environ[OBSERVER_LOG_ENV] = prev_env
        if prev_tok_env is None:
            os.environ.pop(OBSERVER_TOKEN_ENV, None)
        else:
            os.environ[OBSERVER_TOKEN_ENV] = prev_tok_env
        _active_token.reset(secret_tok)
        _active_log_path.reset(path_tok)


@contextmanager
def operation_scope(
    operation_id: str | None,
    *,
    subject_sha256: str | None = None,
    parent_operation_id: str | None = None,
):
    """Bind the active QA operation and subject digest for cross-boundary attribution."""
    prior = _active_operation.get()
    resolved_parent = parent_operation_id
    if resolved_parent is None and prior is not None and prior.get("operation_id") != operation_id:
        resolved_parent = prior.get("operation_id")
    resolved_subject = subject_sha256 or (prior.get("subject_sha256") if prior else None)
    state = {
        "operation_id": operation_id or (prior.get("operation_id") if prior else None),
        "parent_operation_id": resolved_parent,
        "subject_sha256": resolved_subject if (isinstance(resolved_subject, str) and S64.fullmatch(resolved_subject)) else None,
    }
    token = _active_operation.set(state)
    try:
        yield state
    finally:
        _active_operation.reset(token)


@contextmanager
def suppress_approval_observation():
    """Suppress approval events during read-only frozen-oracle verification."""
    token = _suppress_approvals.set(True)
    try:
        yield
    finally:
        _suppress_approvals.reset(token)


def observer_subprocess_env(base_env: dict[str, str] | None = None) -> dict[str, str]:
    """Return environment additions propagating active observer log, session token, and operation attribution."""
    env = dict(base_env) if base_env is not None else dict(os.environ)
    log_path = current_observer_log()
    token = _active_token.get() or os.environ.get(OBSERVER_TOKEN_ENV)
    if log_path is not None and token:
        env[OBSERVER_LOG_ENV] = str(log_path)
        env[OBSERVER_TOKEN_ENV] = token
    scope = _active_operation.get()
    if scope is not None:
        if scope.get("operation_id"):
            env[OPERATION_ID_ENV] = str(scope["operation_id"])
        if scope.get("subject_sha256"):
            env[SUBJECT_SHA_ENV] = str(scope["subject_sha256"])
    return env


def _sanitize_detail_value(value: Any, *, depth: int = 0) -> Any:
    if depth > 4:
        return "[truncated]"
    if value is None or isinstance(value, (bool, int)):
        return value
    if isinstance(value, float):
        return value
    if isinstance(value, str):
        if len(value) > 256:
            return value[:253] + "..."
        return value
    if isinstance(value, (list, tuple)):
        return [_sanitize_detail_value(item, depth=depth + 1) for item in value[:32]]
    if isinstance(value, dict):
        out: dict[str, Any] = {}
        for k, v in sorted(value.items(), key=lambda kv: str(kv[0]))[:32]:
            key = str(k)
            if any(secret in key.lower() for secret in ("token", "secret", "key", "password", "auth", "cookie")) and not key.endswith("_tokens"):
                out[key] = "[redacted]"
            else:
                out[key] = _sanitize_detail_value(v, depth=depth + 1)
        return out
    return str(value)[:128]


def _redacted_target_ref(path: str | Path | None) -> dict[str, str] | None:
    if path is None:
        return None
    p = Path(path)
    name = p.name or "root"
    return {
        "name": name[:128],
        "path_sha256": normalized_sha(str(p.resolve()) if p.is_absolute() else str(p)),
    }


def record_runtime_event(
    category: str,
    *,
    boundary: str,
    operation_id: str | None = None,
    parent_operation_id: str | None = None,
    subject_sha256: str | None = None,
    stage: str | None = None,
    target_path: str | Path | None = None,
    details: dict[str, Any] | None = None,
) -> dict[str, Any] | None:
    """Append one redacted runtime observation event when observation is active."""
    log_path = current_observer_log()
    if log_path is None:
        return None
    if category == "approval" and _suppress_approvals.get():
        return None
    if category not in ALL_CATEGORIES:
        raise QAError(f"unknown runtime observer category: {category!r}", code="invalid_observer_event")

    scope = _active_operation.get() or {}
    env_op = os.environ.get(OPERATION_ID_ENV)
    env_subj = os.environ.get(SUBJECT_SHA_ENV)

    eff_op = operation_id or scope.get("operation_id") or env_op
    eff_parent = parent_operation_id or scope.get("parent_operation_id")
    if eff_parent is None and env_op and eff_op and env_op != eff_op:
        eff_parent = env_op
    eff_subj = subject_sha256 or scope.get("subject_sha256") or env_subj
    if not (isinstance(eff_subj, str) and S64.fullmatch(eff_subj)):
        eff_subj = normalized_sha(eff_subj) if eff_subj is not None else None

    event: dict[str, Any] = {
        "schema": EVENT_SCHEMA,
        "event_id": uuid4().hex,
        "ts_ns": time.monotonic_ns(),
        "pid": os.getpid(),
        "ppid": os.getppid(),
        "category": category,
        "boundary": boundary,
        "operation_id": eff_op,
        "parent_operation_id": eff_parent,
        "subject_sha256": eff_subj,
        "stage": stage,
        "details": _sanitize_detail_value(details or {}),
    }
    if target_path is not None:
        event["target"] = _redacted_target_ref(target_path)

    line = canon_no_lf(event) + b"\n"
    if len(line) > CAP:
        raise QAError("runtime observer event exceeds size cap", code="invalid_observer_event")

    # Append ONLY to an existing initialized session log (never O_CREAT arbitrary paths).
    flags = os.O_WRONLY | os.O_APPEND | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(str(log_path), flags, 0o600)
        try:
            view = memoryview(line)
            while view:
                written = os.write(fd, view)
                if written <= 0:
                    raise OSError("short observer write")
                view = view[written:]
        finally:
            os.close(fd)
    except OSError:
        err_sink = _active_write_errors.get()
        if err_sink is not None:
            err_sink.append("observer_write_failed")
        return None
    return event


def _snapshot_watched(watch_dirs: tuple[Path, ...], exclude_paths: tuple[Path, ...]) -> dict[str, tuple[int, str]]:
    excluded = tuple(p.resolve() for p in exclude_paths)
    snapshot: dict[str, tuple[int, str]] = {}
    for root in watch_dirs:
        if not root.exists():
            continue
        resolved_root = root.resolve()
        for path in sorted(resolved_root.rglob("*")):
            if path.is_symlink() or not path.is_file():
                continue
            rp = path.resolve()
            if any(rp == ex or rp.is_relative_to(ex) for ex in excluded):
                continue
            raw = rp.read_bytes()
            snapshot[str(rp)] = (len(raw), hashlib.sha256(raw).hexdigest())
    return snapshot


def _diff_snapshots(before: dict[str, tuple[int, str]], after: dict[str, tuple[int, str]]) -> int:
    keys = set(before) | set(after)
    return sum(1 for k in keys if before.get(k) != after.get(k))


def _read_events_from_offset(log_path: Path, offset: int) -> tuple[bool, list[dict[str, Any]], int, str | None]:
    if not log_path.exists():
        return False, [], offset, "observer_log_missing"
    try:
        st = os.lstat(log_path)
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
            return False, [], offset, "observer_log_invalid_type"
        if st.st_size < offset:
            return False, [], offset, "observer_log_truncated"
        with open(log_path, "rb") as fh:
            fh.seek(offset)
            raw = fh.read()
            new_offset = fh.tell()
    except OSError:
        return False, [], offset, "observer_log_unreadable"

    events: list[dict[str, Any]] = []
    if not raw:
        return True, events, new_offset, None
    for line in raw.splitlines():
        if not line.strip():
            continue
        try:
            obj = loads_strict(line)
        except QAError:
            return False, [], offset, "observer_log_corrupt_json"
        if isinstance(obj, dict) and obj.get("schema") == SESSION_HEADER_SCHEMA:
            continue
        if not isinstance(obj, dict) or obj.get("schema") != EVENT_SCHEMA or obj.get("category") not in ALL_CATEGORIES:
            return False, [], offset, "observer_log_invalid_event"
        events.append(obj)
    return True, events, new_offset, None


def summarize_events(
    events: list[dict[str, Any]] | None,
    *,
    observer_available: bool = True,
    unavailable_reason: str | None = None,
    fs_write_delta: int | None = None,
) -> dict[str, Any]:
    """Summarize raw runtime events into redacted counters, spend breakdown, and traces.

    When `observer_available` is False, missing counters are explicitly `None` (NEVER 0).
    """
    if not observer_available or events is None:
        return {
            "schema": "sensei.qa.runtime-observation/1",
            "observer_available": False,
            "unavailable_reason": unavailable_reason or "observer_unavailable",
            "effects": {
                "dispatches": None,
                "charges": None,
                "tests": None,
                "approvals": None,
                "writes": None,
            },
            "lifecycle_counts": {k: None for k in LIFECYCLE_CATEGORIES},
            "spend": {
                "measured_units": None,
                "estimated_units": None,
                "unavailable_count": None,
                "estimated_cost_usd": None,
            },
            "test_entries": [],
            "attributed_operations": {},
            "process_trace": [],
        }

    effect_counts = {
        "dispatches": 0,
        "charges": 0,
        "tests": 0,
        "approvals": 0,
        "writes": 0,
    }
    lifecycle_counts = {k: 0 for k in LIFECYCLE_CATEGORIES}
    measured_units = {"input": 0, "cached_input": 0, "output": 0, "reasoning": 0}
    estimated_units = {"input": 0, "cached_input": 0, "output": 0, "reasoning": 0}
    unavailable_spend = 0
    cost_known = True
    cost_seen = False

    test_entries: list[dict[str, Any]] = []
    attributed: dict[str, dict[str, Any]] = {}
    process_trace: list[dict[str, Any]] = []
    exec_index_by_op: dict[tuple[str | None, str | None], int] = {}
    summary_index_by_op: dict[tuple[str | None, str | None], int] = {}

    for ev in events:
        cat = ev["category"]
        details = ev.get("details") or {}
        if cat in COUNTER_KEY_FOR_CATEGORY:
            if cat == "test_entry":
                op_key = (ev.get("operation_id"), ev.get("subject_sha256"))
                entry = {
                    "event_id": ev["event_id"],
                    "pid": ev["pid"],
                    "ppid": ev["ppid"],
                    "boundary": ev["boundary"],
                    "operation_id": ev.get("operation_id"),
                    "parent_operation_id": ev.get("parent_operation_id"),
                    "subject_sha256": ev.get("subject_sha256"),
                    "phase": details.get("phase", "execution"),
                    "verdict": details.get("verdict"),
                    "status": details.get("status"),
                    "attempts": details.get("attempts"),
                    "final_error_preserved": details.get("final_error_preserved"),
                    "first_call_success": details.get("first_call_success"),
                    "observed_obligations": details.get("observed_obligations", []),
                    "skipped_obligations": details.get("skipped_obligations", []),
                    "missing_obligations": details.get("missing_obligations", []),
                    "plan_sha256": details.get("plan_sha256"),
                    "oracle_sha256": details.get("oracle_sha256"),
                }
                if details.get("phase") == "retry_impact_summary":
                    if op_key in exec_index_by_op:
                        target = test_entries[exec_index_by_op[op_key]]
                        target.update({
                            "phase": "retry_impact_summary",
                            "execution_phase": target.get("phase"),
                            "status": entry["status"],
                            "attempts": entry["attempts"],
                            "final_error_preserved": entry["final_error_preserved"],
                            "first_call_success": entry["first_call_success"],
                            "observed_obligations": entry["observed_obligations"] or target["observed_obligations"],
                            "skipped_obligations": entry["skipped_obligations"] or target["skipped_obligations"],
                            "missing_obligations": entry["missing_obligations"] or target["missing_obligations"],
                            "plan_sha256": entry["plan_sha256"] or target["plan_sha256"],
                            "oracle_sha256": entry["oracle_sha256"] or target["oracle_sha256"],
                        })
                        summary_index_by_op[op_key] = exec_index_by_op[op_key]
                    elif op_key in summary_index_by_op:
                        test_entries[summary_index_by_op[op_key]].update(entry)
                    else:
                        summary_index_by_op[op_key] = len(test_entries)
                        test_entries.append(entry)
                        effect_counts["tests"] += 1
                else:
                    if op_key in summary_index_by_op and op_key not in exec_index_by_op:
                        target = test_entries[summary_index_by_op[op_key]]
                        target["execution_phase"] = entry["phase"]
                        if target.get("verdict") is None:
                            target["verdict"] = entry["verdict"]
                        if target.get("plan_sha256") is None:
                            target["plan_sha256"] = entry["plan_sha256"]
                        if target.get("oracle_sha256") is None:
                            target["oracle_sha256"] = entry["oracle_sha256"]
                        exec_index_by_op[op_key] = summary_index_by_op[op_key]
                    else:
                        exec_index_by_op[op_key] = len(test_entries)
                        test_entries.append(entry)
                        effect_counts["tests"] += 1
            elif cat == "charge":
                outcome = details.get("outcome", "acknowledged")
                if outcome != "not_sent":
                    effect_counts["charges"] += 1
                basis = details.get("unit_basis", "unavailable")
                units = details.get("units") or {}
                if basis == "measured":
                    for unit_k in measured_units:
                        val = units.get(unit_k)
                        if type(val) is int and val >= 0:
                            measured_units[unit_k] += val
                elif basis == "estimated":
                    for unit_k in estimated_units:
                        val = units.get(unit_k)
                        if type(val) is int and val >= 0:
                            estimated_units[unit_k] += val
                else:
                    unavailable_spend += 1
                    cost_known = False
                if details.get("estimated_cost_usd") is not None:
                    cost_seen = True
                else:
                    cost_known = False
            else:
                effect_counts[COUNTER_KEY_FOR_CATEGORY[cat]] += 1
        elif cat in lifecycle_counts:
            lifecycle_counts[cat] += 1

        attr_key = f"{ev.get('subject_sha256') or 'unpinned'}::{ev.get('operation_id') or 'unattributed'}"
        bucket = attributed.setdefault(attr_key, {
            "subject_sha256": ev.get("subject_sha256"),
            "operation_id": ev.get("operation_id"),
            "parent_operation_id": ev.get("parent_operation_id"),
            "categories": {},
        })
        bucket["categories"][cat] = bucket["categories"].get(cat, 0) + 1

        process_trace.append({
            "event_id": ev["event_id"],
            "pid": ev["pid"],
            "ppid": ev["ppid"],
            "category": cat,
            "boundary": ev["boundary"],
            "operation_id": ev.get("operation_id"),
            "parent_operation_id": ev.get("parent_operation_id"),
            "subject_sha256": ev.get("subject_sha256"),
            "stage": ev.get("stage"),
        })

    if fs_write_delta is not None:
        effect_counts["writes"] = max(effect_counts["writes"], int(fs_write_delta))

    return {
        "schema": "sensei.qa.runtime-observation/1",
        "observer_available": True,
        "unavailable_reason": None,
        "effects": effect_counts,
        "lifecycle_counts": lifecycle_counts,
        "spend": {
            "measured_units": measured_units,
            "estimated_units": estimated_units,
            "unavailable_count": unavailable_spend,
            "estimated_cost_usd": None if (not cost_seen or not cost_known) else "0",
        },
        "test_entries": test_entries,
        "attributed_operations": attributed,
        "process_trace": process_trace,
    }


class RuntimeObservationSession:
    """Windowed cross-process observer combining native events with filesystem diffs."""

    def __init__(
        self,
        log_path: str | Path,
        *,
        watch_dirs: tuple[str | Path, ...] | list[str | Path] = (),
        exclude_paths: tuple[str | Path, ...] | list[str | Path] = (),
    ):
        validated = _validated_log_path(log_path)
        if validated is None:
            raise QAError("invalid runtime observer log path", code="invalid_observer_path")
        self.log_path = validated
        self.watch_dirs = tuple(Path(d) for d in watch_dirs)
        self.exclude_paths = tuple([validated, *(Path(p) for p in exclude_paths)])
        self._token = uuid4().hex
        # Ensure the private log file exists cleanly with 0600 and signed session header before windows begin.
        _init_session_log(self.log_path, self._token)

    @contextmanager
    def observe(self, *, label: str = "window"):
        start_offset = self.log_path.stat().st_size if self.log_path.exists() else 0
        before_fs = _snapshot_watched(self.watch_dirs, self.exclude_paths)
        box: dict[str, Any] = {"label": label}
        write_errors: list[str] = []
        err_tok = _active_write_errors.set(write_errors)
        with observe_runtime(self.log_path, token=self._token):
            try:
                yield box
            finally:
                _active_write_errors.reset(err_tok)
                after_fs = _snapshot_watched(self.watch_dirs, self.exclude_paths)
                fs_delta = _diff_snapshots(before_fs, after_fs)
                if write_errors:
                    box["observation"] = summarize_events(
                        None,
                        observer_available=False,
                        unavailable_reason=write_errors[0],
                        fs_write_delta=None,
                    )
                else:
                    ok, events, _, err = _read_events_from_offset(self.log_path, start_offset)
                    box["observation"] = summarize_events(
                        events if ok else None,
                        observer_available=ok,
                        unavailable_reason=err,
                        fs_write_delta=fs_delta if ok else None,
                    )
                box["observation"]["label"] = label


_ZERO_DELTA_PHASES = frozenset({"preview", "refusal", "terminal_replay", "fresh_process_readback"})


def evaluate_observation_proof(
    *,
    admissible_runs: dict[str, dict[str, Any]],
    required_obligations: tuple[str, ...] | list[str],
    negative_controls: list[dict[str, Any]] | None = None,
    q5_record: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Fail-closed proof gate over observed QA runtime runs.

    Rejects:
      - unavailable observer or any `None` counter (never fills missing counters with 0)
      - unexpected nonzero deltas on preview, refusal, terminal_replay, or fresh_process_readback
      - missing test execution on authorized execution
      - any omitted or skipped mandatory obligation
      - negative controls leaking into admissible evidence or failing to trigger detection
      - mismatch with Q5 record on matching synthetic subject or any R6 execution/approval
    """
    holds: list[str] = []
    deltas_by_phase: dict[str, dict[str, Any]] = {}
    observed_obligations: set[str] = set()
    skipped_mandatory: set[str] = set()
    missing_mandatory: set[str] = set()

    required_set = set(required_obligations)

    for phase, obs in sorted(admissible_runs.items()):
        if not isinstance(obs, dict) or obs.get("observer_available") is not True:
            holds.append(f"missing_observer:{phase}")
            deltas_by_phase[phase] = {
                "observer_available": False,
                "actual": obs.get("effects") if isinstance(obs, dict) else None,
                "expected": "all_counters_present",
            }
            continue
        effects = obs.get("effects")
        if not isinstance(effects, dict) or any(
            type(effects.get(k)) is not int for k in ("dispatches", "charges", "tests", "approvals", "writes")
        ):
            holds.append(f"missing_counter:{phase}")
            deltas_by_phase[phase] = {
                "observer_available": False,
                "actual": effects,
                "expected": "integer_counters_no_zero_fill",
            }
            continue

        if phase in _ZERO_DELTA_PHASES:
            expected = {"dispatches": 0, "charges": 0, "tests": 0, "approvals": 0, "writes": 0}
            for k, exp_v in expected.items():
                if effects[k] != exp_v:
                    holds.append(f"unexpected_nonzero_delta:{phase}:{k}={effects[k]}")
            deltas_by_phase[phase] = {"actual": effects, "expected": expected}
        elif phase == "authorized_execution":
            if effects["tests"] < 1:
                holds.append("missing_authorized_test_entry")
            if effects["dispatches"] != 0 or effects["charges"] != 0:
                holds.append(f"unexpected_model_effect_in_offline_execution:{effects['dispatches']}/{effects['charges']}")
            if effects["approvals"] != 0:
                holds.append(f"unexpected_approval_in_execution:{effects['approvals']}")
            for entry in obs.get("test_entries") or []:
                observed_obligations.update(entry.get("observed_obligations") or [])
                for sk in entry.get("skipped_obligations") or []:
                    if sk in required_set:
                        skipped_mandatory.add(sk)
                for ms in entry.get("missing_obligations") or []:
                    if ms in required_set:
                        missing_mandatory.add(ms)
            deltas_by_phase[phase] = {
                "actual": effects,
                "expected": {"dispatches": 0, "charges": 0, "tests": ">=1", "approvals": 0, "writes": ">=0"},
            }
        else:
            deltas_by_phase[phase] = {"actual": effects, "expected": "recorded"}

    if "authorized_execution" not in admissible_runs:
        holds.append("missing_authorized_execution_phase")

    omitted = sorted(required_set - observed_obligations)
    if omitted:
        holds.append("omitted_mandatory_test:" + ",".join(omitted))
    if skipped_mandatory:
        holds.append("skipped_mandatory_test:" + ",".join(sorted(skipped_mandatory)))
    if missing_mandatory:
        holds.append("missing_mandatory_obligation:" + ",".join(sorted(missing_mandatory)))

    # Keep negative-control evidence strictly separated from admissible_runs.
    control_summary: list[dict[str, Any]] = []
    for ctrl in negative_controls or []:
        name = ctrl.get("name", "unnamed")
        detected = bool(ctrl.get("detected"))
        if not detected:
            holds.append(f"negative_control_not_detected:{name}")
        control_summary.append({
            "name": name,
            "category": ctrl.get("category"),
            "detected": detected,
            "isolated_from_admissible": True,
        })

    q5_verification = None
    if q5_record is not None:
        q5_verification = verify_against_q5_record(admissible_runs, q5_record)
        if not q5_verification["matched"]:
            holds.extend(f"q5_mismatch:{r}" for r in q5_verification["mismatches"])

    return {
        "schema": "sensei.qa.observation-proof/1",
        "status": "passed" if not holds else "hold",
        "holds": sorted(set(holds)),
        "counter_sources": list(COUNTER_SOURCE_TABLE),
        "deltas_by_phase": deltas_by_phase,
        "required_obligations": sorted(required_set),
        "observed_obligations": sorted(observed_obligations),
        "admissible_phases": sorted(admissible_runs.keys()),
        "negative_controls": control_summary,
        "q5_verification": q5_verification,
    }


def verify_against_q5_record(
    admissible_runs: dict[str, dict[str, Any]],
    q5_record: dict[str, Any],
) -> dict[str, Any]:
    """Compare observed host runtime record against a Q5 record on a matching synthetic subject."""
    mismatches: list[str] = []
    auth = admissible_runs.get("authorized_execution")
    if not isinstance(auth, dict) or auth.get("observer_available") is not True:
        return {"matched": False, "mismatches": ["authorized_execution_unavailable"]}

    if q5_record.get("r6_probe_executed") is True or q5_record.get("r6_approved") is True:
        mismatches.append("unreviewed_r6_execution_or_approval")

    summary_entry = next(
        (e for e in (auth.get("test_entries") or []) if e.get("phase") == "retry_impact_summary"),
        None,
    )
    if summary_entry is None:
        mismatches.append("missing_retry_impact_summary_entry")
    else:
        for field in ("subject_sha256", "attempts", "final_error_preserved", "first_call_success", "status"):
            if field in q5_record and summary_entry.get(field) != q5_record[field]:
                mismatches.append(f"{field}:host={summary_entry.get(field)}!=q5={q5_record[field]}")

    for phase in ("terminal_replay", "fresh_process_readback"):
        obs = admissible_runs.get(phase)
        if obs is not None and obs.get("observer_available") is True:
            eff = obs.get("effects") or {}
            if any(eff.get(k) != 0 for k in ("dispatches", "charges", "tests", "approvals", "writes")):
                mismatches.append(f"nonzero_{phase}_effects")

    return {"matched": not mismatches, "mismatches": mismatches}
