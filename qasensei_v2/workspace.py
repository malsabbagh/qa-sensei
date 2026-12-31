"""Opt-in Sensei Durable Workspace v1 binding and QA checkpoint index (#65).

Implements the normative Manager #124 workspace contract (`1.0.0`, layout `1`)
using Python standard library only. Keeps `qasensei` / `qasensei_v2` native
oracles, plans, bundles, exports, and gates authoritative without creating a
new QA executor, shared writable database, or cross-tool dispatch authority.
"""
from __future__ import annotations

import contextlib
import fcntl
import hashlib
import heapq
import os
import re
import shutil
import socket
import sqlite3
import stat
import sys
import tempfile
import uuid
from collections import defaultdict
from pathlib import Path
from typing import Any, Iterator, Mapping, Sequence

from . import __version__
from . import evidence
from .common import (
    CAP,
    PLAN_CAP,
    QAError,
    S64,
    canon,
    fp,
    fsync_dir,
    is_int,
    loads_strict,
    normalized_sha,
    now_iso,
    read_regular,
    sha256_bytes,
    write_all,
    write_atomic,
    write_exclusive,
)

# --- Pinned Manager #124 Normative Contract Constants ---
CONTRACT_VERSION = "1.0.0"
WORKSPACE_LAYOUT_VERSION = 1
PINNED_CONTRACT_REPO = "malsabbagh/manager-sensei"
PINNED_CONTRACT_COMMIT = "1ce904f3471917408730f88abbf3dc196a73770b"
PINNED_FIXTURE_MANIFEST_SHA256 = "5af54ac7cc1795439a9379892eb1add813ba78fc6784bcf37a017dd4b5ebb3dd"

PRODUCT_ID = "qa-sensei"
PRODUCTS = ("manager-sensei", "code-sensei", "review-sensei", "qa-sensei")
PRODUCT_SET = frozenset(PRODUCTS)

SCHEMA_ROOT = "sensei.workspace.root/1.0"
SCHEMA_RUN_MANIFEST = "sensei.workspace.run-manifest/1.0"
SCHEMA_ARTIFACT_REF = "sensei.workspace.artifact-ref/1.0"
SCHEMA_CHECKPOINT = "sensei.workspace.checkpoint/1.0"
SCHEMA_EVENT = "sensei.workspace.event/1.0"
SCHEMA_CAPABILITIES = "sensei.workspace.capabilities/1.0"
SCHEMA_DERIVED_STATUS = "sensei.workspace.derived-status/1.0"
SCHEMA_DESIGN = "sensei.workspace.design/1.0"
SCHEMA_STORY = "sensei.workspace.story/1.0"
SCHEMA_TICKET = "sensei.workspace.ticket/1.0"
QA_CHECKPOINT_DB_SCHEMA = "sensei.qa.checkpoint-db/1.0"

WORKSPACE_ROOT_FILENAME = "workspace.v1.json"
RUN_MANIFEST_FILENAME = "manifest.json"
DERIVED_STATUS_FILENAME = "derived-status.json"
TIMELINE_MARKDOWN_FILENAME = "timeline.md"
INDEX_DB_REL = "checkpoints/qa-index.sqlite"
WRITER_LOCK_REL = "checkpoints/.qa-writer.lock"
EVENTS_JSONL_REL = "events/events.jsonl"

AUTHORITY_MODES = frozenset({
    "native_authoritative",
    "adopted_native",
    "projected_from_remote",
    "read_only_replica",
})
WRITER_ELIGIBILITIES = frozenset({
    "eligible_native_owner",
    "inspect_only",
    "held_requires_reconcile",
})
EXECUTION_STATES = frozenset({
    "not_started",
    "running",
    "completed",
    "failed",
    "cancelled",
    "unknown",
})
EFFECT_CERTAINTIES = frozenset({
    "not_requested",
    "not_sent",
    "pending",
    "confirmed",
    "unknown",
})
ACKNOWLEDGMENT_STATES = frozenset({
    "not_started",
    "intent_committed",
    "dispatched_unacknowledged",
    "receipt_staged",
    "acknowledged",
    "not_sent",
    "unknown",
    "superseded",
})
NEXT_SAFE_ACTIONS = frozenset({
    "inspect",
    "reconcile",
    "resume",
    "replay",
    "hold",
    "unsupported",
})
FRESHNESS_MODES = frozenset({
    "fresh_readback",
    "last_seen_export",
    "offline_archive",
})
STORAGE_BACKEND_KINDS = frozenset({
    "local_private_fs",
    "hosted_durable_private",
    "unavailable",
})
FORBIDDEN_STORAGE_BACKENDS = frozenset({
    "actions_cache",
    "shared_network_sqlite",
    "ephemeral_tmp",
})
NATIVE_STORE_KINDS = frozenset({
    "sqlite_v2",
    "sqlite_v1",
    "sqlite_private",
    "frozen_bundle",
    "remote_pr_ledger",
    "planner_draft",
})
ARTIFACT_CLASSIFICATIONS = frozenset({
    "redacted_export",
    "immutable_snapshot",
    "native_receipt_export",
    "evidence_bundle_ref",
    "derived_view",
})
CAPABILITY_LEVELS = frozenset({"supported", "unsupported", "conditional"})
PRESENCE_STATES = frozenset({"present", "absent", "stale", "corrupt", "incompatible_version"})
SNAPSHOT_SCHEMAS = frozenset({SCHEMA_DESIGN, SCHEMA_STORY, SCHEMA_TICKET})
RUN_SUBDIRS = ("design", "stories", "tickets", "checkpoints", "artifacts", "events", "status")

WORKSPACE_ID_RE = re.compile(r"^[A-Za-z0-9._:-]{1,128}$")
RUN_NAMESPACE_RE = re.compile(r"^[A-Za-z0-9._-]{1,48}--[0-9a-f]{12}$")
SANITIZE_RUN_RE = re.compile(r"[^A-Za-z0-9._-]+")
MEDIA_TYPE_RE = re.compile(r"^[a-z0-9][a-z0-9!#$&^_.+-]*/[a-z0-9][a-z0-9!#$&^_.+-]*$", re.IGNORECASE)
RELATIVE_ARTIFACT_RE = re.compile(r"^artifacts/sha256/([0-9a-f]{64})$")
SAFE_STAGE_FILE_RE = re.compile(r"[^A-Za-z0-9._-]+")

_SECRET_PATTERNS = (
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    re.compile(r"\bsk-[A-Za-z0-9_-]{20,}\b"),
    re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b"),
    re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b"),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._\-+/=]{20,}"),
)
_SENSITIVE_KEY_RE = re.compile(
    r"(?i)^(?:api_key|access_token|refresh_token|private_key|client_secret|password|authorization|raw_prompt)$"
)

_MAX_WORKSPACE_JSON_BYTES = 16 * 1024 * 1024
_DEFAULT_STORAGE_BACKEND = {
    "kind": "local_private_fs",
    "durable_across_job_loss": False,
    "single_writer_fenced": True,
    "authoritative_eligible": True,
    "backend_ref": "local:private-dir",
}

_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS run_meta (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    schema_version TEXT NOT NULL,
    workspace_id TEXT NOT NULL,
    repository_id TEXT NOT NULL,
    native_run_id TEXT NOT NULL,
    run_namespace TEXT NOT NULL,
    story_id TEXT,
    initiative_id TEXT,
    ticket_refs_json TEXT NOT NULL,
    correlation_id TEXT NOT NULL,
    subject_ref TEXT NOT NULL,
    admitted_revision INTEGER NOT NULL,
    oracle_sha256 TEXT,
    oracle_path TEXT,
    design_sha256 TEXT,
    plan_sha256 TEXT,
    plan_path TEXT,
    plan_format INTEGER,
    obligation_id TEXT,
    scope TEXT,
    stage TEXT,
    profile_id TEXT,
    candidate_sha256 TEXT,
    candidate_path TEXT,
    build_receipt_sha256 TEXT,
    build_receipt_path TEXT,
    expected_artifact_sha256 TEXT,
    authority_mode TEXT NOT NULL,
    writer_eligibility TEXT NOT NULL,
    storage_backend_json TEXT NOT NULL,
    owner_fence_token TEXT NOT NULL,
    owner_inode INTEGER,
    owner_device INTEGER,
    owner_host TEXT NOT NULL,
    writer_lease_active INTEGER NOT NULL,
    adopted_from TEXT,
    migration_state TEXT NOT NULL,
    next_sequence INTEGER NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS attempts (
    attempt_id TEXT PRIMARY KEY,
    native_operation_id TEXT NOT NULL UNIQUE,
    run_key TEXT,
    attempt_number INTEGER NOT NULL,
    revision INTEGER NOT NULL,
    subject_ref TEXT NOT NULL,
    oracle_sha256 TEXT,
    plan_sha256 TEXT,
    plan_path TEXT,
    plan_format INTEGER,
    profile_id TEXT,
    stage TEXT,
    scope TEXT,
    obligation_id TEXT,
    bundle_path TEXT,
    journal_path TEXT,
    export_dir TEXT,
    export_path TEXT,
    report_path TEXT,
    export_sha256 TEXT,
    report_sha256 TEXT,
    receipt_sha256 TEXT,
    manifest_sha256 TEXT,
    marker_sha256 TEXT,
    verification_path TEXT,
    gate_exit_code INTEGER,
    gate_verdict TEXT,
    execution_state TEXT NOT NULL,
    effect_certainty TEXT NOT NULL,
    acknowledgment_state TEXT NOT NULL,
    next_safe_action TEXT NOT NULL,
    execution_count INTEGER NOT NULL,
    superseded_by TEXT,
    authorization_ref TEXT,
    redacted_reason TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS stages (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    stage_id TEXT NOT NULL,
    attempt_id TEXT,
    revision INTEGER NOT NULL,
    native_sequence INTEGER NOT NULL,
    checkpoint_file TEXT NOT NULL,
    execution_state TEXT NOT NULL,
    effect_certainty TEXT NOT NULL,
    acknowledgment_state TEXT NOT NULL,
    next_safe_action TEXT NOT NULL,
    redacted_reason TEXT NOT NULL,
    recorded_at TEXT NOT NULL,
    FOREIGN KEY (attempt_id) REFERENCES attempts(attempt_id)
);

CREATE TABLE IF NOT EXISTS pins (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    attempt_id TEXT,
    revision INTEGER NOT NULL,
    kind TEXT NOT NULL,
    sha256 TEXT NOT NULL,
    locator TEXT,
    recorded_at TEXT NOT NULL,
    FOREIGN KEY (attempt_id) REFERENCES attempts(attempt_id)
);

CREATE TABLE IF NOT EXISTS events (
    event_id TEXT PRIMARY KEY,
    native_sequence INTEGER NOT NULL UNIQUE,
    stage_id TEXT NOT NULL,
    revision INTEGER NOT NULL,
    correlation_id TEXT NOT NULL,
    native_operation_id TEXT,
    event_kind TEXT NOT NULL,
    event_json TEXT NOT NULL,
    emitted_at TEXT NOT NULL
);
"""


# ---------------------------------------------------------------------------
# Strict validation helpers (matching Manager #124 error codes)
# ---------------------------------------------------------------------------

def _require(cond: bool, code: str, message: str, details: dict[str, Any] | None = None) -> None:
    if not cond:
        raise QAError(message, code=code, details=details)


def _check_closed(doc: Any, required: set[str], optional: set[str], where: str) -> None:
    _require(type(doc) is dict, "invalid_workspace_contract", f"{where} must be a JSON object.")
    missing = required - set(doc.keys())
    _require(not missing, "invalid_workspace_contract", f"{where} missing required field(s): {', '.join(sorted(missing))}.")
    extra = set(doc.keys()) - (required | optional)
    _require(not extra, "invalid_workspace_contract", f"{where} contains unexpected field(s): {', '.join(sorted(extra))}.")


def _require_hex64(value: Any, where: str, code: str = "invalid_workspace_contract") -> str:
    _require(type(value) is str and bool(S64.fullmatch(value)), code, f"{where} must be 64 lowercase hex characters.")
    return value


def _require_nonempty_str(value: Any, where: str, *, max_len: int = 256, code: str = "invalid_workspace_contract") -> str:
    _require(
        type(value) is str and 1 <= len(value) <= max_len and bool(value.strip()),
        code,
        f"{where} must be a nonempty string (<= {max_len}).",
    )
    _require("\x00" not in value, code, f"{where} must not contain NUL bytes.")
    return value


def _require_bounded_str(value: Any, where: str, *, max_len: int = 512) -> str:
    _require(
        type(value) is str and len(value) <= max_len and "\x00" not in value,
        "invalid_workspace_contract",
        f"{where} must be a string (<= {max_len}).",
    )
    return value


def _require_int_ge(value: Any, minimum: int, where: str) -> int:
    _require(is_int(value) and value >= minimum, "invalid_workspace_contract", f"{where} must be an integer >= {minimum}.")
    return value


def _scan_no_secrets(value: Any, where: str) -> None:
    if isinstance(value, str):
        for pat in _SECRET_PATTERNS:
            if pat.search(value):
                raise QAError(f"Potential secret material detected in {where}.", code="secret_leak_detected")
    elif isinstance(value, dict):
        for k, v in value.items():
            if isinstance(k, str) and _SENSITIVE_KEY_RE.fullmatch(k) and v not in (None, "", False):
                raise QAError(f"Forbidden sensitive field '{k}' in {where}.", code="secret_leak_detected")
            _scan_no_secrets(v, f"{where}.{k}")
    elif isinstance(value, list):
        for idx, item in enumerate(value):
            _scan_no_secrets(item, f"{where}[{idx}]")


def _require_regular_non_symlink(path: Path, *, allow_missing: bool = False, expect_dir: bool = False) -> os.stat_result | None:
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        if allow_missing:
            return None
        raise QAError(f"Path does not exist: {path}.", code="invalid_workspace_root")
    _require(not stat.S_ISLNK(st.st_mode), "unsafe_workspace_path", f"Symlink path is refused: {path}.")
    if expect_dir:
        _require(stat.S_ISDIR(st.st_mode), "unsafe_workspace_path", f"Expected directory path: {path}.")
    else:
        _require(stat.S_ISREG(st.st_mode), "unsafe_workspace_path", f"Expected regular file path: {path}.")
    return st


def _load_json_no_symlink(path: Path, *, max_bytes: int = _MAX_WORKSPACE_JSON_BYTES) -> Any:
    st = _require_regular_non_symlink(path, allow_missing=False, expect_dir=False)
    assert st is not None
    _require(st.st_size <= max_bytes, "invalid_workspace_contract", f"File exceeds byte limit: {path.name}.")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        with os.fdopen(fd, "rb") as fh:
            raw = fh.read()
    except OSError as exc:
        raise QAError(f"Cannot safely read {path.name}.", code="unsafe_workspace_path") from exc
    return loads_strict(raw)


def _check_schema_version(doc: Any, expected: str, where: str) -> None:
    _require(type(doc) is dict, "invalid_workspace_contract", f"{where} must be a JSON object.")
    schema = doc.get("schema")
    _require(
        type(schema) is str and schema == expected,
        "unsupported_schema_version",
        f"{where} schema {schema!r} is unsupported; expected {expected!r}.",
    )


def _check_storage_backend(backend: Any, where: str) -> dict[str, Any]:
    _check_closed(
        backend,
        {"kind", "durable_across_job_loss", "single_writer_fenced", "authoritative_eligible"},
        {"backend_ref"},
        where,
    )
    kind = backend["kind"]
    if kind in FORBIDDEN_STORAGE_BACKENDS:
        raise QAError(
            f"{where}.kind {kind!r} is forbidden as a Sensei durable workspace backend.",
            code="unsupported_storage_backend",
        )
    _require(kind in STORAGE_BACKEND_KINDS, "unsupported_storage_backend", f"{where}.kind {kind!r} is unsupported.")
    for flag in ("durable_across_job_loss", "single_writer_fenced", "authoritative_eligible"):
        _require(type(backend[flag]) is bool, "invalid_workspace_contract", f"{where}.{flag} must be boolean.")
    if "backend_ref" in backend and backend["backend_ref"] is not None:
        _require_nonempty_str(backend["backend_ref"], f"{where}.backend_ref", max_len=256)
    if kind == "unavailable":
        _require(
            backend["authoritative_eligible"] is False and backend["durable_across_job_loss"] is False,
            "unsupported_storage_backend",
            f"{where}: unavailable backend cannot be authoritative_eligible or durable_across_job_loss.",
        )
    if kind == "hosted_durable_private" and backend["authoritative_eligible"]:
        _require(
            backend["durable_across_job_loss"] and backend["single_writer_fenced"],
            "unsupported_storage_backend",
            f"{where}: authoritative hosted backend must be durable_across_job_loss and single_writer_fenced.",
        )
    return dict(backend)


def _check_freshness(freshness: Any, where: str) -> None:
    _check_closed(freshness, {"mode", "observed_at"}, set(), where)
    _require(freshness["mode"] in FRESHNESS_MODES, "invalid_workspace_contract", f"{where}.mode is invalid.")
    _require_nonempty_str(freshness["observed_at"], f"{where}.observed_at", max_len=64)


def _check_root_value(raw: Any, source: str) -> str:
    _require(type(raw) is str, "invalid_workspace_root", f"Workspace root from {source} must be a string.")
    _require(
        "\x00" not in raw and bool(raw.strip()),
        "invalid_workspace_root",
        f"Workspace root from {source} must be nonempty and contain no NUL bytes.",
    )
    return raw


def _validate_resolved_root_path(path: Path) -> Path:
    if path.exists() or path.is_symlink():
        _require_regular_non_symlink(path, allow_missing=False, expect_dir=True)
    return path.resolve(strict=False)


# ---------------------------------------------------------------------------
# Public contract functions
# ---------------------------------------------------------------------------

def resolve_sensei_root(
    *,
    cli_sensei_dir: str | None = None,
    env: Mapping[str, str] | None = None,
    config_path: str | Path | None = None,
    config_data: Mapping[str, Any] | None = None,
    explicit_roots: Sequence[str] | None = None,
    check_filesystem: bool = True,
) -> dict[str, Any]:
    """Resolve opt-in Sensei workspace root with strict #124 precedence.

    Precedence: --sensei-dir PATH > SENSEI_DIR > project config workspace.root > unset.
    """
    env_map = os.environ if env is None else env

    cli_candidates: list[str] = []
    if explicit_roots is not None:
        for val in explicit_roots:
            cli_candidates.append(_check_root_value(val, "--sensei-dir"))
    if cli_sensei_dir is not None:
        cli_candidates.append(_check_root_value(cli_sensei_dir, "--sensei-dir"))

    if cli_candidates:
        normalized = [os.path.normpath(os.path.abspath(os.path.expanduser(c))) for c in cli_candidates]
        if len(set(normalized)) > 1:
            raise QAError(
                "Conflicting explicit --sensei-dir values were provided.",
                code="conflicting_workspace_root",
            )
        raw_path = Path(os.path.expanduser(cli_candidates[0]))
        candidate = raw_path if raw_path.is_absolute() else (Path.cwd() / raw_path)
        resolved = _validate_resolved_root_path(candidate) if check_filesystem else Path(os.path.normpath(str(candidate)))
        return {"configured": True, "root": str(resolved), "source": "cli", "config_anchor": None}

    if "SENSEI_DIR" in env_map:
        raw_env = env_map.get("SENSEI_DIR")
        checked = _check_root_value(raw_env, "SENSEI_DIR")
        raw_path = Path(os.path.expanduser(checked))
        candidate = raw_path if raw_path.is_absolute() else (Path.cwd() / raw_path)
        resolved = _validate_resolved_root_path(candidate) if check_filesystem else Path(os.path.normpath(str(candidate)))
        return {"configured": True, "root": str(resolved), "source": "env", "config_anchor": None}

    cfg_obj: Mapping[str, Any] | None = config_data
    cfg_anchor: Path | None = None
    if config_path is not None:
        cfg_file = Path(config_path)
        cfg_anchor = cfg_file.parent.resolve(strict=False)
        if cfg_obj is None:
            loaded = _load_json_no_symlink(cfg_file)
            _require(type(loaded) is dict, "invalid_workspace_root", "Project config must be a JSON object.")
            cfg_obj = loaded

    if cfg_obj is not None:
        workspace_section = cfg_obj.get("workspace")
        if workspace_section is not None:
            _require(type(workspace_section) is dict, "invalid_workspace_root", "Config field 'workspace' must be an object.")
            if "root" in workspace_section and workspace_section["root"] is not None:
                checked = _check_root_value(workspace_section["root"], "config.workspace.root")
                raw_path = Path(os.path.expanduser(checked))
                if not raw_path.is_absolute():
                    _require(
                        cfg_anchor is not None,
                        "invalid_workspace_root",
                        "Relative config workspace.root requires config_path anchor.",
                    )
                    assert cfg_anchor is not None
                    candidate = cfg_anchor / raw_path
                else:
                    candidate = raw_path
                resolved = _validate_resolved_root_path(candidate) if check_filesystem else Path(os.path.normpath(str(candidate)))
                return {
                    "configured": True,
                    "root": str(resolved),
                    "source": "config",
                    "config_anchor": str(cfg_anchor) if cfg_anchor is not None else None,
                }

    return {
        "configured": False,
        "root": None,
        "source": "unset",
        "config_anchor": str(cfg_anchor) if cfg_anchor is not None else None,
    }


def validate_run_namespace(namespace: Any) -> str:
    _require(type(namespace) is str, "invalid_run_namespace", "run_namespace must be a string.")
    _require(
        "\x00" not in namespace and "/" not in namespace and "\\" not in namespace and ".." not in namespace,
        "invalid_run_namespace",
        "run_namespace contains forbidden path characters.",
    )
    _require(not namespace.startswith("."), "invalid_run_namespace", "run_namespace must not start with '.'.")
    _require(bool(RUN_NAMESPACE_RE.fullmatch(namespace)), "invalid_run_namespace", f"run_namespace {namespace!r} does not match normative pattern.")
    return namespace


def derive_run_namespace(native_run_id: str, repository_id: str, *, explicit_namespace: str | None = None) -> str:
    rid = _require_nonempty_str(native_run_id, "native_run_id", max_len=128, code="invalid_run_namespace")
    repo = _require_nonempty_str(repository_id, "repository_id", max_len=256, code="invalid_run_namespace")
    digest12 = hashlib.sha256(f"{repo}\0{rid}".encode("utf-8")).hexdigest()[:12]
    if explicit_namespace is not None:
        ns = validate_run_namespace(explicit_namespace)
        _require(
            ns.endswith(f"--{digest12}"),
            "run_namespace_collision",
            f"Explicit run_namespace {ns!r} hash suffix does not match ({repo!r}, {rid!r}).",
        )
        return ns
    prefix = SANITIZE_RUN_RE.sub("-", rid).strip("._-") or "run"
    prefix = prefix[:48].rstrip("._-") or "run"
    return validate_run_namespace(f"{prefix}--{digest12}")


def run_directory(sensei_root: str | Path, run_namespace: str, product: str = PRODUCT_ID) -> Path:
    _require(product in PRODUCT_SET, "invalid_workspace_contract", f"Unknown product {product!r}.")
    ns = validate_run_namespace(run_namespace)
    return Path(sensei_root) / product / f"v{WORKSPACE_LAYOUT_VERSION}" / "runs" / ns


def validate_workspace_root_manifest(doc: Any) -> dict[str, Any]:
    _check_schema_version(doc, SCHEMA_ROOT, "workspace_root")
    _check_closed(
        doc,
        {
            "schema",
            "contract_version",
            "layout_version",
            "workspace_id",
            "created_at",
            "authority_model",
            "storage_backend",
            "privacy_policy",
            "retention_policy",
        },
        set(),
        "workspace_root",
    )
    _require(doc["contract_version"] == CONTRACT_VERSION, "unsupported_schema_version", f"Unsupported contract_version {doc['contract_version']!r}.")
    _require(is_int(doc["layout_version"]) and doc["layout_version"] == WORKSPACE_LAYOUT_VERSION, "unsupported_layout_version", f"Unsupported layout_version {doc['layout_version']!r}.")
    _require(type(doc["workspace_id"]) is str and bool(WORKSPACE_ID_RE.fullmatch(doc["workspace_id"])), "invalid_workspace_contract", "Invalid workspace_id.")
    _require_nonempty_str(doc["created_at"], "workspace_root.created_at", max_len=64)
    _require(doc["authority_model"] == "per_product_native_owner", "invalid_workspace_contract", "authority_model must be 'per_product_native_owner'.")
    _check_storage_backend(doc["storage_backend"], "workspace_root.storage_backend")
    priv = doc["privacy_policy"]
    _check_closed(priv, {"shared_exports_redacted", "forbid_secrets", "forbid_raw_prompts", "allow_private_logs"}, set(), "workspace_root.privacy_policy")
    _require(
        priv["shared_exports_redacted"] is True
        and priv["forbid_secrets"] is True
        and priv["forbid_raw_prompts"] is True
        and priv["allow_private_logs"] is False,
        "invalid_workspace_contract",
        "privacy_policy violates normative redaction rules.",
    )
    ret = doc["retention_policy"]
    _check_closed(
        ret,
        {"keep_all_originals", "retain_unknown_effects", "retain_pending_operations", "retain_allowances", "min_retention_days"},
        set(),
        "workspace_root.retention_policy",
    )
    _require(
        ret["keep_all_originals"] is True
        and ret["retain_unknown_effects"] is True
        and ret["retain_pending_operations"] is True
        and ret["retain_allowances"] is True,
        "invalid_workspace_contract",
        "retention_policy must preserve originals, unknown effects, pending ops, and allowances.",
    )
    _require_int_ge(ret["min_retention_days"], 1, "workspace_root.retention_policy.min_retention_days")
    _scan_no_secrets(doc, "workspace_root")
    return doc


def validate_artifact_ref(doc: Any, *, run_dir: str | Path | None = None, verify_bytes: bool = False) -> dict[str, Any]:
    _check_schema_version(doc, SCHEMA_ARTIFACT_REF, "artifact_ref")
    _check_closed(
        doc,
        {
            "schema",
            "sha256",
            "bytes",
            "media_type",
            "relative_path",
            "kind",
            "producer",
            "producer_run_id",
            "schema_version",
            "subject_ref",
            "classification",
            "provenance",
            "contains_secrets",
            "contains_raw_prompt",
        },
        set(),
        "artifact_ref",
    )
    digest = _require_hex64(doc["sha256"], "artifact_ref.sha256")
    size = _require_int_ge(doc["bytes"], 0, "artifact_ref.bytes")
    media_type = _require_nonempty_str(doc["media_type"], "artifact_ref.media_type", max_len=128)
    _require(bool(MEDIA_TYPE_RE.fullmatch(media_type)), "artifact_media_type_mismatch", f"Invalid media_type {media_type!r}.")
    rel = _require_nonempty_str(doc["relative_path"], "artifact_ref.relative_path", max_len=128)
    m = RELATIVE_ARTIFACT_RE.fullmatch(rel)
    _require(m is not None and m.group(1) == digest, "invalid_workspace_contract", "artifact_ref.relative_path must be artifacts/sha256/<sha256>.")
    _require_nonempty_str(doc["kind"], "artifact_ref.kind", max_len=64)
    _require(doc["producer"] in PRODUCT_SET, "invalid_workspace_contract", f"Invalid producer {doc['producer']!r}.")
    _require_nonempty_str(doc["producer_run_id"], "artifact_ref.producer_run_id", max_len=128)
    _require_nonempty_str(doc["schema_version"], "artifact_ref.schema_version", max_len=128)
    _require_hex64(doc["subject_ref"], "artifact_ref.subject_ref")
    _require(doc["classification"] in ARTIFACT_CLASSIFICATIONS, "invalid_workspace_contract", f"Invalid classification {doc['classification']!r}.")
    _require_nonempty_str(doc["provenance"], "artifact_ref.provenance", max_len=128)
    _require(doc["contains_secrets"] is False, "secret_leak_detected", "artifact_ref.contains_secrets must be false.")
    _require(doc["contains_raw_prompt"] is False, "secret_leak_detected", "artifact_ref.contains_raw_prompt must be false.")
    _scan_no_secrets(doc, "artifact_ref")

    if verify_bytes:
        _require(run_dir is not None, "artifact_missing", "run_dir is required when verify_bytes=True.")
        assert run_dir is not None
        blob_path = Path(run_dir) / rel
        if not blob_path.exists() and not blob_path.is_symlink():
            raise QAError(f"Artifact blob missing: {rel}.", code="artifact_missing")
        _require_regular_non_symlink(blob_path, allow_missing=False, expect_dir=False)
        raw = blob_path.read_bytes()
        _require(len(raw) == size, "artifact_size_mismatch", f"Artifact size mismatch for {digest}: expected {size}, got {len(raw)}.")
        actual_sha = hashlib.sha256(raw).hexdigest()
        _require(actual_sha == digest, "artifact_digest_mismatch", f"Artifact SHA-256 mismatch: expected {digest}, got {actual_sha}.")
        if media_type.lower() == "application/json":
            try:
                loads_strict(raw)
            except QAError as exc:
                raise QAError(f"Artifact declared application/json is not valid JSON: {digest}.", code="artifact_media_type_mismatch") from exc
    return doc


def validate_run_manifest(doc: Any) -> dict[str, Any]:
    _check_schema_version(doc, SCHEMA_RUN_MANIFEST, "run_manifest")
    _check_closed(
        doc,
        {
            "schema",
            "contract_version",
            "layout_version",
            "workspace_id",
            "product",
            "repository_id",
            "native_run_id",
            "run_namespace",
            "subject_ref",
            "admitted_revision",
            "authority_mode",
            "writer_eligibility",
            "freshness",
            "storage_backend",
            "native_store",
            "schema_versions",
            "created_at",
            "updated_at",
            "record_authority",
            "contains_secrets",
            "contains_raw_prompt",
        },
        {"story_id", "initiative_id", "ticket_refs"},
        "run_manifest",
    )
    _require(doc["contract_version"] == CONTRACT_VERSION, "unsupported_schema_version", f"Unsupported contract_version {doc['contract_version']!r}.")
    _require(is_int(doc["layout_version"]) and doc["layout_version"] == WORKSPACE_LAYOUT_VERSION, "unsupported_layout_version", f"Unsupported layout_version {doc['layout_version']!r}.")
    _require(type(doc["workspace_id"]) is str and bool(WORKSPACE_ID_RE.fullmatch(doc["workspace_id"])), "invalid_workspace_contract", "Invalid workspace_id.")
    _require(doc["product"] in PRODUCT_SET, "invalid_workspace_contract", f"Invalid product {doc['product']!r}.")
    repo_id = _require_nonempty_str(doc["repository_id"], "run_manifest.repository_id", max_len=256)
    run_id = _require_nonempty_str(doc["native_run_id"], "run_manifest.native_run_id", max_len=128)
    ns = validate_run_namespace(doc["run_namespace"])
    expected_suffix = hashlib.sha256(f"{repo_id}\0{run_id}".encode("utf-8")).hexdigest()[:12]
    _require(ns.endswith(f"--{expected_suffix}"), "run_namespace_collision", "run_namespace does not bind repository_id and native_run_id.")
    _require_hex64(doc["subject_ref"], "run_manifest.subject_ref")
    _require_int_ge(doc["admitted_revision"], 0, "run_manifest.admitted_revision")
    _require(doc["authority_mode"] in AUTHORITY_MODES, "invalid_workspace_contract", "Invalid authority_mode.")
    _require(doc["writer_eligibility"] in WRITER_ELIGIBILITIES, "invalid_workspace_contract", "Invalid writer_eligibility.")
    if doc["authority_mode"] == "read_only_replica":
        _require(
            doc["writer_eligibility"] != "eligible_native_owner",
            "readonly_copy_cannot_write",
            "A read_only_replica cannot claim eligible_native_owner writer_eligibility.",
        )
    _check_freshness(doc["freshness"], "run_manifest.freshness")
    backend = _check_storage_backend(doc["storage_backend"], "run_manifest.storage_backend")
    if backend["kind"] == "unavailable" or not backend["authoritative_eligible"]:
        _require(
            doc["writer_eligibility"] != "eligible_native_owner",
            "unsupported_storage_backend",
            "Unavailable or non-authoritative storage backend cannot be eligible_native_owner.",
        )
    ns_store = doc["native_store"]
    _check_closed(
        ns_store,
        {"kind", "locator", "native_schema_version", "identity_sha256"},
        {"inode", "device", "adopted_from"},
        "run_manifest.native_store",
    )
    _require(ns_store["kind"] in NATIVE_STORE_KINDS, "invalid_workspace_contract", "Invalid native_store.kind.")
    _require_nonempty_str(ns_store["locator"], "run_manifest.native_store.locator", max_len=512)
    _require_nonempty_str(ns_store["native_schema_version"], "run_manifest.native_store.native_schema_version", max_len=128)
    _require_hex64(ns_store["identity_sha256"], "run_manifest.native_store.identity_sha256")
    for int_opt in ("inode", "device"):
        if int_opt in ns_store and ns_store[int_opt] is not None:
            _require_int_ge(ns_store[int_opt], 0, f"run_manifest.native_store.{int_opt}")
    sv = doc["schema_versions"]
    _check_closed(sv, {"checkpoint", "event", "artifact_ref"}, {"native_receipt"}, "run_manifest.schema_versions")
    _require(sv["checkpoint"] == SCHEMA_CHECKPOINT, "unsupported_schema_version", "Unsupported checkpoint schema version.")
    _require(sv["event"] == SCHEMA_EVENT, "unsupported_schema_version", "Unsupported event schema version.")
    _require(sv["artifact_ref"] == SCHEMA_ARTIFACT_REF, "unsupported_schema_version", "Unsupported artifact_ref schema version.")
    if "story_id" in doc and doc["story_id"] is not None:
        _require_nonempty_str(doc["story_id"], "run_manifest.story_id", max_len=128)
    if "initiative_id" in doc and doc["initiative_id"] is not None:
        _require_nonempty_str(doc["initiative_id"], "run_manifest.initiative_id", max_len=128)
    if "ticket_refs" in doc:
        _require(type(doc["ticket_refs"]) is list, "invalid_workspace_contract", "run_manifest.ticket_refs must be a list.")
        for idx, t in enumerate(doc["ticket_refs"]):
            _require_nonempty_str(t, f"run_manifest.ticket_refs[{idx}]", max_len=128)
    _require_nonempty_str(doc["created_at"], "run_manifest.created_at", max_len=64)
    _require_nonempty_str(doc["updated_at"], "run_manifest.updated_at", max_len=64)
    _require(doc["record_authority"] == "immutable_export", "authority_escalation_refused", "run_manifest.record_authority must be 'immutable_export'.")
    _require(doc["contains_secrets"] is False and doc["contains_raw_prompt"] is False, "secret_leak_detected", "run_manifest must not contain secrets or raw prompts.")
    _scan_no_secrets(doc, "run_manifest")
    return doc


def validate_checkpoint(doc: Any, *, run_dir: str | Path | None = None, verify_bytes: bool = False) -> dict[str, Any]:
    _check_schema_version(doc, SCHEMA_CHECKPOINT, "checkpoint")
    _check_closed(
        doc,
        {
            "schema",
            "contract_version",
            "workspace_id",
            "product",
            "repository_id",
            "run_id",
            "run_namespace",
            "stage_id",
            "revision",
            "subject_ref",
            "input_refs",
            "output_refs",
            "native_operation_id",
            "native_sequence",
            "correlation_id",
            "execution_state",
            "effect_certainty",
            "acknowledgment_state",
            "next_safe_action",
            "authority_mode",
            "writer_eligibility",
            "freshness",
            "record_authority",
            "redacted_reason",
            "contains_secrets",
            "contains_raw_prompt",
            "recorded_at",
        },
        {"story_id"},
        "checkpoint",
    )
    _require(doc["contract_version"] == CONTRACT_VERSION, "unsupported_schema_version", f"Unsupported contract_version {doc['contract_version']!r}.")
    _require(type(doc["workspace_id"]) is str and bool(WORKSPACE_ID_RE.fullmatch(doc["workspace_id"])), "invalid_workspace_contract", "Invalid workspace_id.")
    _require(doc["product"] in PRODUCT_SET, "invalid_workspace_contract", f"Invalid product {doc['product']!r}.")
    repo_id = _require_nonempty_str(doc["repository_id"], "checkpoint.repository_id", max_len=256)
    run_id = _require_nonempty_str(doc["run_id"], "checkpoint.run_id", max_len=128)
    ns = validate_run_namespace(doc["run_namespace"])
    expected_suffix = hashlib.sha256(f"{repo_id}\0{run_id}".encode("utf-8")).hexdigest()[:12]
    _require(ns.endswith(f"--{expected_suffix}"), "run_namespace_collision", "checkpoint.run_namespace does not bind repository_id and run_id.")
    _require_nonempty_str(doc["stage_id"], "checkpoint.stage_id", max_len=128)
    if "story_id" in doc and doc["story_id"] is not None:
        _require_nonempty_str(doc["story_id"], "checkpoint.story_id", max_len=128)
    _require_int_ge(doc["revision"], 0, "checkpoint.revision")
    _require_hex64(doc["subject_ref"], "checkpoint.subject_ref")
    for list_key in ("input_refs", "output_refs"):
        _require(type(doc[list_key]) is list, "invalid_workspace_contract", f"checkpoint.{list_key} must be a list.")
        for ref in doc[list_key]:
            validate_artifact_ref(ref, run_dir=run_dir, verify_bytes=verify_bytes)
    if doc["native_operation_id"] is not None:
        _require_nonempty_str(doc["native_operation_id"], "checkpoint.native_operation_id", max_len=128)
    _require_int_ge(doc["native_sequence"], 0, "checkpoint.native_sequence")
    _require_nonempty_str(doc["correlation_id"], "checkpoint.correlation_id", max_len=128)
    _require(doc["execution_state"] in EXECUTION_STATES, "invalid_workspace_contract", "Invalid execution_state.")
    _require(doc["effect_certainty"] in EFFECT_CERTAINTIES, "invalid_workspace_contract", "Invalid effect_certainty.")
    _require(doc["acknowledgment_state"] in ACKNOWLEDGMENT_STATES, "invalid_workspace_contract", "Invalid acknowledgment_state.")
    _require(doc["next_safe_action"] in NEXT_SAFE_ACTIONS, "invalid_workspace_contract", f"Invalid next_safe_action {doc['next_safe_action']!r}.")
    _require(doc["authority_mode"] in AUTHORITY_MODES, "invalid_workspace_contract", "Invalid authority_mode.")
    _require(doc["writer_eligibility"] in WRITER_ELIGIBILITIES, "invalid_workspace_contract", "Invalid writer_eligibility.")
    if doc["authority_mode"] == "read_only_replica":
        _require(doc["writer_eligibility"] != "eligible_native_owner", "readonly_copy_cannot_write", "read_only_replica checkpoint cannot claim eligible_native_owner.")
        _require(doc["next_safe_action"] != "resume", "readonly_copy_cannot_write", "read_only_replica checkpoint cannot declare next_safe_action='resume'.")
    if doc["acknowledgment_state"] == "unknown" or doc["effect_certainty"] == "unknown":
        _require(doc["next_safe_action"] in {"hold", "reconcile", "inspect"}, "unsafe_next_action", "Unknown ack/effect state cannot declare resume or replay.")
    _check_freshness(doc["freshness"], "checkpoint.freshness")
    _require(doc["record_authority"] == "immutable_export", "authority_escalation_refused", "checkpoint.record_authority must be 'immutable_export'.")
    _require_bounded_str(doc["redacted_reason"], "checkpoint.redacted_reason", max_len=512)
    _require(doc["contains_secrets"] is False and doc["contains_raw_prompt"] is False, "secret_leak_detected", "checkpoint must not contain secrets or raw prompts.")
    _require_nonempty_str(doc["recorded_at"], "checkpoint.recorded_at", max_len=64)
    _scan_no_secrets(doc, "checkpoint")
    return doc


def validate_event(doc: Any) -> dict[str, Any]:
    _check_schema_version(doc, SCHEMA_EVENT, "event")
    _check_closed(
        doc,
        {
            "schema",
            "contract_version",
            "workspace_id",
            "product",
            "run_id",
            "run_namespace",
            "event_id",
            "native_sequence",
            "event_kind",
            "stage_id",
            "revision",
            "subject_ref",
            "correlation_id",
            "causal_parent_event_ids",
            "native_operation_id",
            "artifact_refs",
            "acknowledgment_state",
            "next_safe_action",
            "summary",
            "emitted_at",
            "record_authority",
            "contains_secrets",
            "contains_raw_prompt",
        },
        set(),
        "event",
    )
    _require(doc["contract_version"] == CONTRACT_VERSION, "unsupported_schema_version", f"Unsupported contract_version {doc['contract_version']!r}.")
    _require(type(doc["workspace_id"]) is str and bool(WORKSPACE_ID_RE.fullmatch(doc["workspace_id"])), "invalid_workspace_contract", "Invalid workspace_id.")
    _require(doc["product"] in PRODUCT_SET, "invalid_workspace_contract", f"Invalid product {doc['product']!r}.")
    _require_nonempty_str(doc["run_id"], "event.run_id", max_len=128)
    validate_run_namespace(doc["run_namespace"])
    _require_nonempty_str(doc["event_id"], "event.event_id", max_len=128)
    _require_int_ge(doc["native_sequence"], 0, "event.native_sequence")
    _require_nonempty_str(doc["event_kind"], "event.event_kind", max_len=128)
    _require_nonempty_str(doc["stage_id"], "event.stage_id", max_len=128)
    _require_int_ge(doc["revision"], 0, "event.revision")
    _require_hex64(doc["subject_ref"], "event.subject_ref")
    _require_nonempty_str(doc["correlation_id"], "event.correlation_id", max_len=128)
    _require(type(doc["causal_parent_event_ids"]) is list, "invalid_workspace_contract", "event.causal_parent_event_ids must be a list.")
    for idx, pid in enumerate(doc["causal_parent_event_ids"]):
        _require_nonempty_str(pid, f"event.causal_parent_event_ids[{idx}]", max_len=256)
    if doc["native_operation_id"] is not None:
        _require_nonempty_str(doc["native_operation_id"], "event.native_operation_id", max_len=128)
    _require(type(doc["artifact_refs"]) is list, "invalid_workspace_contract", "event.artifact_refs must be a list.")
    for idx, aref in enumerate(doc["artifact_refs"]):
        _require_hex64(aref, f"event.artifact_refs[{idx}]")
    _require(doc["acknowledgment_state"] in ACKNOWLEDGMENT_STATES, "invalid_workspace_contract", "Invalid acknowledgment_state.")
    _require(doc["next_safe_action"] in NEXT_SAFE_ACTIONS, "invalid_workspace_contract", "Invalid next_safe_action.")
    _require_bounded_str(doc["summary"], "event.summary", max_len=512)
    _require_nonempty_str(doc["emitted_at"], "event.emitted_at", max_len=64)
    _require(doc["record_authority"] == "immutable_export", "authority_escalation_refused", "event.record_authority must be 'immutable_export'.")
    _require(doc["contains_secrets"] is False and doc["contains_raw_prompt"] is False, "secret_leak_detected", "event must not contain secrets or raw prompts.")
    _scan_no_secrets(doc, "event")
    return doc


def validate_capability_matrix(doc: Any) -> dict[str, Any]:
    _check_schema_version(doc, SCHEMA_CAPABILITIES, "capability_matrix")
    _check_closed(
        doc,
        {
            "schema",
            "contract_version",
            "product",
            "product_version",
            "authoritative_store",
            "supports_standalone_without_peers",
            "stages",
            "unsupported_lanes",
        },
        set(),
        "capability_matrix",
    )
    _require(doc["contract_version"] == CONTRACT_VERSION, "unsupported_schema_version", f"Unsupported contract_version {doc['contract_version']!r}.")
    _require(doc["product"] in PRODUCT_SET, "invalid_workspace_contract", f"Invalid product {doc['product']!r}.")
    _require_nonempty_str(doc["product_version"], "capability_matrix.product_version", max_len=64)
    _require_nonempty_str(doc["authoritative_store"], "capability_matrix.authoritative_store", max_len=128)
    _require(doc["supports_standalone_without_peers"] is True, "invalid_workspace_contract", "supports_standalone_without_peers must be true.")
    stages = doc["stages"]
    _require(type(stages) is list and len(stages) >= 1, "invalid_workspace_contract", "capability_matrix.stages must be a nonempty list.")
    seen: set[str] = set()
    for idx, st in enumerate(stages):
        _check_closed(
            st,
            {"stage_id", "inspect", "reconcile", "resume", "replay", "hold", "read_only_copy_resumable", "notes"},
            set(),
            f"capability_matrix.stages[{idx}]",
        )
        sid = _require_nonempty_str(st["stage_id"], f"stages[{idx}].stage_id", max_len=128)
        _require(sid not in seen, "invalid_workspace_contract", f"Duplicate stage_id {sid!r} in capability matrix.")
        seen.add(sid)
        for cap in ("inspect", "reconcile", "resume", "replay"):
            _require(st[cap] in CAPABILITY_LEVELS, "invalid_workspace_contract", f"Invalid capability value for {sid}.{cap}.")
        _require(st["hold"] == "supported", "invalid_workspace_contract", f"Stage {sid} must declare hold='supported'.")
        _require(st["read_only_copy_resumable"] is False, "readonly_copy_cannot_write", f"Stage {sid} must declare read_only_copy_resumable=false.")
        _require_bounded_str(st["notes"], f"stages[{idx}].notes", max_len=512)
    _require(type(doc["unsupported_lanes"]) is list, "invalid_workspace_contract", "unsupported_lanes must be a list.")
    for idx, lane in enumerate(doc["unsupported_lanes"]):
        _require_nonempty_str(lane, f"unsupported_lanes[{idx}]", max_len=256)
    _scan_no_secrets(doc, "capability_matrix")
    return doc


def validate_derived_status(doc: Any) -> dict[str, Any]:
    _check_schema_version(doc, SCHEMA_DERIVED_STATUS, "derived_status")
    _check_closed(
        doc,
        {
            "schema",
            "contract_version",
            "workspace_id",
            "authoritative",
            "disposable",
            "dispatch_authority",
            "causal_order_status",
            "products",
            "timeline",
            "unrelated_pairs",
            "issues",
        },
        set(),
        "derived_status",
    )
    _require(doc["contract_version"] == CONTRACT_VERSION, "unsupported_schema_version", f"Unsupported contract_version {doc['contract_version']!r}.")
    _require(type(doc["workspace_id"]) is str and bool(WORKSPACE_ID_RE.fullmatch(doc["workspace_id"])), "invalid_workspace_contract", "Invalid workspace_id.")
    _require(doc["authoritative"] is False, "authority_escalation_refused", "derived_status.authoritative must be false.")
    _require(doc["disposable"] is True, "invalid_workspace_contract", "derived_status.disposable must be true.")
    _require(doc["dispatch_authority"] is False, "authority_escalation_refused", "derived_status.dispatch_authority must be false.")
    _require(doc["causal_order_status"] in {"total_causal_order", "partial_order_unknown_concurrent", "empty"}, "invalid_workspace_contract", "Invalid causal_order_status.")
    prods = doc["products"]
    _check_closed(prods, set(PRODUCTS), set(), "derived_status.products")
    for p in PRODUCTS:
        ps = prods[p]
        _check_closed(ps, {"presence", "failed_gate", "run_count", "runs"}, set(), f"derived_status.products.{p}")
        _require(ps["presence"] in PRESENCE_STATES, "invalid_workspace_contract", f"Invalid presence for {p}.")
        _require(type(ps["failed_gate"]) is bool, "invalid_workspace_contract", f"failed_gate must be boolean for {p}.")
        if ps["presence"] == "absent":
            _require(ps["failed_gate"] is False, "invalid_workspace_contract", f"Absent peer {p} must not be marked failed_gate=true.")
        _require_int_ge(ps["run_count"], 0, f"{p}.run_count")
        _require(type(ps["runs"]) is list and len(ps["runs"]) == ps["run_count"], "invalid_workspace_contract", f"{p}.run_count must match runs length.")
    _require(type(doc["timeline"]) is list, "invalid_workspace_contract", "derived_status.timeline must be a list.")
    _require(type(doc["unrelated_pairs"]) is list, "invalid_workspace_contract", "derived_status.unrelated_pairs must be a list.")
    _require(type(doc["issues"]) is list, "invalid_workspace_contract", "derived_status.issues must be a list.")
    _scan_no_secrets(doc, "derived_status")
    return doc


def _event_key(ev: dict[str, Any]) -> str:
    return f"{ev['product']}/{ev['run_id']}/{ev['event_id']}"


def order_events_causally(raw_events: Sequence[dict[str, Any]]) -> dict[str, Any]:
    deduped: dict[str, dict[str, Any]] = {}
    key_to_digest: dict[str, str] = {}
    event_id_to_keys: dict[str, list[str]] = defaultdict(list)
    by_producer: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)

    for ev in raw_events:
        validate_event(ev)
        key = _event_key(ev)
        digest = sha256_bytes(canon(ev))
        if key in deduped:
            _require(key_to_digest[key] == digest, "corrupt_event_log", f"Conflicting duplicate event payload for {key}.")
            continue
        deduped[key] = ev
        key_to_digest[key] = digest
        event_id_to_keys[ev["event_id"]].append(key)
        by_producer[(ev["product"], ev["run_id"])].append(ev)

    if not deduped:
        return {"events": [], "causal_order_status": "empty", "unrelated_pairs": [], "deduped_duplicates": 0}

    edges: dict[str, set[str]] = {k: set() for k in deduped}
    indegree: dict[str, int] = {k: 0 for k in deduped}
    for (prod, rid), evs in by_producer.items():
        evs.sort(key=lambda e: e["native_sequence"])
        seen_seqs: set[int] = set()
        for idx, ev in enumerate(evs):
            seq = ev["native_sequence"]
            _require(seq not in seen_seqs, "corrupt_event_log", f"Duplicate native_sequence {seq} for {prod}/{rid}.")
            seen_seqs.add(seq)
            if idx > 0:
                prev_key = _event_key(evs[idx - 1])
                curr_key = _event_key(ev)
                if curr_key not in edges[prev_key]:
                    edges[prev_key].add(curr_key)
                    indegree[curr_key] += 1

    for key, ev in deduped.items():
        for parent_ref in ev["causal_parent_event_ids"]:
            if parent_ref in deduped:
                parent_key = parent_ref
            else:
                matches = event_id_to_keys.get(parent_ref, [])
                if len(matches) == 1:
                    parent_key = matches[0]
                else:
                    continue
            if parent_key == key:
                raise QAError(f"Event {key} references itself as causal parent.", code="corrupt_event_log")
            pev = deduped[parent_key]
            if (pev["product"], pev["run_id"]) == (ev["product"], ev["run_id"]):
                _require(
                    pev["native_sequence"] < ev["native_sequence"],
                    "corrupt_event_log",
                    f"Causal sequence regression in {ev['product']}/{ev['run_id']}.",
                )
            if key not in edges[parent_key]:
                edges[parent_key].add(key)
                indegree[key] += 1

    heap: list[str] = [k for k, deg in indegree.items() if deg == 0]
    heapq.heapify(heap)
    ordered_keys: list[str] = []
    while heap:
        cur = heapq.heappop(heap)
        ordered_keys.append(cur)
        for nxt in sorted(edges[cur]):
            indegree[nxt] -= 1
            if indegree[nxt] == 0:
                heapq.heappush(heap, nxt)
    _require(len(ordered_keys) == len(deduped), "corrupt_event_log", "Cycle detected in causal event graph.")

    reachable: dict[str, set[str]] = {k: set() for k in ordered_keys}
    for k in reversed(ordered_keys):
        for nxt in edges[k]:
            reachable[k].add(nxt)
            reachable[k].update(reachable[nxt])

    unrelated_pairs: list[list[str]] = []
    sorted_keys = sorted(deduped.keys())
    for i in range(len(sorted_keys)):
        for j in range(i + 1, len(sorted_keys)):
            a, b = sorted_keys[i], sorted_keys[j]
            if b not in reachable[a] and a not in reachable[b]:
                unrelated_pairs.append([a, b])

    timeline = [
        {
            "product": deduped[k]["product"],
            "run_id": deduped[k]["run_id"],
            "run_namespace": deduped[k]["run_namespace"],
            "event_id": deduped[k]["event_id"],
            "native_sequence": deduped[k]["native_sequence"],
            "event_kind": deduped[k]["event_kind"],
            "stage_id": deduped[k]["stage_id"],
            "revision": deduped[k]["revision"],
            "subject_ref": deduped[k]["subject_ref"],
            "correlation_id": deduped[k]["correlation_id"],
            "causal_parent_event_ids": list(deduped[k]["causal_parent_event_ids"]),
            "acknowledgment_state": deduped[k]["acknowledgment_state"],
            "next_safe_action": deduped[k]["next_safe_action"],
            "summary": deduped[k]["summary"],
        }
        for k in ordered_keys
    ]
    status = "partial_order_unknown_concurrent" if unrelated_pairs else "total_causal_order"
    return {
        "events": timeline,
        "causal_order_status": status,
        "unrelated_pairs": unrelated_pairs,
        "deduped_duplicates": len(raw_events) - len(deduped),
    }


def qa_capability_matrix() -> dict[str, Any]:
    """Return the validated QA-Sensei v1 workspace capability matrix."""
    doc = {
        "schema": SCHEMA_CAPABILITIES,
        "contract_version": CONTRACT_VERSION,
        "product": PRODUCT_ID,
        "product_version": __version__,
        "authoritative_store": "frozen oracle + native evidence bundles + checkpoints/qa-index.sqlite",
        "supports_standalone_without_peers": True,
        "stages": [
            {
                "stage_id": "qa:oracle-freeze",
                "inspect": "supported",
                "reconcile": "supported",
                "resume": "unsupported",
                "replay": "supported",
                "hold": "supported",
                "read_only_copy_resumable": False,
                "notes": "Frozen oracle bytes/digests are immutable; recovery validates existing pins only.",
            },
            {
                "stage_id": "qa:plan-bind",
                "inspect": "supported",
                "reconcile": "supported",
                "resume": "unsupported",
                "replay": "supported",
                "hold": "supported",
                "read_only_copy_resumable": False,
                "notes": "Changed oracle, plan, or subject requires a new revision/authorized attempt.",
            },
            {
                "stage_id": "qa:run",
                "inspect": "supported",
                "reconcile": "supported",
                "resume": "conditional",
                "replay": "supported",
                "hold": "supported",
                "read_only_copy_resumable": False,
                "notes": "Resumes only proven not_sent intent; completed bundles replay; unknown/in-progress holds.",
            },
            {
                "stage_id": "qa:finalize",
                "inspect": "supported",
                "reconcile": "supported",
                "resume": "supported",
                "replay": "supported",
                "hold": "supported",
                "read_only_copy_resumable": False,
                "notes": "Recovers finalized receipt/manifest/COMPLETE bundle locally with zero check reruns.",
            },
            {
                "stage_id": "qa:export",
                "inspect": "supported",
                "reconcile": "supported",
                "resume": "supported",
                "replay": "supported",
                "hold": "supported",
                "read_only_copy_resumable": False,
                "notes": "Idempotently exports or reads back lost export acknowledgment without re-executing checks.",
            },
            {
                "stage_id": "qa:verify-export",
                "inspect": "supported",
                "reconcile": "supported",
                "resume": "unsupported",
                "replay": "supported",
                "hold": "supported",
                "read_only_copy_resumable": False,
                "notes": "Strictly read-only verification against caller-supplied expected pins; zero test dispatch.",
            },
            {
                "stage_id": "qa:gate",
                "inspect": "supported",
                "reconcile": "supported",
                "resume": "supported",
                "replay": "supported",
                "hold": "supported",
                "read_only_copy_resumable": False,
                "notes": "Re-evaluates native gate from verified report/export preserving fail (1) vs hold/incomplete (2).",
            },
            {
                "stage_id": "qa:reconcile-cleanup",
                "inspect": "supported",
                "reconcile": "conditional",
                "resume": "unsupported",
                "replay": "unsupported",
                "hold": "supported",
                "read_only_copy_resumable": False,
                "notes": "Delegates cleanup to native installed-package/1 or container-service/1 journal reconcilers.",
            },
        ],
        "unsupported_lanes": [
            "mid_process_check_resume",
            "mid_container_check_resume",
            "mid_browser_journey_resume",
            "read_only_copy_writer_resume",
            "actions_cache_as_authority",
            "shared_network_sqlite_writer",
            "hosted_ephemeral_without_private_durable_backend",
            "planner_mid_model_call_resume",
            "cross_tool_peer_dispatch",
        ],
    }
    return validate_capability_matrix(doc)


# ---------------------------------------------------------------------------
# Private filesystem, SQLite index, lock, and artifact helpers
# ---------------------------------------------------------------------------

def _mkdir_p_0700(path: Path) -> None:
    if path.exists():
        _require_regular_non_symlink(path, allow_missing=False, expect_dir=True)
        return
    _require(not path.is_symlink(), "unsafe_workspace_path", f"Symlink path refused: {path}.")
    path.mkdir(parents=True, exist_ok=True, mode=0o700)
    try:
        os.chmod(path, 0o700)
    except OSError:
        pass
    fsync_dir(str(path.parent))


def _ensure_root_manifest(
    root: Path,
    *,
    workspace_id: str | None = None,
    storage_backend: dict[str, Any] | None = None,
) -> dict[str, Any]:
    _mkdir_p_0700(root)
    root_file = root / WORKSPACE_ROOT_FILENAME
    if root_file.exists() or root_file.is_symlink():
        doc = validate_workspace_root_manifest(_load_json_no_symlink(root_file))
        if workspace_id is not None:
            _require(
                doc["workspace_id"] == workspace_id,
                "workspace_id_mismatch",
                f"Existing workspace_id {doc['workspace_id']!r} does not match requested {workspace_id!r}.",
            )
        return doc

    backend = _check_storage_backend(storage_backend or dict(_DEFAULT_STORAGE_BACKEND), "workspace_root.storage_backend")
    doc = {
        "schema": SCHEMA_ROOT,
        "contract_version": CONTRACT_VERSION,
        "layout_version": WORKSPACE_LAYOUT_VERSION,
        "workspace_id": workspace_id or f"ws-qa-{uuid.uuid4().hex[:12]}",
        "created_at": now_iso(),
        "authority_model": "per_product_native_owner",
        "storage_backend": backend,
        "privacy_policy": {
            "shared_exports_redacted": True,
            "forbid_secrets": True,
            "forbid_raw_prompts": True,
            "allow_private_logs": False,
        },
        "retention_policy": {
            "keep_all_originals": True,
            "retain_unknown_effects": True,
            "retain_pending_operations": True,
            "retain_allowances": True,
            "min_retention_days": 30,
        },
    }
    validate_workspace_root_manifest(doc)
    write_exclusive(str(root_file), canon(doc), mode=0o600)
    return doc


def _store_artifact_blob(
    rdir: Path,
    raw_bytes: bytes,
    *,
    kind: str,
    media_type: str,
    producer: str = PRODUCT_ID,
    producer_run_id: str,
    schema_version: str,
    subject_ref: str,
    classification: str,
    provenance: str,
) -> dict[str, Any]:
    digest = sha256_bytes(raw_bytes)
    rel = f"artifacts/sha256/{digest}"
    blob_dir = rdir / "artifacts" / "sha256"
    _mkdir_p_0700(blob_dir)
    dest = blob_dir / digest
    if dest.exists() or dest.is_symlink():
        _require_regular_non_symlink(dest, allow_missing=False, expect_dir=False)
        existing_sha, existing_size = fp(str(dest))
        _require(existing_sha == digest and existing_size == len(raw_bytes), "artifact_digest_mismatch", f"Corrupt existing blob at {rel}.")
    else:
        write_exclusive(str(dest), raw_bytes, mode=0o600)
    ref = {
        "schema": SCHEMA_ARTIFACT_REF,
        "sha256": digest,
        "bytes": len(raw_bytes),
        "media_type": media_type,
        "relative_path": rel,
        "kind": kind,
        "producer": producer,
        "producer_run_id": producer_run_id,
        "schema_version": schema_version,
        "subject_ref": subject_ref,
        "classification": classification,
        "provenance": provenance,
        "contains_secrets": False,
        "contains_raw_prompt": False,
    }
    return validate_artifact_ref(ref, run_dir=rdir, verify_bytes=False)


def _open_db(db_path: Path, *, readonly: bool = False) -> sqlite3.Connection:
    if readonly:
        _require_regular_non_symlink(db_path, allow_missing=False, expect_dir=False)
        conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, timeout=5.0)
    else:
        conn = sqlite3.connect(str(db_path), timeout=5.0)
        try:
            os.chmod(db_path, 0o600)
        except OSError:
            pass
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys=ON")
    if not readonly:
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA synchronous=FULL")
    return conn


@contextlib.contextmanager
def _acquire_writer_lock(rdir: Path):
    lock_path = rdir / WRITER_LOCK_REL
    _mkdir_p_0700(lock_path.parent)
    if lock_path.is_symlink():
        raise QAError(f"Writer lock path is a symlink: {lock_path}.", code="unsafe_workspace_path")
    fd = os.open(str(lock_path), os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            raise QAError(
                "Another writer already holds the QA workspace lock.",
                code="concurrent_writer_conflict",
            ) from exc
        yield fd
    finally:
        try:
            fcntl.flock(fd, fcntl.LOCK_UN)
        except OSError:
            pass
        os.close(fd)


def _assert_writer_eligible(rdir: Path, meta: sqlite3.Row | dict[str, Any], db_path: Path) -> None:
    backend = loads_strict(meta["storage_backend_json"])
    _check_storage_backend(backend, "storage_backend")
    if backend["kind"] == "unavailable" or not backend["authoritative_eligible"]:
        raise QAError(
            "Durable authoritative storage backend is unavailable; holding run.",
            code="storage_backend_unavailable",
        )
    if meta["authority_mode"] == "read_only_replica" or meta["writer_eligibility"] != "eligible_native_owner":
        raise QAError(
            f"Run is not writer-eligible (authority_mode={meta['authority_mode']}, writer_eligibility={meta['writer_eligibility']}).",
            code="readonly_copy_cannot_write",
        )
    if meta["migration_state"] in ("in_progress", "failed"):
        raise QAError(
            f"Run migration is incomplete ({meta['migration_state']}); writer access refused.",
            code="interrupted_migration",
        )
    if backend["kind"] == "local_private_fs" and meta["authority_mode"] in ("native_authoritative", "adopted_native"):
        st = _require_regular_non_symlink(db_path, allow_missing=False, expect_dir=False)
        assert st is not None
        recorded_ino = meta["owner_inode"]
        recorded_dev = meta["owner_device"]
        if recorded_ino is not None and recorded_dev is not None:
            if st.st_ino != recorded_ino or st.st_dev != recorded_dev:
                raise QAError(
                    "SQLite checkpoint DB inode/device mismatch; copied store cannot resume as live writer.",
                    code="readonly_copy_cannot_write",
                    details={
                        "recorded_inode": recorded_ino,
                        "actual_inode": st.st_ino,
                        "recorded_device": recorded_dev,
                        "actual_device": st.st_dev,
                    },
                )


def _get_meta(conn: sqlite3.Connection) -> sqlite3.Row:
    row = conn.execute("SELECT * FROM run_meta WHERE id = 1").fetchone()
    _require(row is not None, "invalid_workspace_contract", "QA checkpoint DB missing run_meta row.")
    assert row is not None
    return row


def _latest_active_attempt(conn: sqlite3.Connection) -> sqlite3.Row | None:
    row = conn.execute(
        "SELECT * FROM attempts WHERE acknowledgment_state != 'superseded' ORDER BY attempt_number DESC LIMIT 1"
    ).fetchone()
    return row


def _build_manifest_doc(meta: sqlite3.Row | dict[str, Any], *, freshness_mode: str = "fresh_readback", observed_at: str | None = None) -> dict[str, Any]:
    ts = observed_at or now_iso()
    backend = loads_strict(meta["storage_backend_json"])
    ticket_refs = loads_strict(meta["ticket_refs_json"])
    plan_fmt = meta["plan_format"]
    native_receipt_schema = "sensei.qa/2.0" if plan_fmt == 2 else ("sensei.qa/1.0" if plan_fmt == 1 else None)
    identity_material = {
        "schema": QA_CHECKPOINT_DB_SCHEMA,
        "workspace_id": meta["workspace_id"],
        "repository_id": meta["repository_id"],
        "native_run_id": meta["native_run_id"],
        "owner_fence_token": meta["owner_fence_token"],
    }
    doc = {
        "schema": SCHEMA_RUN_MANIFEST,
        "contract_version": CONTRACT_VERSION,
        "layout_version": WORKSPACE_LAYOUT_VERSION,
        "workspace_id": meta["workspace_id"],
        "product": PRODUCT_ID,
        "repository_id": meta["repository_id"],
        "native_run_id": meta["native_run_id"],
        "run_namespace": meta["run_namespace"],
        "story_id": meta["story_id"],
        "initiative_id": meta["initiative_id"],
        "ticket_refs": ticket_refs,
        "subject_ref": meta["subject_ref"],
        "admitted_revision": meta["admitted_revision"],
        "authority_mode": meta["authority_mode"],
        "writer_eligibility": meta["writer_eligibility"],
        "freshness": {"mode": freshness_mode, "observed_at": ts},
        "storage_backend": backend,
        "native_store": {
            "kind": "sqlite_private",
            "locator": INDEX_DB_REL,
            "native_schema_version": QA_CHECKPOINT_DB_SCHEMA,
            "identity_sha256": normalized_sha(identity_material),
            "inode": meta["owner_inode"],
            "device": meta["owner_device"],
            "adopted_from": meta["adopted_from"],
        },
        "schema_versions": {
            "checkpoint": SCHEMA_CHECKPOINT,
            "event": SCHEMA_EVENT,
            "artifact_ref": SCHEMA_ARTIFACT_REF,
            "native_receipt": native_receipt_schema,
        },
        "created_at": meta["created_at"],
        "updated_at": ts,
        "record_authority": "immutable_export",
        "contains_secrets": False,
        "contains_raw_prompt": False,
    }
    return validate_run_manifest(doc)


def _write_manifest(rdir: Path, meta: sqlite3.Row | dict[str, Any], *, freshness_mode: str = "fresh_readback") -> dict[str, Any]:
    doc = _build_manifest_doc(meta, freshness_mode=freshness_mode)
    write_atomic(str(rdir / RUN_MANIFEST_FILENAME), canon(doc), mode=0o600)
    return doc


def _append_event_line(rdir: Path, event_doc: dict[str, Any]) -> None:
    ev_path = rdir / EVENTS_JSONL_REL
    _mkdir_p_0700(ev_path.parent)
    if ev_path.is_symlink():
        raise QAError(f"Event log path is a symlink: {ev_path}.", code="unsafe_workspace_path")
    line = canon(event_doc)
    fd = os.open(str(ev_path), os.O_CREAT | os.O_WRONLY | os.O_APPEND | os.O_NOFOLLOW, 0o600)
    try:
        info = os.fstat(fd)
        _require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1, "integrity_failure",
                 "Planner event log is not a regular single-link file.")
        write_all(fd, line)
        os.fsync(fd)
    finally:
        os.close(fd)
    fsync_dir(str(ev_path.parent))


def _planner_event_lines(rdir: Path) -> Iterator[tuple[int, bytes]]:
    """Read the bounded, contiguous workspace export without repairing it."""
    ev_path = rdir / EVENTS_JSONL_REL
    _require_regular_non_symlink(ev_path.parent, expect_dir=True)
    try:
        fd = os.open(ev_path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        return
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        _require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1, "integrity_failure",
                 "Planner event log is not a regular single-link file.")
        seq = 0
        while line := stream.readline(CAP + 1):
            _require(len(line) <= CAP and line.endswith(b"\n"), "integrity_failure",
                     "Planner event log has an incomplete line; manually reconcile it.")
            event = validate_event(loads_strict(line))
            _require(event["native_sequence"] == seq, "integrity_failure",
                     "Planner event log order disagrees with the journal.")
            yield seq, line
            seq += 1


def _check_planner_event_prefix(
    conn: sqlite3.Connection, rdir: Path, next_sequence: int, *, replay_line: bytes | None = None,
) -> bool:
    """Match all earlier rows. Only recovery may find an already published target."""
    rows = conn.execute("SELECT native_sequence, event_json FROM events ORDER BY native_sequence")
    count = 0
    found = False
    with contextlib.closing(_planner_event_lines(rdir)) as lines:
        for seq, line in lines:
            if replay_line is not None and seq >= next_sequence:
                # The append can survive a rolled-back insert. A committed
                # stage can also be replayed before later stages in the log.
                if seq == next_sequence:
                    _require(line == replay_line, "integrity_failure",
                             "Conflicting planner event at the original sequence.")
                    found = True
                else:
                    _require(found, "integrity_failure",
                             "Planner event log skipped the target sequence.")
                continue
            row = rows.fetchone()
            _require(row is not None and row["native_sequence"] == seq
                     and isinstance(row["event_json"], str)
                     and row["event_json"].encode("utf-8") == line, "integrity_failure",
                     "Planner event projection disagrees with the workspace journal.")
            count += 1
    _require(count == next_sequence and (replay_line is not None or rows.fetchone() is None), "integrity_failure",
             "Planner event history is incomplete; reconcile the workspace before dispatch.")
    return found


def _ensure_planner_event_line(conn: sqlite3.Connection, rdir: Path, event_doc: dict[str, Any]) -> None:
    """Finish one event under the caller's workspace writer lock, held through append."""
    if not _check_planner_event_prefix(conn, rdir, event_doc["native_sequence"], replay_line=canon(event_doc)):
        _append_event_line(rdir, event_doc)


def _emit_checkpoint_and_event(
    conn: sqlite3.Connection,
    rdir: Path,
    *,
    stage_id: str,
    event_kind: str,
    summary: str,
    execution_state: str,
    effect_certainty: str,
    acknowledgment_state: str,
    next_safe_action: str,
    attempt_id: str | None = None,
    native_operation_id: str | None = None,
    revision: int | None = None,
    subject_ref: str | None = None,
    input_refs: Sequence[dict[str, Any]] = (),
    output_refs: Sequence[dict[str, Any]] = (),
    redacted_reason: str | None = None,
    freshness_mode: str = "fresh_readback",
    update_derived_status: bool = True,
    recoverable_planner_projection: bool = False,
) -> tuple[dict[str, Any], dict[str, Any]]:
    meta = _get_meta(conn)
    seq = int(meta["next_sequence"])
    safe_stage = SAFE_STAGE_FILE_RE.sub("-", stage_id).strip("-") or "stage"
    ckpt_name = f"{seq:06d}-{safe_stage}.checkpoint.json"
    ckpt_rel = f"checkpoints/{ckpt_name}"
    previous_ckpt = None
    if recoverable_planner_projection and os.path.lexists(rdir / ckpt_rel):
        previous_ckpt = validate_checkpoint(loads_strict(read_regular(str(rdir / ckpt_rel), limit=CAP)))
    ts = previous_ckpt["recorded_at"] if previous_ckpt is not None else now_iso()
    eff_rev = int(meta["admitted_revision"]) if revision is None else int(revision)
    eff_subject = meta["subject_ref"] if subject_ref is None else subject_ref
    reason = (redacted_reason or summary)[:512]
    safe_summary = summary[:512]

    prev_ev = conn.execute("SELECT event_id FROM events ORDER BY native_sequence DESC LIMIT 1").fetchone()
    parent_ids = [prev_ev["event_id"]] if prev_ev is not None else []

    ckpt_doc = {
        "schema": SCHEMA_CHECKPOINT,
        "contract_version": CONTRACT_VERSION,
        "workspace_id": meta["workspace_id"],
        "product": PRODUCT_ID,
        "repository_id": meta["repository_id"],
        "run_id": meta["native_run_id"],
        "run_namespace": meta["run_namespace"],
        "stage_id": stage_id,
        "story_id": meta["story_id"],
        "revision": eff_rev,
        "subject_ref": eff_subject,
        "input_refs": list(input_refs),
        "output_refs": list(output_refs),
        "native_operation_id": native_operation_id,
        "native_sequence": seq,
        "correlation_id": meta["correlation_id"],
        "execution_state": execution_state,
        "effect_certainty": effect_certainty,
        "acknowledgment_state": acknowledgment_state,
        "next_safe_action": next_safe_action,
        "authority_mode": meta["authority_mode"],
        "writer_eligibility": meta["writer_eligibility"],
        "freshness": {"mode": freshness_mode, "observed_at": ts},
        "record_authority": "immutable_export",
        "redacted_reason": reason,
        "contains_secrets": False,
        "contains_raw_prompt": False,
        "recorded_at": ts,
    }
    validate_checkpoint(ckpt_doc, run_dir=rdir, verify_bytes=False)

    if previous_ckpt is None:
        write_exclusive(str(rdir / ckpt_rel), canon(ckpt_doc), mode=0o600)
    else:
        _require(previous_ckpt == ckpt_doc, "integrity_failure", "Conflicting planner checkpoint projection.")

    ev_id = f"ev-qa-{seq:06d}"
    artifact_shas = sorted({r["sha256"] for r in (*input_refs, *output_refs)})
    event_doc = {
        "schema": SCHEMA_EVENT,
        "contract_version": CONTRACT_VERSION,
        "workspace_id": meta["workspace_id"],
        "product": PRODUCT_ID,
        "run_id": meta["native_run_id"],
        "run_namespace": meta["run_namespace"],
        "event_id": ev_id,
        "native_sequence": seq,
        "event_kind": event_kind,
        "stage_id": stage_id,
        "revision": eff_rev,
        "subject_ref": eff_subject,
        "correlation_id": meta["correlation_id"],
        "causal_parent_event_ids": parent_ids,
        "native_operation_id": native_operation_id,
        "artifact_refs": artifact_shas,
        "acknowledgment_state": acknowledgment_state,
        "next_safe_action": next_safe_action,
        "summary": safe_summary,
        "emitted_at": ts,
        "record_authority": "immutable_export",
        "contains_secrets": False,
        "contains_raw_prompt": False,
    }
    validate_event(event_doc)
    if recoverable_planner_projection:
        _ensure_planner_event_line(conn, rdir, event_doc)
    else:
        _append_event_line(rdir, event_doc)

    conn.execute(
        """INSERT INTO stages (stage_id, attempt_id, revision, native_sequence, checkpoint_file,
           execution_state, effect_certainty, acknowledgment_state, next_safe_action, redacted_reason, recorded_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
        (
            stage_id,
            attempt_id,
            eff_rev,
            seq,
            ckpt_rel,
            execution_state,
            effect_certainty,
            acknowledgment_state,
            next_safe_action,
            reason,
            ts,
        ),
    )
    conn.execute(
        """INSERT INTO events (event_id, native_sequence, stage_id, revision, correlation_id,
           native_operation_id, event_kind, event_json, emitted_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
        (
            ev_id,
            seq,
            stage_id,
            eff_rev,
            meta["correlation_id"],
            native_operation_id,
            event_kind,
            canon(event_doc).decode("utf-8"),
            ts,
        ),
    )
    conn.execute("UPDATE run_meta SET next_sequence = ?, updated_at = ? WHERE id = 1", (seq + 1, ts))
    conn.commit()

    meta_after = _get_meta(conn)
    _write_manifest(rdir, meta_after, freshness_mode=freshness_mode)
    if update_derived_status:
        _write_derived_status_files(rdir.parents[3], rdir)
    return ckpt_doc, event_doc


def _record_pin(conn: sqlite3.Connection, *, attempt_id: str | None, revision: int, kind: str, sha256: str, locator: str | None) -> None:
    _require_hex64(sha256, f"pin.{kind}")
    conn.execute(
        "INSERT INTO pins (attempt_id, revision, kind, sha256, locator, recorded_at) VALUES (?, ?, ?, ?, ?, ?)",
        (attempt_id, int(revision), kind, sha256, locator, now_iso()),
    )


def _detect_plan_format(plan_obj: dict[str, Any]) -> int:
    if plan_obj.get("schema") == "sensei.qa.plan/2.0":
        return 2
    if plan_obj.get("version") == 1 and isinstance(plan_obj.get("spec"), dict):
        return 1
    raise QAError("Unsupported QA plan format (expected sensei.qa.plan/2.0 or v1 plan).", code="invalid_plan")


def _extract_subject_ref(plan_obj: dict[str, Any], plan_sha256: str, explicit_subject: dict[str, Any] | None = None) -> str:
    if explicit_subject is not None:
        return normalized_sha(explicit_subject)
    if isinstance(plan_obj.get("subject_digest"), str) and S64.fullmatch(plan_obj["subject_digest"]):
        return plan_obj["subject_digest"]
    if isinstance(plan_obj.get("candidate"), dict):
        return normalized_sha(plan_obj["candidate"])
    return plan_sha256


def _extract_expected_artifact_sha(plan_obj: dict[str, Any]) -> str | None:
    subject = plan_obj.get("subject")
    subject = subject if isinstance(subject, dict) else {}
    digest = None
    for obj, path in (
        (plan_obj.get("artifact"), "artifact.expected_sha256"),
        (subject.get("artifact"), "subject.artifact.expected_sha256"),
        (subject, "subject.expected_artifact_sha256"),
        (subject, "subject.artifact_sha256"),
    ):
        key = path.rsplit(".", 1)[-1]
        if isinstance(obj, dict) and obj.get(key) is not None:
            value = _require_hex64(obj[key], path)
            _require(digest is None or value == digest, "artifact_pin_mismatch",
                     f"{path} conflicts with the other artifact digests in the plan.")
            digest = value
    return digest


def _import_v1_module():
    import qasensei  # noqa: PLC0415
    return qasensei


def _run_v1_plan_bytes(plan_path: str, plan_sha256: str, bundle_path: str) -> tuple[dict[str, Any], int]:
    """Run native v1 qasensei CLI in an isolated subprocess without mutating caller stdout."""
    import subprocess  # noqa: PLC0415

    qas = _import_v1_module()
    proc = subprocess.run(
        [sys.executable, "-m", "qasensei", "run", "--plan", plan_path, "--plan-sha256", plan_sha256, "--out", bundle_path],
        capture_output=True,
        check=False,
    )
    if proc.returncode not in (0, 3):
        detail = (proc.stdout or proc.stderr).decode("utf-8", errors="replace").strip()[:512]
        raise QAError(f"v1 run failed (exit {proc.returncode}): {detail}", code="v1_run_failed")
    receipt, _, _ = qas.verify_bundle(bundle_path)
    return receipt, proc.returncode


def _verify_v1_export_local(
    *,
    export_path: str,
    export_sha256: str,
    bundle_dir: str,
    candidate_obj: dict[str, Any],
    plan_sha256: str,
    task_id: str,
    suite: str,
) -> tuple[bytes, dict[str, Any], dict[str, Any]]:
    qas = _import_v1_module()
    raw = read_regular(export_path, limit=CAP)
    if sha256_bytes(raw) != export_sha256:
        raise QAError("retained v1 export digest mismatch", code="export_sha256_mismatch")
    try:
        exported = qas.validate("export", loads_strict(raw))
        shared = qas.validate("candidate", candidate_obj)
        bundle = os.path.abspath(bundle_dir)
        qas.check_transferred_root(bundle)
        receipt, plan, actual_plan_sha = qas.verify_bundle(bundle)
        if actual_plan_sha != plan_sha256:
            raise QAError("stale or unexpected reviewed v1 plan", code="pin_mismatch")
        expected_logs = {
            os.path.basename(check[key]["path"])
            for check in receipt["checks"]
            for key in ("stdout", "stderr")
        }
        with os.scandir(os.path.join(bundle, "evidence")) as entries:
            if any(e.name not in expected_logs or not e.is_file(follow_symlinks=False) for e in entries):
                raise QAError("unexpected file in transferred v1 evidence", code="invalid_bundle")
        if shared != qas.shared_identity(plan, shared["base_commit"], shared["diff_sha256"]):
            raise QAError("shared candidate does not match retained v1 plan", code="pin_mismatch")
        expected = qas.native_export(bundle, receipt, shared, task_id, suite)
        origin = os.path.dirname(exported["native_receipt"]["path"])
        for key, filename in (("native_receipt", "receipt.json"), ("manifest", "manifest.json")):
            expected[key]["path"] = os.path.join(origin, filename)
        if qas.canon(exported) != qas.canon(expected):
            raise QAError("v1 export differs from expected candidate, task, suite, or native evidence", code="export_report_mismatch")
    except QAError:
        raise
    except Exception as exc:
        raise QAError(str(exc), code="invalid_export") from exc
    return raw, exported, receipt


def _verify_native_bundle_any(bundle_path: Path, expected_format: int | None = None) -> tuple[int, dict[str, Any], dict[str, Any], dict[str, Any], str]:
    """Verify native v2 or v1 bundle read-only. Returns (fmt, receipt, plan, manifest, plan_sha)."""
    if expected_format == 2:
        receipt, plan, manifest, plan_sha = evidence.verify_v2_bundle(str(bundle_path))
        return 2, receipt, plan, manifest, plan_sha
    if expected_format == 1:
        qas = _import_v1_module()
        try:
            receipt, plan, plan_sha = qas.verify_bundle(str(bundle_path))
        except Exception as exc:
            raise QAError(f"v1 bundle verification failed: {exc}", code="invalid_bundle") from exc
        manifest = loads_strict(read_regular(str(bundle_path / "manifest.json"), limit=CAP))
        return 1, receipt, plan, manifest, plan_sha
    # Auto-detect from manifest.json
    man_obj = loads_strict(read_regular(str(bundle_path / "manifest.json"), limit=CAP))
    if man_obj.get("schema") == evidence.MANIFEST_SCHEMA:
        receipt, plan, manifest, plan_sha = evidence.verify_v2_bundle(str(bundle_path))
        return 2, receipt, plan, manifest, plan_sha
    if man_obj.get("version") == 1:
        qas = _import_v1_module()
        try:
            receipt, plan, plan_sha = qas.verify_bundle(str(bundle_path))
        except Exception as exc:
            raise QAError(f"v1 bundle verification failed: {exc}", code="invalid_bundle") from exc
        return 1, receipt, plan, man_obj, plan_sha
    raise QAError("Unsupported native bundle manifest format.", code="invalid_bundle")


# ---------------------------------------------------------------------------
# Derived read-only timeline & status (disposable)
# ---------------------------------------------------------------------------

def _read_jsonl_events(events_dir: Path) -> list[dict[str, Any]]:
    collected: list[dict[str, Any]] = []
    if not events_dir.exists():
        return collected
    _require_regular_non_symlink(events_dir, allow_missing=False, expect_dir=True)
    for entry in sorted(events_dir.iterdir(), key=lambda p: p.name):
        if entry.name.startswith("."):
            continue
        _require_regular_non_symlink(entry, allow_missing=False, expect_dir=False)
        if entry.suffix == ".jsonl":
            raw_text = entry.read_text(encoding="utf-8")
            for lineno, line in enumerate(raw_text.splitlines(), 1):
                if not line.strip():
                    continue
                obj = loads_strict(line.encode("utf-8"))
                _require(type(obj) is dict, "corrupt_event_log", f"{entry.name}:{lineno} must be a JSON object.")
                collected.append(obj)
    return collected


def build_derived_status(sensei_root: str | Path, *, verify_artifacts: bool = True) -> dict[str, Any]:
    """Read-only derived status builder aligned with Manager #124 schema."""
    root = Path(sensei_root)
    _require_regular_non_symlink(root, allow_missing=False, expect_dir=True)
    root_manifest = validate_workspace_root_manifest(_load_json_no_symlink(root / WORKSPACE_ROOT_FILENAME))
    ws_id = root_manifest["workspace_id"]

    products_summary: dict[str, dict[str, Any]] = {}
    all_events: list[dict[str, Any]] = []
    issues: list[dict[str, Any]] = []

    for product in PRODUCTS:
        runs_dir = root / product / f"v{WORKSPACE_LAYOUT_VERSION}" / "runs"
        if not runs_dir.exists() and not runs_dir.is_symlink():
            prod_dir = root / product
            incompat = False
            if prod_dir.exists() and not prod_dir.is_symlink() and prod_dir.is_dir():
                for child in sorted(prod_dir.iterdir(), key=lambda p: p.name):
                    if child.name.startswith("v") and child.name != f"v{WORKSPACE_LAYOUT_VERSION}":
                        incompat = True
                        issues.append({
                            "code": "unsupported_layout_version",
                            "product": product,
                            "run_namespace": None,
                            "message": f"Found unsupported layout directory {product}/{child.name}.",
                        })
            products_summary[product] = {
                "presence": "incompatible_version" if incompat else "absent",
                "failed_gate": False,
                "run_count": 0,
                "runs": [],
            }
            continue

        _require_regular_non_symlink(runs_dir, allow_missing=False, expect_dir=True)
        run_entries = [p for p in sorted(runs_dir.iterdir(), key=lambda p: p.name) if not p.name.startswith(".")]
        if not run_entries:
            products_summary[product] = {"presence": "absent", "failed_gate": False, "run_count": 0, "runs": []}
            continue

        run_summaries: list[dict[str, Any]] = []
        prod_presence = "present"
        for rdir in run_entries:
            if not rdir.is_dir() or rdir.is_symlink():
                prod_presence = "corrupt"
                issues.append({"code": "unsafe_workspace_path", "product": product, "run_namespace": rdir.name, "message": "Run directory is not a regular directory."})
                run_summaries.append({
                    "run_namespace": rdir.name,
                    "native_run_id": None,
                    "repository_id": None,
                    "subject_ref": None,
                    "admitted_revision": None,
                    "authority_mode": None,
                    "writer_eligibility": None,
                    "freshness_mode": None,
                    "presence": "corrupt",
                    "last_stage_id": None,
                    "last_safe_action": "hold",
                    "event_count": 0,
                    "verified_artifact_count": 0,
                    "missing_or_corrupt_artifacts": 0,
                })
                continue

            try:
                manifest = validate_run_manifest(_load_json_no_symlink(rdir / RUN_MANIFEST_FILENAME))
                _require(manifest["workspace_id"] == ws_id, "workspace_id_mismatch", "Run manifest workspace_id does not match root.")
                _require(manifest["product"] == product, "invalid_workspace_contract", "Run manifest product does not match directory.")
                _require(manifest["run_namespace"] == rdir.name, "run_namespace_collision", "Run manifest run_namespace does not match directory name.")
            except QAError as exc:
                rp = "incompatible_version" if exc.code in {"unsupported_schema_version", "unsupported_layout_version"} else "corrupt"
                if prod_presence == "present":
                    prod_presence = rp
                issues.append({"code": exc.code, "product": product, "run_namespace": rdir.name, "message": str(exc)[:512]})
                run_summaries.append({
                    "run_namespace": rdir.name,
                    "native_run_id": None,
                    "repository_id": None,
                    "subject_ref": None,
                    "admitted_revision": None,
                    "authority_mode": None,
                    "writer_eligibility": None,
                    "freshness_mode": None,
                    "presence": rp,
                    "last_stage_id": None,
                    "last_safe_action": "unsupported" if rp == "incompatible_version" else "hold",
                    "event_count": 0,
                    "verified_artifact_count": 0,
                    "missing_or_corrupt_artifacts": 0,
                })
                continue

            run_presence = "present"
            verified_artifacts = 0
            bad_artifacts = 0
            seen_digests: set[str] = set()
            last_stage_id: str | None = None
            last_safe_action = "inspect"
            last_seq = -1

            ckpt_dir = rdir / "checkpoints"
            if ckpt_dir.exists() and not ckpt_dir.is_symlink() and ckpt_dir.is_dir():
                for cfile in sorted(ckpt_dir.iterdir(), key=lambda p: p.name):
                    if not cfile.name.endswith(".checkpoint.json"):
                        continue
                    try:
                        ckpt = validate_checkpoint(_load_json_no_symlink(cfile), run_dir=rdir, verify_bytes=False)
                        if ckpt["native_sequence"] >= last_seq:
                            last_seq = ckpt["native_sequence"]
                            last_stage_id = ckpt["stage_id"]
                            last_safe_action = ckpt["next_safe_action"]
                        if verify_artifacts:
                            for ref in (*ckpt["input_refs"], *ckpt["output_refs"]):
                                if ref["sha256"] in seen_digests:
                                    continue
                                seen_digests.add(ref["sha256"])
                                try:
                                    validate_artifact_ref(ref, run_dir=rdir, verify_bytes=True)
                                    verified_artifacts += 1
                                except QAError as exc:
                                    bad_artifacts += 1
                                    run_presence = "corrupt"
                                    issues.append({"code": exc.code, "product": product, "run_namespace": rdir.name, "message": str(exc)[:512]})
                    except QAError as exc:
                        run_presence = "corrupt"
                        last_safe_action = "hold"
                        issues.append({"code": exc.code, "product": product, "run_namespace": rdir.name, "message": str(exc)[:512]})

            if manifest["freshness"]["mode"] in {"last_seen_export", "offline_archive"} and run_presence == "present":
                run_presence = "stale"

            run_events: list[dict[str, Any]] = []
            try:
                run_events = _read_jsonl_events(rdir / "events")
                for ev in run_events:
                    _require(
                        ev["workspace_id"] == ws_id and ev["product"] == product and ev["run_namespace"] == rdir.name,
                        "corrupt_event_log",
                        "Event identity does not match run manifest.",
                    )
                    all_events.append(ev)
            except QAError as exc:
                run_presence = "corrupt"
                last_safe_action = "hold"
                issues.append({"code": exc.code, "product": product, "run_namespace": rdir.name, "message": str(exc)[:512]})

            if run_presence == "corrupt":
                prod_presence = "corrupt"
            elif run_presence == "stale" and prod_presence == "present":
                prod_presence = "stale"

            run_summaries.append({
                "run_namespace": rdir.name,
                "native_run_id": manifest["native_run_id"],
                "repository_id": manifest["repository_id"],
                "subject_ref": manifest["subject_ref"],
                "admitted_revision": manifest["admitted_revision"],
                "authority_mode": manifest["authority_mode"],
                "writer_eligibility": manifest["writer_eligibility"],
                "freshness_mode": manifest["freshness"]["mode"],
                "presence": run_presence,
                "last_stage_id": last_stage_id,
                "last_safe_action": last_safe_action,
                "event_count": len(run_events),
                "verified_artifact_count": verified_artifacts,
                "missing_or_corrupt_artifacts": bad_artifacts,
            })

        products_summary[product] = {
            "presence": prod_presence,
            "failed_gate": False,
            "run_count": len(run_summaries),
            "runs": run_summaries,
        }

    try:
        ordered = order_events_causally(all_events)
    except QAError as exc:
        ordered = {"events": [], "causal_order_status": "empty", "unrelated_pairs": []}
        issues.append({"code": exc.code, "product": None, "run_namespace": None, "message": str(exc)[:512]})

    derived = {
        "schema": SCHEMA_DERIVED_STATUS,
        "contract_version": CONTRACT_VERSION,
        "workspace_id": ws_id,
        "authoritative": False,
        "disposable": True,
        "dispatch_authority": False,
        "causal_order_status": ordered["causal_order_status"],
        "products": products_summary,
        "timeline": ordered["events"],
        "unrelated_pairs": ordered["unrelated_pairs"],
        "issues": issues,
    }
    return validate_derived_status(derived)


def render_timeline_markdown(derived_status: dict[str, Any]) -> str:
    validate_derived_status(derived_status)
    lines = [
        f"# Sensei Workspace Timeline ({derived_status['workspace_id']})",
        "",
        "> Derived, disposable read-only view (`authoritative: false`, `dispatch_authority: false`).",
        f"> Causal order status: `{derived_status['causal_order_status']}`",
        "",
        "## Products",
        "",
        "| Product | Presence | Runs | Last Stage | Freshness | Writer Eligibility | Next Safe Action |",
        "| --- | --- | ---: | --- | --- | --- | --- |",
    ]
    for product in PRODUCTS:
        ps = derived_status["products"][product]
        if not ps["runs"]:
            lines.append(f"| `{product}` | `{ps['presence']}` | 0 | - | - | - | - |")
            continue
        for run in ps["runs"]:
            lines.append(
                f"| `{product}` | `{run['presence']}` | {ps['run_count']} | "
                f"`{run['last_stage_id'] or '-'}` | `{run['freshness_mode'] or '-'}` | "
                f"`{run['writer_eligibility'] or '-'}` | `{run['last_safe_action']}` |"
            )
    lines.extend(["", "## Causal Event Timeline", ""])
    if not derived_status["timeline"]:
        lines.append("_No events exported._")
    else:
        for ev in derived_status["timeline"]:
            parents = ", ".join(ev["causal_parent_event_ids"]) or "root"
            lines.append(
                f"- `{ev['product']}` / `{ev['event_id']}` (seq `{ev['native_sequence']}`, "
                f"stage `{ev['stage_id']}`, rev `{ev['revision']}`, "
                f"ack `{ev['acknowledgment_state']}`, next `{ev['next_safe_action']}`, "
                f"parents: `{parents}`): {ev['summary']}"
            )
    if derived_status["unrelated_pairs"]:
        lines.extend(["", "## Unknown Concurrent Order Pairs", ""])
        for a, b in derived_status["unrelated_pairs"]:
            lines.append(f"- `{a}` || `{b}` (no causal link; wall clock ignored)")
    if derived_status["issues"]:
        lines.extend(["", "## Issues", ""])
        for iss in derived_status["issues"]:
            lines.append(f"- `{iss['code']}` ({iss['product'] or 'workspace'}/{iss['run_namespace'] or '-'}): {iss['message']}")
    lines.append("")
    return "\n".join(lines)


def _write_derived_status_files(sensei_root: Path, rdir: Path) -> dict[str, Any]:
    derived = build_derived_status(sensei_root, verify_artifacts=True)
    status_dir = rdir / "status"
    _mkdir_p_0700(status_dir)
    write_atomic(str(status_dir / DERIVED_STATUS_FILENAME), canon(derived), mode=0o600)
    write_atomic(str(status_dir / TIMELINE_MARKDOWN_FILENAME), render_timeline_markdown(derived).encode("utf-8"), mode=0o600)
    return derived


# ---------------------------------------------------------------------------
# Core Lifecycle Operations
# ---------------------------------------------------------------------------

def _init_run_dirs(rdir: Path) -> None:
    for sub in RUN_SUBDIRS:
        _mkdir_p_0700(rdir / sub)
    _mkdir_p_0700(rdir / "checkpoints" / "native")
    _mkdir_p_0700(rdir / "artifacts" / "sha256")


def _insert_initial_run_meta(
    conn: sqlite3.Connection,
    db_path: Path,
    *,
    workspace_id: str,
    repository_id: str,
    native_run_id: str,
    run_namespace: str,
    story_id: str | None,
    initiative_id: str | None,
    ticket_refs: Sequence[str],
    correlation_id: str,
    subject_ref: str,
    admitted_revision: int,
    oracle_sha256: str | None,
    oracle_path: str | None,
    design_sha256: str | None,
    plan_sha256: str | None,
    plan_path: str | None,
    plan_format: int | None,
    obligation_id: str | None,
    scope: str | None,
    stage: str | None,
    profile_id: str | None,
    candidate_sha256: str | None,
    candidate_path: str | None,
    build_receipt_sha256: str | None,
    build_receipt_path: str | None,
    expected_artifact_sha256: str | None,
    authority_mode: str,
    writer_eligibility: str,
    storage_backend: dict[str, Any],
    adopted_from: str | None,
    migration_state: str,
) -> None:
    conn.executescript(_SCHEMA_SQL)
    conn.commit()
    st = _require_regular_non_symlink(db_path, allow_missing=False, expect_dir=False)
    assert st is not None
    ts = now_iso()
    conn.execute(
        """INSERT INTO run_meta (
            id, schema_version, workspace_id, repository_id, native_run_id, run_namespace,
            story_id, initiative_id, ticket_refs_json, correlation_id, subject_ref, admitted_revision,
            oracle_sha256, oracle_path, design_sha256, plan_sha256, plan_path, plan_format,
            obligation_id, scope, stage, profile_id, candidate_sha256, candidate_path,
            build_receipt_sha256, build_receipt_path, expected_artifact_sha256,
            authority_mode, writer_eligibility, storage_backend_json, owner_fence_token,
            owner_inode, owner_device, owner_host, writer_lease_active, adopted_from,
            migration_state, next_sequence, created_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
        (
            1,
            QA_CHECKPOINT_DB_SCHEMA,
            workspace_id,
            repository_id,
            native_run_id,
            run_namespace,
            story_id,
            initiative_id,
            canon(list(ticket_refs)).decode("utf-8").strip(),
            correlation_id,
            subject_ref,
            int(admitted_revision),
            oracle_sha256,
            oracle_path,
            design_sha256,
            plan_sha256,
            plan_path,
            plan_format,
            obligation_id,
            scope,
            stage,
            profile_id,
            candidate_sha256,
            candidate_path,
            build_receipt_sha256,
            build_receipt_path,
            expected_artifact_sha256,
            authority_mode,
            writer_eligibility,
            canon(storage_backend).decode("utf-8").strip(),
            uuid.uuid4().hex,
            st.st_ino,
            st.st_dev,
            socket.gethostname(),
            1 if writer_eligibility == "eligible_native_owner" else 0,
            adopted_from,
            migration_state,
            0,
            ts,
            ts,
        ),
    )
    conn.commit()


def _create_attempt_row(
    conn: sqlite3.Connection,
    rdir: Path,
    *,
    attempt_number: int,
    revision: int,
    subject_ref: str,
    oracle_sha256: str | None,
    plan_sha256: str | None,
    plan_path: str | None,
    plan_format: int | None,
    profile_id: str | None,
    stage: str | None,
    scope: str | None,
    obligation_id: str | None,
    run_key: str | None,
    native_operation_id: str | None = None,
    authorization_ref: str | None = None,
    bundle_path: str | None = None,
    export_dir: str | None = None,
    execution_state: str = "not_started",
    effect_certainty: str = "not_requested",
    acknowledgment_state: str = "not_started",
    next_safe_action: str = "resume",
    redacted_reason: str = "Attempt bound and awaiting execution.",
) -> dict[str, Any]:
    meta = _get_meta(conn)
    attempt_id = f"att-{attempt_number:03d}-{uuid.uuid4().hex[:8]}"
    op_id = native_operation_id or f"qa-op-{meta['native_run_id']}-{attempt_number:03d}-{uuid.uuid4().hex[:6]}"
    native_dir = rdir / "checkpoints" / "native"
    _mkdir_p_0700(native_dir)
    bpath = bundle_path or str(native_dir / f"attempt-{attempt_number:03d}-bundle")
    edir = export_dir or str(native_dir / f"attempt-{attempt_number:03d}-export")
    ts = now_iso()
    conn.execute(
        """INSERT INTO attempts (
            attempt_id, native_operation_id, run_key, attempt_number, revision, subject_ref,
            oracle_sha256, plan_sha256, plan_path, plan_format, profile_id, stage, scope,
            obligation_id, bundle_path, journal_path, export_dir, export_path, report_path,
            export_sha256, report_sha256, receipt_sha256, manifest_sha256, marker_sha256,
            verification_path, gate_exit_code, gate_verdict, execution_state, effect_certainty,
            acknowledgment_state, next_safe_action, execution_count, superseded_by,
            authorization_ref, redacted_reason, created_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
        (
            attempt_id,
            op_id,
            run_key,
            attempt_number,
            revision,
            subject_ref,
            oracle_sha256,
            plan_sha256,
            plan_path,
            plan_format,
            profile_id,
            stage,
            scope,
            obligation_id,
            bpath,
            None,
            edir,
            str(Path(edir) / "export.json"),
            str(Path(edir) / "report.json"),
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            execution_state,
            effect_certainty,
            acknowledgment_state,
            next_safe_action,
            0,
            None,
            authorization_ref,
            redacted_reason[:512],
            ts,
            ts,
        ),
    )
    conn.commit()
    return dict(conn.execute("SELECT * FROM attempts WHERE attempt_id = ?", (attempt_id,)).fetchone())


def _load_and_verify_oracle(oracle_path: str, expected_oracle_sha256: str) -> tuple[bytes, dict[str, Any]]:
    _require_hex64(expected_oracle_sha256, "oracle_sha256", code="invalid_digest")
    raw = read_regular(oracle_path, limit=CAP)
    actual = sha256_bytes(raw)
    _require(actual == expected_oracle_sha256, "oracle_digest_mismatch", f"Oracle digest mismatch: expected {expected_oracle_sha256}, got {actual}.")
    obj = loads_strict(raw)
    _require(type(obj) is dict and obj.get("schema") == "sensei.qa.oracle/1.0", "unknown_schema_version", "Invalid frozen oracle schema.")
    return raw, obj


def _load_and_verify_plan(plan_path: str, expected_plan_sha256: str, expected_oracle_sha256: str | None = None) -> tuple[bytes, dict[str, Any], int]:
    _require_hex64(expected_plan_sha256, "plan_sha256", code="invalid_plan_sha256")
    raw = read_regular(plan_path, limit=PLAN_CAP)
    actual = sha256_bytes(raw)
    _require(actual == expected_plan_sha256, "plan_sha256_mismatch", f"Plan digest mismatch: expected {expected_plan_sha256}, got {actual}.")
    obj = loads_strict(raw)
    _require(type(obj) is dict, "invalid_plan", "Plan must be a JSON object.")
    fmt = _detect_plan_format(obj)
    if expected_oracle_sha256 is not None and fmt == 2:
        _require(
            obj.get("oracle_sha256") == expected_oracle_sha256,
            "oracle_mismatch",
            "Bound plan oracle_sha256 does not match supplied frozen oracle.",
        )
    return raw, obj, fmt


def init_workspace_run(
    sensei_root: str | Path,
    *,
    repository_id: str,
    native_run_id: str,
    workspace_id: str | None = None,
    story_id: str | None = None,
    initiative_id: str | None = None,
    ticket_refs: Sequence[str] = (),
    correlation_id: str | None = None,
    oracle_path: str | None = None,
    oracle_sha256: str | None = None,
    plan_path: str | None = None,
    plan_sha256: str | None = None,
    candidate_path: str | None = None,
    build_receipt_path: str | None = None,
    subject_path: str | None = None,
    expected_artifact_sha256: str | None = None,
    storage_backend: dict[str, Any] | None = None,
    admitted_revision: int = 1,
    explicit_namespace: str | None = None,
    authorization_ref: str | None = None,
) -> dict[str, Any]:
    """Initialize an opt-in QA checkpoint workspace run binding oracle/plan/pins."""
    root = Path(sensei_root).resolve(strict=False)
    backend = _check_storage_backend(storage_backend or dict(_DEFAULT_STORAGE_BACKEND), "storage_backend")
    root_doc = _ensure_root_manifest(root, workspace_id=workspace_id, storage_backend=backend)
    ws_id = root_doc["workspace_id"]
    run_ns = derive_run_namespace(native_run_id, repository_id, explicit_namespace=explicit_namespace)
    rdir = run_directory(root, run_ns)

    # Collision check if directory already has a manifest.
    manifest_path = rdir / RUN_MANIFEST_FILENAME
    if manifest_path.exists() or manifest_path.is_symlink():
        existing = validate_run_manifest(_load_json_no_symlink(manifest_path))
        if (
            existing["product"] != PRODUCT_ID
            or existing["repository_id"] != repository_id
            or existing["native_run_id"] != native_run_id
        ):
            raise QAError("Run namespace collision with different product/repository/run_id.", code="run_namespace_collision")
        raise QAError(f"Workspace run already initialized: {run_ns}.", code="run_already_exists")

    # Validate optional inputs before mutating filesystem.
    oracle_bytes: bytes | None = None
    oracle_obj: dict[str, Any] | None = None
    design_sha256: str | None = None
    if oracle_path is not None or oracle_sha256 is not None:
        _require(oracle_path is not None and oracle_sha256 is not None, "invalid_input", "Both oracle_path and oracle_sha256 are required together.")
        assert oracle_path is not None and oracle_sha256 is not None
        oracle_bytes, oracle_obj = _load_and_verify_oracle(oracle_path, oracle_sha256)
        design_sha256 = oracle_obj.get("design_sha256")

    plan_bytes: bytes | None = None
    plan_obj: dict[str, Any] | None = None
    plan_format: int | None = None
    if plan_path is not None or plan_sha256 is not None:
        _require(plan_path is not None and plan_sha256 is not None, "invalid_input", "Both plan_path and plan_sha256 are required together.")
        assert plan_path is not None and plan_sha256 is not None
        plan_bytes, plan_obj, plan_format = _load_and_verify_plan(plan_path, plan_sha256, oracle_sha256)

    cand_bytes: bytes | None = None
    cand_sha256: str | None = None
    if candidate_path is not None:
        cand_bytes = read_regular(candidate_path, limit=CAP)
        cand_obj = loads_strict(cand_bytes)
        _require(type(cand_obj) is dict, "invalid_candidate", "candidate must be a JSON object.")
        cand_sha256 = sha256_bytes(canon(cand_obj))
        if plan_obj is not None and isinstance(plan_obj.get("candidate"), dict) and plan_format == 2:
            _require(
                cand_obj == plan_obj["candidate"],
                "candidate_mismatch",
                "Supplied candidate does not match bound plan candidate.",
            )

    build_bytes: bytes | None = None
    build_sha256: str | None = None
    if build_receipt_path is not None:
        build_bytes = read_regular(build_receipt_path, limit=CAP)
        loads_strict(build_bytes)
        build_sha256 = sha256_bytes(build_bytes)

    subject_obj: dict[str, Any] | None = None
    if subject_path is not None:
        subject_obj = loads_strict(read_regular(subject_path, limit=CAP))
        _require(type(subject_obj) is dict, "invalid_subject", "subject must be a JSON object.")
        if plan_obj is not None and isinstance(plan_obj.get("subject"), dict):
            _require(
                normalized_sha(subject_obj) == normalized_sha(plan_obj["subject"]),
                "subject_mismatch",
                "Supplied subject does not match bound plan subject.",
            )

    if plan_obj is not None and plan_sha256 is not None:
        subject_ref = _extract_subject_ref(plan_obj, plan_sha256, subject_obj)
    elif subject_obj is not None:
        subject_ref = normalized_sha(subject_obj)
    elif oracle_sha256 is not None:
        subject_ref = oracle_sha256
    else:
        subject_ref = normalized_sha({"repository_id": repository_id, "native_run_id": native_run_id, "revision": admitted_revision})

    eff_oracle_sha = oracle_sha256 or (plan_obj.get("oracle_sha256") if plan_obj and plan_format == 2 else None)
    eff_design_sha = design_sha256 or (plan_obj.get("design_sha256") if plan_obj and plan_format == 2 else None)
    plan_artifact = _extract_expected_artifact_sha(plan_obj) if plan_obj else None
    if expected_artifact_sha256 is not None and plan_artifact is not None:
        _require(expected_artifact_sha256 == plan_artifact, "artifact_pin_mismatch", "Artifact differs from plan.")
    eff_exp_art = expected_artifact_sha256 or plan_artifact
    if eff_exp_art is not None:
        _require_hex64(eff_exp_art, "expected_artifact_sha256")

    writer_eligibility = (
        "eligible_native_owner"
        if backend["authoritative_eligible"] and backend["kind"] != "unavailable"
        else "held_requires_reconcile"
    )
    corr_id = correlation_id or f"CORR-{native_run_id}"

    _init_run_dirs(rdir)
    with _acquire_writer_lock(rdir):
        db_path = rdir / INDEX_DB_REL
        conn = _open_db(db_path, readonly=False)
        try:
            _insert_initial_run_meta(
                conn,
                db_path,
                workspace_id=ws_id,
                repository_id=repository_id,
                native_run_id=native_run_id,
                run_namespace=run_ns,
                story_id=story_id,
                initiative_id=initiative_id,
                ticket_refs=ticket_refs,
                correlation_id=corr_id,
                subject_ref=subject_ref,
                admitted_revision=admitted_revision,
                oracle_sha256=eff_oracle_sha,
                oracle_path=os.path.abspath(oracle_path) if oracle_path else None,
                design_sha256=eff_design_sha,
                plan_sha256=plan_sha256,
                plan_path=os.path.abspath(plan_path) if plan_path else None,
                plan_format=plan_format,
                obligation_id=plan_obj.get("obligation_id") if plan_obj else None,
                scope=plan_obj.get("scope") if plan_obj else None,
                stage=plan_obj.get("stage") if plan_obj else None,
                profile_id=plan_obj.get("profile_id") if plan_obj else ("python-json-check/1" if plan_format == 1 else None),
                candidate_sha256=cand_sha256,
                candidate_path=os.path.abspath(candidate_path) if candidate_path else None,
                build_receipt_sha256=build_sha256,
                build_receipt_path=os.path.abspath(build_receipt_path) if build_receipt_path else None,
                expected_artifact_sha256=eff_exp_art,
                authority_mode="native_authoritative",
                writer_eligibility=writer_eligibility,
                storage_backend=backend,
                adopted_from=None,
                migration_state="none",
            )

            oracle_refs: list[dict[str, Any]] = []
            if oracle_bytes is not None and oracle_obj is not None:
                o_ref = _store_artifact_blob(
                    rdir,
                    oracle_bytes,
                    kind="frozen_oracle",
                    media_type="application/json",
                    producer_run_id=native_run_id,
                    schema_version=oracle_obj["schema"],
                    subject_ref=subject_ref,
                    classification="immutable_snapshot",
                    provenance="qa_oracle_freeze",
                )
                oracle_refs.append(o_ref)
                _record_pin(conn, attempt_id=None, revision=admitted_revision, kind="oracle_sha256", sha256=oracle_sha256, locator=o_ref["relative_path"])
                _emit_checkpoint_and_event(
                    conn,
                    rdir,
                    stage_id="qa:oracle-freeze",
                    event_kind="qa.oracle.frozen.v1",
                    summary=f"Frozen oracle {oracle_sha256[:12]} bound to workspace run.",
                    execution_state="completed",
                    effect_certainty="not_requested",
                    acknowledgment_state="acknowledged",
                    next_safe_action="inspect",
                    revision=admitted_revision,
                    subject_ref=subject_ref,
                    output_refs=[o_ref],
                    update_derived_status=False,
                )

            attempt_row: dict[str, Any] | None = None
            if plan_bytes is not None and plan_obj is not None and plan_sha256 is not None:
                input_refs = list(oracle_refs)
                if cand_bytes is not None and cand_sha256 is not None:
                    c_ref = _store_artifact_blob(
                        rdir,
                        cand_bytes,
                        kind="candidate",
                        media_type="application/json",
                        producer_run_id=native_run_id,
                        schema_version="sensei.candidate/1.0",
                        subject_ref=subject_ref,
                        classification="immutable_snapshot",
                        provenance="operator_supplied",
                    )
                    input_refs.append(c_ref)
                if build_bytes is not None and build_sha256 is not None:
                    b_ref = _store_artifact_blob(
                        rdir,
                        build_bytes,
                        kind="build_receipt",
                        media_type="application/json",
                        producer="code-sensei",
                        producer_run_id=native_run_id,
                        schema_version="sensei.code.build-receipt/1.0",
                        subject_ref=subject_ref,
                        classification="native_receipt_export",
                        provenance="code_build_receipt",
                    )
                    input_refs.append(b_ref)
                p_ref = _store_artifact_blob(
                    rdir,
                    plan_bytes,
                    kind="bound_plan",
                    media_type="application/json",
                    producer_run_id=native_run_id,
                    schema_version="sensei.qa.plan/2.0" if plan_format == 2 else "sensei.qa.plan/1.0",
                    subject_ref=subject_ref,
                    classification="immutable_snapshot",
                    provenance="qa_plan_bind",
                )
                run_key = plan_obj.get("run_key") or sha256_bytes(f"{plan_sha256}:{native_run_id}:1".encode("utf-8"))
                op_id = plan_obj.get("operation_id") or f"qa-op-{native_run_id}-001"
                if backend["authoritative_eligible"] and backend["kind"] != "unavailable":
                    next_action = "resume"
                    ack_state = "not_started"
                    reason = f"Bound plan {plan_sha256[:12]} ready for execution."
                else:
                    next_action = "hold"
                    ack_state = "unknown"
                    reason = "Durable authoritative backend unavailable; run held."
                attempt_row = _create_attempt_row(
                    conn,
                    rdir,
                    attempt_number=1,
                    revision=admitted_revision,
                    subject_ref=subject_ref,
                    oracle_sha256=eff_oracle_sha,
                    plan_sha256=plan_sha256,
                    plan_path=os.path.abspath(plan_path) if plan_path else None,
                    plan_format=plan_format,
                    profile_id=plan_obj.get("profile_id") if plan_format == 2 else "python-json-check/1",
                    stage=plan_obj.get("stage"),
                    scope=plan_obj.get("scope"),
                    obligation_id=plan_obj.get("obligation_id"),
                    run_key=run_key,
                    native_operation_id=op_id,
                    authorization_ref=authorization_ref,
                    execution_state="not_started",
                    effect_certainty="not_requested",
                    acknowledgment_state=ack_state,
                    next_safe_action=next_action,
                    redacted_reason=reason,
                )
                _record_pin(conn, attempt_id=attempt_row["attempt_id"], revision=admitted_revision, kind="plan_sha256", sha256=plan_sha256, locator=p_ref["relative_path"])
                _record_pin(conn, attempt_id=attempt_row["attempt_id"], revision=admitted_revision, kind="subject_ref", sha256=subject_ref, locator=None)
                if eff_oracle_sha:
                    _record_pin(conn, attempt_id=attempt_row["attempt_id"], revision=admitted_revision, kind="oracle_sha256", sha256=eff_oracle_sha, locator=None)
                if eff_exp_art:
                    _record_pin(conn, attempt_id=attempt_row["attempt_id"], revision=admitted_revision, kind="expected_artifact_sha256", sha256=eff_exp_art, locator=None)
                if cand_sha256:
                    _record_pin(conn, attempt_id=attempt_row["attempt_id"], revision=admitted_revision, kind="candidate_sha256", sha256=cand_sha256, locator=None)
                if build_sha256:
                    _record_pin(conn, attempt_id=attempt_row["attempt_id"], revision=admitted_revision, kind="build_receipt_sha256", sha256=build_sha256, locator=None)
                conn.commit()
                _emit_checkpoint_and_event(
                    conn,
                    rdir,
                    stage_id="qa:plan-bind",
                    event_kind="qa.plan.bound.v1",
                    summary=reason,
                    execution_state="not_started",
                    effect_certainty="not_requested",
                    acknowledgment_state=ack_state,
                    next_safe_action=next_action,
                    attempt_id=attempt_row["attempt_id"],
                    native_operation_id=attempt_row["native_operation_id"],
                    revision=admitted_revision,
                    subject_ref=subject_ref,
                    input_refs=input_refs,
                    output_refs=[p_ref],
                    redacted_reason=reason,
                    update_derived_status=True,
                )
            else:
                _emit_checkpoint_and_event(
                    conn,
                    rdir,
                    stage_id="qa:plan-bind",
                    event_kind="qa.workspace.initialized.v1",
                    summary=f"QA workspace run {native_run_id} initialized (awaiting plan bind).",
                    execution_state="not_started",
                    effect_certainty="not_requested",
                    acknowledgment_state="not_started" if writer_eligibility == "eligible_native_owner" else "unknown",
                    next_safe_action="inspect" if writer_eligibility == "eligible_native_owner" else "hold",
                    revision=admitted_revision,
                    subject_ref=subject_ref,
                    update_derived_status=True,
                )
            meta_final = _get_meta(conn)
            manifest = _build_manifest_doc(meta_final)
            return {
                "schema": "sensei.qa.workspace-init/1.0",
                "workspace_id": ws_id,
                "sensei_root": str(root),
                "run_namespace": run_ns,
                "run_dir": str(rdir),
                "native_run_id": native_run_id,
                "repository_id": repository_id,
                "subject_ref": subject_ref,
                "admitted_revision": admitted_revision,
                "oracle_sha256": eff_oracle_sha,
                "plan_sha256": plan_sha256,
                "attempt_id": attempt_row["attempt_id"] if attempt_row else None,
                "native_operation_id": attempt_row["native_operation_id"] if attempt_row else None,
                "writer_eligibility": writer_eligibility,
                "manifest": manifest,
            }
        finally:
            conn.close()


def adopt_native_bundle(
    sensei_root: str | Path,
    *,
    bundle_dir: str | Path,
    repository_id: str,
    native_run_id: str,
    workspace_id: str | None = None,
    export_path: str | None = None,
    report_path: str | None = None,
    oracle_path: str | None = None,
    oracle_sha256: str | None = None,
    candidate_path: str | None = None,
    story_id: str | None = None,
    initiative_id: str | None = None,
    ticket_refs: Sequence[str] = (),
    correlation_id: str | None = None,
    interrupt_during_migration: bool = False,
) -> dict[str, Any]:
    """Non-destructively adopt an existing legacy v1 or v2 QA bundle in place."""
    src_bundle = Path(bundle_dir).resolve()
    _require_regular_non_symlink(src_bundle, allow_missing=False, expect_dir=True)
    fmt, receipt, plan_obj, manifest_obj, plan_sha = _verify_native_bundle_any(src_bundle)

    if oracle_path is not None or oracle_sha256 is not None:
        _require(oracle_path is not None and oracle_sha256 is not None, "invalid_input", "Both oracle_path and oracle_sha256 are required together.")
        assert oracle_path is not None and oracle_sha256 is not None
        _load_and_verify_oracle(oracle_path, oracle_sha256)

    cand_sha256: str | None = None
    if candidate_path is not None:
        cand_obj = loads_strict(read_regular(candidate_path, limit=CAP))
        cand_sha256 = sha256_bytes(canon(cand_obj))
        if fmt == 2 and isinstance(plan_obj.get("candidate"), dict):
            _require(
                cand_obj == plan_obj["candidate"],
                "candidate_mismatch",
                "Supplied candidate does not match adopted plan candidate.",
            )

    root = Path(sensei_root).resolve(strict=False)
    root_doc = _ensure_root_manifest(root, workspace_id=workspace_id)
    ws_id = root_doc["workspace_id"]
    run_ns = derive_run_namespace(native_run_id, repository_id)
    rdir = run_directory(root, run_ns)
    if (rdir / RUN_MANIFEST_FILENAME).exists():
        raise QAError(f"Workspace run already exists: {run_ns}.", code="run_already_exists")

    subject_ref = _extract_subject_ref(plan_obj, plan_sha)
    eff_oracle_sha = oracle_sha256 or (receipt.get("oracle_sha256") if fmt == 2 else None)
    corr_id = correlation_id or f"CORR-{native_run_id}"

    _init_run_dirs(rdir)
    with _acquire_writer_lock(rdir):
        db_path = rdir / INDEX_DB_REL
        conn = _open_db(db_path, readonly=False)
        try:
            _insert_initial_run_meta(
                conn,
                db_path,
                workspace_id=ws_id,
                repository_id=repository_id,
                native_run_id=native_run_id,
                run_namespace=run_ns,
                story_id=story_id,
                initiative_id=initiative_id,
                ticket_refs=ticket_refs,
                correlation_id=corr_id,
                subject_ref=subject_ref,
                admitted_revision=1,
                oracle_sha256=eff_oracle_sha,
                oracle_path=os.path.abspath(oracle_path) if oracle_path else None,
                design_sha256=plan_obj.get("design_sha256") if fmt == 2 else None,
                plan_sha256=plan_sha,
                plan_path=str(src_bundle / "plan.json"),
                plan_format=fmt,
                obligation_id=receipt.get("obligation_id") if fmt == 2 else None,
                scope=receipt.get("scope") if fmt == 2 else None,
                stage=receipt.get("stage") if fmt == 2 else None,
                profile_id=receipt.get("profile_id") if fmt == 2 else "python-json-check/1",
                candidate_sha256=cand_sha256,
                candidate_path=os.path.abspath(candidate_path) if candidate_path else None,
                build_receipt_sha256=None,
                build_receipt_path=None,
                expected_artifact_sha256=_extract_expected_artifact_sha(plan_obj),
                authority_mode="adopted_native",
                writer_eligibility="eligible_native_owner",
                storage_backend=dict(_DEFAULT_STORAGE_BACKEND),
                adopted_from=str(src_bundle),
                migration_state="in_progress",
            )
            _write_manifest(rdir, _get_meta(conn))

            if interrupt_during_migration:
                raise QAError("Simulated interruption during native bundle adoption.", code="interrupted_migration")

            receipt_bytes = read_regular(str(src_bundle / "receipt.json"), limit=CAP)
            manifest_bytes = read_regular(str(src_bundle / "manifest.json"), limit=CAP)
            marker_bytes = read_regular(str(src_bundle / "COMPLETE"), limit=CAP)

            receipt_ref = _store_artifact_blob(
                rdir,
                receipt_bytes,
                kind="native_receipt",
                media_type="application/json",
                producer_run_id=native_run_id,
                schema_version=receipt.get("schema", "sensei.qa.receipt/1.0"),
                subject_ref=subject_ref,
                classification="native_receipt_export",
                provenance="adopted_native_bundle",
            )
            manifest_ref = _store_artifact_blob(
                rdir,
                manifest_bytes,
                kind="bundle_manifest",
                media_type="application/json",
                producer_run_id=native_run_id,
                schema_version=manifest_obj.get("schema", "sensei.qa.manifest/1.0"),
                subject_ref=subject_ref,
                classification="evidence_bundle_ref",
                provenance="adopted_native_bundle",
            )
            output_refs = [receipt_ref, manifest_ref]

            exp_sha = None
            rep_sha = None
            ack_state = "receipt_staged"
            if export_path is not None:
                exp_bytes = read_regular(export_path, limit=CAP)
                exp_sha = sha256_bytes(exp_bytes)
                exp_obj = loads_strict(exp_bytes)
                exp_ref = _store_artifact_blob(
                    rdir,
                    exp_bytes,
                    kind="qa_export",
                    media_type="application/json",
                    producer_run_id=native_run_id,
                    schema_version=exp_obj.get("schema", "sensei.qa/1.0"),
                    subject_ref=subject_ref,
                    classification="redacted_export",
                    provenance="adopted_native_export",
                )
                output_refs.append(exp_ref)
                ack_state = "acknowledged"
            if report_path is not None:
                rep_bytes = read_regular(report_path, limit=CAP)
                rep_sha = sha256_bytes(rep_bytes)

            attempt = _create_attempt_row(
                conn,
                rdir,
                attempt_number=1,
                revision=1,
                subject_ref=subject_ref,
                oracle_sha256=eff_oracle_sha,
                plan_sha256=plan_sha,
                plan_path=str(src_bundle / "plan.json"),
                plan_format=fmt,
                profile_id=receipt.get("profile_id") if fmt == 2 else "python-json-check/1",
                stage=receipt.get("stage") if fmt == 2 else None,
                scope=receipt.get("scope") if fmt == 2 else None,
                obligation_id=receipt.get("obligation_id") if fmt == 2 else None,
                run_key=receipt.get("run_key") if fmt == 2 else sha256_bytes(f"{plan_sha}:{native_run_id}".encode("utf-8")),
                native_operation_id=(receipt.get("operation_id") if fmt == 2 else None) or f"qa-adopted-{native_run_id}",
                bundle_path=str(src_bundle),
                export_dir=str(Path(export_path).parent) if export_path else None,
                execution_state="completed",
                effect_certainty="confirmed",
                acknowledgment_state=ack_state,
                next_safe_action="replay" if ack_state == "acknowledged" else "inspect",
                redacted_reason=f"Non-destructively adopted existing v{fmt} native bundle.",
            )
            conn.execute(
                """UPDATE attempts SET receipt_sha256=?, manifest_sha256=?, marker_sha256=?,
                   export_path=?, report_path=?, export_sha256=?, report_sha256=?, execution_count=1, updated_at=?
                   WHERE attempt_id=?""",
                (
                    sha256_bytes(receipt_bytes),
                    sha256_bytes(manifest_bytes),
                    sha256_bytes(marker_bytes),
                    os.path.abspath(export_path) if export_path else None,
                    os.path.abspath(report_path) if report_path else None,
                    exp_sha,
                    rep_sha,
                    now_iso(),
                    attempt["attempt_id"],
                ),
            )
            _record_pin(conn, attempt_id=attempt["attempt_id"], revision=1, kind="plan_sha256", sha256=plan_sha, locator=None)
            _record_pin(conn, attempt_id=attempt["attempt_id"], revision=1, kind="subject_ref", sha256=subject_ref, locator=None)
            _record_pin(conn, attempt_id=attempt["attempt_id"], revision=1, kind="receipt_sha256", sha256=receipt_ref["sha256"], locator=receipt_ref["relative_path"])
            if eff_oracle_sha:
                _record_pin(conn, attempt_id=attempt["attempt_id"], revision=1, kind="oracle_sha256", sha256=eff_oracle_sha, locator=None)
            if cand_sha256 is not None:
                _record_pin(conn, attempt_id=attempt["attempt_id"], revision=1, kind="candidate_sha256", sha256=cand_sha256, locator=None)
            conn.execute("UPDATE run_meta SET migration_state='completed', updated_at=? WHERE id=1", (now_iso(),))
            conn.commit()

            _emit_checkpoint_and_event(
                conn,
                rdir,
                stage_id="qa:finalize",
                event_kind="qa.bundle.adopted.v1",
                summary=f"Adopted existing v{fmt} native bundle without modifying source.",
                execution_state="completed",
                effect_certainty="confirmed",
                acknowledgment_state=ack_state,
                next_safe_action="replay" if ack_state == "acknowledged" else "inspect",
                attempt_id=attempt["attempt_id"],
                native_operation_id=attempt["native_operation_id"],
                revision=1,
                subject_ref=subject_ref,
                output_refs=output_refs,
                update_derived_status=True,
            )
            return {
                "schema": "sensei.qa.workspace-adopt/1.0",
                "sensei_root": str(root),
                "run_namespace": run_ns,
                "run_dir": str(rdir),
                "adopted_from": str(src_bundle),
                "plan_format": fmt,
                "plan_sha256": plan_sha,
                "attempt_id": attempt["attempt_id"],
                "native_operation_id": attempt["native_operation_id"],
                "receipt_sha256": sha256_bytes(receipt_bytes),
                "manifest_sha256": sha256_bytes(manifest_bytes),
                "marker_sha256": sha256_bytes(marker_bytes),
                "export_sha256": exp_sha,
                "original_bundle_modified": False,
                "migration_state": "completed",
            }
        finally:
            conn.close()


def rollback_workspace_run(sensei_root: str | Path, run_namespace: str) -> dict[str, Any]:
    """Remove ONLY workspace projection directory; never touch external native stores."""
    root = Path(sensei_root).resolve(strict=False)
    rdir = run_directory(root, run_namespace)
    _require_regular_non_symlink(rdir, allow_missing=False, expect_dir=True)
    resolved_root = root.resolve(strict=True)
    resolved_rdir = rdir.resolve(strict=True)
    expected_runs_parent = (resolved_root / PRODUCT_ID / f"v{WORKSPACE_LAYOUT_VERSION}" / "runs").resolve(strict=True)
    _require(
        resolved_rdir.parent == expected_runs_parent and resolved_rdir != resolved_root,
        "unsafe_workspace_path",
        "Rollback target escapes expected run directory layout.",
    )
    _require(
        not (resolved_rdir / WORKSPACE_ROOT_FILENAME).exists(),
        "unsafe_workspace_path",
        "Refusing to rollback a directory containing workspace.v1.json.",
    )
    manifest_file = resolved_rdir / RUN_MANIFEST_FILENAME
    _require(
        manifest_file.is_file() and not manifest_file.is_symlink(),
        "invalid_workspace_contract",
        "Rollback target missing valid run manifest.json.",
    )
    adopted_from = None
    try:
        man = validate_run_manifest(_load_json_no_symlink(manifest_file))
        adopted_from = man["native_store"].get("adopted_from")
    except QAError:
        pass
    shutil.rmtree(resolved_rdir)
    original_exists = Path(adopted_from).exists() if adopted_from else None
    return {
        "schema": "sensei.qa.workspace-rollback/1.0",
        "sensei_root": str(root),
        "run_namespace": run_namespace,
        "removed_projection_dir": str(resolved_rdir),
        "adopted_from": adopted_from,
        "original_store_intact": original_exists,
        "rollback_removes_only_projection": True,
    }


def _verify_attempt_inputs(
    meta: sqlite3.Row,
    attempt: sqlite3.Row,
    *,
    oracle_sha256: str | None = None,
    plan_sha256: str | None = None,
    subject_obj: dict[str, Any] | None = None,
    candidate_obj: dict[str, Any] | None = None,
    expected_artifact_sha256: str | None = None,
) -> None:
    if oracle_sha256 is not None and attempt["oracle_sha256"] is not None:
        _require(
            oracle_sha256 == attempt["oracle_sha256"],
            "oracle_mismatch",
            "Oracle digest changed; authorize a new attempt instead of reusing prior observations.",
        )
    if plan_sha256 is not None and attempt["plan_sha256"] is not None:
        _require(
            plan_sha256 == attempt["plan_sha256"],
            "plan_sha256_mismatch",
            "Plan digest changed; authorize a new attempt instead of reusing prior observations.",
        )
    if subject_obj is not None:
        _require(
            normalized_sha(subject_obj) == attempt["subject_ref"],
            "subject_mismatch",
            "Subject changed; authorize a new attempt instead of reusing prior observations.",
        )
    if candidate_obj is not None and meta["candidate_sha256"] is not None:
        cand_sha = sha256_bytes(canon(candidate_obj))
        _require(
            cand_sha == meta["candidate_sha256"],
            "candidate_mismatch",
            "Candidate changed; authorize a new attempt instead of reusing prior observations.",
        )
    if expected_artifact_sha256 is not None and meta["expected_artifact_sha256"] is not None:
        _require(
            expected_artifact_sha256 == meta["expected_artifact_sha256"],
            "artifact_pin_mismatch",
            "Expected artifact digest changed; authorize a new attempt.",
        )


def _record_bundle_finalization(
    conn: sqlite3.Connection,
    rdir: Path,
    attempt: sqlite3.Row,
    *,
    fresh_execution: bool,
) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any], int]:
    bpath = Path(attempt["bundle_path"])
    fmt, receipt, plan_obj, manifest_obj, plan_sha = _verify_native_bundle_any(bpath, expected_format=attempt["plan_format"])
    _require(plan_sha == attempt["plan_sha256"], "plan_sha256_mismatch", "Finalized bundle plan_sha256 disagrees with attempt pin.")
    if fmt == 2 and attempt["run_key"] is not None:
        _require(receipt.get("run_key") == attempt["run_key"], "run_key_mismatch", "Finalized bundle run_key disagrees with attempt.")

    receipt_bytes = read_regular(str(bpath / "receipt.json"), limit=CAP)
    manifest_bytes = read_regular(str(bpath / "manifest.json"), limit=CAP)
    marker_bytes = read_regular(str(bpath / "COMPLETE"), limit=CAP)

    r_sha = sha256_bytes(receipt_bytes)
    m_sha = sha256_bytes(manifest_bytes)
    k_sha = sha256_bytes(marker_bytes)

    receipt_ref = _store_artifact_blob(
        rdir,
        receipt_bytes,
        kind="native_receipt",
        media_type="application/json",
        producer_run_id=_get_meta(conn)["native_run_id"],
        schema_version=receipt.get("schema", "sensei.qa.receipt/1.0"),
        subject_ref=attempt["subject_ref"],
        classification="native_receipt_export",
        provenance="native_execution" if fresh_execution else "reconciled_native_bundle",
    )
    manifest_ref = _store_artifact_blob(
        rdir,
        manifest_bytes,
        kind="bundle_manifest",
        media_type="application/json",
        producer_run_id=_get_meta(conn)["native_run_id"],
        schema_version=manifest_obj.get("schema", "sensei.qa.manifest/1.0"),
        subject_ref=attempt["subject_ref"],
        classification="evidence_bundle_ref",
        provenance="native_execution" if fresh_execution else "reconciled_native_bundle",
    )
    marker_ref = _store_artifact_blob(
        rdir,
        marker_bytes,
        kind="complete_marker",
        media_type="application/json",
        producer_run_id=_get_meta(conn)["native_run_id"],
        schema_version=loads_strict(marker_bytes).get("schema", "sensei.qa.marker/1.0"),
        subject_ref=attempt["subject_ref"],
        classification="evidence_bundle_ref",
        provenance="native_execution" if fresh_execution else "reconciled_native_bundle",
    )

    ts = now_iso()
    conn.execute(
        """UPDATE attempts SET receipt_sha256=?, manifest_sha256=?, marker_sha256=?,
           execution_state='completed', effect_certainty='confirmed', acknowledgment_state='receipt_staged',
           next_safe_action='resume', redacted_reason=?, updated_at=? WHERE attempt_id=?""",
        (
            r_sha,
            m_sha,
            k_sha,
            f"Bundle finalized with verdict={receipt.get('verdict')}.",
            ts,
            attempt["attempt_id"],
        ),
    )
    _record_pin(conn, attempt_id=attempt["attempt_id"], revision=attempt["revision"], kind="receipt_sha256", sha256=r_sha, locator=receipt_ref["relative_path"])
    _record_pin(conn, attempt_id=attempt["attempt_id"], revision=attempt["revision"], kind="manifest_sha256", sha256=m_sha, locator=manifest_ref["relative_path"])
    _record_pin(conn, attempt_id=attempt["attempt_id"], revision=attempt["revision"], kind="marker_sha256", sha256=k_sha, locator=marker_ref["relative_path"])
    conn.commit()

    _emit_checkpoint_and_event(
        conn,
        rdir,
        stage_id="qa:finalize",
        event_kind="qa.bundle.finalized.v1",
        summary=f"Native bundle finalized (verdict={receipt.get('verdict')}, reconciled={not fresh_execution}).",
        execution_state="completed",
        effect_certainty="confirmed",
        acknowledgment_state="receipt_staged",
        next_safe_action="resume",
        attempt_id=attempt["attempt_id"],
        native_operation_id=attempt["native_operation_id"],
        revision=attempt["revision"],
        subject_ref=attempt["subject_ref"],
        output_refs=[receipt_ref, manifest_ref, marker_ref],
        update_derived_status=True,
    )
    return receipt, plan_obj, manifest_obj, fmt


def _export_artifacts(rdir, meta, attempt, exp_bytes, rep_bytes, gate_decision):
    exp_ref = _store_artifact_blob(
        rdir,
        exp_bytes,
        kind="qa_export",
        media_type="application/json",
        producer_run_id=meta["native_run_id"],
        schema_version=loads_strict(exp_bytes).get("schema", "sensei.qa/2.0"),
        subject_ref=attempt["subject_ref"],
        classification="redacted_export",
        provenance="native_export",
    )
    out_refs = [exp_ref]
    if rep_bytes is not None:
        rep_ref = _store_artifact_blob(
            rdir,
            rep_bytes,
            kind="qa_report",
            media_type="application/json",
            producer_run_id=meta["native_run_id"],
            schema_version=evidence.REPORT_SCHEMA,
            subject_ref=attempt["subject_ref"],
            classification="redacted_export",
            provenance="native_report",
        )
        out_refs.append(rep_ref)

    if gate_decision is not None:
        gate_ref = _store_artifact_blob(
            rdir,
            canon(gate_decision),
            kind="gate_decision",
            media_type="application/json",
            producer_run_id=meta["native_run_id"],
            schema_version=gate_decision["schema"],
            subject_ref=attempt["subject_ref"],
            classification="redacted_export",
            provenance="native_gate",
        )
    else:
        gate_ref = None

    return out_refs, gate_ref


def _acknowledge_export(conn, rdir, attempt, out_refs, gate_ref, gate_decision, *, recovered=False):
    _require((gate_ref is None) == (gate_decision is None)
             and (gate_ref is None or gate_ref["sha256"] == sha256_bytes(canon(gate_decision))),
             "integrity_failure", "Gate decision differs from its retained artifact.")
    exp_sha = out_refs[0]["sha256"]
    rep_sha = out_refs[1]["sha256"] if len(out_refs) > 1 else None
    gate_exit_code = gate_decision["exit_code"] if gate_decision else None
    gate_verdict = gate_decision["verdict"] if gate_decision else None
    conn.execute(
        """UPDATE attempts SET export_sha256=?, report_sha256=?, gate_exit_code=?, gate_verdict=?,
           acknowledgment_state='acknowledged', next_safe_action='replay',
           redacted_reason=?, updated_at=? WHERE attempt_id=?""",
        (
            exp_sha,
            rep_sha,
            gate_exit_code,
            gate_verdict,
            f"Export acknowledged ({exp_sha[:12]}); gate_exit={gate_exit_code}.",
            now_iso(),
            attempt["attempt_id"],
        ),
    )
    conn.commit()
    _emit_checkpoint_and_event(
        conn,
        rdir,
        stage_id="qa:export",
        event_kind="qa.export.ack_recovered.v1" if recovered else "qa.export.acknowledged.v1",
        summary=f"Native export verified and acknowledged ({exp_sha[:12]}).",
        execution_state="completed",
        effect_certainty="confirmed",
        acknowledgment_state="acknowledged",
        next_safe_action="replay",
        attempt_id=attempt["attempt_id"],
        native_operation_id=attempt["native_operation_id"],
        revision=attempt["revision"],
        subject_ref=attempt["subject_ref"],
        output_refs=out_refs,
        update_derived_status=not bool(gate_ref),
    )
    if gate_ref is not None:
        _emit_checkpoint_and_event(
            conn,
            rdir,
            stage_id="qa:gate",
            event_kind="qa.gate.evaluated.v1",
            summary=f"Native gate evaluated (verdict={gate_verdict}, exit={gate_exit_code}).",
            execution_state="completed",
            effect_certainty="confirmed",
            acknowledgment_state="acknowledged",
            next_safe_action="replay",
            attempt_id=attempt["attempt_id"],
            native_operation_id=attempt["native_operation_id"],
            revision=attempt["revision"],
            subject_ref=attempt["subject_ref"],
            output_refs=[gate_ref],
            update_derived_status=True,
        )


def _transfer_pins(conn, attempt):
    rows = conn.execute(
        """SELECT kind, sha256 FROM pins WHERE attempt_id=? AND revision=?
           AND kind IN ('export_sha256','report_sha256','gate_sha256','gate_skipped')""",
        (attempt["attempt_id"], attempt["revision"]),
    ).fetchall()
    pins = {row["kind"]: row["sha256"] for row in rows}
    _require(len(pins) == len(rows), "integrity_failure", "Ambiguous export pins.")
    return pins


def _read_pinned_gate(rdir, pins, verdict, *, plan_format):
    if "gate_sha256" not in pins:
        _require("gate_skipped" in pins and pins["gate_skipped"] == pins.get("export_sha256"),
                 "integrity_failure", "Missing gate decision.")
        return None
    _require("gate_skipped" not in pins, "integrity_failure", "Conflicting gate pins.")
    digest = _require_hex64(pins["gate_sha256"], "gate_sha256", code="integrity_failure")
    raw = read_regular(str(rdir / "artifacts" / "sha256" / digest), limit=CAP)
    _require(sha256_bytes(raw) == digest, "integrity_failure", "Mismatched gate decision.")
    gate = loads_strict(raw)
    _require(isinstance(gate, dict) and plan_format in (1, 2)
             and gate.get("schema") == f"sensei.qa.gate/{plan_format}.0",
             "integrity_failure", "Gate schema disagrees with the plan format.")
    _require(is_int(gate.get("exit_code")) and gate["exit_code"] in (0, 1, 2)
             and gate.get("verdict") == verdict, "integrity_failure", "Gate disagrees with export.")
    return gate


def _verify_acknowledged_gate(conn, rdir, attempt):
    pins = _transfer_pins(conn, attempt)
    events = conn.execute(
        """SELECT e.event_json FROM events e JOIN stages s USING(native_sequence)
           WHERE s.attempt_id=? AND s.revision=? AND e.event_kind='qa.gate.evaluated.v1'""",
        (attempt["attempt_id"], attempt["revision"]),
    ).fetchall()
    if "gate_sha256" not in pins and "gate_skipped" not in pins:
        # A migration imports a native export without evaluating a workspace
        # gate. Later attempts in the same migrated workspace are ordinary runs.
        if (not pins and _get_meta(conn)["migration_state"] == "completed"
                and attempt["attempt_number"] == 1 and attempt["gate_exit_code"] is None):
            return
        # A legacy writer retained the decision in the gate event, before the
        # transfer pin existed. The attempt's exit code alone is insufficient.
        _require(len(events) == 1, "integrity_failure", "Cannot establish the original gate.")
        event = validate_event(loads_strict(events[0]["event_json"]))
        _require(event["subject_ref"] == attempt["subject_ref"]
                 and event["native_operation_id"] == attempt["native_operation_id"]
                 and len(event["artifact_refs"]) == 1, "integrity_failure", "Ambiguous legacy gate.")
        pins["gate_sha256"] = event["artifact_refs"][0]
    elif "gate_sha256" in pins:
        if events:
            _require(len(events) == 1, "integrity_failure", "Ambiguous gate event.")
            event = validate_event(loads_strict(events[0]["event_json"]))
            _require(event["subject_ref"] == attempt["subject_ref"]
                     and event["native_operation_id"] == attempt["native_operation_id"]
                     and event["artifact_refs"] == [pins["gate_sha256"]],
                     "integrity_failure", "Gate event disagrees with pinned gate.")
    else:
        _require(len(events) == 0, "integrity_failure", "Unexpected gate event for skipped gate.")
    _require(pins.get("export_sha256") == attempt["export_sha256"],
             "integrity_failure", "Staged export pin differs from acknowledgment.")
    gate = _read_pinned_gate(rdir, pins, attempt["gate_verdict"], plan_format=attempt["plan_format"])
    _require(attempt["gate_exit_code"] == (gate["exit_code"] if gate else None)
             and attempt["gate_verdict"] == (gate["verdict"] if gate else None),
             "integrity_failure", "Acknowledgment disagrees with original gate.")


def _recover_transfer(conn, rdir, attempt, pins):
    """Never derive the expected digest or the original gate policy from the transfer."""
    required = {"export_sha256"}
    paths = ["export_path"]
    if attempt["plan_format"] == 2:
        required.add("report_sha256")
        paths.append("report_path")
    _require(set(pins) in (required | {"gate_sha256"}, required | {"gate_skipped"}),
             "incomplete_transfer_pins", "Incomplete or conflicting staged export pins.")
    _require(all(attempt[key] and Path(attempt[key]).is_file() for key in paths),
             "incomplete_transfer_files", "Staged export publication is incomplete.")

    meta = _get_meta(conn)
    if attempt["plan_format"] == 2:
        # Compare the same bytes the verifier read against the independent
        # report pin, then retain them without reopening or reserializing.
        exp_bytes, exported, rep_bytes = evidence.verify_export_v2(
            attempt["export_path"], pins["export_sha256"], attempt["bundle_path"],
            report_path=attempt["report_path"],
            return_report_bytes=True,
            expected_pins={
                "plan_sha256": attempt["plan_sha256"],
                "oracle_sha256": attempt["oracle_sha256"],
                "subject_digest": attempt["subject_ref"],
            },
        )
        _require(isinstance(rep_bytes, (bytes, bytearray)), "integrity_failure",
                 "Expected raw report bytes from verifier.")
        _require(sha256_bytes(rep_bytes) == pins["report_sha256"], "integrity_failure",
                 "Verified report differs from its staged bytes.")
    else:
        # Neither the candidate nor the reviewed plan may be inferred from the
        # transferred v1 export. Only task and suite labels come from its pinned bytes.
        _require(meta["candidate_path"] and meta["candidate_sha256"],
                 "missing_native_state", "No independently admitted v1 candidate for recovery.")
        candidate = loads_strict(read_regular(meta["candidate_path"], limit=CAP))
        _require(isinstance(candidate, dict), "invalid_candidate", "Invalid admitted v1 candidate.")
        _verify_attempt_inputs(meta, attempt, candidate_obj=candidate)
        raw = read_regular(attempt["export_path"], limit=CAP)
        _require(sha256_bytes(raw) == pins["export_sha256"], "export_sha256_mismatch", "Changed v1 export.")
        labels = loads_strict(raw)
        _require(isinstance(labels, dict), "invalid_export", "Missing v1 export labels.")
        exp_bytes, exported, _ = _verify_v1_export_local(
            export_path=attempt["export_path"], export_sha256=pins["export_sha256"],
            bundle_dir=attempt["bundle_path"], candidate_obj=candidate, plan_sha256=attempt["plan_sha256"],
            task_id=labels.get("task_id"), suite=labels.get("suite"),
        )
        rep_bytes = None
    _require(exported.get("verdict") in ("passed", "failed", "incomplete"),
             "invalid_export", "Missing or invalid native verdict.")
    gate = _read_pinned_gate(rdir, pins, exported["verdict"], plan_format=attempt["plan_format"])
    out_refs, gate_ref = _export_artifacts(rdir, meta, attempt, exp_bytes, rep_bytes, gate)
    _acknowledge_export(conn, rdir, attempt, out_refs, gate_ref, gate, recovered=True)
    return {
        "attempt_id": attempt["attempt_id"],
        "native_operation_id": attempt["native_operation_id"],
        "action": "recovered_export_ack",
        "execution_state": "completed",
        "effect_certainty": "confirmed",
        "acknowledgment_state": "acknowledged",
        "next_safe_action": "replay",
        "export_sha256": pins["export_sha256"],
        "report_sha256": pins.get("report_sha256"),
        "gate_exit_code": gate["exit_code"] if gate else None,
        "gate_verdict": gate["verdict"] if gate else None,
        "checks_dispatched": 0,
    }


def _reconcile_attempt_locked(
    conn: sqlite3.Connection,
    rdir: Path,
    attempt: sqlite3.Row,
    *,
    journal_path: str | None = None,
) -> dict[str, Any]:
    """Reconcile a single active attempt against on-disk native artifacts."""
    state = attempt["acknowledgment_state"]
    bpath = Path(attempt["bundle_path"]) if attempt["bundle_path"] else None
    cleanup_result = None

    if state == "not_started":
        return {
            "attempt_id": attempt["attempt_id"],
            "native_operation_id": attempt["native_operation_id"],
            "action": "ready",
            "execution_state": "not_started",
            "effect_certainty": "not_requested",
            "acknowledgment_state": "not_started",
            "next_safe_action": "resume",
            "checks_dispatched": 0,
        }

    if state == "intent_committed":
        if bpath is None or not bpath.exists():
            ts = now_iso()
            conn.execute(
                """UPDATE attempts SET execution_state='not_started', effect_certainty='not_sent',
                   next_safe_action='resume', redacted_reason=?, updated_at=? WHERE attempt_id=?""",
                ("Verified no native bundle created after intent; safe to execute original attempt.", ts, attempt["attempt_id"]),
            )
            conn.commit()
            _emit_checkpoint_and_event(
                conn,
                rdir,
                stage_id="qa:run",
                event_kind="qa.reconcile.not_sent.v1",
                summary="Reconciled intent_committed with no bundle on disk (effect=not_sent).",
                execution_state="not_started",
                effect_certainty="not_sent",
                acknowledgment_state="intent_committed",
                next_safe_action="resume",
                attempt_id=attempt["attempt_id"],
                native_operation_id=attempt["native_operation_id"],
                revision=attempt["revision"],
                subject_ref=attempt["subject_ref"],
            )
            return {
                "attempt_id": attempt["attempt_id"],
                "native_operation_id": attempt["native_operation_id"],
                "action": "reconciled_not_sent",
                "execution_state": "not_started",
                "effect_certainty": "not_sent",
                "acknowledgment_state": "intent_committed",
                "next_safe_action": "resume",
                "checks_dispatched": 0,
            }
        # Unexpected bundle exists — fall through to dispatched_unacknowledged reconciliation.
        state = "dispatched_unacknowledged"

    if state == "dispatched_unacknowledged":
        if bpath is not None and (bpath / "COMPLETE").is_file():
            try:
                receipt, _, _, _ = _record_bundle_finalization(conn, rdir, attempt, fresh_execution=False)
                return {
                    "attempt_id": attempt["attempt_id"],
                    "native_operation_id": attempt["native_operation_id"],
                    "action": "recovered_completed_bundle",
                    "execution_state": "completed",
                    "effect_certainty": "confirmed",
                    "acknowledgment_state": "receipt_staged",
                    "next_safe_action": "resume",
                    "verdict": receipt.get("verdict"),
                    "checks_dispatched": 0,
                }
            except QAError as exc:
                reason = f"Bundle COMPLETE marker present but verification failed: {exc.code}"
        else:
            reason = "Execution interrupted or native bundle incomplete; holding (no blind rerun)."

        eff_journal = journal_path or attempt["journal_path"]
        if eff_journal and Path(eff_journal).is_file():
            try:
                jobj = loads_strict(read_regular(eff_journal, limit=CAP))
                if jobj.get("schema") == "sensei.qa.installed-package-journal/1.0":
                    from .profiles.installed_package import reconcile_installed_package  # noqa: PLC0415
                    cleanup_result = reconcile_installed_package(eff_journal)
                elif jobj.get("schema") == "sensei.qa.container-journal/1.0":
                    from .profiles.container_service import ContainerLifecycleController, DockerEngine  # noqa: PLC0415
                    cleanup_result = ContainerLifecycleController(DockerEngine()).reconcile(eff_journal)
            except Exception as exc:
                cleanup_result = {"cleanup_status": "unresolved", "error": str(exc)[:256]}

        ts = now_iso()
        conn.execute(
            """UPDATE attempts SET execution_state='unknown', effect_certainty='unknown',
               acknowledgment_state='unknown', next_safe_action='hold', journal_path=?,
               redacted_reason=?, updated_at=? WHERE attempt_id=?""",
            (eff_journal, reason[:512], ts, attempt["attempt_id"]),
        )
        conn.commit()
        _emit_checkpoint_and_event(
            conn,
            rdir,
            stage_id="qa:run",
            event_kind="qa.reconcile.held.v1",
            summary=reason[:512],
            execution_state="unknown",
            effect_certainty="unknown",
            acknowledgment_state="unknown",
            next_safe_action="hold",
            attempt_id=attempt["attempt_id"],
            native_operation_id=attempt["native_operation_id"],
            revision=attempt["revision"],
            subject_ref=attempt["subject_ref"],
            redacted_reason=reason[:512],
        )
        return {
            "attempt_id": attempt["attempt_id"],
            "native_operation_id": attempt["native_operation_id"],
            "action": "held",
            "execution_state": "unknown",
            "effect_certainty": "unknown",
            "acknowledgment_state": "unknown",
            "next_safe_action": "hold",
            "cleanup_result": cleanup_result,
            "checks_dispatched": 0,
        }

    if state == "receipt_staged":
        if bpath is None or not bpath.exists():
            return _hold_missing_native(conn, rdir, attempt, "Native bundle missing for staged receipt; holding.")
        try:
            _verify_native_bundle_any(bpath, expected_format=attempt["plan_format"])
            for filename, key in (("receipt.json", "receipt_sha256"), ("manifest.json", "manifest_sha256"),
                                  ("COMPLETE", "marker_sha256")):
                _require(fp(str(bpath / filename))[0] == attempt[key], "integrity_failure",
                         "Staged bundle no longer matches its confirmed observations.")
        except (OSError, QAError) as exc:
            code = exc.code if isinstance(exc, QAError) else "missing_native_state"
            return _hold_missing_native(conn, rdir, attempt, f"Native bundle verification failed: {code}")

        try:
            pins = _transfer_pins(conn, attempt)
            if pins:
                # A committed publication intent is the only entry to transfer recovery.
                return _recover_transfer(conn, rdir, attempt, pins)
            if any(attempt[key] and Path(attempt[key]).exists() for key in ("export_path", "report_path")):
                return _hold_missing_native(conn, rdir, attempt, "Unpinned transfer files cannot be acknowledged.")
        except (OSError, QAError) as exc:
            code = exc.code if isinstance(exc, QAError) else "missing_native_state"
            return _hold_missing_native(conn, rdir, attempt, f"Cannot recover staged transfer: {code}")
        return {
            "attempt_id": attempt["attempt_id"],
            "native_operation_id": attempt["native_operation_id"],
            "action": "ready_for_export",
            "execution_state": "completed",
            "effect_certainty": "confirmed",
            "acknowledgment_state": "receipt_staged",
            "next_safe_action": "resume",
            "checks_dispatched": 0,
        }

    if state == "acknowledged":
        if bpath is None or not bpath.exists():
            return _hold_missing_native(conn, rdir, attempt, "Native bundle missing for acknowledged attempt; holding.")
        try:
            _verify_native_bundle_any(bpath, expected_format=attempt["plan_format"])
            if not attempt["export_path"] or not attempt["export_sha256"]:
                raise QAError(
                    "Acknowledged attempt missing export_path or export_sha256.",
                    code="missing_native_state",
                )
            exp_bytes = read_regular(attempt["export_path"], limit=CAP)
            _require(sha256_bytes(exp_bytes) == attempt["export_sha256"], "export_sha256_mismatch", "Export digest mismatch.")
            _verify_acknowledged_gate(conn, rdir, attempt)
        except (QAError, FileNotFoundError) as exc:
            code = exc.code if isinstance(exc, QAError) else "missing_native_state"
            return _hold_missing_native(conn, rdir, attempt, f"Acknowledged native evidence unavailable or corrupt: {code}")
        return {
            "attempt_id": attempt["attempt_id"],
            "native_operation_id": attempt["native_operation_id"],
            "action": "verified_replayable",
            "gate_exit_code": attempt["gate_exit_code"],
            "gate_verdict": attempt["gate_verdict"],
            "execution_state": "completed",
            "effect_certainty": "confirmed",
            "acknowledgment_state": "acknowledged",
            "next_safe_action": "replay",
            "export_sha256": attempt["export_sha256"],
            "checks_dispatched": 0,
        }

    return {
        "attempt_id": attempt["attempt_id"],
        "native_operation_id": attempt["native_operation_id"],
        "action": "held",
        "execution_state": attempt["execution_state"],
        "effect_certainty": attempt["effect_certainty"],
        "acknowledgment_state": attempt["acknowledgment_state"],
        "next_safe_action": "hold",
        "checks_dispatched": 0,
    }


def _hold_missing_native(conn: sqlite3.Connection, rdir: Path, attempt: sqlite3.Row, reason: str) -> dict[str, Any]:
    ts = now_iso()
    conn.execute(
        """UPDATE attempts SET execution_state='unknown', effect_certainty='unknown',
           acknowledgment_state='unknown', next_safe_action='hold', redacted_reason=?, updated_at=?
           WHERE attempt_id=?""",
        (reason[:512], ts, attempt["attempt_id"]),
    )
    conn.commit()
    _emit_checkpoint_and_event(
        conn,
        rdir,
        stage_id="qa:finalize",
        event_kind="qa.evidence.held.v1",
        summary=reason[:512],
        execution_state="unknown",
        effect_certainty="unknown",
        acknowledgment_state="unknown",
        next_safe_action="hold",
        attempt_id=attempt["attempt_id"],
        native_operation_id=attempt["native_operation_id"],
        revision=attempt["revision"],
        subject_ref=attempt["subject_ref"],
        redacted_reason=reason[:512],
    )
    return {
        "attempt_id": attempt["attempt_id"],
        "native_operation_id": attempt["native_operation_id"],
        "action": "held",
        "execution_state": "unknown",
        "effect_certainty": "unknown",
        "acknowledgment_state": "unknown",
        "next_safe_action": "hold",
        "reason": reason[:512],
        "checks_dispatched": 0,
    }


def reconcile_workspace_run(
    sensei_root: str | Path,
    run_namespace: str,
    *,
    journal_path: str | None = None,
) -> dict[str, Any]:
    """Reconcile the active attempt against real on-disk native state."""
    root = Path(sensei_root).resolve(strict=False)
    rdir = run_directory(root, run_namespace)
    _require_regular_non_symlink(rdir, allow_missing=False, expect_dir=True)
    with _acquire_writer_lock(rdir):
        db_path = rdir / INDEX_DB_REL
        conn = _open_db(db_path, readonly=False)
        try:
            meta = _get_meta(conn)
            _assert_writer_eligible(rdir, meta, db_path)
            attempt = _latest_active_attempt(conn)
            _require(attempt is not None, "no_active_attempt", "No active attempt found to reconcile.")
            assert attempt is not None
            res = _reconcile_attempt_locked(conn, rdir, attempt, journal_path=journal_path)
            res["schema"] = "sensei.qa.workspace-reconcile/1.0"
            res["run_namespace"] = run_namespace
            return res
        finally:
            conn.close()


def run_workspace_attempt(
    sensei_root: str | Path,
    run_namespace: str,
    *,
    plan_path: str | None = None,
    plan_sha256: str | None = None,
    oracle_sha256: str | None = None,
    subject_obj: dict[str, Any] | None = None,
    candidate_obj: dict[str, Any] | None = None,
    expected_artifact_sha256: str | None = None,
    captures_dir: str | None = None,
    build_receipt: dict[str, Any] | None = None,
    trusted_policy: dict[str, Any] | None = None,
    expected_subject: dict[str, Any] | None = None,
    task_id: str | None = None,
    suite: str | None = None,
    do_export: bool = True,
    do_gate: bool = True,
    require_lineage: bool = True,
    allow_unverified_lineage: bool = False,
    formal_results: Sequence[dict[str, Any]] | None = None,
    runner_override=None,
    fault_inject: str | None = None,
) -> dict[str, Any]:
    """Execute, resume, or replay the active QA workspace attempt safely.

    Never reruns a completed bundle, never silently retries unknown execution,
    and refuses changed oracle/plan/subject/candidate without an authorized new attempt.
    """
    root = Path(sensei_root).resolve(strict=False)
    rdir = run_directory(root, run_namespace)
    _require_regular_non_symlink(rdir, allow_missing=False, expect_dir=True)
    with _acquire_writer_lock(rdir):
        db_path = rdir / INDEX_DB_REL
        conn = _open_db(db_path, readonly=False)
        try:
            meta = _get_meta(conn)
            _assert_writer_eligible(rdir, meta, db_path)
            attempt = _latest_active_attempt(conn)
            _require(attempt is not None, "no_active_attempt", "No active attempt bound; initialize or authorize an attempt first.")
            assert attempt is not None

            _verify_attempt_inputs(
                meta,
                attempt,
                oracle_sha256=oracle_sha256,
                plan_sha256=plan_sha256,
                subject_obj=subject_obj or expected_subject,
                candidate_obj=candidate_obj,
                expected_artifact_sha256=expected_artifact_sha256,
            )

            eff_plan_path = plan_path or attempt["plan_path"]
            eff_plan_sha = plan_sha256 or attempt["plan_sha256"]
            _require(eff_plan_path is not None and eff_plan_sha is not None, "invalid_plan", "Attempt has no bound plan.")
            assert eff_plan_path is not None and eff_plan_sha is not None

            # Verify stored plan bytes still match pin before any action.
            _, plan_obj, plan_fmt = _load_and_verify_plan(eff_plan_path, eff_plan_sha, attempt["oracle_sha256"])

            # Check the admitted inputs before dispatch or reuse, including implicit file inputs.
            gate_oracle_bytes = None
            if meta["oracle_path"]:
                try:
                    gate_oracle_bytes, _ = _load_and_verify_oracle(meta["oracle_path"], attempt["oracle_sha256"])
                except FileNotFoundError as exc:
                    raise QAError("Admitted oracle is missing.", code="missing_native_state") from exc
            if meta["build_receipt_path"]:
                try:
                    receipt_bytes = read_regular(meta["build_receipt_path"], limit=CAP)
                except FileNotFoundError as exc:
                    raise QAError("Admitted build receipt is missing.", code="missing_native_state") from exc
                _require(sha256_bytes(receipt_bytes) == meta["build_receipt_sha256"],
                         "build_receipt_mismatch", "Build receipt differs from admitted bytes.")
                admitted = loads_strict(receipt_bytes)
                _require(build_receipt is None or canon(build_receipt) == canon(admitted),
                         "build_receipt_mismatch", "Supplied build receipt differs from admitted receipt.")
                build_receipt = admitted
            if candidate_obj is None and meta["candidate_path"] and Path(meta["candidate_path"]).is_file():
                candidate_obj = loads_strict(read_regular(meta["candidate_path"], limit=CAP))
                _verify_attempt_inputs(meta, attempt, candidate_obj=candidate_obj)

            state = attempt["acknowledgment_state"]
            checks_dispatched = 0
            replayed = False

            # Hold check
            if state == "unknown" or attempt["next_safe_action"] == "hold":
                raise QAError(
                    f"Attempt {attempt['attempt_id']} is held ({attempt['redacted_reason']}); reconcile or authorize a new attempt.",
                    code="attempt_held",
                )

            # Reconcile ambiguous in-flight execution BEFORE doing anything else
            if state in ("dispatched_unacknowledged", "receipt_staged"):
                rec = _reconcile_attempt_locked(conn, rdir, attempt)
                if rec["action"] == "held":
                    raise QAError(
                        f"Interrupted attempt {attempt['attempt_id']} could not be confirmed complete and is now held.",
                        code="attempt_held_requires_reconcile_or_new_attempt",
                        details=rec,
                    )
                attempt = conn.execute("SELECT * FROM attempts WHERE attempt_id=?", (attempt["attempt_id"],)).fetchone()
                state = attempt["acknowledgment_state"]

            # Replay completed acknowledged attempt with ZERO check dispatches
            if state == "acknowledged":
                bpath = Path(attempt["bundle_path"])
                if not bpath.exists():
                    _hold_missing_native(conn, rdir, attempt, "Native bundle missing on replay; holding.")
                    raise QAError("Native bundle missing; index alone cannot establish pass.", code="missing_native_state")
                try:
                    _verify_native_bundle_any(bpath, expected_format=plan_fmt)
                    exp_path = attempt["export_path"]
                    exp_sha = attempt["export_sha256"]
                    if not exp_path or not exp_sha:
                        raise QAError(
                            "Acknowledged attempt is missing export_path or export_sha256; cannot replay unverified export.",
                            code="missing_native_state",
                        )
                    _verify_acknowledged_gate(conn, rdir, attempt)
                    if plan_fmt == 2:
                        _, exported_obj, _ = evidence.verify_export_v2(
                            exp_path,
                            exp_sha,
                            str(bpath),
                            report_path=attempt["report_path"],
                            expected_pins={
                                "plan_sha256": eff_plan_sha,
                                "oracle_sha256": attempt["oracle_sha256"],
                                "subject_digest": attempt["subject_ref"],
                            },
                            captures_dir=captures_dir,
                            build_receipt=build_receipt,
                            trusted_policy=trusted_policy,
                            expected_subject=expected_subject or subject_obj or plan_obj.get("subject"),
                        )
                    else:
                        _require(candidate_obj is not None, "candidate_required", "v1 replay verification requires candidate.")
                        _, exported_obj, _ = _verify_v1_export_local(
                            export_path=exp_path,
                            export_sha256=exp_sha,
                            bundle_dir=str(bpath),
                            candidate_obj=candidate_obj,
                            plan_sha256=eff_plan_sha,
                            task_id=task_id or "qa",
                            suite=suite or "default",
                        )
                    _require(attempt["gate_verdict"] is None or exported_obj.get("verdict") == attempt["gate_verdict"],
                             "integrity_failure", "Acknowledged verdict disagrees with verified export.")
                except FileNotFoundError as exc:
                    _hold_missing_native(conn, rdir, attempt, f"Replay native file missing: {exc}")
                    raise QAError(f"Replay native file missing: {exc}", code="missing_native_state") from exc
                except QAError as exc:
                    evidence_loss_codes = {
                        "missing_native_state",
                        "invalid_bundle",
                        "export_sha256_mismatch",
                        "report_mismatch",
                        "export_report_mismatch",
                        "corrupt_event_log",
                        "conflicting_markers",
                        "unfinished_bundle",
                        "unsafe_path",
                        "symlink_rejected",
                        "path_escape",
                        "integrity_failure",
                    }
                    if exc.code in evidence_loss_codes or exc.code.startswith("artifact_"):
                        _hold_missing_native(conn, rdir, attempt, f"Replay verification failed: {exc}")
                    raise
                replayed = True
                return {
                    "schema": "sensei.qa.workspace-run/1.0",
                    "action": "replayed",
                    "replayed": True,
                    "checks_dispatched": 0,
                    "execution_count": attempt["execution_count"],
                    "run_namespace": run_namespace,
                    "attempt_id": attempt["attempt_id"],
                    "native_operation_id": attempt["native_operation_id"],
                    "run_key": attempt["run_key"],
                    "oracle_sha256": attempt["oracle_sha256"],
                    "plan_sha256": eff_plan_sha,
                    "subject_ref": attempt["subject_ref"],
                    "bundle_path": attempt["bundle_path"],
                    "export_path": attempt["export_path"],
                    "report_path": attempt["report_path"],
                    "export_sha256": attempt["export_sha256"],
                    "report_sha256": attempt["report_sha256"],
                    "receipt_sha256": attempt["receipt_sha256"],
                    "manifest_sha256": attempt["manifest_sha256"],
                    "marker_sha256": attempt["marker_sha256"],
                    "gate_exit_code": attempt["gate_exit_code"],
                    "gate_verdict": attempt["gate_verdict"],
                    "acknowledgment_state": attempt["acknowledgment_state"],
                    "next_safe_action": attempt["next_safe_action"],
                }

            # Phase 1: not_started -> intent_committed -> dispatch -> finalize
            if state in ("not_started", "intent_committed"):
                bpath = Path(attempt["bundle_path"])
                if state == "not_started":
                    ts = now_iso()
                    conn.execute(
                        """UPDATE attempts SET acknowledgment_state='intent_committed',
                           effect_certainty='not_sent', next_safe_action='reconcile',
                           redacted_reason='Pre-launch intent committed.', updated_at=?
                           WHERE attempt_id=?""",
                        (ts, attempt["attempt_id"]),
                    )
                    conn.commit()
                    _emit_checkpoint_and_event(
                        conn,
                        rdir,
                        stage_id="qa:run",
                        event_kind="qa.run.intent.v1",
                        summary="Pre-launch intent committed before check dispatch.",
                        execution_state="not_started",
                        effect_certainty="not_sent",
                        acknowledgment_state="intent_committed",
                        next_safe_action="reconcile",
                        attempt_id=attempt["attempt_id"],
                        native_operation_id=attempt["native_operation_id"],
                        revision=attempt["revision"],
                        subject_ref=attempt["subject_ref"],
                    )
                    if fault_inject == "after_intent_before_launch":
                        raise QAError("Simulated interruption after intent before launch.", code="simulated_interrupt")

                if bpath.exists():
                    # Bundle appeared unexpectedly after intent; reconcile instead of launching.
                    conn.execute(
                        "UPDATE attempts SET acknowledgment_state='dispatched_unacknowledged', updated_at=? WHERE attempt_id=?",
                        (now_iso(), attempt["attempt_id"]),
                    )
                    conn.commit()
                    attempt = conn.execute("SELECT * FROM attempts WHERE attempt_id=?", (attempt["attempt_id"],)).fetchone()
                    rec = _reconcile_attempt_locked(conn, rdir, attempt)
                    if rec["action"] == "held":
                        raise QAError("Unexpected incomplete bundle after intent; holding.", code="attempt_held", details=rec)
                    attempt = conn.execute("SELECT * FROM attempts WHERE attempt_id=?", (attempt["attempt_id"],)).fetchone()
                    state = attempt["acknowledgment_state"]
                else:
                    # Commit dispatch reservation BEFORE invoking native runner.
                    ts = now_iso()
                    new_exec_count = int(attempt["execution_count"]) + 1
                    conn.execute(
                        """UPDATE attempts SET execution_state='running', effect_certainty='pending',
                           acknowledgment_state='dispatched_unacknowledged', next_safe_action='reconcile',
                           execution_count=?, redacted_reason='Native check execution dispatched.', updated_at=?
                           WHERE attempt_id=?""",
                        (new_exec_count, ts, attempt["attempt_id"]),
                    )
                    conn.commit()
                    checks_dispatched = 1
                    _emit_checkpoint_and_event(
                        conn,
                        rdir,
                        stage_id="qa:run",
                        event_kind="qa.run.dispatched.v1",
                        summary=f"Native v{plan_fmt} check execution dispatched (attempt #{attempt['attempt_number']}).",
                        execution_state="running",
                        effect_certainty="pending",
                        acknowledgment_state="dispatched_unacknowledged",
                        next_safe_action="reconcile",
                        attempt_id=attempt["attempt_id"],
                        native_operation_id=attempt["native_operation_id"],
                        revision=attempt["revision"],
                        subject_ref=attempt["subject_ref"],
                    )

                    if fault_inject == "during_check":
                        # Leave realistic unfinished native bundle (IN_PROGRESS + plan.json, no COMPLETE).
                        _mkdir_p_0700(bpath)
                        _mkdir_p_0700(bpath / "evidence")
                        plan_bytes = read_regular(eff_plan_path, limit=PLAN_CAP)
                        write_exclusive(str(bpath / "plan.json"), plan_bytes, mode=0o600)
                        write_exclusive(
                            str(bpath / "IN_PROGRESS"),
                            canon({
                                "schema": evidence.MARKER_SCHEMA if plan_fmt == 2 else None,
                                "version": plan_fmt,
                                "kind": "qa_run_marker",
                                "state": "running",
                                "started_at": ts,
                                "plan_sha256": eff_plan_sha,
                                "run_key": attempt["run_key"],
                            }),
                            mode=0o600,
                        )
                        raise QAError("Simulated interruption during check execution.", code="simulated_interrupt")

                    if plan_fmt == 2:
                        evidence.run_v2_plan(
                            eff_plan_path,
                            eff_plan_sha,
                            str(bpath),
                            captures_dir=captures_dir,
                            runner_override=runner_override,
                        )
                    else:
                        _run_v1_plan_bytes(eff_plan_path, eff_plan_sha, str(bpath))

                    if fault_inject == "after_bundle_before_finalize":
                        raise QAError("Simulated interruption after COMPLETE bundle before finalize.", code="simulated_interrupt")

                    attempt = conn.execute("SELECT * FROM attempts WHERE attempt_id=?", (attempt["attempt_id"],)).fetchone()
                    _record_bundle_finalization(conn, rdir, attempt, fresh_execution=True)
                    attempt = conn.execute("SELECT * FROM attempts WHERE attempt_id=?", (attempt["attempt_id"],)).fetchone()
                    state = attempt["acknowledgment_state"]
                    if fault_inject == "after_finalize_before_export":
                        raise QAError("Simulated interruption after finalize before export.", code="simulated_interrupt")

            # Phase 2: receipt_staged -> idempotent export -> gate
            export_sha = attempt["export_sha256"]
            report_sha = attempt["report_sha256"]
            gate_exit_code = attempt["gate_exit_code"]
            gate_verdict = attempt["gate_verdict"]
            gate_decision = None

            if state == "receipt_staged" and do_export:
                _require(not _transfer_pins(conn, attempt), "integrity_failure",
                         "A staged transfer already exists for this attempt.")
                bpath = Path(attempt["bundle_path"])
                exp_dir = Path(attempt["export_dir"])
                exp_path = Path(attempt["export_path"])
                rep_path = Path(attempt["report_path"])

                _mkdir_p_0700(exp_dir)
                if plan_fmt == 2:
                    with tempfile.TemporaryDirectory(dir=exp_dir) as stage:
                        exp_bytes, export_obj, rep_bytes, _ = evidence.export_v2(
                            str(bpath),
                            stage,
                            task_id=task_id if task_id is not None else plan_obj.get("task_id"),
                            suite=suite if suite is not None else plan_obj.get("suite"),
                            captures_dir=captures_dir,
                            build_receipt=build_receipt,
                            trusted_policy=trusted_policy,
                            expected_subject=expected_subject or subject_obj or plan_obj.get("subject"),
                            expected_stage=attempt["stage"],
                            expected_operation=attempt["native_operation_id"],
                        )
                else:
                    qas = _import_v1_module()
                    receipt_v1, plan_v1, _ = qas.verify_bundle(str(bpath))
                    if candidate_obj is None:
                        raise QAError("v1 export requires candidate_path/candidate_obj.", code="candidate_required")
                    shared = qas.validate("candidate", candidate_obj)
                    if shared != qas.common_candidate(plan_v1, shared["base_commit"]):
                        raise QAError("shared candidate does not match QA source/fixture/environment", code="candidate_mismatch")
                    export_obj = qas.native_export(str(bpath), receipt_v1, shared, task_id or "qa", suite or "default")
                    exp_bytes = canon(export_obj)
                    rep_bytes = None

                # Gate evaluation
                if do_gate:
                    if plan_fmt == 2:
                        rep_obj_for_gate = loads_strict(rep_bytes) if rep_bytes else loads_strict(exp_bytes)
                        effective_require_lineage = False if allow_unverified_lineage else bool(require_lineage)
                        gate_decision = evidence.gate_v2(
                            rep_obj_for_gate,
                            require_lineage=effective_require_lineage,
                            allow_unverified_lineage=allow_unverified_lineage,
                            formal_results=list(formal_results) if formal_results is not None else None,
                            oracle_bytes=gate_oracle_bytes,
                        )
                        gate_exit_code = int(gate_decision["exit_code"])
                        gate_verdict = str(gate_decision["verdict"])
                    else:
                        qas = _import_v1_module()
                        v1_verdict = export_obj["verdict"]
                        gate_exit_code = int(qas.code_of(v1_verdict))
                        gate_verdict = str(v1_verdict)
                        gate_decision = {
                            "schema": "sensei.qa.gate/1.0",
                            "exit_code": gate_exit_code,
                            "verdict": gate_verdict,
                        }

                # Commit a private decision and independent digests before publishing
                # either file. A skipped gate is explicit and bound to this export.
                out_refs, gate_ref = _export_artifacts(rdir, meta, attempt, exp_bytes, rep_bytes, gate_decision)
                export_sha = out_refs[0]["sha256"]
                report_sha = out_refs[1]["sha256"] if rep_bytes is not None else None
                pins = [("export_sha256", out_refs[0])]
                if rep_bytes is not None:
                    pins.append(("report_sha256", out_refs[1]))
                pins.append(("gate_sha256", gate_ref) if gate_ref else ("gate_skipped", out_refs[0]))
                for kind, ref in pins:
                    _record_pin(conn, attempt_id=attempt["attempt_id"], revision=attempt["revision"],
                                kind=kind, sha256=ref["sha256"], locator=ref["relative_path"])
                conn.commit()
                if rep_bytes is not None:
                    write_exclusive(str(rep_path), rep_bytes, mode=0o600)
                write_exclusive(str(exp_path), exp_bytes, mode=0o600)
                if fault_inject == "after_export_lost_ack":
                    raise QAError("Simulated lost acknowledgment after export write.", code="simulated_interrupt")
                _acknowledge_export(conn, rdir, attempt, out_refs, gate_ref, gate_decision)

            updated = conn.execute("SELECT * FROM attempts WHERE attempt_id=?", (attempt["attempt_id"],)).fetchone()
            return {
                "schema": "sensei.qa.workspace-run/1.0",
                "action": "executed" if checks_dispatched else "finalized_or_exported",
                "replayed": replayed,
                "checks_dispatched": checks_dispatched,
                "execution_count": updated["execution_count"],
                "run_namespace": run_namespace,
                "attempt_id": updated["attempt_id"],
                "native_operation_id": updated["native_operation_id"],
                "run_key": updated["run_key"],
                "oracle_sha256": updated["oracle_sha256"],
                "plan_sha256": updated["plan_sha256"],
                "subject_ref": updated["subject_ref"],
                "bundle_path": updated["bundle_path"],
                "export_path": updated["export_path"] if do_export else None,
                "report_path": updated["report_path"] if do_export else None,
                "export_sha256": export_sha,
                "report_sha256": report_sha,
                "receipt_sha256": updated["receipt_sha256"],
                "manifest_sha256": updated["manifest_sha256"],
                "marker_sha256": updated["marker_sha256"],
                "gate_exit_code": gate_exit_code,
                "gate_verdict": gate_verdict,
                "gate_decision": gate_decision,
                "acknowledgment_state": updated["acknowledgment_state"],
                "next_safe_action": updated["next_safe_action"],
            }
        finally:
            conn.close()


def authorize_new_attempt(
    sensei_root: str | Path,
    run_namespace: str,
    *,
    authorization_ref: str,
    oracle_path: str | None = None,
    oracle_sha256: str | None = None,
    plan_path: str | None = None,
    plan_sha256: str | None = None,
    subject_path: str | None = None,
    candidate_path: str | None = None,
    build_receipt_path: str | None = None,
    expected_artifact_sha256: str | None = None,
) -> dict[str, Any]:
    """Explicitly authorize a fresh attempt with new IDs while retaining prior records."""
    _require_nonempty_str(authorization_ref, "authorization_ref", max_len=256, code="authorization_required")
    root = Path(sensei_root).resolve(strict=False)
    rdir = run_directory(root, run_namespace)
    _require_regular_non_symlink(rdir, allow_missing=False, expect_dir=True)
    with _acquire_writer_lock(rdir):
        db_path = rdir / INDEX_DB_REL
        conn = _open_db(db_path, readonly=False)
        try:
            meta = _get_meta(conn)
            _assert_writer_eligible(rdir, meta, db_path)
            prev = _latest_active_attempt(conn)
            max_num_row = conn.execute("SELECT COALESCE(MAX(attempt_number), 0) AS n FROM attempts").fetchone()
            next_num = int(max_num_row["n"]) + 1

            new_oracle_sha = meta["oracle_sha256"]
            new_oracle_path = meta["oracle_path"]
            new_design_sha = meta["design_sha256"]
            new_plan_sha = meta["plan_sha256"]
            new_plan_path = meta["plan_path"]
            new_plan_fmt = meta["plan_format"]
            new_subject_ref = meta["subject_ref"]
            new_cand_sha = meta["candidate_sha256"]
            new_cand_path = meta["candidate_path"]
            new_build_sha = meta["build_receipt_sha256"]
            new_build_path = meta["build_receipt_path"]
            new_exp_art = meta["expected_artifact_sha256"]
            new_obl = meta["obligation_id"]
            new_scope = meta["scope"]
            new_stage = meta["stage"]
            new_prof = meta["profile_id"]
            revision = int(meta["admitted_revision"])
            revision_changed = False

            extra_refs: list[dict[str, Any]] = []

            if oracle_path is not None or oracle_sha256 is not None:
                _require(oracle_path is not None and oracle_sha256 is not None, "invalid_input", "Both oracle_path and oracle_sha256 required.")
                assert oracle_path is not None and oracle_sha256 is not None
                o_bytes, o_obj = _load_and_verify_oracle(oracle_path, oracle_sha256)
                if oracle_sha256 != new_oracle_sha:
                    revision_changed = True
                new_oracle_sha = oracle_sha256
                new_oracle_path = os.path.abspath(oracle_path)
                new_design_sha = o_obj.get("design_sha256")
                extra_refs.append(_store_artifact_blob(
                    rdir,
                    o_bytes,
                    kind="frozen_oracle",
                    media_type="application/json",
                    producer_run_id=meta["native_run_id"],
                    schema_version=o_obj["schema"],
                    subject_ref=new_subject_ref,
                    classification="immutable_snapshot",
                    provenance="qa_new_attempt_oracle",
                ))

            plan_obj = None
            if plan_path is not None or plan_sha256 is not None:
                _require(plan_path is not None and plan_sha256 is not None, "invalid_input", "Both plan_path and plan_sha256 required.")
                assert plan_path is not None and plan_sha256 is not None
                p_bytes, plan_obj, new_plan_fmt = _load_and_verify_plan(plan_path, plan_sha256, new_oracle_sha)
                if plan_sha256 != new_plan_sha:
                    revision_changed = True
                new_plan_sha = plan_sha256
                new_plan_path = os.path.abspath(plan_path)
                new_obl = plan_obj.get("obligation_id")
                new_scope = plan_obj.get("scope")
                new_stage = plan_obj.get("stage")
                new_prof = plan_obj.get("profile_id") if new_plan_fmt == 2 else "python-json-check/1"
                new_subject_ref = _extract_subject_ref(plan_obj, plan_sha256)
                extra_refs.append(_store_artifact_blob(
                    rdir,
                    p_bytes,
                    kind="bound_plan",
                    media_type="application/json",
                    producer_run_id=meta["native_run_id"],
                    schema_version="sensei.qa.plan/2.0" if new_plan_fmt == 2 else "sensei.qa.plan/1.0",
                    subject_ref=new_subject_ref,
                    classification="immutable_snapshot",
                    provenance="qa_new_attempt_plan",
                ))

            if subject_path is not None:
                subj = loads_strict(read_regular(subject_path, limit=CAP))
                _require(type(subj) is dict, "invalid_subject", "subject must be a JSON object.")
                sref = normalized_sha(subj)
                if sref != new_subject_ref:
                    revision_changed = True
                new_subject_ref = sref

            if candidate_path is not None:
                cb = read_regular(candidate_path, limit=CAP)
                cobj = loads_strict(cb)
                _require(type(cobj) is dict, "invalid_candidate", "candidate must be a JSON object.")
                csha = sha256_bytes(canon(cobj))
                if csha != new_cand_sha:
                    revision_changed = True
                new_cand_sha = csha
                new_cand_path = os.path.abspath(candidate_path)

            if build_receipt_path is not None:
                bb = read_regular(build_receipt_path, limit=CAP)
                loads_strict(bb)
                new_build_sha = sha256_bytes(bb)
                new_build_path = os.path.abspath(build_receipt_path)

            if expected_artifact_sha256 is not None:
                _require_hex64(expected_artifact_sha256, "expected_artifact_sha256")
                if expected_artifact_sha256 != new_exp_art:
                    revision_changed = True
                new_exp_art = expected_artifact_sha256

            if revision_changed:
                revision += 1

            new_run_key = (
                plan_obj.get("run_key")
                if plan_obj and plan_obj.get("run_key")
                else (
                    prev["run_key"]
                    if prev is not None and prev["plan_sha256"] == new_plan_sha and prev["run_key"]
                    else sha256_bytes(f"{new_plan_sha}:{meta['native_run_id']}:{next_num}:{uuid.uuid4().hex}".encode("utf-8"))
                )
            )
            new_attempt = _create_attempt_row(
                conn,
                rdir,
                attempt_number=next_num,
                revision=revision,
                subject_ref=new_subject_ref,
                oracle_sha256=new_oracle_sha,
                plan_sha256=new_plan_sha,
                plan_path=new_plan_path,
                plan_format=new_plan_fmt,
                profile_id=new_prof,
                stage=new_stage,
                scope=new_scope,
                obligation_id=new_obl,
                run_key=new_run_key,
                authorization_ref=authorization_ref,
                execution_state="not_started",
                effect_certainty="not_requested",
                acknowledgment_state="not_started",
                next_safe_action="resume",
                redacted_reason=f"Authorized new attempt #{next_num} (ref={authorization_ref[:64]}).",
            )

            prev_id = None
            if prev is not None:
                prev_id = prev["attempt_id"]
                conn.execute(
                    "UPDATE attempts SET acknowledgment_state='superseded', superseded_by=?, updated_at=? WHERE attempt_id=?",
                    (new_attempt["attempt_id"], now_iso(), prev_id),
                )

            conn.execute(
                """UPDATE run_meta SET admitted_revision=?, subject_ref=?, oracle_sha256=?, oracle_path=?,
                   design_sha256=?, plan_sha256=?, plan_path=?, plan_format=?, obligation_id=?, scope=?,
                   stage=?, profile_id=?, candidate_sha256=?, candidate_path=?, build_receipt_sha256=?,
                   build_receipt_path=?, expected_artifact_sha256=?, updated_at=? WHERE id=1""",
                (
                    revision,
                    new_subject_ref,
                    new_oracle_sha,
                    new_oracle_path,
                    new_design_sha,
                    new_plan_sha,
                    new_plan_path,
                    new_plan_fmt,
                    new_obl,
                    new_scope,
                    new_stage,
                    new_prof,
                    new_cand_sha,
                    new_cand_path,
                    new_build_sha,
                    new_build_path,
                    new_exp_art,
                    now_iso(),
                ),
            )
            if new_plan_sha:
                _record_pin(conn, attempt_id=new_attempt["attempt_id"], revision=revision, kind="plan_sha256", sha256=new_plan_sha, locator=None)
            _record_pin(conn, attempt_id=new_attempt["attempt_id"], revision=revision, kind="subject_ref", sha256=new_subject_ref, locator=None)
            if new_oracle_sha:
                _record_pin(conn, attempt_id=new_attempt["attempt_id"], revision=revision, kind="oracle_sha256", sha256=new_oracle_sha, locator=None)
            conn.commit()

            _emit_checkpoint_and_event(
                conn,
                rdir,
                stage_id="qa:plan-bind",
                event_kind="qa.attempt.authorized.v1",
                summary=f"Authorized new attempt #{next_num} (supersedes {prev_id or 'none'}).",
                execution_state="not_started",
                effect_certainty="not_requested",
                acknowledgment_state="not_started",
                next_safe_action="resume",
                attempt_id=new_attempt["attempt_id"],
                native_operation_id=new_attempt["native_operation_id"],
                revision=revision,
                subject_ref=new_subject_ref,
                output_refs=extra_refs,
            )
            return {
                "schema": "sensei.qa.workspace-new-attempt/1.0",
                "run_namespace": run_namespace,
                "previous_attempt_id": prev_id,
                "attempt_id": new_attempt["attempt_id"],
                "native_operation_id": new_attempt["native_operation_id"],
                "attempt_number": next_num,
                "revision": revision,
                "run_key": new_attempt["run_key"],
                "subject_ref": new_subject_ref,
                "oracle_sha256": new_oracle_sha,
                "plan_sha256": new_plan_sha,
                "authorization_ref": authorization_ref,
                "bundle_path": new_attempt["bundle_path"],
            }
        finally:
            conn.close()


def inspect_workspace_run(
    sensei_root: str | Path,
    run_namespace: str,
    *,
    rebuild_status: bool = False,
) -> dict[str, Any]:
    """Strictly read-only inspection of a QA checkpoint workspace run (0 check dispatches)."""
    root = Path(sensei_root).resolve(strict=False)
    rdir = run_directory(root, run_namespace)
    _require_regular_non_symlink(rdir, allow_missing=False, expect_dir=True)
    root_doc = validate_workspace_root_manifest(_load_json_no_symlink(root / WORKSPACE_ROOT_FILENAME))
    manifest_doc = validate_run_manifest(_load_json_no_symlink(rdir / RUN_MANIFEST_FILENAME))

    db_path = rdir / INDEX_DB_REL
    conn = _open_db(db_path, readonly=True)
    try:
        meta = dict(_get_meta(conn))
        attempts = [dict(r) for r in conn.execute("SELECT * FROM attempts ORDER BY attempt_number ASC").fetchall()]
        stages = [dict(r) for r in conn.execute("SELECT * FROM stages ORDER BY native_sequence ASC").fetchall()]
        pins = [dict(r) for r in conn.execute("SELECT * FROM pins ORDER BY id ASC").fetchall()]
    finally:
        conn.close()

    derived = _write_derived_status_files(root, rdir) if rebuild_status else build_derived_status(root, verify_artifacts=True)
    issues = list(derived["issues"])

    # Also check whether the active attempt's native bundle exists and verifies read-only.
    native_bundle_verified = None
    active = next((a for a in reversed(attempts) if a["acknowledgment_state"] != "superseded"), None)
    if active and active.get("bundle_path") and active["acknowledgment_state"] in ("receipt_staged", "acknowledged"):
        bpath = Path(active["bundle_path"])
        if not bpath.exists():
            native_bundle_verified = False
            issues.append({"code": "missing_native_state", "product": PRODUCT_ID, "run_namespace": run_namespace, "message": "Active attempt native bundle is missing."})
        else:
            try:
                _verify_native_bundle_any(bpath, expected_format=active["plan_format"])
                native_bundle_verified = True
            except QAError as exc:
                native_bundle_verified = False
                issues.append({"code": exc.code, "product": PRODUCT_ID, "run_namespace": run_namespace, "message": str(exc)[:512]})

    return {
        "schema": "sensei.qa.workspace-inspect/1.0",
        "workspace_id": root_doc["workspace_id"],
        "run_namespace": run_namespace,
        "manifest": manifest_doc,
        "authority_mode": meta["authority_mode"],
        "writer_eligibility": meta["writer_eligibility"],
        "migration_state": meta["migration_state"],
        "native_bundle_verified": native_bundle_verified,
        "attempts": attempts,
        "stage_count": len(stages),
        "pin_count": len(pins),
        "derived_status": derived,
        "issues": issues,
        "checks_dispatched": 0,
        "read_only": True,
    }


def verify_workspace_export(
    *,
    export_path: str | None = None,
    bundle_dir: str | None = None,
    report_path: str | None = None,
    sensei_root: str | Path | None = None,
    run_namespace: str | None = None,
    expected_export_sha256: str | None = None,
    expected_plan_sha256: str | None = None,
    expected_oracle_sha256: str | None = None,
    expected_subject_digest: str | None = None,
    expected_artifact_sha256: str | None = None,
    expected_subject: dict[str, Any] | None = None,
    build_receipt: dict[str, Any] | None = None,
    trusted_policy: dict[str, Any] | None = None,
    candidate_obj: dict[str, Any] | None = None,
    task_id: str | None = None,
    suite: str | None = None,
    stage: str | None = None,
    scope: str | None = None,
    obligation_id: str | None = None,
    operation_id: str | None = None,
) -> dict[str, Any]:
    """Read-only verification of exported QA evidence on any host with zero check dispatch."""
    rdir: Path | None = None
    active_attempt: dict[str, Any] | None = None
    if sensei_root is not None and run_namespace is not None:
        rdir = run_directory(Path(sensei_root).resolve(strict=False), run_namespace)
        db_path = rdir / INDEX_DB_REL
        if db_path.exists():
            conn = _open_db(db_path, readonly=True)
            try:
                active_row = _latest_active_attempt(conn)
                if active_row is not None:
                    active_attempt = dict(active_row)
            finally:
                conn.close()

    eff_export = export_path or (active_attempt["export_path"] if active_attempt else None)
    eff_bundle = bundle_dir or (active_attempt["bundle_path"] if active_attempt else None)
    eff_report = report_path or (active_attempt["report_path"] if active_attempt else None)
    eff_exp_sha = expected_export_sha256 or (active_attempt["export_sha256"] if active_attempt else None)
    eff_plan_sha = expected_plan_sha256 or (active_attempt["plan_sha256"] if active_attempt else None)

    _require(eff_export is not None and eff_bundle is not None and eff_exp_sha is not None, "invalid_input", "export_path, bundle_dir, and expected_export_sha256 are required.")
    assert eff_export is not None and eff_bundle is not None and eff_exp_sha is not None
    _require_hex64(eff_exp_sha, "expected_export_sha256", code="invalid_export_sha256")

    raw_export = read_regular(eff_export, limit=CAP)
    _require(sha256_bytes(raw_export) == eff_exp_sha, "export_sha256_mismatch", "Export bytes do not match expected_export_sha256.")
    unverified_export_obj = loads_strict(raw_export)
    _require(type(unverified_export_obj) is dict, "invalid_export", "Export must be a JSON object.")

    schema = unverified_export_obj.get("schema")
    if schema == evidence.EXPORT_SCHEMA:
        pins = {
            "task_id": task_id,
            "suite": suite,
            "operation_id": operation_id,
            "scope": scope,
            "stage": stage,
            "obligation_id": obligation_id,
            "plan_sha256": eff_plan_sha,
            "oracle_sha256": expected_oracle_sha256,
            "subject_digest": expected_subject_digest,
            "expected_artifact_sha256": expected_artifact_sha256,
        }
        raw_verified, verified_exp_obj, rep_obj = evidence.verify_export_v2(
            eff_export,
            eff_exp_sha,
            eff_bundle,
            report_path=eff_report,
            expected_pins=pins,
            build_receipt=build_receipt,
            trusted_policy=trusted_policy,
            expected_subject=expected_subject,
        )
        verdict = rep_obj["verdict"]
        receipt_sha = verified_exp_obj["receipt_ref"]["sha256"]
        manifest_sha = verified_exp_obj["manifest_ref"]["sha256"]
        marker_sha = verified_exp_obj["marker_ref"]["sha256"]
        out_plan_sha = verified_exp_obj["plan_sha256"]
        out_oracle_sha = verified_exp_obj["oracle_sha256"]
        out_subject = verified_exp_obj["subject_digest"]
        out_op_id = verified_exp_obj["operation_id"]
        out_run_key = verified_exp_obj["run_key"]
    elif schema == "sensei.qa/1.0":
        _require(candidate_obj is not None and eff_plan_sha is not None, "invalid_input", "v1 verify-export requires candidate and plan_sha256.")
        assert candidate_obj is not None and eff_plan_sha is not None
        raw_verified, verified_exp_obj, receipt_v1 = _verify_v1_export_local(
            export_path=eff_export,
            export_sha256=eff_exp_sha,
            bundle_dir=eff_bundle,
            candidate_obj=candidate_obj,
            plan_sha256=eff_plan_sha,
            task_id=task_id or exp_obj_val(unverified_export_obj, "task_id"),
            suite=suite or exp_obj_val(unverified_export_obj, "suite"),
        )
        verdict = verified_exp_obj["verdict"]
        receipt_sha = verified_exp_obj["native_receipt"]["sha256"]
        manifest_sha = verified_exp_obj["manifest"]["sha256"]
        marker_sha = sha256_bytes(read_regular(str(Path(eff_bundle) / "COMPLETE"), limit=CAP))
        out_plan_sha = verified_exp_obj["plan_sha256"]
        out_oracle_sha = None
        out_subject = normalized_sha(verified_exp_obj["candidate"])
        out_op_id = None
        out_run_key = None
    else:
        raise QAError(f"Unsupported QA export schema: {schema!r}.", code="invalid_export")

    # If a workspace run dir was supplied, also verify the content-addressed export blob matches.
    workspace_blob_verified = None
    if rdir is not None:
        blob_path = rdir / "artifacts" / "sha256" / eff_exp_sha
        _require(blob_path.exists() and not blob_path.is_symlink(), "artifact_missing", "Workspace content-addressed export blob is missing.")
        b_sha, b_size = fp(str(blob_path))
        _require(b_sha == eff_exp_sha and b_size == len(raw_verified), "artifact_digest_mismatch", "Workspace export blob digest/size mismatch.")
        workspace_blob_verified = True

    return {
        "schema": "sensei.qa.workspace-verify-export/1.0",
        "export_schema": schema,
        "read_only_verified": True,
        "checks_dispatched": 0,
        "writer_resume_proven": False,
        "workspace_blob_verified": workspace_blob_verified,
        "export_sha256": sha256_bytes(raw_verified),
        "plan_sha256": out_plan_sha,
        "oracle_sha256": out_oracle_sha,
        "subject_digest": out_subject,
        "receipt_sha256": receipt_sha,
        "manifest_sha256": manifest_sha,
        "marker_sha256": marker_sha,
        "operation_id": out_op_id,
        "run_key": out_run_key,
        "verdict": verdict,
        "producer": "qasensei",
    }


def exp_obj_val(obj: dict[str, Any], key: str) -> str:
    val = obj.get(key)
    _require(isinstance(val, str) and bool(val), "invalid_export", f"Missing export field {key}.")
    return val


def backup_workspace_run(
    sensei_root: str | Path,
    run_namespace: str,
    out_dir: str | Path,
) -> dict[str, Any]:
    """Create a WAL-checkpointed, quiescent read-only replica backup of a QA workspace run.

    The backup explicitly marks itself `read_only_replica` / `inspect_only` / `offline_archive`
    so a copy can never silently resume as a live writer.
    """
    src_root = Path(sensei_root).resolve(strict=False)
    src_rdir = run_directory(src_root, run_namespace)
    _require_regular_non_symlink(src_rdir, allow_missing=False, expect_dir=True)

    dst_root = Path(out_dir).resolve(strict=False)
    _require(not dst_root.exists(), "output_exists", f"Backup output directory already exists: {dst_root}.")
    dst_rdir = run_directory(dst_root, run_namespace)

    with _acquire_writer_lock(src_rdir):
        src_db = src_rdir / INDEX_DB_REL
        conn = _open_db(src_db, readonly=False)
        try:
            conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
            meta = _get_meta(conn)

            _mkdir_p_0700(dst_root)
            shutil.copy2(src_root / WORKSPACE_ROOT_FILENAME, dst_root / WORKSPACE_ROOT_FILENAME)
            _init_run_dirs(dst_rdir)

            # Copy immutable content-addressed artifacts, events, checkpoints json, native bundles/exports, snapshots.
            for sub in ("design", "stories", "tickets", "artifacts", "events"):
                s = src_rdir / sub
                d = dst_rdir / sub
                if s.exists():
                    shutil.copytree(s, d, dirs_exist_ok=True)

            src_ckpt = src_rdir / "checkpoints"
            dst_ckpt = dst_rdir / "checkpoints"
            for entry in sorted(src_ckpt.iterdir(), key=lambda p: p.name):
                if entry.name.endswith(".checkpoint.json"):
                    shutil.copy2(entry, dst_ckpt / entry.name)
            src_native = src_ckpt / "native"
            if src_native.exists():
                shutil.copytree(src_native, dst_ckpt / "native", dirs_exist_ok=True)

            # Consistent SQLite backup into DELETE journal mode with zero WAL/SHM/journal sidecars.
            dst_db = dst_rdir / INDEX_DB_REL
            bconn = sqlite3.connect(str(dst_db))
            bconn.row_factory = sqlite3.Row
            try:
                conn.backup(bconn)
                bconn.execute("PRAGMA journal_mode=DELETE")
                bconn.execute(
                    """UPDATE run_meta SET authority_mode='read_only_replica',
                       writer_eligibility='inspect_only', writer_lease_active=0, updated_at=? WHERE id=1""",
                    (now_iso(),),
                )
                bconn.commit()
                bmeta = dict(bconn.execute("SELECT * FROM run_meta WHERE id=1").fetchone())
            finally:
                bconn.close()
        finally:
            conn.close()

    # Verify zero SQLite sidecars exist in backup.
    sidecars = [
        p.name
        for p in (dst_rdir / "checkpoints").iterdir()
        if p.name in ("qa-index.sqlite-wal", "qa-index.sqlite-shm", "qa-index.sqlite-journal")
    ]
    _require(not sidecars, "backup_not_quiescent", f"Backup contains SQLite sidecar files: {sidecars}.")

    os.chmod(dst_db, 0o600)
    backup_manifest = _build_manifest_doc(bmeta, freshness_mode="offline_archive")
    write_atomic(str(dst_rdir / RUN_MANIFEST_FILENAME), canon(backup_manifest), mode=0o600)
    _write_derived_status_files(dst_root, dst_rdir)

    return {
        "schema": "sensei.qa.workspace-backup/1.0",
        "source_sensei_root": str(src_root),
        "backup_sensei_root": str(dst_root),
        "run_namespace": run_namespace,
        "backup_run_dir": str(dst_rdir),
        "backup_db_sha256": fp(str(dst_db))[0],
        "sidecars": sidecars,
        "authority_mode": "read_only_replica",
        "writer_eligibility": "inspect_only",
        "freshness_mode": "offline_archive",
        "writer_resume_eligible": False,
    }


def verify_private_native_run(root: Path, operation_id: str) -> None:
    """Read back the original QA-owned directory binding without acquiring a writer."""
    from .planner.attempts import _owner_digest, read_run

    marker = read_run(root, operation_id)
    _require(marker is not None and marker["mode"] == "native_writer"
             and marker["owner_sha256"] == _owner_digest(root),
             "private_checkpoint_authority_missing", "QA original private run identity could not be verified.")


def preflight_planner_stage_writer(sensei_root: str | Path, run_namespace: str, stage_id: str) -> None:
    """Fail locally before a new model attempt if its workspace cannot accept it."""
    rdir = run_directory(Path(sensei_root), validate_run_namespace(run_namespace))
    db_path = rdir / INDEX_DB_REL
    _require_regular_non_symlink(rdir, allow_missing=False, expect_dir=True)
    with _acquire_writer_lock(rdir), contextlib.closing(_open_db(db_path, readonly=True)) as conn:
        conn.execute("BEGIN")
        meta = _get_meta(conn)
        _assert_writer_eligible(rdir, meta, db_path)
        _check_planner_event_prefix(conn, rdir, int(meta["next_sequence"]))
        safe_stage = SAFE_STAGE_FILE_RE.sub("-", stage_id).strip("-") or "stage"
        existing = conn.execute(
            "SELECT 1 FROM pins WHERE revision=? AND kind=? AND attempt_id IS NULL",
            (int(meta["admitted_revision"]), f"planner_stage_manifest:{safe_stage}"),
        ).fetchone()
        _require(existing is None, "planner_workspace_stage_already_pinned",
                 "This workspace revision already pins the stage. Verify its existing result "
                 "or admit a separate revision before dispatching.")


def record_planner_stage_checkpoint(
    sensei_root: str | Path,
    run_namespace: str,
    *,
    stage_manifest_path: str | Path,
    stage_id: str,
    status: str,
    redacted_reason: str | None = None,
) -> dict[str, Any]:
    """Bind an immutable `sensei.qa.planner-stage-manifest/1.0` into a workspace checkpoint."""
    from .planner.workflow import STAGE_MANIFEST_SCHEMA, STAGE_MANIFEST_STATUSES

    _require(status in STAGE_MANIFEST_STATUSES, "invalid_workspace_contract", f"Invalid planner stage status: {status!r}.")
    root = Path(sensei_root)
    ns = validate_run_namespace(run_namespace)
    rdir = run_directory(root, ns)
    _require_regular_non_symlink(rdir, allow_missing=False, expect_dir=True)
    db_path = rdir / INDEX_DB_REL
    mf_path = Path(stage_manifest_path)
    raw_mf = read_regular(str(mf_path), limit=CAP)
    mf_obj = loads_strict(raw_mf)
    _require(
        isinstance(mf_obj, dict) and mf_obj.get("schema") == STAGE_MANIFEST_SCHEMA,
        "invalid_workspace_contract",
        f"Planner stage manifest schema must be {STAGE_MANIFEST_SCHEMA}.",
    )
    _require(mf_obj.get("stage_id") == stage_id, "invalid_workspace_contract", "Planner stage_id mismatch.")
    _require(mf_obj.get("status") == status, "invalid_workspace_contract", "Planner stage status mismatch.")
    _scan_no_secrets(mf_obj, "planner_stage_manifest")
    safe_stage = SAFE_STAGE_FILE_RE.sub("-", stage_id).strip("-") or "stage"

    if status == "completed":
        exec_state, eff_cert, ack_state, next_action = "completed", "confirmed", "acknowledged", "inspect"
    elif status == "skipped_optional":
        exec_state, eff_cert, ack_state, next_action = "completed", "not_requested", "not_sent", "inspect"
    else:
        exec_state, eff_cert, ack_state, next_action = "failed", "confirmed", "acknowledged", "hold"

    with _acquire_writer_lock(rdir):
        conn = _open_db(db_path, readonly=False)
        try:
            meta = _get_meta(conn)
            _assert_writer_eligible(rdir, meta, db_path)
            mf_ref = _store_artifact_blob(
                rdir,
                raw_mf,
                kind="planner_stage_manifest",
                media_type="application/json",
                producer_run_id=meta["native_run_id"],
                schema_version=STAGE_MANIFEST_SCHEMA,
                subject_ref=meta["subject_ref"],
                classification="immutable_snapshot",
                provenance="planner",
            )
            revision = int(meta["admitted_revision"])
            pin_kind = f"planner_stage_manifest:{safe_stage}"
            planner_stage = f"planner.{safe_stage}"
            existing = conn.execute(
                "SELECT sha256, locator FROM pins WHERE revision=? AND kind=? AND attempt_id IS NULL",
                (revision, pin_kind),
            ).fetchall()
            if existing:
                _require(all(row["sha256"] == mf_ref["sha256"] and row["locator"] == mf_ref["relative_path"]
                             for row in existing), "integrity_failure",
                         "Existing planner checkpoint pin conflicts in this workspace revision.")
                rows = conn.execute(
                    """SELECT e.event_json, s.checkpoint_file
                       FROM events e JOIN stages s USING(native_sequence)
                       WHERE e.stage_id=? AND e.revision=? AND e.event_kind='qa.planner.stage.recorded.v1'""",
                    (planner_stage, revision),
                ).fetchall()
                _require(len(rows) == 1, "integrity_failure", "Original planner checkpoint event is ambiguous.")
                ckpt = validate_checkpoint(loads_strict(read_regular(str(rdir / rows[0]["checkpoint_file"]), limit=CAP)))
                ev = validate_event(loads_strict(rows[0]["event_json"]))
                _require(ckpt["stage_id"] == planner_stage and ckpt["revision"] == revision
                         and ckpt["native_sequence"] == ev["native_sequence"]
                         and ckpt["output_refs"] == [mf_ref] and ev["artifact_refs"] == [mf_ref["sha256"]]
                         and ckpt["execution_state"] == exec_state
                         and ckpt["effect_certainty"] == eff_cert
                         and ckpt["acknowledgment_state"] == ack_state
                         and ckpt["next_safe_action"] == next_action
                         and ev["acknowledgment_state"] == ack_state
                         and ev["next_safe_action"] == next_action,
                         "integrity_failure", "Original planner checkpoint disagrees with its pinned manifest.")
                _ensure_planner_event_line(conn, rdir, ev)
                _write_manifest(rdir, meta)
                _write_derived_status_files(root, rdir)
                return {"stage_id": stage_id, "status": status, "manifest_artifact_ref": mf_ref,
                        "checkpoint": ckpt, "event": ev}
            _record_pin(conn, attempt_id=None, revision=revision, kind=pin_kind,
                        sha256=mf_ref["sha256"], locator=mf_ref["relative_path"])
            reason = redacted_reason or f"planner stage '{stage_id}' recorded ({status})"
            ckpt, ev = _emit_checkpoint_and_event(
                conn,
                rdir,
                stage_id=planner_stage,
                event_kind="qa.planner.stage.recorded.v1",
                summary=reason,
                execution_state=exec_state,
                effect_certainty=eff_cert,
                acknowledgment_state=ack_state,
                next_safe_action=next_action,
                output_refs=[mf_ref],
                redacted_reason=reason,
                recoverable_planner_projection=True,
            )
            return {
                "stage_id": stage_id,
                "status": status,
                "manifest_artifact_ref": mf_ref,
                "checkpoint": ckpt,
                "event": ev,
            }
        finally:
            conn.close()


__all__ = [
    "ACKNOWLEDGMENT_STATES",
    "ARTIFACT_CLASSIFICATIONS",
    "AUTHORITY_MODES",
    "CONTRACT_VERSION",
    "DERIVED_STATUS_FILENAME",
    "EFFECT_CERTAINTIES",
    "EXECUTION_STATES",
    "FORBIDDEN_STORAGE_BACKENDS",
    "FRESHNESS_MODES",
    "INDEX_DB_REL",
    "NEXT_SAFE_ACTIONS",
    "PINNED_CONTRACT_COMMIT",
    "PINNED_CONTRACT_REPO",
    "PINNED_FIXTURE_MANIFEST_SHA256",
    "PRESENCE_STATES",
    "PRODUCTS",
    "PRODUCT_ID",
    "QA_CHECKPOINT_DB_SCHEMA",
    "RUN_MANIFEST_FILENAME",
    "RUN_SUBDIRS",
    "SCHEMA_ARTIFACT_REF",
    "SCHEMA_CAPABILITIES",
    "SCHEMA_CHECKPOINT",
    "SCHEMA_DERIVED_STATUS",
    "SCHEMA_DESIGN",
    "SCHEMA_EVENT",
    "SCHEMA_ROOT",
    "SCHEMA_RUN_MANIFEST",
    "SCHEMA_STORY",
    "SCHEMA_TICKET",
    "STORAGE_BACKEND_KINDS",
    "TIMELINE_MARKDOWN_FILENAME",
    "WORKSPACE_LAYOUT_VERSION",
    "WORKSPACE_ROOT_FILENAME",
    "WRITER_ELIGIBILITIES",
    "adopt_native_bundle",
    "authorize_new_attempt",
    "backup_workspace_run",
    "build_derived_status",
    "derive_run_namespace",
    "init_workspace_run",
    "inspect_workspace_run",
    "order_events_causally",
    "qa_capability_matrix",
    "reconcile_workspace_run",
    "record_planner_stage_checkpoint",
    "render_timeline_markdown",
    "resolve_sensei_root",
    "rollback_workspace_run",
    "run_directory",
    "run_workspace_attempt",
    "validate_artifact_ref",
    "validate_capability_matrix",
    "validate_checkpoint",
    "validate_derived_status",
    "validate_event",
    "validate_run_manifest",
    "validate_run_namespace",
    "validate_workspace_root_manifest",
    "verify_workspace_export",
]
