"""Configurable QA persona workflow recipe, overlays, and typed advice stage (#79-#83).

Implements:
- #80: Packaged built-in `qa-default/1` recipe wrapping Acceptance -> Verification
  -> applicable Integration with zero workflow file required and no-call inspect.
- #81: Minimal trusted closed overlay (`sensei.qa.workflow-overlay/1.0`) for
  relative prompt/model overrides and typed `qa-advice/1` specialist insertion
  with strict preflight validation (no forward/cyclic/unknown ports, no collisions,
  no role escalation, no executable commands, optional typed absence only on
  accepting `.advice` ports).
- #82: Effective recipe provenance digests (`stage_profile_digest`,
  `overlay_sha256`, `effective_recipe_sha256`) and selective descendant
  invalidation reusing the existing stateless transport, local sanitizer,
  validators, and native compiler (zero second framework).
"""
from __future__ import annotations

from copy import deepcopy
import os
from pathlib import Path
import re
import stat
import time
from typing import Any, Callable, Mapping

from ..common import (
    CAP,
    QAError,
    S64,
    canon,
    loads_strict,
    normalized_sha,
    now_iso,
    safe_rel,
    sha256_bytes,
)
from ..outbound_privacy import authorize_artifact, current_privacy, screen_artifact
from .record_io import read_planner_record, write_atomic, write_exclusive
from .acceptance import (
    ACCEPTANCE_PROMPT_VERSION,
    SYSTEM_PROMPT as ACCEPTANCE_SYSTEM_PROMPT,
    run_acceptance_stage,
)
from .route_boundary import current_route_boundary
from .attempts import (
    RUN_FILE, StageAttempt, is_native_run, latest_attempt, outcome_matches_attempt, planner_writer,
    reconciliation_required,
)
from .envelope import (
    GENERIC_STAGE_INPUT_SCHEMA,
    build_stage_input,
    build_stage_output,
    normalize_subject,
    project_fields,
    verify_stage_output,
    verify_upstream_chain,
)
from .integration import (
    INTEGRATION_PROMPT_VERSION,
    SYSTEM_PROMPT as INTEGRATION_SYSTEM_PROMPT,
    _check_no_commands,
    run_integration_stage,
)
from .repository_routing import check_stage_ids
from .routing import (
    _MODEL_RE,
    _normalize_route,
    route_identity,
    resolve_stage_route,
    validate_planner_config,
)
from .transport import _BoundStageSender, _PrivacyHTTPStageSender, _default_transport_call, call_stage_model
from .verification import (
    VERIFICATION_PROMPT_VERSION,
    SYSTEM_PROMPT as VERIFICATION_SYSTEM_PROMPT,
    run_verification_stage,
)

DEFAULT_RECIPE_ID = "qa-default/1"
WORKFLOW_OVERLAY_SCHEMA = "sensei.qa.workflow-overlay/1.0"
WORKFLOW_PLAN_SCHEMA = "sensei.qa.workflow-plan/1.0"
WORKFLOW_MANIFEST_SCHEMA = "sensei.qa.workflow-manifest/1.0"
STAGE_MANIFEST_SCHEMA = "sensei.qa.planner-stage-manifest/1.0"
STAGE_MANIFEST_STATUSES = ("completed", "held", "skipped_optional")
ADVICE_SCHEMA = "sensei.qa.advice/1.0"
ADVICE_KIND = "qa-advice/1"
ADVICE_PROMPT_VERSION = "qa-advice/1.0"

BUILTIN_RECIPE_STAGES = ("acceptance", "verification", "integration")
SEPARATE_OPT_IN_ROLES = ("formal", "failure-analysis")
ALLOWED_SPECIALIST_ROLES = ("qa-specialist", "qa-advisor")
MAX_PROMPT_BYTES = 65536

_STAGE_ID_RE = re.compile(r"^[a-z][a-z0-9_-]{1,47}$")

_STAGE_MANIFEST_KEYS = frozenset({
    "schema",
    "stage_id",
    "kind",
    "role",
    "optional",
    "stage_profile_digest",
    "effective_recipe_sha256",
    "parent_artifact_digests",
    "input_sha256",
    "output_sha256",
    "output_artifact_path",
    "status",
    "recorded_at",
    "manifest_sha256",
})

_OVERLAY_KEYS = frozenset({"schema", "base", "override", "add"})
_OVERRIDE_KEYS = frozenset({"prompt", "prompt_mode", "model", "route"})
_ADD_KEYS = frozenset({
    "id",
    "kind",
    "role",
    "before",
    "reads",
    "feeds",
    "prompt",
    "model",
    "route",
    "optional",
})
_ADVICE_KEYS = frozenset({
    "schema",
    "stage_id",
    "story_id",
    "target_stage",
    "advisory_only",
    "parent_artifact_digests",
    "advice_items",
    "limitations",
})
_ADVICE_ITEM_KEYS = frozenset({
    "advice_id",
    "criterion_ids",
    "category",
    "recommendation",
    "rationale",
})
_FORBIDDEN_ADVICE_AUTHORITY_KEYS = frozenset({
    "verdict",
    "pass",
    "passed",
    "failed",
    "waive",
    "waive_criteria",
    "approve",
    "approved",
    "override_oracle",
    "skip_mandatory",
    "gate_override",
    "command",
    "shell_command",
    "script",
    "bash",
    "cmd",
})

SOURCE_PORTS = frozenset({
    "story.requirements",
    "story.user_outcomes",
    "story.scope",
    "story.policy_constraints",
    "story.clarifications",
})
STAGE_EXPORT_PORTS: dict[str, frozenset[str]] = {
    "acceptance": frozenset({
        "acceptance.criteria",
        "acceptance.scope_exclusions",
        "acceptance.revision",
    }),
    "verification": frozenset({
        "verification.checks",
        "verification.boundary_obligations",
        "verification.criteria",
    }),
    "integration": frozenset({
        "integration.scenarios",
        "integration.stage_scope",
    }),
}
ALL_READABLE_PORTS = SOURCE_PORTS | frozenset().union(*STAGE_EXPORT_PORTS.values())
ADVICE_CONSUMER_PORTS: dict[str, str] = {
    "acceptance.advice": "acceptance",
    "verification.advice": "verification",
    "integration.advice": "integration",
}

_BUILTIN_PROMPTS = {
    "acceptance": (ACCEPTANCE_SYSTEM_PROMPT, ACCEPTANCE_PROMPT_VERSION),
    "verification": (VERIFICATION_SYSTEM_PROMPT, VERIFICATION_PROMPT_VERSION),
    "integration": (INTEGRATION_SYSTEM_PROMPT, INTEGRATION_PROMPT_VERSION),
}

ADVICE_SYSTEM_PROMPT = (
    "You are an advisory QA specialist (role: qa-advice/1). "
    "You may NEVER approve, waive mandatory criteria, change pass/fail verdicts, "
    "override the oracle, or emit shell commands. "
    "From ONLY the projected upstream fields provided in input, return ONLY a single "
    "valid JSON object (no markdown prose) matching exact schema sensei.qa.advice/1.0 "
    "with EXACT top-level keys:\n"
    "{\n"
    '  "schema": "sensei.qa.advice/1.0",\n'
    '  "stage_id": "<exact stage_id from input>",\n'
    '  "story_id": "<exact story_id from input>",\n'
    '  "target_stage": "<exact target_stage from input>",\n'
    '  "advisory_only": true,\n'
    '  "parent_artifact_digests": ["<exact digest(s) from input.parent_artifact_digests>"],\n'
    '  "advice_items": [\n'
    '    {"advice_id": "ADV-1", "criterion_ids": ["<valid criterion_id from input>"], '
    '"category": "<short category>", "recommendation": "<concrete test/edge-case suggestion>", '
    '"rationale": "<why it matters>"}\n'
    "  ],\n"
    '  "limitations": []\n'
    "}\n"
    "Rules: advisory_only MUST be literal true. Every advice_item MUST reference valid "
    "criterion_ids from input when criteria are present. No extra keys."
)


def _load_relative_prompt(base_dir: Path, raw_rel: object, *, field_name: str) -> tuple[str, str, str]:
    """Load a trusted UTF-8 prompt file strictly contained inside `base_dir`."""
    if not isinstance(raw_rel, str) or not raw_rel.strip():
        raise QAError(f"{field_name} must be a nonempty relative path string", code="invalid_prompt_path")
    if "\x00" in raw_rel:
        raise QAError(f"{field_name} contains NUL byte", code="invalid_prompt_path")
    rel = Path(raw_rel)
    if rel.is_absolute() or raw_rel.startswith(("/", "\\")):
        raise QAError(f"{field_name} must be relative to the workflow file, not absolute", code="invalid_prompt_path")
    parts = rel.parts
    if not parts or any(p in ("", "..") for p in parts):
        raise QAError(f"{field_name} must not contain '..' traversal segments", code="invalid_prompt_path")

    # Resolve base_dir once, then verify every component below it is not a symlink.
    base_resolved = base_dir.resolve()
    cur = base_resolved
    for part in parts:
        cur = cur / part
        try:
            st = cur.lstat()
        except OSError as exc:
            raise QAError(
                f"{field_name} does not exist or is unreadable: {raw_rel}",
                code="invalid_prompt_path",
            ) from exc
        if stat.S_ISLNK(st.st_mode):
            raise QAError(
                f"{field_name} must not traverse or target a symlink: {raw_rel}",
                code="invalid_prompt_path",
            )
    if not stat.S_ISREG(st.st_mode):
        raise QAError(f"{field_name} must be a regular file: {raw_rel}", code="invalid_prompt_path")
    if st.st_size > MAX_PROMPT_BYTES:
        raise QAError(
            f"{field_name} exceeds {MAX_PROMPT_BYTES} byte limit ({st.st_size})",
            code="invalid_prompt_path",
        )
    data = cur.read_bytes()
    if not data.strip():
        raise QAError(f"{field_name} prompt file is empty: {raw_rel}", code="invalid_prompt_path")
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise QAError(f"{field_name} must be valid UTF-8: {raw_rel}", code="invalid_prompt_path") from exc
    return text, sha256_bytes(data), "/".join(parts)


def _validate_model_and_route(entry: dict, path: str) -> dict | None:
    """Validate optional `model` and/or `route` override fields and reject conflicts."""
    has_model = "model" in entry and entry["model"] is not None
    has_route = "route" in entry and entry["route"] is not None
    if not has_model and not has_route:
        return None
    if has_model:
        model = entry["model"]
        if not isinstance(model, str) or not _MODEL_RE.fullmatch(model):
            raise QAError(f"{path}.model must be a valid nonempty model identifier", code="invalid_routing_config")
    if has_route:
        norm_route = _normalize_route(entry["route"], f"{path}.route")
        if has_model and norm_route["model"] != entry["model"]:
            raise QAError(
                f"{path} has conflicting model ({entry['model']!r}) and route.model ({norm_route['model']!r})",
                code="workflow_config_conflict",
                details={"model": entry["model"], "route_model": norm_route["model"]},
            )
        return {"model": None, "route": norm_route}
    return {"model": entry["model"], "route": None}


def _resolve_entry_route(
    route_spec: dict | None,
    stage_name: str,
    planner_config: dict | None,
    *,
    require_credentials: bool,
    allow_unconfigured: bool,
    shared_config: dict | None,
    invocation: dict | None,
    env: Mapping[str, str] | None,
    advisory_ids: tuple[str, ...],
) -> dict:
    """Resolve built-in and advisory stages independently, without sister-stage fallback."""
    route_id = stage_name if stage_name in BUILTIN_RECIPE_STAGES else f"advice-{stage_name}"
    native_route = None
    if route_spec:
        native_route = route_spec["route"] or {"model": route_spec["model"]}
    try:
        return resolve_stage_route(
            planner_config, route_id, shared_config=shared_config, invocation=invocation,
            env=env, native_stage=native_route, advisory_ids=advisory_ids,
            require_credentials=require_credentials,
        )
    except QAError as exc:
        if not allow_unconfigured or exc.code != "llm_route_unconfigured":
            raise
        if exc.details.get("reason") != "missing_provider_and_model":
            raise
        # Explain and not-applicable integration use this marker; live dispatch
        # refuses it if the stage actually has work.
        return {
            "provider": "unconfigured",
            "model": "unconfigured",
            "base_url": "",
            "base_url_host": "",
            "credential_env": None,
            "credential_present": None,
            "timeout_seconds": None,
            "max_tokens": None,
            "max_repair_attempts": None,
            "stage": route_id,
            "override_applied": False,
            "route_sources": {},
        }


def _available_ports_before(builtin_stage: str) -> frozenset[str]:
    idx = BUILTIN_RECIPE_STAGES.index(builtin_stage)
    ports = set(SOURCE_PORTS)
    for earlier in BUILTIN_RECIPE_STAGES[:idx]:
        ports.update(STAGE_EXPORT_PORTS[earlier])
    return frozenset(ports)


_ROUTE_ADMISSION_FILE = "planner-route-admission.json"


def _read_route_admission(directory: Path) -> dict | None:
    try:
        record = loads_strict(read_planner_record(directory / _ROUTE_ADMISSION_FILE, root=directory))
    except FileNotFoundError:
        return None
    if not isinstance(record, dict) or record.get("schema") != "sensei.qa.route-admission/1.0":
        raise QAError("invalid planner route admission record", code="invalid_route_admission")
    digest = record.get("admission_sha256")
    if digest != normalized_sha({k: v for k, v in record.items() if k != "admission_sha256"}):
        raise QAError("planner route admission digest mismatch", code="invalid_route_admission")
    return record


def _route_admission(resolved: dict, subject: dict, operation_id: str) -> dict:
    record = {
        "schema": "sensei.qa.route-admission/1.0",
        "operation_id": operation_id,
        "subject_sha256": normalized_sha(subject),
        "route_digests": {
            spec["id"]: normalized_sha(route_identity(spec["route"]))
            for spec in resolved["stages"]
        },
    }
    privacy = current_privacy()
    if privacy is not None:
        record["outbound_privacy_sha256"] = privacy.binding_sha256
    boundary = current_route_boundary()
    if boundary is not None:
        record["route_grant_sha256"] = boundary.grant_sha256
    record["admission_sha256"] = normalized_sha(record)
    return record


def _compute_stage_profile_digest(stage_spec: dict) -> str:
    return normalized_sha({
        "stage_id": stage_spec["id"],
        "kind": stage_spec["kind"],
        "role": stage_spec["role"],
        "prompt_version": stage_spec["prompt_version"],
        "prompt_sha256": stage_spec["prompt_sha256"],
        "route_identity": route_identity(stage_spec["route"]),
        "reads": list(stage_spec["reads"]),
        "feeds": list(stage_spec["feeds"]),
        "optional": bool(stage_spec["optional"]),
    })


def load_workflow_overlay(path: str | Path) -> tuple[dict, Path, str]:
    """Load an overlay JSON file, returning `(obj, parent_dir, overlay_sha256)`."""
    p = Path(path)
    from ..common import read_regular

    raw = read_regular(str(p), limit=CAP)
    obj = loads_strict(raw)
    if not isinstance(obj, dict):
        raise QAError("workflow overlay must be a JSON object", code="invalid_workflow_overlay")
    return obj, p.parent.resolve(), sha256_bytes(raw)


def resolve_workflow_recipe(
    *,
    overlay: dict | None = None,
    overlay_dir: Path | None = None,
    overlay_sha256: str | None = None,
    planner_config: dict | None = None,
    require_credentials: bool = False,
    allow_unconfigured: bool = True,
    shared_config: dict | None = None,
    invocation: dict | None = None,
    env: Mapping[str, str] | None = None,
) -> dict:
    """Resolve and preflight-validate `qa-default/1` plus optional overlay."""
    norm_cfg = validate_planner_config(planner_config) if planner_config is not None else None
    overrides: dict[str, dict] = {}
    additions: list[dict] = []
    eff_overlay_sha: str | None = None

    if overlay is not None:
        if not isinstance(overlay, dict):
            raise QAError("workflow overlay must be a JSON object", code="invalid_workflow_overlay")
        extra = sorted(set(overlay.keys()) - _OVERLAY_KEYS)
        if extra:
            raise QAError(
                f"workflow overlay has unexpected keys: {extra}",
                code="invalid_workflow_overlay",
                details={"unexpected_keys": extra},
            )
        if overlay.get("schema") != WORKFLOW_OVERLAY_SCHEMA:
            raise QAError(
                f"workflow overlay schema must be {WORKFLOW_OVERLAY_SCHEMA}",
                code="invalid_workflow_overlay",
            )
        if overlay.get("base") != DEFAULT_RECIPE_ID:
            raise QAError(
                f"workflow overlay base must be {DEFAULT_RECIPE_ID!r}",
                code="invalid_workflow_overlay",
            )
        eff_overlay_sha = overlay_sha256 or normalized_sha(overlay)
        raw_ovr = overlay.get("override", {})
        if not isinstance(raw_ovr, dict):
            raise QAError("workflow overlay 'override' must be an object", code="invalid_workflow_overlay")
        for s_name, s_ovr in raw_ovr.items():
            if s_name not in BUILTIN_RECIPE_STAGES:
                raise QAError(
                    f"unknown or non-overridable stage in workflow overlay: {s_name!r} "
                    f"(allowed: {list(BUILTIN_RECIPE_STAGES)})",
                    code="unknown_stage",
                    details={"stage": s_name},
                )
            if not isinstance(s_ovr, dict):
                raise QAError(f"override.{s_name} must be an object", code="invalid_workflow_overlay")
            o_extra = sorted(set(s_ovr.keys()) - _OVERRIDE_KEYS)
            if o_extra:
                raise QAError(
                    f"override.{s_name} has unexpected keys: {o_extra}",
                    code="invalid_workflow_overlay",
                )
            prompt_info = None
            if "prompt" in s_ovr and s_ovr["prompt"] is not None:
                if overlay_dir is None:
                    raise QAError(
                        f"override.{s_name}.prompt requires a workflow file directory",
                        code="invalid_prompt_path",
                    )
                prompt_info = _load_relative_prompt(
                    overlay_dir, s_ovr["prompt"], field_name=f"override.{s_name}.prompt"
                )
            prompt_mode = s_ovr.get("prompt_mode", "append")
            if prompt_mode not in ("append", "replace"):
                raise QAError(
                    f"override.{s_name}.prompt_mode must be 'append' or 'replace'",
                    code="invalid_workflow_overlay",
                )
            route_spec = _validate_model_and_route(s_ovr, f"override.{s_name}")
            overrides[s_name] = {
                "prompt_info": prompt_info,
                "prompt_mode": prompt_mode,
                "route_spec": route_spec,
            }

        raw_add = overlay.get("add", [])
        if not isinstance(raw_add, list):
            raise QAError("workflow overlay 'add' must be a list", code="invalid_workflow_overlay")
        seen_ids = set(BUILTIN_RECIPE_STAGES) | set(SEPARATE_OPT_IN_ROLES)
        for idx, entry in enumerate(raw_add):
            path = f"add[{idx}]"
            if not isinstance(entry, dict):
                raise QAError(f"{path} must be an object", code="invalid_workflow_overlay")
            a_extra = sorted(set(entry.keys()) - _ADD_KEYS)
            if a_extra:
                raise QAError(f"{path} has unexpected keys: {a_extra}", code="invalid_workflow_overlay")
            sid = entry.get("id")
            if not isinstance(sid, str) or not _STAGE_ID_RE.fullmatch(sid):
                raise QAError(
                    f"{path}.id must match {_STAGE_ID_RE.pattern}",
                    code="invalid_workflow_overlay",
                )
            if sid in seen_ids:
                raise QAError(
                    f"stage id collision: {sid!r}",
                    code="stage_id_collision",
                    details={"stage_id": sid},
                )
            seen_ids.add(sid)

            kind = entry.get("kind")
            if kind != ADVICE_KIND:
                raise QAError(
                    f"{path}.kind {kind!r} is unsupported (only {ADVICE_KIND!r} allowed)",
                    code="unsupported_stage_kind",
                    details={"stage_id": sid, "kind": kind},
                )
            role = entry.get("role", "qa-specialist")
            if role not in ALLOWED_SPECIALIST_ROLES:
                raise QAError(
                    f"{path}.role {role!r} is not permitted for specialist stages "
                    f"(allowed: {list(ALLOWED_SPECIALIST_ROLES)})",
                    code="invalid_stage_role",
                    details={"stage_id": sid, "role": role},
                )
            before = entry.get("before")
            if before not in BUILTIN_RECIPE_STAGES:
                raise QAError(
                    f"{path}.before {before!r} is not a known built-in stage "
                    f"(allowed: {list(BUILTIN_RECIPE_STAGES)})",
                    code="unknown_stage",
                    details={"stage_id": sid, "before": before},
                )
            reads = entry.get("reads")
            if not isinstance(reads, list) or not reads or not all(isinstance(r, str) and r for r in reads):
                raise QAError(f"{path}.reads must be a nonempty list of port names", code="unknown_port")
            avail = _available_ports_before(before)
            for port in reads:
                if port not in ALL_READABLE_PORTS:
                    raise QAError(
                        f"{path}.reads references unknown port {port!r}",
                        code="unknown_port",
                        details={"stage_id": sid, "port": port},
                    )
                if port not in avail:
                    raise QAError(
                        f"{path}.reads references forward or cyclic port {port!r} before stage {before!r}",
                        code="forward_or_cyclic_port",
                        details={"stage_id": sid, "port": port, "before": before},
                    )
            feeds = entry.get("feeds")
            if not isinstance(feeds, str) or feeds not in ADVICE_CONSUMER_PORTS:
                raise QAError(
                    f"{path}.feeds {feeds!r} must be one of {sorted(ADVICE_CONSUMER_PORTS)}",
                    code="invalid_feed_port",
                    details={"stage_id": sid, "feeds": feeds},
                )
            feed_target = ADVICE_CONSUMER_PORTS[feeds]
            if BUILTIN_RECIPE_STAGES.index(feed_target) < BUILTIN_RECIPE_STAGES.index(before):
                raise QAError(
                    f"{path}.feeds target {feeds!r} precedes specialist placement before {before!r}",
                    code="invalid_feed_port",
                    details={"stage_id": sid, "feeds": feeds, "before": before},
                )
            prompt_info = None
            if "prompt" in entry and entry["prompt"] is not None:
                if overlay_dir is None:
                    raise QAError(
                        f"{path}.prompt requires a workflow file directory",
                        code="invalid_prompt_path",
                    )
                prompt_info = _load_relative_prompt(
                    overlay_dir, entry["prompt"], field_name=f"{path}.prompt"
                )
            route_spec = _validate_model_and_route(entry, path)
            optional = entry.get("optional", True)
            if type(optional) is not bool:
                raise QAError(f"{path}.optional must be a boolean", code="invalid_workflow_overlay")
            additions.append({
                "id": sid,
                "kind": kind,
                "role": role,
                "before": before,
                "reads": sorted(set(reads)),
                "feeds": [feeds],
                "feed_target": feed_target,
                "prompt_info": prompt_info,
                "route_spec": route_spec,
                "optional": optional,
            })

    advisory_ids = tuple(spec["id"] for spec in additions)
    check_stage_ids((f"advice-{sid}" for sid in advisory_ids), "registered QA advisors")
    route_options = dict(
        shared_config=shared_config, invocation=invocation, env=env, advisory_ids=advisory_ids,
        require_credentials=require_credentials,
    )
    # Assemble ordered stages with specialists placed directly before their `before` target.
    stages: list[dict] = []
    for builtin in BUILTIN_RECIPE_STAGES:
        for spec in additions:
            if spec["before"] == builtin:
                p_info = spec["prompt_info"]
                if p_info is not None:
                    p_text = ADVICE_SYSTEM_PROMPT + "\n\nSpecialist instructions:\n" + p_info[0]
                    p_ver = f"{ADVICE_PROMPT_VERSION}+{spec['id']}:{p_info[1][:12]}"
                    p_ref = p_info[2]
                else:
                    p_text = ADVICE_SYSTEM_PROMPT
                    p_ver = f"{ADVICE_PROMPT_VERSION}+{spec['id']}"
                    p_ref = "builtin"
                p_sha = sha256_bytes(p_text.encode("utf-8"))
                route = _resolve_entry_route(
                    spec["route_spec"], spec["id"], norm_cfg,
                    allow_unconfigured=allow_unconfigured, **route_options,
                )
                entry_obj = {
                    "id": spec["id"],
                    "kind": ADVICE_KIND,
                    "role": spec["role"],
                    "builtin": False,
                    "before": spec["before"],
                    "reads": spec["reads"],
                    "feeds": spec["feeds"],
                    "feed_target": spec["feed_target"],
                    "optional": spec["optional"],
                    "accepts_optional_absence": True,
                    "prompt_text": p_text,
                    "prompt_version": p_ver,
                    "prompt_sha256": p_sha,
                    "prompt_ref": p_ref,
                    "route": route,
                }
                entry_obj["stage_profile_digest"] = _compute_stage_profile_digest(entry_obj)
                stages.append(entry_obj)

        base_prompt, base_ver = _BUILTIN_PROMPTS[builtin]
        ovr = overrides.get(builtin)
        if ovr and ovr["prompt_info"] is not None:
            o_text, o_sha, o_rel = ovr["prompt_info"]
            if ovr["prompt_mode"] == "replace":
                p_text = o_text
            else:
                p_text = base_prompt + "\n\nTeam instructions:\n" + o_text
            p_ver = f"{base_ver}+overlay:{o_sha[:12]}"
            p_ref = f"{ovr['prompt_mode']}:{o_rel}"
        else:
            p_text = base_prompt
            p_ver = base_ver
            p_ref = "builtin"
        p_sha = sha256_bytes(p_text.encode("utf-8"))
        route = _resolve_entry_route(
            ovr["route_spec"] if ovr else None, builtin, norm_cfg,
            allow_unconfigured=allow_unconfigured or builtin == "integration", **route_options,
        )
        default_reads = (
            sorted(SOURCE_PORTS)
            if builtin == "acceptance"
            else sorted(STAGE_EXPORT_PORTS["acceptance"])
            if builtin == "verification"
            else sorted(STAGE_EXPORT_PORTS["verification"])
        )
        feeds_spec = sorted(STAGE_EXPORT_PORTS[builtin])
        entry_obj = {
            "id": builtin,
            "kind": f"qa-builtin/{builtin}",
            "role": "qa-builtin",
            "builtin": True,
            "before": None,
            "reads": default_reads,
            "feeds": feeds_spec,
            "feed_target": None,
            "optional": builtin == "integration",
            "accepts_optional_absence": False,
            "prompt_text": p_text,
            "prompt_version": p_ver,
            "prompt_sha256": p_sha,
            "prompt_ref": p_ref,
            "route": route,
        }
        entry_obj["stage_profile_digest"] = _compute_stage_profile_digest(entry_obj)
        stages.append(entry_obj)

    effective_recipe_sha = normalized_sha({
        "recipe_id": DEFAULT_RECIPE_ID,
        "overlay_sha256": eff_overlay_sha,
        "stages": [
            {
                "id": s["id"],
                "kind": s["kind"],
                "role": s["role"],
                "reads": s["reads"],
                "feeds": s["feeds"],
                "feed_target": s["feed_target"],
                "optional": s["optional"],
                "stage_profile_digest": s["stage_profile_digest"],
            }
            for s in stages
        ],
    })
    return {
        "recipe_id": DEFAULT_RECIPE_ID,
        "overlay_applied": overlay is not None,
        "overlay_sha256": eff_overlay_sha,
        "effective_recipe_sha256": effective_recipe_sha,
        "separate_opt_in_roles": list(SEPARATE_OPT_IN_ROLES),
        "stages": stages,
    }


def explain_workflow_recipe(
    *,
    overlay: dict | None = None,
    overlay_dir: Path | None = None,
    overlay_sha256: str | None = None,
    planner_config: dict | None = None,
    qualified_profiles: list[str] | None = None,
    shared_config: dict | None = None,
    invocation: dict | None = None,
    env: Mapping[str, str] | None = None,
) -> dict:
    """Zero-call preflight and explain view (`sensei.qa.workflow-plan/1.0`)."""
    resolved = resolve_workflow_recipe(
        overlay=overlay,
        overlay_dir=overlay_dir,
        overlay_sha256=overlay_sha256,
        planner_config=planner_config,
        require_credentials=False,
        shared_config=shared_config, invocation=invocation, env=env,
    )
    from ..runtime_observer import record_runtime_event

    record_runtime_event(
        "planning",
        boundary="qasensei_v2.planner.workflow.explain_workflow_recipe",
        details={"recipe_id": resolved["recipe_id"], "effective_recipe_sha256": resolved["effective_recipe_sha256"]},
    )
    return {
        "schema": WORKFLOW_PLAN_SCHEMA,
        "recipe_id": resolved["recipe_id"],
        "overlay_applied": resolved["overlay_applied"],
        "overlay_sha256": resolved["overlay_sha256"],
        "effective_recipe_sha256": resolved["effective_recipe_sha256"],
        "model_calls_dispatched": 0,
        "separate_opt_in_roles": resolved["separate_opt_in_roles"],
        "qualified_profiles": sorted(set(qualified_profiles or [])),
        "authority_invariants": {
            "specialist_advisory_only": True,
            "specialist_cannot_waive_mandatory": True,
            "oracle_freeze_independent": True,
            "native_gate_authoritative": True,
        },
        "stages": [
            {
                "id": s["id"],
                "kind": s["kind"],
                "role": s["role"],
                "builtin": s["builtin"],
                "optional": s["optional"],
                "reads": s["reads"],
                "feeds": s["feeds"],
                "feed_target": s["feed_target"],
                "prompt_version": s["prompt_version"],
                "prompt_ref": s["prompt_ref"],
                "prompt_sha256": s["prompt_sha256"],
                "stage_profile_digest": s["stage_profile_digest"],
                "route": {
                    "provider": s["route"]["provider"],
                    "model": s["route"]["model"],
                    "base_url_host": s["route"]["base_url_host"],
                    "override_applied": s["route"]["override_applied"],
                    "sources": s["route"]["route_sources"],
                    **{key: s["route"][key] for key in ("reasoning", "request_options", "reasoning_capability", "reasoning_dropped", "budget", "native_cli")
                       if key in s["route"]},
                },
            }
            for s in resolved["stages"]
        ],
    }


def _scan_no_authority_keys(obj: Any, path: str) -> None:
    if isinstance(obj, dict):
        for k, v in obj.items():
            if isinstance(k, str) and k.lower() in _FORBIDDEN_ADVICE_AUTHORITY_KEYS:
                raise QAError(
                    f"forbidden authority/verdict/command field '{k}' at {path}.{k}",
                    code="forbidden_authority_escalation",
                    details={"path": f"{path}.{k}"},
                )
            _scan_no_authority_keys(v, f"{path}.{k}")
    elif isinstance(obj, list):
        for idx, item in enumerate(obj):
            _scan_no_authority_keys(item, f"{path}[{idx}]")


def validate_advice_output(
    payload: dict,
    *,
    stage_id: str,
    story_id: str,
    target_stage: str,
    expected_parent_digests: list[str],
    allowed_criterion_ids: set[str] | None = None,
) -> dict:
    """Strictly validate a closed `sensei.qa.advice/1.0` specialist payload."""
    if not isinstance(payload, dict):
        raise QAError("advice payload must be an object", code="invalid_advice_output")
    _scan_no_authority_keys(payload, "advice")
    _check_no_commands(payload, "advice")
    missing = sorted(_ADVICE_KEYS - set(payload.keys()))
    extra = sorted(set(payload.keys()) - _ADVICE_KEYS)
    if missing or extra:
        raise QAError(
            f"advice payload keys mismatch (missing={missing}, extra={extra})",
            code="invalid_advice_output",
        )
    if payload["schema"] != ADVICE_SCHEMA:
        raise QAError(f"advice schema must be {ADVICE_SCHEMA}", code="invalid_advice_output")
    if payload["stage_id"] != stage_id:
        raise QAError("advice stage_id mismatch", code="invalid_advice_output")
    if payload["story_id"] != story_id:
        raise QAError("advice story_id mismatch", code="cross_plan_swap")
    if payload["target_stage"] != target_stage:
        raise QAError("advice target_stage mismatch", code="invalid_advice_output")
    if payload["advisory_only"] is not True:
        raise QAError("advice advisory_only must be literal true", code="forbidden_authority_escalation")
    got_parents = payload["parent_artifact_digests"]
    if not isinstance(got_parents, list) or sorted(got_parents) != sorted(expected_parent_digests):
        raise QAError("advice parent_artifact_digests mismatch", code="stale_digest")
    items = payload["advice_items"]
    if not isinstance(items, list) or not items:
        raise QAError("advice_items must be a nonempty list", code="invalid_advice_output")
    seen_ids: set[str] = set()
    for idx, item in enumerate(items):
        if not isinstance(item, dict) or set(item.keys()) != _ADVICE_ITEM_KEYS:
            raise QAError(f"advice_items[{idx}] invalid shape", code="invalid_advice_output")
        aid = item["advice_id"]
        if not isinstance(aid, str) or not aid.strip() or aid in seen_ids:
            raise QAError(f"advice_items[{idx}].advice_id invalid or duplicate", code="invalid_advice_output")
        seen_ids.add(aid)
        cids = item["criterion_ids"]
        if not isinstance(cids, list) or not cids or not all(isinstance(c, str) and c for c in cids):
            raise QAError(f"advice_items[{idx}].criterion_ids must be a nonempty list", code="invalid_advice_output")
        if allowed_criterion_ids is not None:
            for cid in cids:
                if cid not in allowed_criterion_ids:
                    raise QAError(
                        f"advice_item '{aid}' references unknown criterion_id '{cid}'",
                        code="unknown_criterion_id",
                    )
        for field in ("category", "recommendation", "rationale"):
            if not isinstance(item[field], str) or not item[field].strip():
                raise QAError(f"advice_items[{idx}].{field} must be nonempty", code="invalid_advice_output")
    if not isinstance(payload["limitations"], list) or not all(isinstance(x, str) for x in payload["limitations"]):
        raise QAError("advice limitations must be a list of strings", code="invalid_advice_output")
    return deepcopy(payload)


def _extract_port_values(
    reads: list[str],
    *,
    story_input: dict,
    builtin_outputs: dict[str, dict],
) -> tuple[dict[str, Any], list[dict], list[str], set[str] | None]:
    """Project ONLY the declared `reads` ports for a specialist stage."""
    story_id = story_input.get("story_id")
    if not isinstance(story_id, str) or not story_id.strip():
        raise QAError("story_input.story_id must be a nonempty string", code="invalid_input")
    projected: dict[str, Any] = {
        "story_id": story_id,
    }
    upstream_refs: list[dict] = []
    parent_digests: list[str] = []
    allowed_cids: set[str] | None = None
    seen_upstream_stages: set[str] = set()

    for port in sorted(set(reads)):
        if port.startswith("story."):
            key = port.split(".", 1)[1]
            if key in story_input:
                projected[port] = deepcopy(story_input[key])
            continue
        src_stage, field = port.split(".", 1)
        out = builtin_outputs.get(src_stage)
        if out is None or out.get("payload") is None:
            raise QAError(
                f"required upstream port '{port}' from stage '{src_stage}' is missing",
                code="upstream_not_ready",
            )
        payload = out["payload"]
        if src_stage == "acceptance" and field == "criteria":
            projected[port] = [
                {
                    "criterion_id": c["criterion_id"],
                    "mandatory": c["mandatory"],
                    "summary": c["summary"],
                    "pass_condition": c["pass_condition"],
                    "fail_condition": c["fail_condition"],
                }
                for c in payload.get("criteria", [])
            ]
            allowed_cids = {c["criterion_id"] for c in payload.get("criteria", [])}
        elif src_stage == "verification" and field == "criteria":
            cids = sorted({cid for chk in payload.get("checks", []) for cid in chk.get("criterion_ids", [])})
            projected[port] = cids
            allowed_cids = set(cids)
        elif field in payload:
            projected[port] = deepcopy(payload[field])
        else:
            raise QAError(
                f"declared upstream port '{port}' is missing from '{src_stage}' payload",
                code="upstream_not_ready",
                details={"port": port, "stage": src_stage},
            )
        if src_stage not in seen_upstream_stages:
            seen_upstream_stages.add(src_stage)
            parent_digests.append(out["artifact_digest"])
            upstream_refs.append({
                "artifact_id": f"{src_stage}:{story_id}",
                "artifact_digest": out["artifact_digest"],
                "projection_digest": normalized_sha(projected[port]),
            })
    projected["parent_artifact_digests"] = sorted(parent_digests)
    return projected, upstream_refs, sorted(parent_digests), allowed_cids


def run_advice_stage(
    *,
    stage_spec: dict,
    request_id: str,
    operation_id: str,
    attempt_id: str,
    subject: dict,
    story_input: dict,
    builtin_outputs: dict[str, dict],
    transport_fn: Callable[[dict, list[dict[str, str]]], tuple[str, str, dict]] | None = None,
    sanitizer: Callable[[dict], tuple[dict, dict]] | None = None,
    require_sanitizer: bool = True,
    mode: str = "live",
) -> dict:
    """Execute one typed `qa-advice/1` specialist through existing stateless transport."""
    projected, upstream_refs, parent_digests, allowed_cids = _extract_port_values(
        stage_spec["reads"], story_input=story_input, builtin_outputs=builtin_outputs
    )
    projected["stage_id"] = stage_spec["id"]
    projected["target_stage"] = stage_spec["feed_target"]
    build_stage_input(
        stage=stage_spec["id"],
        request_id=request_id,
        subject=subject,
        payload=projected,
        allowlist=list(projected.keys()),
        source_schema="sensei.qa.workflow-ports/1.0",
        prompt_version=stage_spec["prompt_version"],
        upstream=upstream_refs,
        schema_name=GENERIC_STAGE_INPUT_SCHEMA,
    )

    def _validator(candidate: dict) -> dict:
        return validate_advice_output(
            candidate,
            stage_id=stage_spec["id"],
            story_id=story_input["story_id"],
            target_stage=stage_spec["feed_target"],
            expected_parent_digests=parent_digests,
            allowed_criterion_ids=allowed_cids,
        )

    return call_stage_model(
        stage=stage_spec["id"],
        request_id=request_id,
        operation_id=operation_id,
        attempt_id=attempt_id,
        subject=subject,
        route=stage_spec["route"],
        system_prompt=stage_spec["prompt_text"],
        projected_input=projected,
        payload_schema=ADVICE_SCHEMA,
        prompt_version=stage_spec["prompt_version"],
        validator=_validator,
        upstream=upstream_refs,
        parent_artifact_digest=parent_digests[0] if parent_digests else None,
        sanitizer=sanitizer,
        require_sanitizer=require_sanitizer,
        transport_fn=transport_fn,
        mode=mode,
        limitations=[f"advisory_only:{stage_spec['id']}"],
    )


def _try_reuse_prior(
    stage_spec: dict,
    *,
    subject: dict,
    expected_projected_input_digest: str,
    prior_manifest: dict | None,
    prior_artifacts: dict[str, dict],
) -> dict | None:
    if not prior_manifest or not isinstance(prior_manifest.get("stages"), list):
        return None
    prior_entry = next(
        (s for s in prior_manifest["stages"] if isinstance(s, dict) and s.get("id") == stage_spec["id"]),
        None,
    )
    if prior_entry is None:
        return None
    if prior_entry.get("stage_profile_digest") != stage_spec["stage_profile_digest"]:
        return None
    if prior_entry.get("projected_input_digest") != expected_projected_input_digest:
        return None
    raw_art = prior_artifacts.get(stage_spec["id"])
    if raw_art is None:
        return None
    verified = verify_stage_output(raw_art, expected_stage=stage_spec["id"])
    if verified["artifact_digest"] != prior_entry.get("artifact_digest"):
        return None
    if verified["subject"] != normalize_subject(subject):
        return None
    if verified["status"] not in ("completed", "not_applicable"):
        return None
    if not stage_spec["builtin"]:
        payload = verified.get("payload")
        if (
            not isinstance(payload, dict)
            or payload.get("advisory_only") is not True
            or payload.get("stage_id") != stage_spec["id"]
            or payload.get("target_stage") != stage_spec["feed_target"]
        ):
            return None
    return verified


def _ensure_route_credentials(route: dict, stage_id: str) -> None:
    """Check standalone admission and defer selected-route authentication to dispatch.

    Selected compatibility runs without inspecting credentials. The native
    HTTP sender or CLI preflight enforces authentication before recording a send.
    """
    if route.get("provider") == "unconfigured":
        raise QAError(
            f"stage '{stage_id}' has no configured LLM route",
            code="llm_route_unconfigured",
            details={"stage": stage_id, "reason": "missing_provider_and_model"},
        )
    import os

    cred_env = route.get("credential_env")
    if current_route_boundary() is None and cred_env and not os.environ.get(cred_env):
        raise QAError(
            f"missing required credential env var '{cred_env}' for stage '{stage_id}'",
            code="missing_credentials",
            details={"stage": stage_id, "credential_env": cred_env},
        )


def _expected_builtin_projection_digest(
    stage_id: str,
    *,
    story_input: dict,
    builtin_outputs: dict[str, dict],
    qualified_profiles: list[str],
    policy_constraints: list[str],
    requested_methods: list[dict] | None,
    require_boundary_obligations: bool,
    interface_contracts: list[dict] | None,
    qualified_environments: list[str],
    require_landed_scenario: bool,
    advisory_inputs: list[dict],
) -> str:
    """Compute a deterministic input-binding digest for selective stage reuse."""
    return normalized_sha({
        "stage_id": stage_id,
        "story_sha": normalized_sha(story_input) if stage_id == "acceptance" else None,
        "upstream_artifact_digest": (
            None
            if stage_id == "acceptance"
            else builtin_outputs["acceptance"]["artifact_digest"]
            if stage_id == "verification"
            else builtin_outputs["verification"]["artifact_digest"]
        ),
        "qualified_profiles": sorted(set(qualified_profiles)) if stage_id == "verification" else None,
        "policy_constraints": list(policy_constraints) if stage_id == "verification" else None,
        "requested_methods_sha": normalized_sha(requested_methods) if stage_id == "verification" else None,
        "require_boundary_obligations": bool(require_boundary_obligations) if stage_id == "verification" else None,
        "interface_contracts_sha": normalized_sha(interface_contracts) if stage_id == "integration" else None,
        "qualified_environments": sorted(set(qualified_environments)) if stage_id == "integration" else None,
        "require_landed_scenario": bool(require_landed_scenario) if stage_id == "integration" else None,
        "advisory_inputs": advisory_inputs,
    })


def _safe_stage_dir_id(stage_id: object) -> str:
    if not isinstance(stage_id, str) or not _STAGE_ID_RE.fullmatch(stage_id):
        raise QAError(f"invalid planner stage_id: {stage_id!r}", code="invalid_stage_manifest")
    return stage_id


def stage_manifest_paths(base_dir: str | Path, stage_id: str) -> tuple[Path, Path, str]:
    """Return `(manifest_path, artifact_path, output_artifact_rel)` for a stage."""
    safe_id = _safe_stage_dir_id(stage_id)
    root = Path(base_dir)
    rel_dir = f"stages/{safe_id}"
    output_rel = f"{rel_dir}/stage-{safe_id}.json"
    manifest_rel = f"{rel_dir}/stage-manifest.json"
    return root / manifest_rel, root / output_rel, output_rel


def _stage_manifest_status(stage_spec: dict, envelope_status: str) -> str:
    if envelope_status == "completed":
        return "completed"
    if envelope_status == "not_applicable":
        return "skipped_optional"
    if not stage_spec["builtin"] and stage_spec["optional"]:
        return "skipped_optional"
    return "held"


def build_stage_manifest(
    *,
    stage_spec: dict,
    effective_recipe_sha256: str,
    parent_artifact_digests: list[str],
    input_sha256: str,
    output_bytes: bytes,
    output_artifact_path: str,
    status: str,
    recorded_at: str | None = None,
) -> dict:
    """Build a canonical, digest-bound `sensei.qa.planner-stage-manifest/1.0`."""
    safe_id = _safe_stage_dir_id(stage_spec.get("id"))
    if status not in STAGE_MANIFEST_STATUSES:
        raise QAError(f"invalid stage manifest status: {status!r}", code="invalid_stage_manifest")
    if not isinstance(effective_recipe_sha256, str) or not S64.fullmatch(effective_recipe_sha256):
        raise QAError("effective_recipe_sha256 must be 64-hex sha256", code="invalid_stage_manifest")
    if not isinstance(input_sha256, str) or not S64.fullmatch(input_sha256):
        raise QAError("input_sha256 must be 64-hex sha256", code="invalid_stage_manifest")
    sp_digest = stage_spec.get("stage_profile_digest")
    if not isinstance(sp_digest, str) or not S64.fullmatch(sp_digest):
        raise QAError("stage_profile_digest must be 64-hex sha256", code="invalid_stage_manifest")
    if not isinstance(parent_artifact_digests, list) or not all(
        isinstance(d, str) and S64.fullmatch(d) for d in parent_artifact_digests
    ):
        raise QAError("parent_artifact_digests must be a list of 64-hex digests", code="invalid_stage_manifest")
    if not safe_rel(output_artifact_path):
        raise QAError(f"unsafe output_artifact_path: {output_artifact_path!r}", code="unsafe_path")
    ts = recorded_at or now_iso()
    if not isinstance(ts, str) or not ts.strip():
        raise QAError("recorded_at must be a nonempty string", code="invalid_stage_manifest")
    body = {
        "schema": STAGE_MANIFEST_SCHEMA,
        "stage_id": safe_id,
        "kind": str(stage_spec["kind"]),
        "role": str(stage_spec["role"]),
        "optional": bool(stage_spec["optional"]),
        "stage_profile_digest": sp_digest,
        "effective_recipe_sha256": effective_recipe_sha256,
        "parent_artifact_digests": sorted(set(parent_artifact_digests)),
        "input_sha256": input_sha256,
        "output_sha256": sha256_bytes(output_bytes),
        "output_artifact_path": output_artifact_path,
        "status": status,
        "recorded_at": ts,
    }
    body["manifest_sha256"] = normalized_sha(body)
    return body


def verify_stage_manifest(
    manifest: object,
    *,
    base_dir: str | Path | None = None,
    expected_stage_id: str | None = None,
    expected_stage_profile_digest: str | None = None,
    expected_effective_recipe_sha256: str | None = None,
    expected_parent_artifact_digests: list[str] | None = None,
    expected_input_sha256: str | None = None,
    expected_subject: dict | None = None,
    verify_output_bytes: bool = True,
) -> tuple[dict, dict | None]:
    """Fail-closed verifier for `sensei.qa.planner-stage-manifest/1.0` and its output artifact."""
    if not isinstance(manifest, dict):
        raise QAError("stage manifest must be a JSON object", code="invalid_stage_manifest")
    missing = sorted(_STAGE_MANIFEST_KEYS - set(manifest.keys()))
    extra = sorted(set(manifest.keys()) - _STAGE_MANIFEST_KEYS)
    if missing or extra:
        raise QAError(
            f"stage manifest keys mismatch (missing={missing}, extra={extra})",
            code="invalid_stage_manifest",
            details={"missing": missing, "extra": extra},
        )
    if manifest["schema"] != STAGE_MANIFEST_SCHEMA:
        raise QAError(
            f"stage manifest schema must be {STAGE_MANIFEST_SCHEMA}",
            code="invalid_stage_manifest",
        )
    safe_id = _safe_stage_dir_id(manifest["stage_id"])
    if manifest["status"] not in STAGE_MANIFEST_STATUSES:
        raise QAError(
            f"invalid stage manifest status: {manifest['status']!r}",
            code="invalid_stage_manifest",
        )
    if type(manifest["optional"]) is not bool:
        raise QAError("stage manifest optional must be a boolean", code="invalid_stage_manifest")
    for field in ("kind", "role", "recorded_at"):
        if not isinstance(manifest[field], str) or not manifest[field].strip():
            raise QAError(f"stage manifest {field} must be a nonempty string", code="invalid_stage_manifest")
    for sha_field in (
        "stage_profile_digest",
        "effective_recipe_sha256",
        "input_sha256",
        "output_sha256",
        "manifest_sha256",
    ):
        if not isinstance(manifest[sha_field], str) or not S64.fullmatch(manifest[sha_field]):
            raise QAError(
                f"stage manifest {sha_field} must be 64-hex sha256",
                code="invalid_stage_manifest",
            )
    parents = manifest["parent_artifact_digests"]
    if not isinstance(parents, list) or not all(isinstance(d, str) and S64.fullmatch(d) for d in parents):
        raise QAError("stage manifest parent_artifact_digests invalid", code="invalid_stage_manifest")
    if parents != sorted(set(parents)):
        raise QAError("stage manifest parent_artifact_digests must be sorted and unique", code="invalid_stage_manifest")
    out_rel = manifest["output_artifact_path"]
    if not safe_rel(out_rel):
        raise QAError(f"unsafe output_artifact_path: {out_rel!r}", code="unsafe_path")

    expected_sha = normalized_sha({k: v for k, v in manifest.items() if k != "manifest_sha256"})
    if manifest["manifest_sha256"] != expected_sha:
        raise QAError(
            f"stage manifest digest mismatch for '{safe_id}'",
            code="stale_digest",
            details={"stage_id": safe_id, "expected": expected_sha, "actual": manifest["manifest_sha256"]},
        )

    if expected_stage_id is not None and safe_id != expected_stage_id:
        raise QAError(
            f"stage manifest stage_id mismatch: expected {expected_stage_id!r}, got {safe_id!r}",
            code="stage_mismatch",
        )
    if expected_stage_profile_digest is not None and manifest["stage_profile_digest"] != expected_stage_profile_digest:
        raise QAError(
            f"stage '{safe_id}' stage_profile_digest mismatch",
            code="stage_profile_drift",
            details={
                "stage_id": safe_id,
                "expected": expected_stage_profile_digest,
                "actual": manifest["stage_profile_digest"],
            },
        )
    if expected_effective_recipe_sha256 is not None and manifest["effective_recipe_sha256"] != expected_effective_recipe_sha256:
        raise QAError(
            f"stage '{safe_id}' effective_recipe_sha256 mismatch",
            code="stale_digest",
            details={
                "stage_id": safe_id,
                "expected": expected_effective_recipe_sha256,
                "actual": manifest["effective_recipe_sha256"],
            },
        )
    if expected_parent_artifact_digests is not None and parents != sorted(set(expected_parent_artifact_digests)):
        raise QAError(
            f"stage '{safe_id}' parent_artifact_digests mismatch",
            code="parent_artifact_mismatch",
            details={
                "stage_id": safe_id,
                "expected": sorted(set(expected_parent_artifact_digests)),
                "actual": parents,
            },
        )
    if expected_input_sha256 is not None and manifest["input_sha256"] != expected_input_sha256:
        raise QAError(
            f"stage '{safe_id}' input_sha256 mismatch",
            code="stale_digest",
            details={
                "stage_id": safe_id,
                "expected": expected_input_sha256,
                "actual": manifest["input_sha256"],
            },
        )

    art_obj: dict | None = None
    if verify_output_bytes:
        if base_dir is None:
            raise QAError("base_dir is required to verify stage output bytes", code="invalid_stage_manifest")
        art_path = Path(base_dir) / out_rel
        try:
            raw_bytes = read_planner_record(art_path, root=base_dir)
        except FileNotFoundError as exc:
            raise QAError(
                f"stage '{safe_id}' output artifact missing: {out_rel}",
                code="missing_stage_artifact",
                details={"stage_id": safe_id, "output_artifact_path": out_rel},
            ) from exc
        actual_out_sha = sha256_bytes(raw_bytes)
        if actual_out_sha != manifest["output_sha256"]:
            raise QAError(
                f"stage '{safe_id}' output artifact bytes digest mismatch",
                code="digest_mismatch",
                details={"stage_id": safe_id, "expected": manifest["output_sha256"], "actual": actual_out_sha},
            )
        parsed = loads_strict(raw_bytes)
        art_obj = verify_stage_output(parsed, expected_stage=safe_id)
        art_parents = sorted({u["artifact_digest"] for u in art_obj["upstream"]})
        if art_parents != parents:
            raise QAError(
                f"stage '{safe_id}' manifest parent_artifact_digests disagrees with output envelope upstream",
                code="parent_artifact_mismatch",
                details={"stage_id": safe_id, "manifest_parents": parents, "envelope_parents": art_parents},
            )
        if expected_subject is not None and art_obj["subject"] != normalize_subject(expected_subject):
            raise QAError(
                f"stage '{safe_id}' output subject mismatch",
                code="cross_plan_swap",
                details={"stage_id": safe_id},
            )
    return manifest, art_obj


def load_stage_manifests(stage_dir: str | Path, *, _omit: set[str] | None = None) -> dict[str, dict]:
    """Load and fail-closed verify all independent per-stage manifests under `stage_dir/stages/`.

    Refuses immediately on tampered/corrupted manifests, symlinks, path escapes,
    missing artifacts, swapped output bytes, or envelope/manifest disagreement.
    """
    base = Path(stage_dir)
    if base.is_symlink():
        raise QAError(f"stage_dir must not be a symlink: {base}", code="symlink_rejected")
    stages_root = base / "stages"
    if not os.path.lexists(stages_root):
        return {}
    if stages_root.is_symlink() or not stages_root.is_dir():
        raise QAError(f"invalid stages directory: {stages_root}", code="unsafe_path")

    loaded: dict[str, dict] = {}
    for entry in sorted(stages_root.iterdir(), key=lambda p: p.name):
        if entry.is_symlink():
            raise QAError(f"symlink rejected under stages/: {entry.name}", code="symlink_rejected")
        if not entry.is_dir():
            continue
        safe_id = _safe_stage_dir_id(entry.name)
        if _omit and safe_id in _omit:
            continue
        mf_rel = f"stages/{safe_id}/stage-manifest.json"
        mf_path = base / mf_rel
        if not os.path.lexists(mf_path):
            continue
        raw_mf = read_planner_record(mf_path, root=base)
        mf_obj = loads_strict(raw_mf)
        verified_mf, art_obj = verify_stage_manifest(
            mf_obj,
            base_dir=base,
            expected_stage_id=safe_id,
            verify_output_bytes=True,
        )
        loaded[safe_id] = {
            "manifest": verified_mf,
            "artifact": art_obj,
            "manifest_path": Path(mf_path),
        }
    return loaded


def _persist_stage_manifest_and_artifact(
    out_path: Path,
    *,
    stage_spec: dict,
    art: dict,
    effective_recipe_sha256: str,
    input_sha256: str,
    parent_artifact_digests: list[str],
    recorded_at: str | None = None,
    preserved_manifest: dict | None = None,
    attempt: StageAttempt | None = None,
    workspace_root: str | Path | None = None,
    workspace_run_namespace: str | None = None,
) -> tuple[dict, Path, str]:
    """Durably persist stage output bytes + independent `stage-manifest.json` immediately."""
    sid = stage_spec["id"]
    mf_path, art_path, art_rel = stage_manifest_paths(out_path, sid)
    art_bytes = canon(verify_stage_output(art, expected_stage=sid))
    if len(art_bytes) > CAP:
        raise reconciliation_required(sid, "stage_output_too_large",
                                      attempt_id=attempt.attempt_id if attempt else None)
    if preserved_manifest is not None:
        if preserved_manifest.get("stage_id") != sid:
            raise QAError("preserved stage manifest stage_id mismatch", code="stage_mismatch")
        if preserved_manifest.get("input_sha256") != input_sha256:
            raise QAError("preserved stage manifest input_sha256 mismatch", code="stale_digest")
        if preserved_manifest.get("parent_artifact_digests") != sorted(set(parent_artifact_digests)):
            raise QAError(
                "preserved stage manifest parent_artifact_digests mismatch",
                code="parent_artifact_mismatch",
            )
        if preserved_manifest.get("output_sha256") != sha256_bytes(art_bytes):
            raise QAError("preserved stage manifest output_sha256 mismatch", code="digest_mismatch")
        if preserved_manifest.get("output_artifact_path") != art_rel:
            raise QAError("preserved stage manifest output_artifact_path mismatch", code="invalid_stage_manifest")
        mf_obj = deepcopy(preserved_manifest)
    else:
        mf_obj = build_stage_manifest(
            stage_spec=stage_spec,
            effective_recipe_sha256=effective_recipe_sha256,
            parent_artifact_digests=parent_artifact_digests,
            input_sha256=input_sha256,
            output_bytes=art_bytes,
            output_artifact_path=art_rel,
            status=_stage_manifest_status(stage_spec, art["status"]),
            recorded_at=recorded_at,
        )
    screen_artifact("planner-cache", art_bytes)
    screen_artifact("planner-cache-manifest", canon(mf_obj))
    if attempt is not None:
        if (
            not outcome_matches_attempt(attempt.intent, art)
            or _attempt_binding(stage_spec, attempt.intent["binding"]["operation_id"], art["subject"],
                                effective_recipe_sha256,
                                input_sha256, [u["artifact_digest"] for u in art["upstream"]])
            != attempt.intent["binding"]
        ):
            raise reconciliation_required(sid, "returned_outcome_binding_mismatch",
                                          attempt_id=attempt.attempt_id)
        attempt.complete(art, mf_obj)
    try:
        existing = _read_stage_projection_bytes(out_path, sid)
        for name, path in _stage_projections(out_path, sid).items():
            content = canon(mf_obj) if name == "manifest" else art_bytes
            if existing.get(name) != content:
                authorize_artifact("planner-cache-manifest" if name == "manifest" else "planner-cache")
                write_atomic(str(path), content, root=out_path)
    except (OSError, QAError) as exc:
        # Publication trouble cannot revoke the already committed provider
        # outcome. Keep the native record and expose deliberate reconciliation.
        raise reconciliation_required(sid, "projection_publication_incomplete",
                                      attempt_id=art["attempt_id"]) from exc
    if workspace_root is not None and workspace_run_namespace is not None:
        from .. import workspace as _ws

        _ws.record_planner_stage_checkpoint(
            workspace_root,
            workspace_run_namespace,
            stage_manifest_path=mf_path,
            stage_id=sid,
            status=mf_obj["status"],
        )
    return mf_obj, mf_path, art_rel


def _stage_projections(root, stage_id):
    manifest_path, artifact_path, _ = stage_manifest_paths(root, stage_id)
    return {
        "artifact": artifact_path,
        "flat": root / f"stage-{stage_id}.json",
        "manifest": manifest_path,
    }


def _read_stage_projection_bytes(root, stage_id):
    return {
        key: read_planner_record(path, root=root)
        for key, path in _stage_projections(root, stage_id).items()
        if os.path.lexists(path)
    }


def _verified_attempt_outcome(root, stage_id, record, operation_id):
    binding = record["binding"]
    artifact = verify_stage_output(record["artifact"], expected_stage=stage_id)
    manifest, _ = verify_stage_manifest(
        record["manifest"],
        verify_output_bytes=False,
        expected_stage_id=stage_id,
        expected_stage_profile_digest=binding.get("stage_profile_digest"),
        expected_effective_recipe_sha256=binding.get("effective_recipe_sha256"),
        expected_input_sha256=binding.get("input_sha256"),
        expected_parent_artifact_digests=binding.get("parent_artifact_digests"),
    )
    _, _, art_rel = stage_manifest_paths(root, stage_id)
    expected_binding = {
        "stage_id": stage_id,
        "kind": manifest["kind"],
        "role": manifest["role"],
        "optional": manifest["optional"],
        "operation_id": operation_id,
        "subject_sha256": normalized_sha(artifact["subject"]),
        "stage_profile_digest": manifest["stage_profile_digest"],
        "effective_recipe_sha256": manifest["effective_recipe_sha256"],
        "input_sha256": manifest["input_sha256"],
        "parent_artifact_digests": manifest["parent_artifact_digests"],
    }
    if (
        binding != expected_binding
        or not outcome_matches_attempt(record, artifact)
        or manifest["output_artifact_path"] != art_rel
        or manifest["output_sha256"] != sha256_bytes(canon(artifact))
        or manifest["parent_artifact_digests"] != sorted({u["artifact_digest"] for u in artifact["upstream"]})
        or manifest["status"] != _stage_manifest_status(
            {"builtin": stage_id in BUILTIN_RECIPE_STAGES, "optional": manifest["optional"]},
            artifact["status"],
        )
    ):
        raise reconciliation_required(stage_id, "native_outcome_binding_mismatch",
                                      attempt_id=record["attempt_id"])
    return artifact, manifest


def _load_resumable_stages(root, operation_id):
    try:
        if not root.is_dir():
            raise FileNotFoundError(root)
        return _inspect_resumable_stages(root, operation_id)
    except FileNotFoundError as exc:
        raise reconciliation_required(None, "resume_directory_disappeared") from exc


def _inspect_resumable_stages(root, operation_id):
    """Validate all existing authority before any stage can dispatch.

    A formerly committed projection can survive publication of a newer
    native result. Only its pinned predecessor or exact new bytes are
    accepted during recovery; unrelated bytes are never overwritten.
    """
    native = is_native_run(root, operation_id)
    manifests = {}
    stages = root / "stages"
    ids = set()
    if os.path.lexists(stages):
        if stages.is_symlink() or not stages.is_dir():
            raise QAError("Invalid planner stages directory.", code="unsafe_path")
        for path in sorted(stages.iterdir()):
            if path.is_symlink():
                raise QAError("Stage directory link refused.", code="symlink_rejected")
            if not path.is_dir():
                continue
            sid = _safe_stage_dir_id(path.name)
            ids.add(sid)
            latest_path, record = latest_attempt(root, sid)
            if record is None:
                continue
            if not native or record["status"] != "completed":
                raise reconciliation_required(sid, "dispatch_outcome_unknown",
                                              attempt_id=record["attempt_id"])
            art, mf = _verified_attempt_outcome(root, sid, record, operation_id)
            actual = _read_stage_projection_bytes(root, sid)
            expected = {"manifest": canon(mf), "artifact": canon(art), "flat": canon(art)}
            for key, raw in actual.items():
                if raw != expected[key] and sha256_bytes(raw) != record["prior_projection"].get(key):
                    raise QAError(f"Planner stage '{sid}' {key} disagrees with native outcome.",
                                  code="digest_mismatch", details={"stage_id": sid})
            manifests[sid] = {"artifact": art, "manifest": mf, "attempt_path": latest_path,
                              "projections": {k: sha256_bytes(v) for k, v in actual.items()}}

    for sid, entry in load_stage_manifests(root, _omit=set(manifests)).items():
        if entry["artifact"]["operation_id"] != operation_id:
            raise reconciliation_required(sid, "legacy_operation_mismatch")
        raw = _read_stage_projection_bytes(root, sid)
        if "flat" in raw and raw["flat"] != raw["artifact"]:
            raise QAError(f"Planner stage '{sid}' legacy flat artifact disagrees with checkpoint.",
                          code="digest_mismatch", details={"stage_id": sid})
        manifests[sid] = {**entry, "projections": {k: sha256_bytes(v) for k, v in raw.items()}}

    for flat in root.glob("stage-*.json"):
        sid = _safe_stage_dir_id(flat.name[6:-5])
        info = flat.lstat()
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
            raise QAError("Expected a regular stage projection with one link.", code="unsafe_path")
        ids.add(sid)
    for sid in sorted(ids - set(manifests)):
        _safe_stage_dir_id(sid)
        if _read_stage_projection_bytes(root, sid):
            raise reconciliation_required(sid, "legacy_orphan_projection")
    return manifests, native


def _stage_dispatch(
    root, spec, binding, checkpoints, *, source_is_writer, allow_dispatch, transport_fn,
    workspace_root, workspace_run_namespace,
):
    sid = spec["id"]
    if not allow_dispatch:
        raise reconciliation_required(sid, "resume_original_native_run")
    if root is None:
        if current_route_boundary() is not None:
            raise QAError("selected route requires a durable native writer", code="route_boundary_hold")
        return None, f"att-{sid}", transport_fn
    prior = checkpoints.get(sid, {}) if source_is_writer else {}
    attempt = StageAttempt(root, binding, latest_path=prior.get("attempt_path"),
                           prior_projection=prior.get("projections"))
    sender = transport_fn or _default_transport_call

    def preflight_writer():
        if not attempt.started and workspace_root is not None:
            from .. import workspace as _ws

            _ws.preflight_planner_stage_writer(workspace_root, workspace_run_namespace, sid)

    def before_send():
        preflight_writer()
        attempt.before_send()

    if current_route_boundary() is not None:
        if transport_fn not in (None, _default_transport_call):
            raise QAError("selected route requires QA native transport", code="route_boundary_hold")

        def bind_dispatch(seal):
            preflight_writer()
            attempt.bind_dispatch(seal)

        def record_usage(usage):
            attempt.usage_record = usage

        return attempt, attempt.attempt_id, _BoundStageSender(bind_dispatch, record_usage)

    if current_privacy() is not None and transport_fn in (None, _default_transport_call):
        return attempt, attempt.attempt_id, _PrivacyHTTPStageSender(before_send)

    def guarded_sender(route, messages):
        before_send()
        return sender(route, messages)

    return attempt, attempt.attempt_id, guarded_sender


def _project_stage(
    out_path, stage_spec, artifact, *, recipe, input_sha256, parents, attempt, checkpoint,
    workspace_root, workspace_run_namespace, checkpoint_entry, operation_id, native_output,
):
    if out_path is None:
        return None
    if native_output and attempt is None and checkpoint is None:
        # Explicit prior-manifest reuse is a validated local outcome, not a
        # dispatch. Bind the original envelope separately, preserving its
        # operation and attempt IDs even when the new run uses a distinct ID.
        attempt = StageAttempt(
            out_path,
            _attempt_binding(stage_spec, operation_id, artifact["subject"], recipe, input_sha256, parents),
            latest_path=checkpoint_entry.get("attempt_path"),
            prior_projection=checkpoint_entry.get("projections"),
            replay_source=artifact,
        )
    return _persist_stage_manifest_and_artifact(
        out_path,
        stage_spec=stage_spec,
        art=artifact,
        effective_recipe_sha256=recipe,
        input_sha256=input_sha256,
        parent_artifact_digests=parents,
        preserved_manifest=checkpoint,
        attempt=attempt,
        workspace_root=workspace_root,
        workspace_run_namespace=workspace_run_namespace,
    )[0]


def _attempt_binding(spec, operation_id, subject, recipe_sha, input_sha, parents):
    return {
        "stage_id": spec["id"], "kind": spec["kind"], "role": spec["role"], "optional": spec["optional"],
        "operation_id": operation_id, "subject_sha256": normalized_sha(subject),
        "stage_profile_digest": spec["stage_profile_digest"], "effective_recipe_sha256": recipe_sha,
        "input_sha256": input_sha, "parent_artifact_digests": sorted(set(parents)),
    }


def _try_reuse_stage_checkpoint(
    stage_spec: dict,
    *,
    subject: dict,
    expected_input_sha256: str,
    expected_parent_artifact_digests: list[str],
    stage_checkpoints: dict[str, dict],
) -> tuple[dict | None, str | None]:
    """Check verified on-disk stage checkpoint for safe zero-call reuse.

    Returns `(reused_artifact, invalidation_reason)`:
    - `(art, None)` when safe to reuse with zero model calls.
    - `(None, None)` when no checkpoint exists.
    - `(None, reason)` when valid checkpoint drifted (profile/parent/input/subject mismatch).
    """
    sid = stage_spec["id"]
    entry = stage_checkpoints.get(sid)
    if entry is None:
        return None, None
    mf = entry["manifest"]
    art = entry["artifact"]
    if art is None:
        return None, "missing_artifact"
    if mf["stage_profile_digest"] != stage_spec["stage_profile_digest"]:
        return None, "stage_profile_drift"
    if mf["parent_artifact_digests"] != sorted(set(expected_parent_artifact_digests)):
        return None, "parent_artifact_mismatch"
    if mf["input_sha256"] != expected_input_sha256:
        return None, "input_sha256_drift"
    if art["subject"] != normalize_subject(subject):
        return None, "subject_mismatch"
    if not stage_spec["builtin"]:
        if mf["status"] == "completed":
            payload = art.get("payload")
            if (
                not isinstance(payload, dict)
                or payload.get("advisory_only") is not True
                or payload.get("stage_id") != sid
                or payload.get("target_stage") != stage_spec["feed_target"]
            ):
                return None, "invalid_advice_payload"
        elif mf["status"] == "held":
            pass  # Replay the original known refusal; this was not an unknown dispatch.
        elif mf["status"] == "skipped_optional":
            if not stage_spec["optional"]:
                return None, "optional_flag_drift"
        else:
            return None, "invalid_status"
    else:
        allowed_statuses = ("completed", "held", "skipped_optional") if sid == "integration" else ("completed", "held")
        if mf["status"] not in allowed_statuses:
            return None, "invalid_status"
    return art, None


def _check_incomplete_result(artifact: dict, operation_id: str) -> None:
    """A new output directory does not make an uncertain attempt safe to repeat."""
    if artifact["operation_id"] != operation_id or artifact["status"] != "hold":
        return
    execution = artifact["route"].get("execution", {})
    reasons = execution.get("finish_reasons", [])
    if (any(reason not in ("stop", "unspecified") for reason in reasons)
            or (reasons and len(execution.get("batch_digests", [])) > 1)
            or any(r.startswith(("deadline_exceeded:", "artifact_too_large:", "response_too_large:"))
                   for r in artifact["hold_reasons"])):
        sid = artifact["stage"]
        raise QAError(f"{sid} has an incomplete provider result, inspect it before a new operation",
                      code="incomplete_stage_requires_review", details={"stage": sid})


def _check_incomplete_records(
    *,
    mode: str,
    stage_checkpoints: dict[str, dict],
    prior_manifest: dict | None,
    prior_map: dict[str, dict],
    operation_id: str,
) -> None:
    if mode != "live":
        return
    for saved in stage_checkpoints.values():
        if saved["manifest"]["status"] == "held":
            _check_incomplete_result(saved["artifact"], operation_id)
    for entry in (prior_manifest or {}).get("stages", []):
        if not isinstance(entry, dict) or entry.get("status") != "hold":
            continue
        sid = entry.get("id")
        if sid not in prior_map:
            raise QAError("missing prior hold receipt", code="incomplete_stage_requires_review")
        previous = verify_stage_output(prior_map[sid], expected_stage=sid)
        if previous["artifact_digest"] != entry.get("artifact_digest"):
            raise QAError("prior hold receipt differs from the manifest", code="digest_mismatch")
        _check_incomplete_result(previous, operation_id)


def _stage_inputs_for(
    spec: dict,
    outputs: dict[str, dict],
    *,
    advisors: dict[str, list[str]],
    parent: dict[str, str],
    story_input: dict,
    profiles: list[str],
    policies: list[str],
    requested_methods: list[dict] | None,
    require_boundary_obligations: bool,
    interface_contracts: list[dict] | None,
    envs: list[str],
    require_landed_scenario: bool,
) -> tuple[str, list[str], list[dict], list[dict]]:
    """Use the same projected inputs and parent identities for admission and execution."""
    sid = spec["id"]
    if not spec["builtin"]:
        projected, _, parents, _ = _extract_port_values(
            spec["reads"], story_input=story_input, builtin_outputs=outputs
        )
        key = normalized_sha({"stage_id": sid, "target_stage": spec["feed_target"],
                              "projected_ports": projected})
        return key, parents, [], []
    advice, upstream = [], []
    for aid in advisors[sid]:
        art = outputs[aid]
        if art["status"] == "completed" and isinstance(art.get("payload"), dict):
            items = art["payload"]["advice_items"]
            advice.append({"stage_id": aid, "advice_items": items})
            upstream.append({"artifact_id": f"advice:{aid}", "artifact_digest": art["artifact_digest"],
                             "projection_digest": normalized_sha(items)})
        else:
            advice.append({"stage_id": aid, "absent": True,
                           "reason": ",".join(art.get("hold_reasons") or [art["status"]])})
    parents = {u["artifact_digest"] for u in upstream}
    if sid in parent:
        parents.add(outputs[parent[sid]]["artifact_digest"])
    key = _expected_builtin_projection_digest(
        sid, story_input=story_input, builtin_outputs=outputs, qualified_profiles=profiles,
        policy_constraints=policies, requested_methods=requested_methods,
        require_boundary_obligations=require_boundary_obligations, interface_contracts=interface_contracts,
        qualified_environments=envs, require_landed_scenario=require_landed_scenario,
        advisory_inputs=advice,
    )
    return key, sorted(parents), advice, upstream


def _lookup_stage_output(
    spec: dict,
    key: str,
    parents: list[str],
    *,
    resume: bool,
    norm_subject: dict,
    stage_checkpoints: dict[str, dict],
    prior_manifest: dict | None,
    prior_map: dict[str, dict],
) -> tuple[dict | None, str | None, bool]:
    reason = None
    if resume:
        checkpoint, reason = _try_reuse_stage_checkpoint(
            spec, subject=norm_subject, expected_input_sha256=key,
            expected_parent_artifact_digests=parents, stage_checkpoints=stage_checkpoints,
        )
        if checkpoint is not None:
            return checkpoint, None, True
    previous = _try_reuse_prior(
        spec, subject=norm_subject, expected_projected_input_digest=key,
        prior_manifest=prior_manifest, prior_artifacts=prior_map,
    )
    if previous is not None and sorted({u["artifact_digest"] for u in previous["upstream"]}) == parents:
        return previous, None, False
    return None, reason, False


def _plan_stage_capacity(
    stages: list[dict],
    *,
    total_limit: int | None,
    require_boundary_obligations: bool,
    require_landed_scenario: bool,
    stage_checkpoints: dict[str, dict],
    prior_map: dict[str, dict],
    advisors: dict[str, list[str]],
    parent: dict[str, str],
    inputs_fn: Callable[[dict, dict[str, dict]], tuple[str, list[str], list[dict], list[dict]]],
    lookup_fn: Callable[[dict, str, list[str]], tuple[dict | None, str | None, bool]],
) -> tuple[dict[str, dict], set[str]]:
    # A completed status alone is not a credit. Verify the cached dependency chain
    # before charging any call against an aggregate or blocked stage allowance.
    mandatory = {s["id"] for s in stages if not s["optional"]}
    if require_boundary_obligations or require_landed_scenario:
        mandatory.add("integration")
    reusable: dict[str, dict] = {}
    if (stage_checkpoints or prior_map) and (total_limit is not None or any(
        s["route"].get("budget", {}).get("effective", {}).get("max_calls") == 0 for s in stages
    )):
        for spec in stages:
            sid = spec["id"]
            if spec["builtin"]:
                dependencies = set(advisors[sid])
                if sid in parent:
                    dependencies.add(parent[sid])
            else:
                dependencies = {p.split(".", 1)[0] for p in spec["reads"] if not p.startswith("story.")}
            if not dependencies.issubset(reusable):
                continue
            key, parents, _, _ = inputs_fn(spec, reusable)
            saved, _, _ = lookup_fn(spec, key, parents)
            if saved is not None:
                reusable[sid] = saved
        if (reusable.get("verification", {}).get("payload") or {}).get("boundary_obligations"):
            mandatory.add("integration")
    pending = mandatory - reusable.keys()
    blocked = [s["id"] for s in stages if s["id"] in pending
               and s["route"].get("budget", {}).get("effective", {}).get("max_calls") == 0]
    if blocked or (total_limit is not None and total_limit < len(pending)):
        raise QAError("insufficient capacity for mandatory planning stages", code="insufficient_call_budget",
                      details={"minimum_calls": len(pending), "max_total_calls": total_limit,
                               "blocked_stages": blocked})
    return reusable, pending


@planner_writer
def _run_planning_workflow_locked(
    *,
    request_id: str,
    operation_id: str,
    subject: dict,
    story_input: dict,
    qualified_profiles: list[str] | set[str],
    planner_config: dict | None = None,
    shared_config: dict | None = None,
    invocation: dict | None = None,
    overlay: dict | None = None,
    overlay_dir: Path | None = None,
    overlay_sha256: str | None = None,
    interface_contracts: list[dict] | None = None,
    qualified_environments: list[str] | set[str] | None = None,
    requested_methods: list[dict] | None = None,
    policy_constraints: list[str] | None = None,
    require_boundary_obligations: bool = False,
    require_landed_scenario: bool = False,
    prior_manifest: dict | None = None,
    prior_artifacts: dict[str, dict] | None = None,
    out_dir: str | Path | None = None,
    stage_dir: str | Path | None = None,
    resume: bool = False,
    workspace_root: str | Path | None = None,
    workspace_run_namespace: str | None = None,
    transport_fn: Callable[[dict, list[dict[str, str]]], tuple[str, str, dict]] | None = None,
    sanitizer: Callable[[dict], tuple[dict, dict]] | None = None,
    require_sanitizer: bool = True,
    mode: str = "live",
) -> dict:
    """Execute `qa-default/1` + optional overlay with provenance, per-stage manifests & resume."""
    import os

    started = time.monotonic()
    norm_subject = normalize_subject(subject)
    resolved = resolve_workflow_recipe(
        overlay=overlay,
        overlay_dir=overlay_dir,
        overlay_sha256=overlay_sha256,
        planner_config=planner_config,
        require_credentials=False,
        allow_unconfigured=mode != "live",
        shared_config=shared_config, invocation=invocation,
    )
    profiles = sorted(set(qualified_profiles))
    envs = sorted(set(qualified_environments or profiles))
    policies = list(policy_constraints or [])
    prior_map = prior_artifacts or {}

    if (workspace_root is None) != (workspace_run_namespace is None):
        raise QAError(
            "workspace_root and workspace_run_namespace must be provided together",
            code="invalid_workspace_contract",
        )

    out_path = Path(out_dir) if out_dir is not None else None
    eff_stage_dir = Path(stage_dir) if stage_dir is not None else out_path
    stage_checkpoints: dict[str, dict] = {}
    native_source = False
    source_is_writer = (
        out_path is not None and eff_stage_dir is not None and out_path.resolve() == eff_stage_dir.resolve()
    )
    if resume:
        if eff_stage_dir is None:
            raise QAError("resume=True requires out_dir or stage_dir", code="invalid_arguments")
        stage_checkpoints, native_source = _load_resumable_stages(eff_stage_dir, operation_id)
        if out_path is not None and not source_is_writer:
            destination, native_destination = _load_resumable_stages(out_path, operation_id)
            if native_destination:
                raise reconciliation_required(None, "projection_destination_is_native_run")
            # A separate destination is a projection, not another writer for
            # an admitted attempt. Refuse to overwrite an independent history.
            for sid, entry in destination.items():
                source = stage_checkpoints.get(sid, {})
                if (entry.get("attempt_path") or entry["artifact"] != source.get("artifact")
                        or entry["manifest"] != source.get("manifest")):
                    raise reconciliation_required(sid, "resume_destination_conflict")
    allow_dispatch = not resume or (native_source and source_is_writer)
    native_output = out_path is not None and source_is_writer and allow_dispatch

    admission = _route_admission(resolved, norm_subject, operation_id) if mode == "live" else None
    if admission is not None and resume:
        prior_admission = _read_route_admission(eff_stage_dir)
        if prior_admission is None and stage_checkpoints:
            raise QAError(
                "live checkpoint has no saved route admission; replay it offline or start a new operation",
                code="missing_route_admission",
            )
        if prior_admission is not None:
            if prior_admission.get("subject_sha256") != admission["subject_sha256"]:
                raise QAError("live checkpoint belongs to a different subject", code="subject_mismatch")
            if prior_admission.get("operation_id") == operation_id and prior_admission != admission:
                raise QAError(
                    "live route changed for this operation; restore the admitted route or use a new operation and output directory",
                    code="llm_route_changed",
                )

    _check_incomplete_records(
        mode=mode,
        stage_checkpoints=stage_checkpoints,
        prior_manifest=prior_manifest,
        prior_map=prior_map,
        operation_id=operation_id,
    )

    stages = resolved["stages"]
    controls = next((s["route"]["budget"]["effective"] for s in stages if "budget" in s["route"]), {})
    total_limit = controls.get("max_total_calls")
    timeout = controls.get("total_timeout_seconds")
    workflow_deadline = started + timeout if timeout is not None else None
    parent = {"verification": "acceptance", "integration": "verification"}
    advisors = {sid: [s["id"] for s in stages if s.get("feed_target") == sid]
                for sid in BUILTIN_RECIPE_STAGES}

    def inputs_for(spec, outputs):
        return _stage_inputs_for(
            spec,
            outputs,
            advisors=advisors,
            parent=parent,
            story_input=story_input,
            profiles=profiles,
            policies=policies,
            requested_methods=requested_methods,
            require_boundary_obligations=require_boundary_obligations,
            interface_contracts=interface_contracts,
            envs=envs,
            require_landed_scenario=require_landed_scenario,
        )

    def lookup(spec, key, parents):
        return _lookup_stage_output(
            spec,
            key,
            parents,
            resume=resume,
            norm_subject=norm_subject,
            stage_checkpoints=stage_checkpoints,
            prior_manifest=prior_manifest,
            prior_map=prior_map,
        )

    reusable, pending = _plan_stage_capacity(
        stages,
        total_limit=total_limit,
        require_boundary_obligations=require_boundary_obligations,
        require_landed_scenario=require_landed_scenario,
        stage_checkpoints=stage_checkpoints,
        prior_map=prior_map,
        advisors=advisors,
        parent=parent,
        inputs_fn=inputs_for,
        lookup_fn=lookup,
    )

    if out_path is not None and admission is not None:
        existing_admission = _read_route_admission(out_path)
        if existing_admission is None:
            write_exclusive(out_path / _ROUTE_ADMISSION_FILE, canon(admission), root=out_path)
        elif existing_admission != admission:
            raise QAError(
                "output directory already binds a different live operation or route",
                code="llm_route_changed",
            )

    builtin_outputs: dict[str, dict] = {}
    stage_outputs: dict[str, dict] = {}
    stage_manifests: dict[str, dict] = {}
    manifest_stages: list[dict] = []
    total_calls = 0
    reused_stages: list[str] = []
    executed_stages: list[str] = []
    invalidated_stages: list[str] = []
    invalidated_set: set[str] = set()
    invalidated_builtin = False
    overall_status = "completed"
    hold_reasons: list[str] = []

    for spec in stages:
        sid = spec["id"]
        if (builtin_outputs.get("verification", {}).get("payload") or {}).get("boundary_obligations"):
            if "integration" not in reusable:
                pending.add("integration")
        pending.discard(sid)
        route = dict(spec["route"])
        if total_limit is not None:
            route["_available_calls"] = max(0, total_limit - total_calls - len(pending))
        if workflow_deadline is not None:
            route["_workflow_deadline"] = workflow_deadline
        spec = {**spec, "route": route}
        inp_key, expected_parents, adv_inputs, extra_up = inputs_for(spec, stage_outputs)
        if spec["builtin"]:
            forced_invalidate = invalidated_builtin
        else:
            sources = {p.split(".", 1)[0] for p in spec["reads"] if not p.startswith("story.")}
            forced_invalidate = bool(sources & invalidated_set)
        if forced_invalidate:
            art, inv_reason, from_checkpoint = None, "upstream_invalidated", False
        else:
            art, inv_reason, from_checkpoint = lookup(spec, inp_key, expected_parents)
        was_reused = art is not None
        if was_reused:
            reused_stages.append(sid)
        attempt = None
        if not spec["builtin"]:
            parent_digests = expected_parents
            reused_from_checkpoint = from_checkpoint
            if art is None:
                if inv_reason is not None:
                    invalidated_stages.append(sid)
                    invalidated_set.add(sid)
                if mode == "live":
                    _ensure_route_credentials(spec["route"], sid)
                attempt, attempt_id, stage_sender = _stage_dispatch(
                    out_path, spec, _attempt_binding(spec, operation_id, norm_subject,
                        resolved["effective_recipe_sha256"], inp_key, parent_digests),
                    stage_checkpoints, source_is_writer=source_is_writer,
                    allow_dispatch=allow_dispatch, transport_fn=transport_fn,
                    workspace_root=workspace_root, workspace_run_namespace=workspace_run_namespace,
                )
                art = run_advice_stage(
                    stage_spec=spec,
                    request_id=f"{request_id}-{sid}",
                    operation_id=operation_id,
                    attempt_id=attempt_id,
                    subject=norm_subject,
                    story_input=story_input,
                    builtin_outputs=builtin_outputs,
                    transport_fn=stage_sender,
                    sanitizer=sanitizer,
                    require_sanitizer=require_sanitizer,
                    mode=mode,
                )
                was_reused = False
                reused_from_checkpoint = False
                executed_stages.append(sid)
                total_calls += int(art["route"]["calls"])

            stage_outputs[sid] = art
            if not spec["optional"] and (art["status"] != "completed" or not isinstance(art.get("payload"), dict)):
                overall_status = "hold"
                hold_reasons.append(f"required_specialist_failed:{sid}")

            art_rel = f"stage-{sid}.json"
            actual_parents = sorted({u["artifact_digest"] for u in art["upstream"]})
            entry = stage_checkpoints.get(sid, {})
            orig_mf = entry.get("manifest") if reused_from_checkpoint else None
            mf_obj = _project_stage(
                out_path, spec, art, recipe=resolved["effective_recipe_sha256"],
                input_sha256=inp_key, parents=actual_parents, attempt=attempt, checkpoint=orig_mf,
                workspace_root=workspace_root, workspace_run_namespace=workspace_run_namespace,
                checkpoint_entry=entry, operation_id=operation_id, native_output=native_output,
            )
            if mf_obj is not None:
                stage_manifests[sid] = mf_obj
            manifest_stages.append({
                "id": sid,
                "kind": spec["kind"],
                "role": spec["role"],
                "builtin": False,
                "optional": spec["optional"],
                "stage_profile_digest": spec["stage_profile_digest"],
                "prompt_sha256": spec["prompt_sha256"],
                "prompt_version": spec["prompt_version"],
                "projected_input_digest": inp_key,
                "upstream_digests": [u["artifact_digest"] for u in art["upstream"]],
                "artifact_digest": art["artifact_digest"],
                "artifact_file": art_rel,
                "status": art["status"],
                "reused_from_prior": was_reused,
                "calls": 0 if was_reused else int(art["route"]["calls"]),
                "route": art["route"],
            })
            if overall_status != "completed":
                break
            continue

        reused_from_checkpoint = from_checkpoint
        if art is None:
            if inv_reason is not None:
                invalidated_stages.append(sid)
                invalidated_set.add(sid)
                invalidated_builtin = True
            if mode == "live":
                needs_cred = True
                if sid == "integration":
                    ver_obs = (builtin_outputs["verification"].get("payload") or {}).get("boundary_obligations") or []
                    needs_cred = bool(ver_obs)
                if needs_cred:
                    _ensure_route_credentials(spec["route"], sid)
            attempt, attempt_id, stage_sender = _stage_dispatch(
                out_path, spec, _attempt_binding(spec, operation_id, norm_subject,
                    resolved["effective_recipe_sha256"], inp_key, expected_parents),
                stage_checkpoints, source_is_writer=source_is_writer,
                allow_dispatch=allow_dispatch, transport_fn=transport_fn,
                workspace_root=workspace_root, workspace_run_namespace=workspace_run_namespace,
            )
            if sid == "acceptance":
                art = run_acceptance_stage(
                    request_id=f"{request_id}-acceptance",
                    operation_id=operation_id,
                    attempt_id=attempt_id,
                    subject=norm_subject,
                    story_input=story_input,
                    route=spec["route"],
                    system_prompt_override=spec["prompt_text"],
                    prompt_version_override=spec["prompt_version"],
                    advisory_inputs=adv_inputs or None,
                    extra_upstream=extra_up or None,
                    transport_fn=stage_sender,
                    sanitizer=sanitizer,
                    require_sanitizer=require_sanitizer,
                    mode=mode,
                )
            elif sid == "verification":
                art = run_verification_stage(
                    request_id=f"{request_id}-verification",
                    operation_id=operation_id,
                    attempt_id=attempt_id,
                    subject=norm_subject,
                    acceptance_output=builtin_outputs["acceptance"],
                    qualified_profiles=profiles,
                    requested_methods=requested_methods,
                    policy_constraints=policies,
                    require_boundary_obligations=require_boundary_obligations,
                    route=spec["route"],
                    system_prompt_override=spec["prompt_text"],
                    prompt_version_override=spec["prompt_version"],
                    advisory_inputs=adv_inputs or None,
                    extra_upstream=extra_up or None,
                    transport_fn=stage_sender,
                    sanitizer=sanitizer,
                    require_sanitizer=require_sanitizer,
                    mode=mode,
                )
            else:
                art = run_integration_stage(
                    request_id=f"{request_id}-integration",
                    operation_id=operation_id,
                    attempt_id=attempt_id,
                    subject=norm_subject,
                    verification_output=builtin_outputs["verification"],
                    interface_contracts=interface_contracts,
                    qualified_environments=envs,
                    require_landed_scenario=require_landed_scenario,
                    route=spec["route"],
                    system_prompt_override=spec["prompt_text"],
                    prompt_version_override=spec["prompt_version"],
                    advisory_inputs=adv_inputs or None,
                    extra_upstream=extra_up or None,
                    transport_fn=stage_sender,
                    sanitizer=sanitizer,
                    require_sanitizer=require_sanitizer,
                    mode=mode,
                )
            was_reused = False
            reused_from_checkpoint = False
            executed_stages.append(sid)
            total_calls += int(art["route"]["calls"])

        builtin_outputs[sid] = art
        stage_outputs[sid] = art
        art_rel = f"stage-{sid}.json"
        actual_parents = sorted({u["artifact_digest"] for u in art["upstream"]})
        entry = stage_checkpoints.get(sid, {})
        orig_mf = entry.get("manifest") if reused_from_checkpoint else None
        mf_obj = _project_stage(
            out_path, spec, art, recipe=resolved["effective_recipe_sha256"],
            input_sha256=inp_key, parents=actual_parents, attempt=attempt, checkpoint=orig_mf,
            workspace_root=workspace_root, workspace_run_namespace=workspace_run_namespace,
            checkpoint_entry=entry, operation_id=operation_id, native_output=native_output,
        )
        if mf_obj is not None:
            stage_manifests[sid] = mf_obj
        manifest_stages.append({
            "id": sid,
            "kind": spec["kind"],
            "role": spec["role"],
            "builtin": True,
            "optional": spec["optional"],
            "stage_profile_digest": spec["stage_profile_digest"],
            "prompt_sha256": spec["prompt_sha256"],
            "prompt_version": spec["prompt_version"],
            "projected_input_digest": inp_key,
            "upstream_digests": [u["artifact_digest"] for u in art["upstream"]],
            "artifact_digest": art["artifact_digest"],
            "artifact_file": art_rel,
            "status": art["status"],
            "reused_from_prior": was_reused,
            "calls": 0 if was_reused else int(art["route"]["calls"]),
            "route": art["route"],
        })
        allowed_next = ("completed", "not_applicable") if sid == "integration" else ("completed",)
        if art["status"] not in allowed_next:
            overall_status = art["status"]
            hold_reasons.extend(art.get("hold_reasons") or [f"{sid}_{art['status']}"])
            break

    manifest = {
        "schema": WORKFLOW_MANIFEST_SCHEMA,
        "recipe_id": resolved["recipe_id"],
        "overlay_applied": resolved["overlay_applied"],
        "overlay_sha256": resolved["overlay_sha256"],
        "effective_recipe_sha256": resolved["effective_recipe_sha256"],
        "subject": norm_subject,
        "status": overall_status,
        "hold_reasons": hold_reasons,
        "total_model_calls": total_calls,
        "reused_stages": reused_stages,
        "executed_stages": executed_stages,
        "stages": manifest_stages,
    }
    manifest["manifest_sha256"] = normalized_sha(manifest)
    if out_path is not None:
        manifest_bytes = canon(manifest)
        if len(manifest_bytes) > CAP:
            raise QAError("workflow manifest exceeds replay capacity", code="artifact_too_large")
        # The rooted writer already flushes the pinned parent on POSIX and
        # uses write-through publication on Windows.
        screen_artifact("planner-workflow-manifest", manifest_bytes)
        write_atomic(str(out_path / "workflow-manifest.json"), manifest_bytes, root=out_path)
    if out_path is None and current_privacy() is not None:
        screen_artifact("planner-workflow-manifest", canon(manifest))
        for artifact in stage_outputs.values():
            screen_artifact("planner-cache", canon(artifact))
    return {
        "manifest": manifest,
        "stage_outputs": stage_outputs,
        "stage_manifests": stage_manifests,
        "invalidated_stages": invalidated_stages,
    }


def run_planning_workflow(
    *,
    request_id: str,
    operation_id: str,
    subject: dict,
    story_input: dict,
    qualified_profiles: list[str] | set[str],
    planner_config: dict | None = None,
    shared_config: dict | None = None,
    invocation: dict | None = None,
    overlay: dict | None = None,
    overlay_dir: Path | None = None,
    overlay_sha256: str | None = None,
    interface_contracts: list[dict] | None = None,
    qualified_environments: list[str] | set[str] | None = None,
    requested_methods: list[dict] | None = None,
    policy_constraints: list[str] | None = None,
    require_boundary_obligations: bool = False,
    require_landed_scenario: bool = False,
    prior_manifest: dict | None = None,
    prior_artifacts: dict[str, dict] | None = None,
    out_dir: str | Path | None = None,
    stage_dir: str | Path | None = None,
    resume: bool = False,
    workspace_root: str | Path | None = None,
    workspace_run_namespace: str | None = None,
    transport_fn: Callable[[dict, list[dict[str, str]]], tuple[str, str, dict]] | None = None,
    sanitizer: Callable[[dict], tuple[dict, dict]] | None = None,
    require_sanitizer: bool = True,
    mode: str = "live",
) -> dict:
    """Execute `qa-default/1` + optional overlay with provenance, per-stage manifests & resume."""
    from .protected_host import current_protected_task

    protected = current_protected_task()
    if protected is not None:
        protected.verify_out_dir(out_dir)
    if current_route_boundary() is not None and (out_dir is None or mode != "live"
                                                or transport_fn not in (None, _default_transport_call)):
        raise QAError("selected route requires a durable native workflow", code="route_boundary_hold")
    if (
        out_dir is not None
        and not resume
        and stage_dir is None
        and isinstance(operation_id, str)
        and operation_id.strip()
        and not os.path.lexists(out_dir)
    ):
        norm_subject = normalize_subject(subject)
        resolved = resolve_workflow_recipe(
            overlay=overlay,
            overlay_dir=overlay_dir,
            overlay_sha256=overlay_sha256,
            planner_config=planner_config,
            require_credentials=False,
            allow_unconfigured=mode != "live",
            shared_config=shared_config,
            invocation=invocation,
        )
        prior_map = prior_artifacts or {}
        _check_incomplete_records(
            mode=mode,
            stage_checkpoints={},
            prior_manifest=prior_manifest,
            prior_map=prior_map,
            operation_id=operation_id,
        )
        stages = resolved["stages"]
        controls = next((s["route"]["budget"]["effective"] for s in stages if "budget" in s["route"]), {})
        total_limit = controls.get("max_total_calls")
        profiles = sorted(set(qualified_profiles))
        envs = sorted(set(qualified_environments or profiles))
        policies = list(policy_constraints or [])
        parent = {"verification": "acceptance", "integration": "verification"}
        advisors = {sid: [s["id"] for s in stages if s.get("feed_target") == sid]
                    for sid in BUILTIN_RECIPE_STAGES}
        _plan_stage_capacity(
            stages,
            total_limit=total_limit,
            require_boundary_obligations=require_boundary_obligations,
            require_landed_scenario=require_landed_scenario,
            stage_checkpoints={},
            prior_map=prior_map,
            advisors=advisors,
            parent=parent,
            inputs_fn=lambda spec, outputs: _stage_inputs_for(
                spec,
                outputs,
                advisors=advisors,
                parent=parent,
                story_input=story_input,
                profiles=profiles,
                policies=policies,
                requested_methods=requested_methods,
                require_boundary_obligations=require_boundary_obligations,
                interface_contracts=interface_contracts,
                envs=envs,
                require_landed_scenario=require_landed_scenario,
            ),
            lookup_fn=lambda spec, key, parents: _lookup_stage_output(
                spec,
                key,
                parents,
                resume=False,
                norm_subject=norm_subject,
                stage_checkpoints={},
                prior_manifest=prior_manifest,
                prior_map=prior_map,
            ),
        )
    return _run_planning_workflow_locked(
        request_id=request_id,
        operation_id=operation_id,
        subject=subject,
        story_input=story_input,
        qualified_profiles=qualified_profiles,
        planner_config=planner_config,
        shared_config=shared_config,
        invocation=invocation,
        overlay=overlay,
        overlay_dir=overlay_dir,
        overlay_sha256=overlay_sha256,
        interface_contracts=interface_contracts,
        qualified_environments=qualified_environments,
        requested_methods=requested_methods,
        policy_constraints=policy_constraints,
        require_boundary_obligations=require_boundary_obligations,
        require_landed_scenario=require_landed_scenario,
        prior_manifest=prior_manifest,
        prior_artifacts=prior_artifacts,
        out_dir=out_dir,
        stage_dir=stage_dir,
        resume=resume,
        workspace_root=workspace_root,
        workspace_run_namespace=workspace_run_namespace,
        transport_fn=transport_fn,
        sanitizer=sanitizer,
        require_sanitizer=require_sanitizer,
        mode=mode,
    )


def load_prior_workflow_artifacts(manifest_path: str | Path) -> tuple[dict, dict[str, dict]]:
    """Load a prior `workflow-manifest.json` and its sibling stage artifacts for selective replay."""
    mp = Path(manifest_path)
    root = mp.parent
    admitted = root.lstat()
    manifest = loads_strict(read_planner_record(mp, root=root))
    run_path = root / RUN_FILE
    if os.path.lexists(run_path):
        try:
            run = loads_strict(read_planner_record(run_path, root=root))
        except FileNotFoundError as exc:
            raise reconciliation_required(None, "prior_run_identity_missing") from exc
        if not isinstance(run, dict) or not isinstance(run.get("operation_id"), str):
            raise reconciliation_required(None, "invalid_prior_run_identity")
        _load_resumable_stages(mp.parent, run["operation_id"])
    verify_workflow_manifest(manifest)
    artifacts: dict[str, dict] = {}
    for entry in manifest.get("stages") or []:
        rel = entry.get("artifact_file")
        if isinstance(rel, str) and rel and "/" not in rel and "\\" not in rel and ".." not in rel:
            art_path = mp.parent / rel
            if art_path.is_file() and not art_path.is_symlink():
                artifacts[entry["id"]] = loads_strict(read_planner_record(art_path, root=root))
    if not os.path.samestat(admitted, root.lstat()):
        raise reconciliation_required(None, "prior_run_identity_changed")
    return manifest, artifacts


def verify_workflow_manifest(
    manifest: object,
    *,
    expected_subject: dict | None = None,
    acceptance_digest: str | None = None,
    verification_digest: str | None = None,
    integration_digest: str | None = None,
) -> dict:
    """Validate workflow manifest integrity and optional stage-digest bindings."""
    if not isinstance(manifest, dict) or manifest.get("schema") != WORKFLOW_MANIFEST_SCHEMA:
        raise QAError(
            f"workflow manifest schema must be {WORKFLOW_MANIFEST_SCHEMA}",
            code="invalid_workflow_manifest",
        )
    expected_sha = normalized_sha({k: v for k, v in manifest.items() if k != "manifest_sha256"})
    if manifest.get("manifest_sha256") != expected_sha:
        raise QAError(
            "workflow manifest digest mismatch",
            code="stale_digest",
            details={"expected": expected_sha, "actual": manifest.get("manifest_sha256")},
        )
    if expected_subject is not None and manifest.get("subject") != normalize_subject(expected_subject):
        raise QAError(
            "workflow manifest subject mismatch",
            code="cross_plan_swap",
        )
    if any(d is not None for d in (acceptance_digest, verification_digest, integration_digest)):
        if manifest.get("status") not in ("completed", "not_applicable"):
            raise QAError(
                f"workflow manifest status {manifest.get('status')!r} is not eligible for oracle compilation",
                code="invalid_workflow_manifest",
                details={"status": manifest.get("status")},
            )
    by_id = {
        s["id"]: s for s in (manifest.get("stages") or []) if isinstance(s, dict) and isinstance(s.get("id"), str)
    }
    for stage_id, exp_digest in (
        ("acceptance", acceptance_digest),
        ("verification", verification_digest),
        ("integration", integration_digest),
    ):
        if exp_digest is not None:
            entry = by_id.get(stage_id)
            if entry is None or entry.get("artifact_digest") != exp_digest:
                raise QAError(
                    f"workflow manifest {stage_id} digest mismatch",
                    code="stale_digest",
                    details={"stage": stage_id, "expected": exp_digest},
                )
    return manifest
