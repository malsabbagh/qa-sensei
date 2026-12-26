"""Integration Designer model stage (`IntegrationPlan/v1`, #57).

Consumes boundary-crossing obligations from `VerificationPlan/v1`, relevant
criteria, interface contracts, and qualified environments only.
- Single-component stories with no boundary obligations short-circuit to
  `not_applicable` with zero model calls.
- Unavailable required environment or missing interface contract holds
  explicitly — never silently simulates.
- Structured allowlisted actions only; never emits shell commands.
- Explicitly separates `pre_merge` candidate checks from `landed` artifact checks.
"""
from __future__ import annotations

from copy import deepcopy
import re
from typing import Callable

from ..common import QAError, normalized_sha
from .envelope import (
    STAGE_INPUT_SCHEMAS,
    build_stage_input,
    build_stage_output,
    project_fields,
    verify_upstream_chain,
)
from .transport import call_stage_model

INTEGRATION_PLAN_SCHEMA = "sensei.qa.integration-plan/1.0"
INTEGRATION_INPUT_SCHEMA = STAGE_INPUT_SCHEMAS["integration"]
INTEGRATION_PROMPT_VERSION = "integration-designer/1.0"

ALLOWED_INTEGRATION_ACTIONS = frozenset({
    "arrange",
    "seed_data",
    "write_note",
    "c_store_write",
    "c_store_reconnect_read",
    "ui_save",
    "ui_reload",
    "ui_reopen",
    "replace_service",
    "restart_service",
    "assert_persisted",
    "assert_json",
    "assert_unrelated_preserved",
    "teardown",
})

_FORBIDDEN_CMD_RE = re.compile(
    r"\$\(|`[^`]*`|\b(?:bash\s+-c|sh\s+-c|os\.system|subprocess\.|eval\(|exec\()\b",
    re.IGNORECASE,
)

_PLAN_KEYS = frozenset({
    "schema",
    "story_id",
    "applicability",
    "not_applicable_reason",
    "parent_artifact_digest",
    "stage_scope",
    "components",
    "setup_steps",
    "scenarios",
    "cleanup_steps",
})
_SCENARIO_KEYS = frozenset({
    "scenario_id",
    "criterion_ids",
    "profile",
    "stage",
    "steps",
    "boundary_assertions",
    "failure_restart_control",
    "preserves_unrelated_data",
    "evidence_types",
})
_STEP_KEYS = frozenset({
    "step_id",
    "action",
    "target",
    "criterion_ids",
    "expected_effect",
})
_CTRL_KEYS = frozenset({
    "control_type",
    "description",
    "fails_when",
})

SYSTEM_PROMPT = (
    "You are the independent QA Integration Designer. "
    "From selected boundary obligations, criteria, interface contracts, and qualified environments, "
    "emit ONLY a single valid JSON object (no markdown prose) matching exact closed schema "
    "sensei.qa.integration-plan/1.0 with these EXACT top-level keys: "
    "schema ('sensei.qa.integration-plan/1.0'), story_id (string), "
    "applicability ('applicable' or 'not_applicable'), not_applicable_reason (null when applicable), "
    "parent_artifact_digest (exact 64-hex parent_artifact_digest from input), "
    "stage_scope ('pre_merge', 'landed', or 'both'), components (nonempty string list), "
    "setup_steps (string list), scenarios (nonempty list), cleanup_steps (nonempty string list). "
    "Each scenario object has EXACT keys: scenario_id (string), "
    "criterion_ids (nonempty list copied ONLY from input checks.*.criterion_ids — NEVER check_id values like CHK-...), "
    "profile (exact string from qualified_environments), stage ('pre_merge' or 'landed'), "
    "steps (nonempty list), boundary_assertions (nonempty string list), "
    "failure_restart_control ({control_type, description, fails_when}), "
    "preserves_unrelated_data (boolean), evidence_types (nonempty string list). "
    "Each step object has EXACT keys: step_id (string), action (one of: arrange, seed_data, "
    "write_note, c_store_write, c_store_reconnect_read, ui_save, ui_reload, ui_reopen, "
    "replace_service, restart_service, assert_persisted, assert_json, assert_unrelated_preserved, "
    "teardown), target (string), "
    "criterion_ids (nonempty list copied ONLY from input checks.*.criterion_ids — NEVER check_id values), "
    "expected_effect (string). "
    "For persistence/restart obligations include write_note/c_store_write/ui_save BEFORE "
    "restart_service/replace_service BEFORE c_store_reconnect_read/ui_reopen/assert_persisted. "
    "When required_stages is provided in input (e.g. ['pre_merge', 'landed']), set stage_scope to 'both' "
    "and emit at least one scenario with stage='pre_merge' and at least one scenario with stage='landed'. "
    "NEVER emit shell commands or extra keys."
)


def _check_no_commands(obj, path: str) -> None:
    if isinstance(obj, str):
        if _FORBIDDEN_CMD_RE.search(obj):
            raise QAError(
                f"forbidden shell command/token detected at {path}",
                code="forbidden_executable_command",
            )
    elif isinstance(obj, list):
        for idx, item in enumerate(obj):
            _check_no_commands(item, f"{path}[{idx}]")
    elif isinstance(obj, dict):
        for k, v in obj.items():
            if k in ("command", "shell_command", "script", "bash", "cmd"):
                raise QAError(
                    f"forbidden command field '{k}' at {path}.{k}",
                    code="forbidden_executable_command",
                )
            _check_no_commands(v, f"{path}.{k}")


def validate_integration_plan(
    plan: dict,
    verification_payload: dict,
    *,
    expected_parent_digest: str,
    qualified_environments: set[str] | frozenset[str],
    require_persistence_restart: bool = False,
    require_landed_scenario: bool = False,
) -> dict:
    """Deterministically validate `IntegrationPlan/v1`."""
    if not isinstance(plan, dict):
        raise QAError("integration plan must be an object", code="invalid_integration_plan")
    missing = sorted(_PLAN_KEYS - set(plan.keys()))
    extra = sorted(set(plan.keys()) - _PLAN_KEYS)
    if missing or extra:
        raise QAError(
            f"integration plan keys mismatch (missing={missing}, extra={extra})",
            code="invalid_integration_plan",
        )
    if plan["schema"] != INTEGRATION_PLAN_SCHEMA:
        raise QAError(f"schema must be {INTEGRATION_PLAN_SCHEMA}", code="invalid_integration_plan")
    if plan["story_id"] != verification_payload["story_id"]:
        raise QAError("cross-plan story_id mismatch", code="cross_plan_swap")
    if plan["parent_artifact_digest"] != expected_parent_digest:
        raise QAError("parent_artifact_digest mismatch", code="stale_digest")

    _check_no_commands(plan, "integration_plan")

    app = plan["applicability"]
    if app not in ("applicable", "not_applicable"):
        raise QAError(f"invalid applicability: {app!r}", code="invalid_integration_plan")
    if app == "not_applicable":
        if not isinstance(plan["not_applicable_reason"], str) or not plan["not_applicable_reason"].strip():
            raise QAError("not_applicable requires a nonempty reason", code="invalid_integration_plan")
        return deepcopy(plan)

    if plan["stage_scope"] not in ("pre_merge", "landed", "both"):
        raise QAError(f"invalid stage_scope: {plan['stage_scope']!r}", code="invalid_integration_plan")
    if not isinstance(plan["components"], list) or not plan["components"]:
        raise QAError("components must be a nonempty list", code="invalid_integration_plan")
    if not isinstance(plan["setup_steps"], list) or not isinstance(plan["cleanup_steps"], list) or not plan["cleanup_steps"]:
        raise QAError("setup_steps must be a list and cleanup_steps must be nonempty", code="invalid_integration_plan")

    known_criteria = {
        cid
        for chk in verification_payload.get("checks", [])
        for cid in chk.get("criterion_ids", [])
    }

    scenarios = plan["scenarios"]
    if not isinstance(scenarios, list) or not scenarios:
        raise QAError("applicable integration plan requires at least one scenario", code="invalid_integration_plan")

    has_restart_flow = False
    for idx, sc in enumerate(scenarios):
        if not isinstance(sc, dict) or set(sc.keys()) != _SCENARIO_KEYS:
            raise QAError(f"scenarios[{idx}] invalid shape", code="invalid_integration_plan")
        if sc["profile"] not in qualified_environments:
            raise QAError(
                f"scenario '{sc['scenario_id']}' requires unavailable environment/profile: {sc['profile']!r}",
                code="unavailable_integration_environment",
                details={"scenario_id": sc["scenario_id"], "profile": sc["profile"]},
            )
        if sc["stage"] not in ("pre_merge", "landed"):
            raise QAError(f"scenario '{sc['scenario_id']}' stage must be pre_merge or landed", code="invalid_integration_plan")
        if not isinstance(sc["criterion_ids"], list) or not sc["criterion_ids"]:
            raise QAError(f"scenario '{sc['scenario_id']}' must map criterion_ids", code="invalid_integration_plan")
        for cid in sc["criterion_ids"]:
            if cid not in known_criteria:
                raise QAError(
                    f"scenario '{sc['scenario_id']}' references unknown criterion '{cid}' (valid criterion_ids: {sorted(known_criteria)})",
                    code="unknown_criterion_id",
                )

        ctrl = sc["failure_restart_control"]
        if not isinstance(ctrl, dict) or set(ctrl.keys()) != _CTRL_KEYS:
            raise QAError(f"scenario '{sc['scenario_id']}' invalid failure_restart_control", code="invalid_integration_plan")

        steps = sc["steps"]
        if not isinstance(steps, list) or not steps:
            raise QAError(f"scenario '{sc['scenario_id']}' steps must be nonempty", code="invalid_integration_plan")
        actions_in_sc = []
        for sidx, step in enumerate(steps):
            if not isinstance(step, dict) or set(step.keys()) != _STEP_KEYS:
                raise QAError(f"scenarios[{idx}].steps[{sidx}] invalid shape", code="invalid_integration_plan")
            if step["action"] not in ALLOWED_INTEGRATION_ACTIONS:
                raise QAError(
                    f"disallowed integration action: {step['action']!r}",
                    code="forbidden_executable_command",
                )
            if not isinstance(step["criterion_ids"], list) or not step["criterion_ids"]:
                raise QAError(f"step '{step['step_id']}' must map to at least one criterion_id", code="invalid_integration_plan")
            for cid in step["criterion_ids"]:
                if cid not in known_criteria:
                    raise QAError(
                        f"step '{step['step_id']}' references unknown criterion '{cid}' (valid criterion_ids: {sorted(known_criteria)})",
                        code="unknown_criterion_id",
                    )
            actions_in_sc.append(step["action"])

        # Check write -> restart/replace -> read ordering for durability verification
        write_idx = next((i for i, a in enumerate(actions_in_sc) if a in ("write_note", "c_store_write", "ui_save")), None)
        restart_idx = next((i for i, a in enumerate(actions_in_sc) if a in ("replace_service", "restart_service")), None)
        read_idx = next((i for i, a in enumerate(actions_in_sc) if a in ("c_store_reconnect_read", "ui_reopen", "assert_persisted")), None)
        if write_idx is not None and restart_idx is not None and read_idx is not None and write_idx < restart_idx < read_idx:
            has_restart_flow = True

    if require_persistence_restart and not has_restart_flow:
        raise QAError(
            "persistence boundary obligation requires write -> restart/replace -> read verification order",
            code="missing_restart_control",
        )

    if require_landed_scenario:
        has_landed = any(sc["stage"] == "landed" for sc in scenarios)
        if plan["stage_scope"] not in ("landed", "both") or not has_landed:
            raise QAError(
                "boundary obligation requires stage_scope='both'/'landed' and at least one scenario with stage='landed'",
                code="missing_landed_scenario",
            )

    return deepcopy(plan)


def run_integration_stage(
    *,
    request_id: str,
    operation_id: str,
    attempt_id: str,
    subject: dict,
    verification_output: dict,
    interface_contracts: list[dict] | None,
    qualified_environments: list[str] | set[str],
    route: dict,
    require_landed_scenario: bool = False,
    transport_fn: Callable[[dict, list[dict[str, str]]], tuple[str, str, dict]] | None = None,
    sanitizer: Callable[[dict], tuple[dict, dict]] | None = None,
    require_sanitizer: bool = True,
    mode: str = "live",
    system_prompt_override: str | None = None,
    prompt_version_override: str | None = None,
    advisory_inputs: list[dict] | None = None,
    extra_upstream: list[dict] | None = None,
) -> dict:
    """Execute the Integration Designer stage, or short-circuit to not_applicable with 0 calls."""
    parent = verify_upstream_chain(
        verification_output,
        expected_stage="verification",
        expected_subject=subject,
        allowed_statuses=("completed",),
    )
    ver_payload = parent["payload"]
    obligations = ver_payload.get("boundary_obligations") or []
    env_set = set(qualified_environments)
    eff_prompt = system_prompt_override or SYSTEM_PROMPT
    eff_prompt_ver = prompt_version_override or INTEGRATION_PROMPT_VERSION

    # Single-component story with no boundary obligations -> 0 model calls!
    if not obligations:
        na_payload = {
            "schema": INTEGRATION_PLAN_SCHEMA,
            "story_id": ver_payload["story_id"],
            "applicability": "not_applicable",
            "not_applicable_reason": "Single-component story declares no boundary-crossing obligations.",
            "parent_artifact_digest": parent["artifact_digest"],
            "stage_scope": "pre_merge",
            "components": [],
            "setup_steps": [],
            "scenarios": [],
            "cleanup_steps": [],
        }
        proj = {"story_id": ver_payload["story_id"], "boundary_obligations": []}
        na_upstream = [{
            "artifact_id": f"verification:{ver_payload['story_id']}",
            "artifact_digest": parent["artifact_digest"],
            "projection_digest": normalized_sha(proj),
        }]
        if extra_upstream:
            na_upstream.extend(extra_upstream)
        return build_stage_output(
            stage="integration",
            request_id=request_id,
            operation_id=operation_id,
            attempt_id=attempt_id,
            subject=subject,
            projected_input=proj,
            sanitized_input_digest=normalized_sha(proj),
            prompt_version=eff_prompt_ver,
            route={
                "provider": "none",
                "requested_model": "none",
                "observed_model": "none",
                "base_url_host": "",
                "calls": 0,
                "repair_attempts": 0,
                "usage": {"input_tokens": 0, "output_tokens": 0, "total_tokens": 0, "cost_usd": 0, "known": True},
                "mode": "replay",
            },
            status="not_applicable",
            payload_schema=INTEGRATION_PLAN_SCHEMA,
            payload=na_payload,
            upstream=na_upstream,
            parent_artifact_digest=parent["artifact_digest"],
        )

    # Required integration obligations without interface contracts or qualified envs MUST hold
    if not interface_contracts:
        raise QAError(
            "boundary-crossing obligations require explicit interface_contracts; refusing to simulate",
            code="missing_interface_contract",
            details={"boundary_obligations": list(obligations)},
        )
    if not env_set:
        raise QAError(
            "boundary-crossing obligations require at least one qualified environment/profile",
            code="unavailable_integration_environment",
            details={"boundary_obligations": list(obligations)},
        )

    require_restart = any(
        any(tok in o.lower() for tok in ("persist", "durab", "restart", "storage", "datastore"))
        for o in obligations
    )
    raw_source = {
        "story_id": ver_payload["story_id"],
        "parent_artifact_digest": parent["artifact_digest"],
        "boundary_obligations": list(obligations),
        "checks": ver_payload["checks"],
        "interface_contracts": interface_contracts,
        "qualified_environments": sorted(env_set),
    }
    allowlist = [
        "story_id",
        "parent_artifact_digest",
        "boundary_obligations",
        "checks.*.check_id",
        "checks.*.criterion_ids",
        "checks.*.profile",
        "interface_contracts",
        "qualified_environments",
    ]
    if require_landed_scenario:
        raw_source["required_stages"] = ["pre_merge", "landed"]
        allowlist.append("required_stages")
    if advisory_inputs:
        raw_source["advisory_inputs"] = deepcopy(advisory_inputs)
        allowlist.append("advisory_inputs")
    projected = project_fields(raw_source, allowlist)
    upstream_ref = [{
        "artifact_id": f"verification:{ver_payload['story_id']}",
        "artifact_digest": parent["artifact_digest"],
        "projection_digest": normalized_sha(projected),
    }]
    if extra_upstream:
        upstream_ref.extend(extra_upstream)
    build_stage_input(
        stage="integration",
        request_id=request_id,
        subject=subject,
        payload=raw_source,
        allowlist=allowlist,
        source_schema=ver_payload["schema"],
        prompt_version=eff_prompt_ver,
        upstream=upstream_ref,
        schema_name=INTEGRATION_INPUT_SCHEMA,
    )

    def _validator(candidate: dict) -> dict:
        return validate_integration_plan(
            candidate,
            ver_payload,
            expected_parent_digest=parent["artifact_digest"],
            qualified_environments=env_set,
            require_persistence_restart=require_restart,
            require_landed_scenario=require_landed_scenario,
        )

    return call_stage_model(
        stage="integration",
        request_id=request_id,
        operation_id=operation_id,
        attempt_id=attempt_id,
        subject=subject,
        route=route,
        system_prompt=eff_prompt,
        projected_input=projected,
        payload_schema=INTEGRATION_PLAN_SCHEMA,
        prompt_version=eff_prompt_ver,
        validator=_validator,
        upstream=upstream_ref,
        parent_artifact_digest=parent["artifact_digest"],
        sanitizer=sanitizer,
        require_sanitizer=require_sanitizer,
        transport_fn=transport_fn,
        mode=mode,
    )
