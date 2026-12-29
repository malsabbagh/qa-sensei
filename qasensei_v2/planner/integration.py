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

from ..common import MAX_CHECKS, QAError, normalized_sha
from .envelope import (
    STAGE_INPUT_SCHEMAS,
    build_stage_input,
    build_stage_output,
    project_fields,
    verify_upstream_chain,
)
from .installed_journey import validate_installed_restart_journey
from .transport import call_stage_model

INTEGRATION_PLAN_SCHEMA = "sensei.qa.integration-plan/1.0"
INTEGRATION_INPUT_SCHEMA = STAGE_INPUT_SCHEMAS["integration"]
INTEGRATION_PROMPT_VERSION = "integration-designer/1.2"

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
    "Respect scenario_capacity for each phase. "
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
    "Use unique step IDs per scenario. Every scenario criterion must have a read step. "
    "Emit exactly one different boundary_assertion in order for each c_store_reconnect_read, "
    "ui_reopen, assert_persisted, assert_json or assert_unrelated_preserved step. "
    "Include even preliminary assert_json observations. When multiple boundaries are requested, "
    "use only exact boundary_obligation names as assertions. Scenarios may divide the obligations "
    "within a phase, but each phase must cover all of them. "
    "For every name in input.restart_read_obligations, in EACH required phase, "
    "emit that exact name as the assertion for its OWN criterion-bearing post-restart read. "
    "Use separate read steps and assertion slots for separate restart obligations: a read for one "
    "obligation cannot attest another. Generate the steps first; build boundary_assertions in the "
    "order of the observation steps, not the order of the input obligations. "
    "For example with installed-package/1 and one restart obligation: write_note for the newest row, "
    "restart_service, then assert_persisted reading the same ID and text in a fresh process. "
    "Put the exact restart obligation name in the assert_persisted slot. For an installed-package/1 "
    "restart scenario the executable order is optional arrange, optional seed_data, write_note, "
    "restart_service, assert_persisted, optional assert_unrelated_preserved, optional teardown. "
    "Use only one assert_persisted and at most one separate preserved-row assertion per scenario; "
    "use separate scenarios in the same phase if there are multiple restart obligations. "
    "Do not add assert_json to an installed persistence journey and do not include unrelated "
    "Verification criteria in that scenario (e.g. accounting conservation belongs in Verification). "
    "When a separate preserved-row check is applicable, use assert_unrelated_preserved and its own slot; "
    "its seeded row must have different text from the new row. Do not assign a restart obligation "
    "to assert_json or assert_unrelated_preserved. "
    "For other profiles use c_store_write → replace_service → c_store_reconnect_read or "
    "ui_save → restart_service → ui_reopen, as compatible with the qualified interface. "
    "If there is another write, restart after it before the required reads. A control description, "
    "successful write, or read before restart is not evidence of persistence. "
    "Only declare phases actually supplied. Use stage_scope=pre_merge for pre_merge alone. "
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


_WRITE_ACTIONS = frozenset({"write_note", "c_store_write", "ui_save"})
_RESTART_ACTIONS = frozenset({"replace_service", "restart_service"})
_READ_ACTIONS = frozenset({"c_store_reconnect_read", "ui_reopen", "assert_persisted"})
_OBSERVATIONS = _READ_ACTIONS | {"assert_json", "assert_unrelated_preserved"}


def _nonempty(value) -> bool:
    return isinstance(value, str) and bool(value.strip())


def _names(values) -> bool:
    return (isinstance(values, list) and bool(values) and all(map(_nonempty, values))
            and len({v.strip() for v in values}) == len(values))


def _needs_restart(obligations) -> bool:
    return any(token in o.lower() for o in obligations
               for token in ("persist", "durab", "restart", "storage", "datastore"))


def assertions_by_step(scenario: dict) -> dict[str, str]:
    """Use the same checked step-order association for admission and compilation."""
    ids = [s["step_id"] for s in scenario["steps"] if s["action"] in _OBSERVATIONS]
    assertions = scenario["boundary_assertions"]
    if len(ids) != len(assertions) or len(set(ids)) != len(ids):
        raise QAError(
            f"scenario '{scenario['scenario_id']}' needs one distinct assertion per observation in step order",
            code="unresolved_integration_scenario",
        )
    return dict(zip(ids, assertions, strict=True))


def _validate_observations(sc: dict, assigned, require_restart: bool) -> None:
    """Pair each assertion with its own observation and the preceding write cycle."""
    scenario = sc["scenario_id"]
    reads = []
    wrote = restarted = observed_after_restart = False
    for step in sc["steps"]:
        action = step["action"]
        if action in _WRITE_ACTIONS:
            wrote, restarted, observed_after_restart = True, False, False
        elif action in _RESTART_ACTIONS:
            restarted = wrote
        elif action in _OBSERVATIONS:
            persisted = action in _READ_ACTIONS and restarted
            reads.append((step, persisted))
            observed_after_restart |= persisted

    if (require_restart or _needs_restart(assigned)) and not observed_after_restart:
        raise QAError(
            f"scenario '{scenario}' requires write -> restart/replace -> read after its last write",
            code="missing_restart_control",
        )

    by_step = assertions_by_step(sc)
    observed_criteria = {cid for step, _ in reads for cid in step["criterion_ids"]}
    if not set(sc["criterion_ids"]).issubset(observed_criteria):
        raise QAError("every scenario criterion requires an observation", code="unresolved_integration_scenario")

    # A prior-state read is legitimate, but cannot witness persistence. A named
    # restart assertion may not borrow another read in the same scenario.
    for step, persisted in reads:
        assertion = by_step[step["step_id"]]
        if assertion in assigned and _needs_restart([assertion]) and not persisted:
            raise QAError(
                f"scenario '{scenario}' step '{step['step_id']}' needs its own post-restart read",
                code="missing_restart_control",
            )


def validate_integration_plan(
    plan: dict,
    verification_payload: dict,
    *,
    expected_parent_digest: str,
    qualified_environments: set[str] | frozenset[str],
    require_persistence_restart: bool = False,
    require_landed_scenario: bool = False,
    check_installed_restart_contract: bool = False,
) -> dict:
    """Validate plans; fresh generation also checks installed restart executability.

    Replay keeps the historical structural contract. Both paths require a
    genuine write/restart/read for each assigned persistence obligation.
    """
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
    obligations = verification_payload.get("boundary_obligations") or []
    if obligations and not _names(obligations):
        raise QAError("invalid mandatory boundaries", code="unresolved_integration_obligations")
    if app == "not_applicable":
        if obligations:
            raise QAError("mandatory boundaries require integration", code="unresolved_integration_obligations")
        if not isinstance(plan["not_applicable_reason"], str) or not plan["not_applicable_reason"].strip():
            raise QAError("not_applicable requires a nonempty reason", code="invalid_integration_plan")
        return deepcopy(plan)

    if plan["stage_scope"] not in ("pre_merge", "landed", "both"):
        raise QAError(f"invalid stage_scope: {plan['stage_scope']!r}", code="invalid_integration_plan")
    if not _names(plan["components"]):
        raise QAError("components must be a nonempty list", code="invalid_integration_plan")
    if (not isinstance(plan["setup_steps"], list) or not all(map(_nonempty, plan["setup_steps"]))
            or not isinstance(plan["cleanup_steps"], list) or not plan["cleanup_steps"]
            or not all(map(_nonempty, plan["cleanup_steps"]))):
        raise QAError("setup_steps must be a list and cleanup_steps must be nonempty", code="invalid_integration_plan")

    known_criteria = {
        cid
        for chk in verification_payload.get("checks", [])
        for cid in chk.get("criterion_ids", [])
    }

    scenarios = plan["scenarios"]
    if not isinstance(scenarios, list) or not scenarios:
        raise QAError("applicable integration plan requires at least one scenario", code="invalid_integration_plan")

    seen_scenarios = set()
    selected = frozenset(obligations)
    remaining: dict[str, set[str]] = {}
    stages = {"pre_merge", "landed"} if plan["stage_scope"] == "both" else {plan["stage_scope"]}
    for idx, sc in enumerate(scenarios):
        if not isinstance(sc, dict) or set(sc.keys()) != _SCENARIO_KEYS:
            raise QAError(f"scenarios[{idx}] invalid shape", code="invalid_integration_plan")
        if not _nonempty(sc["scenario_id"]) or sc["scenario_id"].strip() in seen_scenarios:
            raise QAError("missing or duplicate scenario ID", code="invalid_integration_plan")
        seen_scenarios.add(sc["scenario_id"].strip())
        if not _nonempty(sc["profile"]) or sc["profile"] not in qualified_environments:
            raise QAError(
                f"scenario '{sc['scenario_id']}' requires unavailable environment/profile: {sc['profile']!r}",
                code="unavailable_integration_environment",
                details={"scenario_id": sc["scenario_id"], "profile": sc["profile"]},
            )
        if sc["stage"] not in ("pre_merge", "landed"):
            raise QAError(f"scenario '{sc['scenario_id']}' stage must be pre_merge or landed", code="invalid_integration_plan")
        if not _names(sc["criterion_ids"]):
            raise QAError(f"scenario '{sc['scenario_id']}' must map criterion_ids", code="invalid_integration_plan")
        for cid in sc["criterion_ids"]:
            if cid not in known_criteria:
                raise QAError(
                    f"scenario '{sc['scenario_id']}' references unknown criterion '{cid}' (valid criterion_ids: {sorted(known_criteria)})",
                    code="unknown_criterion_id",
                )

        ctrl = sc["failure_restart_control"]
        if (not isinstance(ctrl, dict) or set(ctrl) != _CTRL_KEYS or not all(map(_nonempty, ctrl.values()))
                or not isinstance(sc["preserves_unrelated_data"], bool) or not _names(sc["evidence_types"])):
            raise QAError(f"scenario '{sc['scenario_id']}' invalid failure_restart_control", code="invalid_integration_plan")

        steps = sc["steps"]
        if not isinstance(steps, list) or not steps:
            raise QAError(f"scenario '{sc['scenario_id']}' steps must be nonempty", code="invalid_integration_plan")
        step_ids = set()
        for sidx, step in enumerate(steps):
            if not isinstance(step, dict) or set(step.keys()) != _STEP_KEYS:
                raise QAError(f"scenarios[{idx}].steps[{sidx}] invalid shape", code="invalid_integration_plan")
            if (not all(_nonempty(step[k]) for k in ("step_id", "target", "expected_effect", "action"))
                    or step["step_id"].strip() in step_ids):
                raise QAError("missing step field or duplicate step ID", code="invalid_integration_plan")
            step_ids.add(step["step_id"].strip())
            if step["action"] not in ALLOWED_INTEGRATION_ACTIONS:
                raise QAError(
                    f"disallowed integration action: {step['action']!r}",
                    code="forbidden_executable_command",
                )
            if not _names(step["criterion_ids"]):
                raise QAError(f"step '{step['step_id']}' must map to at least one criterion_id", code="invalid_integration_plan")
            for cid in step["criterion_ids"]:
                if cid not in sc["criterion_ids"]:
                    raise QAError(
                        f"step '{step['step_id']}' references unknown criterion '{cid}' (valid criterion_ids: {sorted(known_criteria)})",
                        code="unknown_criterion_id",
                    )

        # A single boundary can have several descriptive assertions. With more
        # than one selected, each observation must name a particular obligation.
        assertions = sc["boundary_assertions"]
        if not _names(assertions):
            raise QAError("empty or duplicate boundary assertion", code="unresolved_integration_scenario")
        assigned = selected if len(selected) <= 1 else frozenset(assertions)
        _validate_observations(sc, assigned, require_persistence_restart)
        # Structural validation above already holds any restart obligation that
        # has no ordered write/restart/read. This second contract checks that
        # native installed-package actions can bind the claimed observations.
        if (check_installed_restart_contract and sc["profile"] == "installed-package/1"
                and any(step["action"] in _RESTART_ACTIONS for step in steps)):
            validate_installed_restart_journey(sc)
        if assigned - selected:
            raise QAError(
                f"scenario '{sc['scenario_id']}' names unselected boundaries {sorted(assigned - selected)}",
                code="unresolved_integration_obligations",
            )
        remaining.setdefault(sc["stage"], set(selected)).difference_update(assigned)

    primary = len(verification_payload.get("checks", [])) + sum(sc["stage"] == "pre_merge" for sc in scenarios)
    landed = sum(sc["stage"] == "landed" for sc in scenarios)
    if max(primary, landed) > MAX_CHECKS:
        raise QAError(f"compiled checks exceed {MAX_CHECKS} per obligation (primary={primary}, landed={landed})",
                      code="plan_capacity_exceeded")

    if require_landed_scenario:
        absent = {"pre_merge", "landed"}.difference(remaining)
        if absent:
            raise QAError(f"both phases required, missing {sorted(absent)}", code="missing_landed_scenario")
    if set(remaining) != stages:
        raise QAError("scenarios must cover the exact requested phases", code="unresolved_integration_scenario")
    for phase, missing in remaining.items():
        if missing:
            raise QAError(
                f"phase '{phase}' lacks mandatory boundaries {sorted(missing)}",
                code="unresolved_integration_obligations",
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
    primary_slots = MAX_CHECKS - len(ver_payload.get("checks", []))
    if primary_slots < 0 or (obligations and require_landed_scenario and primary_slots < 1):
        raise QAError(f"verification leaves {primary_slots} primary slots for required integration",
                      code="plan_capacity_exceeded")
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

    raw_source = {
        "story_id": ver_payload["story_id"],
        "parent_artifact_digest": parent["artifact_digest"],
        "boundary_obligations": list(obligations),
        # This is a planning hint computed from the same classifier as the
        # validator, never a substitute for validating each emitted read.
        "restart_read_obligations": [name for name in obligations if _needs_restart([name])],
        "checks": ver_payload["checks"],
        "scenario_capacity": {"pre_merge": primary_slots, "landed": MAX_CHECKS},
        "interface_contracts": interface_contracts,
        "qualified_environments": sorted(env_set),
    }
    allowlist = [
        "story_id",
        "parent_artifact_digest",
        "boundary_obligations",
        "restart_read_obligations",
        "scenario_capacity",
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
        # The stage runner turns QAError codes from either validation layer
        # into repair diagnostics or a typed hold after the bounded allowance.
        return validate_integration_plan(
            candidate,
            ver_payload,
            expected_parent_digest=parent["artifact_digest"],
            qualified_environments=env_set,
            require_landed_scenario=require_landed_scenario,
            check_installed_restart_contract=True,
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
