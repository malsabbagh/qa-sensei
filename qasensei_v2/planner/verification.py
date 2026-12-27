"""Verification Designer model stage (`VerificationPlan/v1`, #56).

Projects selected `AcceptancePlan/v1` fields, qualified profile capabilities,
policy constraints, and optional passive QA P-Stack methods into a closed
`sensei.qa.verification-plan/1.0` specification. Never generates executable
shell commands or dispatches tests.
"""
from __future__ import annotations

from copy import deepcopy
import re
from typing import Any, Callable

from ..common import MAX_CHECKS, MAX_CRITERIA, QAError, is_int
from .batches import BatchPolicy
from .envelope import (
    STAGE_INPUT_SCHEMAS,
    build_stage_input,
    project_fields,
    verify_upstream_chain,
)
from .transport import call_stage_model

VERIFICATION_PLAN_SCHEMA = "sensei.qa.verification-plan/1.0"
VERIFICATION_INPUT_SCHEMA = STAGE_INPUT_SCHEMAS["verification"]
VERIFICATION_PROMPT_VERSION = "verification-designer/1.0"

ADMITTED_QA_METHODS = frozenset({
    "pstack.principle-prove-it-works",
    "pstack.principle-test-behavior-not-implementation",
})
BLOCKED_QA_METHODS = frozenset({
    "pstack.tdd",
})

ALLOWED_TEST_LEVELS = ("unit", "contract", "component", "integration", "end_to_end")
ALLOWED_PROOF_TIERS = ("required", "optional")
ALLOWED_INCONCLUSIVE = ("hold", "incomplete_fail_closed")
ALLOWED_EVIDENCE_TYPES = (
    "structured_observation",
    "persisted_state",
    "http_response",
    "browser_assertion",
    "cli_json_stdout",
    "capture_artifact",
)

_FORBIDDEN_CMD_PATTERNS = (
    re.compile(r"\$\("),
    re.compile(r"`[^`]*`"),
    re.compile(r"\b(?:rm\s+-rf|bash\s+-c|sh\s+-c|os\.system|subprocess\.|eval\(|exec\()\b", re.IGNORECASE),
    re.compile(r"\|\s*(?:sh|bash|zsh)\b", re.IGNORECASE),
    re.compile(r";\s*(?:sh|bash|zsh)\b", re.IGNORECASE),
    re.compile(r"&&\s*(?:sh|bash|zsh)\b", re.IGNORECASE),
)

_PLAN_KEYS = frozenset({
    "schema",
    "story_id",
    "acceptance_revision",
    "parent_artifact_digest",
    "checks",
    "boundary_obligations",
    "risk_selection",
})
_CHECK_KEYS = frozenset({
    "check_id",
    "criterion_ids",
    "level",
    "profile",
    "proof_tier",
    "fixture_ref",
    "independent_observable",
    "expected_observable",
    "negative_control",
    "evidence_type",
    "inconclusive_disposition",
    "clarification_owner",
})
_NEG_CTRL_KEYS = frozenset({
    "description",
    "discriminating_observable",
})

SYSTEM_PROMPT = (
    f"Use at most {MAX_CHECKS} checks. One check may cover multiple criteria if it proves each one. "
    "You are the independent QA Verification Designer. "
    "From selected AcceptancePlan criteria, qualified profiles, and policy, "
    "return ONLY a single JSON object with EXACTLY these 7 top-level keys (do not omit boundary_obligations or risk_selection):\n"
    "{\n"
    '  "schema": "sensei.qa.verification-plan/1.0",\n'
    '  "story_id": "<exact story_id from input>",\n'
    '  "acceptance_revision": <exact revision integer from input>,\n'
    '  "parent_artifact_digest": "<exact parent_artifact_digest from input>",\n'
    '  "boundary_obligations": ["<obligation_id_if_cross_boundary_or_persistence>"],\n'
    '  "risk_selection": null,\n'
    '  "checks": [\n'
    '    {"check_id": "CHK-...", "criterion_ids": ["<criterion_id>"], "level": "component", '
    '"profile": "<one of qualified_profiles>", "proof_tier": "required", '
    '"fixture_ref": "<fixture path>", "independent_observable": "<observable>", '
    '"expected_observable": {"<key>": "<value>"}, '
    '"negative_control": {"description": "<faulty case>", "discriminating_observable": {"<key>": "<different value>"}}, '
    '"evidence_type": "cli_json_stdout", "inconclusive_disposition": "incomplete_fail_closed", '
    '"clarification_owner": "qa-lead"}\n'
    "  ]\n"
    "}\n"
    "Rules: Cover every mandatory criterion with at least one proof_tier='required' check. "
    "level must be one of unit/contract/component/integration/end_to_end. "
    "evidence_type must be one of structured_observation/persisted_state/http_response/browser_assertion/cli_json_stdout/capture_artifact. "
    "negative_control.discriminating_observable MUST strictly differ from expected_observable. "
    "ALWAYS include both top-level keys 'boundary_obligations' (list of snake_case strings, e.g. 'persist_across_subprocess_restart', "
    "whenever any criterion involves persistence, durability, restart, subprocess exit/relaunch, datastore, or cross-component boundaries; "
    "use [] ONLY for purely in-memory single-component calculations) and 'risk_selection' (null unless provided). "
    "Use ONLY profiles listed in qualified_profiles. NEVER emit shell commands or extra keys."
)


def admit_qa_methods(requested_methods: list[dict] | None) -> tuple[list[dict], list[str]]:
    """Validate optional passive QA P-Stack method requests with strict role boundaries."""
    if not requested_methods:
        return [], []
    admitted = []
    notes = []
    for entry in requested_methods:
        if not isinstance(entry, dict):
            raise QAError("requested method must be an object", code="invalid_input")
        mid = entry.get("method_id")
        role = entry.get("role", "qa")
        if role != "qa":
            raise QAError(
                f"method '{mid}' must declare role='qa' for QA planning (got {role!r})",
                code="method_blocked_for_role",
            )
        if mid in BLOCKED_QA_METHODS or mid not in ADMITTED_QA_METHODS:
            raise QAError(
                f"method '{mid}' is not admitted for QA role "
                f"(allowed passive methods: {sorted(ADMITTED_QA_METHODS)})",
                code="method_blocked_for_role",
                details={"method_id": mid, "role": "qa"},
            )
        if entry.get("passive_only") is not True:
            raise QAError(
                f"QA method '{mid}' must be passive_only=true",
                code="method_blocked_for_role",
                details={"method_id": mid},
            )
        admitted.append({
            "method_id": mid,
            "version": entry.get("version", "0.15.49"),
            "pin_sha256": entry.get("pin_sha256", "0" * 64),
            "role": "qa",
            "passive_only": True,
            "included": True,
            "reason": "admitted_passive_qa_guidance",
        })
        notes.append(f"guidance_only:{mid}")
    return admitted, notes


def _scan_no_shell_commands(obj: Any, path: str) -> None:
    if isinstance(obj, str):
        for pat in _FORBIDDEN_CMD_PATTERNS:
            if pat.search(obj):
                raise QAError(
                    f"forbidden executable command/shell token detected at {path}",
                    code="forbidden_executable_command",
                    details={"path": path},
                )
    elif isinstance(obj, list):
        for idx, item in enumerate(obj):
            _scan_no_shell_commands(item, f"{path}[{idx}]")
    elif isinstance(obj, dict):
        for k, v in obj.items():
            if k in ("command", "shell_command", "script", "bash", "cmd"):
                raise QAError(
                    f"forbidden command field '{k}' at {path}.{k}",
                    code="forbidden_executable_command",
                    details={"path": f"{path}.{k}"},
                )
            _scan_no_shell_commands(v, f"{path}.{k}")


def validate_verification_plan(
    plan: dict,
    acceptance_payload: dict,
    *,
    qualified_profiles: set[str] | frozenset[str],
    expected_parent_digest: str,
    require_boundary_obligations: bool = False,
) -> dict:
    """Deterministically validate `VerificationPlan/v1` against parent acceptance & profiles."""
    if not isinstance(plan, dict):
        raise QAError("verification plan must be an object", code="invalid_verification_plan")
    missing = sorted(_PLAN_KEYS - set(plan.keys()))
    extra = sorted(set(plan.keys()) - _PLAN_KEYS)
    if missing or extra:
        raise QAError(
            f"verification plan keys mismatch (missing={missing}, extra={extra}; required_keys={sorted(_PLAN_KEYS)})",
            code="invalid_verification_plan",
        )
    if plan["schema"] != VERIFICATION_PLAN_SCHEMA:
        raise QAError(
            f"verification plan schema must be {VERIFICATION_PLAN_SCHEMA}",
            code="invalid_verification_plan",
        )
    if plan["story_id"] != acceptance_payload["story_id"]:
        raise QAError(
            f"cross-PRD substitution refused: expected story_id={acceptance_payload['story_id']!r}, "
            f"got {plan['story_id']!r}",
            code="cross_plan_swap",
        )
    if plan["acceptance_revision"] != acceptance_payload["revision"]:
        raise QAError(
            "acceptance_revision mismatch against parent AcceptancePlan",
            code="stale_digest",
        )
    if plan["parent_artifact_digest"] != expected_parent_digest:
        raise QAError(
            "parent_artifact_digest mismatch against parent AcceptancePlan envelope",
            code="stale_digest",
        )

    _scan_no_shell_commands(plan, "verification_plan")

    checks = plan["checks"]
    if not isinstance(checks, list) or not checks:
        raise QAError("checks must be a nonempty list", code="invalid_verification_plan")

    if len(checks) > MAX_CHECKS or len(acceptance_payload["criteria"]) > MAX_CRITERIA:
        raise QAError(f"plan exceeds {MAX_CHECKS} checks or {MAX_CRITERIA} criteria",
                      code="plan_capacity_exceeded")
    criteria_map = {c["criterion_id"]: c for c in acceptance_payload["criteria"]}
    mandatory_ids = {cid for cid, c in criteria_map.items() if c["mandatory"]}
    required_covered: set[str] = set()
    seen_check_ids: set[str] = set()

    for idx, chk in enumerate(checks):
        if not isinstance(chk, dict):
            raise QAError(f"checks[{idx}] must be an object", code="invalid_verification_plan")
        cm = sorted(_CHECK_KEYS - set(chk.keys()))
        ce = sorted(set(chk.keys()) - _CHECK_KEYS)
        if cm or ce:
            raise QAError(
                f"checks[{idx}] keys mismatch (missing={cm}, extra={ce})",
                code="invalid_verification_plan",
            )
        chk_id = chk["check_id"]
        if not isinstance(chk_id, str) or not chk_id.strip() or chk_id in seen_check_ids:
            raise QAError(f"checks[{idx}].check_id invalid or duplicate", code="invalid_verification_plan")
        seen_check_ids.add(chk_id)

        cids = chk["criterion_ids"]
        if not isinstance(cids, list) or not cids:
            raise QAError(f"check '{chk_id}' must reference at least one criterion_id", code="invalid_verification_plan")
        if len(cids) > MAX_CRITERIA:
            raise QAError(f"check {chk_id} exceeds {MAX_CRITERIA} criterion references",
                          code="plan_capacity_exceeded")
        for cid in cids:
            if cid not in criteria_map:
                raise QAError(
                    f"check '{chk_id}' references unknown criterion_id '{cid}'",
                    code="unknown_criterion_id",
                )

        if chk["level"] not in ALLOWED_TEST_LEVELS:
            raise QAError(f"check '{chk_id}' has unsupported level: {chk['level']!r}", code="invalid_verification_plan")
        tier = chk["proof_tier"]
        if tier not in ALLOWED_PROOF_TIERS:
            raise QAError(f"check '{chk_id}' has invalid proof_tier: {tier!r}", code="invalid_verification_plan")

        profile = chk["profile"]
        if tier == "required" and profile not in qualified_profiles:
            raise QAError(
                f"required check '{chk_id}' uses unsupported/unqualified profile: {profile!r}",
                code="unsupported_required_profile",
                details={"check_id": chk_id, "profile": profile},
            )

        if chk["evidence_type"] not in ALLOWED_EVIDENCE_TYPES:
            raise QAError(
                f"check '{chk_id}' has unsupported evidence_type: {chk['evidence_type']!r}",
                code="invalid_verification_plan",
            )
        if chk["inconclusive_disposition"] not in ALLOWED_INCONCLUSIVE:
            raise QAError(
                f"check '{chk_id}' inconclusive_disposition must be fail-closed ({list(ALLOWED_INCONCLUSIVE)})",
                code="invalid_verification_plan",
            )

        ind_obs = chk["independent_observable"]
        if not isinstance(ind_obs, str) or not ind_obs.strip():
            raise QAError(
                f"check '{chk_id}' lacks an independent_observable",
                code="missing_independent_observable",
            )
        expected_obs = chk["expected_observable"]
        if not isinstance(expected_obs, dict) or not expected_obs:
            raise QAError(
                f"check '{chk_id}' expected_observable must be a nonempty JSON object",
                code="missing_independent_observable",
            )

        neg = chk["negative_control"]
        if not isinstance(neg, dict) or set(neg.keys()) != _NEG_CTRL_KEYS:
            raise QAError(f"check '{chk_id}' has invalid negative_control shape", code="invalid_verification_plan")
        if not isinstance(neg["description"], str) or not neg["description"].strip():
            raise QAError(f"check '{chk_id}' negative_control.description must be nonempty", code="invalid_verification_plan")
        disc_obs = neg["discriminating_observable"]
        if not isinstance(disc_obs, dict) or not disc_obs:
            raise QAError(
                f"check '{chk_id}' negative_control.discriminating_observable must be a nonempty object",
                code="non_discriminating_check",
            )
        if disc_obs == expected_obs:
            raise QAError(
                f"check '{chk_id}' echoes expected_observable as its negative control (non-discriminating)",
                code="non_discriminating_check",
                details={"check_id": chk_id},
            )

        if not isinstance(chk["fixture_ref"], str) or not chk["fixture_ref"].strip():
            raise QAError(f"check '{chk_id}' fixture_ref must be nonempty", code="invalid_verification_plan")
        if not isinstance(chk["clarification_owner"], str) or not chk["clarification_owner"].strip():
            raise QAError(f"check '{chk_id}' clarification_owner must be nonempty", code="invalid_verification_plan")

        if tier == "required":
            required_covered.update(cids)

    missing_mandatory = sorted(mandatory_ids - required_covered)
    if missing_mandatory:
        raise QAError(
            f"missing required verification coverage for mandatory criteria: {missing_mandatory}",
            code="missing_criterion_coverage",
            details={"missing_criterion_ids": missing_mandatory},
        )

    boundary_obs = plan["boundary_obligations"]
    if not isinstance(boundary_obs, list) or not all(
        isinstance(b, str) and b.strip() for b in boundary_obs
    ):
        raise QAError("boundary_obligations must be a list of nonempty strings", code="invalid_verification_plan")
    if require_boundary_obligations and not boundary_obs:
        raise QAError(
            "boundary_obligations must be nonempty when require_boundary_obligations=True",
            code="missing_boundary_obligations",
        )

    if plan["risk_selection"] is not None and not isinstance(plan["risk_selection"], dict):
        raise QAError("risk_selection must be an object or null", code="invalid_verification_plan")

    return deepcopy(plan)


def _combine_verification(parts: list[dict]) -> dict:
    if any(p["risk_selection"] != parts[0]["risk_selection"] for p in parts):
        raise QAError("inconsistent risk selection across batches", code="invalid_verification_plan")
    return {
        **parts[0],
        "checks": [check for part in parts for check in part["checks"]],
        "boundary_obligations": list(dict.fromkeys(b for p in parts for b in p["boundary_obligations"])),
    }


def run_verification_stage(
    *,
    request_id: str,
    operation_id: str,
    attempt_id: str,
    subject: dict,
    acceptance_output: dict,
    qualified_profiles: list[str] | set[str],
    route: dict,
    requested_methods: list[dict] | None = None,
    qualified_skill_texts: list[str] | None = None,
    policy_constraints: list[str] | None = None,
    require_boundary_obligations: bool = False,
    transport_fn: Callable[[dict, list[dict[str, str]]], tuple[str, str, dict]] | None = None,
    sanitizer: Callable[[dict], tuple[dict, dict]] | None = None,
    require_sanitizer: bool = True,
    mode: str = "live",
    system_prompt_override: str | None = None,
    prompt_version_override: str | None = None,
    advisory_inputs: list[dict] | None = None,
    extra_upstream: list[dict] | None = None,
) -> dict:
    """Execute the Verification Designer stage over a completed AcceptancePlan envelope."""
    parent = verify_upstream_chain(
        acceptance_output,
        expected_stage="acceptance",
        expected_subject=subject,
        allowed_statuses=("completed",),
    )
    admitted_methods, method_notes = admit_qa_methods(requested_methods)
    acc_payload = parent["payload"]
    if len(acc_payload["criteria"]) > MAX_CRITERIA:
        raise QAError(f"parent exceeds {MAX_CRITERIA} executable criteria", code="plan_capacity_exceeded")
    profile_list = sorted(set(qualified_profiles))

    raw_source = {
        "story_id": acc_payload["story_id"],
        "revision": acc_payload["revision"],
        "parent_artifact_digest": parent["artifact_digest"],
        "criteria": acc_payload["criteria"],
        "scope_exclusions": acc_payload["scope_exclusions"],
        "qualified_profiles": profile_list,
        "policy_constraints": list(policy_constraints or []),
    }
    allowlist = [
        "story_id",
        "revision",
        "parent_artifact_digest",
        "criteria.*.criterion_id",
        "criteria.*.mandatory",
        "criteria.*.summary",
        "criteria.*.pass_condition",
        "criteria.*.fail_condition",
        "scope_exclusions",
        "qualified_profiles",
        "policy_constraints",
    ]
    if advisory_inputs:
        raw_source["advisory_inputs"] = deepcopy(advisory_inputs)
        allowlist.append("advisory_inputs")
    projected = project_fields(raw_source, allowlist)
    upstream_ref = [{
        "artifact_id": f"acceptance:{acc_payload['story_id']}:r{acc_payload['revision']}",
        "artifact_digest": parent["artifact_digest"],
        "projection_digest": _normalized_sha(projected),
    }]
    if extra_upstream:
        upstream_ref.extend(extra_upstream)
    eff_prompt = system_prompt_override or SYSTEM_PROMPT
    eff_prompt_ver = prompt_version_override or VERIFICATION_PROMPT_VERSION
    build_stage_input(
        stage="verification",
        request_id=request_id,
        subject=subject,
        payload=raw_source,
        allowlist=allowlist,
        source_schema=acc_payload["schema"],
        prompt_version=eff_prompt_ver,
        upstream=upstream_ref,
        qualified_methods=admitted_methods,
        schema_name=VERIFICATION_INPUT_SCHEMA,
    )

    def _validator(candidate: dict) -> dict:
        return validate_verification_plan(
            candidate,
            acc_payload,
            qualified_profiles=set(profile_list),
            expected_parent_digest=parent["artifact_digest"],
            require_boundary_obligations=require_boundary_obligations,
        )

    def _validate_part(candidate: dict, part: dict) -> dict:
        return validate_verification_plan(
            candidate, {**acc_payload, "criteria": part["criteria"]},
            qualified_profiles=set(profile_list), expected_parent_digest=parent["artifact_digest"],
        )

    return call_stage_model(
        stage="verification",
        request_id=request_id,
        operation_id=operation_id,
        attempt_id=attempt_id,
        subject=subject,
        route=route,
        system_prompt=eff_prompt,
        projected_input=projected,
        payload_schema=VERIFICATION_PLAN_SCHEMA,
        prompt_version=eff_prompt_ver,
        validator=_validator,
        batching=BatchPolicy(
            ("criteria",), _combine_verification, _validate_part, MAX_CHECKS,
            " This is a subset. Derive unique check IDs from its criterion IDs. Set risk_selection to null.",
            output_field="checks",
        ),
        upstream=upstream_ref,
        parent_artifact_digest=parent["artifact_digest"],
        approved_methods=admitted_methods,
        qualified_skill_texts=qualified_skill_texts,
        sanitizer=sanitizer,
        require_sanitizer=require_sanitizer,
        transport_fn=transport_fn,
        mode=mode,
        limitations=method_notes,
    )


def _normalized_sha(obj: Any) -> str:
    from ..common import normalized_sha
    return normalized_sha(obj)
