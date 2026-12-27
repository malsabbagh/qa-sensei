"""Acceptance Analyst model stage (`AcceptancePlan/v1`, #55).

Consumes ONLY authoritative requirement IDs/text, user outcomes, scope,
policy constraints, and owner clarifications — never candidate code, diffs,
or candidate test results. Emits a closed `sensei.qa.acceptance-plan/1.0`
payload wrapped in `sensei.qa.stage-output/1.0`.
"""
from __future__ import annotations

from copy import deepcopy
import re
from typing import Any, Callable

from ..common import MAX_CRITERIA, QAError, S64, is_int, normalized_sha
from .batches import BatchPolicy
from .envelope import (
    STAGE_INPUT_SCHEMAS,
    build_stage_input,
    build_stage_output,
    default_sanitization_summary,
    project_fields,
    verify_stage_output,
)
from .transport import call_stage_model

ACCEPTANCE_PLAN_SCHEMA = "sensei.qa.acceptance-plan/1.0"
ACCEPTANCE_INPUT_SCHEMA = STAGE_INPUT_SCHEMAS["acceptance"]
ACCEPTANCE_PROMPT_VERSION = "acceptance-analyst/1.0"

ACCEPTANCE_ALLOWLIST = (
    "story_id",
    "title",
    "requirements",
    "user_outcomes",
    "scope",
    "policy_constraints",
    "clarifications",
    "prior_plan_digest",
    "independence_limitations",
)

_FORBIDDEN_CANDIDATE_KEYS = frozenset({
    "candidate_diff",
    "candidate_code",
    "implementation_details",
    "implementation_code",
    "candidate_test_results",
    "test_results",
    "git_diff",
    "patch",
})

_STOPWORDS = frozenset({
    "a", "an", "and", "are", "as", "at", "be", "by", "for", "from", "has",
    "have", "in", "is", "it", "must", "not", "of", "on", "or", "should",
    "that", "the", "this", "to", "user", "when", "with", "will", "can",
    "after", "before", "only", "all", "any", "each", "must", "system",
})

_WORD_RE = re.compile(r"[a-z0-9]{3,}")

_PLAN_KEYS = frozenset({
    "schema",
    "story_id",
    "revision",
    "prior_revision_digest",
    "ambiguity_status",
    "independence_statement",
    "criteria",
    "scope_exclusions",
    "unresolved_questions",
})
_CRITERION_KEYS = frozenset({
    "criterion_id",
    "requirement_ids",
    "origin",
    "mandatory",
    "summary",
    "pass_condition",
    "fail_condition",
    "waivable",
})
_QUESTION_KEYS = frozenset({
    "question_id",
    "requirement_id",
    "question",
    "blocking",
    "owner",
})
_INDEPENDENCE_KEYS = frozenset({
    "isolated_from_candidate",
    "limitations",
})

SYSTEM_PROMPT = (
    "You are the independent QA Acceptance Analyst. "
    f"Use at most {MAX_CRITERIA} criteria. Group related requirements without dropping any coverage. "
    "From authoritative requirements, user outcomes, scope, policy constraints, and clarifications only, "
    "return ONLY a single JSON object with EXACTLY these top-level keys:\n"
    "{\n"
    '  "schema": "sensei.qa.acceptance-plan/1.0",\n'
    '  "story_id": "<exact story_id from input>",\n'
    '  "revision": 1,\n'
    '  "prior_revision_digest": null,\n'
    '  "ambiguity_status": "clear",\n'
    '  "independence_statement": {"isolated_from_candidate": true, "limitations": []},\n'
    '  "criteria": [\n'
    '    {"criterion_id": "C-...", "requirement_ids": ["<original req id>"], '
    '"origin": "owner_requirement", "mandatory": true, "summary": "<domain terms from req>", '
    '"pass_condition": "<observable pass>", "fail_condition": "<distinct observable fail>", "waivable": false}\n'
    "  ],\n"
    '  "scope_exclusions": ["<exclusion>"],\n'
    '  "unresolved_questions": []\n'
    "}\n"
    "Rules: Cover EVERY original requirement ID with origin='owner_requirement', mandatory=true (if req mandatory), waivable=false. "
    "Keep domain terms from each requirement in summary/pass_condition/fail_condition. "
    "If any behavior is ambiguous, set ambiguity_status='clarification_required' and add blocking entries to unresolved_questions "
    "(each having question_id, requirement_id, question, blocking, owner). No extra keys."
)


def _domain_tokens(text: str) -> set[str]:
    return {w for w in _WORD_RE.findall(text.lower()) if w not in _STOPWORDS}


def _validate_story_input(story: dict) -> tuple[dict, list[str]]:
    if not isinstance(story, dict):
        raise QAError("story input must be an object", code="invalid_input")
    leaked_keys = sorted(set(story.keys()) & _FORBIDDEN_CANDIDATE_KEYS)
    limitations: list[str] = []
    if isinstance(story.get("independence_limitations"), list):
        for item in story["independence_limitations"]:
            if isinstance(item, str) and item.strip():
                limitations.append(item.strip())
    if leaked_keys:
        limitations.append(
            f"candidate_fields_excluded_at_intake:{','.join(leaked_keys)}"
        )

    projected = project_fields(story, ACCEPTANCE_ALLOWLIST)
    if not isinstance(projected.get("story_id"), str) or not projected["story_id"].strip():
        raise QAError("story_id must be a nonempty string", code="invalid_input")
    if not isinstance(projected.get("title"), str) or not projected["title"].strip():
        raise QAError("title must be a nonempty string", code="invalid_input")
    reqs = projected.get("requirements")
    if not isinstance(reqs, list) or not reqs:
        raise QAError("requirements must be a nonempty list", code="invalid_input")
    seen_req_ids = set()
    for idx, req in enumerate(reqs):
        if not isinstance(req, dict):
            raise QAError(f"requirements[{idx}] must be an object", code="invalid_input")
        rid = req.get("id")
        rtext = req.get("text")
        if not isinstance(rid, str) or not rid.strip():
            raise QAError(f"requirements[{idx}].id must be a nonempty string", code="invalid_input")
        if rid in seen_req_ids:
            raise QAError(f"duplicate requirement id: {rid}", code="invalid_input")
        seen_req_ids.add(rid)
        if not isinstance(rtext, str) or not rtext.strip():
            raise QAError(f"requirements[{idx}].text must be a nonempty string", code="invalid_input")
        if not isinstance(req.get("mandatory", True), bool):
            raise QAError(f"requirements[{idx}].mandatory must be a boolean", code="invalid_input")
    return projected, limitations


def validate_acceptance_plan(
    plan: dict,
    story_input: dict,
    *,
    expected_prior_revision_digest: str | None = None,
    min_revision: int = 1,
) -> dict:
    """Deterministically validate an `AcceptancePlan/v1` against authoritative story input."""
    if not isinstance(plan, dict):
        raise QAError("acceptance plan must be an object", code="invalid_acceptance_plan")
    missing = sorted(_PLAN_KEYS - set(plan.keys()))
    extra = sorted(set(plan.keys()) - _PLAN_KEYS)
    if missing or extra:
        raise QAError(
            f"acceptance plan keys mismatch (missing={missing}, extra={extra})",
            code="invalid_acceptance_plan",
        )
    if plan["schema"] != ACCEPTANCE_PLAN_SCHEMA:
        raise QAError(
            f"acceptance plan schema must be {ACCEPTANCE_PLAN_SCHEMA}",
            code="invalid_acceptance_plan",
        )
    projected, _ = _validate_story_input(story_input)
    if plan["story_id"] != projected["story_id"]:
        raise QAError(
            f"story_id mismatch: expected {projected['story_id']!r}, got {plan['story_id']!r}",
            code="cross_plan_swap",
        )
    rev = plan["revision"]
    if not is_int(rev) or rev < min_revision:
        raise QAError(
            f"revision must be an integer >= {min_revision}",
            code="invalid_acceptance_plan",
        )
    prior_digest = plan["prior_revision_digest"]
    if prior_digest is not None and (not isinstance(prior_digest, str) or not S64.fullmatch(prior_digest)):
        raise QAError("prior_revision_digest must be a 64-hex sha256 or null", code="invalid_digest")
    if expected_prior_revision_digest is not None and prior_digest != expected_prior_revision_digest:
        raise QAError(
            "prior_revision_digest does not match expected prior revision",
            code="stale_digest",
        )

    if plan["ambiguity_status"] not in ("clear", "clarification_required"):
        raise QAError(
            f"invalid ambiguity_status: {plan['ambiguity_status']!r}",
            code="invalid_acceptance_plan",
        )

    indep = plan["independence_statement"]
    if not isinstance(indep, dict) or set(indep.keys()) != _INDEPENDENCE_KEYS:
        raise QAError("invalid independence_statement shape", code="invalid_acceptance_plan")
    if not isinstance(indep["isolated_from_candidate"], bool) or not isinstance(indep["limitations"], list):
        raise QAError("invalid independence_statement fields", code="invalid_acceptance_plan")

    criteria = plan["criteria"]
    if not isinstance(criteria, list) or not criteria:
        raise QAError("criteria must be a nonempty list", code="invalid_acceptance_plan")

    if len(criteria) > MAX_CRITERIA:
        raise QAError(f"{len(criteria)} criteria exceed inventory capacity {MAX_CRITERIA}",
                      code="plan_capacity_exceeded")
    req_map = {r["id"]: r for r in projected["requirements"]}
    story_tokens = _domain_tokens(
        " ".join(
            [projected["title"]]
            + [r["text"] for r in projected["requirements"]]
            + [str(o) for o in (projected.get("user_outcomes") or [])]
        )
    )

    covered_owner_reqs: set[str] = set()
    mandatory_covered: set[str] = set()
    seen_cids: set[str] = set()
    off_domain_cids: list[str] = []

    for idx, crit in enumerate(criteria):
        if not isinstance(crit, dict):
            raise QAError(f"criteria[{idx}] must be an object", code="invalid_acceptance_plan")
        cm = sorted(_CRITERION_KEYS - set(crit.keys()))
        ce = sorted(set(crit.keys()) - _CRITERION_KEYS)
        if cm or ce:
            raise QAError(
                f"criteria[{idx}] keys mismatch (missing={cm}, extra={ce})",
                code="invalid_acceptance_plan",
            )
        cid = crit["criterion_id"]
        if not isinstance(cid, str) or not cid.strip():
            raise QAError(f"criteria[{idx}].criterion_id must be nonempty", code="invalid_acceptance_plan")
        if cid in seen_cids:
            raise QAError(f"duplicate criterion_id: {cid}", code="invalid_acceptance_plan")
        seen_cids.add(cid)

        origin = crit["origin"]
        if origin not in ("owner_requirement", "inferred_addition"):
            raise QAError(f"invalid criterion origin: {origin!r}", code="invalid_acceptance_plan")
        if not isinstance(crit["mandatory"], bool) or not isinstance(crit["waivable"], bool):
            raise QAError(f"criteria[{idx}] boolean fields invalid", code="invalid_acceptance_plan")
        for f in ("summary", "pass_condition", "fail_condition"):
            if not isinstance(crit[f], str) or not crit[f].strip():
                raise QAError(f"criteria[{idx}].{f} must be nonempty", code="invalid_acceptance_plan")
        if crit["pass_condition"].strip() == crit["fail_condition"].strip():
            raise QAError(
                f"criteria[{idx}] pass_condition and fail_condition must be distinct",
                code="invalid_acceptance_plan",
            )

        rids = crit["requirement_ids"]
        if not isinstance(rids, list):
            raise QAError(f"criteria[{idx}].requirement_ids must be a list", code="invalid_acceptance_plan")
        if origin == "owner_requirement" and not rids:
            raise QAError(
                f"owner_requirement criterion '{cid}' must reference at least one requirement_id",
                code="invalid_acceptance_plan",
            )
        for rid in rids:
            if rid not in req_map:
                raise QAError(
                    f"criterion '{cid}' references unknown requirement_id: {rid}",
                    code="unknown_requirement_id",
                )
            if origin == "owner_requirement":
                covered_owner_reqs.add(rid)
                if req_map[rid].get("mandatory", True) and crit["mandatory"] and not crit["waivable"]:
                    mandatory_covered.add(rid)
                elif req_map[rid].get("mandatory", True) and (not crit["mandatory"] or crit["waivable"]):
                    raise QAError(
                        f"mandatory requirement '{rid}' weakened to optional/waivable in '{cid}'",
                        code="weakened_owner_requirement",
                    )

        # Deterministic domain relevance guard: an off-domain response with valid IDs must hold.
        crit_tokens = _domain_tokens(
            f"{crit['summary']} {crit['pass_condition']} {crit['fail_condition']}"
        )
        if story_tokens and not (crit_tokens & story_tokens):
            off_domain_cids.append(cid)

    missing_reqs = sorted(set(req_map.keys()) - covered_owner_reqs)
    if missing_reqs:
        raise QAError(
            f"missing owner_requirement coverage for requirement IDs: {missing_reqs}",
            code="missing_requirement_coverage",
            details={"missing_requirement_ids": missing_reqs},
        )
    missing_mandatory = sorted(
        rid for rid, r in req_map.items() if r.get("mandatory", True) and rid not in mandatory_covered
    )
    if missing_mandatory:
        raise QAError(
            f"mandatory requirements not covered as non-waivable mandatory criteria: {missing_mandatory}",
            code="weakened_owner_requirement",
            details={"missing_mandatory_ids": missing_mandatory},
        )
    if off_domain_cids:
        raise QAError(
            f"off-domain criteria share no domain terms with story: {off_domain_cids}",
            code="off_domain_criteria",
            details={"criterion_ids": off_domain_cids},
        )

    exclusions = plan["scope_exclusions"]
    if not isinstance(exclusions, list) or not all(isinstance(x, str) and x.strip() for x in exclusions):
        raise QAError("scope_exclusions must be a list of nonempty strings", code="invalid_acceptance_plan")

    questions = plan["unresolved_questions"]
    if not isinstance(questions, list):
        raise QAError("unresolved_questions must be a list", code="invalid_acceptance_plan")
    seen_qids = set()
    for idx, q in enumerate(questions):
        if not isinstance(q, dict) or set(q.keys()) != _QUESTION_KEYS:
            raise QAError(f"unresolved_questions[{idx}] has invalid shape", code="invalid_acceptance_plan")
        qid = q["question_id"]
        if not isinstance(qid, str) or not qid.strip() or qid in seen_qids:
            raise QAError(f"unresolved_questions[{idx}].question_id invalid/duplicate", code="invalid_acceptance_plan")
        seen_qids.add(qid)
        if q["requirement_id"] is not None and q["requirement_id"] not in req_map:
            raise QAError(f"question '{qid}' references unknown requirement_id", code="unknown_requirement_id")
        if not isinstance(q["blocking"], bool):
            raise QAError(f"question '{qid}'.blocking must be a boolean", code="invalid_acceptance_plan")
        if not isinstance(q["question"], str) or not q["question"].strip():
            raise QAError(f"question '{qid}'.question must be nonempty", code="invalid_acceptance_plan")
        if not isinstance(q["owner"], str) or not q["owner"].strip():
            raise QAError(f"question '{qid}'.owner must be nonempty", code="invalid_acceptance_plan")

    return deepcopy(plan)


def is_descendant_valid(
    descendant_parent_digest: str,
    current_acceptance_output: dict,
) -> bool:
    """Return True iff a downstream artifact pins the exact current AcceptancePlan revision."""
    verified = verify_stage_output(current_acceptance_output, expected_stage="acceptance")
    return (
        verified["status"] == "completed"
        and descendant_parent_digest == verified["artifact_digest"]
    )


def _combine_acceptance(parts: list[dict]) -> dict:
    first = parts[0]
    if any(part["revision"] != first["revision"] for part in parts):
        raise QAError("acceptance batches disagree on revision", code="invalid_acceptance_plan")
    statements = [part["independence_statement"] for part in parts]
    return {
        **first,
        "criteria": [c for part in parts for c in part["criteria"]],
        "scope_exclusions": list(dict.fromkeys(item for part in parts for item in part["scope_exclusions"])),
        "unresolved_questions": [q for part in parts for q in part["unresolved_questions"]],
        "ambiguity_status": ("clarification_required" if any(
            p["ambiguity_status"] == "clarification_required" for p in parts) else "clear"),
        "independence_statement": {
            "isolated_from_candidate": all(s["isolated_from_candidate"] for s in statements),
            "limitations": [item for statement in statements for item in statement["limitations"]],
        },
    }


def run_acceptance_stage(
    *,
    request_id: str,
    operation_id: str,
    attempt_id: str,
    subject: dict,
    story_input: dict,
    route: dict,
    prior_acceptance_output: dict | None = None,
    transport_fn: Callable[[dict, list[dict[str, str]]], tuple[str, str, dict]] | None = None,
    sanitizer: Callable[[dict], tuple[dict, dict]] | None = None,
    require_sanitizer: bool = True,
    mode: str = "live",
    approved_methods: list[dict] | None = None,
    qualified_skill_texts: list[str] | None = None,
    system_prompt_override: str | None = None,
    prompt_version_override: str | None = None,
    advisory_inputs: list[dict] | None = None,
    extra_upstream: list[dict] | None = None,
) -> dict:
    """Execute the Acceptance Analyst stage and gate downstream work on ambiguities."""
    projected, intake_limitations = _validate_story_input(story_input)
    prior_digest: str | None = None
    min_rev = 1
    if prior_acceptance_output is not None:
        prev = verify_stage_output(prior_acceptance_output, expected_stage="acceptance")
        prior_digest = prev["artifact_digest"]
        prev_rev = prev["payload"].get("revision", 1) if isinstance(prev.get("payload"), dict) else 1
        min_rev = prev_rev + 1
        projected["prior_plan_digest"] = prior_digest

    eff_allowlist = list(ACCEPTANCE_ALLOWLIST)
    if advisory_inputs:
        projected["advisory_inputs"] = deepcopy(advisory_inputs)
        eff_allowlist.append("advisory_inputs")
    eff_prompt = system_prompt_override or SYSTEM_PROMPT
    eff_prompt_ver = prompt_version_override or ACCEPTANCE_PROMPT_VERSION

    # Build formal stage input envelope for digest/audit traceability
    stage_inp = build_stage_input(
        stage="acceptance",
        request_id=request_id,
        subject=subject,
        payload=projected,
        allowlist=eff_allowlist,
        source_schema="sensei.qa.story/1.0",
        prompt_version=eff_prompt_ver,
        upstream=extra_upstream,
        qualified_methods=approved_methods,
        schema_name=ACCEPTANCE_INPUT_SCHEMA,
    )

    def _validator(candidate: dict) -> dict:
        return validate_acceptance_plan(
            candidate,
            story_input,
            expected_prior_revision_digest=prior_digest,
            min_revision=min_rev,
        )

    def _validate_part(candidate: dict, part: dict) -> dict:
        return validate_acceptance_plan(
            candidate, {**story_input, "requirements": part["requirements"]},
            expected_prior_revision_digest=prior_digest, min_revision=min_rev,
        )

    out = call_stage_model(
        stage="acceptance",
        request_id=request_id,
        operation_id=operation_id,
        attempt_id=attempt_id,
        subject=subject,
        route=route,
        system_prompt=eff_prompt,
        projected_input=stage_inp["payload"],
        payload_schema=ACCEPTANCE_PLAN_SCHEMA,
        prompt_version=eff_prompt_ver,
        validator=_validator,
        batching=BatchPolicy(
            ("requirements",), _combine_acceptance, _validate_part, MAX_CRITERIA,
            " This is a subset. Derive unique criterion and question IDs from the requirement IDs.",
            output_field="criteria",
        ),
        upstream=extra_upstream,
        parent_artifact_digest=prior_digest,
        approved_methods=approved_methods,
        qualified_skill_texts=qualified_skill_texts,
        sanitizer=sanitizer,
        require_sanitizer=require_sanitizer,
        transport_fn=transport_fn,
        mode=mode,
        limitations=intake_limitations,
    )

    if out["status"] == "completed" and isinstance(out["payload"], dict):
        payload = out["payload"]
        has_blocking_q = any(q["blocking"] for q in payload["unresolved_questions"])
        if has_blocking_q or payload["ambiguity_status"] == "clarification_required":
            updated_payload = deepcopy(payload)
            updated_payload["ambiguity_status"] = "clarification_required"
            # Re-wrap with clarification_required status so downstream stages refuse to proceed
            return build_stage_output(
                stage=out["stage"],
                request_id=out["request_id"],
                operation_id=out["operation_id"],
                attempt_id=out["attempt_id"],
                subject=out["subject"],
                projected_input=stage_inp["payload"],
                sanitized_input_digest=out["input_digest"],
                prompt_version=out["prompt_version"],
                route=out["route"],
                status="clarification_required",
                payload_schema=out["payload_schema"],
                payload=updated_payload,
                upstream=out["upstream"],
                parent_artifact_digest=out["parent_artifact_digest"],
                approved_methods=out["approved_methods"],
                sanitization=out["sanitization"],
                hold_reasons=["blocking_clarification_required"],
                limitations=sorted(
                    set(out["limitations"] + updated_payload["independence_statement"]["limitations"])
                ),
            )
    return out
