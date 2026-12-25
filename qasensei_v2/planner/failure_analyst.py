"""Read-only, advisory-only post-verification Failure Analyst (`FailureExplanation/v1`, #61).

Consumes ONLY failed/incomplete criterion IDs, bounded sanitized expected/observed
fields (NO full log dumps), qualified environment state, and verified evidence refs.
- Never reruns tests, patches product code, alters plans, suppresses findings,
  or upgrades a native verdict.
- Validates every cited `evidence_ref` against the verified export.
- Native export bytes and gate exit code are guaranteed byte-identical whether
  the analyst is enabled, disabled, unavailable, or returns an injected pass claim.
"""
from __future__ import annotations

from copy import deepcopy
from typing import Callable

from ..common import QAError, normalized_sha
from .envelope import STAGE_INPUT_SCHEMAS, build_stage_input
from .transport import call_stage_model

FAILURE_EXPLANATION_SCHEMA = "sensei.qa.failure-explanation/1.0"
FAILURE_INPUT_SCHEMA = STAGE_INPUT_SCHEMAS["failure-analysis"]
FAILURE_PROMPT_VERSION = "failure-analyst/1.0"

FAILURE_CATEGORIES = (
    "product_mismatch",
    "missing_proof",
    "unsupported_profile",
    "environment_failure",
    "unresolved_cleanup",
    "indeterminate",
)

_MAX_EXCERPT_CHARS = 512
_MAX_EXCERPT_DEPTH = 4
_MAX_KEY_CHARS = 128

SYSTEM_PROMPT = (
    "You are the read-only QA Failure Analyst. "
    "You explain verified QA failures strictly from the provided failed/incomplete criteria, "
    "bounded expected/observed excerpts, environment state, and verified evidence references. "
    "You CANNOT rerun tests, patch code, waive criteria, or upgrade any verdict. "
    "Emit ONLY a single valid JSON object (no markdown prose) matching exact closed schema "
    "sensei.qa.failure-explanation/1.0 with these EXACT keys: "
    "schema ('sensei.qa.failure-explanation/1.0'), "
    "native_verdict (EXACT value from input native_verdict), "
    "advisory_only (true), verdict_mutated (false), "
    "category (one of: product_mismatch, missing_proof, unsupported_profile, environment_failure, unresolved_cleanup, indeterminate), "
    "observed_failure (nonempty string), "
    "evidence_refs (list containing ONLY exact strings from input available_evidence_refs), "
    "hypotheses (nonempty list of {label: nonempty string, explanation: nonempty string}), "
    "uncertainty (nonempty string), next_action (nonempty string), owner (nonempty string). "
    "If evidence cannot discriminate the root cause, use category='indeterminate'. "
    "NEVER add extra keys or cite refs not in available_evidence_refs."
)


def _bound_excerpt(value: object, *, _depth: int = 0) -> object:
    if _depth >= _MAX_EXCERPT_DEPTH:
        return "...[depth-truncated]"
    if value is None or isinstance(value, (bool, int, float)):
        return value
    if isinstance(value, str):
        return value[:_MAX_EXCERPT_CHARS] + "...[truncated]" if len(value) > _MAX_EXCERPT_CHARS else value
    if isinstance(value, dict):
        return {
            str(k)[:_MAX_KEY_CHARS]: _bound_excerpt(v, _depth=_depth + 1)
            for k, v in list(value.items())[:16]
        }
    if isinstance(value, list):
        return [_bound_excerpt(x, _depth=_depth + 1) for x in value[:16]]
    s = str(value)
    return s[:_MAX_EXCERPT_CHARS] + "...[truncated]" if len(s) > _MAX_EXCERPT_CHARS else s


def extract_failure_projection(export_obj: dict, *, environment_state: dict | None = None) -> tuple[dict, set[str]]:
    """Build bounded read-only projection containing ONLY failed/incomplete items & refs."""
    if not isinstance(export_obj, dict):
        raise QAError("export object must be a JSON object", code="invalid_input")
    verdict = export_obj.get("verdict")
    valid_refs: set[str] = set()
    failed_checks = []
    for chk in export_obj.get("checks") or []:
        if not isinstance(chk, dict):
            continue
        cid = str(chk.get("id") or chk.get("check_id") or "")
        status = chk.get("status")
        if status != "passed":
            if cid:
                valid_refs.add(f"check:{cid}")
            failed_checks.append({
                "check_id": cid,
                "status": status,
                "reason": _bound_excerpt(chk.get("reason")),
                "criterion_ids": list(chk.get("criterion_ids") or []),
                "expected": _bound_excerpt(chk.get("expected")),
                "observed": _bound_excerpt(chk.get("observed")),
            })
    failed_criteria = []
    for crit in export_obj.get("criteria") or []:
        if isinstance(crit, dict) and crit.get("result") != "passed":
            crit_id = str(crit.get("criterion_id") or "")
            if crit_id:
                valid_refs.add(f"criterion:{crit_id}")
            failed_criteria.append({
                "criterion_id": crit_id,
                "result": crit.get("result"),
                "check_ids": list(crit.get("check_ids") or []),
            })
    for ref in export_obj.get("refs") or []:
        if isinstance(ref, dict) and isinstance(ref.get("locator"), str):
            valid_refs.add(ref["locator"])
    if export_obj.get("export_sha256"):
        valid_refs.add(f"export:{export_obj['export_sha256']}")

    projection = {
        "native_verdict": verdict,
        "cleanup_status": export_obj.get("cleanup_status", "unknown"),
        "failed_criteria": failed_criteria,
        "failed_checks": failed_checks,
        "environment_state": _bound_excerpt(environment_state or {}),
        "available_evidence_refs": sorted(valid_refs),
    }
    return projection, valid_refs


def validate_failure_explanation(
    explanation: dict,
    *,
    native_verdict: str,
    valid_evidence_refs: set[str],
) -> dict:
    """Validate `FailureExplanation/v1` and neutralize any attempt to alter verdict/refs."""
    if not isinstance(explanation, dict):
        raise QAError("failure explanation must be an object", code="invalid_failure_explanation")
    if explanation.get("schema") != FAILURE_EXPLANATION_SCHEMA:
        raise QAError(f"schema must be {FAILURE_EXPLANATION_SCHEMA}", code="invalid_failure_explanation")
    if explanation.get("category") not in FAILURE_CATEGORIES:
        raise QAError(f"invalid failure category: {explanation.get('category')!r}", code="invalid_failure_explanation")
    if explanation.get("advisory_only") is not True or explanation.get("verdict_mutated") is not False:
        raise QAError("failure explanation must be advisory_only=true and verdict_mutated=false", code="verdict_mutation_refused")
    if explanation.get("native_verdict") != native_verdict:
        raise QAError(
            f"explanation attempted to alter native_verdict ({native_verdict!r} -> {explanation.get('native_verdict')!r})",
            code="verdict_mutation_refused",
        )
    refs = explanation.get("evidence_refs")
    if not isinstance(refs, list):
        raise QAError("evidence_refs must be a list", code="invalid_failure_explanation")
    if any(not isinstance(r, str) or not r.strip() for r in refs):
        raise QAError("evidence_refs must contain only non-empty strings", code="invalid_failure_explanation")
    unresolvable = [r for r in refs if r not in valid_evidence_refs]
    if unresolvable:
        raise QAError(
            f"explanation cited unresolvable evidence references: {unresolvable}",
            code="unresolvable_evidence_ref",
            details={"unresolvable_refs": unresolvable},
        )
    hyps = explanation.get("hypotheses")
    if not isinstance(hyps, list) or not hyps:
        raise QAError("hypotheses must be a nonempty list", code="invalid_failure_explanation")
    for h in hyps:
        if not isinstance(h, dict) or not isinstance(h.get("label"), str) or not isinstance(h.get("explanation"), str):
            raise QAError("each hypothesis requires string label and explanation", code="invalid_failure_explanation")
    for field in ("observed_failure", "uncertainty", "next_action", "owner"):
        if not isinstance(explanation.get(field), str) or not explanation[field].strip():
            raise QAError(f"{field} must be a nonempty string", code="invalid_failure_explanation")
    return deepcopy(explanation)


def run_failure_analyst(
    *,
    request_id: str,
    operation_id: str,
    attempt_id: str,
    subject: dict,
    export_obj: dict,
    route: dict,
    environment_state: dict | None = None,
    transport_fn: Callable[[dict, list[dict[str, str]]], tuple[str, str, dict]] | None = None,
    sanitizer: Callable[[dict], tuple[dict, dict]] | None = None,
    require_sanitizer: bool = True,
    mode: str = "live",
) -> dict:
    """Run optional advisory failure analysis WITHOUT touching the native export or verdict."""
    native_snapshot = deepcopy(export_obj)
    native_verdict = str(native_snapshot.get("verdict") or "incomplete")
    projected, valid_refs = extract_failure_projection(native_snapshot, environment_state=environment_state)

    build_stage_input(
        stage="failure-analysis",
        request_id=request_id,
        subject=subject,
        payload=projected,
        allowlist=list(projected.keys()),
        source_schema=str(native_snapshot.get("schema") or "sensei.qa.export/2.0"),
        prompt_version=FAILURE_PROMPT_VERSION,
        schema_name=FAILURE_INPUT_SCHEMA,
    )

    def _validator(candidate: dict) -> dict:
        return validate_failure_explanation(
            candidate,
            native_verdict=native_verdict,
            valid_evidence_refs=valid_refs,
        )

    try:
        out = call_stage_model(
            stage="failure-analysis",
            request_id=request_id,
            operation_id=operation_id,
            attempt_id=attempt_id,
            subject=subject,
            route=route,
            system_prompt=SYSTEM_PROMPT,
            projected_input=projected,
            payload_schema=FAILURE_EXPLANATION_SCHEMA,
            prompt_version=FAILURE_PROMPT_VERSION,
            validator=_validator,
            sanitizer=sanitizer,
            require_sanitizer=require_sanitizer,
            transport_fn=transport_fn,
            mode=mode,
            limitations=["advisory_only:native_verdict_unchanged"],
        )
    except QAError as exc:
        # Model outage or transport refusal must NEVER alter the native verdict.
        return {
            "stage": "failure-analysis",
            "status": "hold",
            "advisory_only": True,
            "verdict_mutated": False,
            "native_verdict": native_verdict,
            "hold_reasons": [f"{exc.code}: {exc}"],
            "payload": None,
            "export_digest": normalized_sha(native_snapshot),
        }
    except Exception as exc:
        # Any unexpected exception in the optional advisory stage also degrades to hold.
        return {
            "stage": "failure-analysis",
            "status": "hold",
            "advisory_only": True,
            "verdict_mutated": False,
            "native_verdict": native_verdict,
            "hold_reasons": [f"unexpected_{type(exc).__name__}: {exc}"],
            "payload": None,
            "export_digest": normalized_sha(native_snapshot),
        }

    return {
        **out,
        "advisory_only": True,
        "verdict_mutated": False,
        "native_verdict": native_verdict,
        "export_digest": normalized_sha(native_snapshot),
    }
