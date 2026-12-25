"""Deterministic risk-based optional QA check selection (#60).

Enforces:
- 100% of mandatory (`proof_tier == "required"`) checks and independent
  controls remain selected unconditionally across all risk/budget variants.
- Risk/budget prioritization applies ONLY to `proof_tier == "optional"` checks.
- Insufficient budget or unavailable capability for a mandatory check holds
  explicitly (never silently skips or maps to pass).
- Adversarial/bad model rankings attempting to waive or skip mandatory checks
  are rejected/ignored — never producing a false pass.
- Deterministic tie-breaking: `(-risk_score, estimated_cost_seconds, check_id)`.
"""
from __future__ import annotations

from copy import deepcopy

from ..common import QAError, is_int, normalized_sha

RISK_SELECTION_SCHEMA = "sensei.qa.risk-selection/1.0"

_DEFAULT_RISK_SCORE = 50
_DEFAULT_COST_SECONDS = 10


def _score_optional_check(
    chk: dict,
    risk_signals: dict[str, dict],
) -> tuple[int, int, str, list[str]]:
    cid = chk["check_id"]
    sig = risk_signals.get(cid)
    unknowns: list[str] = []
    if not isinstance(sig, dict):
        unknowns.append(f"missing_risk_signal:{cid}")
        return _DEFAULT_RISK_SCORE, _DEFAULT_COST_SECONDS, "missing_risk_inputs_default_priority", unknowns

    score = sig.get("risk_score")
    if not is_int(score) or score < 0 or score > 100:
        unknowns.append(f"invalid_or_missing_risk_score:{cid}")
        score = _DEFAULT_RISK_SCORE

    cost = sig.get("estimated_cost_seconds")
    if not is_int(cost) or cost < 0:
        unknowns.append(f"missing_cost_estimate:{cid}")
        cost = _DEFAULT_COST_SECONDS

    reason = sig.get("reason")
    if not isinstance(reason, str) or not reason.strip():
        unknowns.append(f"missing_rationale:{cid}")
        reason = "no_rationale_provided"

    # Surface missing impact/regression dimensions explicitly
    for dim in ("impact", "recent_regression", "changed_interface"):
        if dim not in sig or sig[dim] is None:
            unknowns.append(f"unknown_{dim}:{cid}")

    return score, cost, reason, unknowns


def prioritize_verification_checks(
    verification_plan: dict,
    *,
    budget_seconds: int | None = None,
    available_profiles: set[str] | frozenset[str] | None = None,
    risk_signals: dict[str, dict] | None = None,
    advisory_ranking: list[str] | None = None,
    mandatory_skip_requests: list[str] | None = None,
) -> dict:
    """Deterministically prioritize optional checks without waiving any mandatory check."""
    checks = verification_plan.get("checks")
    if not isinstance(checks, list) or not checks:
        raise QAError("verification plan must contain checks", code="invalid_verification_plan")
    if budget_seconds is not None and (not is_int(budget_seconds) or budget_seconds < 0):
        raise QAError("budget_seconds must be a nonnegative integer or null", code="invalid_input")

    signals = risk_signals or {}
    mandatory_checks = [c for c in checks if c.get("proof_tier") == "required"]
    optional_checks = [c for c in checks if c.get("proof_tier") != "required"]
    mandatory_ids = {c["check_id"] for c in mandatory_checks}

    hold_reasons: list[str] = []
    ignored_waive_attempts: list[str] = []
    if mandatory_skip_requests:
        for req_id in sorted(set(mandatory_skip_requests)):
            if req_id in mandatory_ids:
                ignored_waive_attempts.append(req_id)

    # Check capability availability for ALL mandatory checks (fail-closed)
    if available_profiles is not None:
        for chk in sorted(mandatory_checks, key=lambda c: c["check_id"]):
            if chk["profile"] not in available_profiles:
                hold_reasons.append(
                    f"unavailable_required_capability:{chk['check_id']}:{chk['profile']}"
                )

    # Compute mandatory cost first — mandatory checks ALWAYS come first
    unknowns: list[str] = []
    mandatory_cost = 0
    for chk in sorted(mandatory_checks, key=lambda c: c["check_id"]):
        sig = signals.get(chk["check_id"]) if isinstance(signals.get(chk["check_id"]), dict) else {}
        cost = sig.get("estimated_cost_seconds")
        if not is_int(cost) or cost < 0:
            unknowns.append(f"unknown_mandatory_cost:{chk['check_id']}")
            cost = _DEFAULT_COST_SECONDS
        mandatory_cost += cost

    if budget_seconds is not None and mandatory_cost > budget_seconds:
        hold_reasons.append(
            f"insufficient_budget_for_mandatory:{mandatory_cost}>{budget_seconds}"
        )

    remaining_budget = None if budget_seconds is None else max(0, budget_seconds - mandatory_cost)

    # Rank optional checks deterministically; advisory ranking is used ONLY as a hint
    # on tie-breakers and never waives mandatory checks.
    adv_pos = {cid: idx for idx, cid in enumerate(advisory_ranking or [])}
    scored_optional = []
    for chk in optional_checks:
        score, cost, reason, chk_unknowns = _score_optional_check(chk, signals)
        unknowns.extend(chk_unknowns)
        cap_ok = available_profiles is None or chk["profile"] in available_profiles
        scored_optional.append({
            "check_id": chk["check_id"],
            "profile": chk["profile"],
            "risk_score": score,
            "estimated_cost_seconds": cost,
            "advisory_order": adv_pos.get(chk["check_id"], 10**6),
            "reason": reason,
            "capability_available": cap_ok,
        })

    scored_optional.sort(
        key=lambda x: (-x["risk_score"], x["estimated_cost_seconds"], x["advisory_order"], x["check_id"])
    )

    selected_optional: list[str] = []
    deprioritized_optional: list[dict] = []
    spent_optional = 0

    for item in scored_optional:
        cid = item["check_id"]
        if not item["capability_available"]:
            deprioritized_optional.append({
                "check_id": cid,
                "risk_score": item["risk_score"],
                "estimated_cost_seconds": item["estimated_cost_seconds"],
                "reason": f"optional_capability_unavailable:{item['profile']}",
            })
            continue
        if remaining_budget is not None and spent_optional + item["estimated_cost_seconds"] > remaining_budget:
            deprioritized_optional.append({
                "check_id": cid,
                "risk_score": item["risk_score"],
                "estimated_cost_seconds": item["estimated_cost_seconds"],
                "reason": f"deferred_by_budget:{item['reason']}",
            })
            continue
        spent_optional += item["estimated_cost_seconds"]
        selected_optional.append(cid)

    status = "hold" if hold_reasons else "selected"
    result = {
        "schema": RISK_SELECTION_SCHEMA,
        "story_id": verification_plan.get("story_id", "unknown"),
        "status": status,
        "hold_reasons": hold_reasons,
        "tie_break_rule": "(-risk_score, estimated_cost_seconds, advisory_order, check_id)",
        "budget_seconds": budget_seconds,
        "estimated_mandatory_cost_seconds": mandatory_cost,
        "estimated_optional_cost_seconds": spent_optional,
        "selected_mandatory_check_ids": sorted(mandatory_ids),
        "selected_optional_check_ids": selected_optional,
        "deprioritized_optional": deprioritized_optional,
        "ignored_mandatory_waive_attempts": ignored_waive_attempts,
        "unknowns": sorted(set(unknowns)),
    }
    result["selection_digest"] = normalized_sha(result)
    return result


def attach_risk_selection(verification_plan: dict, selection: dict) -> dict:
    """Attach a validated risk selection record to a copy of a VerificationPlan."""
    updated = deepcopy(verification_plan)
    updated["risk_selection"] = deepcopy(selection)
    return updated
