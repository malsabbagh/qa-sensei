"""Tests for deterministic risk-based optional QA check selection (#60)."""
import unittest

from jsonschema import Draft202012Validator

from qasensei_v2.contracts import standalone_v2, validate_v2
from qasensei_v2.planner.risk_selection import (
    attach_risk_selection,
    prioritize_verification_checks,
)


def _sample_plan(*, cross_component=False):
    checks = [
        {"check_id": "CHK-mand-1", "proof_tier": "required", "profile": "python-json-check/1"},
        {"check_id": "CHK-opt-low", "proof_tier": "optional", "profile": "python-json-check/1"},
        {"check_id": "CHK-opt-high", "proof_tier": "optional", "profile": "python-json-check/1"},
        {"check_id": "CHK-opt-tie-b", "proof_tier": "optional", "profile": "python-json-check/1"},
        {"check_id": "CHK-opt-tie-a", "proof_tier": "optional", "profile": "python-json-check/1"},
    ]
    if cross_component:
        checks.append({"check_id": "CHK-mand-int", "proof_tier": "required", "profile": "container-service/1"})
        checks.append({"check_id": "CHK-opt-browser", "proof_tier": "optional", "profile": "browser-journey/1"})
    return {"story_id": "S-risk-1", "checks": checks}


class RiskSelectionTests(unittest.TestCase):
    def test_low_high_impact_changes_optional_only_and_never_waives_mandatory(self):
        plan = _sample_plan(cross_component=True)
        signals = {
            "CHK-mand-1": {"estimated_cost_seconds": 10},
            "CHK-mand-int": {"estimated_cost_seconds": 20},
            "CHK-opt-low": {"risk_score": 15, "estimated_cost_seconds": 5, "impact": "low", "recent_regression": False, "changed_interface": False, "reason": "minor UI label"},
            "CHK-opt-high": {"risk_score": 90, "estimated_cost_seconds": 15, "impact": "high", "recent_regression": True, "changed_interface": True, "reason": "recent regression"},
            "CHK-opt-tie-a": {"risk_score": 50, "estimated_cost_seconds": 10, "impact": "med", "recent_regression": False, "changed_interface": False, "reason": "tie a"},
            "CHK-opt-tie-b": {"risk_score": 50, "estimated_cost_seconds": 10, "impact": "med", "recent_regression": False, "changed_interface": False, "reason": "tie b"},
            "CHK-opt-browser": {"risk_score": 70, "estimated_cost_seconds": 25, "impact": "high", "recent_regression": False, "changed_interface": True, "reason": "browser smoke"},
        }
        res = prioritize_verification_checks(
            plan,
            budget_seconds=55,  # 30 mandatory + 25 optional budget
            available_profiles={"python-json-check/1", "container-service/1"},
            risk_signals=signals,
            mandatory_skip_requests=["CHK-mand-1", "CHK-mand-int"],  # adversarial waive attempt
        )
        self.assertEqual(res["status"], "selected")
        self.assertEqual(res["selected_mandatory_check_ids"], ["CHK-mand-1", "CHK-mand-int"])
        self.assertEqual(res["ignored_mandatory_waive_attempts"], ["CHK-mand-1", "CHK-mand-int"])
        # High-risk optional selected; browser unavailable; tie-a selected before tie-b deterministically
        self.assertEqual(res["selected_optional_check_ids"], ["CHK-opt-high", "CHK-opt-tie-a"])
        deprioritized_ids = [d["check_id"] for d in res["deprioritized_optional"]]
        self.assertIn("CHK-opt-browser", deprioritized_ids)
        self.assertIn("CHK-opt-tie-b", deprioritized_ids)
        self.assertIn("CHK-opt-low", deprioritized_ids)

        validate_v2("risk-selection", res)
        Draft202012Validator(standalone_v2("risk-selection")).validate(res)

        # Deterministic replay produces identical selection_digest
        res2 = prioritize_verification_checks(
            plan,
            budget_seconds=55,
            available_profiles={"python-json-check/1", "container-service/1"},
            risk_signals=signals,
            mandatory_skip_requests=["CHK-mand-1", "CHK-mand-int"],
        )
        self.assertEqual(res["selection_digest"], res2["selection_digest"])

        attached = attach_risk_selection(plan, res)
        self.assertEqual(attached["risk_selection"]["selection_digest"], res["selection_digest"])

    def test_insufficient_budget_or_unavailable_capability_holds_explicitly(self):
        plan = _sample_plan(cross_component=True)
        res_budget = prioritize_verification_checks(
            plan,
            budget_seconds=5,
            available_profiles={"python-json-check/1", "container-service/1"},
            risk_signals={"CHK-mand-1": {"estimated_cost_seconds": 10}, "CHK-mand-int": {"estimated_cost_seconds": 20}},
        )
        self.assertEqual(res_budget["status"], "hold")
        self.assertTrue(any("insufficient_budget_for_mandatory" in r for r in res_budget["hold_reasons"]))

        res_cap = prioritize_verification_checks(
            plan,
            budget_seconds=100,
            available_profiles={"python-json-check/1"},
        )
        self.assertEqual(res_cap["status"], "hold")
        self.assertTrue(any("unavailable_required_capability:CHK-mand-int" in r for r in res_cap["hold_reasons"]))
        # Missing signals are surfaced as explicit unknowns, never silently passed
        self.assertTrue(any(u.startswith("missing_risk_signal:") for u in res_cap["unknowns"]))


if __name__ == "__main__":
    unittest.main()
