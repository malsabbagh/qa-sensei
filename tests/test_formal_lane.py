"""Tests for optional formal-verification lane (`FormalPlan/v1`, #59)."""
import copy
import unittest

from jsonschema import Draft202012Validator

from qasensei_v2.common import QAError
from qasensei_v2.contracts import standalone_v2, validate_v2
from qasensei_v2.planner.formal import FORMAL_PLAN_SCHEMA, verify_formal_plan


def _transfer_plan(*, faulty=False, required=False, requested=True, reviewed=True, representation="abstract_model", corr=False):
    return {
        "schema": FORMAL_PLAN_SCHEMA,
        "plan_id": "FP-transfer-faulty" if faulty else "FP-transfer-valid",
        "criterion_id": "C-balance-conservation",
        "requested": requested,
        "required": required,
        "representation": representation,
        "correspondence_verified": corr,
        "variables": {
            "a": {"min": 0, "max": 10},
            "b": {"min": 0, "max": 10},
            "amt": {"min": 0, "max": 5},
        },
        "assumptions": ["amt >= 0", "amt <= a"],
        "transition": {
            "a": "a - amt",
            "b": "b + amt - 1" if faulty else "b + amt",
            "amt": "amt",
        },
        "claim": "a_next + b_next == a + b",
        "independent_review": {
            "reviewed": reviewed,
            "translation_checked": reviewed,
            "non_vacuity_checked": reviewed,
            "reviewer": "qa-lead",
        },
    }


class FormalLaneTests(unittest.TestCase):
    def test_valid_conservation_proved_and_faulty_returns_counterexample(self):
        valid = _transfer_plan(faulty=False)
        validate_v2("formal-plan", valid)
        Draft202012Validator(standalone_v2("formal-plan")).validate(valid)

        res_ok = verify_formal_plan(valid)
        self.assertEqual(res_ok["status"], "proved_under_assumptions")
        self.assertFalse(res_ok["implementation_proof_claimed"])  # abstract model cannot claim impl proof
        self.assertFalse(res_ok["replaces_behavioral_qa"])
        self.assertFalse(res_ok["gate_hold"])
        validate_v2("formal-result", res_ok)
        Draft202012Validator(standalone_v2("formal-result")).validate(res_ok)

        faulty = _transfer_plan(faulty=True, required=True)
        res_bad = verify_formal_plan(faulty)
        self.assertEqual(res_bad["status"], "counterexample")
        self.assertTrue(res_bad["gate_hold"])
        self.assertIsNotNone(res_bad["counterexample"])
        pre = res_bad["counterexample"]["pre_state"]
        post = res_bad["counterexample"]["post_state"]
        self.assertNotEqual(pre["a"] + pre["b"], post["a"] + post["b"])

    def test_all_status_distinctions_and_review_gate(self):
        # Unreviewed formal plan refused
        with self.assertRaises(QAError) as ctx:
            verify_formal_plan(_transfer_plan(reviewed=False))
        self.assertEqual(ctx.exception.code, "formal_review_required")

        # Not requested
        res_nr = verify_formal_plan(_transfer_plan(requested=False))
        self.assertEqual(res_nr["status"], "not_requested")

        # Unknown/timeout when state cap exceeded without affine proof
        nl = _transfer_plan()
        nl["claim"] = "a_next * b_next >= 0"
        res_to = verify_formal_plan(nl, max_states=5)
        self.assertEqual(res_to["status"], "unknown_timeout")

        # Bounded no counterexample (nonlinear, exhausted small domain)
        nl_small = copy.deepcopy(nl)
        nl_small["variables"] = {"a": {"min": 0, "max": 2}, "b": {"min": 0, "max": 2}, "amt": {"min": 0, "max": 1}}
        res_bnd = verify_formal_plan(nl_small, max_states=1000)
        self.assertEqual(res_bnd["status"], "no_counterexample_within_bounds")
        self.assertFalse(res_bnd["implementation_proof_claimed"])

        # Unsupported expression
        unsup = _transfer_plan()
        unsup["claim"] = "__import__('os').system('echo hi')"
        res_un = verify_formal_plan(unsup)
        self.assertEqual(res_un["status"], "unsupported")

        # Required inconclusive holds
        req_to = _transfer_plan(required=True)
        req_to["claim"] = "a_next * b_next >= 0"
        res_hold = verify_formal_plan(req_to, max_states=2)
        self.assertTrue(res_hold["gate_hold"])


if __name__ == "__main__":
    unittest.main()
