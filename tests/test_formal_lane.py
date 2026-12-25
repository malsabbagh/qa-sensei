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

    def test_formal_stage_self_review_refusal_oracle_binding_and_gate_precedence(self):
        import json
        from qasensei_v2.evidence import gate_v2
        from qasensei_v2.planner.compiler import compile_plans_to_native
        from qasensei_v2.planner.formal import freeze_formal_plan, run_formal_stage
        try:
            from test_oracle_compiler import _build_stage_chain, _load, _route, NOTES_V2
        except ImportError:
            from tests.test_oracle_compiler import _build_stage_chain, _load, _route, NOTES_V2

        subj, acc, ver, integ = _build_stage_chain(rev=1, total_expected=875)
        route = _route("formal")

        # 0-call not_applicable short-circuit
        na_out = run_formal_stage(
            request_id="req-f-na", operation_id="op-f", attempt_id="att-f-na",
            subject=subj, verification_output=ver,
            formalizable_criterion_ids=[], property_specs={}, route=route, mode="mock",
        )
        self.assertEqual(na_out["status"], "not_applicable")
        self.assertEqual(na_out["route"]["calls"], 0)

        # Draft claiming self-approval is refused by run_formal_stage
        draft = _transfer_plan(faulty=False, required=True, reviewed=False)
        draft["criterion_id"] = "C-ledger-total"
        bad_self = copy.deepcopy(draft)
        bad_self["independent_review"]["reviewed"] = True
        held = run_formal_stage(
            request_id="req-f-bad", operation_id="op-f", attempt_id="att-f-bad",
            subject=subj, verification_output=ver,
            formalizable_criterion_ids=["C-ledger-total"],
            property_specs={"invariant": "a_next + b_next == a + b"},
            route={**route, "max_repair_attempts": 0},
            transport_fn=lambda r, m: (json.dumps(bad_self), "gemma4:latest", {"input_tokens": 5, "output_tokens": 5, "total_tokens": 10, "cost_usd": None, "known": True}),
            mode="mock",
        )
        self.assertEqual(held["status"], "hold")
        self.assertIn("formal_self_review_refused", " ".join(held["hold_reasons"]))

        # Valid unreviewed draft -> explicit freeze -> bind to compiled oracle
        ok_out = run_formal_stage(
            request_id="req-f-ok", operation_id="op-f", attempt_id="att-f-ok",
            subject=subj, verification_output=ver,
            formalizable_criterion_ids=["C-ledger-total"],
            property_specs={"invariant": "a_next + b_next == a + b"},
            route=route,
            transport_fn=lambda r, m: (json.dumps(draft), "gemma4:latest", {"input_tokens": 5, "output_tokens": 5, "total_tokens": 10, "cost_usd": None, "known": True}),
            mode="mock",
        )
        self.assertEqual(ok_out["status"], "completed")
        frozen = freeze_formal_plan(ok_out["payload"], reviewer="qa-lead")
        catalog = _load(NOTES_V2 / "catalog.json")

        # Required unreviewed draft cannot be compiled into oracle
        with self.assertRaises(QAError) as ctx_rev:
            compile_plans_to_native(
                subject=subj, acceptance_output=acc, verification_output=ver,
                integration_output=integ, formal_plans=[draft], catalog=catalog,
            )
        self.assertEqual(ctx_rev.exception.code, "formal_review_required")

        c_a = compile_plans_to_native(
            subject=subj, acceptance_output=acc, verification_output=ver,
            integration_output=integ, formal_plans=[frozen], catalog=catalog,
        )
        validate_v2("compile-manifest", c_a["compile_manifest"])
        self.assertEqual(len(c_a["compile_manifest"]["formal_obligations"]), 1)

        # Changing formal claim invalidates design_sha256
        frozen_b = copy.deepcopy(frozen)
        frozen_b["assumptions"] = ["amt >= 1", "amt <= a"]
        c_b = compile_plans_to_native(
            subject=subj, acceptance_output=acc, verification_output=ver,
            integration_output=integ, formal_plans=[frozen_b], catalog=catalog,
        )
        self.assertNotEqual(c_a["compile_manifest"]["design_sha256"], c_b["compile_manifest"]["design_sha256"])

        # gate_v2 integration & precedence
        base_pass = {
            "verdict": "passed",
            "cleanup_status": "clean",
            "optional_captures_status": "not_declared",
            "lineage_status": "verified",
            "artifact_match": True,
            "evidence_integrity": "passed",
            "source_qualified": True,
            "conflicts": [],
            "unresolved_obligations": [],
        }
        base_fail = {**base_pass, "verdict": "failed"}

        f_proved = verify_formal_plan(frozen)
        f_cex = verify_formal_plan(freeze_formal_plan(_transfer_plan(faulty=True, required=True, reviewed=False), reviewer="qa-lead"))
        nl_req = freeze_formal_plan(
            {**_transfer_plan(required=True, reviewed=False), "claim": "a_next * b_next >= 0"},
            reviewer="qa-lead",
        )
        f_to = verify_formal_plan(nl_req, max_states=2)

        # Proved formal result passes when behavioral passed, NEVER upgrades behavioral failure
        self.assertEqual(gate_v2(base_pass, formal_results=[f_proved])["exit_code"], 0)
        self.assertEqual(gate_v2(base_fail, formal_results=[f_proved])["exit_code"], 1)
        # Required counterexample fails gate (exit 1); required timeout holds gate (exit 2)
        g_cex = gate_v2(base_pass, formal_results=[f_cex])
        self.assertEqual(g_cex["exit_code"], 1)
        self.assertIn("formal_counterexample", g_cex["reasons"])
        g_to = gate_v2(base_pass, formal_results=[f_to])
        self.assertEqual(g_to["exit_code"], 2)
        self.assertIn("formal_required_unknown_timeout", g_to["reasons"])


if __name__ == "__main__":
    unittest.main()
