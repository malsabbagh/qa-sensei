"""Tests for Verification Designer stage (`VerificationPlan/v1`, #56)."""
import copy
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

from jsonschema import Draft202012Validator

from qasensei_v2.common import QAError
from qasensei_v2.contracts import standalone_v2, validate_v2
from qasensei_v2.planner import resolve_stage_route
from qasensei_v2.planner.acceptance import ACCEPTANCE_PLAN_SCHEMA, run_acceptance_stage
from qasensei_v2.planner.routing import PLANNER_CONFIG_SCHEMA
from qasensei_v2.planner.verification import (
    VERIFICATION_PLAN_SCHEMA,
    run_verification_stage,
    validate_verification_plan,
)

REPO_ROOT = Path(__file__).resolve().parent.parent
INVOICE_DIR = REPO_ROOT / "fixtures" / "invoice-v1" / "product"


def _subject(story_id="invoice-qty-1"):
    return {
        "repo": "malsabbagh/invoice",
        "base": "1" * 40,
        "head": None,
        "source_id": story_id,
        "content_sha256": "c" * 64,
    }


def _route(stage="verification"):
    return resolve_stage_route(
        {
            "schema": PLANNER_CONFIG_SCHEMA,
            "default_route": {"provider": "local-ollama", "model": "qwen2.5-coder:14b", "max_repair_attempts": 0},
        },
        stage,
        env={},
    )


def _invoice_acceptance(*, large=False):
    story = {
        "story_id": "invoice-qty-1",
        "title": "Multiply unit cents by quantity when invoicing",
        "requirements": [
            {"id": "R-qty", "text": "Invoice total_cents must equal sum of unit_cents multiplied by quantity.", "mandatory": True},
        ],
        "user_outcomes": ["Correct invoice total in cents."],
        "scope": "story",
        "policy_constraints": [],
        "clarifications": [],
    }
    plan = {
        "schema": ACCEPTANCE_PLAN_SCHEMA,
        "story_id": "invoice-qty-1",
        "revision": 1,
        "prior_revision_digest": None,
        "ambiguity_status": "clear",
        "independence_statement": {"isolated_from_candidate": True, "limitations": []},
        "criteria": [
            {
                "criterion_id": "C-qty-total",
                "requirement_ids": ["R-qty"],
                "origin": "owner_requirement",
                "mandatory": True,
                "summary": "Invoice total_cents equals sum(unit_cents * quantity).",
                "pass_condition": "Printed and stored total_cents both equal 725.",
                "fail_condition": "Either total_cents differs from 725.",
                "waivable": False,
            }
        ],
        "scope_exclusions": ["Tax calculation excluded."],
        "unresolved_questions": [],
    }
    if large:
        plan["criteria"] = [
            {**plan["criteria"][0], "criterion_id": f"C-{i}", "summary": "quantity in cents " * 250}
            for i in range(3)
        ]
    return run_acceptance_stage(
        request_id="req-acc",
        operation_id="op-acc",
        attempt_id="att-acc",
        subject=_subject(),
        story_input=story,
        route=_route("acceptance"),
        transport_fn=lambda r, m: (
            json.dumps(plan), "gemma4:latest",
            {"input_tokens": 10, "output_tokens": 10, "total_tokens": 20, "cost_usd": None, "known": True},
        ),
        mode="mock",
    )


def _invoice_verification_payload(parent_digest):
    return {
        "schema": VERIFICATION_PLAN_SCHEMA,
        "story_id": "invoice-qty-1",
        "acceptance_revision": 1,
        "parent_artifact_digest": parent_digest,
        "checks": [
            {
                "check_id": "CHK-invoice-725",
                "criterion_ids": ["C-qty-total"],
                "level": "component",
                "profile": "python-json-check/1",
                "proof_tier": "required",
                "fixture_ref": "fixtures/invoice-v1/product/cart.json",
                "independent_observable": "stdout total_cents and .invoices.jsonl record",
                "expected_observable": {"printed_total_cents": 725, "stored_total_cents": 725},
                "negative_control": {
                    "description": "Faulty baseline ignores quantity and prints 325 cents with exit 0",
                    "discriminating_observable": {"printed_total_cents": 325, "stored_total_cents": 325},
                },
                "evidence_type": "cli_json_stdout",
                "inconclusive_disposition": "incomplete_fail_closed",
                "clarification_owner": "qa-lead",
            }
        ],
        "boundary_obligations": [],
        "risk_selection": None,
    }


class VerificationStageTests(unittest.TestCase):
    def test_verification_partitions_whole_criteria_and_rechecks_combined_coverage(self):
        parent = _invoice_acceptance(large=True)
        sent = []

        def model(route, messages):
            part = json.loads(messages[1]["content"])["input"]
            self.assertEqual(len(part["criteria"]), 1)
            criterion_id = part["criteria"][0]["criterion_id"]
            sent.append(criterion_id)
            plan = _invoice_verification_payload(parent["artifact_digest"])
            plan["checks"][0].update(check_id=f"check-{criterion_id}", criterion_ids=[criterion_id])
            plan["boundary_obligations"] = [f"boundary-{criterion_id}"]
            return json.dumps(plan), "fixture", {"known": False}

        route = resolve_stage_route(None, "verification", env={}, invocation={
            "provider": "local-ollama", "model": "fixture", "max_input_bytes": 8400, "max_calls": 3})
        result = run_verification_stage(request_id="req", operation_id="op", attempt_id="att",
                                        subject=_subject(), acceptance_output=parent,
                                        qualified_profiles=["python-json-check/1"], route=route,
                                        transport_fn=model, mode="mock")
        self.assertEqual(result["status"], "completed", result["hold_reasons"])
        self.assertEqual(sent, ["C-0", "C-1", "C-2"])
        self.assertEqual(len(result["payload"]["checks"]), 3)
        self.assertEqual(result["payload"]["boundary_obligations"], [f"boundary-{cid}" for cid in sent])
        self.assertIsNone(result["route"]["execution"]["next_batch"])
        validate_v2("stage-output", result)
        validate_v2("verification-plan", result["payload"])

    def test_check_capacity_matches_executable_plan(self):
        parent = _invoice_acceptance()
        plan = _invoice_verification_payload(parent["artifact_digest"])
        plan["checks"] = [{**plan["checks"][0], "check_id": f"check-{i}"} for i in range(32)]
        options = dict(qualified_profiles={"python-json-check/1"}, expected_parent_digest=parent["artifact_digest"])
        validate_verification_plan(plan, parent["payload"], **options)
        validate_v2("verification-plan", plan)
        plan["checks"].append({**plan["checks"][0], "check_id": "overflow"})
        with self.assertRaises(QAError) as raised:
            validate_verification_plan(plan, parent["payload"], **options)
        self.assertEqual(raised.exception.code, "plan_capacity_exceeded")

    def test_invoice_control_fails_faulty_325_exit_zero_and_passes_725(self):
        acc = _invoice_acceptance()
        vp_payload = _invoice_verification_payload(acc["artifact_digest"])

        out = run_verification_stage(
            request_id="req-ver",
            operation_id="op-ver",
            attempt_id="att-ver",
            subject=_subject(),
            acceptance_output=acc,
            qualified_profiles=["python-json-check/1", "fixture-double/1"],
            route=_route(),
            requested_methods=[
                {
                    "method_id": "pstack.principle-test-behavior-not-implementation",
                    "version": "0.15.49",
                    "pin_sha256": "1" * 64,
                    "role": "qa",
                    "passive_only": True,
                }
            ],
            transport_fn=lambda r, m: (
                json.dumps(vp_payload), "qwen2.5-coder:14b",
                {"input_tokens": 20, "output_tokens": 20, "total_tokens": 40, "cost_usd": None, "known": True},
            ),
            mode="mock",
        )
        self.assertEqual(out["status"], "completed")
        self.assertTrue(out["approved_methods"][0]["passive_only"])
        validate_v2("verification-plan", out["payload"])
        Draft202012Validator(standalone_v2("verification-plan")).validate(out["payload"])

        expected = out["payload"]["checks"][0]["expected_observable"]
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp) / "product"
            shutil.copytree(INVOICE_DIR, work)
            # Faulty baseline: exits 0 but emits 325 cents -> MUST fail criterion
            proc_bad = subprocess.run(
                [sys.executable, "check_invoice.py"],
                cwd=work, capture_output=True, text=True, check=False,
            )
            self.assertEqual(proc_bad.returncode, 0)
            obs_bad = json.loads(proc_bad.stdout)["observed"]
            self.assertEqual(obs_bad["printed_total_cents"], 325)
            self.assertNotEqual(obs_bad["printed_total_cents"], expected["printed_total_cents"])

            # Apply quantity fix -> 725 cents passes the frozen expectation
            inv_path = work / "invoice.py"
            inv_path.write_text(
                inv_path.read_text(encoding="utf-8").replace(
                    'sum(line["unit_cents"] for line in cart)',
                    'sum(line["unit_cents"] * line["quantity"] for line in cart)',
                ),
                encoding="utf-8",
            )
            proc_good = subprocess.run(
                [sys.executable, "check_invoice.py"],
                cwd=work, capture_output=True, text=True, check=False,
            )
            self.assertEqual(proc_good.returncode, 0)
            obs_good = json.loads(proc_good.stdout)["observed"]
            self.assertEqual(obs_good["printed_total_cents"], expected["printed_total_cents"])
            self.assertEqual(obs_good["stored_total_cents"], expected["stored_total_cents"])

    def test_negative_controls_and_method_blocking(self):
        acc = _invoice_acceptance()
        acc_payload = acc["payload"]
        digest = acc["artifact_digest"]
        profiles = {"python-json-check/1"}

        # 1. Echo/tautological negative control rejected
        echo = _invoice_verification_payload(digest)
        echo["checks"][0]["negative_control"]["discriminating_observable"] = copy.deepcopy(
            echo["checks"][0]["expected_observable"]
        )
        with self.assertRaises(QAError) as ctx:
            validate_verification_plan(echo, acc_payload, qualified_profiles=profiles, expected_parent_digest=digest)
        self.assertEqual(ctx.exception.code, "non_discriminating_check")

        # 2. Unsupported required profile rejected
        bad_prof = _invoice_verification_payload(digest)
        bad_prof["checks"][0]["profile"] = "quantum-browser/99"
        with self.assertRaises(QAError) as ctx:
            validate_verification_plan(bad_prof, acc_payload, qualified_profiles=profiles, expected_parent_digest=digest)
        self.assertEqual(ctx.exception.code, "unsupported_required_profile")

        # 3. Missing mandatory coverage (only optional check) rejected
        opt_only = _invoice_verification_payload(digest)
        opt_only["checks"][0]["proof_tier"] = "optional"
        with self.assertRaises(QAError) as ctx:
            validate_verification_plan(opt_only, acc_payload, qualified_profiles=profiles, expected_parent_digest=digest)
        self.assertEqual(ctx.exception.code, "missing_criterion_coverage")

        # 4. Cross-PRD substitution rejected
        swap = _invoice_verification_payload(digest)
        swap["story_id"] = "other-prd-999"
        with self.assertRaises(QAError) as ctx:
            validate_verification_plan(swap, acc_payload, qualified_profiles=profiles, expected_parent_digest=digest)
        self.assertEqual(ctx.exception.code, "cross_plan_swap")

        # 5. Shell command injection rejected
        shell = _invoice_verification_payload(digest)
        shell["checks"][0]["independent_observable"] = "$(rm -rf /tmp/foo)"
        with self.assertRaises(QAError) as ctx:
            validate_verification_plan(shell, acc_payload, qualified_profiles=profiles, expected_parent_digest=digest)
        self.assertEqual(ctx.exception.code, "forbidden_executable_command")

        # 6. pstack.tdd refused for QA role
        with self.assertRaises(QAError) as ctx:
            run_verification_stage(
                request_id="req-bad-method",
                operation_id="op-bad",
                attempt_id="att-bad",
                subject=_subject(),
                acceptance_output=acc,
                qualified_profiles=list(profiles),
                route=_route(),
                requested_methods=[
                    {"method_id": "pstack.tdd", "version": "0.15.49", "pin_sha256": "1" * 64, "role": "qa", "passive_only": True}
                ],
                mode="mock",
            )
        self.assertEqual(ctx.exception.code, "method_blocked_for_role")


if __name__ == "__main__":
    unittest.main()
