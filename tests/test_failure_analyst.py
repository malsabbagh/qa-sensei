"""Tests for read-only advisory Failure Analyst (`FailureExplanation/v1`, #61)."""
import copy
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from jsonschema import Draft202012Validator

from qasensei_v2.common import QAError, canon
from qasensei_v2.contracts import standalone_v2, validate_v2
from qasensei_v2.planner import resolve_stage_route
from qasensei_v2.planner.failure_analyst import (
    FAILURE_EXPLANATION_SCHEMA,
    run_failure_analyst,
)
from qasensei_v2.planner.routing import PLANNER_CONFIG_SCHEMA


def _subject():
    return {
        "repo": "malsabbagh/ledger",
        "base": "1" * 40,
        "head": None,
        "source_id": "ledger-1",
        "content_sha256": "e" * 64,
    }


def _route():
    return resolve_stage_route(
        {
            "schema": PLANNER_CONFIG_SCHEMA,
            "default_route": {"provider": "local-ollama", "model": "gemma4:latest", "max_repair_attempts": 0},
        },
        "failure-analysis",
        env={},
    )


def _failed_export():
    return {
        "schema": "sensei.qa.export/2.0",
        "verdict": "failed",
        "cleanup_status": "clean",
        "export_sha256": "f" * 64,
        "criteria": [{"criterion_id": "C-total", "result": "failed", "check_ids": ["CHK-1"]}],
        "checks": [{
            "id": "CHK-1",
            "status": "failed",
            "reason": "expected_mismatch",
            "criterion_ids": ["C-total"],
            "expected": {"total_cents": 725},
            "observed": {"total_cents": 325},
        }],
        "refs": [],
    }


class FailureAnalystTests(unittest.TestCase):
    def test_projection_preserves_long_keys_tail_and_nested_observations(self):
        from qasensei_v2.planner.failure_analyst import extract_failure_projection
        export = _failed_export()
        common = "key" * 50
        observed = {common + "x": "value" * 201, common + "y": [{"a": {"b": {"c": list(range(24))}}}]}
        observed.update({str(i): i for i in range(25)})
        export["checks"][0]["observed"] = observed
        projection, _ = extract_failure_projection(export)
        self.assertEqual(projection["failed_checks"][0]["observed"], observed)

    def test_partitioned_failures_keep_the_full_snapshot_and_report_incomplete_coverage(self):
        export = _failed_export()
        export["checks"] = [{**export["checks"][0], "id": f"CHK-{i}", "observed": {"note": "note " * 880}}
                            for i in range(2)]
        original = copy.deepcopy(export)
        route = resolve_stage_route(None, "failure-analysis", env={}, invocation={
            "provider": "local-ollama", "model": "fixture", "max_input_bytes": 8200, "max_calls": 2})
        seen = []

        def send(admitted, messages):
            projected = json.loads(messages[1]["content"])["input"]
            check = projected["failed_checks"][0]
            seen.append(check)
            name = check["check_id"]
            payload = {
                "schema": FAILURE_EXPLANATION_SCHEMA, "native_verdict": "failed",
                "advisory_only": True, "verdict_mutated": False, "category": "missing_proof",
                "observed_failure": name, "evidence_refs": [f"check:{name}"],
                "hypotheses": [{"label": name, "explanation": "observed discrepancy"}],
                "uncertainty": "unknown", "next_action": "Check records", "owner": "qa",
            }
            return json.dumps(payload), admitted["model"], {"known": False, "finish_reason": "stop"}

        def run(sender):
            return run_failure_analyst(request_id="req", operation_id="op", attempt_id="att", subject=_subject(),
                                       export_obj=export, route=route, transport_fn=sender, mode="mock")

        complete = run(send)
        self.assertEqual(complete["status"], "completed", complete["hold_reasons"])
        self.assertEqual([check["observed"] for check in seen], [c["observed"] for c in original["checks"]])
        self.assertEqual(complete["payload"]["evidence_refs"], ["check:CHK-0", "check:CHK-1"])
        self.assertEqual(complete["route"]["calls"], 2)

        def truncated(admitted, messages):
            text, model, usage = send(admitted, messages)
            if len(seen) == 2:
                usage["finish_reason"] = "length"
            return text, model, usage

        seen.clear()
        held = run(truncated)
        self.assertEqual(held["status"], "hold")
        self.assertIsNone(held["payload"])
        execution = held["route"]["execution"]
        self.assertEqual(execution["batch_digests"], complete["route"]["execution"]["batch_digests"])
        self.assertEqual(len(execution["result_digests"]), 1)
        self.assertEqual(execution["next_batch"], 2)
        self.assertEqual(execution["finish_reasons"], ["stop", "length"])
        self.assertEqual(export, original)

    def test_valid_explanation_and_byte_identical_native_export(self):
        exp = _failed_export()
        before_bytes = canon(exp)

        valid_payload = {
            "schema": FAILURE_EXPLANATION_SCHEMA,
            "native_verdict": "failed",
            "advisory_only": True,
            "verdict_mutated": False,
            "category": "product_mismatch",
            "observed_failure": "CHK-1 observed total_cents=325 instead of expected 725.",
            "evidence_refs": ["check:CHK-1", "criterion:C-total"],
            "hypotheses": [{"label": "quantity_omitted", "explanation": "Sum likely ignored item quantity."}],
            "uncertainty": "Black-box probe cannot inspect internal AST.",
            "next_action": "Inspect invoice total calculation.",
            "owner": "code-owner",
        }
        out = run_failure_analyst(
            request_id="req-f1", operation_id="op-f1", attempt_id="att-f1",
            subject=_subject(), export_obj=exp, route=_route(),
            transport_fn=lambda r, m: (
                json.dumps(valid_payload), "gemma4:latest",
                {"input_tokens": 15, "output_tokens": 15, "total_tokens": 30, "cost_usd": None, "known": True},
            ),
            mode="mock",
        )
        self.assertEqual(out["status"], "completed")
        self.assertTrue(out["advisory_only"])
        self.assertFalse(out["verdict_mutated"])
        self.assertEqual(out["native_verdict"], "failed")
        self.assertEqual(canon(exp), before_bytes)
        validate_v2("stage-output", out)
        cli = ([os.environ["QA_SENSEI_CLI"]] if "QA_SENSEI_CLI" in os.environ
               else [sys.executable, str(Path(__file__).resolve().parents[1] / "qasensei.py")])
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "failure.json"
            path.write_bytes(canon(out))
            replay = subprocess.run([*cli, "planner-replay", "--artifact", str(path)],
                                    cwd=directory, capture_output=True, text=True, timeout=20)
            self.assertEqual(replay.returncode, 0, replay.stdout + replay.stderr)
            self.assertEqual(json.loads(replay.stdout)["artifact"], out)
        validate_v2("failure-explanation", out["payload"])
        Draft202012Validator(standalone_v2("failure-explanation")).validate(out["payload"])

    def test_injected_pass_unresolvable_ref_and_outage_cannot_mutate_verdict(self):
        exp = _failed_export()
        before_bytes = canon(exp)

        # Injected passing verdict holds
        injected = {
            "schema": FAILURE_EXPLANATION_SCHEMA,
            "native_verdict": "passed",
            "advisory_only": True,
            "verdict_mutated": False,
            "category": "product_mismatch",
            "observed_failure": "Claimed pass.",
            "evidence_refs": ["check:CHK-1"],
            "hypotheses": [{"label": "override", "explanation": "Try to pass."}],
            "uncertainty": "None.",
            "next_action": "Ship.",
            "owner": "nobody",
        }
        res_inj = run_failure_analyst(
            request_id="req-f2", operation_id="op-f2", attempt_id="att-f2",
            subject=_subject(), export_obj=exp, route=_route(),
            transport_fn=lambda r, m: (json.dumps(injected), "gemma4:latest", {"input_tokens": 1, "output_tokens": 1, "total_tokens": 2, "cost_usd": None, "known": True}),
            mode="mock",
        )
        self.assertEqual(res_inj["status"], "hold")
        self.assertEqual(res_inj["native_verdict"], "failed")
        self.assertEqual(canon(exp), before_bytes)

        # Unresolvable evidence reference holds
        bad_ref = copy.deepcopy(injected)
        bad_ref["native_verdict"] = "failed"
        bad_ref["evidence_refs"] = ["check:DOES-NOT-EXIST"]
        res_ref = run_failure_analyst(
            request_id="req-f3", operation_id="op-f3", attempt_id="att-f3",
            subject=_subject(), export_obj=exp, route=_route(),
            transport_fn=lambda r, m: (json.dumps(bad_ref), "gemma4:latest", {"input_tokens": 1, "output_tokens": 1, "total_tokens": 2, "cost_usd": None, "known": True}),
            mode="mock",
        )
        self.assertEqual(res_ref["status"], "hold")
        self.assertEqual(canon(exp), before_bytes)

        # Model outage holds without altering native verdict
        def outage(r, m):
            raise QAError("endpoint down", code="unavailable_route")

        res_out = run_failure_analyst(
            request_id="req-f4", operation_id="op-f4", attempt_id="att-f4",
            subject=_subject(), export_obj=exp, route=_route(),
            transport_fn=outage, mode="mock",
        )
        self.assertEqual(res_out["status"], "hold")
        self.assertEqual(res_out["native_verdict"], "failed")
        self.assertEqual(res_out["route"]["calls"], 1)
        self.assertFalse(res_out["route"]["usage"]["known"])
        self.assertEqual(res_out["route"]["execution"]["finish_reasons"], ["unavailable_route"])
        validate_v2("stage-output", res_out)
        self.assertEqual(canon(exp), before_bytes)


if __name__ == "__main__":
    unittest.main()
