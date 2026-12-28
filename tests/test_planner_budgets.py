"""Budget, stop reason and replay regressions. Never contact a provider."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from jsonschema import Draft202012Validator

from qasensei_v2.common import CAP, QAError, canon, normalized_sha
from qasensei_v2.contracts import InvalidV2, standalone_v2, validate_v2
from qasensei_v2.planner.routing import PLANNER_CONFIG_SCHEMA, resolve_stage_route, validate_planner_config
from qasensei_v2.planner.transport import (
    _extract_ollama_response, _extract_openai_response, call_stage_model, replay_stage_artifact,
)


def _config(**controls):
    return {
        "schema": PLANNER_CONFIG_SCHEMA,
        "default_route": {"provider": "local-ollama", "model": "fixture", **controls},
        "stage_overrides": {"verification": {"provider": "local-ollama", "model": "other"}},
    }


def _run(transport, *, route=None, **kwargs):
    return call_stage_model(
        stage="verification", request_id="request", operation_id="operation", attempt_id="attempt",
        subject={"repo": "fixture/example", "base": "1" * 40, "head": None,
                 "source_id": "story", "content_sha256": normalized_sha("story")},
        route=route or resolve_stage_route(_config(), "verification", env={}),
        system_prompt="Return JSON.", projected_input={"story": "S"},
        payload_schema="sensei.qa.test/1.0", prompt_version="test/1.0",
        validator=lambda value: value, transport_fn=transport, mode="mock", **kwargs,
    )


def _answer(text='{"findings":[]}', **fields):
    return _extract_openai_response({
        "model": "fixture", "choices": [{"message": {"content": text}, **fields}],
        "usage": {"prompt_tokens": 7, "completion_tokens": 4},
    }, "fixture")


class OperationalRouteTests(unittest.TestCase):
    def test_pair_only_overrides_preserve_explicit_controls_after_normalization(self):
        cfg = validate_planner_config(_config(max_tokens=517, timeout_seconds=200, max_repair_attempts=0))
        for opts in ({}, {"invocation": {"provider": "local-ollama", "model": "third"}},
                     {"shared_config": {"schema": 1, "llm": {"default": {"model": "third"}}}},
                     {"native_stage": {"provider": "local-ollama", "model": "third"}}):
            with self.subTest(opts=opts):
                route = resolve_stage_route(cfg, "verification", env={}, **opts)
                self.assertEqual([route[k] for k in ("max_tokens", "timeout_seconds", "max_repair_attempts")],
                                 [517, 200, 0])
                self.assertEqual(route["budget"]["sources"]["max_output_tokens"], "native.tool")
                self.assertEqual(route["budget"]["effective"]["max_calls"], 1)

    def test_precedence_is_per_field_and_tracks_explicit_defaults(self):
        native = _config(max_tokens=517, max_repair_attempts=0, timeout_seconds=200)
        shared = {"schema": 1, "llm": {"default": {"max_output_tokens": 900},
                  "tools": {"qa": {"default": {"max_output_tokens": 901},
                    "stages": {"verification": {"max_output_tokens": 902, "timeout_seconds": 60}}}}}}
        env = {"SENSEI_MAX_OUTPUT_TOKENS": "903", "SENSEI_QA_MAX_OUTPUT_TOKENS": "904",
               "SENSEI_QA_VERIFICATION_MAX_OUTPUT_TOKENS": "905"}
        for count, source in enumerate(("shared.stage", "env.global", "env.tool", "env.stage", "invocation")):
            route = resolve_stage_route(native, "verification", env=dict(list(env.items())[:count]),
                                        shared_config=shared,
                                        invocation={"max_output_tokens": 906} if count == 4 else None)
            self.assertEqual(route["max_tokens"], 902 + count)
            budget = route["budget"]
            self.assertEqual(budget["sources"]["max_output_tokens"], source)
            self.assertEqual(budget["sources"]["timeout_seconds"], "shared.stage")
            self.assertEqual(budget["requested"]["timeout_seconds"], 60)
            self.assertEqual(route["max_repair_attempts"], 0)

    def test_dynamic_stage_budget_and_non_fabricated_ceilings(self):
        env = {"SENSEI_STAGE_ROUTES": json.dumps({"qa": {"advice-lint": {"max_output_tokens": 50000}}}),
               "SENSEI_QA_TIMEOUT_SECONDS": "601", "SENSEI_QA_ADVICE_LINT_MAX_CALLS": "1"}
        route = resolve_stage_route(_config(), "advice-lint", env=env, advisory_ids=("lint",))
        self.assertEqual(route["max_tokens"], 50000)
        self.assertEqual(route["timeout_seconds"], 601)
        self.assertEqual(route["budget"]["effective"]["max_retries"], 0)
        self.assertEqual(route["budget"]["sources"]["max_retries"], "default")
        self.assertIsNone(resolve_stage_route(_config(), "acceptance", env={})["max_tokens"])

    def test_native_control_only_stage_and_shared_scope_are_independent(self):
        cfg = _config(max_output_tokens=40000, max_retries=0, timeout_seconds=401)
        cfg["stage_overrides"]["verification"] = {"max_calls": 1}
        normalized = validate_planner_config(cfg)
        validate_v2("planner-config", normalized)
        Draft202012Validator(standalone_v2("planner-config")).validate(normalized)
        route = resolve_stage_route(normalized, "verification", env={"SENSEI_MODEL": "other"})
        self.assertEqual(route["budget"]["sources"]["max_calls"], "native.stage")
        self.assertEqual(route["max_tokens"], 40000)
        self.assertEqual(route["timeout_seconds"], 401)
        self.assertEqual(route["max_repair_attempts"], 0)
        with self.assertRaises(QAError):
            resolve_stage_route(normalized, "verification", env={"SENSEI_QA_VERIFICATION_MAX_TOTAL_CALLS": "3"})

    def test_native_stage_controls_agree_with_both_structural_validators(self):
        schema = Draft202012Validator(standalone_v2("planner-config"))
        cfg = _config(max_total_calls=4, total_timeout_seconds=200)
        stage = cfg["stage_overrides"]["verification"]
        aliases = {"max_tokens": 517, "max_repair_attempts": 0}
        for route in ({}, stage):
            with self.subTest(route=route):
                cfg["stage_overrides"]["verification"] = {**route, **aliases}
                for value in (cfg, validate_planner_config(cfg)):
                    validate_v2("planner-config", value)
                    schema.validate(value)
            for control in ("max_total_calls", "total_timeout_seconds"):
                with self.subTest(route=route, control=control):
                    cfg["stage_overrides"]["verification"] = {**route, control: 1}
                    with self.assertRaises(QAError):
                        validate_planner_config(cfg)
                    with self.assertRaises(InvalidV2):
                        validate_v2("planner-config", cfg)
                    self.assertFalse(schema.is_valid(cfg))
        cfg["stage_overrides"]["verification"] = {}
        with self.assertRaises(QAError):
            validate_planner_config(cfg)
        with self.assertRaises(InvalidV2):
            validate_v2("planner-config", cfg)
        self.assertFalse(schema.is_valid(cfg))

    def test_invalid_controls_refuse_before_dispatch(self):
        for controls in ({"max_retries": True}, {"max_output_tokens": 0}, {"max_tokens": 5, "max_output_tokens": 7},
                         {"timeout_seconds": 0}, {"max_input_bytes": 100, "planning_headroom_bytes": 100}):
            with self.subTest(controls=controls), self.assertRaises(QAError):
                resolve_stage_route(_config(**controls), "acceptance", env={})
        with self.assertRaises(QAError):
            resolve_stage_route(_config(), "verification", env={"SENSEI_MAX_CALLS": "1.5"})

    def test_installed_cli_explains_budget_without_dispatch(self):
        cli = ([os.environ["QA_SENSEI_CLI"]] if "QA_SENSEI_CLI" in os.environ
               else [sys.executable, str(Path(__file__).resolve().parents[1] / "qasensei.py")])
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / ".sensei.yml"
            path.write_text("schema: 1\nllm:\n  default:\n    provider: local-ollama\n    model: fixture\n"
                            "    timeout_seconds: 200\n    max_retries: 0\n", encoding="utf-8")
            result = subprocess.run([*cli, "planner-validate-config", "--stage", "verification",
                                     "--max-output-tokens", "517", "--sensei-config", str(path)],
                                    cwd=directory, capture_output=True, text=True, timeout=20,
                                    env={k: v for k, v in os.environ.items() if not k.startswith("SENSEI_")})
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            route = json.loads(result.stdout)["resolved_route"]
            self.assertEqual(route["budget"]["effective"]["max_output_tokens"], 517)
            self.assertEqual(route["budget"]["sources"]["timeout_seconds"], "shared.global")
            self.assertEqual(route["budget"]["effective"]["max_retries"], 0)


class CompletionTests(unittest.TestCase):
    def test_incomplete_valid_json_and_empty_results_never_repaired_or_completed(self):
        for answer in (_answer(finish_reason="length"), _answer(finish_reason="content_filter"),
                       _answer(finish_reason=None), _answer("", finish_reason="stop"), _answer(None, finish_reason="length"),
                       _extract_ollama_response({"message": {"content": "{}"}, "done": False}, "fixture"),
                       _extract_ollama_response({"message": {"content": "{}"}, "done_reason": "length"}, "fixture")):
            with self.subTest(answer=answer):
                result = _run(lambda *_: answer)
                self.assertEqual(result["status"], "hold")
                self.assertEqual(result["route"]["calls"], 1)
                self.assertEqual(result["route"]["repair_attempts"], 0)
                self.assertIsNone(result["payload"])
                self.assertIn("incomplete", result["hold_reasons"][0])

    def test_finish_reason_and_budget_bound_to_empty_findings_and_replay(self):
        result = _run(lambda *_: _answer(finish_reason="stop"))
        self.assertEqual(result["payload"]["findings"], [])
        self.assertEqual(result["status"], "completed")
        self.assertEqual(result["route"]["execution"]["finish_reasons"], ["stop"])
        validate_v2("stage-output", result)
        Draft202012Validator(standalone_v2("stage-output")).validate(result)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "receipt.json"
            path.write_bytes(canon(result))
            self.assertEqual(replay_stage_artifact(path)["artifact"], result)
            result["route"]["execution"]["finish_reasons"] = ["length"]
            path.write_bytes(canon(result))
            with self.assertRaises(QAError):
                replay_stage_artifact(path)

    def test_exact_canonical_receipt_boundary_includes_its_newline(self):
        def receive(size):
            return _run(lambda *_: _answer(json.dumps({"text": "x" * size}), finish_reason="stop"))

        payload_size = CAP - len(canon(receive(0)))
        exact = receive(payload_size)
        self.assertEqual(exact["status"], "completed")
        self.assertEqual(len(canon(exact)), CAP)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "receipt.json"
            path.write_bytes(canon(exact))
            self.assertEqual(replay_stage_artifact(path)["artifact_digest"], exact["artifact_digest"])
        over = receive(payload_size + 1)
        self.assertEqual(over["status"], "hold")
        self.assertIn(str(CAP + 1), over["hold_reasons"][0])

    def test_response_byte_limit_is_on_wire_bytes_even_with_small_content(self):
        import io
        from qasensei_v2.planner.transport import _default_transport_call

        response = canon({"model": "fixture", "message": {"content": "{}"}, "padding": "x" * 200})
        for limit, expected in ((len(response), "completed"), (len(response) - 1, "hold")):
            route = resolve_stage_route(_config(max_response_bytes=limit), "verification", env={})
            with patch("qasensei_v2.planner.transport.urllib.request.build_opener") as builder:
                builder.return_value.open.return_value = io.BytesIO(response)
                result = _run(_default_transport_call, route=route)
                self.assertEqual(result["status"], expected)
                self.assertEqual(result["route"]["calls"], 1)
                builder.return_value.open.assert_called_once()

    def test_wire_response_that_cannot_fit_receipt_becomes_replayable_hold(self):
        response = json.dumps({"text": "a" * (CAP - 220)})
        result = _run(lambda *_: _answer(response, finish_reason="stop"))
        self.assertEqual(result["status"], "hold")
        self.assertIn("artifact_too_large", result["hold_reasons"][0])
        self.assertEqual(result["route"]["calls"], 1)
        self.assertLessEqual(len(canon(result)), CAP)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "receipt.json"
            path.write_bytes(canon(result))
            self.assertEqual(replay_stage_artifact(path)["artifact"], result)

    def test_deadline_limits_each_attempt_and_prohibits_late_completion(self):
        route = resolve_stage_route(_config(timeout_seconds=200, deadline_seconds=12, total_timeout_seconds=7),
                                    "verification", env={})
        now = [0]
        observed = []

        def late(admitted, messages):
            observed.append(admitted["timeout_seconds"])
            now[0] = 8
            return _answer(finish_reason="stop")

        with patch("qasensei_v2.planner.transport.time.monotonic", side_effect=lambda: now[0]):
            result = _run(late, route=route)
        self.assertEqual(observed, [7])
        self.assertEqual(result["status"], "hold")
        self.assertIn("deadline_exceeded", result["hold_reasons"][0])

    def test_budget_applies_to_repairs_and_wire_cap_only_when_requested(self):
        from qasensei_v2.planner.transport import _default_transport_call
        for cap in (None, 50000):
            route = resolve_stage_route(_config(max_output_tokens=cap, max_retries=2, max_calls=2,
                                                max_response_bytes=9000), "verification", env={})
            with patch("qasensei_v2.planner.transport._http_post_json",
                       return_value={"message": {"content": "invalid"}, "done": True}) as http:
                output = _run(_default_transport_call, route=route)
            self.assertEqual(output["route"]["calls"], 2)
            self.assertEqual(output["route"]["repair_attempts"], 1)
            self.assertEqual(output["status"], "hold")
            for call in http.call_args_list:
                self.assertEqual(call.kwargs["max_response_bytes"], 9000)
                self.assertEqual(call.args[1]["options"].get("num_predict"), cap)
                self.assertEqual("num_predict" in call.args[1]["options"], cap is not None)

    def test_capacity_is_checked_before_send(self):
        for controls in ({"max_calls": 0}, {"max_input_bytes": 12}, {"max_response_bytes": 1}):
            with self.subTest(controls=controls):
                route = resolve_stage_route(_config(**controls), "verification", env={})
                result = _run(lambda *_: self.fail("unexpected call"), route=route)
                self.assertEqual(result["status"], "hold")
                self.assertEqual(result["route"]["calls"], 0)
