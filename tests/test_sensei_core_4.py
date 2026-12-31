"""Synthetic route compatibility through the native QA planner and ledger."""

from contextlib import contextmanager
from http.client import HTTPResponse
from io import BytesIO
import json
import os
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch
from urllib.error import HTTPError

from qasensei_v2.common import QAError, canon, normalized_sha, sha256_bytes
from qasensei_v2.outbound_privacy import PrivacyRefusal
from qasensei_v2.planner import native_process, transport
from qasensei_v2.planner.attempts import latest_attempt
from qasensei_v2.planner.route_boundary import route_boundary
from qasensei_v2.planner.routing import resolve_stage_route
from qasensei_v2.planner.usage_receipts import reconcile_usage, usage_record
from test_planner_attempt_recovery import _run
from test_planner_stage_manifests_profiles import _fake_transport, _planner_config
from test_sensei_core_3 import binding as privacy_binding, http_sink, ollama, verify_clean

GRANT = normalized_sha("synthetic QA route grant")


def agree(request):
    return {"schema": "sensei.qa.route-compatibility/1", "status": "verified",
            "request_sha256": normalized_sha(request), "grant_sha256": GRANT}


def plan_response():
    make = _fake_transport([])

    def response(request):
        data = json.loads(request.data)
        content, model, _ = make({"model": data["model"]}, data["messages"])
        return {**ollama(content), "model": model}

    return response


@contextmanager
def workspace():
    with TemporaryDirectory() as td:
        yield Path(td)


def receipts(root):
    return [json.loads(path.read_bytes()) for path in sorted(root.glob("stages/*/attempts/*.json"))]


def http_response(wire):
    reply = HTTPResponse(SimpleNamespace(makefile=lambda *_: BytesIO(wire)))
    reply.begin()
    return reply


def http_reply(body, *, declared_size=None):
    size = len(body) if declared_size is None else declared_size
    return http_response(f"HTTP/1.1 200 OK\r\nContent-Length: {size}\r\n\r\n".encode() + body)


class RouteBoundaryTests(unittest.TestCase):
    def test_equivalent_api_and_replay_do_not_repeat_usage(self):
        with workspace() as root, http_sink(plan_response()) as sent:
            ordinary = _run(root / "ordinary", None)
            ordinary_bytes = [body for _, _, body in sent]
            sent.clear()
            with route_boundary(agree, grant_sha256=GRANT), privacy_binding():
                opt = _run(root / "opt", None)
                self.assertEqual(sent[0][2], ordinary_bytes[0])
                def projection(body):
                    user = json.loads(json.loads(body)["messages"][1]["content"])
                    projected = user["input"]
                    projected.pop("parent_artifact_digest", None)
                    projected.pop("verification_artifact_digest", None)
                    return user["payload_schema"], projected
                self.assertEqual([projection(body) for _, _, body in sent],
                                 [projection(body) for body in ordinary_bytes])
                self.assertEqual(opt["manifest"]["status"], ordinary["manifest"]["status"])
                recorded = [row for row in receipts(root / "opt") if "usage_record" in row]
                self.assertEqual(len(recorded), len(sent))
                first = [row["usage_record"] for row in recorded]
                self.assertEqual(reconcile_usage(first + first), reconcile_usage(first))
                self.assertIsNone(reconcile_usage(first)["estimated_cost_usd"])
                for row in recorded:
                    self.assertEqual(row["dispatch"]["grant_sha256"], GRANT)
                    self.assertEqual(row["dispatch"]["route_sha256"],
                                     row["artifact"]["route"]["execution"]["profile_sha256"])
                replay = _run(root / "opt", None, resume=True)
                self.assertEqual(replay["manifest"]["total_model_calls"], 0)
                self.assertEqual([row for row in receipts(root / "opt") if "usage_record" in row], recorded)
            with privacy_binding(), self.assertRaisesRegex(QAError, "live route changed"):
                _run(root / "opt", None, resume=True)
            self.assertEqual(len(sent), len(ordinary_bytes))

    def test_completed_attempt_rejects_a_different_route_pin(self):
        with workspace() as root, http_sink(plan_response()) as sent, route_boundary(agree, grant_sha256=GRANT):
            output = _run(root / "route-pin", None)
            self.assertEqual(output["manifest"]["status"], "completed")
            attempt_path, complete = latest_attempt(root / "route-pin", "acceptance")
            self.assertEqual(complete["status"], "completed")
            self.assertEqual(complete["dispatch"]["route_sha256"],
                             complete["artifact"]["route"]["execution"]["profile_sha256"])
            complete["dispatch"]["route_sha256"] = normalized_sha("different route")
            complete.pop("record_sha256")
            attempt_path.write_bytes(canon({**complete, "record_sha256": normalized_sha(complete)}))
            baseline_sends = len(sent)
            with self.assertRaises(QAError) as refused:
                _run(root / "route-pin", None, resume=True)
            self.assertEqual(refused.exception.code, "planner_reconciliation_required")
            self.assertEqual(refused.exception.details["reason"], "invalid_attempt_record")
            self.assertEqual(len(sent), baseline_sends)

    def test_completed_attempt_rejects_a_stale_record_checksum(self):
        with workspace() as root, http_sink(plan_response()), route_boundary(agree, grant_sha256=GRANT):
            run = root / "record-checksum"
            output = _run(run, None)
            self.assertEqual(output["manifest"]["status"], "completed")
            attempt_path, complete = latest_attempt(run, "acceptance")
            self.assertEqual(complete["status"], "completed")
            # Keep the valid route pin and original checksum. The changed attempt
            # identifier still has a valid type and shape.
            changed = {**complete, "attempt_id": complete["attempt_id"] + "-changed"}
            attempt_path.write_bytes(canon(changed))
            with self.assertRaises(QAError) as refused:
                latest_attempt(run, "acceptance")
            self.assertEqual(refused.exception.code, "planner_reconciliation_required")
            self.assertEqual(refused.exception.details["reason"], "invalid_attempt_record")

    def test_compatibility_only_resolution_skips_native_credential_lookup(self):
        config = {"schema": _planner_config()["schema"],
                  "default_route": {"provider": "openai", "model": "gpt-5"}}
        events = []
        secret = "synthetic-auth-value"

        def resolver(request):
            events.append("compatibility")
            self.assertNotIn("credential_env", request)
            self.assertNotIn("credential_present", request)
            self.assertNotIn(secret, json.dumps(request))
            return agree(request)

        class ObservedEnv(dict):
            def get(self, key, *args):
                if key == "OPENAI_API_KEY":
                    events.append("credential")
                return super().get(key, *args)

        with route_boundary(resolver, grant_sha256=GRANT):
            credentials = ObservedEnv(OPENAI_API_KEY=secret)
            provisional = resolve_stage_route(config, "acceptance", env=credentials, require_credentials=False)
            self.assertIsNone(provisional["credential_present"])
            self.assertEqual(events, ["compatibility"])
            events.clear()
            admitted = resolve_stage_route(config, "acceptance", env=credentials)
            self.assertIs(admitted["credential_present"], True)
            self.assertEqual(events, ["compatibility", "credential"])
            events.clear()
            with self.assertRaises(QAError) as refused:
                resolve_stage_route(config, "acceptance", env=ObservedEnv())
            self.assertEqual(refused.exception.code, "missing_credentials")
            self.assertEqual(events, ["compatibility", "credential"])
        standalone = resolve_stage_route(config, "acceptance", env=credentials, require_credentials=False)
        self.assertIs(standalone["credential_present"], True)

    def test_route_refusal_zero_budget_and_changed_endpoint_are_pre_effect(self):
        config = _planner_config()
        deny = lambda _: {"status": "incompatible"}

        class NoCredentials(dict):
            def get(self, name, *args):
                if name == "OPENAI_API_KEY":
                    raise AssertionError("credential lookup before compatibility")
                return super().get(name, *args)

        with route_boundary(deny, grant_sha256=GRANT), self.assertRaisesRegex(QAError, "compatibility"):
            resolve_stage_route({"schema": config["schema"],
                                 "default_route": {"provider": "openai", "model": "gpt-5"}},
                                "acceptance", env=NoCredentials())
        with workspace() as root, http_sink(plan_response()) as sent:
            limited = {"schema": config["schema"], "default_route": {
                "provider": "local-ollama", "model": "synthetic", "max_total_calls": 0}}
            with route_boundary(agree, grant_sha256=GRANT), self.assertRaises(QAError) as budget:
                _run(root / "zero", None, planner_config=limited)
            self.assertEqual(budget.exception.code, "insufficient_call_budget")
            self.assertFalse((root / "zero").exists())

            def original_only(request):
                return agree(request) if request["origin"] == "http://127.0.0.1:11434" else deny(request)

            drift = {"schema": config["schema"], "default_route": {
                "provider": "local-ollama", "model": "synthetic", "base_url": "http://127.0.0.1:12435"}}
            with route_boundary(original_only, grant_sha256=GRANT), self.assertRaises(QAError):
                _run(root / "drift", None, planner_config=drift)
            self.assertFalse((root / "drift").exists())
            self.assertEqual(sent, [])

    def test_unknown_send_and_unusable_response_hold_the_original_attempt(self):
        with workspace() as root, route_boundary(agree, grant_sha256=GRANT):
            with patch.object(transport.urllib.request, "build_opener") as opener:
                opener.return_value.open.side_effect = TimeoutError()
                with self.assertRaises(QAError) as lost:
                    _run(root / "lost", None)
                self.assertEqual(lost.exception.details["reason"], "selected_dispatch_unsettled")
                self.assertEqual(opener.return_value.open.call_count, 1)
                intent, = receipts(root / "lost")
                self.assertEqual(intent["status"], "dispatch_intent")
                self.assertIn("request_sha256", intent["dispatch"])
                with self.assertRaises(QAError) as replay:
                    _run(root / "lost", None, resume=True)
                self.assertEqual(replay.exception.code, "planner_reconciliation_required")
                self.assertEqual(opener.return_value.open.call_count, 1)
                self.assertEqual(receipts(root / "lost"), [intent])

            run = root / "unusable"
            with http_sink(lambda _: ollama("invalid-json")) as attempts:
                result = _run(run, None)
                self.assertEqual(result["manifest"]["status"], "hold")
                self.assertEqual(len(attempts), 1)
                unusable, = receipts(run)
                self.assertEqual(unusable["usage_record"]["outcome"], "acknowledged")
                replay = _run(run, None, resume=True)
                self.assertEqual(replay["manifest"]["status"], "hold")
                self.assertEqual(replay["manifest"]["total_model_calls"], 0)
                self.assertEqual(receipts(run), [unusable])
                self.assertEqual(len(attempts), 1)

    def test_complete_http_response_with_unusable_envelope_retains_acknowledgment(self):
        cases = (
            ("invalid-json", b'{"response":', "invalid_json"),
            ("invalid-shape", canon({"unexpected": "synthetic-unused-wire"}), "invalid_provider_response"),
        )
        with workspace() as root, route_boundary(agree, grant_sha256=GRANT):
            for label, raw, code in cases:
                with self.subTest(label=label), patch.object(transport.urllib.request, "build_opener") as opener:
                    opened = opener.return_value.open
                    opened.side_effect = lambda *_args, **_kwargs: http_reply(raw)
                    run = root / label
                    result = _run(run, None)
                    self.assertEqual(result["manifest"]["status"], "hold")
                    self.assertEqual(result["manifest"]["total_model_calls"], 1)
                    record, = receipts(run)
                    self.assertEqual(record["status"], "completed")
                    self.assertEqual(record["artifact"]["route"]["execution"]["finish_reasons"], [code])
                    self.assertIsNone(record["artifact"]["payload"])
                    usage = record["usage_record"]
                    self.assertEqual((usage["outcome"], usage["unit_basis"], usage["units"]),
                                     ("acknowledged", "unavailable", {}))
                    totals = reconcile_usage([usage, usage])
                    self.assertEqual((totals["confirmed"], totals["unsettled"]), (1, 0))
                    self.assertIsNone(totals["estimated_cost_usd"])
                    with self.assertRaises(QAError) as replay:
                        _run(run, None, resume=True)
                    self.assertEqual(replay.exception.code, "incomplete_stage_requires_review")
                    self.assertEqual(receipts(run), [record])
                    opened.assert_called_once()

    def test_withheld_envelope_retains_http_acknowledgment_without_usage(self):
        def refuse_envelope(packet, **policy):
            if packet["surface"] == "provider-envelope":
                raise ValueError("synthetic-restricted-envelope")
            verify_clean(packet, **policy)

        with (workspace() as root, route_boundary(agree, grant_sha256=GRANT),
              privacy_binding(verify=refuse_envelope), http_sink(lambda _: ollama("synthetic-restricted-envelope"))
              as sent):
            result = _run(root / "withheld", None)
            record, = receipts(root / "withheld")
        self.assertEqual(result["manifest"]["status"], "hold")
        self.assertEqual(len(sent), 1)
        self.assertEqual(result["manifest"]["total_model_calls"], 1)
        self.assertEqual(record["artifact"]["hold_reasons"], ["outbound_privacy_refused: provider response withheld"])
        self.assertEqual(record["usage_record"]["outcome"], "acknowledged")
        self.assertEqual(record["usage_record"]["units"], {})
        self.assertIsNone(record["artifact"]["payload"])
        self.assertNotIn("synthetic-restricted-envelope", json.dumps(record))

    def test_truncated_http_response_keeps_original_intent_unsettled(self):
        body = canon(ollama("invalid-json"))
        replies = {
            "content-length": lambda: http_reply(body, declared_size=len(body) + 5),
            "chunked": lambda: http_response(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\n{}"),
        }
        with workspace() as root, route_boundary(agree, grant_sha256=GRANT):
            for label, reply in replies.items():
                with self.subTest(label=label), patch.object(transport.urllib.request, "build_opener") as opener:
                    opened = opener.return_value.open
                    opened.side_effect = lambda *_args, **_kwargs: reply()
                    run = root / label
                    with self.assertRaises(QAError) as held:
                        _run(run, None)
                    self.assertEqual(held.exception.details["reason"], "selected_dispatch_unsettled")
                    intent, = receipts(run)
                    self.assertEqual(intent["status"], "dispatch_intent")
                    self.assertNotIn("usage_record", intent)
                    with self.assertRaises(QAError) as replay:
                        _run(run, None, resume=True)
                    self.assertEqual(replay.exception.code, "planner_reconciliation_required")
                    self.assertEqual(receipts(run), [intent])
                    opened.assert_called_once()

    def test_http_auth_rejection_consumes_one_attempt_with_unknown_cost(self):
        with workspace() as root, route_boundary(agree, grant_sha256=GRANT):
            for status in (401, 403):
                with self.subTest(status=status):
                    run = root / str(status)
                    errors = []

                    def reject(request):
                        error = HTTPError(request.full_url, status, "synthetic-private-body", None, None)
                        errors.append(error)
                        raise error

                    with http_sink(reject) as sent:
                        output = _run(run, None)
                    self.assertEqual(output["manifest"]["status"], "hold")
                    self.assertEqual(output["manifest"]["total_model_calls"], 1)
                    self.assertEqual(len(sent), 1)
                    self.assertTrue(errors[0].closed)
                    record, = receipts(run)
                    row = record["usage_record"]
                    self.assertEqual(record["status"], "completed")
                    self.assertEqual(row["outcome"], "rejected")
                    self.assertEqual(row["units"], {})
                    self.assertIn(f"HTTP {status}", record["artifact"]["hold_reasons"][0])
                    self.assertNotIn("synthetic-private-body", json.dumps(record))
                    result = reconcile_usage([row, row])
                    self.assertEqual((result["confirmed"], result["unsettled"]), (0, 1))
                    self.assertIsNone(result["estimated_cost_usd"])
                    with http_sink(plan_response()) as repeated, self.assertRaises(QAError) as retry:
                        _run(run, None, resume=True)
                    self.assertEqual(retry.exception.code, "incomplete_stage_requires_review")
                    self.assertEqual(repeated, [])

    def test_duplicate_dispatch_hook_cannot_consume_the_grant_twice(self):
        sends = []

        def duplicate(*args, before_send, **kwargs):
            before_send()
            sends.append("first")
            before_send()
            sends.append("duplicate")

        with workspace() as root, route_boundary(agree, grant_sha256=GRANT):
            with patch.object(transport, "_http_post_json", side_effect=duplicate):
                with self.assertRaises(QAError) as held:
                    _run(root / "duplicated", None)
            self.assertEqual(held.exception.code, "planner_reconciliation_required")
            self.assertEqual(sends, ["first"])
            intent, = receipts(root / "duplicated")
            self.assertEqual(intent["status"], "dispatch_intent")

    @unittest.skipUnless(os.name == "posix", "native CLI fixture requires POSIX")
    def test_native_cli_parity_and_failed_process_start(self):
        with workspace() as root, patch.dict(os.environ, {"GEMINI_CLI_API_KEY": "fixture-only"}):
            binary = root / "gemini"
            wire = {"response": "{}", "session_id": "local-fixture", "modelVersion": "fixture",
                    "stats": {"models": {"fixture": {"api": {"totalRequests": 1, "totalErrors": 0},
                                                     "tokens": {"prompt": 2, "candidates": 1, "total": 3}}},
                              "tools": {"totalCalls": 0}}}
            binary.write_text(f"#!{sys.executable}\nimport sys\n"
                              "if '--version' in sys.argv:\n    print('1.2.3')\n"
                              "else:\n    from pathlib import Path\n"
                              "    Path(__file__).with_name('captured-stdin').write_bytes(sys.stdin.buffer.read())\n"
                              f"    print({json.dumps(wire)!r})\n")
            binary.chmod(0o700)
            cfg = {"schema": _planner_config()["schema"], "default_route": {
                "provider": "gemini-cli", "model": "fixture", "max_retries": 0,
                "provider_options": {"gemini-cli": {"executable": str(binary), "version": "1.2.3"}}}}
            plain = _run(root / "plain", None, planner_config=cfg)
            captured = binary.with_name("captured-stdin")
            ordinary_stdin = captured.read_bytes()
            with route_boundary(agree, grant_sha256=GRANT):
                opted = _run(root / "selected", None, planner_config=cfg)
                self.assertEqual(opted["manifest"]["status"], plain["manifest"]["status"])
                self.assertEqual(opted["manifest"]["total_model_calls"], 1)
                first, = receipts(root / "selected")
                self.assertEqual(first["usage_record"]["outcome"], "acknowledged")
                self.assertEqual(captured.read_bytes(), ordinary_stdin)
                self.assertEqual(first["dispatch"]["request_sha256"], sha256_bytes(ordinary_stdin))
                with privacy_binding(), patch.object(native_process.subprocess, "Popen") as process:
                    with self.assertRaises(PrivacyRefusal):
                        _run(root / "privacy", None, planner_config=cfg)
                    process.assert_not_called()
                self.assertEqual(receipts(root / "privacy"), [])

                launch = native_process.subprocess.Popen

                def fail_turn(argv, **kwargs):
                    if "--prompt" in argv:
                        raise FileNotFoundError()
                    return launch(argv, **kwargs)

                with patch.object(native_process.subprocess, "Popen", side_effect=fail_turn):
                    failed = _run(root / "failed", None, planner_config=cfg)
                self.assertEqual(failed["manifest"]["total_model_calls"], 0)
                original, = receipts(root / "failed")
                self.assertEqual(original["usage_record"]["outcome"], "not_sent")

    def test_unavailable_usage_preserves_known_units_and_leaves_cost_unknown(self):
        def record(label, usage):
            return usage_record(subject={}, operation="fixture", stage="acceptance", attempt=label,
                                request=label, route={"provider": "fixture", "model": "demo"},
                                usage=usage, outcome="acknowledged")

        measured = record("measured", {
            "input_tokens": 12, "output_tokens": 3, "cached_input_tokens": 0, "reasoning_tokens": 0,
        })
        estimated = record("estimated", {
            "input_tokens": 4, "output_tokens": 1, "cached_input_tokens": 0,
            "reasoning_tokens": 0, "unit_basis": "estimated",
        })
        unavailable = record("unavailable", {})
        self.assertEqual(unavailable["unit_basis"], "unavailable")
        rates = {("fixture", measured["model"]): {
            "version": "fixture-v1", "input": "0", "output": "0",
            "cached_input": "0", "reasoning": "0",
        }}
        for missing in (unavailable, {**unavailable, "units": {"input": 99}}):
            with self.subTest(unavailable_units=missing["units"]):
                result = reconcile_usage([measured, estimated, missing, missing], rates=rates)
                self.assertEqual((result["confirmed"], result["unsettled"]), (3, 0))
                self.assertEqual(result["measured_units"], measured["units"])
                self.assertEqual(result["estimated_units"], estimated["units"])
                self.assertIsNone(result["estimated_cost_usd"])
                self.assertEqual(result["rate_versions"], ["fixture-v1"])

    def test_decimal_overlap_and_distinct_paid_attempt(self):
        def record(request, attempt):
            return usage_record(subject={"source_id": "synthetic"}, operation="op", stage="verification",
                                attempt=attempt, request=request, outcome="acknowledged",
                                route={"provider": "fixture", "model": "demo"},
                                usage={"input_tokens": 100, "cached_input_tokens": 20, "cached_in_input": True,
                                       "output_tokens": 50, "reasoning_tokens": 10, "reasoning_in_output": True})

        first = record("request-1", "attempt-1")
        retry = record("request-1", "attempt-2")
        self.assertEqual(first["request"], retry["request"])
        self.assertNotEqual(first["attempt"], retry["attempt"])
        rates = {("fixture", first["model"]): {
            "version": "synthetic-usd-v1", "input": "0.00001", "cached_input": "0.000002",
            "output": "0.00002", "reasoning": "0.00003",
        }}
        totals = reconcile_usage([first, first, retry, retry], rates=rates)
        self.assertEqual(totals, reconcile_usage([first, retry], rates=rates))
        self.assertEqual(totals["confirmed"], 2)
        self.assertEqual(totals["estimated_cost_usd"], "0.003880")
        self.assertEqual(totals["rate_versions"], ["synthetic-usd-v1"])
        with self.assertRaisesRegex(QAError, "conflicting usage for one request attempt"):
            reconcile_usage([first, {**first, "units": {**first["units"], "input": 101}}])

    def test_malformed_openai_usage_omits_subset_token_counts(self):
        details = {
            "prompt_tokens_details": {"cached_tokens": 7},
            "completion_tokens_details": {"reasoning_tokens": 4},
        }
        for bad_usage in (
            details,
            {"prompt_tokens": "10", "completion_tokens": 5, **details},
            {"prompt_tokens": True, "completion_tokens": 5, **details},
            {"prompt_tokens": 10, "completion_tokens": -1, **details},
        ):
            body = {"model": "demo", "choices": [{"message": {"content": "{}"}, "finish_reason": "stop"}],
                    "usage": bad_usage}
            with self.subTest(bad_usage=bad_usage), route_boundary(agree, grant_sha256=GRANT):
                _, _, usage = transport._extract_openai_response(body, "demo")
                self.assertFalse(usage["known"])
                for key in ("cached_input_tokens", "cached_in_input", "reasoning_tokens", "reasoning_in_output"):
                    self.assertNotIn(key, usage)
                record = usage_record(subject={}, operation="op", stage="acceptance", attempt="a1",
                                      request="r1", route={"provider": "fixture", "model": "demo"},
                                      usage=usage, outcome="acknowledged")
                self.assertEqual((record["unit_basis"], record["units"]), ("unavailable", {}))

        valid_body = {"model": "demo", "choices": [{"message": {"content": "{}"}, "finish_reason": "stop"}],
                      "usage": {"prompt_tokens": 10, "completion_tokens": 5, **details}}
        with route_boundary(agree, grant_sha256=GRANT):
            _, _, usage = transport._extract_openai_response(valid_body, "demo")
        self.assertTrue(usage["known"])
        self.assertEqual(usage["cached_input_tokens"], 7)
        self.assertIs(usage["cached_in_input"], True)
        self.assertEqual(usage["reasoning_tokens"], 4)
        self.assertIs(usage["reasoning_in_output"], True)

    def test_overlap_booleans_alone_stay_unavailable(self):
        record = usage_record(
            subject={}, operation="fixture", stage="acceptance", attempt="bool-only",
            request="bool-only", route={"provider": "fixture", "model": "demo"},
            usage={"cached_in_input": True, "reasoning_in_output": False},
            outcome="acknowledged",
        )
        self.assertEqual(record["unit_basis"], "unavailable")
        self.assertEqual(record["units"], {"cached_in_input": True, "reasoning_in_output": False})
        result = reconcile_usage([record])
        self.assertEqual(result["measured_units"],
                         {"input": 0, "cached_input": 0, "output": 0, "reasoning": 0})
        self.assertIsNone(result["estimated_cost_usd"])
