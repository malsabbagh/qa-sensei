"""Opt-in privacy through the production planner, HTTP sink and v2 evidence export."""
from contextlib import contextmanager, nullcontext
from copy import deepcopy
import io
import json
import os
from pathlib import Path
import re
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from qasensei_v2 import evidence
from qasensei_v2.cli import dispatch_v2
from qasensei_v2.common import QAError, canon, sha256_bytes
from qasensei_v2.evidence import export_v2, run_v2_plan, verify_export_v2
from qasensei_v2.oracle import bind_plan, oracle_freeze
from qasensei_v2.outbound_privacy import PrivacyRefusal, current_privacy, outbound_privacy, screen_artifact
from qasensei_v2.planner import attempts, native_cli, transport, workflow
from qasensei_v2.planner.attempts import StageAttempt
from qasensei_v2.planner.routing import PLANNER_CONFIG_SCHEMA, resolve_stage_route
from qasensei_v2.planner.sanitizer import register_outbound_evaluator, unregister_outbound_evaluator
from test_planner_attempt_recovery import _run as run_workflow
from test_planner_stage_manifests_profiles import _fake_transport, _story


EMAIL = "rhea.fixture@example.invalid"
PHONE = "415-555-0199"
CREDENTIAL = "ghp_" + "OfflineFixture" * 3
PEM = "-----BEGIN PRIVATE KEY-----\nfixture-pem-body\n-----END PRIVATE KEY-----"
IDENTIFIER = "demo-participant-73912"
FRAGMENTS = ["demo-fragment-left-", "secret-right-92"]
CANARIES = (EMAIL, PHONE, CREDENTIAL, "fixture-pem-body", IDENTIFIER, *FRAGMENTS)
CODE = "def count_checks(observations):\n    return len(observations)"
POLICY = ("fixture-policy",)
BINDING = sha256_bytes(b"fixture-policy and grant one")


class OfflineSession:
    """The installed session protocol, implemented with synthetic fixture rules."""

    def __init__(self, label):
        self.label = label

    def sanitize(self, packet, *, native_action):
        if native_action != "continue":
            raise AssertionError("unexpected native action")
        return self._replace(packet)

    def _replace(self, value):
        if isinstance(value, str):
            return value.replace(IDENTIFIER, self.label)
        if isinstance(value, list):
            if value == FRAGMENTS:
                return ["[REMOVED]", "[REMOVED]"]
            return [self._replace(item) for item in value]
        if isinstance(value, dict):
            return {self._replace(key): self._replace(item) for key, item in value.items()}
        return value


def verify_clean(packet, *, policy, native_action):
    if policy != POLICY or native_action != "continue":
        raise AssertionError("verification did not receive the admitted policy")
    if any(value.encode() in canon(packet) for value in CANARIES):
        raise RuntimeError(f"private diagnostic for {IDENTIFIER}")


@contextmanager
def binding(session=None, *, verify=verify_clean, authorize=lambda *_: True, digest=BINDING):
    with outbound_privacy(session or OfflineSession("[FIXTURE_CLIENT_ONE]"), verify,
                          authorize=authorize, binding_sha256=digest, policy=POLICY):
        yield


@contextmanager
def http_sink(response):
    requests = []
    with patch.object(transport.urllib.request, "build_opener") as builder:
        def open_request(request, *, timeout):
            requests.append((request.full_url, request.headers, request.data))
            return io.BytesIO(canon(response(request)))

        builder.return_value.open.side_effect = open_request
        yield requests


def ollama(text='{"ok":true}'):
    return {"model": "fixture", "message": {"content": text}, "done": True,
            "prompt_eval_count": 3, "eval_count": 2}


def route(**overrides):
    return resolve_stage_route({
        "schema": PLANNER_CONFIG_SCHEMA,
        "default_route": {"provider": "local-ollama", "model": "fixture", "max_retries": 1, **overrides},
    }, "acceptance", env={}, require_credentials=False)


def stage(*, input=None, admitted=None, validator=lambda value: value, **overrides):
    inputs = {
        "stage": "acceptance", "request_id": "request-1", "operation_id": "operation-1",
        "attempt_id": "attempt-1", "subject": {
            "repo": "example/qa", "base": "a" * 40, "head": None,
            "source_id": "story-1", "content_sha256": "b" * 64,
        },
        "route": admitted if admitted is not None else route(),
        "system_prompt": "Plan executable observations.",
        "projected_input": input if input is not None else {"fixture": CODE},
        "payload_schema": "qa-fixture/1", "prompt_version": "fixture/1",
        "validator": validator,
    }
    return transport.call_stage_model(**{**inputs, **overrides})


class OutboundPrivacyTests(unittest.TestCase):
    def assert_clean(self, raw):
        for value in CANARIES:
            self.assertNotIn(value.encode(), raw)

    def test_native_and_optional_projection_on_real_http_and_repair(self):
        original = {
            "diagnostics": [{"trace": f"{EMAIL} {PHONE}", "fixture": PEM}],
            "api_sample": {"credential": CREDENTIAL, "participant": IDENTIFIER},
            "tool_output": {"fragments": FRAGMENTS, "label": IDENTIFIER},
            "code": CODE,
        }
        snapshot = deepcopy(original)
        responses = iter([ollama('{"wrong":true}'), ollama()])

        def validate(obj):
            if obj.get("ok") is not True:
                raise QAError(f"raw validator diagnostic {IDENTIFIER}", code="missing_ok")
            return obj

        with http_sink(lambda _: next(responses)) as first, binding():
            receipt = stage(input=original, qualified_skill_texts=[EMAIL], validator=validate)
        self.assertEqual(original, snapshot)
        self.assertEqual(receipt["route"]["calls"], 2)
        self.assertEqual(receipt["route"]["repair_attempts"], 1)
        self.assertGreater(receipt["sanitization"]["replacements_count"], 0)
        self.assert_clean(canon(receipt))
        projections = []
        for url, headers, raw in first:
            self.assertEqual(url, "http://127.0.0.1:11434/api/chat")
            self.assert_clean(raw)
            self.assert_clean(canon(headers))
            user = json.loads(json.loads(raw)["messages"][1]["content"])
            projections.append(user)
            self.assertEqual(user["input"]["code"], CODE)
            self.assertEqual(user["input"]["api_sample"]["participant"], "[FIXTURE_CLIENT_ONE]")
            self.assertEqual(user["input"]["tool_output"]["label"], "[FIXTURE_CLIENT_ONE]")
        self.assertNotIn("repair_diagnostic", projections[0])
        self.assertIn("did not satisfy", projections[1]["repair_diagnostic"]["validation_error"])
        self.assertEqual(projections[0]["qualified_skills"], projections[1]["qualified_skills"])

        with http_sink(lambda _: ollama()) as second, binding(OfflineSession("[FIXTURE_CLIENT_TWO]")):
            stage(input=original, qualified_skill_texts=[EMAIL])
        first_label = re.search(rb"\[EMAIL_1_[a-z]+\]", first[0][2]).group()
        self.assertNotIn(first_label, second[0][2])
        self.assertNotIn(b"[FIXTURE_CLIENT_ONE]", second[0][2])

    def test_all_http_adapters_screen_real_bodies_and_keep_credentials_out_of_policy(self):
        scenarios = (
            ("cloud-ollama", "fixture:cloud", "OLLAMA_API_KEY", "/api/chat"),
            ("openai", "gpt-4.1-mini", "OPENAI_API_KEY", "/chat/completions"),
            ("openai-compatible", "fixture", "OPENAI_API_KEY", "/chat/completions"),
            ("openrouter", "example/fixture", "OPENROUTER_API_KEY", "/chat/completions"),
            ("gemini", "gemini-2.5-flash", "GEMINI_API_KEY", ":generateContent"),
        )
        key = "fixture-intended-provider-credential"
        for provider, model, env_name, suffix in scenarios:
            with self.subTest(provider=provider):
                native = {"provider": provider, "model": model}
                if provider == "openai-compatible":
                    native["base_url"] = "https://compatible.example.invalid/v1"
                if provider == "cloud-ollama":
                    envelope = {**ollama(), "model": model}
                elif provider == "gemini":
                    envelope = {"modelVersion": model, "candidates": [
                        {"finishReason": "STOP", "content": {"parts": [{"text": '{"ok":true}'}]}},
                    ]}
                else:
                    envelope = {"model": model, "choices": [
                        {"finish_reason": "stop", "message": {"content": '{"ok":true}'}},
                    ]}
                verified = []

                def verify(packet, **kwargs):
                    self.assertNotIn(key.encode(), canon(packet))
                    if packet["surface"] == "model-request":
                        verified.append(packet)
                    verify_clean(packet, **kwargs)

                with patch.dict(os.environ, {env_name: key}), http_sink(lambda _: envelope) as sent:
                    with binding(verify=verify):
                        result = stage(input={"participant": IDENTIFIER}, admitted=route(**native))
                self.assertEqual(result["status"], "completed")
                self.assertEqual(len(sent), 1)
                url, headers, data = sent[0]
                self.assertTrue(url.endswith(suffix))
                self.assertEqual(verified[-1]["destination"], url)
                self.assertEqual(canon(verified[-1]["payload"]["body"]).rstrip(b"\n"), data)
                if provider == "gemini":
                    self.assertEqual(headers["X-goog-api-key"], key)
                else:
                    self.assertEqual(headers["Authorization"], f"Bearer {key}")
                self.assert_clean(data)

    def test_recognizer_and_verifier_failures_do_not_disclose_or_transmit(self):
        class FailedSession(OfflineSession):
            def sanitize(self, packet, *, native_action):
                raise RuntimeError(IDENTIFIER)

        class MalformedSession(OfflineSession):
            def sanitize(self, packet, *, native_action):
                return None

        def fail_verification(*args, **kwargs):
            raise RuntimeError(CREDENTIAL)

        for session, verifier in ((FailedSession(""), verify_clean),
                                  (MalformedSession(""), verify_clean),
                                  (None, fail_verification),
                                  (None, lambda *_args, **_kwargs: {"allowed": True})):
            with self.subTest(session=type(session), verifier=verifier):
                with http_sink(lambda _: ollama()) as sent, binding(session, verify=verifier):
                    with self.assertRaises(PrivacyRefusal) as refused:
                        stage()
                self.assert_clean(str(refused.exception).encode())
                self.assertEqual(sent, [])

    def test_projected_expansion_checks_actual_wire_limit_and_headroom(self):
        class Expanded(OfflineSession):
            def sanitize(self, packet, *, native_action):
                packet["projected_input"]["padding"] = "界" * 150
                return packet

        with http_sink(lambda _: ollama()) as sent, binding(Expanded("")):
            output = stage(admitted=route(max_input_bytes=500))
        self.assertEqual(output["status"], "hold")
        self.assertEqual(output["route"]["calls"], 0)
        self.assertEqual(sent, [])

        # The structured messages fit, but adapter metadata pushes over the cap.
        with http_sink(lambda _: ollama()) as sent, binding():
            with self.assertRaisesRegex(PrivacyRefusal, "HTTP body exceeds"):
                stage(admitted=route(max_input_bytes=225))
        self.assertEqual(sent, [])

    def test_attachment_and_native_routes_hold_before_a_process_or_socket(self):
        with TemporaryDirectory() as directory:
            original = Path(directory) / "private-fixture"
            original.write_text(IDENTIFIER, encoding="utf-8")
            with http_sink(lambda _: ollama()) as sent, binding():
                with self.assertRaisesRegex(PrivacyRefusal, "attachments"):
                    stage(input={"fixture": {"attachments": [str(original) + ".missing"]}})
                with self.assertRaisesRegex(PrivacyRefusal, "bounded, UTF-8 JSON"):
                    stage(input={"fixture": b"opaque"})
                with self.assertRaisesRegex(PrivacyRefusal, "custom planner transport"):
                    stage(transport_fn=lambda *_: self.fail("opaque route ran"))
            self.assertEqual(sent, [])
            self.assertEqual(original.read_bytes(), IDENTIFIER.encode())

        with binding(), patch.object(native_cli, "run_bounded") as launch:
            for provider in ("codex", "gemini-cli", "muse"):
                with self.subTest(provider=provider):
                    admitted = {**route(), "provider": provider, "_native_cli": {"provider": provider}}
                    with self.assertRaisesRegex(PrivacyRefusal, "native CLI workspace"):
                        stage(admitted=admitted)
                    with self.assertRaises(PrivacyRefusal):
                        native_cli.preflight(admitted["_native_cli"], 5)
                    with self.assertRaises(PrivacyRefusal):
                        native_cli.call(admitted, [])
            launch.assert_not_called()

    def test_post_filter_edits_and_revocation_hold_before_a_socket(self):
        assemble = transport._http_payload
        calls = 0

        def mutate_wire(route, messages):
            nonlocal calls
            calls += 1
            url, body = assemble(route, messages)
            if calls == 2:
                body["injected"] = "benign but different"
            return url, body

        def mutate_verifier(packet, **kwargs):
            verify_clean(packet, **kwargs)
            packet["injected"] = "benign but different"

        with http_sink(lambda _: ollama()) as sent, binding():
            with patch.object(transport, "_http_payload", side_effect=mutate_wire):
                with self.assertRaisesRegex(PrivacyRefusal, "changed after privacy filtering"):
                    stage()
        self.assertEqual(sent, [])
        with http_sink(lambda _: ollama()) as sent, binding(verify=mutate_verifier):
            with self.assertRaisesRegex(PrivacyRefusal, "changed during final"):
                stage()
        self.assertEqual(sent, [])

    def test_artifact_verification_pins_rendering_and_checks_authorizer_mutations(self):
        verified = []

        def record(packet, **kwargs):
            verify_clean(packet, **kwargs)
            verified.append(packet["payload"])

        with binding(verify=record):
            screen_artifact("cli-stdout", b'{ "n": 1, "flag": false }\n')
            screen_artifact("report-markdown", b"  # Evidence\r\n", text=True)
            with self.assertRaisesRegex(PrivacyRefusal, "immutable artifact bytes"):
                screen_artifact("cli-stdout", bytearray(b"{}"))
            with self.assertRaisesRegex(PrivacyRefusal, "not verifiable UTF-8"):
                screen_artifact("cli-stdout", b'{"flag":false,"flag":true}')
        self.assertEqual(verified, [{"flag": False, "n": 1}, "  # Evidence\r\n"])
        self.assertIs(verified[0]["flag"], False)
        self.assertIs(type(verified[0]["n"]), int)

        for mutate_on in (1, 2):
            with self.subTest(mutate_on=mutate_on):
                attempt = 0
                payload = {"flag": False}

                def change_original(*_):
                    nonlocal attempt
                    attempt += 1
                    if attempt == mutate_on:
                        payload["flag"] = 0
                    return True

                with binding(authorize=change_original):
                    with self.assertRaisesRegex(PrivacyRefusal, "changed during final"):
                        current_privacy().verify("cli-stdout", "qa-shared-artifact", payload)

        approved = True

        def evaluator(_):
            nonlocal approved
            approved = False
            return {"allowed": True}

        register_outbound_evaluator("fixture-revoke", evaluator)
        self.addCleanup(unregister_outbound_evaluator, "fixture-revoke")
        with http_sink(lambda _: ollama()) as sent, binding(authorize=lambda *_: approved):
            with self.assertRaisesRegex(PrivacyRefusal, "no longer authorized"):
                stage()
        self.assertEqual(sent, [])

    def test_native_block_wins_and_incoming_refusal_does_not_repair(self):
        register_outbound_evaluator("fixture-deny", lambda _: {"allowed": False, "reason": IDENTIFIER})
        try:
            with http_sink(lambda _: ollama()) as sent, binding():
                with self.assertRaisesRegex(PrivacyRefusal, "native outbound evaluator") as refusal:
                    stage()
                self.assert_clean(str(refusal.exception).encode())
            self.assertEqual(sent, [])
        finally:
            unregister_outbound_evaluator("fixture-deny")

        with http_sink(lambda _: ollama(json.dumps({"raw": IDENTIFIER}))) as sent, binding():
            result = stage()
        self.assertEqual(len(sent), 1)
        self.assertEqual(result["route"]["calls"], 1)
        self.assertEqual(result["route"]["repair_attempts"], 0)
        self.assertEqual(result["status"], "hold")
        self.assertIsNone(result["payload"])
        self.assert_clean(canon(result))

    def test_durable_workflow_pins_privacy_and_records_only_admitted_sends(self):
        plan_response = _fake_transport([])

        def response(request):
            body = json.loads(request.data)
            content, _, _ = plan_response({"model": body["model"]}, body["messages"])
            return {**ollama(content), "model": body["model"]}

        # The fixture tester uses local projections for all three mandatory paths.
        with TemporaryDirectory() as directory, http_sink(response) as sent:
            root = Path(directory) / "planner"
            with binding():
                result = run_workflow(root, None)
                self.assertEqual(result["manifest"]["status"], "completed")
                self.assertGreater(result["manifest"]["total_model_calls"], 0)
                calls = len(sent)
                reused = run_workflow(root, None, resume=True)
                self.assertEqual(reused["manifest"]["total_model_calls"], 0)
                self.assertEqual(len(sent), calls)
            for disabled_or_changed in (binding(digest=sha256_bytes(b"changed")), None):
                with self.assertRaisesRegex(QAError, "live route changed"):
                    if disabled_or_changed is None:
                        run_workflow(root, None, resume=True)
                    else:
                        with disabled_or_changed:
                            run_workflow(root, None, resume=True)
                self.assertEqual(len(sent), calls)
            for artifact in root.rglob("*.json"):
                self.assert_clean(artifact.read_bytes())

    def test_final_verifier_refusal_writes_no_durable_dispatch_intent(self):
        seen = 0

        def fail_final(packet, **kwargs):
            nonlocal seen
            if packet["surface"] == "model-request":
                seen += 1
                if seen == 2:
                    raise RuntimeError(IDENTIFIER)
            verify_clean(packet, **kwargs)

        with TemporaryDirectory() as directory, http_sink(lambda _: ollama()) as sent:
            root = Path(directory) / "planner"
            with binding(verify=fail_final), patch.object(StageAttempt, "before_send") as unused:
                # Inspect generated records too. An intent must be created
                # only after the final verification succeeds.
                with self.assertRaises(PrivacyRefusal):
                    run_workflow(root, None)
                unused.assert_not_called()
            self.assertEqual(seen, 2)
            self.assertEqual(sent, [])
            for path in root.rglob("*.json"):
                self.assertNotIn(b"dispatch_intent", path.read_bytes())
            self.assertFalse((root / "workflow-manifest.json").exists())

    def test_final_http_send_holds_when_dispatch_intent_cannot_be_written(self):
        checked = []
        intents = []
        write_exclusive = attempts.write_exclusive

        def record(packet, **kwargs):
            verify_clean(packet, **kwargs)
            if packet["surface"] == "model-request":
                checked.append(packet)

        def unavailable(path, raw, **kwargs):
            if json.loads(raw).get("status") != "dispatch_intent":
                return write_exclusive(path, raw, **kwargs)
            self.assertEqual(len(checked), 2)
            self.assertEqual(checked[0], checked[1])
            intents.append(Path(path))
            raise OSError("fixture attempt storage unavailable")

        with TemporaryDirectory() as directory, http_sink(lambda _: ollama()) as sent:
            root = Path(directory) / "planner"
            with (binding(verify=record),
                  patch.object(attempts, "write_exclusive", side_effect=unavailable),
                  self.assertRaisesRegex(OSError, "fixture attempt storage unavailable")):
                run_workflow(root, None)
            self.assertEqual(len(intents), 1)
            self.assertEqual(sent, [])
            self.assertFalse(intents[0].exists())
            for path in root.rglob("*.json"):
                self.assertNotIn(b"dispatch_intent", path.read_bytes())
            self.assertFalse((root / "workflow-manifest.json").exists())

    def test_cli_planner_writes_one_screened_result_or_refusal(self):
        class FailingSession(OfflineSession):
            def sanitize(self, packet, *, native_action):
                raise RuntimeError(IDENTIFIER)

        with TemporaryDirectory() as directory, http_sink(lambda _: ollama()) as sent:
            root = Path(directory)
            (root / "story.json").write_bytes(canon(_story()))
            (root / "subject.json").write_bytes(canon({
                "repo": "example/qa", "base": "a" * 40, "head": None, "source_id": "story-1",
                "content_sha256": "b" * 64,
            }))
            def run_cli():
                return dispatch_v2([
                    "plan-acceptance", "--story", str(root / "story.json"),
                    "--subject", str(root / "subject.json"), "--out", str(root / "shared.json"),
                    "--provider", "local-ollama", "--model", "fixture",
                ])
            surfaces = []

            def record(packet, **kwargs):
                verify_clean(packet, **kwargs)
                surfaces.append(packet["surface"])

            with binding(FailingSession(""), verify=record), patch("qasensei_v2.cli.write_all") as stdout:
                self.assertEqual(run_cli(), 2)
            self.assertEqual(stdout.call_count, 1)
            self.assertEqual(surfaces, ["cli-stdout"])
            raw = stdout.call_args.args[1]
            self.assertEqual(json.loads(raw)["code"], "outbound_privacy_refused")
            self.assert_clean(raw)
            self.assertFalse((root / "shared.json").exists())
            self.assertEqual(sent, [])

            with (binding(FailingSession(""), authorize=lambda *_: False),
                  patch("qasensei_v2.cli.write_all") as stdout,
                  patch("qasensei_v2.common.write_all") as unchecked):
                self.assertEqual(run_cli(), 2)
            stdout.assert_not_called()
            unchecked.assert_not_called()

            result = {"status": "completed"}
            surfaces.clear()
            with (binding(verify=record), patch("qasensei_v2.cli.write_all") as stdout,
                  patch("qasensei_v2.planner.acceptance.run_acceptance_stage", return_value=result)):
                self.assertEqual(run_cli(), 0)
            self.assertEqual(stdout.call_count, 1)
            self.assertEqual(stdout.call_args.args[1], canon(result))
            self.assertEqual(surfaces, ["cli-file", "cli-stdout"])
            self.assertEqual((root / "shared.json").read_bytes(), canon(result))

    def test_cli_report_writes_the_once_screened_bytes_and_rechecks_after_markdown(self):
        for revoke in (False, True):
            with self.subTest(revoke=revoke):
                report = {"status": "completed"}
                expected = canon(report)
                denied = False
                screened = []

                def record(packet, **kwargs):
                    verify_clean(packet, **kwargs)
                    screened.append(packet["surface"])

                def render(*_, **_kwargs):
                    nonlocal denied
                    screen_artifact("report-markdown", b"# Evidence\n", text=True)
                    report["late_edit"] = IDENTIFIER
                    denied = revoke

                with (binding(verify=record, authorize=lambda *_: not denied),
                      patch("qasensei_v2.cli.evidence.build_report_v2", return_value=report),
                      patch("qasensei_v2.cli.evidence.render_markdown_v2", side_effect=render),
                      patch("qasensei_v2.cli.write_all") as stdout):
                    status = dispatch_v2(["report", "--format", "2", "--bundle", "fixture",
                                          "--markdown", "fixture.md"])
                self.assertEqual(screened, ["cli-stdout", "report-markdown"])
                if revoke:
                    self.assertEqual(status, 2)
                    stdout.assert_not_called()
                else:
                    self.assertEqual(status, 0)
                    self.assertEqual(stdout.call_count, 1)
                    self.assertEqual(stdout.call_args.args[1], expected)

    def test_cli_verify_export_rechecks_grant_before_writing_bare_stdout(self):
        raw = b'{ "fixture": true }\n'
        args = [
            "verify-export", "--format", "2", "--export", "fixture.json",
            "--export-sha256", sha256_bytes(raw), "--bundle", "fixture",
        ]

        def verify_command(revoke):
            authorized = True
            verified = []

            def record(packet, **kwargs):
                nonlocal authorized
                verify_clean(packet, **kwargs)
                verified.append(packet["payload"])
                if revoke == "verifier":
                    authorized = False

            def screen(surface, data):
                nonlocal authorized
                screen_artifact(surface, data)
                if surface == "verified-export-stdout" and revoke == "after-screen":
                    authorized = False

            with (binding(verify=record, authorize=lambda *_: authorized),
                  patch("qasensei_v2.cli.evidence.verify_export_v2", return_value=(raw, {}, {})),
                  patch("qasensei_v2.cli.screen_artifact", side_effect=screen),
                  patch("qasensei_v2.cli.write_all") as stdout):
                status = dispatch_v2(args)
            self.assertEqual(verified, [{"fixture": True}])
            return status, [call.args[1] for call in stdout.call_args_list]

        self.assertEqual(verify_command(None), (0, [raw]))
        for revoke in ("verifier", "after-screen"):
            with self.subTest(revoke=revoke):
                self.assertEqual(verify_command(revoke), (2, []))

    def _make_export_bundle(self, root):
        root_fixture = Path(__file__).resolve().parents[1] / "fixtures" / "notes-v2"
        oracle, _ = oracle_freeze(*(json.loads((root_fixture / name).read_bytes()) for name in (
            "inventory.json", "draft.json", "approval.json", "policy.json", "catalog.json",
        )))
        plan, _, _ = bind_plan(
            oracle, sha256_bytes(oracle), "OBL-INT-B", "integrated_feature", "pre_merge", "run-1",
            {"kind": "service", "label": "fixture", "source_qualified": False, "candidate_ref": "fixture",
             "artifact": {"kind": "container_image", "os_arch": "linux/amd64", "digest_algorithm": "sha256",
                          "digest_scope": "image_config", "expected_sha256": "a" * 64}},
            "fixture-double/1",
        )
        plan_path = root / "plan.json"
        plan_path.write_bytes(plan)
        bundle = root / "bundle"
        _, code = run_v2_plan(str(plan_path), sha256_bytes(plan), str(bundle))
        self.assertEqual(code, 0)
        return bundle

    def test_export_rechecks_originals_and_withholds_both_outputs(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            bundle = self._make_export_bundle(root)
            snapshots = {p: p.read_bytes() for p in bundle.rglob("*") if p.is_file()}
            surfaces = []

            def record(packet, **kwargs):
                surfaces.append(packet["surface"])
                verify_clean(packet, **kwargs)

            blocked = root / "blocked"
            with binding(verify=record):
                with self.assertRaises(QAError) as invalid:
                    export_v2(str(bundle), str(blocked), report_out=str(root / "invalid") + os.sep)
            self.assertEqual(invalid.exception.code, "unsafe_path")
            self.assertEqual(surfaces, [])
            self.assertFalse(blocked.exists())
            self.assertFalse((root / "invalid").exists())

            with binding(verify=record):
                with self.assertRaises(PrivacyRefusal):
                    export_v2(str(bundle), str(blocked), task_id=IDENTIFIER)
            self.assertFalse(blocked.exists())
            self.assertIn("export-receipt", surfaces)
            self.assertIn("export-report", surfaces)

            exported = root / "exported"
            with binding(verify=record):
                raw, obj, report, _ = export_v2(str(bundle), str(exported))
            self.assertIn("export-handoff", surfaces)
            self.assert_clean(raw)
            self.assert_clean(report)
            _, verified, _ = verify_export_v2(
                str(exported / "export.json"), sha256_bytes(raw), str(bundle),
            )
            self.assertEqual(obj, verified)
            with binding(), patch("qasensei_v2.cli.write_all") as stdout:
                self.assertEqual(dispatch_v2([
                    "verify-export", "--format", "2", "--export", str(exported / "export.json"),
                    "--export-sha256", sha256_bytes(raw), "--bundle", str(bundle),
                ]), 0)
            stdout.assert_called_once()
            self.assertEqual(stdout.call_args.args[1], raw)
            for path, previous in snapshots.items():
                self.assertEqual(path.read_bytes(), previous)

    def test_export_rechecks_grants_at_each_write(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            bundle = self._make_export_bundle(root)
            handoff = root / "selected-export.json"
            report = root / "selected-report.json"
            with binding():
                export_bytes, _, report_bytes, _ = export_v2(str(bundle), str(handoff), report_out=str(report))
            self.assertEqual(handoff.read_bytes(), export_bytes)
            self.assertEqual(report.read_bytes(), report_bytes)

            ensure_dir = evidence.ensure_dir_0700
            write = evidence.write_exclusive
            for event in ("handoff-screen", "handoff-verification", "directory-creation", "report-write"):
                with self.subTest(event=event):
                    output = root / event
                    revoked = set()

                    def verify(packet, **kwargs):
                        verify_clean(packet, **kwargs)
                        if packet["surface"] == "export-handoff":
                            if event == "handoff-screen":
                                raise ValueError("Synthetic handoff screening failure")
                            if event == "handoff-verification":
                                revoked.add("export-report")

                    def ensure_and_revoke(path):
                        ensure_dir(path)
                        if event == "directory-creation":
                            revoked.add("export-report")

                    def write_and_revoke(path, data, **kwargs):
                        write(path, data, **kwargs)
                        if event == "report-write" and Path(path).name == "report.json":
                            revoked.add("export-handoff")

                    with (binding(verify=verify, authorize=lambda surface, _: surface not in revoked),
                          patch.object(evidence, "ensure_dir_0700", side_effect=ensure_and_revoke),
                          patch.object(evidence, "write_exclusive", side_effect=write_and_revoke)):
                        with self.assertRaises(PrivacyRefusal):
                            export_v2(str(bundle), str(output))
                    if event == "report-write":
                        self.assertEqual({path.name: path.read_bytes() for path in output.iterdir()},
                                         {"report.json": report_bytes})
                    elif event == "handoff-screen":
                        self.assertFalse(output.exists())
                    elif output.exists():
                        self.assertEqual(list(output.iterdir()), [])

    def test_markdown_rechecks_grant_after_output_path_validation(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            out = root / "report.md"
            bundle = root / "bundle"
            bundle.mkdir()
            check_location = evidence._is_inside
            permitted = True

            def check_and_revoke(path, parent):
                nonlocal permitted
                inside = check_location(path, parent)
                permitted = False
                return inside

            with (binding(authorize=lambda *_: permitted),
                  patch.object(evidence, "_is_inside", side_effect=check_and_revoke)):
                with self.assertRaisesRegex(PrivacyRefusal, "no longer authorized"):
                    evidence.render_markdown_v2({}, out_path=str(out), bundle_dir=str(bundle))
            self.assertFalse(out.exists())

    def test_export_pins_bundle_bytes_validated_before_files_change(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            bundle = self._make_export_bundle(root)
            paths = {role: bundle / name for role, name in (
                ("manifest", "manifest.json"), ("receipt", "receipt.json"), ("marker", "COMPLETE"),
            )}
            original = {role: path.read_bytes() for role, path in paths.items()}
            changed = {role: canon({**json.loads(raw), "synthetic_change": True})
                       for role, raw in original.items()}
            baseline = export_v2(str(bundle), str(root / "baseline"))
            inspect = evidence.inspect_captures

            def change_after_validation(*args, **kwargs):
                result = inspect(*args, **kwargs)
                for role, path in paths.items():
                    path.write_bytes(changed[role])
                return result

            for privacy in (False, True):
                with self.subTest(privacy=privacy):
                    screened = {}

                    def record(packet, **kwargs):
                        screened[packet["surface"]] = packet["payload"]
                        verify_clean(packet, **kwargs)

                    output = root / ("privacy" if privacy else "standalone")
                    scope = binding(verify=record) if privacy else nullcontext()
                    try:
                        with scope, patch.object(evidence, "inspect_captures", side_effect=change_after_validation):
                            result = export_v2(str(bundle), str(output))
                        self.assertEqual({role: path.read_bytes() for role, path in paths.items()}, changed)
                        self.assertEqual(result, baseline)
                        if privacy:
                            for role, raw in original.items():
                                self.assertEqual(screened[f"export-{role}"], json.loads(raw))
                        export_path = str(output / "export.json")
                        export_sha = sha256_bytes(result[0])
                        with self.assertRaises(QAError) as mismatch:
                            verify_export_v2(export_path, export_sha, str(bundle))
                        self.assertEqual(mismatch.exception.code, "artifact_mismatch")
                    finally:
                        for role, path in paths.items():
                            path.write_bytes(original[role])
                    self.assertEqual(verify_export_v2(export_path, export_sha, str(bundle))[1], baseline[1])

    def test_stage_projection_rechecks_grants_at_each_write(self):
        plan_response = _fake_transport([])

        def response(request):
            body = json.loads(request.data)
            content, _, _ = plan_response({"model": body["model"]}, body["messages"])
            return {**ollama(content), "model": body["model"]}

        with TemporaryDirectory() as directory, http_sink(response):
            root = Path(directory) / "planner"
            mf_path, art_path, _ = workflow.stage_manifest_paths(root, "acceptance")
            flat_path = root / "stage-acceptance.json"
            original_write = workflow.write_atomic
            authorized = []
            revoked = set()

            def record_authorize(surface, _):
                authorized.append(surface)
                return surface not in revoked

            def write_and_revoke(path, data, **kwargs):
                original_write(path, data, **kwargs)
                if Path(path).resolve() == flat_path.resolve():
                    revoked.add("planner-cache-manifest")

            with (binding(authorize=record_authorize),
                  patch.object(workflow, "write_atomic", side_effect=write_and_revoke)):
                with self.assertRaises(QAError) as refusal:
                    run_workflow(root, None)
            self.assertEqual(refusal.exception.code, "planner_reconciliation_required")
            self.assertEqual(refusal.exception.details["reason"], "projection_publication_incomplete")
            self.assertIsInstance(refusal.exception.__cause__, PrivacyRefusal)
            self.assertEqual(authorized[-3:], ["planner-cache", "planner-cache", "planner-cache-manifest"])
            self.assertTrue(art_path.is_file())
            self.assertTrue(flat_path.is_file())
            self.assertFalse(mf_path.exists())
