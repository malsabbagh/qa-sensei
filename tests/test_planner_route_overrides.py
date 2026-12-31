"""Public planner routing conformance for independent config and env scopes."""
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

from qasensei_v2.common import QAError, canon_no_lf, normalized_sha
from qasensei_v2.outbound_privacy import PrivacyRefusal, outbound_privacy
from qasensei_v2.planner import transport
from qasensei_v2.planner.route_boundary import route_boundary, validate_selected_route
from qasensei_v2.planner.routing import resolve_stage_route
from qasensei_v2.planner.workflow import _ensure_route_credentials, explain_workflow_recipe


NATIVE = {
    "schema": "sensei.qa.planner-config/1.0",
    "default_route": {"provider": "local-ollama", "model": "native"},
    "stage_overrides": {
        "acceptance": {"provider": "local-ollama", "model": "native-stage"},
        "verification": {"provider": "local-ollama", "model": "only-verification"},
    },
}
SHARED = {
    "schema": 1,
    "llm": {
        "default": {"provider": "local-ollama", "model": "shared"},
        "tools": {"qa": {
            "default": {"model": "shared-tool"},
            "stages": {"acceptance": {"model": "shared-stage"}},
        }},
    },
}


def _cli():
    installed = os.environ.get("QA_SENSEI_CLI")
    return [installed] if installed else [
        sys.executable, str(Path(__file__).resolve().parents[1] / "qasensei.py"),
    ]


class ExplicitRouteTests(unittest.TestCase):
    def test_installed_planner_reader_rejects_a_second_file_link(self):
        from qasensei_v2.planner.record_io import read_planner_record

        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            record = root / "history.json"
            record.write_bytes(b"{}")
            self.assertEqual(read_planner_record(record, root=root), b"{}")
            os.link(record, root / "second-name")
            with record.open("rb") as stream:
                self.assertEqual(os.fstat(stream.fileno()).st_nlink, 2)
            with self.assertRaises(QAError) as held:
                read_planner_record(record, root=root)
            self.assertEqual(held.exception.code, "unsafe_path")

    def test_empty_writer_lock_excludes_a_second_process_until_release(self):
        from qasensei_v2.planner import attempts

        probe = """
import sys
from pathlib import Path
from qasensei_v2.common import QAError
from qasensei_v2.planner import attempts
root = Path(sys.argv[1])
try:
    with attempts._writer(root, attempts._owner_digest(root)):
        print("acquired")
except QAError as exc:
    print(exc.code)
"""
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            lock = root / ".qa-planner-writer.lock"
            lock.touch()

            def probe_writer():
                return subprocess.run([sys.executable, "-c", probe, str(root)], check=True,
                                      capture_output=True, text=True, timeout=15).stdout.strip()

            with attempts._writer(root, attempts._owner_digest(root)):
                self.assertEqual(lock.stat().st_size, 0)
                self.assertEqual(probe_writer(), "concurrent_writer_conflict")
            self.assertEqual(probe_writer(), "acquired")

    def test_installed_planner_writer_is_exclusive_and_released_on_failure(self):
        from qasensei_v2.planner import attempts

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            owner = attempts._owner_digest(root)
            with self.assertRaisesRegex(RuntimeError, "interrupted"):
                with attempts._writer(root, owner):
                    with self.assertRaises(QAError) as conflict, attempts._writer(root, owner):
                        self.fail("second writer admitted")
                    self.assertEqual(conflict.exception.code, "concurrent_writer_conflict")
                    raise RuntimeError("interrupted")
            with attempts._writer(root, owner):
                self.assertEqual(attempts._admission.get().owner, owner)

    def test_precedence_stack_and_unset_restoration(self):
        env = {
            "SENSEI_MODEL": "global-env",
            "SENSEI_QA_MODEL": "tool-env",
            "SENSEI_QA_ACCEPTANCE_MODEL": "stage-env",
        }
        cases = [
            (env, {"model": "invocation"}, "invocation"),
            (env, None, "stage-env"),
            ({**env, "SENSEI_QA_ACCEPTANCE_MODEL": " "}, None, "tool-env"),
            ({"SENSEI_MODEL": "global-env"}, None, "global-env"),
            ({}, None, "shared-stage"),
        ]
        for override, invocation, expected in cases:
            with self.subTest(expected=expected):
                result = resolve_stage_route(
                    NATIVE, "acceptance", env=override, shared_config=SHARED,
                    invocation=invocation,
                )
                self.assertEqual(result["model"], expected)
        self.assertEqual(
            resolve_stage_route(NATIVE, "acceptance", env={})["model"], "native-stage"
        )

    def test_shared_global_beats_native_stage(self):
        shared = {"schema": 1, "llm": {"default": {
            "provider": "local-ollama", "model": "global-yaml",
        }}}
        self.assertEqual(
            resolve_stage_route(NATIVE, "verification", env={}, shared_config=shared)["model"],
            "global-yaml",
        )

    def test_provider_switch_cannot_take_old_model_or_endpoint(self):
        with self.assertRaises(QAError) as ctx:
            resolve_stage_route(NATIVE, "acceptance", env={
                "SENSEI_PROVIDER": "openai-compatible"
            }, require_credentials=False)
        self.assertEqual(ctx.exception.code, "llm_route_unconfigured")
        route = resolve_stage_route(NATIVE, "acceptance", env={
            "SENSEI_PROVIDER": "openai-compatible", "SENSEI_MODEL": "chosen",
        }, require_credentials=False)
        self.assertEqual(route["base_url"], "https://api.openai.com/v1")
        self.assertEqual(route["credential_env"], "OPENAI_API_KEY")

    def test_model_override_keeps_explicit_compatible_profile(self):
        native = {"schema": NATIVE["schema"], "default_route": {
            "provider": "openai-compatible", "model": "native", "base_url": "http://localhost:8000/v1",
            "credential_env": None,
        }}
        route = resolve_stage_route(native, "formal", env={"SENSEI_MODEL": "chosen"})
        self.assertEqual(route["base_url"], "http://localhost:8000/v1")
        self.assertIsNone(route["credential_env"])
        with self.assertRaises(QAError) as refusal:
            resolve_stage_route(native, "formal", env={"SENSEI_PROVIDER": "openai-compatible"})
        self.assertEqual(refusal.exception.details["reason"], "missing_or_incompatible_model")

    def test_missing_route_never_defaults(self):
        for env in ({}, {"SENSEI_QA_MODEL": "model-only"}, {"SENSEI_QA_PROVIDER": "local-ollama"}):
            with self.subTest(env=env), self.assertRaises(QAError) as ctx:
                resolve_stage_route(None, "acceptance", env=env)
            self.assertEqual(ctx.exception.code, "llm_route_unconfigured")

    def test_custom_stage_is_independent_of_verification_override(self):
        overlay = {"schema": "sensei.qa.workflow-overlay/1.0", "base": "qa-default/1", "add": [{
            "id": "edge-cases", "kind": "qa-advice/1", "before": "verification",
            "reads": ["acceptance.criteria"], "feeds": "verification.advice",
        }]}
        result = explain_workflow_recipe(
            overlay=overlay, planner_config=NATIVE, env={"SENSEI_QA_VERIFICATION_MODEL": "only-env-verification"},
        )
        by_id = {s["id"]: s["route"]["model"] for s in result["stages"]}
        self.assertEqual(by_id["verification"], "only-env-verification")
        self.assertEqual(by_id["edge-cases"], "native")

    def test_cli_env_only_and_checkout_yaml(self):
        env = {key: value for key, value in os.environ.items() if not key.startswith("SENSEI_")}
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / ".git").mkdir()
            child = root / "child"
            child.mkdir()
            command = [*_cli(), "planner-validate-config", "--stage", "acceptance"]
            missing = subprocess.run(command, cwd=child, env=env, capture_output=True, text=True)
            self.assertNotEqual(missing.returncode, 0)
            self.assertIn("llm_route_unconfigured", missing.stdout + missing.stderr)

            env_only = subprocess.run(command, cwd=child, env={
                **env, "SENSEI_PROVIDER": "local-ollama", "SENSEI_MODEL": "env-only",
            }, capture_output=True, text=True)
            self.assertEqual(env_only.returncode, 0, env_only.stdout + env_only.stderr)
            self.assertEqual(json.loads(env_only.stdout)["resolved_route"]["model"], "env-only")

            (root / ".sensei.yml").write_text(
                "schema: 1\nllm:\n  default:\n    provider: local-ollama\n    model: checkout-yaml\n",
                encoding="utf-8",
            )
            from_yaml = subprocess.run(command, cwd=child, env=env, capture_output=True, text=True)
            self.assertEqual(from_yaml.returncode, 0, from_yaml.stdout + from_yaml.stderr)
            self.assertEqual(json.loads(from_yaml.stdout)["resolved_route"]["model"], "checkout-yaml")


    def test_yaml_duplicate_is_refused_even_with_environment_route(self):
        env = {key: value for key, value in os.environ.items() if not key.startswith("SENSEI_")}
        env.update({"SENSEI_PROVIDER": "local-ollama", "SENSEI_MODEL": "env-model"})
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / ".sensei.yml").write_text(
                "schema: 1\nllm:\n  default:\n    model: first\n    model: duplicate\n",
                encoding="utf-8",
            )
            result = subprocess.run(
                [*_cli(), "planner-validate-config", "--stage", "acceptance"],
                cwd=root, env=env, capture_output=True, text=True,
            )
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("invalid_routing_config", result.stdout + result.stderr)
            self.assertIn("duplicate key", result.stdout + result.stderr)

    def test_hosted_adviser_stage_route_reaches_its_own_dispatch(self):
        from unittest.mock import patch
        from test_planner_stage_manifests_profiles import _contracts, _fake_transport, _story, _subject
        from qasensei_v2.planner.workflow import run_planning_workflow

        overlay = {"schema": "sensei.qa.workflow-overlay/1.0", "base": "qa-default/1", "add": [{
            "id": "edge-cases", "kind": "qa-advice/1", "before": "verification",
            "reads": ["acceptance.criteria"], "feeds": "verification.advice",
        }]}
        env = {
            "SENSEI_PROVIDER": "local-ollama", "SENSEI_MODEL": "configured-global",
            "SENSEI_QA_MODEL": "configured-tool",
            "SENSEI_QA_ACCEPTANCE_MODEL": "configured-stage",
            "SENSEI_STAGE_ROUTES": json.dumps({"qa": {"advice-edge-cases": {"model": "configured-adviser"}}}),
        }
        calls = []
        with patch.dict(os.environ, env, clear=True):
            result = run_planning_workflow(
                request_id="stage-bridge", operation_id="op-stage-bridge",
                subject=_subject(), story_input=_story(), interface_contracts=_contracts(),
                qualified_profiles=["installed-package/1"], overlay=overlay,
                transport_fn=_fake_transport(calls),
            )
        self.assertEqual(result["manifest"]["total_model_calls"], 4)
        self.assertEqual(
            [entry["model"] for entry in calls],
            ["configured-stage", "configured-adviser", "configured-tool", "configured-tool"],
        )
        self.assertEqual(calls[1]["stage_id"], "edge-cases")

        calls.clear()
        with patch.dict(os.environ, {
            **env, "SENSEI_QA_ADVICE_EDGE_CASES_MODEL": "conflicting-model",
        }, clear=True), self.assertRaises(QAError) as refusal:
            run_planning_workflow(
                request_id="stage-conflict", operation_id="op-stage-conflict",
                subject=_subject(), story_input=_story(), interface_contracts=_contracts(),
                qualified_profiles=["installed-package/1"], overlay=overlay,
                transport_fn=_fake_transport(calls),
            )
        self.assertEqual(refusal.exception.code, "invalid_routing_config")
        self.assertEqual(calls, [])


class RoutingConformanceTests(unittest.TestCase):
    def test_shared_vectors(self):
        from unittest.mock import patch

        path = Path(__file__).resolve().parents[1] / "fixtures/llm-routing/route-conformance-v1.json"
        from hashlib import sha256

        raw = path.read_bytes()
        self.assertEqual(sha256(raw).hexdigest(), "321582be83102f85af8529f6d4454af630df27fae87c1228720a4206730f7f42")
        suite = json.loads(raw)
        self.assertEqual(len(suite["vectors"]), 18)
        self.assertEqual(suite["schema"], "sensei.llm-route-conformance/1")
        for vector in suite["vectors"]:
            with self.subTest(vector=vector["id"]):
                stage = "acceptance"
                env = {
                    key.replace("_TOOL_", "_QA_").replace("_STAGE_", "_ACCEPTANCE_"): value
                    for key, value in vector.get("env", {}).items()
                }
                native_data = vector.get("native", {})
                native = ({
                    "schema": NATIVE["schema"],
                    "default_route": native_data.get("tool", native_data.get("stage")),
                    "stage_overrides": {stage: native_data["stage"]} if "stage" in native_data else {},
                } if native_data else None)
                shared_data = vector.get("shared", {})
                shared = ({
                    "schema": 1,
                    "llm": {
                        **({"default": shared_data["global"]} if "global" in shared_data else {}),
                        "tools": {"qa": {
                            **({"default": shared_data["tool"]} if "tool" in shared_data else {}),
                            **({"stages": {stage: shared_data["stage"]}} if "stage" in shared_data else {}),
                        }},
                    },
                } if shared_data else None)
                want = vector["expect"]
                if vector.get("live") is False:
                    # Optional formal no-LLM result is covered through the
                    # executable as well as the library transport guard.
                    self._assert_no_model_cli()
                    continue
                if vector["id"] == "replay_retains_original_identity":
                    self._assert_replay(vector)
                    continue
                with patch("qasensei_v2.planner.transport._http_post_json") as sender:
                    if "error" in want:
                        with self.assertRaises(QAError) as refusal:
                            resolve_stage_route(
                                native, stage, env=env, shared_config=shared,
                                advisory_ids=tuple(vector.get("registeredStageIds", [])),
                                invocation=vector.get("invocation"), require_credentials=False,
                            )
                        kind = want["error"]
                        if kind == "stage_id_collision":
                            self.assertEqual(refusal.exception.code, "routing_stage_collision")
                        else:
                            self.assertEqual(refusal.exception.code, "llm_route_unconfigured")
                            if kind != "llm_route_unconfigured":
                                self.assertEqual(refusal.exception.details["reason"], kind)
                        sender.assert_not_called()
                    else:
                        route = resolve_stage_route(
                            native, stage, env=env, shared_config=shared,
                            invocation=vector.get("invocation"), require_credentials=False,
                        )
                        self.assertEqual((route["provider"], route["model"]), (want["provider"], want["model"]))
                        self.assertEqual(route["route_sources"], {
                            "provider": want.get("provider_source", want.get("source")),
                            "model": want.get("model_source", want.get("source")),
                        })
                        sender.assert_not_called()

    def _assert_no_model_cli(self):
        from test_planner_stage_manifests_profiles import _stage_payload, _story, _subject
        from qasensei_v2.planner.workflow import run_planning_workflow

        def fake(route, messages):
            request = json.loads(messages[-1]["content"])
            payload = json.loads(_stage_payload(request["payload_schema"], request["input"]))
            if request["payload_schema"] == "sensei.qa.verification-plan/1.0":
                payload["boundary_obligations"] = []
            return json.dumps(payload), route["model"], {
                "input_tokens": 1, "output_tokens": 1, "total_tokens": 2,
                "cost_usd": None, "known": True,
            }

        env = {key: value for key, value in os.environ.items() if not key.startswith("SENSEI_")}
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            native = {
                "schema": NATIVE["schema"],
                "default_route": {"provider": "local-ollama", "model": "fixture-selected"},
            }
            result = run_planning_workflow(
                request_id="no-obligation", operation_id="op-input", subject=_subject(),
                story_input=_story(), qualified_profiles=["installed-package/1"],
                planner_config=native, out_dir=root / "previous", transport_fn=fake,
            )
            self.assertEqual(result["manifest"]["total_model_calls"], 2)
            subject = root / "subject.json"
            subject.write_text(json.dumps(_subject()), encoding="utf-8")
            verification = root / "previous" / "stage-verification.json"
            for subcommand, additional in (("plan-integration", []), ("plan-formal", ["--not-requested"])):
                result = subprocess.run(
                    [*_cli(), subcommand, "--subject", str(subject),
                     "--verification", str(verification), *additional],
                    cwd=root, env=env, capture_output=True, text=True,
                )
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                payload = json.loads(result.stdout)
                self.assertEqual(payload["status"], "not_applicable")
                self.assertEqual(payload["route"]["calls"], 0)

    def _assert_replay(self, vector):
        from unittest.mock import patch
        from test_planner_stage_manifests_profiles import _fake_transport, _story, _subject
        from qasensei_v2.planner.acceptance import run_acceptance_stage
        from qasensei_v2.planner import replay_stage_artifact

        admitted = resolve_stage_route(
            None, "acceptance", invocation=vector["admitted"], env={}, require_credentials=False,
        )
        capture = []
        artifact = run_acceptance_stage(
            request_id="replay", operation_id="op-replay", attempt_id="att-original",
            subject=_subject(), story_input=_story(), route=admitted,
            transport_fn=_fake_transport(capture),
        )
        self.assertEqual(len(capture), 1)
        with tempfile.TemporaryDirectory() as td, patch.dict(os.environ, vector["env_after_admission"]), patch(
            "qasensei_v2.planner.transport._http_post_json"
        ) as sender:
            path = Path(td) / "original.json"
            path.write_text(json.dumps(artifact), encoding="utf-8")
            result = replay_stage_artifact(path, expected_stage="acceptance")
            sender.assert_not_called()
            self.assertEqual(result["artifact_digest"], artifact["artifact_digest"])
            self.assertEqual(artifact["route"]["provider"], vector["expect"]["provider"])
            self.assertEqual(artifact["route"]["requested_model"], vector["expect"]["model"])


class AdapterAndBindingTests(unittest.TestCase):
    def test_first_party_protocol_with_dummy_response(self):
        from unittest.mock import patch
        from qasensei_v2.planner.transport import _default_transport_call

        route = resolve_stage_route(
            NATIVE, "acceptance", env={
                "SENSEI_PROVIDER": "openai-compatible", "SENSEI_MODEL": "selected-model",
            }, require_credentials=False,
        )
        mock_response = {"choices": [{"message": {"content": "{}"}}], "model": "observed-model",
                         "usage": {"prompt_tokens": 3, "completion_tokens": 5, "total_tokens": 8}}
        with patch.dict(os.environ, {"OPENAI_API_KEY": "test-placeholder-only"}, clear=True), patch(
            "qasensei_v2.planner.transport._http_post_json", return_value=mock_response,
        ) as fake:
            content, observed, usage = _default_transport_call({**route, "max_tokens": 250}, [])
            _default_transport_call({
                **route, "base_url": "http://127.0.0.1:8080/v1", "credential_env": None, "max_tokens": 250,
            }, [])
        direct, custom = [call.args for call in fake.call_args_list]
        self.assertEqual(direct[0], "https://api.openai.com/v1/chat/completions")
        self.assertEqual(direct[1]["model"], "selected-model")
        self.assertEqual(direct[1]["max_completion_tokens"], 250)
        self.assertNotIn("temperature", direct[1])
        self.assertNotIn("max_tokens", direct[1])
        self.assertEqual(custom[0], "http://127.0.0.1:8080/v1/chat/completions")
        self.assertEqual(custom[1]["temperature"], 0)
        self.assertEqual(custom[1]["max_tokens"], 250)
        self.assertEqual((content, observed, usage["total_tokens"]), ("{}", "observed-model", 8))

    def test_same_host_endpoint_change_refused_on_live_resume(self):
        from test_planner_stage_manifests_profiles import _contracts, _fake_transport, _planner_config, _story, _subject
        from qasensei_v2.planner.workflow import run_planning_workflow

        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "checkpoint"
            common = dict(
                request_id="route", operation_id="op-route", subject=_subject(),
                story_input=_story(), qualified_profiles=["installed-package/1"],
                interface_contracts=_contracts(), out_dir=root,
            )
            first = run_planning_workflow(
                **common, planner_config=_planner_config("http://127.0.0.1:11434/first"),
                transport_fn=_fake_transport([]),
            )
            self.assertEqual(first["manifest"]["total_model_calls"], 3)
            calls = []
            with self.assertRaises(QAError) as held:
                run_planning_workflow(
                    **common, planner_config=_planner_config("http://127.0.0.1:11434/second"),
                    resume=True, transport_fn=_fake_transport(calls),
                )
            self.assertEqual(held.exception.code, "llm_route_changed")
            self.assertEqual(calls, [])

    def test_live_recipe_missing_accepted_route_fails_without_transport(self):
        from test_planner_stage_manifests_profiles import _fake_transport, _story, _subject
        from qasensei_v2.planner.workflow import run_planning_workflow
        from unittest.mock import patch

        calls = []
        with patch.dict(os.environ, {}, clear=True), self.assertRaises(QAError) as refusal:
            run_planning_workflow(
                request_id="no-route", operation_id="op-no-route", subject=_subject(),
                story_input=_story(), qualified_profiles=["installed-package/1"],
                transport_fn=_fake_transport(calls),
            )
        self.assertEqual(refusal.exception.code, "llm_route_unconfigured")
        self.assertEqual(calls, [])


class ReasoningRoutingTests(unittest.TestCase):
    def test_portable_precedence_and_explicit_first_party_effort(self):
        config = {"schema": 1, "llm": {
            "default": {"provider": "openai-compatible", "model": "gpt-6.3-astra", "reasoning": "low"},
            "tools": {"qa": {"default": {"reasoning": "medium"}}},
        }}
        route = resolve_stage_route(None, "acceptance", shared_config=config, env={
            "SENSEI_REASONING": "low", "SENSEI_QA_REASONING": "medium", "SENSEI_QA_ACCEPTANCE_REASONING": "high",
        }, require_credentials=False)
        self.assertEqual(route["reasoning"], "high")
        self.assertEqual(route["request_options"], {"reasoning_effort": "high"})
        self.assertEqual(route["route_sources"]["reasoning"], "env.stage")
        explicit = resolve_stage_route(
            None, "acceptance", shared_config=config, env={"SENSEI_QA_ACCEPTANCE_REASONING": "high"},
            invocation={"reasoning": "xhigh"}, require_credentials=False,
        )
        self.assertEqual(explicit["request_options"], {"reasoning_effort": "xhigh"})
        self.assertEqual(explicit["route_sources"]["reasoning"], "invocation")

    def test_unsupported_reasoning_refuses_without_dispatch(self):
        from unittest.mock import patch
        from test_planner_stage_manifests_profiles import _fake_transport, _story, _subject
        from qasensei_v2.planner.workflow import run_planning_workflow

        calls = []
        with patch.dict(os.environ, {
            "SENSEI_PROVIDER": "openai-compatible", "SENSEI_MODEL": "gpt-6.2-sol", "SENSEI_REASONING": "off",
        }, clear=True), self.assertRaises(QAError) as refusal:
            run_planning_workflow(
                request_id="unsupported-effort", operation_id="op-unsupported-effort",
                subject=_subject(), story_input=_story(), qualified_profiles=["installed-package/1"],
                transport_fn=_fake_transport(calls),
            )
        self.assertEqual(refusal.exception.code, "unsupported_reasoning")
        self.assertEqual(calls, [])

    def test_native_qualified_profile_and_conflict(self):
        from qasensei_v2.contracts import validate_v2

        native = {"schema": NATIVE["schema"], "default_route": {
            "provider": "openai-compatible", "model": "gpt-6.3-astra", "base_url": "https://api.openai.com/v1",
            "reasoning_capabilities": ["low", "medium", "high"],
            "provider_options": {"openai-compatible": {"reasoning_effort": "high"}},
        }}
        validate_v2("planner-config", native)
        route = resolve_stage_route(native, "acceptance", env={"SENSEI_REASONING": "high"}, require_credentials=False)
        self.assertEqual(route["request_options"], {"reasoning_effort": "high"})
        with self.assertRaises(QAError) as refusal:
            resolve_stage_route(native, "acceptance", env={"SENSEI_REASONING": "low"}, require_credentials=False)
        self.assertEqual(refusal.exception.code, "reasoning_conflict")
        switched_model = resolve_stage_route(native, "acceptance", env={
            "SENSEI_MODEL": "different-model",
        }, require_credentials=False)
        self.assertNotIn("request_options", switched_model)
        self.assertEqual(switched_model["reasoning_dropped"], [
            {"field": "provider_options", "source": "native.tool", "reason": "different_route"},
        ])
        switched = resolve_stage_route(native, "acceptance", env={
            "SENSEI_PROVIDER": "local-ollama", "SENSEI_MODEL": "local-model",
        })
        self.assertNotIn("request_options", switched)

    def test_custom_or_ollama_self_assertion_cannot_grant_reasoning(self):
        from unittest.mock import patch

        for provider, base_url, model, capability in (
            ("openai-compatible", "https://third-party.invalid/v1", "gpt-6.3-astra", "low"),
            ("cloud-ollama", "https://ollama.com/api", "deepseek-v4.1-flash:1214", "low"),
        ):
            with self.subTest(provider=provider), patch("qasensei_v2.planner.transport._http_post_json") as sender:
                with self.assertRaises(QAError) as refusal:
                    resolve_stage_route({"schema": NATIVE["schema"], "default_route": {
                        "provider": provider, "model": model, "base_url": base_url,
                        "reasoning_capabilities": [capability],
                    }}, "acceptance", env={"SENSEI_REASONING": "low"}, require_credentials=False)
                self.assertEqual(refusal.exception.code, "unsupported_reasoning")
                sender.assert_not_called()

    def test_installed_yaml_off_and_native_invocation_option(self):
        env = {key: value for key, value in os.environ.items() if not key.startswith("SENSEI_")}
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / ".sensei.yml").write_text(
                "schema: 1\nllm: {default: {provider: openai-compatible, model: gpt-5.1, reasoning: off}}\n",
                encoding="utf-8",
            )
            result = subprocess.run(
                [*_cli(), "planner-validate-config", "--stage", "acceptance", "--allow-missing-credentials",
                 "--provider-options", '{"openai-compatible": {"reasoning_effort": "none"}}'],
                cwd=root, env=env, capture_output=True, text=True,
            )
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            route = json.loads(result.stdout)["resolved_route"]
            self.assertEqual(route["reasoning"], "off")
            self.assertEqual(route["route_sources"]["reasoning"], "shared.global")
            self.assertEqual(route["route_sources"]["provider_options"], "invocation")
            for invalid in ("false", "unlisted"):
                with self.subTest(value=invalid):
                    (root / ".sensei.yml").write_text(
                        f"schema: 1\nllm: {{default: {{provider: openai-compatible, model: gpt-5.1, reasoning: {invalid}}}}}\n",
                        encoding="utf-8",
                    )
                    refused = subprocess.run(
                        [*_cli(), "planner-validate-config", "--stage", "acceptance", "--allow-missing-credentials"],
                        cwd=root, env=env, capture_output=True, text=True,
                    )
                    self.assertNotEqual(refused.returncode, 0)
                    self.assertIn("invalid_routing_config", refused.stdout + refused.stderr)

    def test_unset_reasoning_is_not_transmitted(self):
        route = resolve_stage_route(None, "verification", env={
            "SENSEI_PROVIDER": "openai-compatible", "SENSEI_MODEL": "unqualified-model-alias",
            "SENSEI_REASONING": " ",
        }, require_credentials=False)
        self.assertNotIn("reasoning", route)
        self.assertNotIn("request_options", route)

    def test_portable_reasoning_uses_capabilities_of_overridden_model(self):
        shared = {"schema": 1, "llm": {"default": {"reasoning": "high"}}}
        env = {"SENSEI_PROVIDER": "openai-compatible", "SENSEI_MODEL": "gpt-6.2-sol"}
        route = resolve_stage_route(None, "formal", shared_config=shared,
                                    env={**env, "SENSEI_QA_FORMAL_MODEL": "gpt-6.3-astra"}, require_credentials=False)
        self.assertEqual(route["route_sources"]["reasoning"], "shared.global")
        self.assertEqual(route["request_options"], {"reasoning_effort": "high"})
        with self.assertRaises(QAError) as refusal:
            resolve_stage_route(None, "formal", shared_config=shared,
                                env={**env, "SENSEI_QA_FORMAL_MODEL": "unknown-alias"}, require_credentials=False)
        self.assertEqual(refusal.exception.code, "unsupported_reasoning")

    def test_staged_provider_switch_drops_intent_from_previously_bound_tuple(self):
        shared = {"schema": 1, "llm": {"default": {
            "provider": "cloud-ollama", "model": "previous-model", "reasoning": "high",
            "provider_options": {"cloud-ollama": {"think": "high"}},
        }}}
        route = resolve_stage_route(None, "acceptance", shared_config=shared, env={
            "SENSEI_QA_ACCEPTANCE_PROVIDER": "openai-compatible", "SENSEI_QA_ACCEPTANCE_MODEL": "gpt-5.1",
        }, require_credentials=False)
        self.assertNotIn("request_options", route)
        self.assertEqual(route["reasoning_dropped"], [
            {"field": "reasoning", "source": "shared.global", "reason": "different_route"},
            {"field": "provider_options", "source": "shared.global", "reason": "different_route"},
        ])

    def test_reasoning_change_refuses_live_resume_before_transport(self):
        from unittest.mock import patch
        from test_planner_stage_manifests_profiles import _contracts, _fake_transport, _story, _subject
        from qasensei_v2.planner.workflow import run_planning_workflow

        native = {"schema": NATIVE["schema"], "default_route": {
            "provider": "openai-compatible", "model": "gpt-6.3-astra", "base_url": "https://api.openai.com/v1",
            "reasoning_capabilities": ["low", "high"],
        }}
        with tempfile.TemporaryDirectory() as td:
            common = dict(
                request_id="effort-resume", operation_id="op-effort-resume", subject=_subject(),
                story_input=_story(), qualified_profiles=["installed-package/1"],
                interface_contracts=_contracts(), out_dir=Path(td) / "output", planner_config=native,
            )
            with patch.dict(os.environ, {"SENSEI_REASONING": "low", "OPENAI_API_KEY": "dummy"}, clear=True):
                first = run_planning_workflow(**common, transport_fn=_fake_transport([]))
            self.assertEqual(first["manifest"]["total_model_calls"], 3)
            calls = []
            with patch.dict(os.environ, {"SENSEI_REASONING": "high", "OPENAI_API_KEY": "dummy"}, clear=True), self.assertRaises(QAError) as refusal:
                run_planning_workflow(**common, resume=True, transport_fn=_fake_transport(calls))
            self.assertEqual(refusal.exception.code, "llm_route_changed")
            self.assertEqual(calls, [])

    def test_native_reasoning_wire_binding_stays_unchanged_on_repair(self):
        from unittest.mock import patch
        from test_planner_stage_manifests_profiles import _stage_payload, _story, _subject
        from qasensei_v2.planner.acceptance import run_acceptance_stage

        seen = []

        def sender(route, messages):
            seen.append(route["request_options"]["reasoning_effort"])
            route["request_options"]["reasoning_effort"] = "wrong-mutated"
            os.environ["SENSEI_REASONING"] = "high"
            input_packet = json.loads(messages[-1]["content"])
            content = "bad JSON" if len(seen) == 1 else _stage_payload(
                input_packet["payload_schema"], input_packet["input"],
            )
            return content, "gpt-6.3-astra", {
                "input_tokens": 1, "output_tokens": 1, "total_tokens": 2, "known": True,
            }

        native = {"schema": NATIVE["schema"], "default_route": {
            "provider": "openai-compatible", "model": "gpt-6.3-astra", "base_url": "https://api.openai.com/v1",
            "reasoning_capabilities": ["low", "high"],
        }}
        with patch.dict(os.environ, {"SENSEI_REASONING": "low", "OPENAI_API_KEY": "dummy"}, clear=True):
            artifact = run_acceptance_stage(
                request_id="effort-repair", operation_id="op-effort-repair", attempt_id="att-effort-repair",
                subject=_subject(), story_input=_story(), route=resolve_stage_route(native, "acceptance"),
                transport_fn=sender,
            )
        self.assertEqual(seen, ["low", "low"])
        self.assertEqual(artifact["route"]["repair_attempts"], 1)


class RouteAdmissionRegressionTests(unittest.TestCase):
    def test_incompatible_pairs_refuse_before_dispatch_regardless_of_source(self):
        from unittest.mock import patch

        for provider, model in (
            ("cloud-ollama", "gpt-4o-mini"),
            ("local-ollama", "gpt-6.3-astra"),
            ("local-ollama", "deepseek-v4.1-flash:1214-cloud"),
            ("local-ollama", "deepseek-v4.1-flash:cloud"),
        ):
            pair = {"provider": provider, "model": model}
            for kwargs in (
                {"invocation": pair},
                {"shared_config": {"schema": 1, "llm": {"default": pair}}},
                {"env": {"SENSEI_PROVIDER": provider, "SENSEI_MODEL": model}},
                {"env": {"SENSEI_PROVIDER": provider, "SENSEI_QA_ACCEPTANCE_MODEL": model}},
            ):
                with self.subTest(pair=pair, inputs=kwargs), patch.dict(os.environ, {}, clear=True), patch(
                    "qasensei_v2.planner.transport._http_post_json",
                ) as sender:
                    with self.assertRaises(QAError) as refused:
                        resolve_stage_route(None, "acceptance", require_credentials=False, **kwargs)
                    self.assertEqual(refused.exception.code, "llm_route_unconfigured")
                    self.assertEqual(refused.exception.details["reason"], "incompatible_model")
                    sender.assert_not_called()

    def test_native_validation_and_invocation_agree_on_incompatible_pairs(self):
        from qasensei_v2.planner import validate_planner_config

        for provider, model in (
            ("local-ollama", "deepseek-v4.1-flash:1214-cloud"),
            ("cloud-ollama", "gpt-4.1-mini"),
            ("cloud-ollama", "unconfigured"),
            ("local-ollama", "none"),
        ):
            with self.subTest(model=model):
                pair = {"provider": provider, "model": model}
                with self.assertRaises(QAError) as invalid:
                    validate_planner_config({"schema": NATIVE["schema"], "default_route": pair})
                self.assertEqual(invalid.exception.code, "invalid_routing_config")
                with self.assertRaises(QAError) as refused:
                    resolve_stage_route(None, "formal", env={}, invocation=pair, require_credentials=False)
                self.assertEqual(refused.exception.details["reason"], "incompatible_model")

    def test_option_only_layer_stays_with_its_inherited_model(self):
        shared = {"schema": 1, "llm": {
            "default": {"provider": "openai-compatible", "model": "gpt-5.1"},
            "tools": {"qa": {"default": {
                "provider_options": {"openai-compatible": {"reasoning_effort": "none"}},
            }}},
        }}
        original = resolve_stage_route(None, "acceptance", shared_config=shared, env={}, require_credentials=False)
        self.assertEqual(original["request_options"], {"reasoning_effort": "none"})
        changed = resolve_stage_route(None, "acceptance", shared_config=shared, env={
            "SENSEI_QA_ACCEPTANCE_MODEL": "gpt-6.2-sol", "SENSEI_REASONING": "medium",
        }, require_credentials=False)
        self.assertEqual(changed["request_options"], {"reasoning_effort": "medium"})
        self.assertEqual(changed["reasoning_dropped"], [
            {"field": "provider_options", "source": "shared.tool", "reason": "different_route"},
        ])

    def test_unknown_qa_option_adapters_fail_without_affecting_other_tools(self):
        options = {"openai-compatble": {"reasoning_effort": "medium"}}
        pair = {"provider": "openai-compatible", "model": "gpt-6.2-sol"}
        bad = {**pair, "provider_options": options}
        for kwargs in (
            {"shared_config": {"schema": 1, "llm": {"tools": {"qa": {"default": bad}}}}},
            {"shared_config": {"schema": 1, "llm": {"default": bad}}},
            {"invocation": {**pair, "provider_options": {
                **options, "openai-compatible": {"reasoning_effort": "medium"},
            }}},
        ):
            with self.subTest(kwargs=kwargs):
                with self.assertRaises(QAError) as refusal:
                    resolve_stage_route(None, "acceptance", env={}, require_credentials=False, **kwargs)
                self.assertEqual(refusal.exception.code, "invalid_routing_config")
        shared = {"schema": 1, "llm": {"tools": {
            "qa": {"default": pair},
            "code": {"default": {"provider": "codex", "provider_options": {"codex": {"effort": "high"}}}},
        }}}
        result = resolve_stage_route(None, "acceptance", env={}, shared_config=shared, require_credentials=False)
        self.assertNotIn("request_options", result)

    def test_standalone_effort_is_bound_to_success_hold_and_offline_replay(self):
        from copy import deepcopy
        from unittest.mock import patch
        from qasensei_v2.contracts import validate_v2
        from qasensei_v2.planner import replay_stage_artifact, verify_stage_output
        from qasensei_v2.planner.acceptance import run_acceptance_stage
        from test_planner_stage_manifests_profiles import _fake_transport, _story, _subject

        def run(level=None, *, hold=False):
            invocation = {"provider": "openai-compatible", "model": "gpt-6.3-astra"}
            if level:
                invocation["reasoning"] = level
            route = resolve_stage_route(None, "acceptance", env={}, invocation=invocation, require_credentials=False)

            def sender(admitted, messages):
                raw, observed, usage = _fake_transport([])(admitted, messages)
                return ("{}" if hold else raw), observed, usage

            return run_acceptance_stage(
                request_id="receipt", operation_id="op-receipt", attempt_id="att-receipt",
                subject=_subject(), story_input=_story(), route=route, transport_fn=sender,
            )

        low, high, held, legacy = run("low"), run("high"), run("high", hold=True), run()
        self.assertEqual(low["output_digest"], high["output_digest"])
        self.assertNotEqual(low["artifact_digest"], high["artifact_digest"])
        self.assertEqual(held["status"], "hold")
        self.assertNotIn("reasoning", legacy["route"])
        for artifact in (low, high, held, legacy):
            validate_v2("stage-output", artifact)
            if artifact is not legacy:
                receipt = artifact["route"]["reasoning"]
                self.assertEqual(receipt["reasoning_effort"], "low" if artifact is low else "high")
                self.assertEqual(receipt["profile"], "openai.chat.text.v1")
                self.assertEqual(receipt["catalog_sha256"], "a7242fc947f456945a5566251934fd3379f4e5b0bea9aaaaadbe14203fbf416f")
            with tempfile.TemporaryDirectory() as td, patch.dict(os.environ, {"SENSEI_REASONING": "off"}), patch(
                "qasensei_v2.planner.reasoning._catalog", side_effect=AssertionError("replay re-resolved"),
            ):
                path = Path(td) / "artifact.json"
                path.write_text(json.dumps(artifact), encoding="utf-8")
                replay = replay_stage_artifact(path)
                self.assertEqual(replay["route"], artifact["route"])
                self.assertEqual(replay["model_calls_dispatched"], 0)
        changed = deepcopy(low)
        changed["route"]["reasoning"]["reasoning_effort"] = "high"
        with self.assertRaises(QAError) as refusal:
            verify_stage_output(changed)
        self.assertEqual(refusal.exception.code, "digest_mismatch")
        changed["route"]["reasoning"]["unknown"] = True
        with self.assertRaises(QAError) as refusal:
            verify_stage_output(changed)
        self.assertEqual(refusal.exception.code, "invalid_envelope")


class RepositoryDefaultTests(unittest.TestCase):
    def test_versioned_defaults_cover_registered_stages_and_remain_checkout_local(self):
        defaults = Path(__file__).resolve().parents[1] / ".sensei.yml"
        contents = defaults.read_bytes()
        env = {key: value for key, value in os.environ.items() if not key.startswith("SENSEI_")}
        with tempfile.TemporaryDirectory() as td:
            outside = Path(td)
            root = outside / "qa-checkout"
            root.mkdir()
            (root / ".git").mkdir()
            (root / ".sensei.yml").write_bytes(contents)
            expected = {
                stage: "deepseek-v4.1-flash:1214"
                for stage in ("acceptance", "verification", "integration", "formal", "failure-analysis")
            }
            for stage, model in expected.items():
                with self.subTest(stage=stage):
                    result = subprocess.run(
                        [*_cli(), "planner-validate-config", "--stage", stage, "--allow-missing-credentials"],
                        cwd=root, env=env, capture_output=True, text=True,
                    )
                    self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                    route = json.loads(result.stdout)["resolved_route"]
                    self.assertEqual((route["provider"], route["model"]), ("cloud-ollama", model))
                    self.assertNotIn("request_options", route)
                    self.assertEqual(route["base_url"], "https://ollama.com/api")
            local_example = defaults.parent / "docs/qa-local.sensei.yml"
            local = subprocess.run(
                [*_cli(), "planner-validate-config", "--stage", "integration", "--sensei-config", str(local_example)],
                cwd=root, env=env, capture_output=True, text=True,
            )
            self.assertEqual(local.returncode, 0, local.stdout + local.stderr)
            local_route = json.loads(local.stdout)["resolved_route"]
            self.assertEqual((local_route["provider"], local_route["model"]), ("local-ollama", "qwen2.5-coder:14b"))
            check = subprocess.run(
                [*_cli(), "planner-validate-config", "--stage", "integration", "--allow-missing-credentials"],
                cwd=root, env={**env, "SENSEI_PROVIDER": "openai-compatible", "SENSEI_MODEL": "gpt-6.2-sol"},
                capture_output=True, text=True,
            )
            self.assertEqual(check.returncode, 0, check.stdout + check.stderr)
            route = json.loads(check.stdout)["resolved_route"]
            self.assertEqual((route["provider"], route["model"]), ("openai-compatible", "gpt-6.2-sol"))
            overlay = root / "overlay.json"
            overlay.write_text(json.dumps({
                "schema": "sensei.qa.workflow-overlay/1.0", "base": "qa-default/1", "add": [{
                    "id": "edge-cases", "kind": "qa-advice/1", "before": "verification",
                    "reads": ["acceptance.criteria"], "feeds": "verification.advice",
                }],
            }), encoding="utf-8")
            explain = subprocess.run(
                [*_cli(), "workflow-explain", "--workflow", str(overlay)],
                cwd=root, env=env, capture_output=True, text=True,
            )
            self.assertEqual(explain.returncode, 0, explain.stdout + explain.stderr)
            plan = json.loads(explain.stdout)
            self.assertEqual(plan["model_calls_dispatched"], 0)
            self.assertEqual([entry["id"] for entry in plan["stages"]], [
                "acceptance", "edge-cases", "verification", "integration",
            ])
            self.assertEqual(plan["stages"][1]["route"]["model"], "deepseek-v4.1-flash:1214")
            missing = subprocess.run(
                [*_cli(), "planner-validate-config", "--stage", "acceptance"],
                cwd=outside, env=env, capture_output=True, text=True,
            )
            self.assertNotEqual(missing.returncode, 0)
            self.assertIn("llm_route_unconfigured", missing.stdout + missing.stderr)


class CapabilityConformanceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from hashlib import sha256
        from importlib.resources import files

        path = Path(__file__).resolve().parents[1] / "fixtures/llm-routing/provider-capability-vectors-v1.json"
        raw = path.read_bytes()
        if sha256(raw).hexdigest() != "d49e6896b76b09d17744ce65bc9dd88f54b549d54516be0acd12f1e40cdc1935":
            raise AssertionError("shared capability vectors changed")
        catalog = files("qasensei_v2.planner").joinpath("provider-capabilities-v1.json").read_bytes()
        if sha256(catalog).hexdigest() != "a7242fc947f456945a5566251934fd3379f4e5b0bea9aaaaadbe14203fbf416f":
            raise AssertionError("packaged shared capability catalog changed")
        cls.suite = json.loads(raw)

    def test_shared_wire_vectors_at_the_actual_qa_transport_boundary(self):
        from unittest.mock import patch
        from qasensei_v2.planner.transport import _default_transport_call

        self.assertEqual(self.suite["schema"], "sensei.provider-capability-vectors/1")
        self.assertEqual(len(self.suite["wire"]), 18)
        for vector in self.suite["wire"]:
            with self.subTest(vector=vector["id"]), patch.dict(
                os.environ, {"OPENAI_API_KEY": "test-placeholder-only"}, clear=True,
            ), patch("qasensei_v2.planner.transport._http_post_json") as sender:
                want = vector["expect"]
                invocation = {
                    **({"model": vector["model"]} if vector["model"] else {}),
                    **({"reasoning": vector["reasoning"]} if "reasoning" in vector else {}),
                }
                if "native_logical_effort" in vector:
                    invocation["provider_options"] = {"openai-compatible": {
                        "reasoning_effort": vector["native_logical_effort"],
                    }}
                if vector["profile"] != "openai.chat.text.v1":
                    # QA has only the Chat adapter. Its public resolver must
                    # refuse an explicit Responses profile, not substitute Chat.
                    with self.assertRaises(QAError) as refusal:
                        resolve_stage_route(None, "acceptance", env={}, invocation={
                            "provider": vector["profile"], **invocation,
                        }, require_credentials=False)
                    self.assertIn(refusal.exception.code, {"invalid_routing_config", "llm_route_unconfigured"})
                    sender.assert_not_called()
                    continue

                config = None
                if "endpoint_origin" in vector:
                    config = {"schema": NATIVE["schema"], "default_route": {
                        "provider": "openai-compatible", "model": vector["model"],
                        "base_url": f"{vector['endpoint_origin']}/v1",
                    }}
                else:
                    invocation["provider"] = "openai-compatible"
                if "outcome" in want:
                    with self.assertRaises(QAError) as refusal:
                        resolve_stage_route(config, "acceptance", env={}, invocation=invocation,
                                            require_credentials=False)
                    expected = {
                        "unsupported_option": {"unsupported_reasoning", "invalid_routing_config"},
                        "option_conflict": {"reasoning_conflict"},
                        "not_first_party_or_unqualified": {"unsupported_reasoning"},
                        "missing_route": {"llm_route_unconfigured"},
                    }
                    self.assertIn(refusal.exception.code, expected[want["outcome"]])
                    sender.assert_not_called()
                    continue
                route = resolve_stage_route(config, "acceptance", env={}, invocation=invocation,
                                            require_credentials=False)
                sender.return_value = {
                    "choices": [{"message": {"content": "{}"}}], "model": vector["model"],
                    "usage": {"prompt_tokens": 1, "completion_tokens": 2, "total_tokens": 3},
                }
                _default_transport_call({**route, "max_tokens": 400}, [])
                url, request = sender.call_args.args
                self.assertEqual(url, "https://api.openai.com/v1/chat/completions")
                self.assertEqual(request["max_completion_tokens"], 400)
                self.assertEqual(request["model"], vector["model"])
                if "wire_path" in want:
                    self.assertEqual(request[want["wire_path"]], want["wire_value"])
                    self.assertEqual(route["reasoning_capability"]["profile"], vector["profile"])
                    self.assertEqual(route["reasoning_capability"]["status"], "documented-contract-not-live-qualified")
                else:
                    self.assertNotIn("reasoning_capability", route)
                for key in want.get("omit", []):
                    self.assertNotIn(key, request)

    def test_shared_resolution_vectors_through_qa_public_seams(self):
        from unittest.mock import patch
        from qasensei_v2.planner.repository_routing import load_repository_routing

        self.assertEqual(len(self.suite["resolution"]), 5)
        for vector in self.suite["resolution"]:
            def alias(provider):
                return "openai-compatible" if provider == "openai" else provider

            with self.subTest(vector=vector["id"]), patch("qasensei_v2.planner.transport._http_post_json") as sender:
                if "layers_low_to_high" in vector:
                    env = {}
                    shared = None
                    for record in vector["layers_low_to_high"]:
                        values = {key: value for key, value in record.items() if key != "source"}
                        if "provider" in values:
                            values["provider"] = alias(values["provider"])
                        if "provider_options" in values:
                            values["provider_options"] = {alias(k): v for k, v in values["provider_options"].items()}
                        if record["source"] == "shared.global":
                            shared = {"schema": 1, "llm": {"default": values}}
                        else:
                            prefix = "SENSEI_QA_ACCEPTANCE" if record["source"] == "env.stage" else "SENSEI"
                            env.update({f"{prefix}_{key.upper()}": value for key, value in values.items()})
                    route = resolve_stage_route(None, "acceptance", env=env, shared_config=shared,
                                                require_credentials=False)
                    want = vector["expect"]
                    self.assertEqual(route.get("reasoning"), want["reasoning"])
                    if want.get("forbid_native_effort"):
                        self.assertNotIn("request_options", route)
                    if want.get("discarded_source"):
                        self.assertTrue(any(item["source"] == want["discarded_source"]
                                            for item in route["reasoning_dropped"]))
                    if want.get("source"):
                        self.assertEqual(route["route_sources"]["reasoning"], want["source"])
                elif vector["id"] == "off-string-vs-false":
                    with tempfile.TemporaryDirectory() as td:
                        path = Path(td) / ".sensei.yml"
                        for source, want in zip(vector["inputs"], vector["expect"], strict=True):
                            path.write_text(
                                "schema: 1\nllm:\n  default:\n    provider: openai-compatible\n"
                                f"    model: gpt-5.1\n    {source}\n", encoding="utf-8",
                            )
                            if want == "typed_error_no_calls":
                                with self.assertRaises(QAError) as refusal:
                                    load_repository_routing(path)
                                self.assertEqual(refusal.exception.code, "invalid_routing_config")
                            else:
                                route = resolve_stage_route(None, "acceptance", env={},
                                                            shared_config=load_repository_routing(path),
                                                            require_credentials=False)
                                self.assertEqual(route["reasoning"], want)
                else:
                    self.assertEqual(vector["id"], "retained-operation")
                    RoutingConformanceTests._assert_replay(self, {
                        "admitted": {"provider": "openai-compatible", "model": "gpt-6.2-sol", "reasoning": "medium"},
                        "env_after_admission": {"SENSEI_REASONING": "off", "SENSEI_MODEL": "different-model"},
                        "expect": {"provider": "openai-compatible", "model": "gpt-6.2-sol"},
                    })
                sender.assert_not_called()


class NativeApiRoutesTests(unittest.TestCase):
    def test_first_party_openai_has_disjoint_binding_and_legacy_digest(self):
        from qasensei_v2.planner.routing import route_identity
        opts = dict(env={}, require_credentials=False)
        first = resolve_stage_route(None, "verification", invocation={
            "provider": "openai", "model": "gpt-6.2-sol", "reasoning": "medium",
        }, **opts)
        self.assertEqual(first["base_url"], "https://api.openai.com/v1")
        self.assertEqual(first["credential_env"], "OPENAI_API_KEY")
        self.assertEqual(first["request_options"], {"reasoning_effort": "medium"})
        legacy = resolve_stage_route(None, "verification", invocation={
            "provider": "openai-compatible", "model": "gpt-6.2-sol", "reasoning": "medium",
        }, **opts)
        self.assertEqual(legacy["request_options"], first["request_options"])
        self.assertNotEqual(route_identity(first), route_identity(legacy))
        from unittest.mock import patch
        from qasensei_v2.planner.transport import _default_transport_call
        first = {**first, "max_tokens": 222}
        reply = {"model": first["model"], "choices": [{"finish_reason": "stop", "message": {"content": "{}"}}]}
        with patch.dict(os.environ, {"OPENAI_API_KEY": "test-key"}), patch(
            "qasensei_v2.planner.transport._http_post_json", return_value=reply,
        ) as sender:
            self.assertEqual(_default_transport_call(first, [])[2]["finish_reason"], "stop")
            self.assertEqual(sender.call_args.args[0], "https://api.openai.com/v1/chat/completions")
            self.assertEqual(sender.call_args.args[1]["max_completion_tokens"], 222)
            self.assertNotIn("temperature", sender.call_args.args[1])
            self.assertNotIn("max_tokens", sender.call_args.args[1])
        with self.assertRaises(QAError) as missing:
            resolve_stage_route(None, "verification", env={"GEMINI_API_KEY": "fixture"},
                                invocation={"provider": "openai", "model": "gpt-6.2-sol"})
        self.assertEqual(missing.exception.code, "missing_credentials")
        for fields in ({"base_url": "https://custom.example/v1"}, {"credential_env": "ROUTER_KEY"}):
            with self.subTest(fields=fields), self.assertRaises(QAError) as refusal:
                resolve_stage_route({"schema": NATIVE["schema"], "default_route": {
                    "provider": "openai", "model": "gpt-6.2-sol", **fields,
                }}, "verification", **opts)
            self.assertEqual(refusal.exception.code, "invalid_routing_config")

    def test_installed_entry_point_preflights_api_routes_and_unknown_reasoning(self):
        with tempfile.TemporaryDirectory() as td:
            for provider, model, endpoint in (
                ("openai", "gpt-6.2-sol", "api.openai.com"),
                ("gemini", "gemini-3.5-flash", "generativelanguage.googleapis.com"),
                ("openrouter", "deepseek/deepseek-v4.1-flash", "openrouter.ai"),
            ):
                with self.subTest(provider=provider):
                    child_env = {key: value for key, value in os.environ.items()
                                 if not key.startswith("SENSEI_") and key not in
                                 {"OPENAI_API_KEY", "GEMINI_API_KEY", "OPENROUTER_API_KEY"}}
                    proc = subprocess.run([*_cli(), "planner-validate-config", "--stage", "verification",
                                           "--provider", provider, "--model", model, "--allow-missing-credentials"],
                                          cwd=td, env=child_env, capture_output=True, check=True, timeout=20)
                    route = json.loads(proc.stdout)["resolved_route"]
                    self.assertEqual((route["provider"], route["base_url_host"]), (provider, endpoint))
                    self.assertFalse(route["credential_present"])
                    if provider != "openai":
                        self.assertNotIn("request_options", route)
                        with self.assertRaises(QAError) as unsupported:
                            resolve_stage_route(None, "verification", env={}, require_credentials=False,
                                                invocation={"provider": provider, "model": model, "reasoning": "high"})
                        self.assertEqual(unsupported.exception.code, "unsupported_reasoning")
                        self.assertNotIn("parameter", unsupported.exception.details)

    def test_gemini_native_http_binding_and_completion(self):
        from unittest.mock import patch
        from qasensei_v2.planner.transport import _default_transport_call
        messages = [{"role": "system", "content": "Produce QA JSON"}, {"role": "user", "content": "{}"}]
        route = resolve_stage_route(None, "acceptance", env={}, require_credentials=False,
                                    invocation={"provider": "gemini", "model": "gemini-3.5-flash", "max_output_tokens": 100})
        body = {"modelVersion": "gemini-3.5-flash-001", "usageMetadata": {
            "promptTokenCount": 8, "candidatesTokenCount": 9, "thoughtsTokenCount": 3, "totalTokenCount": 20,
        }, "candidates": [{"finishReason": "STOP", "content": {"parts": [
            {"thought": True, "text": "Excluded"}, {"text": "{}"},
        ]}}]}
        with patch.dict(os.environ, {"GEMINI_API_KEY": "test-key"}), patch(
            "qasensei_v2.planner.transport._http_post_json", return_value=body,
        ) as sender:
            output, observed, usage = _default_transport_call(route, messages)
            self.assertEqual((output, observed), ("{}", "gemini-3.5-flash-001"))
            self.assertEqual((usage["input_tokens"], usage["output_tokens"], usage["total_tokens"]), (8, 12, 20))
            self.assertIsNone(usage["cost_usd"])
            url, payload = sender.call_args.args
            self.assertEqual(url, "https://generativelanguage.googleapis.com/v1beta/models/gemini-3.5-flash:generateContent")
            self.assertEqual(payload["systemInstruction"]["parts"], [{"text": "Produce QA JSON"}])
            self.assertEqual(payload["generationConfig"]["maxOutputTokens"], 100)
            self.assertEqual(sender.call_args.kwargs["headers"]["x-goog-api-key"], "test-key")
            self.assertNotIn("Authorization", sender.call_args.kwargs["headers"])
            body["candidates"][0]["finishReason"] = "MAX_TOKENS"
            self.assertEqual(_default_transport_call(route, messages)[2]["finish_reason"], "length")
            body["candidates"][0]["finishReason"] = "STOP"
            body["candidates"][0]["content"]["parts"].pop()
            output, _, usage = _default_transport_call(route, messages)
            self.assertEqual((output, usage["finish_reason"]), ("", "incomplete"))
            sender.reset_mock()
            with self.assertRaises(QAError):
                _default_transport_call({**route, "base_url": "https://custom.example/v1"}, messages)
            sender.assert_not_called()

    def test_openrouter_disables_upstream_fallback_and_refuses_model_mismatch(self):
        from unittest.mock import patch
        from qasensei_v2.planner.transport import _default_transport_call
        model = "deepseek/deepseek-v4.1-flash"
        route = resolve_stage_route(None, "acceptance", env={}, require_credentials=False,
                                    invocation={"provider": "openrouter", "model": model})
        reply = {"model": model, "choices": [{"finish_reason": "stop", "message": {"content": "{}"}}]}
        with patch.dict(os.environ, {"OPENROUTER_API_KEY": "test-key"}), patch(
            "qasensei_v2.planner.transport._http_post_json", return_value=reply,
        ) as sender:
            self.assertEqual(_default_transport_call(route, [])[2]["finish_reason"], "stop")
            url, payload = sender.call_args.args
            self.assertEqual(url, "https://openrouter.ai/api/v1/chat/completions")
            self.assertEqual(payload["provider"], {"allow_fallbacks": False, "require_parameters": True})
            self.assertNotIn("models", payload)
            reply["model"] = "another/model"
            content, observed, usage = _default_transport_call(route, [])
            self.assertEqual((content, observed, usage["finish_reason"]), ("", "another/model", "incomplete"))
            reply.clear()
            reply["error"] = {"message": "fixture error"}
            with self.assertRaises(QAError) as provider_error:
                _default_transport_call(route, [])
            self.assertEqual(provider_error.exception.code, "invalid_provider_response")
        with self.assertRaises(QAError):
            resolve_stage_route(None, "acceptance", env={}, require_credentials=False,
                                invocation={"provider": "openrouter", "model": "openrouter/auto"})


class NativeCliCodecTests(unittest.TestCase):
    def test_cli_sibling_options_do_not_change_http_reasoning_qualification(self):
        candidate = {"provider": "openai", "model": "gpt-6.2-sol", "provider_options": {
            "openai": {"reasoning_effort": "medium"},
            "codex": {"reasoning_effort": "high"},
        }}
        route = resolve_stage_route(None, "verification", invocation=candidate, env={}, require_credentials=False)
        self.assertEqual(route["request_options"], {"reasoning_effort": "medium"})
        for options in (
            {"openai": {"think": "high"}},
            {"openai": {"reasoning_effort": "medium"}, "reasoning_effort": {"bogus": "high"}},
            {"codex": {"reasoning_effort": "high"}},
        ):
            with self.subTest(options=options), self.assertRaises(QAError):
                resolve_stage_route(None, "verification", invocation={**candidate, "provider_options": options},
                                    env={}, require_credentials=False)

        cli_options = {"provider_options": {"codex": {"reasoning_effort": "high"}}}
        http = {"provider": "openai", "model": "gpt-6.2-sol"}
        with self.assertRaises(QAError) as native_tool:
            resolve_stage_route({"schema": NATIVE["schema"], "default_route": {**http, **cli_options}},
                                "verification", env={}, require_credentials=False)
        self.assertEqual(native_tool.exception.code, "invalid_routing_config")
        with self.assertRaises(QAError) as shared_stage:
            resolve_stage_route(None, "verification", env={}, require_credentials=False,
                                shared_config={"schema": 1, "llm": {"default": http, "tools": {
                                    "qa": {"stages": {"verification": cli_options}},
                                }}})
        self.assertEqual(shared_stage.exception.code, "invalid_routing_config")
        overridden = resolve_stage_route({"schema": NATIVE["schema"], "default_route": {
            "provider": "codex", "model": "gpt-6.2-sol", **cli_options,
        }}, "verification", invocation=http, env={}, require_credentials=False)
        self.assertEqual(overridden["provider"], "openai")
        self.assertNotIn("request_options", overridden)

    def test_existing_temp_parent_accepts_new_gemini_settings_child(self):
        from qasensei_v2.planner.native_cli import _gemini_settings
        with tempfile.TemporaryDirectory() as td:
            cwd = Path(td).resolve()
            self.assertTrue(cwd.is_dir())
            self.assertFalse((cwd / ".gemini").exists())
            _gemini_settings(cwd, "gemini-3.8-flash")
            cfg = json.loads((cwd / ".gemini" / "settings.json").read_bytes())
            self.assertEqual(cfg["model"]["name"], "gemini-3.8-flash")

    def test_gemini_cli_distinguishes_primary_identity_from_aggregate_usage(self):
        from copy import deepcopy
        from qasensei_v2.planner.native_cli import parse_gemini
        model = "synthetic-planner-a"
        result = {"session_id": "fixture", "response": "{}", "modelVersion": model, "stats": {
            "tools": {"totalCalls": 0}, "models": {model: {"api": {"totalRequests": 1, "totalErrors": 0},
                                                           "tokens": {"prompt": 4, "candidates": 8, "thoughts": 2, "total": 14}}},
        }}
        text, observed, usage = parse_gemini(json.dumps(result).encode(), model)
        self.assertEqual((text, observed, usage["total_tokens"], usage["output_tokens"]), ("{}", model, 14, 10))
        self.assertIsNone(usage["cost_usd"])
        result["stats"]["models"]["synthetic-utility"] = deepcopy(result["stats"]["models"][model])
        for identity, expected, content, finish in (
            (model, model, "{}", "stop"),
            ("synthetic-substitute", "synthetic-substitute", "", "incomplete"),
            (None, "unknown", "", "incomplete"),
        ):
            with self.subTest(identity=identity):
                result["modelVersion"] = identity
                text, observed, usage = parse_gemini(json.dumps(result).encode(), model)
                self.assertEqual((text, observed, usage["finish_reason"]), (content, expected, finish))
                self.assertEqual((usage["input_tokens"], usage["output_tokens"], usage["total_tokens"]), (8, 20, 28))

        result["modelVersion"] = model
        result["stats"]["models"][model]["api"]["totalRequests"] = 2
        text, observed, usage = parse_gemini(json.dumps(result).encode(), model)
        self.assertEqual((text, observed, usage["finish_reason"]), ("", model, "incomplete"))
        for defect in ("tool", "warning", "empty"):
            with self.subTest(defect=defect):
                bad = deepcopy(result)
                if defect == "tool":
                    bad["stats"]["tools"]["totalCalls"] = 1
                elif defect == "warning":
                    bad["warnings"] = ["route interrupted"]
                else:
                    bad["response"] = ""
                with self.assertRaises(QAError) as refusal:
                    parse_gemini(json.dumps(bad).encode(), model)
                self.assertEqual(refusal.exception.code, "invalid_provider_response")

    @unittest.skipUnless(os.name == "posix", "native CLI process profiles require POSIX")
    def test_cli_model_and_expected_version_come_from_the_selected_profile(self):
        from qasensei_v2.planner.native_cli import preflight

        for provider in ("codex", "gemini-cli", "muse"):
            for model, version in (("synthetic-a", "42.1-test"), ("synthetic-b", "52.2-fixture")):
                with self.subTest(provider=provider, model=model):
                    options = {"executable": sys.executable, "version": version}
                    inv = {"provider": provider, "model": model, "provider_options": {provider: options}}
                    route = resolve_stage_route(None, "verification", invocation=inv, env={},
                                                require_credentials=False)
                    self.assertEqual(route["model"], model)
                    self.assertEqual(route["native_cli"]["expected_version"], version)
                    if provider == "muse":
                        with self.assertRaises(QAError) as hold:
                            preflight(route["_native_cli"], 10)
                        self.assertEqual(hold.exception.code, "unavailable_route")
                    for invalid in ({"executable": sys.executable}, {**options, "version": "invalid version"}):
                        with self.assertRaises(QAError) as missing:
                            resolve_stage_route(None, "verification", invocation={**inv, "provider_options": {
                                provider: invalid,
                            }}, env={}, require_credentials=False)
                        self.assertEqual(missing.exception.code, "invalid_routing_config")
                        self.assertIn(f"provider_options.{provider}.version", str(missing.exception))

    def test_muse_frame_complete_answer_does_not_attest_actual_model(self):
        from qasensei_v2.planner.native_cli import parse_muse
        # Field layout of the installed 1.4.10 echo protocol; no account or model effect.
        def record(kind, **payload):
            return {"schema_version": 1, "stream": {"kind": "session", "id": "s-fixture"},
                    "payload_type": kind, "payload": {"command_id": "cmd-fixture", **payload}}
        rows = [record("runtime.command.accepted"), record("run.lifecycle.started"),
                record("task.lifecycle.proposed", task_id="t1", event={"task_kind": "model.unknown.response"}),
                record("run.output.delta", text="ignore intermediate"),
                record("run.terminal.completed", terminal="completed", text="{}")]

        def payload(seq):
            return ("\n".join(json.dumps(dict(row, sequence=i)) for i, row in enumerate(seq, 1))+"\n").encode()

        content, observed, usage = parse_muse(payload(rows))
        self.assertEqual((content, observed, usage["known"]), ("{}", "unknown", False))
        for bad in (rows[:-1], [*rows, rows[-1]], [*rows[:3], record("task.lifecycle.proposed", task_id="t2",
                  event={"task_kind": "model.unknown.response"}), *rows[3:]]):
            with self.assertRaises(QAError):
                parse_muse(payload(bad))
        with self.assertRaises(QAError) as malformed:
            parse_muse(payload(rows[:1]) + b"non-JSON diagnostic\n")
        self.assertEqual(malformed.exception.code, "invalid_provider_response")

    def test_codex_cli_ignores_unasserted_model_but_not_incomplete_lifecycle(self):
        from qasensei_v2.planner.native_codex import parse_reply
        events = [{"type": "thread.started", "thread_id": "fixture"}, {"type": "turn.started"},
                  {"type": "item.completed", "item": {"type": "agent_message", "text": "{}"}},
                  {"type": "turn.completed", "usage": {"input_tokens": 2, "output_tokens": 3}}]
        data = ("\n".join(json.dumps(x) for x in events) + "\n").encode()
        self.assertEqual(parse_reply(data)[1], "unknown")
        with self.assertRaises(QAError):
            parse_reply(data.rstrip())
        with self.assertRaises(QAError):
            parse_reply(data + b'{"type":"turn.completed"}\n')
        for malformed in (b'{"type":[]}\n', b'{"type":{}}\n', b'{"type":null}\n'):
            with self.subTest(malformed=malformed), self.assertRaises(QAError) as exc:
                parse_reply(malformed)
            self.assertEqual(exc.exception.code, "invalid_provider_response")


class SelectedRouteBoundaryControls(unittest.TestCase):
    grant = normalized_sha("QA routing fixture grant")

    def _agree(self, request):
        return {"schema": "sensei.qa.route-compatibility/1", "status": "verified",
                "request_sha256": normalized_sha(request), "grant_sha256": self.grant}

    def _resolve(self, provider, **options):
        model = "example/fixture" if provider == "openrouter" else "fixture"
        return resolve_stage_route(None, "acceptance", env={}, require_credentials=False,
                                   invocation={"provider": provider, "model": model, **options})

    def _call(self, route, sender):
        return transport.call_stage_model(
            stage="acceptance", request_id="request-1", operation_id="operation-1", attempt_id="attempt-1",
            subject={"repo": "example/qa", "base": "a" * 40, "head": None, "source_id": "story-1",
                     "content_sha256": "b" * 64},
            route=route, system_prompt="Plan executable observations.", projected_input={"fixture": "safe"},
            payload_schema="qa-fixture/1", prompt_version="fixture/1", validator=lambda data: data,
            transport_fn=sender,
        )

    def test_selected_route_rejects_invalid_endpoints_before_compatibility_callback(self):
        resolver = Mock(side_effect=self._agree)
        route = self._resolve("openrouter")
        with route_boundary(resolver, grant_sha256=self.grant):
            for endpoint in ("http:foo", "https:///path", "https://[incomplete", "https://example.invalid:nope",
                             None, "file:///tmp/no-host", "https://@example.invalid/v1"):
                with self.subTest(endpoint=endpoint), self.assertRaises(QAError) as refused:
                    validate_selected_route({**route, "base_url": endpoint})
                self.assertEqual(refused.exception.code, "route_boundary_hold")
            resolver.assert_not_called()
            validate_selected_route(route)
            request = resolver.call_args.args[0]
            self.assertEqual(request["origin"], "https://openrouter.ai")
            self.assertEqual(request["endpoint_profile"], route["base_url"])

    def test_missing_selected_http_credential_stops_before_native_effect(self):
        resolver = Mock(side_effect=self._agree)
        bind, finish = Mock(), Mock()
        with (route_boundary(resolver, grant_sha256=self.grant),
              patch.dict(os.environ, {"OPENROUTER_API_KEY": ""}),
              patch.object(transport, "_http_post_json") as send):
            route = self._resolve("openrouter")
            self.assertIsNone(route["credential_present"])
            _ensure_route_credentials(route, "acceptance")
            with self.assertRaises(QAError) as missing:
                self._call(route, transport._BoundStageSender(bind, finish))
            self.assertEqual(missing.exception.code, "missing_credentials")
        resolver.assert_called()
        self.assertNotIn("credential_env", resolver.call_args.args[0])
        send.assert_not_called()
        bind.assert_not_called()
        finish.assert_not_called()

    @unittest.skipUnless(os.name == "posix", "native CLI process profiles require POSIX")
    def test_missing_selected_cli_credential_stops_before_native_effect(self):
        resolver = Mock(side_effect=self._agree)
        bind, finish = Mock(), Mock()
        with (route_boundary(resolver, grant_sha256=self.grant),
              patch.dict(os.environ, {"GEMINI_CLI_API_KEY": ""}),
              patch("qasensei_v2.planner.native_cli.run_bounded") as launch):
            route = self._resolve("gemini-cli", provider_options={"gemini-cli": {
                "executable": sys.executable, "version": "1.2.3-fixture",
            }})
            _ensure_route_credentials(route, "acceptance")
            receipt = self._call(route, transport._BoundStageSender(bind, finish))
        request = resolver.call_args.args[0]
        self.assertEqual(request["transport"], "cli")
        self.assertIsNone(request["origin"])
        self.assertEqual(receipt["status"], "hold")
        self.assertEqual(receipt["route"]["calls"], 0)
        self.assertTrue(receipt["hold_reasons"][0].startswith("missing_credentials:"))
        launch.assert_not_called()
        bind.assert_not_called()
        finish.assert_not_called()

    def test_openrouter_preflight_and_send_screen_the_same_canonical_body(self):
        class IdentitySession:
            def sanitize(self, packet, *, native_action):
                return packet

        route = self._resolve("openrouter")
        response = {"model": route["model"], "choices": [{"finish_reason": "stop", "message": {"content": "{}"}}]}
        secret = "synthetic-fixture-auth"
        verify, dispatch = Mock(return_value=None), Mock()
        with (outbound_privacy(IdentitySession(), verify, authorize=lambda *_: True, binding_sha256=self.grant),
              patch.dict(os.environ, {"OPENROUTER_API_KEY": secret}),
              patch.object(transport.urllib.request, "build_opener") as opener,
              patch.object(transport, "_check_http_request", wraps=transport._check_http_request) as check):
            send = opener.return_value.open
            send.return_value = io.BytesIO(canon_no_lf(response))
            receipt = self._call(route, transport._PrivacyHTTPStageSender(dispatch))
            self.assertEqual(receipt["status"], "completed")
            dispatch.assert_called_once_with()
            send.assert_called_once()
            request = send.call_args.args[0]
            self.assertEqual([call.args[1:3] for call in check.call_args_list],
                             [(request.full_url, request.data)] * 2)
            screened = [call.args[0] for call in verify.call_args_list if call.args[0]["surface"] == "model-request"]
            self.assertEqual(len(screened), 2)
            for packet in screened:
                body = packet["payload"]["body"]
                self.assertEqual(canon_no_lf(body), request.data)
                self.assertEqual(body["response_format"], {"type": "json_object"})
                self.assertEqual(body["provider"], {"allow_fallbacks": False, "require_parameters": True})
                self.assertNotIn(secret, json.dumps(packet))

            send.reset_mock()
            dispatch.reset_mock()
            check.reset_mock()
            original_payload = transport._http_payload

            def change_after_preflight(*args):
                url, body = original_payload(*args)
                if check.called:
                    body["provider"]["allow_fallbacks"] = True
                return url, body

            with (patch.object(transport, "_http_payload", side_effect=change_after_preflight),
                  self.assertRaisesRegex(PrivacyRefusal, "changed after privacy filtering")):
                self._call(route, transport._PrivacyHTTPStageSender(dispatch))
            send.assert_not_called()
            dispatch.assert_not_called()
