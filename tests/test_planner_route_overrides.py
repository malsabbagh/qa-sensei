"""Public planner routing conformance for independent config and env scopes."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from qasensei_v2.common import QAError
from qasensei_v2.planner.routing import resolve_stage_route
from qasensei_v2.planner.workflow import explain_workflow_recipe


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
        suite = json.loads(path.read_bytes())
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
            "default": {"provider": "openai-compatible", "model": "gpt-6.2-sol", "reasoning": "low"},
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
        native = {"schema": NATIVE["schema"], "default_route": {
            "provider": "local-ollama", "model": "device-specific-model",
            "reasoning_capabilities": ["low", "medium", "high"],
            "provider_options": {"local-ollama": {"think": "high"}},
        }}
        from qasensei_v2.contracts import validate_v2

        validate_v2("planner-config", native)
        route = resolve_stage_route(native, "acceptance", env={"SENSEI_REASONING": "high"})
        self.assertEqual(route["request_options"], {"think": "high"})
        with self.assertRaises(QAError) as refusal:
            resolve_stage_route(native, "acceptance", env={"SENSEI_REASONING": "low"})
        self.assertEqual(refusal.exception.code, "reasoning_conflict")
        with self.assertRaises(QAError) as refusal:
            resolve_stage_route(native, "acceptance", env={"SENSEI_MODEL": "different-model"})
        self.assertEqual(refusal.exception.code, "reasoning_scope_mismatch")
        switched = resolve_stage_route(native, "acceptance", env={
            "SENSEI_PROVIDER": "openai-compatible", "SENSEI_MODEL": "gpt-6.2-sol",
        }, require_credentials=False)
        self.assertNotIn("request_options", switched)

    def test_first_party_and_ollama_options_on_exact_wire_shapes(self):
        from unittest.mock import patch
        from qasensei_v2.planner.transport import _default_transport_call

        openai = resolve_stage_route(None, "acceptance", env={
            "SENSEI_PROVIDER": "openai-compatible", "SENSEI_MODEL": "gpt-5.5", "SENSEI_REASONING": "off",
        }, require_credentials=False)
        ollama = resolve_stage_route({"schema": NATIVE["schema"], "default_route": {
            "provider": "local-ollama", "model": "qualified-local", "reasoning_capabilities": [False, True],
        }}, "acceptance", env={"SENSEI_REASONING": "off"})

        responses = [
            {"choices": [{"message": {"content": "{}"}}], "model": "gpt-5.5"},
            {"message": {"content": "{}"}, "model": "qualified-local"},
        ]
        with patch.dict(os.environ, {"OPENAI_API_KEY": "test-placeholder-only"}, clear=True), patch(
            "qasensei_v2.planner.transport._http_post_json", side_effect=responses,
        ) as sender:
            _default_transport_call(openai, [])
            _default_transport_call(ollama, [])
        first, second = [call.args[1] for call in sender.call_args_list]
        self.assertEqual(first["reasoning_effort"], "none")
        self.assertNotIn("temperature", first)
        self.assertIs(second["think"], False)

    def test_installed_yaml_off_and_native_invocation_option(self):
        env = {key: value for key, value in os.environ.items() if not key.startswith("SENSEI_")}
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / ".sensei.yml").write_text(
                "schema: 1\nllm: {default: {provider: openai-compatible, model: gpt-5.5, reasoning: off}}\n",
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
                        f"schema: 1\nllm: {{default: {{provider: openai-compatible, model: gpt-5.5, reasoning: {invalid}}}}}\n",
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
        shared = {"schema": 1, "llm": {"default": {
            "provider": "openai-compatible", "model": "gpt-6.2-sol", "reasoning": "high",
        }}}
        route = resolve_stage_route(None, "formal", shared_config=shared,
                                    env={"SENSEI_QA_FORMAL_MODEL": "gpt-6.2-astra"}, require_credentials=False)
        self.assertEqual(route["route_sources"]["reasoning"], "shared.global")
        self.assertEqual(route["request_options"], {"reasoning_effort": "high"})
        with self.assertRaises(QAError) as refusal:
            resolve_stage_route(None, "formal", shared_config=shared,
                                env={"SENSEI_QA_FORMAL_MODEL": "unknown-alias"}, require_credentials=False)
        self.assertEqual(refusal.exception.code, "unsupported_reasoning")

    def test_reasoning_change_refuses_live_resume_before_transport(self):
        from unittest.mock import patch
        from test_planner_stage_manifests_profiles import _contracts, _fake_transport, _story, _subject
        from qasensei_v2.planner.workflow import run_planning_workflow

        native = {"schema": NATIVE["schema"], "default_route": {
            "provider": "local-ollama", "model": "qualified-local",
            "reasoning_capabilities": ["low", "high"],
        }}
        with tempfile.TemporaryDirectory() as td:
            common = dict(
                request_id="effort-resume", operation_id="op-effort-resume", subject=_subject(),
                story_input=_story(), qualified_profiles=["installed-package/1"],
                interface_contracts=_contracts(), out_dir=Path(td) / "output", planner_config=native,
            )
            with patch.dict(os.environ, {"SENSEI_REASONING": "low"}, clear=True):
                first = run_planning_workflow(**common, transport_fn=_fake_transport([]))
            self.assertEqual(first["manifest"]["total_model_calls"], 3)
            calls = []
            with patch.dict(os.environ, {"SENSEI_REASONING": "high"}, clear=True), self.assertRaises(QAError) as refusal:
                run_planning_workflow(**common, resume=True, transport_fn=_fake_transport(calls))
            self.assertEqual(refusal.exception.code, "llm_route_changed")
            self.assertEqual(calls, [])

    def test_native_reasoning_wire_binding_stays_unchanged_on_repair(self):
        from unittest.mock import patch
        from test_planner_stage_manifests_profiles import _stage_payload, _story, _subject
        from qasensei_v2.planner.acceptance import run_acceptance_stage

        seen = []

        def sender(route, messages):
            seen.append(route["request_options"]["think"])
            route["request_options"]["think"] = "wrong-mutated"
            os.environ["SENSEI_REASONING"] = "high"
            input_packet = json.loads(messages[-1]["content"])
            content = "bad JSON" if len(seen) == 1 else _stage_payload(
                input_packet["payload_schema"], input_packet["input"],
            )
            return content, "qualified-local", {
                "input_tokens": 1, "output_tokens": 1, "total_tokens": 2, "known": True,
            }

        native = {"schema": NATIVE["schema"], "default_route": {
            "provider": "local-ollama", "model": "qualified-local",
            "reasoning_capabilities": ["low", "high"],
        }}
        with patch.dict(os.environ, {"SENSEI_REASONING": "low"}, clear=True):
            artifact = run_acceptance_stage(
                request_id="effort-repair", operation_id="op-effort-repair", attempt_id="att-effort-repair",
                subject=_subject(), story_input=_story(), route=resolve_stage_route(native, "acceptance"),
                transport_fn=sender,
            )
        self.assertEqual(seen, ["low", "low"])
        self.assertEqual(artifact["route"]["repair_attempts"], 1)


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
                "acceptance": "gemma4:latest", "verification": "gemma4:latest",
                "integration": "qwen2.5-coder:14b", "formal": "gemma4:latest",
                "failure-analysis": "gemma4:latest",
            }
            for stage, model in expected.items():
                with self.subTest(stage=stage):
                    result = subprocess.run(
                        [*_cli(), "planner-validate-config", "--stage", stage],
                        cwd=root, env=env, capture_output=True, text=True,
                    )
                    self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                    route = json.loads(result.stdout)["resolved_route"]
                    self.assertEqual((route["provider"], route["model"]), ("local-ollama", model))
                    self.assertNotIn("request_options", route)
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
            self.assertEqual(plan["stages"][1]["route"]["model"], "gemma4:latest")
            missing = subprocess.run(
                [*_cli(), "planner-validate-config", "--stage", "acceptance"],
                cwd=outside, env=env, capture_output=True, text=True,
            )
            self.assertNotEqual(missing.returncode, 0)
            self.assertIn("llm_route_unconfigured", missing.stdout + missing.stderr)
