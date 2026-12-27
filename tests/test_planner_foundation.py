"""Tests for QA-Sensei planner foundation: stage contracts, selective context & routing (#54)."""
import copy
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from jsonschema import Draft202012Validator

from qasensei_v2.common import QAError, canon, normalized_sha, sha256_bytes
from qasensei_v2.contracts import standalone_v2, validate_v2
from qasensei_v2.planner import (
    PLANNER_CONFIG_SCHEMA,
    STAGE_OUTPUT_SCHEMA,
    build_stage_input,
    build_stage_output,
    call_stage_model,
    load_planner_config,
    project_fields,
    replay_stage_artifact,
    resolve_stage_route,
    validate_planner_config,
    verify_stage_output,
    verify_upstream_chain,
)
from qasensei_v2.planner.envelope import verify_stage_input


def _cli():
    env_cli = os.environ.get("QA_SENSEI_CLI")
    if env_cli:
        return [env_cli]
    repo_root = Path(__file__).resolve().parent.parent
    return [sys.executable, str(repo_root / "qasensei.py")]


def _subject(source_id="story-1", content_seed="abc"):
    return {
        "repo": "malsabbagh/example",
        "base": "1" * 40,
        "head": None,
        "source_id": source_id,
        "content_sha256": sha256_bytes(content_seed.encode("utf-8")),
    }


def _route_cfg():
    return {
        "schema": PLANNER_CONFIG_SCHEMA,
        "default_route": {
            "provider": "local-ollama",
            "model": "gemma4:latest",
            "timeout_seconds": 30,
            "max_repair_attempts": 1,
        },
        "stage_overrides": {
            "verification": {
                "provider": "local-ollama",
                "model": "qwen2.5-coder:14b",
                "timeout_seconds": 45,
                "max_repair_attempts": 2,
            },
            "integration": {
                "provider": "cloud-ollama",
                "model": "deepseek-v4.1-flash:1214-cloud",
                "timeout_seconds": 60,
                "max_repair_attempts": 1,
            },
        },
    }


class PlannerRoutingTests(unittest.TestCase):
    def test_global_default_and_mixed_overrides(self):
        cfg = validate_planner_config(_route_cfg())
        validate_v2("planner-config", cfg)
        Draft202012Validator(standalone_v2("planner-config")).validate(cfg)

        acc = resolve_stage_route(cfg, "acceptance", env={})
        self.assertEqual(acc["provider"], "local-ollama")
        self.assertEqual(acc["model"], "gemma4:latest")
        self.assertFalse(acc["override_applied"])

        ver = resolve_stage_route(cfg, "verification", env={})
        self.assertEqual(ver["model"], "qwen2.5-coder:14b")
        self.assertTrue(ver["override_applied"])

        integ = resolve_stage_route(cfg, "integration", env={"OLLAMA_API_KEY": "dummy-present"})
        self.assertEqual(integ["provider"], "cloud-ollama")
        self.assertEqual(integ["model"], "deepseek-v4.1-flash:1214-cloud")
        self.assertEqual(integ["base_url_host"], "ollama.com")
        self.assertTrue(integ["override_applied"])

    def test_missing_credentials_holds_with_no_fallback(self):
        cfg = _route_cfg()
        with self.assertRaises(QAError) as ctx:
            resolve_stage_route(cfg, "integration", env={})
        self.assertEqual(ctx.exception.code, "missing_credentials")

    def test_invalid_configs_rejected(self):
        # Raw secret key forbidden
        bad_secret = _route_cfg()
        bad_secret["default_route"]["api_key"] = "should-not-be-here"
        with self.assertRaises(QAError) as ctx:
            validate_planner_config(bad_secret)
        self.assertEqual(ctx.exception.code, "invalid_routing_config")

        # :cloud suffix rejected on local-ollama
        bad_cloud_local = _route_cfg()
        bad_cloud_local["default_route"]["model"] = "deepseek-v4.1-flash:cloud"
        with self.assertRaises(QAError):
            validate_planner_config(bad_cloud_local)

        # Non-loopback host rejected on local-ollama
        bad_host = _route_cfg()
        bad_host["default_route"]["base_url"] = "https://example.com/api"
        with self.assertRaises(QAError):
            validate_planner_config(bad_host)

        # Unknown stage override rejected
        bad_stage = _route_cfg()
        bad_stage["stage_overrides"]["invented-stage"] = {
            "provider": "local-ollama",
            "model": "gemma4:latest",
        }
        with self.assertRaises(QAError):
            validate_planner_config(bad_stage)

        # Unknown field rejected
        bad_extra = _route_cfg()
        bad_extra["fallback_provider"] = "local-ollama"
        with self.assertRaises(QAError):
            validate_planner_config(bad_extra)

        # Duplicate JSON key rejected via load_planner_config
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "dup.json"
            p.write_text(
                '{"schema":"sensei.qa.planner-config/1.0",'
                '"default_route":{"provider":"local-ollama","model":"a","model":"b"}}',
                encoding="utf-8",
            )
            with self.assertRaises(QAError) as ctx:
                load_planner_config(str(p))
            self.assertEqual(ctx.exception.code, "invalid_json")


class SelectiveContextAndEnvelopeTests(unittest.TestCase):
    def test_sentinel_values_never_leak_into_downstream_or_repair_requests(self):
        sentinels = [
            "SENTINEL_UPSTREAM_ONLY_8842",
            "SENTINEL_PRIOR_PROMPT_3319",
            "SENTINEL_RESPONSE_META_7721",
            "SENTINEL_UNUSED_EVIDENCE_9954",
        ]
        source_obj = {
            "story_id": "S-1",
            "criteria": [
                {"criterion_id": "C-1", "summary": "total is 725 cents", "internal_note": sentinels[0]},
                {"criterion_id": "C-2", "summary": "reject negative", "internal_note": sentinels[0]},
            ],
            "prior_prompt": sentinels[1],
            "response_metadata": {"raw_reasoning": sentinels[2]},
            "unused_evidence": [sentinels[3]],
        }
        projected = project_fields(
            source_obj,
            ["story_id", "criteria.*.criterion_id", "criteria.*.summary"],
        )
        for s in sentinels:
            self.assertNotIn(s, json.dumps(projected))
        self.assertEqual(
            projected,
            {
                "story_id": "S-1",
                "criteria": [
                    {"criterion_id": "C-1", "summary": "total is 725 cents"},
                    {"criterion_id": "C-2", "summary": "reject negative"},
                ],
            },
        )
        checks_source = {
            "story_id": "S-2",
            "checks": [
                {
                    "check_id": "CHK-1",
                    "criterion_ids": ["C-1", "C-2"],
                    "profile": "installed-package/1",
                    "internal_secret": "DROP_ME",
                },
                {
                    "check_id": "CHK-2",
                    "criterion_ids": ["C-2"],
                    "profile": "installed-package/1",
                    "extra_field": "ALSO_DROP",
                },
            ],
            "unlisted_top": "NEVER_KEEP",
        }
        checks_projected = project_fields(
            checks_source,
            ["story_id", "checks.*.check_id", "checks.*.criterion_ids", "checks.*.profile"],
        )
        self.assertEqual(
            checks_projected,
            {
                "story_id": "S-2",
                "checks": [
                    {"check_id": "CHK-1", "criterion_ids": ["C-1", "C-2"], "profile": "installed-package/1"},
                    {"check_id": "CHK-2", "criterion_ids": ["C-2"], "profile": "installed-package/1"},
                ],
            },
        )

        captured_messages = []
        responses = [
            # Attempt 1: invalid payload triggers bounded repair
            (json.dumps({"wrong": True}), "gemma4:latest", {"input_tokens": 10, "output_tokens": 5, "total_tokens": 15, "cost_usd": None, "known": True}),
            # Attempt 2: valid payload succeeds
            (json.dumps({"ok": True, "story_id": "S-1"}), "gemma4:latest", {"input_tokens": 12, "output_tokens": 6, "total_tokens": 18, "cost_usd": None, "known": True}),
        ]

        def mock_transport(route, messages):
            captured_messages.append(messages)
            return responses.pop(0)

        def validator(obj):
            if obj.get("ok") is not True:
                raise QAError("missing ok=true", code="missing_ok")
            return obj

        route = resolve_stage_route(_route_cfg(), "acceptance", env={})
        out = call_stage_model(
            stage="acceptance",
            request_id="req-1",
            operation_id="op-1",
            attempt_id="att-1",
            subject=_subject(),
            route=route,
            system_prompt="Return JSON.",
            projected_input=projected,
            payload_schema="sensei.qa.test-payload/1.0",
            prompt_version="test/1.0",
            validator=validator,
            transport_fn=mock_transport,
            mode="mock",
        )
        self.assertEqual(out["status"], "completed")
        self.assertEqual(out["route"]["calls"], 2)
        self.assertEqual(out["route"]["repair_attempts"], 1)
        self.assertEqual(out["route"]["mode"], "mock")
        self.assertEqual(out["route"]["observed_model"], "gemma4:latest")
        self.assertEqual(out["route"]["usage"]["total_tokens"], 33)
        self.assertEqual(len(captured_messages), 2)
        # Neither initial call nor repair call contains any sentinel or grows into chat history
        for msgs in captured_messages:
            self.assertEqual(len(msgs), 2)
            blob = json.dumps(msgs)
            for s in sentinels:
                self.assertNotIn(s, blob)
        self.assertIn("repair_diagnostic", captured_messages[1][1]["content"])

        validate_v2("stage-output", out)
        Draft202012Validator(standalone_v2("stage-output")).validate(out)
        verify_stage_output(out, expected_stage="acceptance")

    def test_stage_input_and_upstream_chain_refusals(self):
        subj = _subject("story-A", "content-A")
        inp = build_stage_input(
            stage="acceptance",
            request_id="req-a",
            subject=subj,
            payload={"story_id": "story-A", "dropped_secret": "NOPE"},
            allowlist=["story_id"],
            source_schema="sensei.qa.story/1.0",
            prompt_version="acceptance/1.0",
        )
        self.assertNotIn("dropped_secret", inp["payload"])
        validate_v2("stage-input", inp)
        Draft202012Validator(standalone_v2("stage-input")).validate(inp)
        verify_stage_input(inp)

        # Parent output
        parent = build_stage_output(
            stage="acceptance",
            request_id="req-a",
            operation_id="op-a",
            attempt_id="att-a",
            subject=subj,
            projected_input=inp["payload"],
            sanitized_input_digest=normalized_sha(inp["payload"]),
            prompt_version="acceptance/1.0",
            route={
                "provider": "local-ollama",
                "requested_model": "gemma4:latest",
                "observed_model": "unknown",
                "base_url_host": "127.0.0.1",
                "calls": 1,
                "repair_attempts": 0,
                "usage": {"input_tokens": None, "output_tokens": None, "total_tokens": None, "cost_usd": None, "known": False},
                "mode": "mock",
            },
            status="completed",
            payload_schema="sensei.qa.acceptance-plan/1.0",
            payload={"story_id": "story-A"},
        )
        # Valid chain
        verify_upstream_chain(
            parent,
            expected_stage="acceptance",
            expected_subject=subj,
            expected_parent_digest=parent["artifact_digest"],
        )
        # Stale parent digest
        with self.assertRaises(QAError) as ctx:
            verify_upstream_chain(
                parent,
                expected_stage="acceptance",
                expected_subject=subj,
                expected_parent_digest="0" * 64,
            )
        self.assertEqual(ctx.exception.code, "stale_digest")
        # Cross-plan swap
        with self.assertRaises(QAError) as ctx:
            verify_upstream_chain(
                parent,
                expected_stage="acceptance",
                expected_subject=_subject("story-B", "content-B"),
            )
        self.assertEqual(ctx.exception.code, "cross_plan_swap")
        # Unknown field rejected
        tampered = copy.deepcopy(parent)
        tampered["unexpected_extra"] = 1
        with self.assertRaises(QAError) as ctx:
            verify_stage_output(tampered)
        self.assertEqual(ctx.exception.code, "invalid_envelope")

        # Tampered stage-input with extra non-allowlisted field + recomputed digest rejected (RS-68B146)
        tampered_inp = copy.deepcopy(inp)
        tampered_inp["payload"]["smuggled"] = "SENTINEL"
        tampered_inp["request_digest"] = normalized_sha(
            {k: v for k, v in tampered_inp.items() if k != "request_digest"}
        )
        with self.assertRaises(QAError) as ctx:
            verify_stage_input(tampered_inp)
        self.assertEqual(ctx.exception.code, "invalid_projection")

        # Non-string base_url_host rejected in route receipt (RS-6ACC88)
        bad_host_out = copy.deepcopy(parent)
        bad_host_out["route"]["base_url_host"] = 12345
        bad_host_out["artifact_digest"] = normalized_sha(
            {k: v for k, v in bad_host_out.items() if k != "artifact_digest"}
        )
        with self.assertRaises(QAError) as ctx:
            verify_stage_output(bad_host_out)
        self.assertEqual(ctx.exception.code, "invalid_envelope")

        # Wildcard projection missing required key rejected (RS-B7ECA0)
        with self.assertRaises(QAError) as ctx:
            project_fields({"items": [{"id": "1"}, {"other": "2"}]}, ["items.*.id"])
        self.assertEqual(ctx.exception.code, "invalid_projection")

        # Non-loopback openai-compatible with null credential_env rejected (RS-8C2431)
        with self.assertRaises(QAError) as ctx:
            validate_planner_config({
                "schema": PLANNER_CONFIG_SCHEMA,
                "default_route": {
                    "provider": "openai-compatible",
                    "model": "gpt-test",
                    "base_url": "https://api.example.com/v1",
                    "credential_env": None,
                },
            })
        self.assertEqual(ctx.exception.code, "invalid_routing_config")

        # Sanitizer dropping required packet fields fails closed (RS-ED587F)
        with self.assertRaises(QAError) as ctx:
            call_stage_model(
                stage="acceptance",
                request_id="req-san-drop",
                operation_id="op-san-drop",
                attempt_id="att-san-drop",
                subject=subj,
                route=resolve_stage_route(_route_cfg(), "acceptance", env={}),
                system_prompt="sys",
                projected_input={"story_id": "S-1"},
                payload_schema="sensei.qa.test/1.0",
                prompt_version="test/1.0",
                validator=lambda x: x,
                sanitizer=lambda pkt: ({"projected_input": {}}, {
                    "policy_id": "p", "sanitizer_id": "s", "sanitizer_version": "1",
                    "categories_checked": [], "replacements_count": 0, "fields_replaced_count": 0, "status": "clean",
                }),
                require_sanitizer=True,
                transport_fn=lambda r, m: ('{"ok":true}', "m", {"input_tokens": 1, "output_tokens": 1, "total_tokens": 2, "cost_usd": None, "known": True}),
                mode="mock",
            )
        self.assertEqual(ctx.exception.code, "sanitization_failed")

    def test_bounded_repair_exhaustion_holds(self):
        calls = 0

        def bad_transport(route, messages):
            nonlocal calls
            calls += 1
            return ("not json", "gemma4:latest", {"input_tokens": None, "output_tokens": None, "total_tokens": None, "cost_usd": None, "known": False})

        route = resolve_stage_route(_route_cfg(), "acceptance", env={})
        out = call_stage_model(
            stage="acceptance",
            request_id="req-hold",
            operation_id="op-hold",
            attempt_id="att-hold",
            subject=_subject(),
            route=route,
            system_prompt="Return JSON.",
            projected_input={"story_id": "S-1"},
            payload_schema="sensei.qa.test/1.0",
            prompt_version="test/1.0",
            validator=lambda x: x,
            transport_fn=bad_transport,
            mode="mock",
        )
        self.assertEqual(out["status"], "hold")
        self.assertEqual(calls, 2)  # initial + 1 bounded repair
        self.assertIsNone(out["payload"])
        self.assertFalse(out["route"]["usage"]["known"])

    def test_offline_replay_and_cli_without_credentials(self):
        route = resolve_stage_route(_route_cfg(), "acceptance", env={})
        out = call_stage_model(
            stage="acceptance",
            request_id="req-rep",
            operation_id="op-rep",
            attempt_id="att-rep",
            subject=_subject(),
            route=route,
            system_prompt="Return JSON.",
            projected_input={"story_id": "S-1"},
            payload_schema="sensei.qa.test/1.0",
            prompt_version="test/1.0",
            validator=lambda x: x,
            transport_fn=lambda r, m: ('{"ok":true}', "gemma4:latest", {"input_tokens": 3, "output_tokens": 2, "total_tokens": 5, "cost_usd": None, "known": True}),
            mode="mock",
        )
        with tempfile.TemporaryDirectory() as tmp:
            cfg_path = Path(tmp) / "cfg.json"
            art_path = Path(tmp) / "stage-output.json"
            cfg_path.write_bytes(canon(_route_cfg()))
            art_path.write_bytes(canon(out))

            # Replay helper preserves original route and exposes replay_route separately
            replayed = replay_stage_artifact(str(art_path), expected_stage="acceptance")
            self.assertTrue(replayed["replayed"])
            self.assertEqual(replayed["model_calls_dispatched"], 0)
            self.assertEqual(replayed["route"]["calls"], out["route"]["calls"])
            self.assertEqual(replayed["replay_route"]["mode"], "replay")
            self.assertEqual(replayed["replay_route"]["calls"], 0)

            # Isolate the native config from the checkout defaults and credentials.
            clean_env = {"PATH": os.environ.get("PATH", "")}
            res_cfg = subprocess.run(
                _cli() + ["planner-validate-config", "--config", str(cfg_path), "--stage", "verification"],
                capture_output=True, text=True, env=clean_env, cwd=tmp, check=False,
            )
            self.assertEqual(res_cfg.returncode, 0, res_cfg.stdout + res_cfg.stderr)
            self.assertEqual(json.loads(res_cfg.stdout)["resolved_route"]["model"], "qwen2.5-coder:14b")

            # Missing credential on CLI holds with exit 2
            res_hold = subprocess.run(
                _cli() + ["planner-validate-config", "--config", str(cfg_path), "--stage", "integration"],
                capture_output=True, text=True, env=clean_env, cwd=tmp, check=False,
            )
            self.assertEqual(res_hold.returncode, 2)
            self.assertEqual(json.loads(res_hold.stdout)["code"], "missing_credentials")

            # CLI replay
            res_rep = subprocess.run(
                _cli() + ["planner-replay", "--artifact", str(art_path), "--stage", "acceptance"],
                capture_output=True, text=True, env=clean_env, cwd=tmp, check=False,
            )
            self.assertEqual(res_rep.returncode, 0, res_rep.stdout + res_rep.stderr)
            rep_obj = json.loads(res_rep.stdout)
            self.assertEqual(rep_obj["model_calls_dispatched"], 0)
            self.assertEqual(rep_obj["artifact_digest"], out["artifact_digest"])

            # Verify existing v1/v2 capabilities still work
            res_cap = subprocess.run(
                _cli() + ["capabilities", "--profiles", "--json"],
                capture_output=True, text=True, env=clean_env, cwd=tmp, check=False,
            )
            self.assertEqual(res_cap.returncode, 0, res_cap.stdout + res_cap.stderr)
            self.assertEqual(json.loads(res_cap.stdout)["schema"], "sensei.qa.capabilities/2.0")


if __name__ == "__main__":
    unittest.main()
