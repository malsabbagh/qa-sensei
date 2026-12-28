"""Unit & negative-control tests for configurable QA persona workflows (#79-#82)."""
from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from qasensei_v2.common import QAError, normalized_sha
from qasensei_v2.contracts import validate_v2
from qasensei_v2.oracle import oracle_preview
from qasensei_v2.planner.compiler import compile_plans_to_native
from qasensei_v2.planner.workflow import (
    ADVICE_KIND,
    ADVICE_SCHEMA,
    DEFAULT_RECIPE_ID,
    WORKFLOW_MANIFEST_SCHEMA,
    WORKFLOW_OVERLAY_SCHEMA,
    WORKFLOW_PLAN_SCHEMA,
    explain_workflow_recipe,
    load_prior_workflow_artifacts,
    load_workflow_overlay,
    resolve_workflow_recipe,
    run_planning_workflow,
    validate_advice_output,
)


def _subject(source_id: str = "story-wf-1") -> dict:
    return {
        "repo": "malsabbagh/demo",
        "base": "a" * 40,
        "head": "b" * 40,
        "source_id": source_id,
        "content_sha256": "c" * 64,
    }


def _story() -> dict:
    return {
        "story_id": "ledger-wf",
        "title": "Durable ledger CLI persistence and transfer",
        "requirements": [
            {
                "id": "REQ-1",
                "text": "Added ledger entries must persist across subprocess restart.",
                "mandatory": True,
            },
            {
                "id": "REQ-2",
                "text": "Transfers must conserve total balance across buckets.",
                "mandatory": True,
            },
        ],
        "user_outcomes": ["Durable entries survive restart", "Conservation holds"],
        "scope": "in-process CLI with durable JSON store",
        "policy_constraints": ["pure stdlib", "no network"],
        "clarifications": [],
    }


def _planner_config() -> dict:
    return {
        "schema": "sensei.qa.planner-config/1.0",
        "default_route": {
            "provider": "local-ollama",
            "model": "gemma4:latest",
            "base_url": "http://127.0.0.1:11434/api",
            "credential_env": None,
            "timeout_seconds": 30,
            "max_repair_attempts": 0,
        },
        "stage_overrides": {
            "integration": {
                "provider": "local-ollama",
                "model": "qwen2.5-coder:14b",
                "base_url": "http://127.0.0.1:11434/api",
                "credential_env": None,
                "timeout_seconds": 30,
                "max_repair_attempts": 0,
            }
        },
    }


def _fake_transport(calls: list[dict], *, fail_stage: str | None = None, authority_leak: bool = False):
    def _send(route: dict, messages: list[dict[str, str]]) -> tuple[str, str, dict]:
        user = json.loads(messages[1]["content"])
        schema = user["payload_schema"]
        inp = user["input"]
        calls.append({"schema": schema, "model": route["model"], "stage_id": inp.get("stage_id"), "has_advice": "advisory_inputs" in inp})
        usage = {"input_tokens": 10, "output_tokens": 20, "total_tokens": 30, "cost_usd": None, "known": True}

        if schema == "sensei.qa.advice/1.0":
            sid = inp["stage_id"]
            if fail_stage == sid:
                return ("not json", route["model"], usage)
            payload = {
                "schema": ADVICE_SCHEMA,
                "stage_id": sid,
                "story_id": inp["story_id"],
                "target_stage": inp["target_stage"],
                "advisory_only": True,
                "parent_artifact_digests": inp["parent_artifact_digests"],
                "advice_items": [
                    {
                        "advice_id": "ADV-1",
                        "criterion_ids": [inp["acceptance.criteria"][0]["criterion_id"]],
                        "category": "edge_case",
                        "recommendation": "Verify empty-store restart and duplicate entry preservation.",
                        "rationale": "Boundary restarts can drop newly initialized state.",
                    }
                ],
                "limitations": [],
            }
            if authority_leak:
                payload["waive_criteria"] = ["C-1"]
            return (json.dumps(payload), route["model"], usage)

        if schema == "sensei.qa.acceptance-plan/1.0":
            return (
                json.dumps({
                    "schema": schema,
                    "story_id": inp["story_id"],
                    "revision": 1,
                    "prior_revision_digest": None,
                    "ambiguity_status": "clear",
                    "independence_statement": {"isolated_from_candidate": True, "limitations": []},
                    "criteria": [
                        {
                            "criterion_id": "C-1",
                            "requirement_ids": ["REQ-1"],
                            "origin": "owner_requirement",
                            "mandatory": True,
                            "summary": "Ledger entries persist across subprocess restart",
                            "pass_condition": "show returns added entry after restart",
                            "fail_condition": "show misses added entry after restart",
                            "waivable": False,
                        },
                        {
                            "criterion_id": "C-2",
                            "requirement_ids": ["REQ-2"],
                            "origin": "owner_requirement",
                            "mandatory": True,
                            "summary": "Transfers conserve total balance across buckets",
                            "pass_condition": "sum after transfer equals initial sum",
                            "fail_condition": "sum after transfer changes",
                            "waivable": False,
                        },
                    ],
                    "scope_exclusions": ["GUI"],
                    "unresolved_questions": [],
                }),
                route["model"],
                usage,
            )

        if schema == "sensei.qa.verification-plan/1.0":
            return (
                json.dumps({
                    "schema": schema,
                    "story_id": inp["story_id"],
                    "acceptance_revision": inp["revision"],
                    "parent_artifact_digest": inp["parent_artifact_digest"],
                    "boundary_obligations": ["persist_across_subprocess_restart"],
                    "risk_selection": None,
                    "checks": [
                        {
                            "check_id": "CHK-C1",
                            "criterion_ids": ["C-1"],
                            "level": "integration",
                            "profile": "installed-package/1",
                            "proof_tier": "required",
                            "fixture_ref": "fixtures/ledger-cli-v2",
                            "independent_observable": "entry persisted across restart",
                            "expected_observable": {"persisted": True},
                            "negative_control": {
                                "description": "in-memory only loses entry",
                                "discriminating_observable": {"persisted": False},
                            },
                            "evidence_type": "cli_json_stdout",
                            "inconclusive_disposition": "incomplete_fail_closed",
                            "clarification_owner": "qa-lead",
                        },
                        {
                            "check_id": "CHK-C2",
                            "criterion_ids": ["C-2"],
                            "level": "component",
                            "profile": "installed-package/1",
                            "proof_tier": "required",
                            "fixture_ref": "fixtures/ledger-cli-v2",
                            "independent_observable": "transfer conserves total",
                            "expected_observable": {"total": 15},
                            "negative_control": {
                                "description": "buggy transfer drops unit",
                                "discriminating_observable": {"total": 14},
                            },
                            "evidence_type": "cli_json_stdout",
                            "inconclusive_disposition": "incomplete_fail_closed",
                            "clarification_owner": "qa-lead",
                        },
                    ],
                }),
                route["model"],
                usage,
            )

        if schema == "sensei.qa.integration-plan/1.0":
            return (
                json.dumps({
                    "schema": schema,
                    "story_id": inp["story_id"],
                    "applicability": "applicable",
                    "not_applicable_reason": None,
                    "parent_artifact_digest": inp["parent_artifact_digest"],
                    "stage_scope": "pre_merge",
                    "components": ["ledger-cli", "json-store"],
                    "setup_steps": ["init temp store"],
                    "scenarios": [
                        {
                            "scenario_id": "SC-premerge",
                            "criterion_ids": ["C-1"],
                            "profile": "installed-package/1",
                            "stage": "pre_merge",
                            "steps": [
                                {"step_id": "s1", "action": "write_note", "target": "store", "criterion_ids": ["C-1"], "expected_effect": "entry saved"},
                                {"step_id": "s2", "action": "restart_service", "target": "cli", "criterion_ids": ["C-1"], "expected_effect": "new subprocess"},
                                {"step_id": "s3", "action": "assert_persisted", "target": "store", "criterion_ids": ["C-1"], "expected_effect": "entry present"},
                            ],
                            "boundary_assertions": ["entry survives subprocess restart"],
                            "failure_restart_control": {
                                "control_type": "restart_loss",
                                "description": "faulty baseline loses entry",
                                "fails_when": "entry missing after restart",
                            },
                            "preserves_unrelated_data": True,
                            "evidence_types": ["cli_json_stdout"],
                        },
                    ],
                    "cleanup_steps": ["remove temp store"],
                }),
                route["model"],
                usage,
            )

        raise AssertionError(f"unexpected schema: {schema}")

    return _send


def _interface_contracts() -> list[dict]:
    return [{"contract_id": "ledger-cli-store", "components": ["cli", "store"], "durability": "json-file"}]


class PersonaWorkflowTests(unittest.TestCase):
    def test_global_call_ceiling_reserves_mandatory_stages_before_spending(self):
        calls = []
        common = dict(
            request_id="req", operation_id="op", subject=_subject(), story_input=_story(),
            qualified_profiles=["installed-package/1"], planner_config=_planner_config(),
            interface_contracts=_interface_contracts(), require_boundary_obligations=True,
            transport_fn=_fake_transport(calls), mode="mock",
        )
        with self.assertRaises(QAError) as error:
            run_planning_workflow(**common, invocation={"max_total_calls": 2})
        self.assertEqual(error.exception.code, "insufficient_call_budget")
        self.assertEqual(calls, [])

        overlay = {"schema": WORKFLOW_OVERLAY_SCHEMA, "base": "qa-default/1", "add": [{
            "id": "edge", "kind": ADVICE_KIND, "before": "verification",
            "reads": ["acceptance.criteria"], "feeds": "verification.advice", "optional": True,
        }]}
        result = run_planning_workflow(**common, overlay=overlay, invocation={"max_total_calls": 3})
        self.assertEqual(result["manifest"]["status"], "completed")
        self.assertEqual(result["manifest"]["total_model_calls"], 3)
        self.assertEqual(len(calls), 3)
        advice = result["stage_outputs"]["edge"]
        self.assertEqual(advice["status"], "hold")
        self.assertIn("insufficient_call_budget", advice["hold_reasons"][0])
        self.assertEqual(advice["route"]["calls"], 0)

    def test_stale_stage_receipts_cannot_fund_mandatory_calls(self):
        calls = []
        common = dict(
            request_id="req", subject=_subject(), story_input=_story(),
            qualified_profiles=["installed-package/1"], planner_config=_planner_config(),
            interface_contracts=_interface_contracts(), require_boundary_obligations=True,
            transport_fn=_fake_transport(calls), mode="mock",
        )
        with tempfile.TemporaryDirectory() as directory:
            stage_dir = Path(directory) / "prior"
            prior = run_planning_workflow(**common, operation_id="prior", out_dir=stage_dir,
                                          invocation={"max_total_calls": 3})
            self.assertEqual(prior["manifest"]["status"], "completed")
            for source, op_prefix, saved in (
                ("resume", ("prior", "prior"), {"resume": True, "stage_dir": stage_dir}),
                ("prior_manifest", ("reuse", "changed"),
                 {"prior_manifest": prior["manifest"], "prior_artifacts": prior["stage_outputs"]}),
            ):
                with self.subTest(source=source):
                    calls.clear()
                    replay = run_planning_workflow(**common, operation_id=op_prefix[0], **saved,
                                                   invocation={"max_total_calls": 3})
                    self.assertEqual(replay["manifest"]["total_model_calls"], 0)
                    with self.assertRaises(QAError) as held:
                        run_planning_workflow(**common, operation_id=op_prefix[1], **saved,
                                              invocation={"max_total_calls": 1})
                    self.assertEqual(held.exception.code, "insufficient_call_budget")
                    self.assertEqual(held.exception.details["minimum_calls"], 3)
                    self.assertEqual(calls, [])
            with self.assertRaises(QAError) as wrong_op:
                run_planning_workflow(**common, operation_id="changed", resume=True, stage_dir=stage_dir,
                                      invocation={"max_total_calls": 1})
            self.assertEqual(wrong_op.exception.code, "planner_reconciliation_required")
            self.assertEqual(calls, [])

    def test_budget_change_invalidates_existing_live_admission(self):
        with tempfile.TemporaryDirectory() as directory:
            calls = []
            common = dict(
                request_id="req", operation_id="op", subject=_subject(), story_input=_story(),
                qualified_profiles=["installed-package/1"], planner_config=_planner_config(),
                interface_contracts=_interface_contracts(), out_dir=Path(directory) / "workflow",
                transport_fn=_fake_transport(calls),
            )
            run_planning_workflow(**common, invocation={"max_output_tokens": 517})
            calls.clear()
            with self.assertRaises(QAError) as error:
                run_planning_workflow(**common, resume=True, invocation={"max_output_tokens": 518})
            self.assertEqual(error.exception.code, "llm_route_changed")
            self.assertEqual(calls, [])

    def test_unknown_effect_is_saved_and_same_operation_resume_does_not_repeat_it(self):
        with tempfile.TemporaryDirectory() as directory:
            attempts = []

            def interrupted(route, messages):
                attempts.append(route["model"])
                raise QAError("fixture outage", code="unavailable_route", details={"http_status": 503})

            output = Path(directory) / "workflow"
            common = dict(
                request_id="req", operation_id="op", subject=_subject(), story_input=_story(),
                qualified_profiles=["installed-package/1"], planner_config=_planner_config(),
                interface_contracts=_interface_contracts(), out_dir=output, transport_fn=interrupted,
            )
            first = run_planning_workflow(**common)
            self.assertEqual(first["manifest"]["status"], "hold")
            self.assertEqual(first["manifest"]["total_model_calls"], 1)
            self.assertIn("HTTP 503", first["manifest"]["hold_reasons"][0])
            admission = json.loads((output / "planner-route-admission.json").read_bytes())
            evidence = first["stage_outputs"]["acceptance"]["route"]["execution"]
            self.assertEqual(evidence["profile_sha256"], admission["route_digests"]["acceptance"])
            with self.assertRaises(QAError) as held:
                run_planning_workflow(**common, resume=True)
            self.assertEqual(held.exception.code, "incomplete_stage_requires_review")
            self.assertEqual(len(attempts), 1)

    def test_default_explain_requires_no_workflow_or_config(self):
        plan = explain_workflow_recipe(qualified_profiles=["installed-package/1"])
        self.assertEqual(plan["schema"], WORKFLOW_PLAN_SCHEMA)
        self.assertEqual(plan["recipe_id"], DEFAULT_RECIPE_ID)
        self.assertFalse(plan["overlay_applied"])
        self.assertIsNone(plan["overlay_sha256"])
        self.assertEqual(plan["model_calls_dispatched"], 0)
        self.assertEqual([s["id"] for s in plan["stages"]], ["acceptance", "verification", "integration"])
        self.assertEqual(plan["separate_opt_in_roles"], ["formal", "failure-analysis"])
        self.assertTrue(plan["authority_invariants"]["specialist_advisory_only"])
        self.assertTrue(plan["authority_invariants"]["oracle_freeze_independent"])

    def test_installed_explain_preserves_default_and_tracks_only_the_changed_specialist(self):
        cli = Path(sys.executable).with_name("qa-sensei")
        if not cli.is_file():
            self.skipTest("requires the installed QA wheel")
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)

            def inspect(*args):
                output = subprocess.check_output(
                    [cli, "workflow-explain", *args], cwd=root, timeout=20,
                )
                doc = json.loads(output)
                self.assertEqual(doc["schema"], "sensei.qa.workflow-plan/1.0")
                self.assertEqual(doc["recipe_id"], "qa-default/1")
                self.assertEqual(doc["model_calls_dispatched"], 0)
                self.assertEqual(doc["separate_opt_in_roles"], ["formal", "failure-analysis"])
                return doc

            default = inspect()
            self.assertEqual(list(root.iterdir()), [])
            self.assertEqual([s["id"] for s in default["stages"]], ["acceptance", "verification", "integration"])
            a, v, i = default["stages"]
            self.assertEqual([a["optional"], v["optional"], i["optional"]], [False, False, True])
            self.assertEqual(a["feeds"], v["reads"])
            self.assertEqual(v["feeds"], i["reads"])
            self.assertTrue(all(s["route"]["provider"] == "unconfigured" for s in default["stages"]))

            prompt = root / "advice.md"
            prompt.write_text("Consider the empty cart.", encoding="utf-8")
            overlay = {
                "schema": "sensei.qa.workflow-overlay/1.0", "base": "qa-default/1",
                "add": [{"id": "cart", "kind": "qa-advice/1", "before": "verification",
                         "reads": ["acceptance.criteria"], "feeds": "verification.advice",
                         "optional": True, "prompt": prompt.name}],
            }
            (root / "recipe.json").write_text(json.dumps(overlay), encoding="utf-8")
            args = ("--workflow", "recipe.json", "--profiles", "installed-package/1, installed-package/1")
            first = inspect(*args)
            self.assertEqual(first, inspect(*args))
            self.assertEqual(first["qualified_profiles"], ["installed-package/1"])
            self.assertEqual([s["id"] for s in first["stages"]], ["acceptance", "cart", "verification", "integration"])
            self.assertEqual(first["stages"][1]["reads"], ["acceptance.criteria"])
            self.assertEqual(first["stages"][1]["feeds"], ["verification.advice"])
            self.assertEqual(first["stages"][1]["feed_target"], "verification")
            self.assertNotEqual(first["effective_recipe_sha256"], default["effective_recipe_sha256"])

            prompt.write_text("Consider a cart with one item.", encoding="utf-8")
            second = inspect(*args)
            self.assertEqual(first["overlay_sha256"], second["overlay_sha256"])
            self.assertNotEqual(first["effective_recipe_sha256"], second["effective_recipe_sha256"])
            self.assertNotEqual(first["stages"][1]["stage_profile_digest"],
                                second["stages"][1]["stage_profile_digest"])
            self.assertEqual([s for s in first["stages"] if s["builtin"]],
                             [s for s in second["stages"] if s["builtin"]])
            self.assertEqual(inspect(), default)

    def test_valid_overlay_explain_and_preflight_controls(self):
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            prompts = d / "prompts"
            prompts.mkdir()
            (prompts / "team.md").write_text("Focus on boundary restart edge cases.\n", encoding="utf-8")
            (prompts / "edge.md").write_text("Propose edge-case tests only.\n", encoding="utf-8")

            overlay = {
                "schema": WORKFLOW_OVERLAY_SCHEMA,
                "base": "qa-default/1",
                "override": {
                    "verification": {
                        "prompt": "prompts/team.md",
                        "model": "qwen2.5-coder:14b",
                    }
                },
                "add": [
                    {
                        "id": "edge-cases",
                        "kind": ADVICE_KIND,
                        "before": "verification",
                        "reads": ["acceptance.criteria"],
                        "feeds": "verification.advice",
                        "prompt": "prompts/edge.md",
                        "model": "gemma4:latest",
                        "optional": True,
                    }
                ],
            }
            ov_path = d / "workflow.json"
            ov_path.write_text(json.dumps(overlay), encoding="utf-8")
            loaded, ov_dir, ov_sha = load_workflow_overlay(ov_path)
            plan = explain_workflow_recipe(
                overlay=loaded,
                overlay_dir=ov_dir,
                overlay_sha256=ov_sha,
                planner_config=_planner_config(),
                qualified_profiles=["installed-package/1"],
            )
            self.assertEqual(
                [s["id"] for s in plan["stages"]],
                ["acceptance", "edge-cases", "verification", "integration"],
            )
            ver_stage = next(s for s in plan["stages"] if s["id"] == "verification")
            self.assertEqual(ver_stage["route"]["model"], "qwen2.5-coder:14b")
            self.assertTrue(ver_stage["prompt_ref"].startswith("append:prompts/team.md"))

            # Conflict: model vs route.model
            bad_conflict = {
                "schema": WORKFLOW_OVERLAY_SCHEMA,
                "base": "qa-default/1",
                "override": {
                    "verification": {
                        "model": "gemma4:latest",
                        "route": {
                            "provider": "local-ollama",
                            "model": "qwen2.5-coder:14b",
                        },
                    }
                },
            }
            with self.assertRaises(QAError) as ctx:
                resolve_workflow_recipe(overlay=bad_conflict, overlay_dir=d)
            self.assertEqual(ctx.exception.code, "workflow_config_conflict")

            # Invalid role
            bad_role = {
                "schema": WORKFLOW_OVERLAY_SCHEMA,
                "base": "qa-default/1",
                "add": [{
                    "id": "evil-approver",
                    "kind": ADVICE_KIND,
                    "role": "approver",
                    "before": "verification",
                    "reads": ["acceptance.criteria"],
                    "feeds": "verification.advice",
                }],
            }
            with self.assertRaises(QAError) as ctx:
                resolve_workflow_recipe(overlay=bad_role, overlay_dir=d)
            self.assertEqual(ctx.exception.code, "invalid_stage_role")

            # Unknown stage in override & formal not overridable here
            for bad_stage in ("nope", "formal"):
                with self.assertRaises(QAError) as ctx:
                    resolve_workflow_recipe(
                        overlay={
                            "schema": WORKFLOW_OVERLAY_SCHEMA,
                            "base": "qa-default/1",
                            "override": {bad_stage: {"model": "gemma4:latest"}},
                        },
                        overlay_dir=d,
                    )
                self.assertEqual(ctx.exception.code, "unknown_stage")

            # Stage ID collision with built-in and duplicates
            for dup_id in ("verification", "edge-cases"):
                adds = [{
                    "id": "edge-cases",
                    "kind": ADVICE_KIND,
                    "before": "verification",
                    "reads": ["acceptance.criteria"],
                    "feeds": "verification.advice",
                }, {
                    "id": dup_id,
                    "kind": ADVICE_KIND,
                    "before": "integration",
                    "reads": ["verification.checks"],
                    "feeds": "integration.advice",
                }]
                with self.assertRaises(QAError) as ctx:
                    resolve_workflow_recipe(
                        overlay={"schema": WORKFLOW_OVERLAY_SCHEMA, "base": "qa-default/1", "add": adds},
                        overlay_dir=d,
                    )
                self.assertEqual(ctx.exception.code, "stage_id_collision")

            # Unsupported stage kind
            with self.assertRaises(QAError) as ctx:
                resolve_workflow_recipe(
                    overlay={
                        "schema": WORKFLOW_OVERLAY_SCHEMA,
                        "base": "qa-default/1",
                        "add": [{
                            "id": "custom-gate",
                            "kind": "qa-gate/1",
                            "before": "verification",
                            "reads": ["acceptance.criteria"],
                            "feeds": "verification.advice",
                        }],
                    },
                    overlay_dir=d,
                )
            self.assertEqual(ctx.exception.code, "unsupported_stage_kind")

            # Unknown read port
            with self.assertRaises(QAError) as ctx:
                resolve_workflow_recipe(
                    overlay={
                        "schema": WORKFLOW_OVERLAY_SCHEMA,
                        "base": "qa-default/1",
                        "add": [{
                            "id": "bad-port",
                            "kind": ADVICE_KIND,
                            "before": "verification",
                            "reads": ["candidate.diff"],
                            "feeds": "verification.advice",
                        }],
                    },
                    overlay_dir=d,
                )
            self.assertEqual(ctx.exception.code, "unknown_port")

            # Forward/cyclic read port
            with self.assertRaises(QAError) as ctx:
                resolve_workflow_recipe(
                    overlay={
                        "schema": WORKFLOW_OVERLAY_SCHEMA,
                        "base": "qa-default/1",
                        "add": [{
                            "id": "fwd-port",
                            "kind": ADVICE_KIND,
                            "before": "verification",
                            "reads": ["verification.checks"],
                            "feeds": "verification.advice",
                        }],
                    },
                    overlay_dir=d,
                )
            self.assertEqual(ctx.exception.code, "forward_or_cyclic_port")

            # Invalid feed port (non-advice & backward target)
            for bad_feed in ("verification.checks", "acceptance.advice"):
                with self.assertRaises(QAError) as ctx:
                    resolve_workflow_recipe(
                        overlay={
                            "schema": WORKFLOW_OVERLAY_SCHEMA,
                            "base": "qa-default/1",
                            "add": [{
                                "id": "bad-feed",
                                "kind": ADVICE_KIND,
                                "before": "verification",
                                "reads": ["acceptance.criteria"],
                                "feeds": bad_feed,
                            }],
                        },
                        overlay_dir=d,
                    )
                self.assertEqual(ctx.exception.code, "invalid_feed_port")

            # Prompt traversal, absolute path, and symlink
            outside = Path(td).parent / "outside-secret.md"
            for bad_prompt in ("../outside-secret.md", str(outside)):
                with self.assertRaises(QAError) as ctx:
                    resolve_workflow_recipe(
                        overlay={
                            "schema": WORKFLOW_OVERLAY_SCHEMA,
                            "base": "qa-default/1",
                            "override": {"verification": {"prompt": bad_prompt}},
                        },
                        overlay_dir=d,
                    )
                self.assertEqual(ctx.exception.code, "invalid_prompt_path")

            sym = prompts / "link.md"
            os.symlink(prompts / "team.md", sym)
            with self.assertRaises(QAError) as ctx:
                resolve_workflow_recipe(
                    overlay={
                        "schema": WORKFLOW_OVERLAY_SCHEMA,
                        "base": "qa-default/1",
                        "override": {"verification": {"prompt": "prompts/link.md"}},
                    },
                    overlay_dir=d,
                )
            self.assertEqual(ctx.exception.code, "invalid_prompt_path")

    def test_selective_invalidation_replay_and_compiler_provenance(self):
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            prompts = d / "prompts"
            prompts.mkdir()
            team_prompt = prompts / "team.md"
            team_prompt.write_text("Prefer restart durability checks.\n", encoding="utf-8")

            subj = _subject()
            cfg = _planner_config()
            story = _story()
            catalog = json.loads((Path(__file__).resolve().parent.parent / "fixtures" / "notes-v2" / "catalog.json").read_bytes())
            # Match the installed-package test profile selected by the fake planner below.
            catalog["profiles"]["installed-package/1"]["qualified"] = True

            # 1. Default run (no workflow file) -> 3 calls
            calls1: list[dict] = []
            def_dir = d / "run-default"
            res1 = run_planning_workflow(
                request_id="r1",
                operation_id="op1",
                subject=subj,
                story_input=story,
                qualified_profiles=["installed-package/1"],
                planner_config=cfg,
                interface_contracts=_interface_contracts(),
                out_dir=def_dir,
                transport_fn=_fake_transport(calls1),
            )
            self.assertEqual(res1["manifest"]["schema"], WORKFLOW_MANIFEST_SCHEMA)
            self.assertEqual(res1["manifest"]["total_model_calls"], 3)
            self.assertEqual(res1["manifest"]["executed_stages"], ["acceptance", "verification", "integration"])
            self.assertEqual(res1["manifest"]["reused_stages"], [])

            # Compile with workflow_manifest -> records advisory provenance
            compiled1 = compile_plans_to_native(
                subject=subj,
                acceptance_output=res1["stage_outputs"]["acceptance"],
                verification_output=res1["stage_outputs"]["verification"],
                integration_output=res1["stage_outputs"]["integration"],
                workflow_manifest=res1["manifest"],
                catalog=catalog,
            )
            self.assertEqual(compiled1["compile_manifest"]["workflow_provenance"]["recipe_id"], DEFAULT_RECIPE_ID)
            self.assertTrue(compiled1["compile_manifest"]["workflow_provenance"]["advisory_only"])
            validate_v2("compile-manifest", compiled1["compile_manifest"])

            # 2. Unchanged default replay -> 0 model calls
            prior_m, prior_a = load_prior_workflow_artifacts(def_dir / "workflow-manifest.json")
            calls2: list[dict] = []
            res2 = run_planning_workflow(
                request_id="r2",
                operation_id="op1",
                subject=subj,
                story_input=story,
                qualified_profiles=["installed-package/1"],
                planner_config=cfg,
                interface_contracts=_interface_contracts(),
                prior_manifest=prior_m,
                prior_artifacts=prior_a,
                transport_fn=_fake_transport(calls2),
            )
            self.assertEqual(res2["manifest"]["total_model_calls"], 0)
            self.assertEqual(len(calls2), 0)
            self.assertEqual(res2["manifest"]["reused_stages"], ["acceptance", "verification", "integration"])

            # 3. Extended overlay (override verification + add edge-cases before verification)
            #    reuses `acceptance` with 0 calls, runs ONLY edge-cases, verification, integration
            overlay = {
                "schema": WORKFLOW_OVERLAY_SCHEMA,
                "base": "qa-default/1",
                "override": {
                    "verification": {"prompt": "prompts/team.md", "model": "qwen2.5-coder:14b"}
                },
                "add": [{
                    "id": "edge-cases",
                    "kind": ADVICE_KIND,
                    "before": "verification",
                    "reads": ["acceptance.criteria"],
                    "feeds": "verification.advice",
                }],
            }
            calls3: list[dict] = []
            ext_dir = d / "run-extended"
            res3 = run_planning_workflow(
                request_id="r3",
                operation_id="op1",
                subject=subj,
                story_input=story,
                qualified_profiles=["installed-package/1"],
                planner_config=cfg,
                overlay=overlay,
                overlay_dir=d,
                interface_contracts=_interface_contracts(),
                prior_manifest=prior_m,
                prior_artifacts=prior_a,
                out_dir=ext_dir,
                transport_fn=_fake_transport(calls3),
            )
            self.assertEqual(res3["manifest"]["reused_stages"], ["acceptance"])
            self.assertEqual(res3["manifest"]["executed_stages"], ["edge-cases", "verification", "integration"])
            self.assertEqual(res3["manifest"]["total_model_calls"], 3)
            self.assertTrue(any(c["has_advice"] and c["schema"] == "sensei.qa.verification-plan/1.0" for c in calls3))

            # Compiler records specialist digest; stale default manifest MUST be refused
            compiled3 = compile_plans_to_native(
                subject=subj,
                acceptance_output=res3["stage_outputs"]["acceptance"],
                verification_output=res3["stage_outputs"]["verification"],
                integration_output=res3["stage_outputs"]["integration"],
                workflow_manifest=res3["manifest"],
                catalog=catalog,
            )
            self.assertIn("edge-cases", compiled3["compile_manifest"]["workflow_provenance"]["specialist_digests"])
            validate_v2("compile-manifest", compiled3["compile_manifest"])
            with self.assertRaises(QAError) as ctx:
                compile_plans_to_native(
                    subject=subj,
                    acceptance_output=res3["stage_outputs"]["acceptance"],
                    verification_output=res3["stage_outputs"]["verification"],
                    integration_output=res3["stage_outputs"]["integration"],
                    workflow_manifest=res1["manifest"],
                    catalog=catalog,
                )
            self.assertEqual(ctx.exception.code, "stale_digest")

            # 4. Change ONLY verification prompt -> acceptance AND edge-cases reused!
            team_prompt.write_text("Prefer restart durability checks AND empty store checks.\n", encoding="utf-8")
            ext_m, ext_a = load_prior_workflow_artifacts(ext_dir / "workflow-manifest.json")
            calls4: list[dict] = []
            res4 = run_planning_workflow(
                request_id="r4",
                operation_id="op1",
                subject=subj,
                story_input=story,
                qualified_profiles=["installed-package/1"],
                planner_config=cfg,
                overlay=overlay,
                overlay_dir=d,
                interface_contracts=_interface_contracts(),
                prior_manifest=ext_m,
                prior_artifacts=ext_a,
                transport_fn=_fake_transport(calls4),
            )
            self.assertEqual(res4["manifest"]["reused_stages"], ["acceptance", "edge-cases"])
            self.assertEqual(res4["manifest"]["executed_stages"], ["verification", "integration"])
            self.assertEqual(res4["manifest"]["total_model_calls"], 2)

            # 4b. Change requested_methods -> acceptance & edge-cases reused, verification & integration rerun
            calls4b: list[dict] = []
            res4b = run_planning_workflow(
                request_id="r4b",
                operation_id="op1",
                subject=subj,
                story_input=story,
                qualified_profiles=["installed-package/1"],
                planner_config=cfg,
                overlay=overlay,
                overlay_dir=d,
                interface_contracts=_interface_contracts(),
                requested_methods=[{
                    "method_id": "pstack.principle-prove-it-works",
                    "version": "0.15.49",
                    "pin_sha256": "1" * 64,
                    "role": "qa",
                    "passive_only": True,
                }],
                prior_manifest=ext_m,
                prior_artifacts=ext_a,
                transport_fn=_fake_transport(calls4b),
            )
            self.assertEqual(res4b["manifest"]["reused_stages"], ["acceptance", "edge-cases"])
            self.assertEqual(res4b["manifest"]["executed_stages"], ["verification", "integration"])
            self.assertEqual(res4b["manifest"]["total_model_calls"], 2)

            # 5. Optional specialist failure yields typed absence; required specialist failure holds
            opt_overlay = {
                "schema": WORKFLOW_OVERLAY_SCHEMA,
                "base": "qa-default/1",
                "add": [{
                    "id": "opt-adv",
                    "kind": ADVICE_KIND,
                    "before": "verification",
                    "reads": ["acceptance.criteria"],
                    "feeds": "verification.advice",
                    "optional": True,
                }],
            }
            calls5: list[dict] = []
            res5 = run_planning_workflow(
                request_id="r5",
                operation_id="op1",
                subject=subj,
                story_input=story,
                qualified_profiles=["installed-package/1"],
                planner_config=cfg,
                overlay=opt_overlay,
                overlay_dir=d,
                interface_contracts=_interface_contracts(),
                transport_fn=_fake_transport(calls5, fail_stage="opt-adv"),
            )
            self.assertEqual(res5["manifest"]["status"], "completed")
            ver_inp_adv = res5["stage_outputs"]["verification"]
            self.assertEqual(ver_inp_adv["status"], "completed")
            self.assertTrue(any(c["has_advice"] and c["schema"] == "sensei.qa.verification-plan/1.0" for c in calls5))

            req_overlay = json.loads(json.dumps(opt_overlay))
            req_overlay["add"][0]["optional"] = False
            calls6: list[dict] = []
            res6 = run_planning_workflow(
                request_id="r6",
                operation_id="op1",
                subject=subj,
                story_input=story,
                qualified_profiles=["installed-package/1"],
                planner_config=cfg,
                overlay=req_overlay,
                overlay_dir=d,
                interface_contracts=_interface_contracts(),
                transport_fn=_fake_transport(calls6, fail_stage="opt-adv"),
            )
            self.assertEqual(res6["manifest"]["status"], "hold")
            self.assertIn("required_specialist_failed:opt-adv", res6["manifest"]["hold_reasons"])

            # 6. Changing specialist feed target invalidates that specialist (no stale reuse)
            moved_overlay = json.loads(json.dumps(overlay))
            moved_overlay["add"][0]["feeds"] = "integration.advice"
            calls7: list[dict] = []
            res7 = run_planning_workflow(
                request_id="r7",
                operation_id="op1",
                subject=subj,
                story_input=story,
                qualified_profiles=["installed-package/1"],
                planner_config=cfg,
                overlay=moved_overlay,
                overlay_dir=d,
                interface_contracts=_interface_contracts(),
                prior_manifest=ext_m,
                prior_artifacts=ext_a,
                transport_fn=_fake_transport(calls7),
            )
            self.assertEqual(res7["manifest"]["reused_stages"], ["acceptance"])
            self.assertIn("edge-cases", res7["manifest"]["executed_stages"])

            # 7. Held workflow manifest refused by compiler
            with self.assertRaises(QAError) as ctx:
                compile_plans_to_native(
                    subject=subj,
                    acceptance_output=res3["stage_outputs"]["acceptance"],
                    verification_output=res3["stage_outputs"]["verification"],
                    integration_output=res3["stage_outputs"]["integration"],
                    workflow_manifest=res6["manifest"],
                    catalog=catalog,
                )
            self.assertEqual(ctx.exception.code, "invalid_workflow_manifest")

            # 8. Missing upstream port field raises upstream_not_ready (RS-6C6ED8)
            from qasensei_v2.planner.workflow import _extract_port_values

            with self.assertRaises(QAError) as ctx:
                _extract_port_values(
                    ["verification.checks"],
                    story_input=story,
                    builtin_outputs={"verification": {"artifact_digest": "a" * 64, "payload": {"story_id": story["story_id"]}}},
                )
            self.assertEqual(ctx.exception.code, "upstream_not_ready")

    def test_advice_rejects_authority_escalation(self):
        with self.assertRaises(QAError) as ctx:
            validate_advice_output(
                {
                    "schema": ADVICE_SCHEMA,
                    "stage_id": "edge-cases",
                    "story_id": "ledger-wf",
                    "target_stage": "verification",
                    "advisory_only": True,
                    "parent_artifact_digests": ["a" * 64],
                    "waive_criteria": ["C-1"],
                    "advice_items": [{
                        "advice_id": "ADV-1",
                        "criterion_ids": ["C-1"],
                        "category": "edge",
                        "recommendation": "Check empty file.",
                        "rationale": "Avoid crash.",
                    }],
                    "limitations": [],
                },
                stage_id="edge-cases",
                story_id="ledger-wf",
                target_stage="verification",
                expected_parent_digests=["a" * 64],
                allowed_criterion_ids={"C-1"},
            )
        self.assertEqual(ctx.exception.code, "forbidden_authority_escalation")

        with self.assertRaises(QAError) as ctx:
            validate_advice_output(
                {
                    "schema": ADVICE_SCHEMA,
                    "stage_id": "edge-cases",
                    "story_id": "ledger-wf",
                    "target_stage": "verification",
                    "advisory_only": False,
                    "parent_artifact_digests": ["a" * 64],
                    "advice_items": [{
                        "advice_id": "ADV-1",
                        "criterion_ids": ["C-1"],
                        "category": "edge",
                        "recommendation": "Check empty file.",
                        "rationale": "Avoid crash.",
                    }],
                    "limitations": [],
                },
                stage_id="edge-cases",
                story_id="ledger-wf",
                target_stage="verification",
                expected_parent_digests=["a" * 64],
                allowed_criterion_ids={"C-1"},
            )
        self.assertEqual(ctx.exception.code, "forbidden_authority_escalation")


if __name__ == "__main__":
    unittest.main()
