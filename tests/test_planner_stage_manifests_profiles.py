"""Tests for planner stage restart, independent per-stage manifests, and runtime observation validation."""
from __future__ import annotations

from copy import deepcopy
import hashlib
from http.server import BaseHTTPRequestHandler, HTTPServer
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest.mock import patch

from qasensei_v2.common import QAError, canon, normalized_sha, sha256_bytes
from qasensei_v2.planner.attempts import StageAttempt
from qasensei_v2.planner.workflow import (
    ADVICE_KIND,
    ADVICE_SCHEMA,
    STAGE_MANIFEST_SCHEMA,
    WORKFLOW_OVERLAY_SCHEMA,
    load_prior_workflow_artifacts,
    load_stage_manifests,
    run_planning_workflow,
    stage_manifest_paths,
    verify_stage_manifest,
)
from qasensei_v2.profiles import validate_required_observations
from qasensei_v2.profiles.browser_journey import (
    FakeBrowserDriver,
    QUALIFICATION_TARGET,
    run_browser_journey_plan,
)
from qasensei_v2.profiles.container_service import (
    ContainerLifecycleController,
    FakeContainerEngine,
    run_container_service_plan,
)
from qasensei_v2.profiles.installed_package import run_installed_package_plan

ROOT = Path(__file__).resolve().parent.parent
NOTES_CLI_BUILDER = ROOT / "fixtures" / "notes-cli-v2" / "builder.py"


def _load_notes_builder():
    spec = importlib.util.spec_from_file_location("notes_cli_v2_builder_obs", NOTES_CLI_BUILDER)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _subject(source_id: str = "story-ckpt-1") -> dict:
    return {
        "repo": "malsabbagh/demo",
        "base": "a" * 40,
        "head": "b" * 40,
        "source_id": source_id,
        "content_sha256": "c" * 64,
    }


def _story(title: str = "Durable ledger CLI persistence") -> dict:
    return {
        "story_id": "ledger-ckpt",
        "title": title,
        "requirements": [
            {
                "id": "REQ-1",
                "text": "Added ledger entries must persist across subprocess restart.",
                "mandatory": True,
            }
        ],
        "user_outcomes": ["Durable entries survive restart"],
        "scope": "CLI with JSON store",
        "policy_constraints": ["pure stdlib"],
        "clarifications": [],
    }


def _planner_config(base_url: str = "http://127.0.0.1:11434/api") -> dict:
    return {
        "schema": "sensei.qa.planner-config/1.0",
        "default_route": {
            "provider": "local-ollama",
            "model": "gemma4:latest",
            "base_url": base_url,
            "credential_env": None,
            "timeout_seconds": 30,
            "max_repair_attempts": 0,
        },
        "stage_overrides": {},
    }


def _stage_payload(schema: str, inp: dict, *, fail_advice: bool = False) -> str | None:
    if schema == ADVICE_SCHEMA:
        if fail_advice:
            return "not json"
        return json.dumps({
            "schema": ADVICE_SCHEMA,
            "stage_id": inp["stage_id"],
            "story_id": inp["story_id"],
            "target_stage": inp["target_stage"],
            "advisory_only": True,
            "parent_artifact_digests": inp["parent_artifact_digests"],
            "advice_items": [{
                "advice_id": "ADV-1",
                "criterion_ids": [inp["acceptance.criteria"][0]["criterion_id"]],
                "category": "edge_case",
                "recommendation": "Check empty-store restart.",
                "rationale": "Boundary restarts can drop state.",
            }],
            "limitations": [],
        })
    if schema == "sensei.qa.acceptance-plan/1.0":
        return json.dumps({
            "schema": schema,
            "story_id": inp["story_id"],
            "revision": 1,
            "prior_revision_digest": None,
            "ambiguity_status": "clear",
            "independence_statement": {"isolated_from_candidate": True, "limitations": []},
            "criteria": [{
                "criterion_id": "C-1",
                "requirement_ids": ["REQ-1"],
                "origin": "owner_requirement",
                "mandatory": True,
                "summary": "Entries persist across restart",
                "pass_condition": "show returns entry after restart",
                "fail_condition": "show misses entry after restart",
                "waivable": False,
            }],
            "scope_exclusions": ["GUI"],
            "unresolved_questions": [],
        })
    if schema == "sensei.qa.verification-plan/1.0":
        return json.dumps({
            "schema": schema,
            "story_id": inp["story_id"],
            "acceptance_revision": inp["revision"],
            "parent_artifact_digest": inp["parent_artifact_digest"],
            "boundary_obligations": ["persist_across_subprocess_restart"],
            "risk_selection": None,
            "checks": [{
                "check_id": "CHK-C1",
                "criterion_ids": ["C-1"],
                "level": "integration",
                "profile": "installed-package/1",
                "proof_tier": "required",
                "fixture_ref": "fixtures/ledger-cli-v2",
                "independent_observable": "entry persisted across restart",
                "expected_observable": {"persisted": True},
                "negative_control": {
                    "description": "volatile memory drops entry",
                    "discriminating_observable": {"persisted": False},
                },
                "evidence_type": "cli_json_stdout",
                "inconclusive_disposition": "incomplete_fail_closed",
                "clarification_owner": "qa-lead",
            }],
        })
    if schema == "sensei.qa.integration-plan/1.0":
        return json.dumps({
            "schema": schema,
            "story_id": inp["story_id"],
            "applicability": "applicable",
            "not_applicable_reason": None,
            "parent_artifact_digest": inp["parent_artifact_digest"],
            "stage_scope": "pre_merge",
            "components": ["ledger-cli", "json-store"],
            "setup_steps": ["init temp store"],
            "scenarios": [{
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
            }],
            "cleanup_steps": ["remove temp store"],
        })
    return None


def _fake_transport(
    calls: list[dict],
    *,
    crash_schema: str | None = None,
    crash_stage: str | None = None,
    fail_advice_stage: str | None = None,
):
    def _send(route: dict, messages: list[dict[str, str]]) -> tuple[str, str, dict]:
        user = json.loads(messages[1]["content"])
        schema = user["payload_schema"]
        inp = user["input"]
        stage_label = inp.get("stage_id") or schema
        if crash_schema == schema or (crash_stage and inp.get("stage_id") == crash_stage):
            raise RuntimeError(f"simulated crash on {stage_label}")
        calls.append({
            "schema": schema,
            "stage_id": inp.get("stage_id"),
            "has_advice": "advisory_inputs" in inp,
            "model": route["model"],
        })
        usage = {"input_tokens": 5, "output_tokens": 10, "total_tokens": 15, "cost_usd": None, "known": True}
        out = _stage_payload(schema, inp, fail_advice=(fail_advice_stage == inp.get("stage_id")))
        assert out is not None, f"unexpected schema {schema}"
        return (out, route["model"], usage)

    return _send


def _contracts() -> list[dict]:
    return [{"contract_id": "ledger-cli-store", "components": ["cli", "store"], "durability": "json-file"}]


def _resign_manifest(mf: dict) -> dict:
    updated = {k: v for k, v in mf.items() if k != "manifest_sha256"}
    updated["manifest_sha256"] = normalized_sha(updated)
    return updated


def _interrupt_proven_unsent(stage_id, label):
    """Interrupt before intent/transport; unlike a thrown sender, this proves no dispatch."""
    original = StageAttempt.before_send

    def before_send(attempt):
        if attempt.intent["binding"]["stage_id"] == stage_id:
            raise RuntimeError(f"simulated crash on {label}")
        return original(attempt)

    return patch.object(StageAttempt, "before_send", before_send)


class PlannerStageManifestTests(unittest.TestCase):
    def test_crash_after_acceptance_verification_and_specialist_resume_zero_repeat_calls(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            overlay = {
                "schema": WORKFLOW_OVERLAY_SCHEMA,
                "base": "qa-default/1",
                "add": [{
                    "id": "edge-cases",
                    "kind": ADVICE_KIND,
                    "before": "verification",
                    "reads": ["acceptance.criteria"],
                    "feeds": "verification.advice",
                    "optional": True,
                }],
            }
            out_dir = root / "wf"

            # 1. Crash on edge-cases right after acceptance completed.
            calls1: list[dict] = []
            with _interrupt_proven_unsent("edge-cases", "edge-cases"), self.assertRaisesRegex(
                RuntimeError, "simulated crash on edge-cases"
            ):
                run_planning_workflow(
                    request_id="r1",
                    operation_id="op1",
                    subject=_subject(),
                    story_input=_story(),
                    qualified_profiles=["installed-package/1"],
                    planner_config=_planner_config(),
                    overlay=overlay,
                    overlay_dir=root,
                    interface_contracts=_contracts(),
                    out_dir=out_dir,
                    transport_fn=_fake_transport(calls1),
                )
            self.assertEqual([c["schema"] for c in calls1], ["sensei.qa.acceptance-plan/1.0"])
            acc_mf_path, acc_art_path, acc_rel = stage_manifest_paths(out_dir, "acceptance")
            self.assertTrue(acc_mf_path.is_file())
            self.assertTrue(acc_art_path.is_file())
            acc_mf = json.loads(acc_mf_path.read_bytes())
            self.assertEqual(acc_mf["schema"], STAGE_MANIFEST_SCHEMA)
            self.assertEqual(acc_mf["status"], "completed")
            self.assertEqual(acc_mf["output_artifact_path"], acc_rel)
            self.assertEqual(acc_mf["output_sha256"], sha256_bytes(acc_art_path.read_bytes()))
            self.assertEqual(
                set(acc_mf.keys()),
                {
                    "schema",
                    "stage_id",
                    "kind",
                    "role",
                    "optional",
                    "stage_profile_digest",
                    "effective_recipe_sha256",
                    "parent_artifact_digests",
                    "input_sha256",
                    "output_sha256",
                    "output_artifact_path",
                    "status",
                    "recorded_at",
                    "manifest_sha256",
                },
            )

            # 2. Resume, complete edge-cases, then crash on verification!
            calls2: list[dict] = []
            with _interrupt_proven_unsent("verification", "sensei.qa.verification-plan/1.0"), self.assertRaisesRegex(
                RuntimeError, "simulated crash on sensei.qa.verification-plan/1.0"
            ):
                run_planning_workflow(
                    request_id="r2",
                    operation_id="op1",
                    subject=_subject(),
                    story_input=_story(),
                    qualified_profiles=["installed-package/1"],
                    planner_config=_planner_config(),
                    overlay=overlay,
                    overlay_dir=root,
                    interface_contracts=_contracts(),
                    out_dir=out_dir,
                    resume=True,
                    transport_fn=_fake_transport(calls2),
                )
            # Zero repeat calls to acceptance; only edge-cases dispatched before crash.
            self.assertEqual([c["stage_id"] or c["schema"] for c in calls2], ["edge-cases"])
            edge_mf_path, _, _ = stage_manifest_paths(out_dir, "edge-cases")
            self.assertTrue(edge_mf_path.is_file())

            # 3. Resume, complete verification (with edge-cases advice!), then crash on integration!
            calls3: list[dict] = []
            with _interrupt_proven_unsent("integration", "sensei.qa.integration-plan/1.0"), self.assertRaisesRegex(
                RuntimeError, "simulated crash on sensei.qa.integration-plan/1.0"
            ):
                run_planning_workflow(
                    request_id="r3",
                    operation_id="op1",
                    subject=_subject(),
                    story_input=_story(),
                    qualified_profiles=["installed-package/1"],
                    planner_config=_planner_config(),
                    overlay=overlay,
                    overlay_dir=root,
                    interface_contracts=_contracts(),
                    out_dir=out_dir,
                    resume=True,
                    transport_fn=_fake_transport(calls3),
                )
            self.assertEqual([c["schema"] for c in calls3], ["sensei.qa.verification-plan/1.0"])
            self.assertTrue(calls3[0]["has_advice"])
            ver_mf_path, _, _ = stage_manifest_paths(out_dir, "verification")
            self.assertTrue(ver_mf_path.is_file())

            # 4. Resume completes integration with ZERO repeat calls to acceptance, edge-cases, verification.
            calls4: list[dict] = []
            res = run_planning_workflow(
                request_id="r4",
                operation_id="op1",
                subject=_subject(),
                story_input=_story(),
                qualified_profiles=["installed-package/1"],
                planner_config=_planner_config(),
                overlay=overlay,
                overlay_dir=root,
                interface_contracts=_contracts(),
                out_dir=out_dir,
                resume=True,
                transport_fn=_fake_transport(calls4),
            )
            self.assertEqual([c["schema"] for c in calls4], ["sensei.qa.integration-plan/1.0"])
            self.assertEqual(res["manifest"]["reused_stages"], ["acceptance", "edge-cases", "verification"])
            self.assertEqual(res["manifest"]["executed_stages"], ["integration"])
            self.assertEqual(res["manifest"]["total_model_calls"], 1)
            self.assertEqual(res["manifest"]["status"], "completed")
            # First-time execution of integration must NOT be reported as invalidated (RS-1405B6).
            self.assertEqual(res["invalidated_stages"], [])

            # 4b. Resuming into a separate out_dir preserves original checkpoint manifest verbatim (RS-5E4D10).
            copy_dir = root / "wf-copy"
            res_copy = run_planning_workflow(
                request_id="r4b",
                operation_id="op1",
                subject=_subject(),
                story_input=_story(),
                qualified_profiles=["installed-package/1"],
                planner_config=_planner_config(),
                overlay=overlay,
                overlay_dir=root,
                interface_contracts=_contracts(),
                stage_dir=out_dir,
                out_dir=copy_dir,
                resume=True,
                transport_fn=_fake_transport([]),
            )
            self.assertEqual(res_copy["invalidated_stages"], [])
            for sid in ("acceptance", "edge-cases", "verification", "integration"):
                src_mf, _, _ = stage_manifest_paths(out_dir, sid)
                dst_mf, _, _ = stage_manifest_paths(copy_dir, sid)
                self.assertEqual(json.loads(dst_mf.read_bytes()), json.loads(src_mf.read_bytes()))

            # 5. Full replay with --resume dispatches EXACTLY zero model calls.
            calls5: list[dict] = []
            res_replay = run_planning_workflow(
                request_id="r5",
                operation_id="op1",
                subject=_subject(),
                story_input=_story(),
                qualified_profiles=["installed-package/1"],
                planner_config=_planner_config(),
                overlay=overlay,
                overlay_dir=root,
                interface_contracts=_contracts(),
                out_dir=out_dir,
                resume=True,
                transport_fn=_fake_transport(calls5),
            )
            self.assertEqual(calls5, [])
            self.assertEqual(res_replay["manifest"]["total_model_calls"], 0)
            self.assertEqual(
                res_replay["manifest"]["reused_stages"],
                ["acceptance", "edge-cases", "verification", "integration"],
            )

    def test_tamper_profile_drift_parent_mismatch_and_optional_held_controls(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            out_dir = root / "wf"
            cfg = _planner_config()
            calls1: list[dict] = []
            res1 = run_planning_workflow(
                request_id="r1",
                operation_id="op1",
                subject=_subject(),
                story_input=_story(),
                qualified_profiles=["installed-package/1"],
                planner_config=cfg,
                interface_contracts=_contracts(),
                out_dir=out_dir,
                transport_fn=_fake_transport(calls1),
            )
            self.assertEqual(len(calls1), 3)
            self.assertEqual(set(res1["stage_manifests"]), {"acceptance", "verification", "integration"})

            # 1. Standalone verify_stage_manifest fails closed on profile/recipe/parent/input drift.
            acc_mf_path, acc_art_path, _ = stage_manifest_paths(out_dir, "acceptance")
            ver_mf_path, ver_art_path, _ = stage_manifest_paths(out_dir, "verification")
            ver_mf = json.loads(ver_mf_path.read_bytes())

            with self.assertRaises(QAError) as ctx:
                verify_stage_manifest(
                    ver_mf,
                    base_dir=out_dir,
                    expected_stage_profile_digest="0" * 64,
                )
            self.assertEqual(ctx.exception.code, "stage_profile_drift")

            with self.assertRaises(QAError) as ctx:
                verify_stage_manifest(
                    ver_mf,
                    base_dir=out_dir,
                    expected_parent_artifact_digests=["f" * 64],
                )
            self.assertEqual(ctx.exception.code, "parent_artifact_mismatch")

            with self.assertRaises(QAError) as ctx:
                verify_stage_manifest(
                    ver_mf,
                    base_dir=out_dir,
                    expected_effective_recipe_sha256="e" * 64,
                )
            self.assertEqual(ctx.exception.code, "stale_digest")

            # 2. Tampered manifest JSON / bad digest refused on resume.
            orig_ver_mf_bytes = ver_mf_path.read_bytes()
            ver_mf_path.write_text("{corrupt json", encoding="utf-8")
            with self.assertRaises(QAError):
                run_planning_workflow(
                    request_id="r-corrupt",
                    operation_id="op1",
                    subject=_subject(),
                    story_input=_story(),
                    qualified_profiles=["installed-package/1"],
                    planner_config=cfg,
                    interface_contracts=_contracts(),
                    out_dir=out_dir,
                    resume=True,
                    transport_fn=_fake_transport([]),
                )

            tampered_mf = deepcopy(ver_mf)
            tampered_mf["status"] = "held"
            ver_mf_path.write_bytes(canon(tampered_mf))
            with self.assertRaises(QAError) as ctx:
                load_stage_manifests(out_dir)
            self.assertEqual(ctx.exception.code, "stale_digest")

            # 3. Parent mismatch between manifest and output envelope refused.
            forged_parent_mf = deepcopy(ver_mf)
            forged_parent_mf["parent_artifact_digests"] = ["9" * 64]
            ver_mf_path.write_bytes(canon(_resign_manifest(forged_parent_mf)))
            with self.assertRaises(QAError) as ctx:
                load_stage_manifests(out_dir)
            self.assertEqual(ctx.exception.code, "parent_artifact_mismatch")
            ver_mf_path.write_bytes(orig_ver_mf_bytes)

            # 4. Swapped output bytes refused immediately.
            orig_ver_art = ver_art_path.read_bytes()
            ver_art_path.write_bytes(acc_art_path.read_bytes())
            with self.assertRaises(QAError) as ctx:
                load_stage_manifests(out_dir)
            self.assertEqual(ctx.exception.code, "digest_mismatch")
            ver_art_path.write_bytes(orig_ver_art)

            # 5. Symlink under stages/ refused.
            sym_dir = out_dir / "stages" / "evil-link"
            os.symlink(acc_mf_path.parent, sym_dir)
            try:
                with self.assertRaises(QAError) as ctx:
                    load_stage_manifests(out_dir)
                self.assertEqual(ctx.exception.code, "symlink_rejected")
            finally:
                sym_dir.unlink()

            # 6. Route drift holds the old operation. A new operation can
            # selectively reuse the unchanged acceptance checkpoint.
            drift_cfg = deepcopy(cfg)
            drift_cfg["stage_overrides"]["verification"] = {
                "provider": "local-ollama",
                "model": "qwen2.5-coder:14b",
                "base_url": "http://127.0.0.1:11434/api",
                "credential_env": None,
                "timeout_seconds": 30,
                "max_repair_attempts": 0,
            }
            calls_drift: list[dict] = []
            common = dict(
                request_id="r-drift",
                subject=_subject(),
                story_input=_story(),
                qualified_profiles=["installed-package/1"],
                planner_config=drift_cfg,
                interface_contracts=_contracts(),
                transport_fn=_fake_transport(calls_drift),
            )
            with self.assertRaises(QAError) as route_drift:
                run_planning_workflow(operation_id="op1", out_dir=out_dir, resume=True, **common)
            self.assertEqual(route_drift.exception.code, "llm_route_changed")
            # A new operation cannot resume the original writer's journal.
            with self.assertRaises(QAError) as wrong_run:
                run_planning_workflow(operation_id="op1-new-route", out_dir=root / "projection",
                                      stage_dir=out_dir, resume=True, **common)
            self.assertEqual(wrong_run.exception.code, "planner_reconciliation_required")
            self.assertEqual(calls_drift, [])
            prior, artifacts = load_prior_workflow_artifacts(out_dir / "workflow-manifest.json")
            res_drift = run_planning_workflow(
                operation_id="op1-new-route", out_dir=root / "new-route",
                prior_manifest=prior, prior_artifacts=artifacts, **common,
            )
            self.assertEqual(res_drift["manifest"]["reused_stages"], ["acceptance"])
            self.assertEqual(res_drift["manifest"]["executed_stages"], ["verification", "integration"])
            self.assertEqual(res_drift["stage_outputs"]["acceptance"], res1["stage_outputs"]["acceptance"])
            for sid in ("verification", "integration"):
                self.assertEqual(res_drift["stage_outputs"][sid]["operation_id"], "op1-new-route")
            self.assertEqual(len(calls_drift), 2)

            # 7. Optional specialist failure records skipped_optional and is reused on resume;
            #    required specialist failure records a known hold and is reused on resume.
            opt_dir = root / "wf-opt"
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
            calls_opt1: list[dict] = []
            res_opt1 = run_planning_workflow(
                request_id="ro1",
                operation_id="op2",
                subject=_subject(),
                story_input=_story(),
                qualified_profiles=["installed-package/1"],
                planner_config=cfg,
                overlay=opt_overlay,
                overlay_dir=root,
                interface_contracts=_contracts(),
                out_dir=opt_dir,
                transport_fn=_fake_transport(calls_opt1, fail_advice_stage="opt-adv"),
            )
            self.assertEqual(res_opt1["stage_manifests"]["opt-adv"]["status"], "skipped_optional")
            calls_opt2: list[dict] = []
            run_planning_workflow(
                request_id="ro2",
                operation_id="op2",
                subject=_subject(),
                story_input=_story(),
                qualified_profiles=["installed-package/1"],
                planner_config=cfg,
                overlay=opt_overlay,
                overlay_dir=root,
                interface_contracts=_contracts(),
                out_dir=opt_dir,
                resume=True,
                transport_fn=_fake_transport(calls_opt2),
            )
            self.assertEqual(calls_opt2, [])

            req_dir = root / "wf-req"
            req_overlay = deepcopy(opt_overlay)
            req_overlay["add"][0]["optional"] = False
            res_req1 = run_planning_workflow(
                request_id="rr1",
                operation_id="op3",
                subject=_subject(),
                story_input=_story(),
                qualified_profiles=["installed-package/1"],
                planner_config=cfg,
                overlay=req_overlay,
                overlay_dir=root,
                interface_contracts=_contracts(),
                out_dir=req_dir,
                transport_fn=_fake_transport([], fail_advice_stage="opt-adv"),
            )
            self.assertEqual(res_req1["manifest"]["status"], "hold")
            self.assertEqual(res_req1["stage_manifests"]["opt-adv"]["status"], "held")
            calls_req2: list[dict] = []
            res_req2 = run_planning_workflow(
                request_id="rr2",
                operation_id="op3",
                subject=_subject(),
                story_input=_story(),
                qualified_profiles=["installed-package/1"],
                planner_config=cfg,
                overlay=req_overlay,
                overlay_dir=root,
                interface_contracts=_contracts(),
                out_dir=req_dir,
                resume=True,
                transport_fn=_fake_transport(calls_req2),
            )
            self.assertEqual(res_req2["manifest"]["status"], "hold")
            self.assertEqual(res_req2["manifest"]["reused_stages"], ["acceptance", "opt-adv"])
            self.assertEqual(res_req2["manifest"]["executed_stages"], [])
            self.assertEqual(calls_req2, [])
            self.assertEqual(res_req2["stage_outputs"]["opt-adv"], res_req1["stage_outputs"]["opt-adv"])

    def test_workspace_checkpoint_binding(self):
        # Routing tests also use this module's fixtures on Windows. Only this
        # workspace test needs the POSIX file-locking implementation.
        import sqlite3
        from qasensei_v2.workspace import INDEX_DB_REL, init_workspace_run, inspect_workspace_run, run_directory

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            sensei_dir = root / "sensei"
            init_res = init_workspace_run(
                sensei_dir,
                repository_id="malsabbagh/demo",
                native_run_id="wf-ckpt-1",
                story_id="ledger-ckpt",
            )
            ns = init_res["run_namespace"]
            out_dir = root / "wf"
            res = run_planning_workflow(
                request_id="rw1",
                operation_id="op-ws",
                subject=_subject(),
                story_input=_story(),
                qualified_profiles=["installed-package/1"],
                planner_config=_planner_config(),
                interface_contracts=_contracts(),
                out_dir=out_dir,
                workspace_root=sensei_dir,
                workspace_run_namespace=ns,
                transport_fn=_fake_transport([]),
            )
            self.assertEqual(res["manifest"]["status"], "completed")
            insp = inspect_workspace_run(sensei_dir, ns)
            self.assertEqual(insp["issues"], [])
            self.assertGreaterEqual(insp["stage_count"], 3)
            self.assertGreaterEqual(insp["pin_count"], 3)
            rdir = run_directory(sensei_dir, ns)
            conn = sqlite3.connect(str(rdir / INDEX_DB_REL))
            try:
                stage_ids = [row[0] for row in conn.execute("SELECT stage_id FROM stages ORDER BY native_sequence ASC").fetchall()]
                pins = {row[0]: row[1] for row in conn.execute("SELECT kind, sha256 FROM pins").fetchall()}
            finally:
                conn.close()
            self.assertIn("planner.acceptance", stage_ids)
            self.assertIn("planner.verification", stage_ids)
            self.assertIn("planner.integration", stage_ids)
            for sid in ("acceptance", "verification", "integration"):
                mf_path, _, _ = stage_manifest_paths(out_dir, sid)
                expected_sha = sha256_bytes(mf_path.read_bytes())
                self.assertEqual(pins.get(f"planner_stage_manifest:{sid}"), expected_sha)
                self.assertTrue((rdir / "artifacts" / "sha256" / expected_sha).is_file())

    def test_openrouter_wrong_model_holds_before_validation_in_cli(self):
        from contextlib import chdir, redirect_stdout
        from qasensei import main

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            fixture_paths = {}
            for name, value in (("story", _story()), ("subject", _subject()), ("contracts", _contracts())):
                fixture_paths[name] = root / f"{name}.json"
                fixture_paths[name].write_text(json.dumps(value), encoding="utf-8")
            cfg = root / "config.json"
            model = "deepseek/deepseek-v4.1-flash"
            cfg.write_text(json.dumps({"schema": "sensei.qa.planner-config/1.0", "default_route": {
                "provider": "openrouter", "model": model, "max_retries": 1,
            }}), encoding="utf-8")
            out = root / "workflow"
            argv = ["plan-workflow", "--config", str(cfg), "--out-dir", str(out),
                    "--profiles", "installed-package/1", "--provider", "openrouter", "--model", model]
            for name, path in fixture_paths.items():
                argv.extend((f"--{name}", str(path)))

            def wrong_model(url, payload, **kwargs):
                self.assertEqual(url, "https://openrouter.ai/api/v1/chat/completions")
                self.assertEqual(payload["model"], model)
                packet = json.loads(payload["messages"][1]["content"])
                self.assertEqual(packet["payload_schema"], "sensei.qa.acceptance-plan/1.0")
                # Otherwise-valid payload; the wrong model alone must prevent acceptance.
                return {"model": "alternate/model", "choices": [{
                    "finish_reason": "stop", "message": {
                        "content": _stage_payload(packet["payload_schema"], packet["input"]),
                    },
                }]}

            env = {key: value for key, value in os.environ.items() if not key.startswith("SENSEI_")}
            env["OPENROUTER_API_KEY"] = "synthetic-no-network-fixture"
            with chdir(root), patch.dict(os.environ, env, clear=True), patch(
                "qasensei_v2.planner.transport._http_post_json", side_effect=wrong_model,
            ) as sender:
                with tempfile.TemporaryFile(mode="w+t") as stdout, redirect_stdout(stdout):
                    self.assertEqual(main(argv), 2)
                    stdout.seek(0)
                    self.assertEqual(json.load(stdout)["status"], "hold")
                _, stage_path, _ = stage_manifest_paths(out, "acceptance")
                result = json.loads(stage_path.read_bytes())
                self.assertEqual(result["status"], "hold")
                self.assertIsNone(result["payload"])
                self.assertEqual(result["route"]["calls"], 1)
                self.assertEqual(result["route"]["repair_attempts"], 0)
                self.assertEqual(result["route"]["execution"]["finish_reasons"], ["incomplete"])
                self.assertEqual(result["hold_reasons"], ["incomplete_provider_output: incomplete"])
                with tempfile.TemporaryFile(mode="w+t") as stdout, redirect_stdout(stdout):
                    self.assertEqual(main([*argv, "--resume"]), 2)
                    stdout.seek(0)
                    self.assertEqual(json.load(stdout)["code"], "incomplete_stage_requires_review")
                self.assertEqual(sender.call_count, 1)

    @unittest.skipUnless(os.name == "posix", "native CLI process profiles require POSIX")
    def test_installed_native_codex_proves_per_stage_lifecycle_and_zero_call_replay(self):
        cli = Path(sys.executable).with_name("qa-sensei")
        if not cli.is_file():
            self.skipTest("requires the installed QA wheel")
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            launcher, counter = root / "codex-fixture", root / "sends"
            account, prompts = root / "synthetic-account", root / "prompts"
            account.mkdir(); prompts.mkdir()
            (prompts / "advice.md").write_text("Suggest useful edge cases.", encoding="utf-8")
            launcher.write_text(f"#!{sys.executable}\n" + f'''
import json, os, sys, tomllib
from pathlib import Path
if sys.argv[1:] == ["--version"]:
    print("codex-cli 42.7.3-test"); sys.exit(0)
if sys.argv[1:] == ["login", "status"]:
    print("Logged in using ChatGPT", file=sys.stderr); sys.exit(0)
assert "OPENAI_API_KEY" not in os.environ and os.environ["HOME"] == os.getcwd()
assert sys.argv[1] == "exec" and "--ephemeral" in sys.argv and "--ignore-user-config" in sys.argv
for idx, tok in enumerate(sys.argv):
    if tok == "-c":
        assert isinstance(tomllib.loads(sys.argv[idx + 1]), dict)
model = sys.argv[sys.argv.index("--model") + 1]
assert model in ("synthetic-qa-primary", "synthetic-qa-integration") and sys.argv[-1] == "-"
packet = json.loads(sys.stdin.read().splitlines()[-1]); schema = packet["payload_schema"]
with Path({str(counter)!r}).open("a", encoding="utf-8") as handle: handle.write(schema + "\\n")
sys.path.insert(0, {str(Path(__file__).parent)!r})
from test_planner_stage_manifests_profiles import _stage_payload
print(json.dumps({{"type": "thread.started", "thread_id": "fixture"}}))
print(json.dumps({{"type": "turn.started"}}))
print(json.dumps({{"type": "item.completed", "item": {{"type": "agent_message", "text": _stage_payload(schema, packet["input"])}}}}))
if not Path({str(root / "omit-terminal")!r}).exists():
    observed = "synthetic-unrequested" if Path({str(root / "wrong-observed")!r}).exists() else model
    print(json.dumps({{"type": "turn.completed", "model": observed, "usage": {{"input_tokens": 8, "output_tokens": 2}}}}))
''', encoding="utf-8")
            launcher.chmod(0o700)
            config = dict(schema="sensei.qa.planner-config/1.0", default_route={
                "provider": "codex", "model": "synthetic-qa-primary", "max_retries": 0,
                "provider_options": {"codex": {"executable": str(launcher), "account_home": str(account),
                                               "version": "42.7.3-test", "reasoning_effort": "high"}},
            })
            config["stage_overrides"] = {"integration": deepcopy(config["default_route"])}
            overlay = {"schema": WORKFLOW_OVERLAY_SCHEMA, "base": "qa-default/1", "add": [{
                "id": "edge-cases", "kind": ADVICE_KIND, "before": "verification",
                "reads": ["acceptance.criteria"], "feeds": "verification.advice", "prompt": "prompts/advice.md",
            }]}
            for name, val in (("config", config), ("story", _story()), ("subject", _subject()),
                              ("contracts", _contracts()), ("overlay", overlay)):
                (root / (name + ".json")).write_bytes(canon(val))
            env = {key: value for key, value in os.environ.items() if not key.startswith("SENSEI_")}
            env["OPENAI_API_KEY"] = "must-not-be-inherited"
            common = ["--config", "config.json", "--profiles", "installed-package/1", "--workflow", "overlay.json"]

            def call(*args, rc=0):
                child = subprocess.run([str(cli), *args], cwd=root, env=env, capture_output=True, timeout=30)
                self.assertEqual(child.returncode, rc, (child.stdout, child.stderr))
                return json.loads(child.stdout)

            explained = call("workflow-explain", *common)
            self.assertFalse(counter.exists())
            self.assertEqual(explained["model_calls_dispatched"], 0)
            self.assertTrue(all(s["route"]["native_cli"]["adapter"] == "codex-exec-jsonl/1" for s in explained["stages"]))
            self.assertNotIn(str(launcher), json.dumps(explained))
            workflow = ["plan-workflow", *common, "--story", "story.json", "--subject", "subject.json", "--contracts", "contracts.json"]
            run = [*workflow, "--out-dir", "run", "--operation-id", "codex-fixture"]
            result = call(*run)
            self.assertEqual(result["executed_stages"], ["acceptance", "edge-cases", "verification", "integration"])
            self.assertEqual(result["total_model_calls"], 4)
            self.assertEqual(len(counter.read_text().splitlines()), 4)
            for s in result["stages"]:
                self.assertEqual(s["route"]["observed_model"], "synthetic-qa-primary")
                self.assertEqual(s["route"]["usage"]["total_tokens"], 10)
            for _ in range(2):
                reentry = call(*run, "--resume")
                self.assertEqual(reentry["total_model_calls"], 0)
                self.assertEqual(len(counter.read_text().splitlines()), 4)

            from importlib.resources import files
            from jsonschema import Draft202012Validator

            schema = json.loads(files("qasensei_contracts").joinpath("v2", "stage-output.schema.json").read_bytes())
            validator = Draft202012Validator(schema)
            for stage in result["stages"]:
                validator.validate(json.loads((root / "run" / stage["artifact_file"]).read_bytes()))

            config["stage_overrides"]["integration"]["model"] = "synthetic-qa-integration"
            (root / "config.json").write_bytes(canon(config))
            revised = call("workflow-explain", *common)
            for before, after in zip(explained["stages"][:-1], revised["stages"][:-1], strict=True):
                self.assertEqual(before, after)
            unchanged = (root / "run" / "stage-acceptance.json").read_bytes()
            replanned = call(*workflow, "--out-dir", "replanned", "--operation-id", "codex-fixture-replan",
                             "--prior-manifest", "run/workflow-manifest.json")
            self.assertEqual(replanned["reused_stages"], ["acceptance", "edge-cases", "verification"])
            self.assertEqual(replanned["executed_stages"], ["integration"])
            self.assertEqual(replanned["total_model_calls"], 1)
            self.assertEqual(replanned["stages"][-1]["route"]["observed_model"], "synthetic-qa-integration")
            self.assertEqual((root / "run" / "stage-acceptance.json").read_bytes(), unchanged)
            self.assertEqual((root / "replanned" / "stage-acceptance.json").read_bytes(), unchanged)
            for stage in replanned["stages"]:
                validator.validate(json.loads((root / "replanned" / stage["artifact_file"]).read_bytes()))
            self.assertEqual(len(counter.read_text().splitlines()), 5)

            (root / "wrong-observed").touch()
            mismatch = call(*workflow, "--out-dir", "mismatch", "--operation-id", "wrong-model", rc=2)
            self.assertEqual(mismatch["status"], "hold")
            self.assertEqual(mismatch["total_model_calls"], 1)
            self.assertEqual(mismatch["stages"][0]["route"]["observed_model"], "synthetic-unrequested")
            (root / "wrong-observed").unlink()
            (root / "omit-terminal").touch()
            rejected = call(*workflow, "--out-dir", "broken", "--operation-id", "broken-codex-fixture", rc=2)
            self.assertEqual(rejected["status"], "hold")
            self.assertEqual(rejected["total_model_calls"], 1)
            self.assertEqual(len(counter.read_text().splitlines()), 7)
            config["default_route"]["provider_options"]["codex"]["version"] = "43.0"
            (root / "config.json").write_bytes(canon(config))
            wrong_version = call(*workflow, "--out-dir", "wrong-version", "--operation-id", "wrong-version", rc=2)
            self.assertEqual(wrong_version["total_model_calls"], 0)
            self.assertIn("admitted version", wrong_version["hold_reasons"][0])
            self.assertEqual(len(counter.read_text().splitlines()), 7)

    @unittest.skipUnless(os.name == "posix", "native CLI process profiles require POSIX")
    def test_installed_native_gemini_holds_without_matching_primary_attribution(self):
        cli = Path(sys.executable).with_name("qa-sensei")
        if not cli.is_file():
            self.skipTest("requires the installed QA wheel")
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            launcher, counter, attribution = (root / name for name in ("gemini-fixture", "calls", "attribution"))
            launcher.write_text(f"#!{sys.executable}\n" + f'''
import json, sys
from pathlib import Path
if sys.argv[1:] == ["--version"]:
    print("52.2-fixture")
    raise SystemExit(0)
model = sys.argv[sys.argv.index("--model") + 1]
packet = json.loads(sys.stdin.read().splitlines()[-1])
with Path({str(counter)!r}).open("a", encoding="utf-8") as stream:
    stream.write(model + "\\n")
sys.path.insert(0, {str(Path(__file__).parent)!r})
from test_planner_stage_manifests_profiles import _stage_payload
usage = {{"api": {{"totalRequests": 1, "totalErrors": 0}},
          "tokens": {{"prompt": 3, "candidates": 2, "total": 5}}}}
reply = {{"session_id": "fixture", "response": _stage_payload(packet["payload_schema"], packet["input"]),
          "stats": {{"tools": {{"totalCalls": 0}}, "models": {{model: usage, "fixture-utility": usage}}}}}}
primary = Path({str(attribution)!r}).read_text()
if primary:
    reply["modelVersion"] = model if primary == "match" else primary
print(json.dumps(reply))
''', encoding="utf-8")
            launcher.chmod(0o700)
            config = {"schema": "sensei.qa.planner-config/1.0", "default_route": {
                "provider": "gemini-cli", "model": "synthetic-gemini-a", "max_retries": 1,
                "provider_options": {"gemini-cli": {"executable": str(launcher), "version": "52.2-fixture"}},
            }}
            for name, data in (("config", config), ("story", _story()), ("subject", _subject()), ("contracts", _contracts())):
                (root / (name + ".json")).write_bytes(canon(data))
            env = {key: value for key, value in os.environ.items() if not key.startswith("SENSEI_")}
            env["GEMINI_CLI_API_KEY"] = "synthetic-no-network-fixture"
            for case, marker, expected, count in (
                ("absent", "", "unknown", 1),
                ("mismatch", "synthetic-unrequested", "synthetic-unrequested", 1),
                ("matched", "match", "synthetic-gemini-a", 3),
            ):
                with self.subTest(case=case):
                    counter.write_text("")
                    attribution.write_text(marker)
                    process = subprocess.run([
                        str(cli), "plan-workflow", "--config", "config.json", "--profiles", "installed-package/1",
                        "--story", "story.json", "--subject", "subject.json", "--contracts", "contracts.json",
                        "--operation-id", case, "--out-dir", case,
                    ], cwd=root, env=env, capture_output=True, timeout=30)
                    self.assertEqual(process.returncode, 0 if marker == "match" else 2, (process.stdout, process.stderr))
                    receipt = json.loads(process.stdout)
                    self.assertEqual(receipt["status"], "completed" if marker == "match" else "hold")
                    if marker != "match":
                        self.assertIn("incomplete_provider_output: incomplete", receipt["hold_reasons"])
                    self.assertEqual(receipt["total_model_calls"], count)
                    self.assertEqual(len(counter.read_text().splitlines()), count)
                    self.assertEqual(receipt["stages"][0]["route"]["observed_model"], expected)
                    self.assertEqual(receipt["stages"][0]["route"]["usage"]["total_tokens"], 10)
                    self.assertEqual(receipt["stages"][0]["route"]["repair_attempts"], 0)

    def test_installed_cli_resume_replay_and_tamper_refusal(self):
        cli = Path(sys.executable).with_name("qa-sensei")
        if not cli.is_file():
            self.skipTest("requires the installed QA wheel")

        state = {"calls": [], "fail_schema": "sensei.qa.verification-plan/1.0"}

        class _Handler(BaseHTTPRequestHandler):
            def log_message(self, format, *args):
                return

            def do_POST(self):
                length = int(self.headers.get("Content-Length", "0"))
                body = json.loads(self.rfile.read(length))
                user = json.loads(body["messages"][1]["content"])
                schema = user["payload_schema"]
                inp = user["input"]
                state["calls"].append(schema)
                if schema == state["fail_schema"]:
                    self.send_response(500)
                    self.end_headers()
                    return
                content = _stage_payload(schema, inp)
                resp = json.dumps({
                    "model": body["model"],
                    "message": {"content": content},
                    "prompt_eval_count": 5,
                    "eval_count": 10,
                }).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(resp)))
                self.end_headers()
                self.wfile.write(resp)

        server = HTTPServer(("127.0.0.1", 0), _Handler)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            with tempfile.TemporaryDirectory() as td:
                root = Path(td)
                cfg_p = root / "config.json"
                story_p = root / "story.json"
                subj_p = root / "subject.json"
                contracts_p = root / "contracts.json"
                out_dir = root / "wf"
                cfg_p.write_text(json.dumps(_planner_config(f"http://127.0.0.1:{port}/api")), encoding="utf-8")
                story_p.write_text(json.dumps(_story()), encoding="utf-8")
                subj_p.write_text(json.dumps(_subject()), encoding="utf-8")
                contracts_p.write_text(json.dumps(_contracts()), encoding="utf-8")

                common_cmd = [
                    str(cli), "plan-workflow",
                    "--config", str(cfg_p),
                    "--story", str(story_p),
                    "--subject", str(subj_p),
                    "--profiles", "installed-package/1",
                    "--contracts", str(contracts_p),
                ]
                base_cmd = [*common_cmd, "--operation-id", "op-workflow-1", "--out-dir", str(out_dir)]

                # 1. HTTP 500 leaves a completed acceptance and a held verification receipt.
                p1 = subprocess.run(base_cmd, cwd=root, capture_output=True, text=True, timeout=30)
                self.assertEqual(p1.returncode, 2, p1.stdout + p1.stderr)
                self.assertEqual(state["calls"], ["sensei.qa.acceptance-plan/1.0", "sensei.qa.verification-plan/1.0"])
                acc_mf = out_dir / "stages" / "acceptance" / "stage-manifest.json"
                ver_mf = out_dir / "stages" / "verification" / "stage-manifest.json"
                self.assertTrue(acc_mf.is_file())
                self.assertEqual(json.loads(ver_mf.read_bytes())["status"], "held")
                self.assertEqual(json.loads(acc_mf.read_bytes())["status"], "completed")
                self.assertIn("HTTP 500", json.loads(p1.stdout)["hold_reasons"][0])
                state["calls"].clear()
                state["fail_schema"] = None
                for retry in (
                    [*base_cmd, "--resume"],
                    [*base_cmd[:-1], str(root / "same-operation"), "--prior-manifest",
                     str(out_dir / "workflow-manifest.json")],
                ):
                    with self.subTest(retry=retry):
                        blocked = subprocess.run(retry, cwd=root, capture_output=True, text=True, timeout=30)
                        self.assertEqual(blocked.returncode, 2, blocked.stdout + blocked.stderr)
                        self.assertEqual(json.loads(blocked.stdout)["code"], "incomplete_stage_requires_review")
                        self.assertEqual(state["calls"], [])

                # 2. A distinct operation cannot resume the original writer's journal (#107).
                wrong_op = subprocess.run(
                    [*common_cmd, "--out-dir", str(root / "wrong-op"), "--operation-id", "reviewed-recovery",
                     "--stage-dir", str(out_dir), "--resume"],
                    cwd=root, capture_output=True, text=True, timeout=30,
                )
                self.assertEqual(wrong_op.returncode, 2, wrong_op.stdout + wrong_op.stderr)
                refusal = json.loads(wrong_op.stdout)
                self.assertEqual(refusal["code"], "planner_reconciliation_required")
                self.assertEqual(refusal["details"]["reason"], "run_operation_mismatch")
                self.assertEqual(state["calls"], [])

                # 3. An explicit new operation in a fresh directory with --prior-manifest
                #    reuses acceptance without repeating it, and replays offline on --resume.
                previous_dir = out_dir
                out_dir = root / "wf-new"
                new_cmd = [*common_cmd, "--out-dir", str(out_dir), "--operation-id", "op-separate-2"]
                successful = subprocess.run(
                    [*new_cmd, "--prior-manifest", str(previous_dir / "workflow-manifest.json")],
                    cwd=root, capture_output=True, text=True, timeout=30,
                )
                self.assertEqual(successful.returncode, 0, successful.stdout + successful.stderr)
                m2 = json.loads(successful.stdout)
                self.assertEqual(m2["reused_stages"], ["acceptance"])
                self.assertEqual(m2["executed_stages"], ["verification", "integration"])
                self.assertEqual(state["calls"], ["sensei.qa.verification-plan/1.0", "sensei.qa.integration-plan/1.0"])
                state["calls"].clear()
                for _ in range(2):
                    p3 = subprocess.run([*new_cmd, "--resume"], cwd=root, capture_output=True, text=True, timeout=30)
                    self.assertEqual(p3.returncode, 0, p3.stdout + p3.stderr)
                    self.assertEqual(state["calls"], [])
                acc_mf = out_dir / "stages" / "acceptance" / "stage-manifest.json"

                # The new budget invalidates all saved profiles. Do not spend
                # the sole call on acceptance when verification cannot run.
                limited_dir = root / "limited"
                limited = subprocess.run(
                    [*common_cmd, "--out-dir", str(limited_dir), "--operation-id", "limited",
                     "--max-total-calls", "1", "--prior-manifest", str(out_dir / "workflow-manifest.json")],
                    cwd=root, capture_output=True, text=True, timeout=20,
                )
                self.assertEqual(limited.returncode, 2, limited.stdout + limited.stderr)
                self.assertEqual(json.loads(limited.stdout)["code"], "insufficient_call_budget")
                self.assertEqual(state["calls"], [])
                self.assertFalse(limited_dir.exists())

                # 4. planner-replay verifies standalone stage-manifest.json.
                p4 = subprocess.run(
                    [str(cli), "planner-replay", "--artifact", str(acc_mf), "--stage", "acceptance"],
                    cwd=root, capture_output=True, text=True, timeout=20,
                )
                self.assertEqual(p4.returncode, 0, p4.stdout + p4.stderr)
                self.assertTrue(json.loads(p4.stdout)["verified"])

                # 5. Tampered output bytes refused by both plan-workflow --resume and planner-replay.
                acc_art = out_dir / "stages" / "acceptance" / "stage-acceptance.json"
                acc_art.write_text('{"tampered": true}\n', encoding="utf-8")
                p5 = subprocess.run([*new_cmd, "--resume"], cwd=root, capture_output=True, text=True, timeout=20)
                self.assertEqual(p5.returncode, 2)
                self.assertEqual(json.loads(p5.stdout)["code"], "digest_mismatch")
                p6 = subprocess.run(
                    [str(cli), "planner-replay", "--artifact", str(acc_mf), "--stage", "acceptance"],
                    cwd=root, capture_output=True, text=True, timeout=20,
                )
                self.assertEqual(p6.returncode, 2)
                self.assertEqual(json.loads(p6.stdout)["code"], "digest_mismatch")

                # 6. Non-standard manifest path without --base-dir returns invalid_arguments (RS-986E38).
                loose_mf = root / "loose-stage-manifest.json"
                loose_mf.write_bytes(acc_mf.read_bytes())
                p7 = subprocess.run(
                    [str(cli), "planner-replay", "--artifact", str(loose_mf)],
                    cwd=root, capture_output=True, text=True, timeout=20,
                )
                self.assertEqual(p7.returncode, 2)
                self.assertEqual(json.loads(p7.stdout)["code"], "invalid_arguments")
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=5)
            self.assertFalse(thread.is_alive())


class RuntimeProfileObservationValidationTests(unittest.TestCase):
    def test_shared_validate_required_observations_matrix(self):
        # Missing/omitted expected key fails closed as missing_required_observation.
        ok, status, reason = validate_required_observations(
            {"required": True, "setup": {}},
            {"found": True, "text": "hello"},
            {"found": True},
        )
        self.assertEqual((ok, status, reason), (False, "failed", "missing_required_observation"))

        # Declared required_observations missing or None fails closed.
        ok, status, reason = validate_required_observations(
            {"required": True, "setup": {"required_observations": ["text", "same_id"]}},
            {},
            {"text": "hello", "same_id": None},
        )
        self.assertEqual((ok, status, reason), (False, "failed", "missing_required_observation"))

        # Declared boundary_assertions with empty expected fails closed as blocked (-> verdict incomplete).
        ok, status, reason = validate_required_observations(
            {"required": True, "setup": {"boundary_assertions": ["entry survives restart"]}},
            {},
            {"stdout": "ok"},
        )
        self.assertEqual((ok, status, reason), (False, "blocked", "missing_required_observation"))

        # Present keys with wrong value reports expected_mismatch.
        ok, status, reason = validate_required_observations(
            {"required": True, "setup": {}},
            {"found": True, "text": "hello"},
            {"found": True, "text": "wrong"},
        )
        self.assertEqual((ok, status, reason), (False, "failed", "expected_mismatch"))

        # Exact matching required observations pass.
        ok, status, reason = validate_required_observations(
            {"required": True, "setup": {"required_observations": ["found", "text"]}},
            {"found": True, "text": "hello"},
            {"found": True, "text": "hello"},
        )
        self.assertEqual((ok, status, reason), (True, "passed", None))

    def test_installed_package_missing_and_boundary_observations_fail_closed(self):
        builder = _load_notes_builder()
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            wheel_path = builder.build_notes_wheel(root / "wheels", variant="good")
            wheel_sha = hashlib.sha256(wheel_path.read_bytes()).hexdigest()
            lock_path = root / "requirements.lock"
            builder.write_wheel_lock(wheel_path, lock_path)

            def _make_plan(checks):
                return {
                    "schema": "sensei.qa.plan/2.0",
                    "oracle_sha256": "1" * 64,
                    "design_sha256": "2" * 64,
                    "initiative_id": "init-obs",
                    "obligation_id": "obl-obs",
                    "operation_id": "op-obs",
                    "scope": "story",
                    "stage": "pre_merge",
                    "run_key": "run-obs",
                    "task_id": "task-obs",
                    "suite": "installed-package",
                    "phase": "obs",
                    "profile_id": "installed-package/1",
                    "profile_digest": "3" * 64,
                    "expected_verdict": "passed",
                    "expected_witness": None,
                    "subject": {
                        "kind": "wheel",
                        "label": "notes-cli",
                        "source_qualified": False,
                        "candidate_ref": None,
                        "artifact": {
                            "kind": "wheel",
                            "platform": f"{sys.platform}/test",
                            "algorithm": "sha256",
                            "digest_scope": "wheel_archive",
                            "expected_sha256": wheel_sha,
                        },
                    },
                    "subject_digest": "4" * 64,
                    "candidate": None,
                    "baseline_permission": None,
                    "build_evidence_refs": [],
                    "fixture_digests": {},
                    "runtime_profile": {
                        "wheel_path": str(wheel_path),
                        "lock_path": str(lock_path),
                        "dist_name": "notes-cli",
                        "version": "1.0.0",
                        "module_name": "notes_cli",
                        "entry_point": "notes",
                        "expected_wheel_sha256": wheel_sha,
                    },
                    "environment": {},
                    "environment_sha256": "5" * 64,
                    "check_ids": [c["id"] for c in checks],
                    "checks": checks,
                    "criterion_ids": ["C1"],
                    "deferred_work": [],
                    "limits": {},
                }

            # Missing required observation key in expected (CLI omits extra_field).
            res_missing = run_installed_package_plan(
                _make_plan([{
                    "id": "add-missing-key",
                    "required": True,
                    "criterion_ids": ["C1"],
                    "actions": [{"op": "add", "text": "hello"}],
                    "expected": {"id": "$last_id", "text": "hello", "extra_required": True},
                }]),
                root / "bundle-missing",
            )
            self.assertEqual(res_missing["verdict"], "failed")
            self.assertEqual(res_missing["checks"][0]["reason"], "missing_required_observation")

            # boundary_assertions declared with empty expected must NOT silently pass.
            res_empty = run_installed_package_plan(
                _make_plan([{
                    "id": "boundary-empty-expected",
                    "required": True,
                    "criterion_ids": ["C1"],
                    "setup": {"boundary_assertions": ["entry persists across restart"]},
                    "actions": [{"op": "version"}],
                    "expected": {},
                }]),
                root / "bundle-empty",
            )
            self.assertEqual(res_empty["verdict"], "incomplete")
            self.assertEqual(res_empty["checks"][0]["reason"], "missing_required_observation")

            # Positive check passes.
            res_ok = run_installed_package_plan(
                _make_plan([{
                    "id": "version-ok",
                    "required": True,
                    "criterion_ids": ["C1"],
                    "setup": {"required_observations": ["stdout"]},
                    "actions": [{"op": "version"}],
                    "expected": {"stdout": "notes-cli 1.0.0"},
                }]),
                root / "bundle-ok",
            )
            self.assertEqual(res_ok["verdict"], "passed")

    def test_container_service_omitted_status_failed_write_and_incomplete_c_store_fail_closed(self):
        img_digest = "a" * 64

        def _make_plan(checks, mode="B"):
            return {
                "schema": "sensei.qa.plan/2.0",
                "run_key": "run-cs-obs",
                "operation_id": "op-cs-obs",
                "scope": "story",
                "subject_digest": img_digest,
                "subject": {
                    "kind": "container_image",
                    "label": mode,
                    "source_qualified": False,
                    "artifact": {
                        "kind": "container_image",
                        "platform": "linux/amd64",
                        "algorithm": "sha256",
                        "digest_scope": "oci_image",
                        "expected_sha256": img_digest,
                    },
                },
                "runtime_profile": {"mode": mode},
                "checks": checks,
            }

        class _OmittingStatusEngine(FakeContainerEngine):
            def probe_http(self, url, *, method="GET", payload=None, budget_seconds=10.0):
                res = super().probe_http(url, method=method, payload=payload, budget_seconds=budget_seconds)
                if method == "POST" and url.endswith("/api/notes") and isinstance(res.get("json"), dict):
                    res = deepcopy(res)
                    res["json"].pop("status", None)  # omit confirmation status!
                return res

        class _FailingWriteEngine(FakeContainerEngine):
            def probe_http(self, url, *, method="GET", payload=None, budget_seconds=10.0):
                if method == "POST" and url.endswith("/api/notes"):
                    return {"status": 500, "body": b"", "json": {"error": "write_failed"}}
                return super().probe_http(url, method=method, payload=payload, budget_seconds=budget_seconds)

        class _NonAbsentCStoreEngine(FakeContainerEngine):
            def probe_http(self, url, *, method="GET", payload=None, budget_seconds=10.0):
                if method == "GET" and "/api/notes/" in url and not getattr(self, "_seen_first", False):
                    self._seen_first = True
                    return {"status": 200, "body": b"", "json": {"found": True, "text": "stale"}}
                return super().probe_http(url, method=method, payload=payload, budget_seconds=budget_seconds)

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            # 1. C-save must NOT fabricate confirmation_text="Saved" when response omits status.
            r_save = run_container_service_plan(
                _make_plan([{
                    "id": "C-save",
                    "criterion_ids": ["C1"],
                    "required": True,
                    "setup": {"container_check": "C-save"},
                    "expected": {
                        "body_after_reload": "hello",
                        "confirmation_text": "Saved",
                        "stable_id": True,
                    },
                }]),
                root / "b-save",
                engine=_OmittingStatusEngine(mode="B"),
                journal_path=str(root / "j-save.json"),
            )
            self.assertEqual(r_save["verdict"], "failed")
            self.assertIsNone(r_save["checks"][0]["observed"]["confirmation_text"])

            # 2. C-restart with failed POST write fails closed even when expected is {"found": False, ...}.
            r_restart = run_container_service_plan(
                _make_plan([{
                    "id": "C-restart",
                    "criterion_ids": ["C1"],
                    "required": True,
                    "setup": {"container_check": "C-restart"},
                    "expected": {"found": False, "same_id": False, "text": None},
                }]),
                root / "b-restart",
                engine=_FailingWriteEngine(mode="B"),
                journal_path=str(root / "j-restart.json"),
            )
            self.assertEqual(r_restart["verdict"], "failed")
            self.assertEqual(r_restart["checks"][0]["reason"], "missing_required_observation")

            # 3. C-store with failed absence check fails closed even when reconnect finds the note.
            r_store = run_container_service_plan(
                _make_plan([{
                    "id": "C-store",
                    "criterion_ids": ["C1"],
                    "required": True,
                    "setup": {"container_check": "C-store"},
                    "expected": {"found": True, "same_id": True, "text": "durable"},
                }]),
                root / "b-store",
                engine=_NonAbsentCStoreEngine(mode="B"),
                journal_path=str(root / "j-store.json"),
            )
            self.assertEqual(r_store["verdict"], "failed")
            self.assertEqual(r_store["checks"][0]["reason"], "incomplete_c_store_observation")

            # 4. Positive C-save still passes.
            r_ok = run_container_service_plan(
                _make_plan([{
                    "id": "C-save",
                    "criterion_ids": ["C1"],
                    "required": True,
                    "setup": {"container_check": "C-save"},
                    "expected": {
                        "body_after_reload": "hello",
                        "confirmation_text": "Saved",
                        "stable_id": True,
                    },
                }]),
                root / "b-ok",
                engine=FakeContainerEngine(mode="B"),
                journal_path=str(root / "j-ok.json"),
            )
            self.assertEqual(r_ok["verdict"], "passed")

    def test_browser_journey_omitted_fields_and_required_observations_fail_closed(self):
        img_digest = "b" * 64

        def _make_plan(setup, expected):
            return {
                "schema": "sensei.qa.plan/2.0",
                "run_key": "run-bj-obs",
                "operation_id": "op-bj-obs",
                "scope": "story",
                "subject_digest": img_digest,
                "subject": {
                    "kind": "container_image",
                    "label": "B",
                    "source_qualified": False,
                    "artifact": {
                        "kind": "container_image",
                        "platform": QUALIFICATION_TARGET,
                        "algorithm": "sha256",
                        "digest_scope": "image_config",
                        "expected_sha256": img_digest,
                    },
                },
                "checks": [{
                    "id": "bj-obs-1",
                    "criterion_ids": ["C1"],
                    "required": True,
                    "setup": setup,
                    "expected": expected,
                }],
            }

        class _OmittingReopenDriver(FakeBrowserDriver):
            def reopen_and_lookup(self, context, route, note_id):
                return {"found": True}  # omits same_id and text!

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            # 1. Omitted same_id/text on reopen fails closed as missing_required_observation.
            engine1 = FakeContainerEngine(mode="B")
            lc1 = ContainerLifecycleController(engine1, journal_path=str(root / "j1.json"))
            r1 = run_browser_journey_plan(
                _make_plan({"include_replace": True, "note_text": "hello"}, {"found": True, "same_id": True, "text": "hello"}),
                root / "b1",
                lifecycle=lc1,
                driver=_OmittingReopenDriver(),
            )
            self.assertEqual(r1["verdict"], "failed")
            self.assertEqual(r1["checks"][0]["reason"], "missing_required_observation")

            # 2. include_replace=False with declared required_observations missing key fails closed.
            engine2 = FakeContainerEngine(mode="B")
            lc2 = ContainerLifecycleController(engine2, journal_path=str(root / "j2.json"))
            r2 = run_browser_journey_plan(
                _make_plan(
                    {"include_replace": False, "note_text": "hello", "required_observations": ["found", "same_id", "text", "missing_extra"]},
                    {"found": True, "same_id": True, "text": "hello"},
                ),
                root / "b2",
                lifecycle=lc2,
                driver=FakeBrowserDriver(),
            )
            self.assertEqual(r2["verdict"], "failed")
            self.assertEqual(r2["checks"][0]["reason"], "missing_required_observation")

            # 3. Positive full journey with required_observations passes.
            engine3 = FakeContainerEngine(mode="B")
            lc3 = ContainerLifecycleController(engine3, journal_path=str(root / "j3.json"))
            r3 = run_browser_journey_plan(
                _make_plan(
                    {"include_replace": True, "note_text": "hello", "required_observations": ["found", "same_id", "text"]},
                    {"found": True, "same_id": True, "text": "hello"},
                ),
                root / "b3",
                lifecycle=lc3,
                driver=FakeBrowserDriver(),
            )
            self.assertEqual(r3["verdict"], "passed")


class NativeCLIRegressionTests(unittest.TestCase):
    def test_native_codex_env_drops_parent_secrets_and_emits_valid_toml_overrides(self):
        from qasensei_v2.planner import native_codex
        import tomllib

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            home = root / "codex-home"
            home.mkdir()
            secret_env = {
                "PATH": os.defpath,
                "OPENAI_API_KEY": "secret-openai",
                "GEMINI_API_KEY": "secret-gemini",
                "GEMINI_CLI_API_KEY": "secret-gemini-cli",
                "OPENROUTER_API_KEY": "secret-openrouter",
                "SENSEI_PLANNER_API_KEY": "secret-sensei",
                "CODEX_API_KEY": "secret-codex",
            }
            with patch.dict(os.environ, secret_env, clear=True):
                env = native_codex._environment(root / "cwd", home)
            for key in ("OPENAI_API_KEY", "GEMINI_API_KEY", "GEMINI_CLI_API_KEY",
                        "OPENROUTER_API_KEY", "SENSEI_PLANNER_API_KEY", "CODEX_API_KEY"):
                self.assertNotIn(key, env)
            self.assertEqual(env["CODEX_HOME"], str(home))

            captured_argv: list[str] = []

            def fake_run(argv, **_kwargs):
                captured_argv.extend(argv)
                return b"", 0, None

            fake_bin = root / "codex"
            fake_bin.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            fake_bin.chmod(0o700)
            profile = {
                "executable": str(fake_bin),
                "executable_sha256": native_codex.fingerprint_executable(fake_bin),
                "account_home": str(home),
                "version": "0.163.0",
                "effort": "medium",
            }
            route = {
                "model": "synthetic-codex-model",
                "timeout_seconds": 5,
                "budget": {"effective": {"max_response_bytes": 4096}},
                "_native_codex": profile,
            }
            with patch("qasensei_v2.planner.native_codex.run_bounded", side_effect=fake_run), \
                 patch("qasensei_v2.planner.native_codex.parse_reply",
                       return_value=('{}', "synthetic-codex-model", {"finish_reason": "stop", "known": False})):
                native_codex.native_call(route, [{"role": "system", "content": "s"}, {"role": "user", "content": "u"}])
            overrides = [captured_argv[i + 1] for i, tok in enumerate(captured_argv) if tok == "-c"]
            self.assertTrue(overrides)
            for expr in overrides:
                parsed = tomllib.loads(expr)
                self.assertIsInstance(parsed, dict)

    def test_native_gemini_settings_idempotent_private_modes_and_symlink_refused(self):
        from qasensei_v2.planner import native_cli

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            native_cli._gemini_settings(root, "synthetic-gemini-model")
            native_cli._gemini_settings(root, "synthetic-gemini-model")
            cfg = root / ".gemini"
            if os.name == "posix":
                self.assertEqual(cfg.stat().st_mode & 0o777, 0o700)
                self.assertEqual((cfg / "settings.json").stat().st_mode & 0o777, 0o600)
                self.assertEqual((cfg / "trustedFolders.json").stat().st_mode & 0o777, 0o600)
            bad = root / "bad"
            bad.mkdir()
            target = root / "outside"
            target.mkdir()
            (bad / ".gemini").symlink_to(target)
            with self.assertRaises(QAError) as caught:
                native_cli._gemini_settings(bad, "synthetic-gemini-model")
            self.assertEqual(caught.exception.code, "unavailable_route")

    @unittest.skipUnless(os.name == "posix", "POSIX bounded process runner")
    def test_native_run_bounded_handles_broken_pipe_and_timeout_cleanly(self):
        import time
        from qasensei_v2.planner.native_process import run_bounded

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            raw, status, failure = run_bounded(
                [sys.executable, "-c", "import os; os.close(0)"],
                cwd=root, env={"PATH": os.defpath}, payload=b"x" * 262144,
                deadline=time.monotonic() + 5, cap=1024,
            )
            self.assertEqual(failure, "cli_input_not_delivered")
            self.assertEqual(status, 0)
            self.assertEqual(raw, b"")

            started = time.monotonic()
            raw, status, failure = run_bounded(
                [sys.executable, "-c", "import time; time.sleep(30)"],
                cwd=root, env={"PATH": os.defpath}, payload=b"",
                deadline=time.monotonic() + 0.3, cap=1024,
            )
            self.assertEqual(failure, "interrupted_cli_output")
            self.assertEqual(status, -1)
            self.assertLess(time.monotonic() - started, 5)

    def test_transport_holds_on_incomplete_finish_reason_even_with_nonempty_text(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            fake_bin = root / "gemini"
            fake_bin.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            fake_bin.chmod(0o700)
            cfg = {
                "schema": "sensei.qa.planner-config/1.0",
                "default_route": {
                    "provider": "gemini-cli",
                    "model": "synthetic-gemini",
                    "max_retries": 0,
                    "provider_options": {
                        "gemini-cli": {"executable": str(fake_bin), "version": "1.0.0-fixture"},
                    },
                },
            }
            out_dir = root / "wf"

            for case_text in ('{"criteria":[]}', ""):
                with self.subTest(text=case_text):
                    def fake_incomplete(_route, _messages, _t=case_text):
                        return (_t, "synthetic-gemini",
                                {"input_tokens": 1, "output_tokens": 1, "total_tokens": 2,
                                 "cost_usd": None, "known": True, "finish_reason": "incomplete"})

                    res = run_planning_workflow(
                        request_id="r-inc",
                        operation_id="op-inc-" + ("nonempty" if case_text else "empty"),
                        subject=_subject(),
                        story_input=_story(),
                        qualified_profiles=["installed-package/1"],
                        planner_config=cfg,
                        interface_contracts=_contracts(),
                        out_dir=root / ("wf-nonempty" if case_text else "wf-empty"),
                        transport_fn=fake_incomplete,
                    )
                    self.assertEqual(res["manifest"]["status"], "hold")
                    self.assertEqual(res["stage_manifests"]["acceptance"]["status"], "held")


if __name__ == "__main__":
    unittest.main()
