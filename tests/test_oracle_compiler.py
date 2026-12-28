"""Deterministic end-to-end tests for compiling stage plans to native QA oracle (#58)."""
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

from jsonschema import Draft202012Validator

from qasensei_v2.common import QAError, canon, sha256_bytes
from qasensei_v2.contracts import standalone_v2, validate_v2
from qasensei_v2 import evidence
from qasensei_v2.oracle import bind_plan, oracle_freeze, oracle_preview
from qasensei_v2.planner import replay_stage_artifact, resolve_stage_route
from qasensei_v2.planner.acceptance import ACCEPTANCE_PLAN_SCHEMA, run_acceptance_stage
from qasensei_v2.planner.compiler import compile_plans_to_native
from qasensei_v2.planner.integration import run_integration_stage
from qasensei_v2.planner.routing import PLANNER_CONFIG_SCHEMA
from qasensei_v2.planner.verification import VERIFICATION_PLAN_SCHEMA, run_verification_stage

REPO_ROOT = Path(__file__).resolve().parent.parent
NOTES_V2 = REPO_ROOT / "fixtures" / "notes-v2"
LEDGER_V2 = REPO_ROOT / "fixtures" / "ledger-v2"


def _load(p):
    return json.loads(Path(p).read_bytes())


def _subject(story_id="expense-ledger-v2"):
    return {
        "repo": "malsabbagh/ledger",
        "base": "1" * 40,
        "head": None,
        "source_id": story_id,
        "content_sha256": sha256_bytes((LEDGER_V2 / "requirement.json").read_bytes()),
    }


def _route(stage):
    return resolve_stage_route(
        {
            "schema": PLANNER_CONFIG_SCHEMA,
            "default_route": {"provider": "local-ollama", "model": "gemma4:latest", "max_repair_attempts": 0},
        },
        stage,
        env={},
    )


def _build_stage_chain(*, rev=1, total_expected=875, prior_acc=None):
    story = _load(LEDGER_V2 / "requirement.json")
    subj = _subject(story["story_id"])
    acc_plan = {
        "schema": ACCEPTANCE_PLAN_SCHEMA,
        "story_id": story["story_id"],
        "revision": rev,
        "prior_revision_digest": prior_acc["artifact_digest"] if prior_acc else None,
        "ambiguity_status": "clear",
        "independence_statement": {"isolated_from_candidate": True, "limitations": []},
        "criteria": [
            {
                "criterion_id": "C-ledger-total",
                "requirement_ids": ["R-ledger-total"],
                "origin": "owner_requirement",
                "mandatory": True,
                "summary": "Compute integer total_cents as sum(unit_cents * quantity).",
                "pass_condition": f"total_cents equals {total_expected}.",
                "fail_condition": f"total_cents differs from {total_expected}.",
                "waivable": False,
            },
            {
                "criterion_id": "C-ledger-persist",
                "requirement_ids": ["R-ledger-persist"],
                "origin": "owner_requirement",
                "mandatory": True,
                "summary": "Append ledger record without mutating prior entries.",
                "pass_condition": "preserved_previous_entries is true.",
                "fail_condition": "prior entries modified or missing.",
                "waivable": False,
            },
            {
                "criterion_id": "C-ledger-reject-neg",
                "requirement_ids": ["R-ledger-reject-neg"],
                "origin": "owner_requirement",
                "mandatory": True,
                "summary": "Reject negative expense items without mutating ledger.",
                "pass_condition": "negative_rejected is true and ledger_unchanged_on_negative is true.",
                "fail_condition": "negative entry accepted or appended.",
                "waivable": False,
            },
        ],
        "scope_exclusions": ["Multi-currency excluded."],
        "unresolved_questions": [],
    }
    acc = run_acceptance_stage(
        request_id=f"req-a-{rev}", operation_id="op-1", attempt_id=f"att-a-{rev}",
        subject=subj, story_input=story, route=_route("acceptance"),
        prior_acceptance_output=prior_acc,
        transport_fn=lambda r, m: (json.dumps(acc_plan), "gemma4:latest", {"input_tokens": 10, "output_tokens": 10, "total_tokens": 20, "cost_usd": None, "known": True}),
        mode="mock",
    )
    ver_plan = {
        "schema": VERIFICATION_PLAN_SCHEMA,
        "story_id": story["story_id"],
        "acceptance_revision": rev,
        "parent_artifact_digest": acc["artifact_digest"],
        "checks": [
            {
                "check_id": "CHK-ledger-behavioral",
                "criterion_ids": ["C-ledger-total", "C-ledger-persist", "C-ledger-reject-neg"],
                "level": "component",
                "profile": "fixture-double/1",
                "proof_tier": "required",
                "fixture_ref": "fixtures/ledger-v2/requirement.json",
                "independent_observable": "stdout total_cents, append-only ledger, negative rejection",
                "expected_observable": {
                    "printed_total_cents": total_expected,
                    "stored_total_cents": total_expected,
                    "preserved_previous_entries": True,
                    "negative_rejected": True,
                    "ledger_unchanged_on_negative": True,
                },
                "negative_control": {
                    "description": "Faulty baseline exits 0 with wrong total and accepts negative entry",
                    "discriminating_observable": {"printed_total_cents": 375, "negative_rejected": False},
                },
                "evidence_type": "cli_json_stdout",
                "inconclusive_disposition": "incomplete_fail_closed",
                "clarification_owner": "qa-lead",
            }
        ],
        "boundary_obligations": [],
        "risk_selection": None,
    }
    ver = run_verification_stage(
        request_id=f"req-v-{rev}", operation_id="op-1", attempt_id=f"att-v-{rev}",
        subject=subj, acceptance_output=acc,
        qualified_profiles=["fixture-double/1", "python-json-check/1"],
        route=_route("verification"),
        transport_fn=lambda r, m: (json.dumps(ver_plan), "qwen2.5-coder:14b", {"input_tokens": 10, "output_tokens": 10, "total_tokens": 20, "cost_usd": None, "known": True}),
        mode="mock",
    )
    integ = run_integration_stage(
        request_id=f"req-i-{rev}", operation_id="op-1", attempt_id=f"att-i-{rev}",
        subject=subj, verification_output=ver,
        interface_contracts=None, qualified_environments=[],
        route=_route("integration"), mode="mock",
    )
    return subj, acc, ver, integ


class OracleCompilerTests(unittest.TestCase):
    def test_long_native_ids_with_a_common_prefix_stay_distinct(self):
        from qasensei_v2.planner.compiler import _sanitize_id

        prefix = "check-" + "a" * 150
        first, second = (_sanitize_id(prefix + suffix, "CHK") for suffix in ("1", "2"))
        self.assertNotEqual(first, second)
        self.assertLessEqual(max(len(first), len(second)), 128)
        self.assertEqual(first, _sanitize_id(prefix + "1", "CHK"))

    def test_compile_freeze_bind_run_verify_export_and_revision_invalidation(self):
        policy = _load(NOTES_V2 / "policy.json")
        catalog = _load(NOTES_V2 / "catalog.json")
        subj, acc, ver, integ = _build_stage_chain(rev=1, total_expected=875)
        self.assertEqual(integ["status"], "not_applicable")

        compiled = compile_plans_to_native(
            subject=subj,
            acceptance_output=acc,
            verification_output=ver,
            integration_output=integ,
            catalog=catalog,
            owner="qa-lead",
            scope="story",
            stage="pre_merge",
        )
        manifest = compiled["compile_manifest"]
        validate_v2("compile-manifest", manifest)
        Draft202012Validator(standalone_v2("compile-manifest")).validate(manifest)
        self.assertFalse(manifest["auto_approved"])
        self.assertTrue(manifest["operator_approval_required"])

        preview = oracle_preview(compiled["inventory"], compiled["draft"], policy=policy, catalog=catalog)
        self.assertTrue(preview["valid_for_freeze"], preview["refusals"])
        approval = {
            "schema": "sensei.qa.oracle-approval/1.0",
            "approval_ref": "APP-ledger-001",
            "approver": "qa-lead",
            "decision": "approved",
            "design_sha256": preview["design_sha256"],
        }
        oracle, ack = oracle_freeze(
            compiled["inventory"], compiled["draft"], approval, policy=policy, catalog=catalog
        )
        oracle_sha = ack["oracle_sha256"]

        # Real ledger behavioral probe: faulty exits 0 yet fails expected; fixed passes
        with tempfile.TemporaryDirectory() as tmp:
            work_bad = Path(tmp) / "bad"
            work_bad.mkdir()
            shutil.copy(LEDGER_V2 / "ledger_faulty.py", work_bad / "ledger.py")
            shutil.copy(LEDGER_V2 / "check_ledger.py", work_bad / "check_ledger.py")
            res_bad = subprocess.run([sys.executable, "check_ledger.py"], cwd=work_bad, capture_output=True, text=True, check=True)
            obs_bad = json.loads(res_bad.stdout)["observed"]
            self.assertNotEqual(obs_bad["printed_total_cents"], 875)
            self.assertFalse(obs_bad["negative_rejected"])

            work_good = Path(tmp) / "good"
            work_good.mkdir()
            shutil.copy(LEDGER_V2 / "ledger_fixed.py", work_good / "ledger.py")
            shutil.copy(LEDGER_V2 / "check_ledger.py", work_good / "check_ledger.py")
            res_good = subprocess.run([sys.executable, "check_ledger.py"], cwd=work_good, capture_output=True, text=True, check=True)
            obs_good = json.loads(res_good.stdout)["observed"]
            self.assertEqual(obs_good["printed_total_cents"], 875)
            self.assertTrue(obs_good["negative_rejected"])
            self.assertTrue(obs_good["ledger_unchanged_on_negative"])

            # Run native v2 bind -> run -> export -> verify-export -> gate
            qa_subj = {
                "kind": "service",
                "label": "B",
                "source_qualified": False,
                "candidate_ref": "cand-ledger-fixed",
                "operation_id": "op-ledger-1",
                "artifact": {
                    "kind": "fixture",
                    "platform": "any",
                    "algorithm": "sha256",
                    "digest_scope": "fixture",
                    "expected_sha256": "a" * 64,
                },
            }
            oracle_bytes = oracle if isinstance(oracle, (bytes, bytearray)) else canon(oracle)
            plan_bytes, _plan_obj, plan_sha = bind_plan(
                oracle_bytes,
                oracle_sha,
                "OBL-expense-ledger-v2-pre_merge",
                "story",
                "pre_merge",
                "run-ledger-1",
                qa_subj,
                "fixture-double/1",
                task_id="ledger",
                suite="ledger-v2",
            )
            plan_path = Path(tmp) / "plan.json"
            plan_path.write_bytes(plan_bytes)
            bundle_dir = Path(tmp) / "bundle"
            evidence.run_v2_plan(str(plan_path), plan_sha, str(bundle_dir))
            export_path = Path(tmp) / "export.json"
            report_path = Path(tmp) / "report.json"
            evidence.export_v2(str(bundle_dir), str(export_path), report_out=str(report_path))
            export_sha = sha256_bytes(export_path.read_bytes())

            # Offline zero-dispatch replay verification
            raw_exp, _, rep = evidence.verify_export_v2(
                str(export_path), export_sha, str(bundle_dir), report_path=str(report_path)
            )
            self.assertEqual(rep["verdict"], "passed")
            gate = evidence.gate_v2(json.loads(raw_exp), require_lineage=False, allow_unverified_lineage=True)
            self.assertEqual(gate["exit_code"], 0, gate)

            # Wrong pinned export SHA refused
            with self.assertRaises(QAError):
                evidence.verify_export_v2(str(export_path), "0" * 64, str(bundle_dir))

            # Replay planner stage artifact with 0 model calls
            acc_path = Path(tmp) / "acc.json"
            acc_path.write_bytes(canon(acc))
            replayed = replay_stage_artifact(str(acc_path), expected_stage="acceptance")
            self.assertEqual(replayed["model_calls_dispatched"], 0)

        # Revised upstream plan produces a NEW design_sha256 -> old approval MUST be refused
        subj2, acc2, ver2, integ2 = _build_stage_chain(rev=2, total_expected=900, prior_acc=acc)
        compiled2 = compile_plans_to_native(
            subject=subj2,
            acceptance_output=acc2,
            verification_output=ver2,
            integration_output=integ2,
            catalog=catalog,
        )
        self.assertNotEqual(
            compiled["compile_manifest"]["design_sha256"],
            compiled2["compile_manifest"]["design_sha256"],
        )
        with self.assertRaises(QAError):
            oracle_freeze(compiled2["inventory"], compiled2["draft"], approval, policy=policy, catalog=catalog)

    def test_integration_plan_assertion_change_invalidates_freeze_and_refuses_unrepresentable(self):
        from qasensei_v2.common import normalized_sha
        from qasensei_v2.planner.envelope import build_stage_output

        policy = _load(NOTES_V2 / "policy.json")
        catalog = _load(NOTES_V2 / "catalog.json")
        catalog["profiles"]["fixture-double/1"]["qualified"] = True
        subj, acc, ver_base, _ = _build_stage_chain(rev=1, total_expected=875)

        # Build a verification output that explicitly declares a boundary obligation.
        ver_payload = dict(ver_base["payload"])
        ver_payload["boundary_obligations"] = ["persist_across_restart"]
        ver = build_stage_output(
            stage="verification",
            request_id="req-v-int",
            operation_id="op-int",
            attempt_id="att-v-int",
            subject=subj,
            projected_input={"story_id": ver_payload["story_id"]},
            sanitized_input_digest=normalized_sha({"v": 1}),
            prompt_version="verification-designer/1.0",
            route=ver_base["route"],
            status="completed",
            payload_schema=VERIFICATION_PLAN_SCHEMA,
            payload=ver_payload,
            parent_artifact_digest=acc["artifact_digest"],
        )

        def make_integ(assertion_text, *, profile="fixture-double/1", sc_stage="pre_merge",
                       action="assert_persisted", missing_restart=False):
            payload = {
                "schema": "sensei.qa.integration-plan/1.0",
                "story_id": ver_payload["story_id"],
                "applicability": "applicable",
                "not_applicable_reason": None,
                "parent_artifact_digest": ver["artifact_digest"],
                "stage_scope": sc_stage,
                "components": ["cli", "datastore"],
                "setup_steps": ["prepare isolated datastore"],
                "scenarios": [{
                    "scenario_id": "SC-persist",
                    "criterion_ids": ["C-ledger-persist"],
                    "profile": profile,
                    "stage": sc_stage,
                    "steps": [
                        {"step_id": "S1", "action": "write_note", "target": "cli", "criterion_ids": ["C-ledger-persist"], "expected_effect": "entry stored"},
                        {"step_id": "S2", "action": "restart_service", "target": "cli", "criterion_ids": ["C-ledger-persist"], "expected_effect": "process restarted"},
                        {"step_id": "S3", "action": action, "target": "datastore", "criterion_ids": ["C-ledger-persist"], "expected_effect": "entry survived"},
                    ],
                    "boundary_assertions": [assertion_text],
                    "failure_restart_control": {
                        "control_type": "restart_persistence",
                        "description": "relaunch after write",
                        "fails_when": "volatile memory loses entry",
                    },
                    "preserves_unrelated_data": True,
                    "evidence_types": ["cli_json_stdout"],
                }],
                "cleanup_steps": ["remove temp datastore"],
            }
            if missing_restart:
                from copy import deepcopy
                payload["stage_scope"] = "both"
                landed = deepcopy(payload["scenarios"][0])
                landed.update(stage="landed", scenario_id="landed")
                landed["steps"].pop(1)
                payload["scenarios"].append(landed)
            return build_stage_output(
                stage="integration",
                request_id=f"req-i-{normalized_sha(payload)[:6]}",
                operation_id="op-int",
                attempt_id="att-i-1",
                subject=subj,
                projected_input={"story_id": ver_payload["story_id"]},
                sanitized_input_digest=normalized_sha(payload),
                prompt_version="integration-designer/1.0",
                route=ver_base["route"],
                status="completed",
                payload_schema=payload["schema"],
                payload=payload,
                parent_artifact_digest=ver["artifact_digest"],
            )

        with self.assertRaises(QAError) as missing_landing:
            compile_plans_to_native(
                subject=subj, acceptance_output=acc, verification_output=ver,
                integration_output=make_integ("stored_total_cents == 875 after restart"),
                catalog=catalog, require_landed_scenario=True,
            )
        self.assertEqual(missing_landing.exception.code, "missing_landed_scenario")
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            cli = [sys.executable, str(Path(__file__).resolve().parents[1] / "qasensei.py"),
                   "compile-oracle", "--require-landed", "--out-dir", str(folder / "out")]
            for name, value in (
                ("subject", subj), ("acceptance", acc), ("verification", ver),
                ("catalog", catalog),
                ("integration", make_integ("stored_total_cents == 875 after restart")),
            ):
                path = folder / f"{name}.json"
                path.write_bytes(canon(value))
                cli.extend([f"--{name}", str(path)])
            refused = subprocess.run(cli, capture_output=True, text=True)
            self.assertNotEqual(refused.returncode, 0)
            self.assertIn("missing_landed_scenario", refused.stdout + refused.stderr)
            self.assertFalse((folder / "out" / "compile-manifest.json").exists())
        c1 = compile_plans_to_native(
            subject=subj, acceptance_output=acc, verification_output=ver,
            integration_output=make_integ("stored_total_cents == 875 after restart"),
            catalog=catalog,
        )
        c2 = compile_plans_to_native(
            subject=subj, acceptance_output=acc, verification_output=ver,
            integration_output=make_integ("stored_total_cents == 875 AND unrelated_entry == preserved"),
            catalog=catalog,
        )
        validate_v2("compile-manifest", c1["compile_manifest"])
        Draft202012Validator(standalone_v2("compile-manifest")).validate(c1["compile_manifest"])
        self.assertIn("INT-SC-persist", c1["compile_manifest"]["compiled_integration_check_ids"])
        for compiled, text in ((c1, "stored_total_cents == 875 after restart"),
                               (c2, "stored_total_cents == 875 AND unrelated_entry == preserved")):
            check, = [c for c in compiled["draft"]["checks"] if c["check_id"] == "INT-SC-persist"]
            self.assertEqual(check["setup"]["assertions_by_step"], {"S3": text})
        self.assertNotEqual(c1["compile_manifest"]["draft_sha256"], c2["compile_manifest"]["draft_sha256"])
        self.assertNotEqual(c1["compile_manifest"]["design_sha256"], c2["compile_manifest"]["design_sha256"])

        p1 = oracle_preview(c1["inventory"], c1["draft"], policy=policy, catalog=catalog)
        self.assertTrue(p1["valid_for_freeze"], p1["refusals"])
        app1 = {
            "schema": "sensei.qa.oracle-approval/1.0",
            "approval_ref": "APP-int-1",
            "approver": "qa-lead",
            "decision": "approved",
            "design_sha256": p1["design_sha256"],
        }
        oracle_freeze(c1["inventory"], c1["draft"], app1, policy=policy, catalog=catalog)
        with self.assertRaises(QAError) as ctx:
            oracle_freeze(c2["inventory"], c2["draft"], app1, policy=policy, catalog=catalog)
        self.assertEqual(ctx.exception.code, "approval_digest_mismatch")

        # A correctly hashed envelope can still contain an incomplete landed scenario.
        with self.assertRaises(QAError) as held:
            compile_plans_to_native(
                subject=subj, acceptance_output=acc, verification_output=ver,
                integration_output=make_integ("persistence", missing_restart=True), catalog=catalog,
            )
        self.assertEqual(held.exception.code, "missing_restart_control")

        # Landed scenario produces separate landed obligation
        c_landed = compile_plans_to_native(
            subject=subj, acceptance_output=acc, verification_output=ver,
            integration_output=make_integ("landed persistence verified", sc_stage="landed"),
            catalog=catalog,
        )
        obl_stages = {o["obligation_id"]: o["stage"] for o in c_landed["draft"]["obligations"]}
        self.assertIn("landed", obl_stages.values())
        self.assertIn("pre_merge", obl_stages.values())

        with self.assertRaises(QAError) as missing_pre:
            compile_plans_to_native(
                subject=subj, acceptance_output=acc, verification_output=ver,
                integration_output=make_integ("landed persistence verified", sc_stage="landed"),
                catalog=catalog, require_landed_scenario=True,
            )
        self.assertEqual(missing_pre.exception.code, "missing_landed_scenario")
        self.assertIn("pre_merge", str(missing_pre.exception))

        # Unrepresentable profile fails closed
        with self.assertRaises(QAError) as ctx_unrep:
            compile_plans_to_native(
                subject=subj, acceptance_output=acc, verification_output=ver,
                integration_output=make_integ("bad profile", profile="python-json-check/1"),
                catalog=catalog,
            )
        self.assertEqual(ctx_unrep.exception.code, "unresolved_integration_scenario")

        # Injected shell command fails closed
        bad_cmd = make_integ("bash -c 'rm -rf /'")
        with self.assertRaises(QAError) as ctx_cmd:
            compile_plans_to_native(
                subject=subj, acceptance_output=acc, verification_output=ver,
                integration_output=bad_cmd,
                catalog=catalog,
            )
        self.assertEqual(ctx_cmd.exception.code, "forbidden_executable_command")

        # not_applicable refused when boundary_obligations exist
        na_payload = {
            "schema": "sensei.qa.integration-plan/1.0",
            "story_id": ver_payload["story_id"],
            "applicability": "not_applicable",
            "not_applicable_reason": "incorrect claim",
            "parent_artifact_digest": ver["artifact_digest"],
            "stage_scope": "pre_merge",
            "components": [],
            "setup_steps": [],
            "scenarios": [],
            "cleanup_steps": [],
        }
        na_out = build_stage_output(
            stage="integration", request_id="req-i-na", operation_id="op-int", attempt_id="att-i-na",
            subject=subj, projected_input={"story_id": ver_payload["story_id"]},
            sanitized_input_digest=normalized_sha(na_payload), prompt_version="integration-designer/1.0",
            route=ver_base["route"], status="not_applicable", payload_schema=na_payload["schema"],
            payload=na_payload, parent_artifact_digest=ver["artifact_digest"],
        )
        with self.assertRaises(QAError) as ctx_na:
            compile_plans_to_native(
                subject=subj, acceptance_output=acc, verification_output=ver,
                integration_output=na_out,
                catalog=catalog,
            )
        self.assertEqual(ctx_na.exception.code, "unresolved_integration_obligations")

        # A correctly linked envelope cannot omit the entire persistence obligation.
        ver_payload = dict(ver_payload, boundary_obligations=["persist_across_restart", "lookup"])
        ver = build_stage_output(
            stage="verification", request_id="req-v-split", operation_id="op-int", attempt_id="att-v-split",
            subject=subj, projected_input={"story_id": ver_payload["story_id"]},
            sanitized_input_digest=normalized_sha(ver_payload), prompt_version="verification-designer/1.0",
            route=ver_base["route"], status="completed", payload_schema=VERIFICATION_PLAN_SCHEMA,
            payload=ver_payload, parent_artifact_digest=acc["artifact_digest"],
        )
        with self.assertRaises(QAError) as dropped:
            compile_plans_to_native(
                subject=subj, acceptance_output=acc, verification_output=ver,
                integration_output=make_integ("lookup", action="assert_json"), catalog=catalog,
            )
        self.assertEqual(dropped.exception.code, "unresolved_integration_obligations")
        self.assertIn("persist_across_restart", str(dropped.exception))


    def test_omitted_integration_refused_with_boundary_obligations_and_risk_selection_flows(self):
        """Round-2 P0-1: missing IntegrationPlan refuses when boundary_obligations exist; #60 risk flows."""
        import subprocess
        import sys
        import tempfile
        from pathlib import Path
        from qasensei_v2.common import canon, normalized_sha
        from qasensei_v2.planner.envelope import build_stage_output
        from qasensei_v2.planner.risk_selection import prioritize_verification_checks

        subj, acc, ver_base, _ = _build_stage_chain(rev=1, total_expected=875)
        vp = dict(ver_base["payload"])
        vp["boundary_obligations"] = ["persist_across_subprocess_restart"]
        # Add one optional check alongside the mandatory check to verify #60 risk selection flow.
        opt_chk = dict(vp["checks"][0])
        opt_chk["check_id"] = "CHK-opt-low"
        opt_chk["proof_tier"] = "optional"
        vp["checks"] = list(vp["checks"]) + [opt_chk]
        ver = build_stage_output(
            stage="verification",
            request_id="req-v-b", operation_id="op-b", attempt_id="att-v-b",
            subject=subj, projected_input={"story_id": vp["story_id"]},
            sanitized_input_digest=normalized_sha(vp), prompt_version="verification-designer/1.0",
            route=ver_base["route"], status="completed", payload_schema=vp["schema"],
            payload=vp, parent_artifact_digest=acc["artifact_digest"],
        )
        catalog = {
            "schema": "sensei.qa.profile-catalog/1.0",
            "profiles": {
                "fixture-double/1": {
                    "profile_digest": normalized_sha({"p": "fixture-double/1"}),
                    "requires_teardown": False,
                    "max_timeout_seconds": 30,
                    "qualified": True,
                }
            },
        }
        # API refusal when integration_output=None
        with self.assertRaises(QAError) as ctx:
            compile_plans_to_native(
                subject=subj, acceptance_output=acc, verification_output=ver,
                integration_output=None, catalog=catalog,
            )
        self.assertEqual(ctx.exception.code, "missing_integration_plan")

        # Public CLI refusal when --integration omitted
        repo_root = Path(__file__).resolve().parent.parent
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            (t / "s.json").write_bytes(canon(subj))
            (t / "a.json").write_bytes(canon(acc))
            (t / "v.json").write_bytes(canon(ver))
            (t / "c.json").write_bytes(canon(catalog))
            proc = subprocess.run(
                [sys.executable, str(repo_root / "qasensei.py"), "compile-oracle",
                 "--subject", str(t / "s.json"), "--acceptance", str(t / "a.json"),
                 "--verification", str(t / "v.json"), "--catalog", str(t / "c.json"),
                 "--out-dir", str(t / "out")],
                capture_output=True, text=True,
            )
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("missing_integration_plan", proc.stdout + proc.stderr)

        # Clean persistence integration plan passes; blank cleanup or missing restart control refuses
        crit_id = acc["payload"]["criteria"][0]["criterion_id"]

        def _mk_int(steps, cleanup):
            pl = {
                "schema": "sensei.qa.integration-plan/1.0",
                "story_id": vp["story_id"],
                "applicability": "applicable",
                "not_applicable_reason": None,
                "parent_artifact_digest": ver["artifact_digest"],
                "stage_scope": "pre_merge",
                "components": ["app", "store"],
                "setup_steps": ["init"],
                "scenarios": [{
                    "scenario_id": "SC-1",
                    "criterion_ids": [crit_id],
                    "profile": "fixture-double/1",
                    "stage": "pre_merge",
                    "steps": steps,
                    "boundary_assertions": ["entry persists after restart"],
                    "failure_restart_control": {
                        "control_type": "memory_loss",
                        "description": "loses entry on restart",
                        "fails_when": "missing after restart",
                    },
                    "preserves_unrelated_data": True,
                    "evidence_types": ["json_stdout"],
                }],
                "cleanup_steps": cleanup,
            }
            return build_stage_output(
                stage="integration", request_id="req-i-b", operation_id="op-b", attempt_id="att-i-b",
                subject=subj, projected_input={"story_id": vp["story_id"]},
                sanitized_input_digest=normalized_sha(pl), prompt_version="integration-designer/1.0",
                route=ver_base["route"], status="completed", payload_schema=pl["schema"],
                payload=pl, parent_artifact_digest=ver["artifact_digest"],
            )

        with self.assertRaises(QAError) as ctx_clean:
            compile_plans_to_native(
                subject=subj, acceptance_output=acc, verification_output=ver,
                integration_output=_mk_int([
                    {"step_id": "s1", "action": "write_note", "target": "app", "criterion_ids": [crit_id], "expected_effect": "w"},
                    {"step_id": "s2", "action": "restart_service", "target": "app", "criterion_ids": [crit_id], "expected_effect": "r"},
                    {"step_id": "s3", "action": "assert_persisted", "target": "store", "criterion_ids": [crit_id], "expected_effect": "ok"},
                ], ["   "]),
                catalog=catalog,
            )
        self.assertEqual(ctx_clean.exception.code, "unresolved_integration_scenario")

        with self.assertRaises(QAError) as ctx_rst:
            compile_plans_to_native(
                subject=subj, acceptance_output=acc, verification_output=ver,
                integration_output=_mk_int([
                    {"step_id": "s1", "action": "write_note", "target": "app", "criterion_ids": [crit_id], "expected_effect": "w"},
                ], ["cleanup"]),
                catalog=catalog,
            )
        self.assertEqual(ctx_rst.exception.code, "missing_restart_control")

        # Risk selection drops deprioritized optional check into decisions, NEVER mandatory check
        risk_res = prioritize_verification_checks(
            vp,
            risk_signals={
                "CHK-ledger-behavioral": {"risk_score": 100, "estimated_cost_seconds": 10, "reason": "mandatory"},
                "CHK-opt-low": {"risk_score": 5, "estimated_cost_seconds": 50, "reason": "low risk"},
            },
            budget_seconds=15,
            mandatory_skip_requests=["CHK-ledger-behavioral"],
        )
        compiled_risk = compile_plans_to_native(
            subject=subj, acceptance_output=acc, verification_output=ver,
            integration_output=_mk_int([
                {"step_id": "s1", "action": "write_note", "target": "app", "criterion_ids": [crit_id], "expected_effect": "w"},
                {"step_id": "s2", "action": "restart_service", "target": "app", "criterion_ids": [crit_id], "expected_effect": "r"},
                {"step_id": "s3", "action": "assert_persisted", "target": "store", "criterion_ids": [crit_id], "expected_effect": "ok"},
            ], ["cleanup"]),
            risk_selection=risk_res,
            catalog=catalog,
        )
        cids = [c["check_id"] for c in compiled_risk["draft"]["checks"]]
        self.assertIn("CHK-ledger-behavioral", cids)
        self.assertIn("INT-SC-1", cids)
        self.assertNotIn("CHK-opt-low", cids)
        self.assertTrue(any(d.get("kind") == "risk_deprioritized_optional" and d.get("check_id") == "CHK-opt-low" for d in compiled_risk["draft"]["decisions"]))

        # Deprioritizing the sole check covering a criterion must refuse (RS-053807)
        acc_two = build_stage_output(
            stage="acceptance", request_id="req-a-2c", operation_id="op-2c", attempt_id="att-a-2c",
            subject=subj, projected_input={"story_id": vp["story_id"]},
            sanitized_input_digest=normalized_sha(acc["payload"]), prompt_version="acceptance-analyst/1.0",
            route=acc["route"], status="completed", payload_schema=acc["payload"]["schema"],
            payload={
                **acc["payload"],
                "criteria": list(acc["payload"]["criteria"]) + [{
                    **acc["payload"]["criteria"][0],
                    "criterion_id": "C-sole-opt",
                }],
            },
        )
        vp_sole = dict(ver_base["payload"])
        vp_sole["parent_artifact_digest"] = acc_two["artifact_digest"]
        vp_sole["boundary_obligations"] = []
        opt_sole = dict(vp_sole["checks"][0])
        opt_sole["check_id"] = "CHK-sole-opt"
        opt_sole["criterion_ids"] = ["C-sole-opt"]
        opt_sole["proof_tier"] = "optional"
        vp_sole["checks"] = list(vp_sole["checks"]) + [opt_sole]
        ver_sole = build_stage_output(
            stage="verification", request_id="req-v-2c", operation_id="op-2c", attempt_id="att-v-2c",
            subject=subj, projected_input={"story_id": vp["story_id"]},
            sanitized_input_digest=normalized_sha(vp_sole), prompt_version="verification-designer/1.0",
            route=ver_base["route"], status="completed", payload_schema=vp_sole["schema"],
            payload=vp_sole, parent_artifact_digest=acc_two["artifact_digest"],
        )
        with self.assertRaises(QAError) as ctx_sole:
            compile_plans_to_native(
                subject=subj, acceptance_output=acc_two, verification_output=ver_sole,
                risk_selection={
                    "schema": "sensei.qa.risk-selection/1.0",
                    "status": "selected",
                    "deprioritized_optional": [{"check_id": "CHK-sole-opt", "reason": "budget"}],
                },
                catalog=catalog,
            )
        self.assertEqual(ctx_sole.exception.code, "unresolved_criterion_after_risk_selection")

        # No boundary obligations + legitimate not_applicable with reason remains allowed
        vp_no_b = dict(ver_base["payload"])
        vp_no_b["boundary_obligations"] = []
        ver_no_b = build_stage_output(
            stage="verification", request_id="req-v-nb", operation_id="op-nb", attempt_id="att-v-nb",
            subject=subj, projected_input={"story_id": vp_no_b["story_id"]},
            sanitized_input_digest=normalized_sha(vp_no_b), prompt_version="verification-designer/1.0",
            route=ver_base["route"], status="completed", payload_schema=vp_no_b["schema"],
            payload=vp_no_b, parent_artifact_digest=acc["artifact_digest"],
        )
        na_pl = {
            "schema": "sensei.qa.integration-plan/1.0",
            "story_id": vp_no_b["story_id"],
            "applicability": "not_applicable",
            "not_applicable_reason": "Purely in-memory unit story with zero boundary crossings.",
            "parent_artifact_digest": ver_no_b["artifact_digest"],
            "stage_scope": "pre_merge",
            "components": [], "setup_steps": [], "scenarios": [], "cleanup_steps": [],
        }
        na_out = build_stage_output(
            stage="integration", request_id="req-i-nb", operation_id="op-nb", attempt_id="att-i-nb",
            subject=subj, projected_input={"story_id": vp_no_b["story_id"]},
            sanitized_input_digest=normalized_sha(na_pl), prompt_version="integration-designer/1.0",
            route=ver_base["route"], status="not_applicable", payload_schema=na_pl["schema"],
            payload=na_pl, parent_artifact_digest=ver_no_b["artifact_digest"],
        )
        ok_na = compile_plans_to_native(
            subject=subj, acceptance_output=acc, verification_output=ver_no_b,
            integration_output=na_out, catalog=catalog,
        )
        self.assertEqual(ok_na["compile_manifest"]["integration_status"], "not_applicable")


if __name__ == "__main__":
    unittest.main()
