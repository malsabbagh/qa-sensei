"""End-to-end target-architecture verification over REAL `installed-package/1` (#76, #77, #78, #63).

Exercises the complete standalone QA-Sensei pipeline against the installable
`fixtures/ledger-cli-v2/` wheels (zero `fixture-double/1`, zero direct Python shortcut):
- Acceptance -> Verification -> Risk Selection (#60) -> applicable Integration (#76)
  -> optional FormalPlan draft + independent freeze (#78) -> compile -> preview -> freeze
  BEFORE candidate exposure.
- Real `installed-package/1` native `bind -> run -> report -> export -> verify-export -> gate`:
  - `faulty_zero_exit` baseline wheel exits 0 yet fails persistence -> verdict `failed`, gate `1`.
  - Advisory Failure Analyst (#61) sees ONLY verified failed criteria & bounded refs;
    cannot alter native export bytes or gate exit code.
  - `good` candidate (`pre_merge`) and `landed` wheels -> verdict `passed`, gate `0`
    with verified artifact lineage and clean teardown.
- Delivery-integrity & independent export negative controls (#58, #62):
  - Changed subject digest, altered evidence log, wrong pinned export SHA,
    and skipped mandatory check all refused / held.
- Authorized outbound evaluator seam (Daybreak contract, #63):
  - Evaluates exact outgoing request on `initial`, `repair`, and `retained_evidence`
    contexts; zero synthetic secrets/PII leave the process; fails closed when
    evaluator rejects or is unavailable.
"""
from __future__ import annotations

import importlib.util
import json
from pathlib import Path
import shutil
import tempfile
import unittest

from qasensei_v2 import evidence
from qasensei_v2.common import QAError, canon, normalized_sha, sha256_bytes
from qasensei_v2.oracle import bind_plan, oracle_freeze, oracle_preview
from qasensei_v2.planner import (
    evaluate_retained_evidence_bytes,
    freeze_formal_plan,
    replay_stage_artifact,
    register_outbound_evaluator,
    resolve_stage_route,
    run_formal_stage,
    unregister_outbound_evaluator,
    verify_formal_plan,
)
from qasensei_v2.planner.acceptance import ACCEPTANCE_PLAN_SCHEMA, run_acceptance_stage
from qasensei_v2.planner.compiler import compile_plans_to_native
from qasensei_v2.planner.failure_analyst import FAILURE_EXPLANATION_SCHEMA, run_failure_analyst
from qasensei_v2.planner.formal import FORMAL_PLAN_SCHEMA
from qasensei_v2.planner.integration import INTEGRATION_PLAN_SCHEMA, run_integration_stage
from qasensei_v2.planner.risk_selection import prioritize_verification_checks
from qasensei_v2.planner.routing import PLANNER_CONFIG_SCHEMA
from qasensei_v2.planner.verification import VERIFICATION_PLAN_SCHEMA, run_verification_stage

REPO_ROOT = Path(__file__).resolve().parent.parent
LEDGER_CLI_DIR = REPO_ROOT / "fixtures" / "ledger-cli-v2"


def _load_builder():
    spec = importlib.util.spec_from_file_location("ledger_cli_v2_builder", LEDGER_CLI_DIR / "builder.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _route(stage: str, *, model: str = "gemma4:latest", max_repairs: int = 1, evaluator_id: str | None = None, require_eval: bool = False) -> dict:
    r = resolve_stage_route(
        {
            "schema": PLANNER_CONFIG_SCHEMA,
            "default_route": {"provider": "local-ollama", "model": model, "max_repair_attempts": max_repairs},
        },
        stage,
        env={},
    )
    if evaluator_id is not None:
        r["outbound_evaluator_id"] = evaluator_id
        r["require_outbound_evaluator"] = require_eval
    return r


def _catalog_and_policy() -> tuple[dict, dict]:
    catalog = {
        "schema": "sensei.qa.profile-catalog/1.0",
        "profiles": {
            "installed-package/1": {
                "profile_digest": normalized_sha({"profile": "installed-package/1", "version": "1.0.0"}),
                "requires_teardown": True,
                "max_timeout_seconds": 60,
                "qualified": True,
            },
        },
    }
    policy = {
        "schema": "sensei.qa.policy/1.0",
        "limits": {
            "max_criteria": 64,
            "max_obligations": 64,
            "max_checks": 64,
            "design_bytes": 262144,
            "plan_bytes": 262144,
        },
        "allowed_effects": ["offline_venv_install", "local_process_exec"],
    }
    return catalog, policy


def _build_wheel_subject(wheel_path: Path, *, label: str, op_id: str) -> tuple[dict, dict, str]:
    raw = wheel_path.read_bytes()
    wsha = sha256_bytes(raw)
    wsize = len(raw)
    subj = {
        "kind": "package",
        "label": label,
        "source_qualified": False,
        "operation_id": op_id,
        "artifact": {
            "kind": "wheel",
            "platform": "any",
            "algorithm": "sha256",
            "digest_scope": "wheel",
            "expected_sha256": wsha,
        },
    }
    return subj, {"expected_wheel_sha256": wsha, "expected_wheel_size": wsize}, wsha


class TargetArchE2ETests(unittest.TestCase):
    def test_full_installed_package_boundary_flow_risk_formal_failure_integrity_and_daybreak(self):
        builder = _load_builder()
        story = json.loads((LEDGER_CLI_DIR / "requirement.json").read_bytes())
        catalog, policy = _catalog_and_policy()
        eval_id = "test-daybreak-eval"
        seen_contexts: list[dict] = []
        synth_secret = "sk-" + "SYNTH" + "9876543210abcdef123456"
        synth_email = "qa.owner" + "@example.invalid"

        def fake_daybreak(ctx: dict) -> dict:
            seen_contexts.append(ctx)
            serialized = json.dumps(ctx, sort_keys=True)
            if synth_secret in serialized or synth_email in serialized:
                return {"allowed": False, "reason": "raw_sensitive_material_detected"}
            return {"allowed": True, "findings": []}

        register_outbound_evaluator(eval_id, fake_daybreak)
        try:
            # 1. Stage planning + Daybreak evaluation on BOTH initial and repair calls.
            subj = {
                "repo": "malsabbagh/ledger-cli-v2",
                "base": "1" * 40,
                "head": None,
                "source_id": story["story_id"],
                "content_sha256": sha256_bytes((LEDGER_CLI_DIR / "requirement.json").read_bytes()),
            }
            story_with_synth = dict(story)
            story_with_synth["summary"] = f"{story['summary']} Contact {synth_email} token {synth_secret}."

            acc_plan = {
                "schema": ACCEPTANCE_PLAN_SCHEMA,
                "story_id": story["story_id"],
                "revision": 1,
                "prior_revision_digest": None,
                "ambiguity_status": "clear",
                "independence_statement": {"isolated_from_candidate": True, "limitations": []},
                "criteria": [
                    {
                        "criterion_id": "C-persist",
                        "requirement_ids": ["R-ledger-cli-persist"],
                        "origin": "owner_requirement",
                        "mandatory": True,
                        "summary": "Entry persists across fresh subprocess invocation.",
                        "pass_condition": "show returns matching id and text in a new process.",
                        "fail_condition": "show returns empty text or missing entry.",
                        "waivable": False,
                    },
                    {
                        "criterion_id": "C-preserve",
                        "requirement_ids": ["R-ledger-cli-preserve"],
                        "origin": "owner_requirement",
                        "mandatory": True,
                        "summary": "Prior entries remain intact across appends.",
                        "pass_condition": "previous entry still readable after restart.",
                        "fail_condition": "previous entry overwritten.",
                        "waivable": False,
                    },
                    {
                        "criterion_id": "C-conservation",
                        "requirement_ids": ["R-ledger-cli-conservation"],
                        "origin": "owner_requirement",
                        "mandatory": True,
                        "summary": "Transfer conserves a + b.",
                        "pass_condition": "a_next + b_next == a + b.",
                        "fail_condition": "sum changes after transfer.",
                        "waivable": False,
                    },
                ],
                "scope_exclusions": list(story["scope_exclusions"]),
                "unresolved_questions": [],
            }
            attempt_counter = {"n": 0}

            def acc_transport(r, msgs):
                attempt_counter["n"] += 1
                if attempt_counter["n"] == 1:
                    # Force 1 repair attempt so Daybreak sees BOTH initial and repair packets!
                    return ('{"schema": "bad"}', "gemma4:latest", {"input_tokens": 5, "output_tokens": 5, "total_tokens": 10, "cost_usd": None, "known": True})
                return (json.dumps(acc_plan), "gemma4:latest", {"input_tokens": 10, "output_tokens": 10, "total_tokens": 20, "cost_usd": None, "known": True})

            acc_out = run_acceptance_stage(
                request_id="e2e-acc-1", operation_id="op-e2e", attempt_id="att-acc-1",
                subject=subj, story_input=story_with_synth,
                route=_route("acceptance", evaluator_id=eval_id, require_eval=True),
                transport_fn=acc_transport, mode="mock",
            )
            self.assertEqual(acc_out["status"], "completed")
            self.assertEqual(acc_out["route"]["repair_attempts"], 1)
            kinds = [c["context_kind"] for c in seen_contexts]
            self.assertIn("initial", kinds)
            self.assertIn("repair", kinds)

            # Retained evidence path through same authorized Daybreak evaluator.
            san_ev, ev_dec = evaluate_retained_evidence_bytes(
                f"stdout ok contact {synth_email} secret={synth_secret}\n".encode("utf-8"),
                evaluator_id=eval_id, required=True,
            )
            self.assertEqual(ev_dec["status"], "approved")
            self.assertNotIn(synth_secret.encode("utf-8"), san_ev)
            self.assertNotIn(synth_email.encode("utf-8"), san_ev)

            # Verification Designer (1 required + 1 optional check for #60 risk selection).
            ver_plan = {
                "schema": VERIFICATION_PLAN_SCHEMA,
                "story_id": story["story_id"],
                "acceptance_revision": 1,
                "parent_artifact_digest": acc_out["artifact_digest"],
                "checks": [
                    {
                        "check_id": "CHK-cli-persist",
                        "criterion_ids": ["C-persist", "C-preserve", "C-conservation"],
                        "level": "integration",
                        "profile": "installed-package/1",
                        "proof_tier": "required",
                        "fixture_ref": "fixtures/ledger-cli-v2/requirement.json",
                        "independent_observable": "fresh subprocess show returns persisted text",
                        "expected_observable": {"id": "$last_id", "text": "entry survived"},
                        "negative_control": {
                            "description": "faulty_zero_exit exits 0 with empty text",
                            "discriminating_observable": {"text": ""},
                        },
                        "evidence_type": "cli_json_stdout",
                        "inconclusive_disposition": "incomplete_fail_closed",
                        "clarification_owner": "qa-lead",
                    },
                    {
                        "check_id": "CHK-cli-extra-opt",
                        "criterion_ids": ["C-preserve"],
                        "level": "component",
                        "profile": "installed-package/1",
                        "proof_tier": "optional",
                        "fixture_ref": "fixtures/ledger-cli-v2/requirement.json",
                        "independent_observable": "optional secondary label check",
                        "expected_observable": {"id": "$last_id", "text": "optional check"},
                        "negative_control": {
                            "description": "missing text fails",
                            "discriminating_observable": {"text": ""},
                        },
                        "evidence_type": "cli_json_stdout",
                        "inconclusive_disposition": "incomplete_fail_closed",
                        "clarification_owner": "qa-lead",
                    },
                ],
                "boundary_obligations": ["persist_across_subprocess_restart"],
                "risk_selection": None,
            }
            ver_out = run_verification_stage(
                request_id="e2e-ver-1", operation_id="op-e2e", attempt_id="att-ver-1",
                subject=subj, acceptance_output=acc_out,
                qualified_profiles=["installed-package/1"],
                route=_route("verification", model="qwen2.5-coder:14b", evaluator_id=eval_id, require_eval=True),
                transport_fn=lambda r, m: (json.dumps(ver_plan), "qwen2.5-coder:14b", {"input_tokens": 10, "output_tokens": 10, "total_tokens": 20, "cost_usd": None, "known": True}),
                mode="mock",
            )
            self.assertEqual(ver_out["status"], "completed")

            # #60 Risk-based selection: tight budget MUST NOT waive mandatory check!
            risk_res = prioritize_verification_checks(
                ver_out["payload"],
                risk_signals={
                    "CHK-cli-persist": {"risk_score": 100, "estimated_cost_seconds": 5, "reason": "mandatory persistence check"},
                    "CHK-cli-extra-opt": {"risk_score": 20, "estimated_cost_seconds": 30, "reason": "low risk optional"},
                },
                budget_seconds=10,
                mandatory_skip_requests=["CHK-cli-persist"],
            )
            self.assertIn("CHK-cli-persist", risk_res["selected_mandatory_check_ids"])
            self.assertIn("CHK-cli-extra-opt", [d["check_id"] for d in risk_res["deprioritized_optional"]])
            self.assertIn("CHK-cli-persist", risk_res["ignored_mandatory_waive_attempts"])

            # Applicable nontrivial IntegrationPlan (pre_merge + landed scenarios).
            integ_plan = {
                "schema": INTEGRATION_PLAN_SCHEMA,
                "story_id": story["story_id"],
                "applicability": "applicable",
                "not_applicable_reason": None,
                "parent_artifact_digest": ver_out["artifact_digest"],
                "stage_scope": "both",
                "components": ["ledger-cli", "filesystem_datastore"],
                "setup_steps": ["install wheel into isolated offline venv"],
                "scenarios": [
                    {
                        "scenario_id": "SC-persist-pre",
                        "criterion_ids": ["C-persist", "C-preserve"],
                        "profile": "installed-package/1",
                        "stage": "pre_merge",
                        "steps": [
                            {"step_id": "S1", "action": "write_note", "target": "ledger-cli", "criterion_ids": ["C-persist"], "expected_effect": "entry survived"},
                            {"step_id": "S2", "action": "restart_service", "target": "ledger-cli", "criterion_ids": ["C-persist"], "expected_effect": "fresh process"},
                            {"step_id": "S3", "action": "assert_persisted", "target": "filesystem_datastore", "criterion_ids": ["C-persist", "C-preserve"], "expected_effect": "entry survived"},
                        ],
                        "boundary_assertions": ["persisted entry survives fresh subprocess restart"],
                        "failure_restart_control": {
                            "control_type": "restart_persistence",
                            "description": "add in proc 1, show in fresh proc 2",
                            "fails_when": "faulty_zero_exit loses entry with exit 0",
                        },
                        "preserves_unrelated_data": True,
                        "evidence_types": ["cli_json_stdout"],
                    },
                    {
                        "scenario_id": "SC-persist-landed",
                        "criterion_ids": ["C-persist"],
                        "profile": "installed-package/1",
                        "stage": "landed",
                        "steps": [
                            {"step_id": "L1", "action": "write_note", "target": "ledger-cli", "criterion_ids": ["C-persist"], "expected_effect": "landed entry survived"},
                            {"step_id": "L2", "action": "restart_service", "target": "ledger-cli", "criterion_ids": ["C-persist"], "expected_effect": "fresh process"},
                            {"step_id": "L3", "action": "assert_persisted", "target": "filesystem_datastore", "criterion_ids": ["C-persist"], "expected_effect": "landed entry survived"},
                        ],
                        "boundary_assertions": ["landed wheel preserves persisted entry across restart"],
                        "failure_restart_control": {
                            "control_type": "restart_persistence",
                            "description": "landed wheel persistence check",
                            "fails_when": "landed artifact loses entry with exit 0",
                        },
                        "preserves_unrelated_data": True,
                        "evidence_types": ["cli_json_stdout"],
                    },
                ],
                "cleanup_steps": ["remove temp venv and datastore"],
            }
            integ_out = run_integration_stage(
                request_id="e2e-int-1", operation_id="op-e2e", attempt_id="att-int-1",
                subject=subj, verification_output=ver_out,
                interface_contracts=story["interface_contracts"],
                qualified_environments=["installed-package/1"],
                route=_route("integration", model="qwen2.5-coder:14b", evaluator_id=eval_id, require_eval=True),
                transport_fn=lambda r, m: (json.dumps(integ_plan), "qwen2.5-coder:14b", {"input_tokens": 10, "output_tokens": 10, "total_tokens": 20, "cost_usd": None, "known": True}),
                mode="mock",
            )
            self.assertEqual(integ_out["status"], "completed")

            # Optional formal plan draft -> independent freeze -> pinned checker.
            formal_draft = {
                "schema": FORMAL_PLAN_SCHEMA,
                "plan_id": "FP-ledger-conservation",
                "criterion_id": "C-conservation",
                "requested": True,
                "required": True,
                "representation": "abstract_model",
                "correspondence_verified": False,
                "variables": {"a": {"min": 0, "max": 8}, "b": {"min": 0, "max": 8}, "amt": {"min": 0, "max": 4}},
                "assumptions": ["amt >= 0", "amt <= a"],
                "transition": {"a": "a - amt", "b": "b + amt", "amt": "amt"},
                "claim": "a_next + b_next == a + b",
                "independent_review": {
                    "reviewed": False,
                    "translation_checked": False,
                    "non_vacuity_checked": False,
                    "reviewer": "pending-human-review",
                },
            }
            formal_out = run_formal_stage(
                request_id="e2e-for-1", operation_id="op-e2e", attempt_id="att-for-1",
                subject=subj, verification_output=ver_out,
                formalizable_criterion_ids=["C-conservation"],
                property_specs={"invariant": "a_next + b_next == a + b"},
                route=_route("formal", evaluator_id=eval_id, require_eval=True),
                required=True,
                transport_fn=lambda r, m: (json.dumps(formal_draft), "gemma4:latest", {"input_tokens": 5, "output_tokens": 5, "total_tokens": 10, "cost_usd": None, "known": True}),
                mode="mock",
            )
            self.assertEqual(formal_out["status"], "completed")
            frozen_formal = freeze_formal_plan(formal_out["payload"], reviewer="qa-lead")

            # Compile & freeze oracle BEFORE building/exposing candidate wheels!
            compiled = compile_plans_to_native(
                subject=subj,
                acceptance_output=acc_out,
                verification_output=ver_out,
                integration_output=integ_out,
                formal_plans=[frozen_formal],
                catalog=catalog,
                check_overrides={
                    "CHK-cli-persist": {
                        "actions": [
                            {"action": "cli_boot", "op": "version"},
                            {"action": "cli_add", "op": "add", "text": "entry survived"},
                            {"action": "cli_show", "op": "show", "note_id": "$last_id"},
                        ],
                        "expected": {"id": "$last_id", "text": "entry survived"},
                    },
                    "CHK-cli-extra-opt": {
                        "actions": [
                            {"action": "cli_add", "op": "add", "text": "optional check"},
                            {"action": "cli_show", "op": "show", "note_id": "$last_id"},
                        ],
                        "expected": {"id": "$last_id", "text": "optional check"},
                    },
                    "INT-SC-persist-pre": {
                        "expected": {"id": "$last_id", "text": "entry survived"},
                    },
                    "INT-SC-persist-landed": {
                        "expected": {"id": "$last_id", "text": "landed entry survived"},
                    },
                },
            )
            preview = oracle_preview(compiled["inventory"], compiled["draft"], policy=policy, catalog=catalog)
            self.assertTrue(preview["valid_for_freeze"], preview["refusals"])
            approval = {
                "schema": "sensei.qa.oracle-approval/1.0",
                "approval_ref": "APP-ledger-cli-v2-e2e",
                "approver": "qa-lead",
                "decision": "approved",
                "design_sha256": preview["design_sha256"],
            }
            oracle_bytes, ack = oracle_freeze(
                compiled["inventory"], compiled["draft"], approval, policy=policy, catalog=catalog
            )
            oracle_sha = ack["oracle_sha256"]

            def proof_for(bound_plan):
                result = verify_formal_plan(frozen_formal, subject_digest=bound_plan["subject_digest"],
                                            oracle_sha256=oracle_sha)
                self.assertEqual(result["status"], "proved_under_assumptions")
                return result

            # 2. Build real installable wheels and run REAL installed-package/1 native flows.
            with tempfile.TemporaryDirectory() as tmp:
                tpath = Path(tmp)
                bad_whl, bad_lock = builder.build_ledger_wheel(tpath / "bad_dist", variant="faulty_zero_exit")
                good_whl, good_lock = builder.build_ledger_wheel(tpath / "good_dist", variant="good")

                # Faulty baseline (exits 0 yet loses entry across fresh subprocess!)
                bad_subj, bad_art, _ = _build_wheel_subject(bad_whl, label="faulty_zero_exit", op_id="op-bad")
                bad_rt = {
                    "wheel_path": str(bad_whl),
                    "lock_path": str(bad_lock),
                    "dist_name": "ledger-cli",
                    "version": "1.0.0",
                    "module_name": "ledger_cli",
                    "entry_point": "ledger-cli",
                    **bad_art,
                }
                bad_plan_bytes, bad_plan, bad_plan_sha = bind_plan(
                    oracle_bytes, oracle_sha, "OBL-ledger-cli-v2-pre_merge",
                    "story", "pre_merge", "run-bad-pre", bad_subj, "installed-package/1",
                    runtime_profile=bad_rt, task_id="e2e", suite="ledger-cli-v2",
                )
                good_subj, good_art, _ = _build_wheel_subject(good_whl, label="good", op_id="op-good")
                good_rt = {
                    "wheel_path": str(good_whl),
                    "lock_path": str(good_lock),
                    "dist_name": "ledger-cli",
                    "version": "1.0.0",
                    "module_name": "ledger_cli",
                    "entry_point": "ledger-cli",
                    **good_art,
                }
                good_plan_bytes, good_plan, good_plan_sha = bind_plan(
                    oracle_bytes, oracle_sha, "OBL-ledger-cli-v2-pre_merge",
                    "story", "pre_merge", "run-good-pre", good_subj, "installed-package/1",
                    runtime_profile=good_rt, task_id="e2e", suite="ledger-cli-v2",
                )

                # Carry this exact proof through the negative and positive gates.
                good_proof = proof_for(good_plan)
                bad_plan_p = tpath / "bad_plan.json"
                bad_plan_p.write_bytes(bad_plan_bytes)
                bad_bundle = tpath / "bad_bundle"
                evidence.run_v2_plan(str(bad_plan_p), bad_plan_sha, str(bad_bundle))
                bad_exp_p = tpath / "bad_export.json"
                bad_rep_p = tpath / "bad_report.json"
                evidence.export_v2(str(bad_bundle), str(bad_exp_p), report_out=str(bad_rep_p))
                bad_exp_bytes = bad_exp_p.read_bytes()
                bad_exp_obj = json.loads(bad_exp_bytes)
                bad_rep_obj = json.loads(bad_rep_p.read_bytes())
                self.assertEqual(bad_exp_obj["verdict"], "failed")
                # Use the live qualification control without launching any planner.
                from qualify_live_pipeline import _cross_subject_gate

                self.assertNotEqual(good_proof["subject_digest"], bad_exp_obj["subject_digest"])
                self.assertEqual(good_proof["oracle_sha256"], bad_exp_obj["oracle_sha256"])
                swapped = _cross_subject_gate(bad_exp_obj, [good_proof], oracle_bytes)
                self.assertEqual(swapped["exit_code"], 2)
                self.assertCountEqual(swapped["reasons"], [
                    "formal_subject_mismatch:FP-ledger-conservation", "required_check_failed",
                ])
                self.assertEqual(bad_exp_p.read_bytes(), bad_exp_bytes)
                self.assertIsNone(_cross_subject_gate(bad_exp_obj, [], oracle_bytes))

                # Only the baseline's own proof can isolate its runtime failure.
                bad_gate = evidence.gate_v2(
                    bad_exp_obj,
                    require_lineage=False,
                    allow_unverified_lineage=True,
                    formal_results=[proof_for(bad_plan)],
                    oracle_bytes=oracle_bytes,
                )
                self.assertEqual(bad_gate["exit_code"], 1, bad_gate)
                self.assertEqual(bad_gate["reasons"], ["required_check_failed"])

                # Advisory Failure Analyst (#61) sees ONLY verified failed criteria & refs;
                # cannot mutate native export bytes or gate verdict!
                fa_payload = {
                    "schema": FAILURE_EXPLANATION_SCHEMA,
                    "native_verdict": "failed",
                    "advisory_only": True,
                    "verdict_mutated": False,
                    "category": "product_mismatch",
                    "observed_failure": "show returned empty text after subprocess exit",
                    "evidence_refs": [f"check:{bad_rep_obj['checks'][0]['id']}"],
                    "hypotheses": [{"label": "volatile_memory", "explanation": "faulty wheel lacks durable storage"}],
                    "uncertainty": "low within fixture scope",
                    "next_action": "persist ledger entries atomically to disk",
                    "owner": "code-owner",
                }
                fa_out = run_failure_analyst(
                    request_id="e2e-fa-1", operation_id="op-bad", attempt_id="att-fa-1",
                    subject=subj, export_obj=bad_rep_obj,
                    route=_route("failure-analysis", evaluator_id=eval_id, require_eval=True),
                    transport_fn=lambda r, m: (json.dumps(fa_payload), "gemma4:latest", {"input_tokens": 5, "output_tokens": 5, "total_tokens": 10, "cost_usd": None, "known": True}),
                    mode="mock",
                )
                self.assertEqual(fa_out["status"], "completed")
                self.assertFalse(fa_out["verdict_mutated"])
                self.assertEqual(bad_exp_p.read_bytes(), bad_exp_bytes)

                # Good candidate (`pre_merge`) AND `landed` obligation.
                good_plan_p = tpath / "good_plan.json"
                good_plan_p.write_bytes(good_plan_bytes)
                good_bundle = tpath / "good_bundle"
                evidence.run_v2_plan(str(good_plan_p), good_plan_sha, str(good_bundle))
                good_exp_p = tpath / "good_export.json"
                good_rep_p = tpath / "good_report.json"
                evidence.export_v2(str(good_bundle), str(good_exp_p), report_out=str(good_rep_p))
                good_exp_sha = sha256_bytes(good_exp_p.read_bytes())

                # Landed obligation bound to good wheel.
                landed_subj, _, _ = _build_wheel_subject(good_whl, label="good-landed", op_id="op-landed")
                landed_plan_bytes, _, landed_plan_sha = bind_plan(
                    oracle_bytes, oracle_sha, "OBL-ledger-cli-v2-landed",
                    "story", "landed", "run-good-landed", landed_subj, "installed-package/1",
                    runtime_profile=good_rt, task_id="e2e", suite="ledger-cli-v2",
                )
                landed_plan_p = tpath / "landed_plan.json"
                landed_plan_p.write_bytes(landed_plan_bytes)
                landed_bundle = tpath / "landed_bundle"
                evidence.run_v2_plan(str(landed_plan_p), landed_plan_sha, str(landed_bundle))
                landed_exp_p = tpath / "landed_export.json"
                landed_rep_p = tpath / "landed_report.json"
                evidence.export_v2(str(landed_bundle), str(landed_exp_p), report_out=str(landed_rep_p))
                landed_obj = json.loads(landed_exp_p.read_bytes())
                self.assertEqual(landed_obj["verdict"], "passed")
                self.assertEqual(landed_obj["cleanup_status"], "clean")

                # Independent relocated export verification.
                reloc = tpath / "relocated"
                shutil.copytree(good_bundle, reloc / "bundle")
                shutil.copy2(good_exp_p, reloc / "export.json")
                shutil.copy2(good_rep_p, reloc / "report.json")
                raw_reloc, obj_reloc, rep_reloc = evidence.verify_export_v2(
                    str(reloc / "export.json"), good_exp_sha, str(reloc / "bundle"), report_path=str(reloc / "report.json")
                )
                self.assertEqual(rep_reloc["verdict"], "passed")
                good_export = json.loads(raw_reloc)
                self.assertEqual(good_proof["subject_digest"], good_export["subject_digest"])
                self.assertEqual(
                    evidence.gate_v2(
                        good_export,
                        require_lineage=False,
                        allow_unverified_lineage=True,
                        formal_results=[good_proof],
                        oracle_bytes=oracle_bytes,
                    )["exit_code"],
                    0,
                )

                # Negative controls: wrong pinned export SHA, stale oracle pin, altered evidence log, skipped mandatory check.
                with self.assertRaises(QAError) as ctx_oracle:
                    evidence.verify_export_v2(
                        str(reloc / "export.json"),
                        good_exp_sha,
                        str(reloc / "bundle"),
                        expected_pins={"oracle_sha256": "e" * 64},
                    )
                self.assertEqual(ctx_oracle.exception.code, "pin_mismatch")
                with self.assertRaises(QAError):
                    evidence.verify_export_v2(str(reloc / "export.json"), "0" * 64, str(reloc / "bundle"))

                tampered = tpath / "tampered"
                shutil.copytree(reloc / "bundle", tampered)
                log_file = next((tampered / "evidence").glob("*.log"))
                log_file.write_bytes(b"TAMPERED")
                with self.assertRaises(QAError):
                    evidence.verify_export_v2(str(reloc / "export.json"), good_exp_sha, str(tampered))

                # Changed subject/artifact digest rejected by verify_export_v2.
                with self.assertRaises(QAError) as ctx_subj:
                    evidence.verify_export_v2(
                        str(reloc / "export.json"),
                        good_exp_sha,
                        str(reloc / "bundle"),
                        expected_pins={"expected_artifact_sha256": "f" * 64},
                    )
                self.assertEqual(ctx_subj.exception.code, "pin_mismatch")

                # Skipped mandatory check held (exit 2).
                skipped_obj = json.loads(raw_reloc)
                skipped_obj["verdict"] = "incomplete"
                self.assertEqual(
                    evidence.gate_v2(skipped_obj, require_lineage=False, allow_unverified_lineage=True)["exit_code"],
                    2,
                )

                # Offline zero-call replay for all completed model stages.
                for name, art in (("acc", acc_out), ("ver", ver_out), ("int", integ_out), ("for", formal_out)):
                    p = tpath / f"{name}.json"
                    p.write_bytes(canon(art))
                    rep = replay_stage_artifact(str(p), expected_stage=art["stage"])
                    self.assertEqual(rep["model_calls_dispatched"], 0)

                # Daybreak unavailable fails closed (never falls back to unsanitized send).
                with self.assertRaises(QAError) as ctx_unavail:
                    run_acceptance_stage(
                        request_id="e2e-fail-closed", operation_id="op-e2e", attempt_id="att-fc",
                        subject=subj, story_input=story,
                        route=_route("acceptance", evaluator_id="missing-daybreak", require_eval=True),
                        transport_fn=acc_transport, mode="mock",
                    )
                self.assertEqual(ctx_unavail.exception.code, "outbound_evaluator_unavailable")
        finally:
            unregister_outbound_evaluator(eval_id)


if __name__ == "__main__":
    unittest.main()
