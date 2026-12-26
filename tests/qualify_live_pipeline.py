"""Real installed-wheel live qualification runner for QA-Sensei target architecture (#58, #76, #77, #78).

Must be executed ONLY with an installed `qa-sensei` wheel in a fresh venv
outside the checkout where `manager-sensei` is absent. Never falls back to mocks.
Exercises ALL 5 live model stages (Acceptance, Verification, applicable Integration,
optional Formal, advisory Failure Analyst) using default + per-stage override routes
and runs REAL `installed-package/1` native `bind -> run -> report -> export ->
verify-export -> gate` on `faulty_zero_exit` baseline, `good` candidate, and `good`
landed wheels — zero direct Python shortcuts and zero `fixture-double/1`.
"""
from __future__ import annotations

__test__ = False

import argparse
from collections import Counter
from copy import deepcopy
from importlib import metadata, util
import importlib.util
import json
from pathlib import Path
import re
import shutil
import sys
import tempfile

from qasensei_v2.profiles.installed_package import _runner_sha256

from qasensei_v2 import evidence
from qasensei_v2.common import QAError, canon, normalized_sha, sha256_bytes
from qasensei_v2.oracle import bind_plan, oracle_freeze, oracle_preview
from qasensei_v2.planner import (
    freeze_formal_plan,
    load_planner_config,
    register_outbound_evaluator,
    replay_stage_artifact,
    resolve_stage_route,
    run_formal_stage,
    unregister_outbound_evaluator,
    verify_formal_plan,
)
from qasensei_v2.planner.acceptance import run_acceptance_stage
from qasensei_v2.planner.compiler import compile_plans_to_native
from qasensei_v2.planner.failure_analyst import run_failure_analyst
from qasensei_v2.planner.integration import run_integration_stage
from qasensei_v2.planner.risk_selection import prioritize_verification_checks
from qasensei_v2.planner.verification import run_verification_stage


def _assert_standalone() -> None:
    if (
        shutil.which("manager-sensei")
        or util.find_spec("manager_sensei") is not None
        or any(metadata.distributions(name="manager-sensei"))
    ):
        raise SystemExit("Live qualification requires standalone environment without manager-sensei")


def _load_builder(fixtures_root: Path):
    builder_path = fixtures_root / "ledger-cli-v2" / "builder.py"
    spec = importlib.util.spec_from_file_location("ledger_cli_v2_builder", builder_path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _wheel_subject(wheel_path: Path, *, label: str, op_id: str) -> tuple[dict, dict, str]:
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


def _cross_subject_gate(faulty_export, candidate_proofs, oracle_bytes):
    """Keep the oracle fixed and change only which subject supplied the proof."""
    if not candidate_proofs:
        return None  # No formal stage, so no cross-subject result to claim.
    swapped = evidence.gate_v2(
        faulty_export, require_lineage=False, allow_unverified_lineage=True,
        formal_results=candidate_proofs, oracle_bytes=oracle_bytes,
    )
    expected = {f"formal_subject_mismatch:{proof['plan_id']}" for proof in candidate_proofs}
    expected.add("required_check_failed")
    if swapped["exit_code"] != 2 or set(swapped["reasons"]) != expected:
        raise AssertionError(f"unexpected cross-subject gate result: {swapped['reasons']}")
    return {"exit_code": swapped["exit_code"], "reasons": swapped["reasons"]}


def _stage_summary(out: dict, replay_calls: int) -> dict:
    return {
        "status": out["status"],
        "artifact_digest": out.get("artifact_digest"),
        "input_digest": out.get("input_digest"),
        "output_digest": out.get("output_digest"),
        "route": out.get("route"),
        "sanitization": out.get("sanitization"),
        "replay_dispatched_calls": replay_calls,
    }


def run_live_qualification(config_path: str, fixtures_root: Path, out_path: str) -> dict:
    _assert_standalone()
    story_path = fixtures_root / "ledger-cli-v2" / "requirement.json"
    story = json.loads(story_path.read_bytes())
    builder = _load_builder(fixtures_root)
    config = load_planner_config(config_path)

    catalog = {
        "schema": "sensei.qa.profile-catalog/1.0",
        "profiles": {
            "installed-package/1": {
                "profile_digest": _runner_sha256(),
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

    subject = {
        "repo": "malsabbagh/ledger-cli-v2",
        "base": "1" * 40,
        "head": None,
        "source_id": story["story_id"],
        "content_sha256": sha256_bytes(story_path.read_bytes()),
    }

    acc_route = resolve_stage_route(config, "acceptance", require_credentials=False)
    ver_route = resolve_stage_route(config, "verification", require_credentials=False)
    int_route = resolve_stage_route(config, "integration", require_credentials=False)
    for_route = resolve_stage_route(config, "formal", require_credentials=False)
    fa_route = resolve_stage_route(config, "failure-analysis", require_credentials=False)

    # 1. Live Acceptance Analyst (default route)
    acc_out = run_acceptance_stage(
        request_id="live-req-acc-77", operation_id="live-op-77", attempt_id="live-att-acc-1",
        subject=subject, story_input=story, route=acc_route, mode="live",
    )
    if acc_out["status"] != "completed":
        raise SystemExit(f"Acceptance stage did not complete: {acc_out['status']} {acc_out['hold_reasons']}")

    # 2. Live Verification Designer (stage override route)
    ver_out = run_verification_stage(
        request_id="live-req-ver-77", operation_id="live-op-77", attempt_id="live-att-ver-1",
        subject=subject, acceptance_output=acc_out,
        qualified_profiles=["installed-package/1"],
        policy_constraints=[
            "Story crosses CLI and persistent filesystem datastore boundary: include 'persist_across_subprocess_restart' in boundary_obligations."
        ],
        require_boundary_obligations=True,
        route=ver_route, mode="live",
    )
    if ver_out["status"] != "completed":
        raise SystemExit(f"Verification stage did not complete: {ver_out['status']} {ver_out['hold_reasons']}")

    # Ensure boundary obligation is present so Integration stage runs a live nontrivial call.
    # (If the model omitted boundary_obligations on a boundary-crossing story, fail loudly.)
    if not ver_out["payload"].get("boundary_obligations"):
        raise SystemExit("Verification stage omitted boundary_obligations for boundary-crossing ledger-cli-v2")

    # #60 Risk-based selection check (mandatory checks cannot be waived; optional ranked by risk/budget).
    mandatory_cids = [c["check_id"] for c in ver_out["payload"]["checks"] if c["proof_tier"] == "required"]
    first_req = mandatory_cids[0]
    ver_with_opt = deepcopy(ver_out["payload"])
    base_chk = deepcopy(ver_with_opt["checks"][0])
    opt_high = {**deepcopy(base_chk), "check_id": "OPT-high-risk", "proof_tier": "optional"}
    opt_low = {**deepcopy(base_chk), "check_id": "OPT-low-risk", "proof_tier": "optional"}
    ver_with_opt["checks"].extend([opt_high, opt_low])
    opt_signals = {
        cid: {"risk_score": 100, "estimated_cost_seconds": 10, "reason": "mandatory"}
        for cid in mandatory_cids
    }
    opt_signals["OPT-high-risk"] = {"risk_score": 90, "estimated_cost_seconds": 10, "reason": "changed persistence module"}
    opt_signals["OPT-low-risk"] = {"risk_score": 15, "estimated_cost_seconds": 30, "reason": "unrelated formatting"}
    risk_res = prioritize_verification_checks(
        ver_with_opt,
        risk_signals=opt_signals,
        budget_seconds=10 * len(mandatory_cids) + 15,
        mandatory_skip_requests=[first_req],
    )
    assert first_req in risk_res["selected_mandatory_check_ids"]
    assert first_req in risk_res["ignored_mandatory_waive_attempts"]
    assert "OPT-high-risk" in risk_res["selected_optional_check_ids"]
    assert any(d["check_id"] == "OPT-low-risk" for d in risk_res["deprioritized_optional"])

    # 3. Live Integration Designer (applicable nontrivial boundary-crossing plan with pre_merge + landed)
    int_out = run_integration_stage(
        request_id="live-req-int-77", operation_id="live-op-77", attempt_id="live-att-int-1",
        subject=subject, verification_output=ver_out,
        interface_contracts=story["interface_contracts"],
        qualified_environments=["installed-package/1"],
        route=int_route, require_landed_scenario=True, mode="live",
    )
    if int_out["status"] != "completed":
        raise SystemExit(f"Integration stage did not complete: {int_out['status']} {int_out['hold_reasons']}")

    # 4. Live optional Formal Designer + independent freeze + pinned checker
    first_crit = ver_out["payload"]["checks"][0]["criterion_ids"][0]
    for_out = run_formal_stage(
        request_id="live-req-for-77", operation_id="live-op-77", attempt_id="live-att-for-1",
        subject=subject, verification_output=ver_out,
        formalizable_criterion_ids=[first_crit],
        property_specs={
            "plan_id": "FP-ledger-cli-conservation",
            "criterion_id": first_crit,
            "variables": {"a": {"min": 0, "max": 8}, "b": {"min": 0, "max": 8}, "amt": {"min": 0, "max": 4}},
            "assumptions": ["amt >= 0", "amt <= a"],
            "transition": {"a": "a - amt", "b": "b + amt", "amt": "amt"},
            "claim": "a_next + b_next == a + b",
            "required": True,
        },
        route=for_route, required=True, mode="live",
    )
    formal_plans = []
    if for_out["status"] == "completed":
        frozen_fp = freeze_formal_plan(for_out["payload"], reviewer="qa-lead")
        formal_plans.append(frozen_fp)
    else:
        print(f"NOTE: formal stage status={for_out['status']} hold_reasons={for_out.get('hold_reasons')}", file=sys.stderr)

    # Build deterministic check_overrides matching ledger-cli-v2's CLI contract for installed-package/1
    overrides: dict[str, dict] = {}
    for chk in ver_out["payload"]["checks"]:
        cid = chk["check_id"]
        overrides[cid] = {
            "actions": [
                {"action": "cli_boot", "op": "version"},
                {"action": "cli_add", "op": "add", "text": "entry survived"},
                {"action": "cli_show", "op": "show", "note_id": "$last_id"},
            ],
            "expected": {"id": "$last_id", "text": "entry survived"},
        }

    # 5. Compile & freeze oracle BEFORE exposing candidates!
    compiled = compile_plans_to_native(
        subject=subject,
        acceptance_output=acc_out,
        verification_output=ver_out,
        integration_output=int_out,
        formal_plans=formal_plans or None,
        catalog=catalog,
        check_overrides=overrides,
        owner="qa-lead",
        scope="story",
        stage="pre_merge",
    )
    preview = oracle_preview(compiled["inventory"], compiled["draft"], policy=policy, catalog=catalog)
    if not preview["valid_for_freeze"]:
        raise SystemExit(f"Compiled oracle invalid for freeze: {preview['refusals']}")
    approval = {
        "schema": "sensei.qa.oracle-approval/1.0",
        "approval_ref": "APP-live-qual-77",
        "approver": "qa-lead",
        "decision": "approved",
        "design_sha256": preview["design_sha256"],
    }
    oracle_bytes, ack = oracle_freeze(compiled["inventory"], compiled["draft"], approval, policy=policy, catalog=catalog)
    oracle_sha = ack["oracle_sha256"]

    def proofs_for(bound_plan):
        return [verify_formal_plan(plan, subject_digest=bound_plan["subject_digest"], oracle_sha256=oracle_sha)
                for plan in formal_plans] or None

    # 6. Execute REAL installed-package/1 native flows (faulty baseline, good candidate, landed)
    with tempfile.TemporaryDirectory() as tmp:
        tpath = Path(tmp)
        bad_whl, bad_lock = builder.build_ledger_wheel(tpath / "bad_dist", variant="faulty_zero_exit")
        good_whl, good_lock = builder.build_ledger_wheel(tpath / "good_dist", variant="good")

        bad_subj, bad_art, bad_wsha = _wheel_subject(bad_whl, label="faulty_zero_exit", op_id="live-bad")
        bad_rt = {"wheel_path": str(bad_whl), "lock_path": str(bad_lock), "dist_name": "ledger-cli", "version": "1.0.0", "module_name": "ledger_cli", "entry_point": "ledger-cli", **bad_art}
        bad_pb, bad_plan, bad_psha = bind_plan(
            oracle_bytes, oracle_sha, "OBL-ledger-cli-v2-pre_merge", "story", "pre_merge",
            "live-run-bad", bad_subj, "installed-package/1", runtime_profile=bad_rt,
            task_id="live-77", suite="ledger-cli-v2",
        )
        good_subj, good_art, good_wsha = _wheel_subject(good_whl, label="good", op_id="live-good")
        good_rt = {"wheel_path": str(good_whl), "lock_path": str(good_lock), "dist_name": "ledger-cli", "version": "1.0.0", "module_name": "ledger_cli", "entry_point": "ledger-cli", **good_art}
        good_pb, good_plan, good_psha = bind_plan(
            oracle_bytes, oracle_sha, "OBL-ledger-cli-v2-pre_merge", "story", "pre_merge",
            "live-run-good", good_subj, "installed-package/1", runtime_profile=good_rt,
            task_id="live-77", suite="ledger-cli-v2",
        )

        # Generate the candidate proofs once, before observing either outcome.
        formal_results = proofs_for(good_plan) or []
        (tpath / "bad_plan.json").write_bytes(bad_pb)
        evidence.run_v2_plan(str(tpath / "bad_plan.json"), bad_psha, str(tpath / "bad_bundle"))
        evidence.export_v2(str(tpath / "bad_bundle"), str(tpath / "bad_export.json"), report_out=str(tpath / "bad_report.json"))
        bad_exp_bytes = (tpath / "bad_export.json").read_bytes()
        bad_exp_obj = json.loads(bad_exp_bytes)
        bad_rep_obj = json.loads((tpath / "bad_report.json").read_bytes())
        # First require the foreign proof to hold this failed observation.
        cross_subject_gate = _cross_subject_gate(bad_exp_obj, formal_results, oracle_bytes)
        # Then isolate the runtime failure with the baseline's own proof.
        bad_gate = evidence.gate_v2(
            bad_exp_obj, require_lineage=False, allow_unverified_lineage=True,
            formal_results=proofs_for(bad_plan), oracle_bytes=oracle_bytes,
        )
        if bad_gate["exit_code"] != 1 or bad_gate["reasons"] != ["required_check_failed"]:
            raise AssertionError(f"unexpected baseline gate result: {bad_gate['reasons']}")

        # 7. Live advisory Failure Analyst on verified faulty baseline report
        fa_out = run_failure_analyst(
            request_id="live-req-fa-77", operation_id="live-bad", attempt_id="live-att-fa-1",
            subject=subject, export_obj=bad_rep_obj, route=fa_route, mode="live",
        )
        if fa_out["status"] != "completed":
            print(f"NOTE: failure_analysis status={fa_out['status']} hold_reasons={fa_out.get('hold_reasons')}", file=sys.stderr)
        fa_export_unchanged = (tpath / "bad_export.json").read_bytes() == bad_exp_bytes

        (tpath / "good_plan.json").write_bytes(good_pb)
        evidence.run_v2_plan(str(tpath / "good_plan.json"), good_psha, str(tpath / "good_bundle"))
        evidence.export_v2(str(tpath / "good_bundle"), str(tpath / "good_export.json"), report_out=str(tpath / "good_report.json"))
        good_exp_sha = sha256_bytes((tpath / "good_export.json").read_bytes())

        # Relocated verify_export_v2 + negative integrity controls
        reloc = tpath / "reloc"
        shutil.copytree(tpath / "good_bundle", reloc / "bundle")
        shutil.copy2(tpath / "good_export.json", reloc / "export.json")
        shutil.copy2(tpath / "good_report.json", reloc / "report.json")
        raw_reloc, _, rep_reloc = evidence.verify_export_v2(
            str(reloc / "export.json"), good_exp_sha, str(reloc / "bundle"), report_path=str(reloc / "report.json")
        )
        good_exp_obj = json.loads(raw_reloc)
        if good_exp_obj["subject_digest"] != good_plan["subject_digest"]:
            raise AssertionError("candidate observation differs from the bound plan")
        good_gate = evidence.gate_v2(
            good_exp_obj, require_lineage=False, allow_unverified_lineage=True,
            formal_results=formal_results or None, oracle_bytes=oracle_bytes,
        )

        wrong_sha_refused = False
        try:
            evidence.verify_export_v2(str(reloc / "export.json"), "0" * 64, str(reloc / "bundle"))
        except QAError:
            wrong_sha_refused = True

        # Tampered evidence log refused
        tampered_dir = tpath / "tampered_bundle"
        shutil.copytree(reloc / "bundle", tampered_dir)
        next((tampered_dir / "evidence").glob("*.log")).write_bytes(b"TAMPERED")
        tampered_evidence_refused = False
        try:
            evidence.verify_export_v2(str(reloc / "export.json"), good_exp_sha, str(tampered_dir))
        except QAError:
            tampered_evidence_refused = True

        # Changed subject / artifact pin refused
        changed_subject_refused = False
        try:
            evidence.verify_export_v2(
                str(reloc / "export.json"),
                good_exp_sha,
                str(reloc / "bundle"),
                expected_pins={"expected_artifact_sha256": "f" * 64},
            )
        except QAError as exc:
            changed_subject_refused = exc.code == "pin_mismatch"

        # Skipped mandatory check held (exit 2)
        skipped_obj = json.loads(raw_reloc)
        skipped_obj["verdict"] = "incomplete"
        skipped_mandatory_held = (
            evidence.gate_v2(skipped_obj, require_lineage=False, allow_unverified_lineage=True)["exit_code"] == 2
        )

        # #62 Stale oracle pin refused
        stale_oracle_refused = False
        try:
            evidence.verify_export_v2(
                str(reloc / "export.json"),
                good_exp_sha,
                str(reloc / "bundle"),
                expected_pins={"oracle_sha256": "e" * 64},
            )
        except QAError as exc:
            stale_oracle_refused = exc.code == "pin_mismatch"
        assert stale_oracle_refused, "stale oracle_sha256 pin must be refused with pin_mismatch"

        # #59 Formal gate negative controls (proved never upgrades failed QA; counterexample fails; bounded-only holds)
        base_fr = formal_results[0] if formal_results else {
            "schema": "sensei.qa.formal-result/1.0",
            "plan_id": "FP-ledger-cli-conservation",
            "criterion_id": first_crit,
            "required": True,
            "status": "proved_under_assumptions",
        }
        ce_gate = evidence.gate_v2(
            good_exp_obj, require_lineage=False, allow_unverified_lineage=True,
            formal_results=[{**base_fr, "status": "counterexample", "required": True}],
            oracle_bytes=oracle_bytes,
        )
        bounded_gate = evidence.gate_v2(
            good_exp_obj, require_lineage=False, allow_unverified_lineage=True,
            formal_results=[{**base_fr, "status": "no_counterexample_within_bounds", "required": True}],
            oracle_bytes=oracle_bytes,
        )
        formal_controls = {
            "proved_does_not_upgrade_failed_qa": bad_gate["exit_code"] == 1,
            "counterexample_fails_good_qa": ce_gate["exit_code"] == 1,
            "bounded_only_required_holds_good_qa": bounded_gate["exit_code"] == 2,
        }
        assert all(formal_controls.values()), f"formal_controls failed: {formal_controls}"

        # Mutate one boundary assertion in a copy of int_out and verify design_sha256 invalidates
        from qasensei_v2.planner.envelope import build_stage_output

        from qasensei_v2.planner.compiler import _sanitize_id
        from qasensei_v2.planner.integration import assertions_by_step

        mut_int_payload = deepcopy(int_out["payload"])
        scenario = mut_int_payload["scenarios"][0]
        scenario_id = _sanitize_id(scenario["scenario_id"], "SC")
        step_id = next(iter(assertions_by_step(scenario)))

        def frozen_assertion(design):
            check, = [c for c in design["draft"]["checks"]
                      if c["setup"].get("integration_scenario_id") == scenario_id]
            return check["setup"]["assertions_by_step"][step_id]

        original = scenario["boundary_assertions"][0]
        assert frozen_assertion(compiled) == original
        changed = "MUTATED_ASSERTION: " + original
        scenario["boundary_assertions"][0] = changed
        mut_int_out = build_stage_output(
            stage="integration",
            request_id="live-req-int-mut",
            operation_id="live-op-77",
            attempt_id="live-att-int-mut",
            subject=subject,
            projected_input={"story_id": story["story_id"]},
            sanitized_input_digest=normalized_sha(mut_int_payload),
            prompt_version=int_out["prompt_version"],
            route=int_out["route"],
            status="completed",
            payload_schema=mut_int_payload["schema"],
            payload=mut_int_payload,
            parent_artifact_digest=ver_out["artifact_digest"],
        )
        try:
            mut_compiled = compile_plans_to_native(
                subject=subject,
                acceptance_output=acc_out,
                verification_output=ver_out,
                integration_output=mut_int_out,
                formal_plans=formal_plans or None,
                catalog=catalog,
                check_overrides=overrides,
                owner="qa-lead",
                scope="story",
                stage="pre_merge",
            )
        except QAError as exc:
            selected = ver_out["payload"]["boundary_obligations"]
            if (exc.code != "unresolved_integration_obligations" or len(selected) < 2
                    or original not in selected or changed in selected):
                raise
            # A selected exact boundary name disappeared, so there is no design to freeze.
            integration_assertion_mutation_invalidates_design = True
        else:
            assert frozen_assertion(mut_compiled) == changed
            integration_assertion_mutation_invalidates_design = (
                mut_compiled["compile_manifest"]["design_sha256"]
                != compiled["compile_manifest"]["design_sha256"]
            )
        assert integration_assertion_mutation_invalidates_design

        # Required landed run on BOTH good and faulty_zero_exit wheels
        landed_present = any(
            o["obligation_id"] == "OBL-ledger-cli-v2-landed"
            for o in compiled["draft"]["obligations"]
        )
        if not landed_present:
            raise SystemExit("Compiled oracle missing required OBL-ledger-cli-v2-landed obligation")

        landed_subj, _, _ = _wheel_subject(good_whl, label="good-landed", op_id="live-landed")
        landed_pb, landed_plan, landed_psha = bind_plan(
            oracle_bytes, oracle_sha, "OBL-ledger-cli-v2-landed", "story", "landed",
            "live-run-landed", landed_subj, "installed-package/1", runtime_profile=good_rt,
            task_id="live-77", suite="ledger-cli-v2",
        )
        (tpath / "landed_plan.json").write_bytes(landed_pb)
        evidence.run_v2_plan(str(tpath / "landed_plan.json"), landed_psha, str(tpath / "landed_bundle"))
        evidence.export_v2(
            str(tpath / "landed_bundle"),
            str(tpath / "landed_export.json"),
            report_out=str(tpath / "landed_report.json"),
        )
        landed_exp_sha = sha256_bytes((tpath / "landed_export.json").read_bytes())
        landed_raw, _, _ = evidence.verify_export_v2(
            str(tpath / "landed_export.json"), landed_exp_sha, str(tpath / "landed_bundle"),
            report_path=str(tpath / "landed_report.json"),
        )
        landed_verify_export_ok = True
        landed_obj = json.loads(landed_raw)
        landed_verdict = landed_obj["verdict"]
        landed_gate_exit = evidence.gate_v2(
            landed_obj, require_lineage=False, allow_unverified_lineage=True,
            formal_results=proofs_for(landed_plan),
            oracle_bytes=oracle_bytes,
        )["exit_code"]
        assert landed_verdict == "passed" and landed_gate_exit == 0

        landed_bad_subj, _, _ = _wheel_subject(bad_whl, label="faulty-landed", op_id="live-landed-bad")
        landed_bad_pb, landed_bad_plan, landed_bad_psha = bind_plan(
            oracle_bytes, oracle_sha, "OBL-ledger-cli-v2-landed", "story", "landed",
            "live-run-landed-bad", landed_bad_subj, "installed-package/1", runtime_profile=bad_rt,
            task_id="live-77", suite="ledger-cli-v2",
        )
        (tpath / "landed_bad_plan.json").write_bytes(landed_bad_pb)
        evidence.run_v2_plan(str(tpath / "landed_bad_plan.json"), landed_bad_psha, str(tpath / "landed_bad_bundle"))
        evidence.export_v2(
            str(tpath / "landed_bad_bundle"),
            str(tpath / "landed_bad_export.json"),
            report_out=str(tpath / "landed_bad_report.json"),
        )
        landed_bad_obj = json.loads((tpath / "landed_bad_export.json").read_bytes())
        landed_faulty_verdict = landed_bad_obj["verdict"]
        landed_faulty_gate_exit = evidence.gate_v2(
            landed_bad_obj, require_lineage=False, allow_unverified_lineage=True,
            formal_results=proofs_for(landed_bad_plan),
            oracle_bytes=oracle_bytes,
        )["exit_code"]
        assert landed_faulty_verdict == "failed" and landed_faulty_gate_exit == 1

        # #63 Live synthetic-secret sanitization & exact wire capture via outbound evaluator seam
        raw_synth_secrets = (
            "alice.synth@example.test",
            "ghp_SyntheticLiveQualToken1234567890abcd",
            "sk-live-synth-whole-field-9999",
        )
        san_story = deepcopy(story)
        san_story["clarifications"] = [{
            "owner": "ops",
            "note": (
                "Primary contact alice.synth@example.test and backup alice.synth@example.test "
                "using token ghp_SyntheticLiveQualToken1234567890abcd"
            ),
            "api_key": "sk-live-synth-whole-field-9999",
        }]
        san_subject = {**subject, "source_id": f"{story['story_id']}-san-probe"}
        captured_wire: list[dict] = []

        def _capture_evaluator(ctx: dict) -> dict:
            captured_wire.append(ctx)
            return {"allowed": True, "reason": "live-wire-capture-ok"}

        san_route = {
            **acc_route,
            "outbound_evaluator_id": "live-wire-capture",
            "require_outbound_evaluator": True,
        }
        register_outbound_evaluator("live-wire-capture", _capture_evaluator)
        try:
            san_out = run_acceptance_stage(
                request_id="live-req-san-63", operation_id="live-op-san-63", attempt_id="live-att-san-1",
                subject=san_subject, story_input=san_story, route=san_route, mode="live",
            )
        finally:
            unregister_outbound_evaluator("live-wire-capture")

        if san_out["status"] != "completed":
            raise SystemExit(f"Live sanitization probe did not complete: {san_out['status']} {san_out.get('hold_reasons')}")
        wire_text = json.dumps([c["messages"] for c in captured_wire], sort_keys=True)
        receipt_text = json.dumps(san_out, sort_keys=True)
        raw_absent_wire = all(s not in wire_text for s in raw_synth_secrets)
        raw_absent_receipt = all(s not in receipt_text for s in raw_synth_secrets)
        email_tokens = re.findall(r"\[EMAIL_\d+\]|\[SENSEI_PRIVATE_[0-9a-f]{16}\]", captured_wire[0]["messages"][1]["content"])
        repeated_token_consistent = any(v >= 2 for v in Counter(email_tokens).values())
        assert raw_absent_wire, "raw synthetic secret leaked onto outbound wire!"
        assert raw_absent_receipt, "raw synthetic secret leaked into receipt!"
        assert san_out["sanitization"]["replacements_count"] >= 2
        assert san_out["sanitization"]["fields_replaced_count"] >= 1
        assert repeated_token_consistent, f"expected repeated email placeholder in wire text; tokens={email_tokens}"

        # Offline zero-call replay for all completed stages (including live sanitization probe)
        replay_counts = {}
        for name, art in (("acceptance", acc_out), ("verification", ver_out), ("integration", int_out), ("formal", for_out), ("failure-analysis", fa_out)):
            if art.get("status") == "completed":
                replay_art = (
                    {
                        k: v
                        for k, v in art.items()
                        if k not in ("advisory_only", "export_digest", "native_verdict", "verdict_mutated")
                    }
                    if name == "failure-analysis"
                    else art
                )
                af = tpath / f"{name}.json"
                af.write_bytes(canon(replay_art))
                replay_counts[name] = replay_stage_artifact(str(af), expected_stage=name)["model_calls_dispatched"]
            else:
                replay_counts[name] = 0
        san_af = tpath / "san-acceptance.json"
        san_af.write_bytes(canon(san_out))
        san_replay_calls = replay_stage_artifact(str(san_af), expected_stage="acceptance")["model_calls_dispatched"]

    receipt = {
        "schema": "sensei.qa.live-qualification-receipt/2.0",
        "standalone_manager_absent": True,
        "story_id": story["story_id"],
        "stages": {
            "acceptance": _stage_summary(acc_out, replay_counts["acceptance"]),
            "verification": {
                **_stage_summary(ver_out, replay_counts["verification"]),
                "boundary_obligations": list(ver_out["payload"].get("boundary_obligations") or []),
            },
            "integration": {
                **_stage_summary(int_out, replay_counts["integration"]),
                "applicability": int_out["payload"].get("applicability"),
                "scenario_count": len(int_out["payload"].get("scenarios") or []),
            },
            "formal": _stage_summary(for_out, replay_counts["formal"]),
            "failure_analysis": {
                **_stage_summary(fa_out, replay_counts["failure-analysis"]),
                "advisory_only": fa_out.get("advisory_only"),
                "verdict_mutated": fa_out.get("verdict_mutated"),
            },
        },
        "risk_selection": {
            "selected_mandatory_check_ids": risk_res["selected_mandatory_check_ids"],
            "ignored_mandatory_waive_attempts": risk_res["ignored_mandatory_waive_attempts"],
            "selected_optional_check_ids": risk_res["selected_optional_check_ids"],
            "deprioritized_optional": risk_res["deprioritized_optional"],
        },
        "formal_results": formal_results,
        "formal_cross_subject_gate": cross_subject_gate,
        "formal_controls": formal_controls,
        "live_sanitization_probe": {
            "status": san_out["status"],
            "route": san_out["route"],
            "sanitization": san_out["sanitization"],
            "wire_contexts_captured": [c["context_kind"] for c in captured_wire],
            "raw_secrets_absent_on_wire": raw_absent_wire,
            "raw_secrets_absent_in_receipt": raw_absent_receipt,
            "repeated_token_consistent": repeated_token_consistent,
            "artifact_digest": san_out["artifact_digest"],
            "replay_dispatched_calls": san_replay_calls,
        },
        "oracle_compile": {
            "design_sha256": compiled["compile_manifest"]["design_sha256"],
            "oracle_sha256": oracle_sha,
            "compiled_integration_check_ids": compiled["compile_manifest"]["compiled_integration_check_ids"],
            "integration_assertion_mutation_invalidates_design": integration_assertion_mutation_invalidates_design,
            "valid_for_freeze": preview["valid_for_freeze"],
        },
        "installed_package_runs": {
            "faulty_wheel_sha256": bad_wsha,
            "faulty_verdict": bad_exp_obj["verdict"],
            "faulty_gate_exit": bad_gate["exit_code"],
            "failure_analyst_export_unchanged": fa_export_unchanged,
            "good_wheel_sha256": good_wsha,
            "good_verdict": rep_reloc["verdict"],
            "good_gate_exit": good_gate["exit_code"],
            "good_export_sha256": good_exp_sha,
            "landed_obligation_present": landed_present,
            "landed_verdict": landed_verdict,
            "landed_gate_exit": landed_gate_exit,
            "landed_verify_export_ok": landed_verify_export_ok,
            "landed_faulty_verdict": landed_faulty_verdict,
            "landed_faulty_gate_exit": landed_faulty_gate_exit,
            "relocated_wrong_sha_refused": wrong_sha_refused,
            "tampered_evidence_refused": tampered_evidence_refused,
            "changed_subject_refused": changed_subject_refused,
            "stale_oracle_refused": stale_oracle_refused,
            "skipped_mandatory_held": skipped_mandatory_held,
        },
    }
    Path(out_path).write_bytes(canon(receipt))
    return receipt


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--config", required=True)
    p.add_argument("--fixtures-root", default=str(Path(__file__).resolve().parent.parent / "fixtures"))
    p.add_argument("--out", required=True)
    args = p.parse_args()
    receipt = run_live_qualification(args.config, Path(args.fixtures_root), args.out)
    print(json.dumps(receipt, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
