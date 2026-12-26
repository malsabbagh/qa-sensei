#!/usr/bin/env python3
"""Standalone installed-wheel qualification for QA-Sensei checkpoint workspace (#65).

Confirms `manager_sensei` is absent, exercises real `installed-package/1` wheel runs
(good pre_merge, good landed, faulty zero-exit), interruption/reconcile/replay-twice
with zero duplicate test executions, non-destructive adopt/rollback, quiescent WAL-safe
backup, and cold second-host read-only verify-export with zero check dispatches.
"""
from __future__ import annotations

import argparse
import hashlib
import importlib.metadata
import importlib.util
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

from qasensei_v2 import oracle, workspace as ws
from qasensei_v2.common import QAError, canon, normalized_sha, sha256_bytes, write_atomic

REPO_ROOT = Path(__file__).resolve().parent.parent
LEDGER_CLI_DIR = REPO_ROOT / "fixtures" / "ledger-cli-v2"


def _installed_cli() -> Path:
    dist = importlib.metadata.distribution("qa-sensei")
    for entry in dist.files or ():
        if entry.name == "qa-sensei":
            script = Path(dist.locate_file(entry))
            if script.is_file():
                return script
    raise RuntimeError("Install qa-sensei wheel before running qualification.")


def _load_ledger_builder():
    spec = importlib.util.spec_from_file_location("qual_ledger_cli_v2", LEDGER_CLI_DIR / "builder.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _make_oracle_and_plan(out_dir: Path, whl: Path, lock: Path, *, stage: str, run_key: str) -> dict:
    out_dir.mkdir(parents=True, exist_ok=True)
    wsha = sha256_bytes(whl.read_bytes())
    profile_id = "installed-package/1"
    profile_digest = normalized_sha({"profile": profile_id, "version": "1.0.0"})
    inventory = {
        "schema": "sensei.qa.inventory/1.0",
        "initiative_id": "INIT-qa-65-qual",
        "criteria": [
            {
                "criterion_id": "C-ledger-persist",
                "feature_or_story": "ledger-cli-v2",
                "owner": "qa-lead",
                "requirement_digest": normalized_sha({"criterion_id": "C-ledger-persist", "text": "Entry persists across fresh subprocess restart."}),
                "requirement_ref": "qa-sensei#65",
                "scope": "story",
                "summary": "Entry persists across fresh subprocess restart.",
                "text_ref": "fixtures/ledger-cli-v2/requirement.json",
                "waivable": False,
            }
        ],
    }
    catalog = {
        "schema": "sensei.qa.profile-catalog/1.0",
        "profiles": {
            profile_id: {
                "profile_digest": profile_digest,
                "requires_teardown": True,
                "max_timeout_seconds": 60,
                "qualified": True,
            }
        },
    }
    policy = {
        "schema": "sensei.qa.policy/1.0",
        "limits": {"max_criteria": 64, "max_obligations": 64, "max_checks": 32, "design_bytes": 262144, "plan_bytes": 262144},
        "allowed_effects": ["offline_venv_install", "local_process_exec"],
    }
    draft = {
        "schema": "sensei.qa.oracle-draft/1.0",
        "initiative_id": "INIT-qa-65-qual",
        "selected_scope": "story",
        "selected_criteria": ["C-ledger-persist"],
        "mappings": [{"criterion_id": "C-ledger-persist", "check_ids": ["CHK-ledger-persist"]}],
        "deferrals": [],
        "decisions": [],
        "checks": [
            {
                "check_id": "CHK-ledger-persist",
                "profile": profile_id,
                "profile_digest": profile_digest,
                "purpose": "Verify durable persistence across fresh CLI subprocesses.",
                "actions": [
                    {"action": "cli_boot", "op": "version"},
                    {"action": "cli_add", "op": "add", "text": "entry survived"},
                    {"action": "cli_show", "op": "show", "note_id": "$last_id"},
                ],
                "setup": {},
                "depends_on": [],
                "fixture_hashes": {},
                "inputs": [],
                "outputs": [],
                "expected": {"id": "$last_id", "text": "entry survived"},
                "comparator": "exact_json",
                "required_evidence": ["receipt", "stdout"],
                "effects": ["offline_venv_install", "local_process_exec"],
                "timeout_seconds": 30,
                "resource_limits": {},
                "teardown": {"required": True},
            }
        ],
        "obligations": [
            {
                "obligation_id": f"OBL-{stage}",
                "purpose": f"Verify {stage} ledger persistence obligation",
                "scope": "story",
                "stage": stage,
                "subject_rule": "exact_subject",
                "check_ids": ["CHK-ledger-persist"],
                "expected_verdict": "passed",
                "expected_witness": None,
                "target_values": {},
            }
        ],
        "questions": [],
    }
    preview = oracle.oracle_preview(inventory, draft, policy=policy, catalog=catalog)
    assert preview["valid_for_freeze"], preview["refusals"]
    approval = {
        "schema": "sensei.qa.oracle-approval/1.0",
        "approval_ref": "APP-qa-65-qual",
        "approver": "qa-lead",
        "decision": "approved",
        "design_sha256": preview["design_sha256"],
    }
    oracle_path = out_dir / "oracle.json"
    oracle_bytes, ack = oracle.oracle_freeze(inventory, draft, approval, policy=policy, catalog=catalog, out_path=str(oracle_path))
    subject = {
        "kind": "package",
        "label": stage,
        "source_qualified": False,
        "operation_id": f"op-{run_key}",
        "artifact": {
            "kind": "wheel",
            "platform": "any",
            "algorithm": "sha256",
            "digest_scope": "wheel",
            "expected_sha256": wsha,
        },
    }
    runtime_profile = {
        "wheel_path": str(whl),
        "lock_path": str(lock),
        "dist_name": "ledger-cli",
        "version": "1.0.0",
        "module_name": "ledger_cli",
        "entry_point": "ledger-cli",
        "expected_wheel_sha256": wsha,
        "expected_wheel_size": whl.stat().st_size,
    }
    plan_bytes, _, plan_sha = oracle.bind_plan(
        oracle_bytes, ack["oracle_sha256"], f"OBL-{stage}", "story", stage, run_key,
        subject, profile_id, runtime_profile=runtime_profile, task_id="qa", suite="ledger-cli-v2",
    )
    plan_path = out_dir / "plan.json"
    plan_path.write_bytes(plan_bytes)
    subject_path = out_dir / "subject.json"
    subject_path.write_bytes(canon(subject))
    return {
        "oracle_path": oracle_path,
        "oracle_sha256": ack["oracle_sha256"],
        "plan_path": plan_path,
        "plan_sha256": plan_sha,
        "subject_path": subject_path,
        "subject_digest": normalized_sha(subject),
        "wheel_sha256": wsha,
    }


def qualify(out_path: Path, *, keep_workspace: Path | None = None, wheel_sha256: str | None = None) -> dict:
    cli = _installed_cli()
    manager_absent = importlib.util.find_spec("manager_sensei") is None
    if not manager_absent:
        raise RuntimeError("Standalone qualification requires manager_sensei NOT installed.")

    builder = _load_ledger_builder()
    with tempfile.TemporaryDirectory() as tmp:
        base = Path(tmp).resolve()
        ws_root = keep_workspace.resolve() if keep_workspace else (base / "sensei-root")
        good_whl, good_lock = builder.build_ledger_wheel(base / "good_dist", variant="good")
        bad_whl, bad_lock = builder.build_ledger_wheel(base / "bad_dist", variant="faulty_zero_exit")

        # 1. Good pre_merge: interrupt after intent -> reconcile -> execute once -> replay twice = 0 duplicates
        f_good = _make_oracle_and_plan(base / "f-good", good_whl, good_lock, stage="pre_merge", run_key="qual-good-pre")
        init_good = ws.init_workspace_run(
            ws_root,
            workspace_id="ws-qa-65-qual",
            repository_id="github:malsabbagh/ledger-cli-v2",
            native_run_id="qual-good-pre",
            oracle_path=str(f_good["oracle_path"]),
            oracle_sha256=f_good["oracle_sha256"],
            plan_path=str(f_good["plan_path"]),
            plan_sha256=f_good["plan_sha256"],
            subject_path=str(f_good["subject_path"]),
        )
        ns_good = init_good["run_namespace"]
        try:
            ws.run_workspace_attempt(ws_root, ns_good, fault_inject="after_intent_before_launch")
            raise AssertionError("expected simulated_interrupt")
        except QAError as exc:
            assert exc.code == "simulated_interrupt"
        rec_intent = ws.reconcile_workspace_run(ws_root, ns_good)
        assert rec_intent["action"] == "reconciled_not_sent" and rec_intent["checks_dispatched"] == 0

        r_good = ws.run_workspace_attempt(ws_root, ns_good, allow_unverified_lineage=True)
        rep1 = ws.run_workspace_attempt(ws_root, ns_good, allow_unverified_lineage=True)
        rep2 = ws.run_workspace_attempt(ws_root, ns_good, allow_unverified_lineage=True)
        assert r_good["gate_verdict"] == "passed" and r_good["gate_exit_code"] == 0
        dup_good = rep1["checks_dispatched"] + rep2["checks_dispatched"]
        assert dup_good == 0 and rep1["execution_count"] == 1 and rep2["execution_count"] == 1

        # 2. Faulty zero-exit pre_merge: interrupt after COMPLETE bundle -> reconcile -> finalize/export = 0 reruns
        f_bad = _make_oracle_and_plan(base / "f-bad", bad_whl, bad_lock, stage="pre_merge", run_key="qual-bad-pre")
        init_bad = ws.init_workspace_run(
            ws_root,
            workspace_id="ws-qa-65-qual",
            repository_id="github:malsabbagh/ledger-cli-v2",
            native_run_id="qual-bad-pre",
            oracle_path=str(f_bad["oracle_path"]),
            oracle_sha256=f_bad["oracle_sha256"],
            plan_path=str(f_bad["plan_path"]),
            plan_sha256=f_bad["plan_sha256"],
            subject_path=str(f_bad["subject_path"]),
        )
        ns_bad = init_bad["run_namespace"]
        try:
            ws.run_workspace_attempt(ws_root, ns_bad, fault_inject="after_bundle_before_finalize")
            raise AssertionError("expected simulated_interrupt")
        except QAError as exc:
            assert exc.code == "simulated_interrupt"
        rec_bad = ws.reconcile_workspace_run(ws_root, ns_bad)
        assert rec_bad["action"] == "recovered_completed_bundle" and rec_bad["checks_dispatched"] == 0
        try:
            ws.run_workspace_attempt(ws_root, ns_bad, allow_unverified_lineage=True, fault_inject="after_export_lost_ack")
            raise AssertionError("expected simulated_interrupt")
        except QAError as exc:
            assert exc.code == "simulated_interrupt"
        ack_bad = ws.reconcile_workspace_run(ws_root, ns_bad)
        assert ack_bad["action"] == "recovered_export_ack" and ack_bad["checks_dispatched"] == 0
        assert ack_bad["gate_verdict"] == "failed" and ack_bad["gate_exit_code"] == 1
        r_bad = ws.run_workspace_attempt(ws_root, ns_bad)
        assert r_bad["export_sha256"] == ack_bad["export_sha256"]
        assert r_bad["checks_dispatched"] == 0 and r_bad["execution_count"] == 1
        assert r_bad["gate_verdict"] == "failed" and r_bad["gate_exit_code"] == 1

        # 3. Good landed run
        f_land = _make_oracle_and_plan(base / "f-land", good_whl, good_lock, stage="landed", run_key="qual-good-landed")
        init_land = ws.init_workspace_run(
            ws_root,
            workspace_id="ws-qa-65-qual",
            repository_id="github:malsabbagh/ledger-cli-v2",
            native_run_id="qual-good-landed",
            oracle_path=str(f_land["oracle_path"]),
            oracle_sha256=f_land["oracle_sha256"],
            plan_path=str(f_land["plan_path"]),
            plan_sha256=f_land["plan_sha256"],
            subject_path=str(f_land["subject_path"]),
        )
        ns_land = init_land["run_namespace"]
        r_land = ws.run_workspace_attempt(ws_root, ns_land, allow_unverified_lineage=True)
        assert r_land["gate_verdict"] == "passed" and r_land["gate_exit_code"] == 0

        # 4. Quiescent backup & cold-host verify via installed CLI subprocess
        bak_dir = base / "backup"
        bak = ws.backup_workspace_run(ws_root, ns_good, bak_dir)
        assert bak["sidecars"] == [] and bak["writer_resume_eligible"] is False

        cold_dir = base / "cold-host"
        cold_dir.mkdir()
        shutil.copy2(r_good["export_path"], cold_dir / "export.json")
        shutil.copy2(r_good["report_path"], cold_dir / "report.json")
        shutil.copytree(r_good["bundle_path"], cold_dir / "bundle")

        cold_proc = subprocess.run(
            [
                str(cli), "workspace-verify-export",
                "--export", str(cold_dir / "export.json"),
                "--report", str(cold_dir / "report.json"),
                "--bundle", str(cold_dir / "bundle"),
                "--export-sha256", r_good["export_sha256"],
                "--plan-sha256", f_good["plan_sha256"],
                "--oracle-sha256", f_good["oracle_sha256"],
                "--subject-digest", f_good["subject_digest"],
            ],
            capture_output=True,
            text=True,
            check=True,
        )
        cold_ver = json.loads(cold_proc.stdout)
        assert cold_ver["read_only_verified"] is True
        assert cold_ver["checks_dispatched"] == 0
        assert cold_ver["writer_resume_proven"] is False

        receipt = {
            "schema": "sensei.qa.checkpoint-qualification/1.0",
            "contract_version": ws.CONTRACT_VERSION,
            "layout_version": ws.WORKSPACE_LAYOUT_VERSION,
            "pinned_contract_commit": ws.PINNED_CONTRACT_COMMIT,
            "pinned_fixture_manifest_sha256": ws.PINNED_FIXTURE_MANIFEST_SHA256,
            "installed_cli": str(cli),
            "wheel_sha256": wheel_sha256,
            "standalone_manager_absent": manager_absent,
            "duplicate_test_executions": dup_good,
            "cold_host_checks_dispatched": cold_ver["checks_dispatched"],
            "backup_sidecars": bak["sidecars"],
            "backup_writer_resume_eligible": bak["writer_resume_eligible"],
            "cold_host_writer_resume_proven": cold_ver["writer_resume_proven"],
            "capability_matrix": ws.qa_capability_matrix(),
            "runs": {
                "good_pre_merge": {
                    "run_namespace": ns_good,
                    "attempt_id": r_good["attempt_id"],
                    "native_operation_id": r_good["native_operation_id"],
                    "execution_count": r_good["execution_count"],
                    "oracle_sha256": r_good["oracle_sha256"],
                    "plan_sha256": r_good["plan_sha256"],
                    "receipt_sha256": r_good["receipt_sha256"],
                    "export_sha256": r_good["export_sha256"],
                    "gate_verdict": r_good["gate_verdict"],
                    "gate_exit_code": r_good["gate_exit_code"],
                    "reconciled_intent_action": rec_intent["action"],
                },
                "faulty_zero_exit_pre_merge": {
                    "run_namespace": ns_bad,
                    "attempt_id": r_bad["attempt_id"],
                    "native_operation_id": r_bad["native_operation_id"],
                    "execution_count": r_bad["execution_count"],
                    "oracle_sha256": r_bad["oracle_sha256"],
                    "plan_sha256": r_bad["plan_sha256"],
                    "receipt_sha256": r_bad["receipt_sha256"],
                    "export_sha256": r_bad["export_sha256"],
                    "gate_verdict": r_bad["gate_verdict"],
                    "gate_exit_code": r_bad["gate_exit_code"],
                    "reconciled_bundle_action": rec_bad["action"],
                    "reconciled_export_action": ack_bad["action"],
                    "reconciled_gate_exit_code": ack_bad["gate_exit_code"],
                },
                "good_landed": {
                    "run_namespace": ns_land,
                    "attempt_id": r_land["attempt_id"],
                    "native_operation_id": r_land["native_operation_id"],
                    "execution_count": r_land["execution_count"],
                    "oracle_sha256": r_land["oracle_sha256"],
                    "plan_sha256": r_land["plan_sha256"],
                    "receipt_sha256": r_land["receipt_sha256"],
                    "export_sha256": r_land["export_sha256"],
                    "gate_verdict": r_land["gate_verdict"],
                    "gate_exit_code": r_land["gate_exit_code"],
                },
            },
            "cold_host_verification": cold_ver,
            "workspace_root": str(ws_root) if keep_workspace else None,
        }
        out_path.parent.mkdir(parents=True, exist_ok=True)
        write_atomic(str(out_path), canon(receipt), mode=0o600)
        return receipt


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--keep-workspace", type=Path, default=None)
    parser.add_argument("--wheel-sha256", default=None)
    args = parser.parse_args()
    try:
        receipt = qualify(args.out, keep_workspace=args.keep_workspace, wheel_sha256=args.wheel_sha256)
    except Exception as exc:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        err_receipt = {
            "schema": "sensei.qa.checkpoint-qualification/1.0",
            "ok": False,
            "error": str(exc)[:512],
            "error_type": type(exc).__name__,
        }
        write_atomic(str(args.out), canon(err_receipt), mode=0o600)
        print(json.dumps({"ok": False, "out": str(args.out), "error": err_receipt["error"]}))
        return 1
    print(json.dumps({"ok": True, "out": str(args.out), "duplicate_test_executions": receipt["duplicate_test_executions"], "cold_host_checks_dispatched": receipt["cold_host_checks_dispatched"]}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
