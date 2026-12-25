"""Live installed-wheel qualification runner for QA-Sensei Epic #53 (#58).

Run ONLY from an isolated environment with a freshly built `qa-sensei` wheel
installed outside the checkout (and without `manager-sensei`). Executes REAL
separate per-stage model calls under a global default route plus an explicit
per-stage override, compiles the validated plans into a native oracle, runs
faulty-baseline vs corrected-candidate checks on the unseen `ledger-v2` story,
and verifies offline zero-call replay.

Usage:
  python3 qualify_live_pipeline.py --config <planner-config.json> --out <receipt.json>
"""
from __future__ import annotations

import argparse
from importlib import metadata, util
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

from qasensei_v2.common import canon, sha256_bytes
from qasensei_v2.oracle import oracle_freeze, oracle_preview
from qasensei_v2.planner import (
    load_planner_config,
    replay_stage_artifact,
    resolve_stage_route,
)
from qasensei_v2.planner.acceptance import run_acceptance_stage
from qasensei_v2.planner.compiler import compile_plans_to_native
from qasensei_v2.planner.integration import run_integration_stage
from qasensei_v2.planner.verification import run_verification_stage


def _assert_standalone() -> None:
    if (
        shutil.which("manager-sensei")
        or util.find_spec("manager_sensei") is not None
        or any(metadata.distributions(name="manager-sensei"))
    ):
        raise SystemExit("ManagerSensei must be absent for standalone QA live qualification")


def run_live_qualification(config_path: str, fixtures_root: Path, out_path: str) -> dict:
    _assert_standalone()
    config = load_planner_config(config_path)
    ledger_dir = fixtures_root / "ledger-v2"
    notes_dir = fixtures_root / "notes-v2"
    story = json.loads((ledger_dir / "requirement.json").read_text(encoding="utf-8"))
    catalog = json.loads((notes_dir / "catalog.json").read_text(encoding="utf-8"))
    policy = json.loads((notes_dir / "policy.json").read_text(encoding="utf-8"))

    subject = {
        "repo": "malsabbagh/qa-sensei-live-qual",
        "base": "1" * 40,
        "head": None,
        "source_id": story["story_id"],
        "content_sha256": sha256_bytes((ledger_dir / "requirement.json").read_bytes()),
    }

    acc_route = resolve_stage_route(config, "acceptance")
    ver_route = resolve_stage_route(config, "verification")
    int_route = resolve_stage_route(config, "integration", require_credentials=False)

    # Stage 1: live Acceptance Analyst call
    acc_out = run_acceptance_stage(
        request_id="live-req-acc-1",
        operation_id="live-op-58",
        attempt_id="live-att-acc-1",
        subject=subject,
        story_input=story,
        route=acc_route,
        mode="live",
    )
    if acc_out["status"] != "completed":
        raise SystemExit(f"Acceptance stage did not complete: {acc_out['status']} {acc_out['hold_reasons']}")

    # Stage 2: live Verification Designer call (explicit override route if configured)
    ver_out = run_verification_stage(
        request_id="live-req-ver-1",
        operation_id="live-op-58",
        attempt_id="live-att-ver-1",
        subject=subject,
        acceptance_output=acc_out,
        qualified_profiles=["fixture-double/1", "python-json-check/1"],
        route=ver_route,
        mode="live",
    )
    if ver_out["status"] != "completed":
        raise SystemExit(f"Verification stage did not complete: {ver_out['status']} {ver_out['hold_reasons']}")

    # Stage 3: Integration Designer (single-component -> not_applicable, 0 calls)
    int_out = run_integration_stage(
        request_id="live-req-int-1",
        operation_id="live-op-58",
        attempt_id="live-att-int-1",
        subject=subject,
        verification_output=ver_out,
        interface_contracts=None,
        qualified_environments=[],
        route=int_route,
        mode="live",
    )

    # Compile to native inventory/draft and verify preview/freeze
    compiled = compile_plans_to_native(
        subject=subject,
        acceptance_output=acc_out,
        verification_output=ver_out,
        integration_output=int_out,
        catalog=catalog,
        owner="qa-lead",
        scope="story",
        stage="pre_merge",
    )
    preview = oracle_preview(compiled["inventory"], compiled["draft"], policy=policy, catalog=catalog)
    approval = {
        "schema": "sensei.qa.oracle-approval/1.0",
        "approval_ref": "APP-live-qual-58",
        "approver": "qa-lead",
        "decision": "approved",
        "design_sha256": preview["design_sha256"],
    }
    _, ack = oracle_freeze(compiled["inventory"], compiled["draft"], approval, policy=policy, catalog=catalog)

    # Real behavioral controls on unseen ledger-v2 story
    with tempfile.TemporaryDirectory() as tmp:
        acc_file = Path(tmp) / "acc.json"
        ver_file = Path(tmp) / "ver.json"
        acc_file.write_bytes(canon(acc_out))
        ver_file.write_bytes(canon(ver_out))
        rep_acc = replay_stage_artifact(str(acc_file), expected_stage="acceptance")
        rep_ver = replay_stage_artifact(str(ver_file), expected_stage="verification")

        work_bad = Path(tmp) / "bad"
        work_bad.mkdir()
        shutil.copy(ledger_dir / "ledger_faulty.py", work_bad / "ledger.py")
        shutil.copy(ledger_dir / "check_ledger.py", work_bad / "check_ledger.py")
        obs_bad = json.loads(
            subprocess.run([sys.executable, "check_ledger.py"], cwd=work_bad, capture_output=True, text=True, check=True).stdout
        )["observed"]

        work_good = Path(tmp) / "good"
        work_good.mkdir()
        shutil.copy(ledger_dir / "ledger_fixed.py", work_good / "ledger.py")
        shutil.copy(ledger_dir / "check_ledger.py", work_good / "check_ledger.py")
        obs_good = json.loads(
            subprocess.run([sys.executable, "check_ledger.py"], cwd=work_good, capture_output=True, text=True, check=True).stdout
        )["observed"]

    receipt = {
        "schema": "sensei.qa.live-qualification-receipt/1.0",
        "standalone_manager_absent": True,
        "story_id": story["story_id"],
        "stages": {
            "acceptance": {
                "status": acc_out["status"],
                "artifact_digest": acc_out["artifact_digest"],
                "input_digest": acc_out["input_digest"],
                "output_digest": acc_out["output_digest"],
                "route": acc_out["route"],
                "sanitization": acc_out["sanitization"],
                "replay_dispatched_calls": rep_acc["model_calls_dispatched"],
            },
            "verification": {
                "status": ver_out["status"],
                "artifact_digest": ver_out["artifact_digest"],
                "input_digest": ver_out["input_digest"],
                "output_digest": ver_out["output_digest"],
                "route": ver_out["route"],
                "sanitization": ver_out["sanitization"],
                "replay_dispatched_calls": rep_ver["model_calls_dispatched"],
            },
            "integration": {
                "status": int_out["status"],
                "artifact_digest": int_out["artifact_digest"],
                "calls": int_out["route"]["calls"],
            },
        },
        "oracle_compile": {
            "design_sha256": compiled["compile_manifest"]["design_sha256"],
            "oracle_sha256": ack["oracle_sha256"],
            "valid_for_freeze": preview["valid_for_freeze"],
        },
        "behavioral_controls": {
            "faulty_baseline_observed": obs_bad,
            "faulty_baseline_rejected": obs_bad["printed_total_cents"] != 875 and not obs_bad["negative_rejected"],
            "fixed_candidate_observed": obs_good,
            "fixed_candidate_passed": obs_good["printed_total_cents"] == 875 and obs_good["negative_rejected"] and obs_good["ledger_unchanged_on_negative"],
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
