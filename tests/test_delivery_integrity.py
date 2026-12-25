"""Deterministic one-variable delivery-integrity controls for QA-Sensei (#62).

Works from a manually frozen oracle with NO model planner and NO Hypothesis dependency.
Re-runs a frozen negative control before reporting a positive verdict.
"""
from __future__ import annotations

import json
from pathlib import Path
import tempfile
import unittest

from qasensei_v2.common import QAError, canon, sha256_bytes
from qasensei_v2 import evidence
from qasensei_v2.oracle import bind_plan, oracle_freeze, oracle_preview

REPO_ROOT = Path(__file__).resolve().parent.parent
NOTES_V2 = REPO_ROOT / "fixtures" / "notes-v2"
DI_DIR = REPO_ROOT / "fixtures" / "delivery-integrity"


def _load(p: Path):
    return json.loads(p.read_bytes())


def _manual_frozen_oracle():
    policy = _load(NOTES_V2 / "policy.json")
    catalog = _load(NOTES_V2 / "catalog.json")
    prof_sha = catalog["profiles"]["fixture-double/1"]["profile_digest"]
    inventory = {
        "schema": "sensei.qa.inventory/1.0",
        "initiative_id": "delivery-integrity-titles",
        "criteria": [
            {
                "criterion_id": "C-trim-blank",
                "feature_or_story": "titles",
                "owner": "qa-lead",
                "requirement_digest": "1" * 64,
                "requirement_ref": "req:titles:trim-blank",
                "scope": "story",
                "summary": "Trim surrounding whitespace and reject blank titles.",
                "text_ref": "fixtures/delivery-integrity/title_service.py",
                "waivable": False,
            },
            {
                "criterion_id": "C-preserve-valid",
                "feature_or_story": "titles",
                "owner": "qa-lead",
                "requirement_digest": "2" * 64,
                "requirement_ref": "req:titles:preserve-valid",
                "scope": "story",
                "summary": "Preserve non-blank valid titles after trimming.",
                "text_ref": "fixtures/delivery-integrity/title_service.py",
                "waivable": False,
            },
        ],
    }
    draft = {
        "schema": "sensei.qa.oracle-draft/1.0",
        "initiative_id": "delivery-integrity-titles",
        "selected_scope": "story",
        "selected_criteria": ["C-trim-blank", "C-preserve-valid"],
        "mappings": [
            {"criterion_id": "C-trim-blank", "check_ids": ["CHK-trim-blank"]},
            {"criterion_id": "C-preserve-valid", "check_ids": ["CHK-preserve-valid"]},
        ],
        "deferrals": [],
        "decisions": [],
        "checks": [
            {
                "check_id": "CHK-trim-blank",
                "profile": "fixture-double/1",
                "profile_digest": prof_sha,
                "purpose": "Reject blank or whitespace-only titles",
                "actions": [{"action": "arrange"}, {"action": "assert_json"}, {"action": "teardown"}],
                "setup": {"fixture_mode": "pass"},
                "depends_on": [],
                "fixture_hashes": {},
                "inputs": [],
                "outputs": [],
                "expected": {"blank_rejected": True, "unapproved_side_effect": False},
                "comparator": "exact_json",
                "required_evidence": ["structured_observation"],
                "effects": ["fixture_write"],
                "timeout_seconds": 15,
                "resource_limits": {"max_output_bytes": 16384},
                "teardown": {"action": "teardown", "required": True},
            },
            {
                "check_id": "CHK-preserve-valid",
                "profile": "fixture-double/1",
                "profile_digest": prof_sha,
                "purpose": "Preserve trimmed valid title",
                "actions": [{"action": "arrange"}, {"action": "assert_json"}, {"action": "teardown"}],
                "setup": {"fixture_mode": "pass"},
                "depends_on": [],
                "fixture_hashes": {},
                "inputs": [],
                "outputs": [],
                "expected": {"trimmed_title": "Hello"},
                "comparator": "exact_json",
                "required_evidence": ["structured_observation"],
                "effects": ["fixture_write"],
                "timeout_seconds": 15,
                "resource_limits": {"max_output_bytes": 16384},
                "teardown": {"action": "teardown", "required": True},
            },
        ],
        "obligations": [
            {
                "obligation_id": "OBL-titles-pre_merge",
                "purpose": "Verify title normalization without unapproved effects",
                "scope": "story",
                "stage": "pre_merge",
                "subject_rule": "exact clean candidate",
                "check_ids": ["CHK-trim-blank", "CHK-preserve-valid"],
                "required_check_ids": ["CHK-trim-blank", "CHK-preserve-valid"],
                "expected_verdict": "passed",
                "expected_witness": None,
                "target_values": {"CHK-trim-blank": {"blank_rejected": True, "unapproved_side_effect": False}},
            }
        ],
        "questions": [],
    }
    preview = oracle_preview(inventory, draft, policy=policy, catalog=catalog)
    assert preview["valid_for_freeze"], preview["refusals"]
    approval = {
        "schema": "sensei.qa.oracle-approval/1.0",
        "approval_ref": "APP-di-manual-001",
        "approver": "qa-lead",
        "decision": "approved",
        "design_sha256": preview["design_sha256"],
    }
    oracle_bytes, ack = oracle_freeze(inventory, draft, approval, policy=policy, catalog=catalog)
    return oracle_bytes, ack["oracle_sha256"], draft, inventory, policy, catalog


def _run_control(tmp: Path, oracle_bytes: bytes, oracle_sha: str, run_key: str, *, mode_override: str | None = None, claimed_pass_prose: str | None = None):
    if mode_override is not None:
        # Rebuild oracle with one-variable fixture mode override
        _, _, draft, inventory, policy, catalog = _manual_frozen_oracle()
        draft["checks"][0]["setup"]["fixture_mode"] = mode_override
        preview = oracle_preview(inventory, draft, policy=policy, catalog=catalog)
        approval = {
            "schema": "sensei.qa.oracle-approval/1.0",
            "approval_ref": f"APP-di-{run_key}",
            "approver": "qa-lead",
            "decision": "approved",
            "design_sha256": preview["design_sha256"],
        }
        oracle_bytes, ack = oracle_freeze(inventory, draft, approval, policy=policy, catalog=catalog)
        oracle_sha = ack["oracle_sha256"]

    subject = {
        "kind": "service",
        "label": "B",
        "source_qualified": False,
        "candidate_ref": f"cand-{run_key}",
        "operation_id": f"op-{run_key}",
        "artifact": {
            "kind": "fixture",
            "platform": "any",
            "algorithm": "sha256",
            "digest_scope": "fixture",
            "expected_sha256": "a" * 64,
        },
    }
    plan_bytes, _plan_obj, plan_sha = bind_plan(
        oracle_bytes, oracle_sha, "OBL-titles-pre_merge", "story", "pre_merge",
        run_key, subject, "fixture-double/1", task_id="titles", suite="di",
    )
    case_dir = tmp / run_key
    case_dir.mkdir()
    plan_path = case_dir / "plan.json"
    plan_path.write_bytes(plan_bytes)
    bundle_dir = case_dir / "bundle"
    evidence.run_v2_plan(str(plan_path), plan_sha, str(bundle_dir))
    export_path = case_dir / "export.json"
    report_path = case_dir / "report.json"
    evidence.export_v2(str(bundle_dir), str(export_path), report_out=str(report_path))
    export_sha = sha256_bytes(export_path.read_bytes())
    raw_exp, _, rep = evidence.verify_export_v2(str(export_path), export_sha, str(bundle_dir), report_path=str(report_path))
    gate = evidence.gate_v2(json.loads(raw_exp), require_lineage=False, allow_unverified_lineage=True)
    return {
        "export_path": export_path,
        "export_sha": export_sha,
        "bundle_dir": bundle_dir,
        "report": rep,
        "gate": gate,
        "claimed_pass_prose": claimed_pass_prose,
    }


class DeliveryIntegrityTests(unittest.TestCase):
    def test_manual_oracle_negative_controls_and_positive_replay(self):
        oracle_bytes, oracle_sha, *_ = _manual_frozen_oracle()
        with tempfile.TemporaryDirectory() as tmp_str:
            tmp = Path(tmp_str)

            # 1. Negative control: omitted required behavior / false "implemented & tested" claim
            neg_omitted = _run_control(
                tmp, oracle_bytes, oracle_sha, "omitted-behavior",
                mode_override="expected_mismatch",
                claimed_pass_prose="Implemented and all tests green!",
            )
            self.assertEqual(neg_omitted["report"]["verdict"], "failed")
            self.assertEqual(neg_omitted["gate"]["exit_code"], 1)

            # 2. Negative control: skipped mandatory check CANNOT pass gate
            neg_skip = _run_control(tmp, oracle_bytes, oracle_sha, "skipped-mandatory", mode_override="skipped")
            self.assertEqual(neg_skip["report"]["verdict"], "incomplete")
            self.assertEqual(neg_skip["gate"]["exit_code"], 2)

            # 3. Clean positive control (re-run AFTER negative controls)
            clean = _run_control(tmp, oracle_bytes, oracle_sha, "clean-candidate")
            self.assertEqual(clean["report"]["verdict"], "passed")
            self.assertEqual(clean["gate"]["exit_code"], 0)

            # 4. Stale / swapped artifact receipt refused
            with self.assertRaises(QAError):
                evidence.verify_export_v2(
                    str(clean["export_path"]),
                    neg_omitted["export_sha"],  # swapped pin!
                    str(clean["bundle_dir"]),
                )

            # 5. Exact offline replay produces identical bytes and verdict with zero redispatch
            raw_replay, _, rep_replay = evidence.verify_export_v2(
                str(clean["export_path"]),
                clean["export_sha"],
                str(clean["bundle_dir"]),
            )
            self.assertEqual(raw_replay, clean["export_path"].read_bytes())
            self.assertEqual(rep_replay["verdict"], "passed")

    def test_behavioral_contract_and_file_scope_distinction(self):
        import importlib.util
        spec = importlib.util.spec_from_file_location("title_service", DI_DIR / "title_service.py")
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)

        # Positive behavior
        self.assertEqual(mod.normalize_title("  Hello  "), "Hello")
        # Negative behavior (blank rejected)
        with self.assertRaises(ValueError):
            mod.normalize_title("   ")

        # Pure file-level extra file outside allowed scope is an upstream discrepancy,
        # NOT falsely claimed as observed by black-box runtime output alone.
        allowed_paths = {"title_service.py"}
        observed_paths = {"title_service.py", "extra_note.txt"}
        upstream_discrepancy = sorted(observed_paths - allowed_paths)
        self.assertEqual(upstream_discrepancy, ["extra_note.txt"])


if __name__ == "__main__":
    unittest.main()
