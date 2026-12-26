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
from qasensei_v2.profiles.fixture_runner import run_fixture_plan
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


def _run_control(tmp: Path, oracle_bytes: bytes, oracle_sha: str, run_key: str, *, mode_override=None):
    def fixture_control(plan, bundle_dir, captures):
        # A runner fault is external to the sealed specification, like a test double
        # returning an unexpected observation. Never rewrite the saved plan or oracle.
        from copy import deepcopy
        request = deepcopy(plan)
        request["checks"][0]["setup"]["fixture_mode"] = mode_override
        return run_fixture_plan(request, bundle_dir, captures)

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
    evidence.run_v2_plan(str(plan_path), plan_sha, str(bundle_dir),
                         runner_override=fixture_control if mode_override else None)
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
        "oracle_sha256": _load(bundle_dir / "plan.json")["oracle_sha256"],
    }


class DeliveryIntegrityTests(unittest.TestCase):
    def test_manual_oracle_negative_controls_and_positive_replay(self):
        oracle_bytes, oracle_sha, *_ = _manual_frozen_oracle()
        with tempfile.TemporaryDirectory() as tmp_str:
            tmp = Path(tmp_str)

            # 1. Negative control: omitted required behavior
            neg_omitted = _run_control(
                tmp, oracle_bytes, oracle_sha, "omitted-behavior",
                mode_override="expected_mismatch",
            )
            self.assertEqual(neg_omitted["report"]["verdict"], "failed")
            self.assertEqual(neg_omitted["gate"]["exit_code"], 1)

            # A passing producer claim has no QA export, even for the same run.
            claim = tmp / "producer-claim.json"
            claim.write_bytes(canon({"run_key": "omitted-behavior", "tests": "all green", "verdict": "passed"}))
            with self.assertRaises(QAError) as refused:
                evidence.verify_export_v2(str(claim), sha256_bytes(claim.read_bytes()),
                                          str(neg_omitted["bundle_dir"]))
            self.assertEqual(refused.exception.code, "invalid_export")
            self.assertEqual(_load(neg_omitted["export_path"])["verdict"], "failed")

            # 2. Negative control: skipped mandatory check CANNOT pass gate
            neg_skip = _run_control(tmp, oracle_bytes, oracle_sha, "skipped-mandatory", mode_override="skipped")
            self.assertEqual(neg_skip["report"]["verdict"], "incomplete")
            self.assertEqual(neg_skip["gate"]["exit_code"], 2)

            # 3. Clean positive control (re-run AFTER negative controls)
            clean = _run_control(tmp, oracle_bytes, oracle_sha, "clean-candidate")
            self.assertEqual(clean["report"]["verdict"], "passed")
            self.assertEqual(clean["gate"]["exit_code"], 0)

            self.assertEqual({r["oracle_sha256"] for r in (neg_omitted, neg_skip, clean)}, {oracle_sha})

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

    def test_installed_controls_preserve_one_oracle_and_separate_landing(self):
        from qualify_delivery_integrity import CLI, qualify

        if not CLI.is_file():
            self.skipTest("run in the installed QA wheel environment")
        with tempfile.TemporaryDirectory() as tmp:
            result = _load(qualify(Path(tmp) / "delivery"))
            runs = result["cases"]
            self.assertEqual({r["oracle_sha256"] for r in runs.values()}, {result["oracle_sha256"]})
            self.assertEqual({k: r["gate_exit"] for k, r in runs.items()}, {
                "original": 1, "omitted": 1, "history": 1, "skipped": 2, "unavailable": 2,
                "recheck": 1, "clean": 0, "extra_file": 0, "landed": 0,
            })
            self.assertEqual(runs["clean"]["tree"], runs["landed"]["tree"])
            self.assertNotEqual(runs["clean"]["commit"], runs["landed"]["commit"])
            self.assertNotEqual(runs["clean"]["receipt_sha256"], runs["landed"]["receipt_sha256"])
            self.assertEqual(result["inventory"]["extra"], ["extra_note.txt"])
            self.assertEqual(result["inventory"]["commit"], runs["clean"]["commit"])
            self.assertEqual(result["inventory"]["runtime_subject"], "clean_committed_wheel_only")
            self.assertTrue(result["inventory"]["source_verification_refusal"])
            self.assertIs(result["authenticated_code_build"], False)
            self.assertEqual(result["build_receipt_mode"], "unauthenticated_operator_fixture")
            root = Path(tmp) / "delivery"
            expected_recipe = sha256_bytes(b"qasensei-ledger-builder:titles:1.0.0")
            self.assertEqual(_load(root / "frozen-pins.json")["recipe_sha256"], expected_recipe)
            claim = _load(root / "retained" / "producer-claim.json")
            self.assertEqual(result["refusals"]["prose_only"], {"exit": 2, "reason": "invalid_export"})
            self.assertEqual((claim["commit"], claim["wheel_sha256"], claim["verdict"]),
                             (runs["omitted"]["commit"], runs["omitted"]["wheel_sha256"], "passed"))
            self.assertEqual(runs["omitted"]["verdict"], "failed")
            for name, case in runs.items():
                with self.subTest(subject=name):
                    self.assertIs(case["source_qualified"], name != "unavailable")
                    self.assertEqual(case["receipt_producer"], "operator")
                    self.assertIs(case["receipt_authenticated"], False)
                    candidate = Path(tmp) / "delivery" / "retained" / name / "candidate.json"
                    self.assertEqual(sha256_bytes(candidate.read_bytes()), case["candidate_sha256"])
                    self.assertEqual(_load(candidate)["tree"], case["tree"])
                    self.assertEqual(_load(candidate)["commit"], case["commit"])
                    build_doc = _load(candidate.with_name("build.json"))
                    self.assertEqual(build_doc["recipe_sha256"], expected_recipe)
                    self.assertEqual(build_doc["producer"], "operator")
                    self.assertIs(build_doc["authenticated"], False)
                    self.assertNotIn("attestation_ref", build_doc)
                    self.assertNotIn("plan_sha256", build_doc)
            self.assertEqual(result["offline_replays"], 2)
            self.assertEqual(len(result["refusals"]), 5)

    def test_previous_delivery_output_is_preserved(self):
        from qualify_delivery_integrity import CLI, qualify

        if not CLI.is_file():
            self.skipTest("run in the installed QA wheel environment")
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "previous"
            root.mkdir()
            recorded = root / "evidence.json"
            recorded.write_bytes(b"retained")
            with self.assertRaisesRegex(FileExistsError, "use a new output directory"):
                qualify(root)
            self.assertEqual(list(root.iterdir()), [recorded])
            self.assertEqual(recorded.read_bytes(), b"retained")

    def test_behavioral_contract(self):
        import importlib.util
        spec = importlib.util.spec_from_file_location("title_service", DI_DIR / "title_service.py")
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)

        # Positive behavior
        self.assertEqual(mod.normalize_title("  Hello  "), "Hello")
        # Negative behavior (blank rejected)
        with self.assertRaises(ValueError):
            mod.normalize_title("   ")


if __name__ == "__main__":
    unittest.main()
