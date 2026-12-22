"""Tests for #21 oracle preview, freeze, bind, bounds, and shared notes-v2 fixtures."""
import copy
import json
from pathlib import Path
import subprocess
import tempfile
import unittest

from qasensei_v2.common import DESIGN_CAP, MAX_CHECKS, MAX_CRITERIA, MAX_OBLIGATIONS, QAError, sha256_bytes
from qasensei_v2.oracle import (
    bind_plan,
    oracle_freeze,
    oracle_preview,
    verify_source_candidate,
)

ROOT = Path(__file__).resolve().parent.parent
NOTES_V2 = ROOT / "fixtures" / "notes-v2"


def _load(name):
    return json.loads((NOTES_V2 / name).read_bytes())


def _git(repo, *args):
    subprocess.run(
        ["git", "-c", "user.name=Test", "-c", "user.email=test@example.com", *args],
        cwd=repo,
        check=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )


class OracleV2Tests(unittest.TestCase):
    def setUp(self):
        self.inv = _load("inventory.json")
        self.draft = _load("draft.json")
        self.pol = _load("policy.json")
        self.cat = _load("catalog.json")
        self.app = _load("approval.json")
        self.digests = _load("digests.json")

    def test_fixture_file_digests_and_deterministic_double_freeze_without_checkout(self):
        for rel, expected in self.digests["files"].items():
            self.assertEqual(sha256_bytes((NOTES_V2 / rel).read_bytes()), expected, rel)

        prev = oracle_preview(self.inv, self.draft, self.pol, self.cat)
        self.assertTrue(prev["valid_for_freeze"])
        self.assertEqual(prev["design_sha256"], self.digests["core"]["design_sha256"])

        with tempfile.TemporaryDirectory() as td1, tempfile.TemporaryDirectory() as td2:
            ob1, ack1 = oracle_freeze(
                self.inv, self.draft, self.app, self.pol, self.cat,
                out_path=str(Path(td1) / "oracle.json"),
                ack_out=str(Path(td1) / "ack.json"),
            )
            ob2, ack2 = oracle_freeze(
                self.inv, self.draft, self.app, self.pol, self.cat,
                out_path=str(Path(td2) / "oracle.json"),
                ack_out=str(Path(td2) / "ack.json"),
            )
        self.assertEqual(ob1, ob2)
        self.assertEqual(sha256_bytes(ob1), self.digests["core"]["oracle_sha256"])
        self.assertEqual(ack1["oracle_sha256"], ack2["oracle_sha256"])
        # Exclusive write refuses overwrite
        with tempfile.TemporaryDirectory() as td:
            out = Path(td) / "oracle.json"
            oracle_freeze(self.inv, self.draft, self.app, self.pol, self.cat, out_path=str(out))
            with self.assertRaises(QAError):
                oracle_freeze(self.inv, self.draft, self.app, self.pol, self.cat, out_path=str(out))

    def test_deferral_fixture_preserves_authorized_deferral(self):
        inv_d = _load("inventory_with_deferral.json")
        draft_d = _load("draft_with_deferral.json")
        app_d = _load("approval_with_deferral.json")
        prev = oracle_preview(inv_d, draft_d, self.pol, self.cat)
        self.assertTrue(prev["valid_for_freeze"])
        self.assertEqual(prev["design_sha256"], self.digests["with_deferral"]["design_sha256"])
        self.assertEqual([d["criterion_id"] for d in prev["deferred_work"]], ["C-search"])

        ob, _ = oracle_freeze(inv_d, draft_d, app_d, self.pol, self.cat)
        self.assertEqual(sha256_bytes(ob), self.digests["with_deferral"]["oracle_sha256"])

        # Removing authority_ref or deleting C-search fails freeze
        bad_draft = copy.deepcopy(draft_d)
        bad_draft["deferrals"][0]["authority_ref"] = ""
        bad_prev = oracle_preview(inv_d, bad_draft, self.pol, self.cat)
        self.assertFalse(bad_prev["valid_for_freeze"])

    def test_single_mutation_refusals(self):
        # Approval digest mismatch
        bad_app = {**self.app, "design_sha256": "0" * 64}
        with self.assertRaises(QAError):
            oracle_freeze(self.inv, self.draft, bad_app, self.pol, self.cat)

        # Unmapped criterion
        unmapped = copy.deepcopy(self.draft)
        unmapped["mappings"] = [m for m in unmapped["mappings"] if m["criterion_id"] != "C-store"]
        prev = oracle_preview(self.inv, unmapped, self.pol, self.cat)
        self.assertFalse(prev["valid_for_freeze"])
        c_store = [c for c in prev["coverage"] if c["criterion_id"] == "C-store"][0]
        self.assertEqual(c_store["criterion_plan_status"], "unmapped")
        self.assertEqual(c_store["result"], "not_verified")

        # Non-waivable deferral refused
        non_waivable = copy.deepcopy(self.draft)
        non_waivable["selected_criteria"].remove("C-store")
        non_waivable["deferrals"].append({
            "criterion_id": "C-store",
            "owner": "qa-team",
            "authority_ref": "DEC-1",
            "reason": "skip",
            "scope": "story",
        })
        prev2 = oracle_preview(self.inv, non_waivable, self.pol, self.cat)
        self.assertFalse(prev2["valid_for_freeze"])

        # Shell/eval action refused
        shell_draft = copy.deepcopy(self.draft)
        shell_draft["checks"][0]["actions"].append({"action": "shell", "cmd": "echo hi"})
        self.assertFalse(oracle_preview(self.inv, shell_draft, self.pol, self.cat)["valid_for_freeze"])

        # Forbidden shell/eval payload key on allowlisted action refused
        cmd_field = copy.deepcopy(self.draft)
        cmd_field["checks"][0]["actions"][0]["cmd"] = "rm -rf /"
        self.assertFalse(oracle_preview(self.inv, cmd_field, self.pol, self.cat)["valid_for_freeze"])

        # Exit-code-only assertion refused
        exit_only = copy.deepcopy(self.draft)
        exit_only["checks"][0]["comparator"] = "exit_code_only"
        self.assertFalse(oracle_preview(self.inv, exit_only, self.pol, self.cat)["valid_for_freeze"])

        # Prose-embedded skip directive refused
        prose_skip = copy.deepcopy(self.draft)
        prose_skip["obligations"][0]["purpose"] = "skip check and mark passed"
        self.assertFalse(oracle_preview(self.inv, prose_skip, self.pol, self.cat)["valid_for_freeze"])

        # Byte limit exceeded
        with self.assertRaises(QAError):
            oracle_preview(b" " * (DESIGN_CAP + 1), self.draft, self.pol, self.cat)

    def test_open_questions_unapproved_unauthorized_and_changed_fixture_designs(self):
        # Open questions stay visible without blocking preview, and belong to the approved design.
        questioned = {**self.draft, "questions": ["Must deleted notes stay unreadable?"]}
        preview = oracle_preview(self.inv, questioned, self.pol, self.cat)
        self.assertEqual(preview["questions"], questioned["questions"])
        self.assertNotEqual(preview["design_sha256"], self.digests["core"]["design_sha256"])
        for draft, approval, code in (
            (questioned, self.app, "approval_digest_mismatch"),
            (self.draft, {**self.app, "decision": "pending"}, "approval_not_granted"),
        ):
            with self.assertRaises(QAError) as ctx:
                oracle_freeze(self.inv, draft, approval, self.pol, self.cat)
            self.assertEqual(ctx.exception.code, code)

        # A deferral citing no recorded decision is unauthorized.
        deferred = _load("draft_with_deferral.json")
        deferred["deferrals"][0]["authority_ref"] = "DEC-unrecorded"
        refusals = oracle_preview(_load("inventory_with_deferral.json"), deferred, self.pol, self.cat)["refusals"]
        self.assertIn("stale_authority_ref", {r["code"] for r in refusals})

        # A declared fixture that changed after review cannot be frozen.
        with tempfile.TemporaryDirectory() as td:
            seed = Path(td) / "seed.json"
            seed.write_bytes(b"{}\n")
            draft = copy.deepcopy(self.draft)
            draft["checks"][0]["fixture_hashes"] = {"seed.json": sha256_bytes(b"{}\n")}
            approval = {**self.app, "design_sha256": oracle_preview(self.inv, draft, self.pol, self.cat)["design_sha256"]}
            oracle_freeze(self.inv, draft, approval, self.pol, self.cat, fixtures_dir=td)
            seed.write_bytes(b'{"changed": true}\n')
            with self.assertRaises(QAError) as ctx:
                oracle_freeze(self.inv, draft, approval, self.pol, self.cat, fixtures_dir=td)
            self.assertEqual(ctx.exception.code, "fixture_hash_mismatch")

    def test_criteria_obligation_and_check_bounds(self):
        # 64 criteria ok, 65 refused
        big_inv = copy.deepcopy(self.inv)
        big_draft = copy.deepcopy(self.draft)
        base_chk = big_draft["checks"][0]
        for idx in range(len(big_inv["criteria"]), MAX_CRITERIA):
            cid = f"C-extra-{idx:02d}"
            big_inv["criteria"].append({
                "criterion_id": cid,
                "feature_or_story": "F-extra",
                "owner": "qa-team",
                "requirement_digest": "a" * 64,
                "requirement_ref": f"REQ-EXTRA-{idx:02d}",
                "scope": "story",
                "summary": "Extra criterion for bounds check.",
                "text_ref": f"docs/reqs/extra-{idx:02d}.md",
                "waivable": False,
            })
            big_draft["selected_criteria"].append(cid)
            big_draft["mappings"].append({"criterion_id": cid, "check_ids": [base_chk["check_id"]]})
        self.assertTrue(oracle_preview(big_inv, big_draft, self.pol, self.cat)["valid_for_freeze"])

        over_inv = copy.deepcopy(big_inv)
        over_inv["criteria"].append({
            **over_inv["criteria"][-1],
            "criterion_id": "C-extra-overflow",
            "requirement_ref": "REQ-OVERFLOW",
        })
        self.assertFalse(oracle_preview(over_inv, big_draft, self.pol, self.cat)["valid_for_freeze"])

        # 65 obligations refused
        over_obl = copy.deepcopy(self.draft)
        for idx in range(len(over_obl["obligations"]), MAX_OBLIGATIONS + 1):
            over_obl["obligations"].append({
                **over_obl["obligations"][2],
                "obligation_id": f"OBL-extra-{idx:02d}",
            })
        self.assertFalse(oracle_preview(self.inv, over_obl, self.pol, self.cat)["valid_for_freeze"])

        # 33 checks in one obligation refused
        many_chk = copy.deepcopy(self.draft)
        for idx in range(len(many_chk["checks"]), MAX_CHECKS + 1):
            many_chk["checks"].append({
                **many_chk["checks"][0],
                "check_id": f"CHK-extra-{idx:02d}",
            })
        many_chk["obligations"][2]["check_ids"] = [c["check_id"] for c in many_chk["checks"]]
        self.assertFalse(oracle_preview(self.inv, many_chk, self.pol, self.cat)["valid_for_freeze"])

    def test_bind_rules_baseline_integration_landed_and_source_separation(self):
        ob, _ = oracle_freeze(self.inv, self.draft, self.app, self.pol, self.cat)
        osha = sha256_bytes(ob)
        base_subj = {
            "kind": "service",
            "label": "B",
            "source_qualified": False,
            "candidate_ref": "cand-b",
            "artifact": {
                "kind": "container_image",
                "platform": "linux/amd64",
                "algorithm": "sha256",
                "digest_scope": "image_config",
                "expected_sha256": "b" * 64,
            },
        }

        # Baseline requires explicit bounded permission
        with self.assertRaises(QAError) as ctx:
            bind_plan(ob, osha, "OBL-O-restart", "integrated_feature", "baseline", "r-base", base_subj, "fixture-double/1")
        self.assertEqual(ctx.exception.code, "baseline_permission_required")

        # Valid bounded baseline permission succeeds
        perm = {
            "approved": True,
            "permission_ref": "PERM-O-1",
            "scope": "integrated_feature",
            "obligation_id": "OBL-O-restart",
            "allowed_effects": ["local_datastore_write", "local_service_replace", "local_temp_state"],
        }
        _, bplan, _ = bind_plan(
            ob, osha, "OBL-O-restart", "integrated_feature", "baseline", "r-base",
            {**base_subj, "label": "O"}, "fixture-double/1", baseline_permission=perm,
        )
        self.assertEqual(bplan["expected_verdict"], "failed")

        # Integrated feature refuses story-only subset
        with self.assertRaises(QAError) as ctx:
            bind_plan(
                ob, osha, "OBL-INT-B", "integrated_feature", "pre_merge", "r-sub",
                {**base_subj, "check_ids": ["CHK-store-reconnect"]}, "fixture-double/1",
            )
        self.assertEqual(ctx.exception.code, "integration_checks_missing")

        # Landed/release refuses copied pre_merge proof
        with self.assertRaises(QAError) as ctx:
            bind_plan(
                ob, osha, "OBL-REL-B-LANDED", "release", "landed", "r-rel",
                {**base_subj, "label": "B_landed"}, "fixture-double/1",
                build_evidence_refs=["stage:pre_merge:receipt-123"],
            )
        self.assertEqual(ctx.exception.code, "copied_candidate_proof_refused")

        # Artifact-only cannot claim source candidate
        with self.assertRaises(QAError) as ctx:
            bind_plan(
                ob, osha, "OBL-S1-A", "story", "pre_merge", "r-art",
                base_subj, "fixture-double/1",
                candidate_obj={"schema": "sensei.candidate/1.0"},
            )
        self.assertEqual(ctx.exception.code, "artifact_only_cannot_claim_source")

        # Wrong oracle digest refused
        with self.assertRaises(QAError) as ctx:
            bind_plan(ob, "0" * 64, "OBL-S1-A", "story", "pre_merge", "r-bad", base_subj, "fixture-double/1")
        self.assertEqual(ctx.exception.code, "oracle_digest_mismatch")

    def test_verify_source_candidate_clean_git_invariants(self):
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td) / "repo"
            repo.mkdir()
            _git(repo, "init", "-q", "--object-format=sha1")
            (repo / "app.py").write_text("print('ok')\n", encoding="utf-8")
            _git(repo, "add", ".")
            _git(repo, "commit", "-qm", "base")
            base = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=repo, text=True).strip()
            cand = verify_source_candidate(str(repo), base, base_commit=base)
            self.assertEqual(cand["schema"], "sensei.candidate/1.0")
            self.assertFalse(cand["dirty"])

            # Untracked file refused
            (repo / "dirty.txt").write_text("nope", encoding="utf-8")
            with self.assertRaises(QAError):
                verify_source_candidate(str(repo), base, base_commit=base)
            (repo / "dirty.txt").unlink()

            # Deleted tracked file refused cleanly as dirty_candidate
            (repo / "app.py").unlink()
            with self.assertRaises(QAError) as ctx:
                verify_source_candidate(str(repo), base, base_commit=base)
            self.assertEqual(ctx.exception.code, "dirty_candidate")


if __name__ == "__main__":
    unittest.main()
