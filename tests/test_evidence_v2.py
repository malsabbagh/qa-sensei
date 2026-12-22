"""Tests for #19 Stage 1 provenance, evidence verifier, captures, Markdown rendering, gate, and v2 CLI."""
import copy
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

from qasensei_v2.common import (
    MAX_CHECKS,
    MAX_TOP_LEVEL_REFS,
    QAError,
    canon,
    normalized_sha,
    sha256_bytes,
)
from qasensei_v2.evidence import (
    build_report_v2,
    check_manager_projection,
    export_v2,
    gate_v2,
    inspect_captures,
    render_markdown_v2,
    run_v2_plan,
    verify_export_v2,
)
from qasensei_v2.oracle import bind_plan, oracle_freeze
from qasensei_v2.provenance import (
    create_linked_verification,
    evaluate_provenance,
    verify_linked_verification,
)
from qualify_invoice import CLI

ROOT = Path(__file__).resolve().parent.parent
NOTES_V2 = ROOT / "fixtures" / "notes-v2"


def _load(name):
    return json.loads((NOTES_V2 / name).read_bytes())


def _cli(*args, expect=0):
    proc = subprocess.run([str(CLI), *args], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    if expect is not None and proc.returncode != expect:
        raise AssertionError(f"CLI {args} exited {proc.returncode} != {expect}\nstdout={proc.stdout}\nstderr={proc.stderr}")
    return proc


def _trusted_policy():
    return {
        "policy_id": "pol-notes-v2",
        "trusted_producers": ["code-sensei"],
        "trusted_builders": ["builder-linux-amd64"],
        "allowed_attestation_prefixes": ["attest://code-sensei/"],
        "require_authenticated": True,
    }


def _subject_meta(stage="pre_merge", op="op-1"):
    return {
        "repository": "/repos/notes",
        "base_commit": "1" * 40,
        "commit": "2" * 40,
        "tree": "3" * 40,
        "diff_sha256": "4" * 64,
        "recipe_sha256": "5" * 64,
        "materials_sha256": "6" * 64,
        "builder_id": "builder-linux-amd64",
        "builder_profile": "docker-buildkit/1",
        "platform": "linux/amd64",
        "stage": stage,
        "operation_id": op,
    }


def _build_receipt(output_sha="a" * 64, stage="pre_merge", op="op-1"):
    return {
        "schema": "sensei.code.build-receipt/1.0",
        "producer": "code-sensei",
        "operation_id": op,
        "receipt_id": f"br-{op}",
        "plan_sha256": "7" * 64,
        "revision": "rev-1",
        "scope": "integrated_feature",
        "stage": stage,
        "repository": "/repos/notes",
        "base_commit": "1" * 40,
        "commit": "2" * 40,
        "tree": "3" * 40,
        "diff_sha256": "4" * 64,
        "recipe_sha256": "5" * 64,
        "materials_sha256": "6" * 64,
        "builder_id": "builder-linux-amd64",
        "builder_profile": "docker-buildkit/1",
        "platform": "linux/amd64",
        "output_kind": "container_image",
        "digest_algorithm": "sha256",
        "digest_scope": "image_config",
        "output_sha256": output_sha,
        "authenticated": True,
        "attestation_ref": f"attest://code-sensei/{op}",
        "created_at": "2026-12-20T00:00:00Z",
    }


def _observed(obs_sha="a" * 64, platform="linux/amd64", scope="image_config"):
    return {
        "kind": "container_image",
        "os_arch": platform,
        "algorithm": "sha256",
        "digest_scope": scope,
        "observed_artifact_sha256": obs_sha,
        "reason": None if obs_sha else "inspection_unavailable",
    }


class EvidenceV2Tests(unittest.TestCase):
    def setUp(self):
        self.inv = _load("inventory.json")
        self.draft = _load("draft.json")
        self.pol = _load("policy.json")
        self.cat = _load("catalog.json")
        self.app = _load("approval.json")
        self.oracle_bytes, _ = oracle_freeze(self.inv, self.draft, self.app, self.pol, self.cat)
        self.oracle_sha = sha256_bytes(self.oracle_bytes)

    def _bind(self, obligation_id="OBL-INT-B", scope="integrated_feature", stage="pre_merge", label="B", run_key="run-1"):
        subj = {
            "kind": "service",
            "label": label,
            "source_qualified": False,
            "candidate_ref": f"cand-{label}",
            "artifact": {
                "kind": "container_image",
                "platform": "linux/amd64",
                "algorithm": "sha256",
                "digest_scope": "image_config",
                "expected_sha256": "a" * 64,
            },
        }
        return bind_plan(
            self.oracle_bytes, self.oracle_sha, obligation_id, scope, stage, run_key, subj, "fixture-double/1",
            task_id="task-qa", suite="notes-v2",
        )

    def test_provenance_truth_table_all_rows_and_conflicts(self):
        pol = _trusted_policy()
        subj = _subject_meta()

        # Row 1: absent observation / missing receipt / incomparable -> (None, unverified)
        r1 = evaluate_provenance(_observed(None), _build_receipt(), pol, subj, "pre_merge", "op-1")
        self.assertIsNone(r1["artifact_match"])
        self.assertEqual(r1["lineage_status"], "unverified")
        self.assertFalse(r1["lineage_verified"])

        r1b = evaluate_provenance(_observed(), None, pol, subj, "pre_merge", "op-1")
        self.assertIsNone(r1b["artifact_match"])
        self.assertEqual(r1b["lineage_status"], "unverified")

        r1c = evaluate_provenance(_observed(scope="archive"), _build_receipt(), pol, subj, "pre_merge", "op-1")
        self.assertIsNone(r1c["artifact_match"])
        self.assertEqual(r1c["lineage_status"], "unverified")

        # Row 2: equal bytes but untrusted/unauthenticated/missing derivation -> (True, unverified)
        unauth = {**_build_receipt(), "authenticated": False}
        r2 = evaluate_provenance(_observed(), unauth, pol, subj, "pre_merge", "op-1")
        self.assertTrue(r2["artifact_match"])
        self.assertEqual(r2["lineage_status"], "unverified")

        missing_der = {**_build_receipt(), "recipe_sha256": ""}
        r2b = evaluate_provenance(_observed(), missing_der, pol, subj, "pre_merge", "op-1")
        self.assertTrue(r2b["artifact_match"])
        self.assertEqual(r2b["lineage_status"], "unverified")

        # Row 3: different bytes -> (False, mismatch); equal bytes + material conflict -> (True, mismatch)
        r3 = evaluate_provenance(_observed("b" * 64), _build_receipt("a" * 64), pol, subj, "pre_merge", "op-1")
        self.assertFalse(r3["artifact_match"])
        self.assertEqual(r3["lineage_status"], "mismatch")

        mat_conflict = {**_build_receipt(), "materials_sha256": "f" * 64}
        r3b = evaluate_provenance(_observed(), mat_conflict, pol, subj, "pre_merge", "op-1")
        self.assertTrue(r3b["artifact_match"])
        self.assertEqual(r3b["lineage_status"], "mismatch")

        # Copied pre_merge receipt for landed stage -> mismatch even with equal bytes!
        r3c = evaluate_provenance(_observed(), _build_receipt(stage="pre_merge"), pol, _subject_meta(stage="landed"), "landed", "op-1")
        self.assertTrue(r3c["artifact_match"])
        self.assertEqual(r3c["lineage_status"], "mismatch")

        # Row 4: equal bytes + full trusted derivation -> (True, verified)
        r4 = evaluate_provenance(_observed(), _build_receipt(), pol, subj, "pre_merge", "op-1")
        self.assertTrue(r4["artifact_match"])
        self.assertEqual(r4["lineage_status"], "verified")
        self.assertTrue(r4["lineage_verified"])

    def test_pure_python_wheel_platform_compatibility(self):
        pol = _trusted_policy()
        sha = "a" * 64

        def _wheel_rc(platform="py3-none-any"):
            return {
                **_build_receipt(output_sha=sha),
                "output_kind": "wheel",
                "platform": platform,
                "digest_scope": "wheel_archive",
            }

        def _wheel_subj(platform="py3-none-any"):
            return {
                **_subject_meta(),
                "platform": platform,
            }

        def _wheel_obs(wheel_filename=None, os_arch="darwin/arm64", kind="wheel", scope="wheel_archive"):
            obs = {
                "kind": kind,
                "os_arch": os_arch,
                "algorithm": "sha256",
                "digest_scope": scope,
                "observed_artifact_sha256": sha,
            }
            if wheel_filename is not None:
                obs["image_details"] = {"wheel_filename": wheel_filename}
            return obs

        # Pure-Python py3-none-any wheel observed on darwin/arm64 matches py3-none-any.
        res_py3 = evaluate_provenance(
            _wheel_obs("notes_cli-1.0.0-py3-none-any.whl"),
            _wheel_rc("py3-none-any"),
            pol,
            _wheel_subj("py3-none-any"),
            "pre_merge",
            "op-1",
        )
        self.assertTrue(res_py3["artifact_match"])
        self.assertEqual(res_py3["lineage_status"], "verified")
        self.assertTrue(res_py3["lineage_verified"])

        # Real installed-package/1 and Code build-receipt/1.0 emit kind "python_wheel".
        res_python_wheel = evaluate_provenance(
            _wheel_obs("notes_cli-1.0.0-py3-none-any.whl", kind="python_wheel"),
            {**_wheel_rc("py3-none-any"), "output_kind": "python_wheel"},
            pol,
            _wheel_subj("py3-none-any"),
            "pre_merge",
            "op-1",
        )
        self.assertTrue(res_python_wheel["artifact_match"])
        self.assertEqual(res_python_wheel["lineage_status"], "verified")
        self.assertTrue(res_python_wheel["lineage_verified"])

        # py2.py3-none-any exact match.
        res_py23 = evaluate_provenance(
            _wheel_obs("notes_cli-1.0.0-py2.py3-none-any.whl"),
            _wheel_rc("py2.py3-none-any"),
            pol,
            _wheel_subj("py2.py3-none-any"),
            "pre_merge",
            "op-1",
        )
        self.assertTrue(res_py23["artifact_match"])
        self.assertEqual(res_py23["lineage_status"], "verified")

        # none-any and any match any -none-any.whl filename.
        for plat in ("none-any", "any"):
            res_any = evaluate_provenance(
                _wheel_obs("notes_cli-1.0.0-py3-none-any.whl"),
                _wheel_rc(plat),
                pol,
                _wheel_subj(plat),
                "pre_merge",
                "op-1",
            )
            self.assertTrue(res_any["artifact_match"])
            self.assertEqual(res_any["lineage_status"], "verified")

        # Mismatched py2.py3 wheel vs py3-none-any receipt fails closed.
        res_tag_mismatch = evaluate_provenance(
            _wheel_obs("notes_cli-1.0.0-py2.py3-none-any.whl"),
            _wheel_rc("py3-none-any"),
            pol,
            _wheel_subj("py3-none-any"),
            "pre_merge",
            "op-1",
        )
        self.assertIsNone(res_tag_mismatch["artifact_match"])
        self.assertEqual(res_tag_mismatch["lineage_status"], "unverified")
        self.assertEqual(res_tag_mismatch["lineage_reason"], "incomparable_artifact_representation")

        # Platform-specific wheel vs py3-none-any receipt fails closed.
        res_plat_wheel = evaluate_provenance(
            _wheel_obs("notes_cli-1.0.0-cp314-cp314-macosx_15_0_arm64.whl"),
            _wheel_rc("py3-none-any"),
            pol,
            _wheel_subj("py3-none-any"),
            "pre_merge",
            "op-1",
        )
        self.assertIsNone(res_plat_wheel["artifact_match"])
        self.assertEqual(res_plat_wheel["lineage_status"], "unverified")
        self.assertEqual(res_plat_wheel["lineage_reason"], "incomparable_artifact_representation")

        # Missing wheel_filename fails closed.
        res_no_filename = evaluate_provenance(
            _wheel_obs(None),
            _wheel_rc("py3-none-any"),
            pol,
            _wheel_subj("py3-none-any"),
            "pre_merge",
            "op-1",
        )
        self.assertIsNone(res_no_filename["artifact_match"])
        self.assertEqual(res_no_filename["lineage_status"], "unverified")
        self.assertEqual(res_no_filename["lineage_reason"], "incomparable_artifact_representation")

        # Non-wheel artifact with mismatched os_arch vs platform fails closed.
        res_non_wheel = evaluate_provenance(
            _observed(platform="darwin/arm64", scope="image_config"),
            {**_build_receipt(output_sha=sha), "platform": "py3-none-any"},
            pol,
            {**_subject_meta(), "platform": "py3-none-any"},
            "pre_merge",
            "op-1",
        )
        self.assertIsNone(res_non_wheel["artifact_match"])
        self.assertEqual(res_non_wheel["lineage_status"], "unverified")
        self.assertEqual(res_non_wheel["lineage_reason"], "incomparable_artifact_representation")

    def test_captures_precedence_tampered_over_absent_and_limits(self):
        with tempfile.TemporaryDirectory() as td:
            caps = Path(td) / "caps"
            caps.mkdir()
            good = b"png-bytes"
            (caps / "shot.png").write_bytes(good)
            decl = [{
                "capture_id": "cap-1",
                "role": "confirmation",
                "rel_path": "shot.png",
                "media_type": "image/png",
                "size": len(good),
                "sha256": sha256_bytes(good),
                "optional": True,
            }]
            self.assertEqual(inspect_captures(str(caps), decl)[0], "complete")
            # Missing optional -> absent
            empty = Path(td) / "empty"
            empty.mkdir()
            self.assertEqual(inspect_captures(str(empty), decl)[0], "absent")
            # Tampered beats absent
            (caps / "shot.png").write_bytes(b"altered")
            decl_both = decl + [{
                "capture_id": "cap-2",
                "role": "lookup",
                "rel_path": "missing.png",
                "media_type": "image/png",
                "size": 10,
                "sha256": "c" * 64,
                "optional": True,
            }]
            self.assertEqual(inspect_captures(str(caps), decl_both)[0], "tampered")

    def test_full_cli_roundtrip_relocated_double_readback_and_linked_verification(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            producer = root / "producer"
            producer.mkdir()
            pb, _, psha = self._bind()
            plan_path = producer / "plan.json"
            plan_path.write_bytes(pb)
            bundle = producer / "bundle"
            caps = producer / "captures"
            caps.mkdir()
            out_dir = producer / "out"
            out_dir.mkdir()

            _cli("run", "--format", "2", "--plan", str(plan_path), "--plan-sha256", psha, "--out", str(bundle), "--captures-dir", str(caps))
            md_path = out_dir / "report.md"
            rep_cli = _cli("report", "--format", "2", "--bundle", str(bundle), "--captures-dir", str(caps), "--render-out", str(md_path))
            self.assertEqual(json.loads(rep_cli.stdout)["verdict"], "passed")
            # No overwrite on Markdown render
            _cli("report", "--format", "2", "--bundle", str(bundle), "--render-out", str(md_path), expect=2)
            # Refuses rendering Markdown inside bundle directory
            _cli("report", "--format", "2", "--bundle", str(bundle), "--render-out", str(bundle / "report.md"), expect=2)

            transfer = producer / "transfer"
            receipt = producer / "build-receipt.json"
            policy = producer / "policy.json"
            operation_id = json.loads(rep_cli.stdout)["operation_id"]
            receipt.write_bytes(canon(_build_receipt(op=operation_id)))
            policy.write_bytes(canon(_trusted_policy()))
            pins = ("--task-id", "task-qa", "--suite", "notes-v2")
            _cli(
                "export", "--format", "2", "--bundle", str(bundle),
                "--out", str(transfer), "--build-receipt", str(receipt),
                "--policy", str(policy), *pins,
            )
            exp_bytes = (transfer / "export.json").read_bytes()
            exp_sha = sha256_bytes(exp_bytes)
            explicit_export = out_dir / "export.json"
            explicit_report = out_dir / "report.json"
            _cli(
                "export", "--format", "2", "--bundle", str(bundle),
                "--out", str(explicit_export), "--report-out", str(explicit_report),
                "--build-receipt", str(receipt), "--policy", str(policy), *pins,
            )
            self.assertEqual(explicit_export.read_bytes(), exp_bytes)
            self.assertEqual(explicit_report.read_bytes(), (transfer / "report.json").read_bytes())

            # Move the completed bundle and exported files, not the producer.
            reloc = root / "offline"
            reloc.mkdir()
            shutil.copytree(bundle, reloc / "bundle")
            shutil.copytree(transfer, reloc / "transfer")
            shutil.copy2(receipt, reloc / receipt.name)
            shutil.copy2(policy, reloc / policy.name)
            shutil.rmtree(producer)

            def retained_files():
                return {p.relative_to(reloc): p.read_bytes()
                        for p in reloc.rglob("*") if p.is_file()}

            retained = retained_files()
            exp_path = reloc / "transfer" / "export.json"
            rep_path = reloc / "transfer" / "report.json"
            common = (
                "--bundle", str(reloc / "bundle"),
                "--build-receipt", str(reloc / receipt.name),
                "--policy", str(reloc / policy.name), *pins,
            )
            prefix = ("verify-export", "--format", "2")
            verify = (*prefix, "--export", str(exp_path), *common)
            for _ in range(2):
                ver = _cli(*verify, "--export-sha256", exp_sha)
                self.assertEqual(ver.stdout.encode("utf-8"), exp_bytes)
                self.assertEqual(retained_files(), retained)

            self.assertEqual(json.loads(rep_path.read_bytes())["verdict"], "passed")
            self.assertIn("invalid_arguments", _cli(*verify, expect=2).stdout)
            self.assertIn("export_sha256_mismatch", _cli(
                *verify, "--export-sha256", "0" * 64, expect=2).stdout)
            self.assertIn("unsafe_path", _cli(
                *prefix, "--export", str(exp_path.parent), "--export-sha256",
                exp_sha, *common, expect=2).stdout)
            self.assertEqual(retained_files(), retained)

            # Linked verification does not mutate original export/report
            rep_obj = json.loads(rep_path.read_bytes())
            ver_path = reloc / "verification.json"
            _, ver_obj = create_linked_verification(
                export_bytes=exp_bytes,
                report_obj=rep_obj,
                build_receipt=_build_receipt(op=rep_obj["operation_id"]),
                trusted_policy=_trusted_policy(),
                expected_subject=_subject_meta(op=rep_obj["operation_id"]),
                expected_stage="pre_merge",
                expected_operation=rep_obj["operation_id"],
                out_path=str(ver_path),
            )
            self.assertTrue(ver_obj["lineage_verified"])
            verify_linked_verification(
                ver_obj,
                export_bytes=exp_bytes,
                report_obj=rep_obj,
                expected_subject=_subject_meta(op=rep_obj["operation_id"]),
                expected_stage="pre_merge",
                expected_operation=rep_obj["operation_id"],
                build_receipt=_build_receipt(op=rep_obj["operation_id"]),
                trusted_policy=_trusted_policy(),
            )
            self.assertEqual(exp_path.read_bytes(), exp_bytes)

    def test_gate_exit_rules_failure_plus_unresolved_cleanup_and_lineage_modes(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            pb, pdict, _ = self._bind(run_key="run-fail-hold")
            pdict["checks"][0]["setup"]["fixture_mode"] = "expected_mismatch"
            pdict["checks"][1]["setup"]["fixture_mode"] = "unresolved_cleanup"
            mod_bytes = canon(pdict)
            plan_path = root / "plan.json"
            plan_path.write_bytes(mod_bytes)
            bundle = root / "bundle"
            rc, code = run_v2_plan(str(plan_path), sha256_bytes(mod_bytes), str(bundle))
            self.assertEqual(code, 0)
            self.assertEqual(rc["verdict"], "failed")
            self.assertEqual(rc["cleanup_status"], "unresolved")

            rep = build_report_v2(str(bundle))
            # Failure + unresolved cleanup yields exit 2 and preserves BOTH facts
            dec = gate_v2(rep, require_lineage=True)
            self.assertEqual(dec["exit_code"], 2)
            self.assertEqual(dec["verdict"], "failed")
            self.assertEqual(dec["cleanup_status"], "unresolved")
            self.assertIn("unresolved_cleanup", dec["reasons"])
            self.assertIn("required_check_failed", dec["reasons"])

            # Clean failure without holds yields exit 1 under --allow-unverified-lineage
            pdict2 = json.loads(pb)
            pdict2["run_key"] = "run-clean-fail"
            pdict2["checks"][0]["setup"]["fixture_mode"] = "expected_mismatch"
            b2 = canon(pdict2)
            p2 = root / "plan2.json"
            p2.write_bytes(b2)
            run_v2_plan(str(p2), sha256_bytes(b2), str(root / "b2"))
            rep2 = build_report_v2(str(root / "b2"))
            dec2 = gate_v2(rep2, require_lineage=False, allow_unverified_lineage=True)
            self.assertEqual(dec2["exit_code"], 1)
            self.assertEqual(dec2["verdict"], "failed")
            self.assertFalse(dec2["source_qualified"])

            # verify-export exits 0 even on failed verdict
            eb, _, _, _ = export_v2(str(root / "b2"), str(root / "exp2.json"), report_out=str(root / "rep2.json"), task_id="t", suite="s")
            _cli(
                "verify-export", "--format", "2",
                "--export", str(root / "exp2.json"),
                "--export-sha256", sha256_bytes(eb),
                "--bundle", str(root / "b2"),
                "--report", str(root / "rep2.json"),
                expect=0,
            )

            # Conflicting gate lineage flags exit 2
            _cli("gate", "--format", "2", "--bundle", str(root / "b2"), "--require-lineage", "--allow-unverified-lineage", expect=2)

            # Unsupported format exits 2
            _cli("report", "--format", "9", "--bundle", str(root / "b2"), expect=2)

    def test_markdown_escaping_and_top_level_ref_limit(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            pb, _, psha = self._bind(run_key="run-md")
            p = root / "plan.json"
            p.write_bytes(pb)
            run_v2_plan(str(p), psha, str(root / "bundle"))
            rep = build_report_v2(str(root / "bundle"))
            rep["conflicts"] = ["<script>alert(1)</script> ![x](https://evil.example/a.png)"]
            md = render_markdown_v2(rep)
            self.assertNotIn("<script>", md)
            self.assertIn("&lt;script&gt;", md)

            # Exact 16 accepted / 17 refused top-level refs in projection and export_v2.
            def _mk_ref(role, locator):
                return {"role": role, "producer": "qasensei", "media_type": "application/json", "locator": locator, "bytes": 1, "sha256": "a" * 64}

            roots = {
                "report_ref": _mk_ref("report", "report.json"),
                "manifest_ref": _mk_ref("manifest", "bundle/manifest.json"),
                "receipt_ref": _mk_ref("receipt", "bundle/receipt.json"),
                "marker_ref": _mk_ref("marker", "bundle/COMPLETE"),
            }
            deps_12 = [_mk_ref(f"d{i}", f"d{i}.json") for i in range(MAX_TOP_LEVEL_REFS - 4)]
            deps_13 = [*deps_12, _mk_ref("d12", "d12.json")]
            ok_16 = check_manager_projection(rep, {**roots, "dependencies": deps_12})
            self.assertTrue(ok_16["representable"])
            self.assertEqual(ok_16["top_level_ref_count"], 16)
            self.assertEqual(ok_16["reasons"], [])

            bad_17 = check_manager_projection(rep, {**roots, "dependencies": deps_13})
            self.assertFalse(bad_17["representable"])
            self.assertEqual(bad_17["top_level_ref_count"], 17)
            self.assertEqual(bad_17["reasons"], ["top_level_ref_limit_exceeded"])

            out_17 = root / "out-17"
            with self.assertRaises(QAError) as ctx_17:
                export_v2(str(root / "bundle"), str(out_17), extra_dependencies=deps_13)
            self.assertEqual(ctx_17.exception.code, "top_level_ref_limit_exceeded")
            self.assertFalse((out_17 / "export.json").exists())
            self.assertFalse((out_17 / "report.json").exists())

            out_16 = root / "out-16"
            _, exp_16, _, _ = export_v2(str(root / "bundle"), str(out_16), extra_dependencies=deps_12)
            self.assertEqual(exp_16["top_level_ref_count"], 16)
            self.assertEqual(len(exp_16["dependencies"]), 12)
            self.assertTrue((out_16 / "export.json").is_file())

    def test_capabilities_v2_cli_preserves_v1_default(self):
        v1 = json.loads(_cli("capabilities", "--json").stdout)
        self.assertEqual(v1["schema"], "sensei.qa.capabilities/1.0")
        v2 = json.loads(_cli("capabilities", "--profiles", "--json").stdout)
        self.assertEqual(v2["schema"], "sensei.qa.capabilities/2.0")
        self.assertIn("fixture-double/1", {p["id"] for p in v2["profiles"]})

        # Schema v2 CLI
        sv2 = json.loads(_cli("schema", "--format", "2", "export-v2").stdout)
        self.assertEqual(sv2["$id"], "urn:qasensei:schema:2.0:export-v2")


if __name__ == "__main__":
    unittest.main()
