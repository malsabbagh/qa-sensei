"""#85 deterministic consumer, independent oracle and evidence controls."""
from copy import deepcopy
from pathlib import Path
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from qasensei_v2.architecture.design import freeze, preview, verify_frozen
from qasensei_v2.architecture.execution import _check, _plan, _project, _subject, run, verify
from qasensei_v2.architecture.intake import audit_refs, inventory, obligation, validate_baseline
from qasensei_v2.common import QAError, canon, normalized_sha as digest, sha256_bytes

ROOT = Path(__file__).resolve().parents[1]
FIX = ROOT / "fixtures/architecture"
GOLD = FIX / "review-v1"


class PilotHistoryTests(unittest.TestCase):
    def test_landing_merges_only_corrected_tree_and_preserves_fault_branch(self):
        import qualify_architecture as pilot

        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            pilot.git(repo, "init", "-q")
            command = repo / "qasensei.py"
            clean = "def cmd_schema(a):\n    emit(standalone(a.name))\n    return 0\n"
            command.write_text(clean)
            pilot.git(repo, "add", "--", "qasensei.py")
            pilot.git(repo, "commit", "-qm", "Baseline")
            history = {}
            for label, stage, observed in pilot.revisions(repo):
                head = pilot.git(repo, "rev-parse", "HEAD").decode().strip()
                parents = pilot.git(repo, "show", "-s", "--format=%P", head).decode().split()
                self.assertEqual(pilot.git(repo, "status", "--porcelain"), b"")
                history[label] = (stage, observed, head, parents, command.read_text())
            self.assertEqual({k: v[:2] for k, v in history.items()}, {
                "original": ("pre_merge", "null"), "conforming": ("pre_merge", "object"),
                "faulted": ("pre_merge", "array"), "landed": ("landed", "object")})
            original, corrected, faulted, landed = history.values()
            self.assertEqual(len({v[2] for v in history.values()}), 4)
            self.assertEqual(corrected[3], [original[2]])
            self.assertEqual(faulted[3], [corrected[2]])
            self.assertEqual(landed[3], [original[2], corrected[2]])
            self.assertIn("import manager_sensei", original[4])
            self.assertIn("'type': 'array'", faulted[4])
            self.assertEqual(corrected[4], clean)
            self.assertEqual(landed[4], clean)


def read(path):
    return json.loads(path.read_bytes())


def pair(name):
    return read(GOLD / f"{name}.request.json"), read(GOLD / f"{name}.report.json")


def seal(report):
    report.pop("report_digest")
    report["report_digest"] = digest(report)
    return report


def cli(*args, expected=0):
    exe = os.environ.get("QA_SENSEI_CLI") or shutil.which("qa-sensei")
    command = [exe] if exe else [sys.executable, str(ROOT / "qasensei.py")]
    proc = subprocess.run([*command, "architecture", *args], capture_output=True, timeout=30)
    if proc.returncode != expected:
        raise AssertionError((proc.stdout, proc.stderr))
    return json.loads(proc.stdout)


class ArchitectureAdmission(unittest.TestCase):
    def test_all_golden_pairs_and_rename(self):
        inventories = {}
        for name in ("absent", "clean", "drift", "renamed", "boundary", "partial", "before", "expiry"):
            request, report = pair(name)
            obj = inventory(request["baseline"], request["baseline_digest"], request["snapshot"],
                            request=request, report=report)
            self.assertEqual(obj["inventory_only"], name == "absent")
            inventories[name] = obj
            self.assertEqual(sum(len(row["finding_ids"]) for row in obj["rules"]), len(report["findings"]))
        self.assertEqual(inventories["renamed"]["rules"][0]["obligation_id"],
                         inventories["drift"]["rules"][0]["obligation_id"])
        self.assertNotEqual(inventories["renamed"]["rules"][0]["finding_ids"],
                            inventories["drift"]["rules"][0]["finding_ids"])

    def test_inventory_request_without_baseline_still_pins_snapshot(self):
        request, report = pair("absent")
        vector = request["snapshot"]
        self.assertEqual(audit_refs(None, vector, request, report), {})
        with self.assertRaises(QAError):
            audit_refs(None, [dict(vector[0], tree="a" * 40)], request, report)
        with self.assertRaises(QAError):
            audit_refs(None, vector, request, seal(dict(report, findings=pair("drift")[1]["findings"])))

    def test_missing_input_preserves_exception_type(self):
        with tempfile.TemporaryDirectory() as td:
            error = cli("inventory", "--snapshot", Path(td) / "missing.json", expected=2)
            self.assertIn("FileNotFoundError", json.dumps(error))

    def test_expiry_replay_and_stale_exception(self):
        before, old = pair("before")
        expiry, current = pair("expiry")
        self.assertEqual(before["baseline"], expiry["baseline"])
        self.assertEqual(before["snapshot"], expiry["snapshot"])
        self.assertEqual(old["findings"][0]["disposition"], "approved_exception")
        self.assertEqual(current["findings"][0]["disposition"], "confirmed_drift")
        current["findings"] = old["findings"]
        with self.assertRaises(QAError):
            audit_refs(expiry["baseline"], expiry["snapshot"], expiry, seal(current))
        self.assertTrue(audit_refs(before["baseline"], before["snapshot"], before, old))

    def test_direct_and_producer_cli_pins(self):
        request, report = pair("drift")
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "vector.json"
            path.write_bytes(canon(request["snapshot"]))
            common = ["inventory", "--snapshot", path]
            direct = [*common, "--baseline", GOLD / "baseline.json"]
            self.assertTrue(cli(*direct)["inventory_only"])
            approved = ["--approved-baseline", request["baseline_digest"]]
            self.assertFalse(cli(*direct, *approved)["inventory_only"])
            inputs = []
            for key in ("request", "report"):
                f = GOLD / f"drift.{key}.json"
                inputs.extend([f"--{key}", f, f"--{key}-sha256", sha256_bytes(f.read_bytes())])
            result = cli(*common, *approved, *inputs)
            self.assertEqual(result["rules"][0]["finding_ids"], [report["findings"][0]["finding_id"]])
            cli(*common, *inputs[:-1], "a" * 64, expected=2)
            cli(*common, *inputs[4:], expected=2)
            null = Path(td) / "null.json"
            null.write_bytes(b"null")
            cli(*common, *inputs[:4], "--report", null, "--report-sha256", sha256_bytes(b"null"), expected=2)
            cli(*common, *inputs, "--manager", null, "--manager-sha256", sha256_bytes(b"null"), expected=2)
            cli(*common, *inputs[:-2], expected=2)
            cli(*direct, "--approved-baseline", "0" * 64, expected=2)
            cli(*direct, *approved, *approved, expected=2)
            path.write_bytes(b'[{"repo_id":"app","repo_id":"app"}]')
            cli(*direct, expected=2)

    def test_tampered_refs_and_conflicting_identities(self):
        req, rep = pair("boundary")
        base = req["baseline"]
        for field in ("tree", "commit", "repo_id"):
            vector = deepcopy(req["snapshot"])
            vector[1][field] = "d" * 40
            with self.assertRaises(QAError):
                audit_refs(base, vector, req, rep)
        for mutate in (
            lambda r: r.update(baseline_revision="changed"),
            lambda r: r.update(schema="architecture-report/v2"),
            lambda r: r["findings"].append(r["findings"][0]),
            lambda r: r["coverage"][1]["evidence"].pop(),
            lambda r: r["coverage"].pop(0),
            lambda r: r["findings"][0].update(rule_id="core"),
            lambda r: r["findings"][0].update(expected="new assertion"),
            lambda r: r["findings"][0].update(finding_id="d" * 64),
            lambda r: r["findings"][0].update(command="shell"),
        ):
            obj = deepcopy(rep)
            mutate(obj)
            with self.assertRaises(QAError):
                audit_refs(base, req["snapshot"], req, seal(obj))
        base["rules"].append(base["rules"][0])
        with self.assertRaises(QAError):
            validate_baseline(base)

    def test_distinct_leads_keep_one_obligation(self):
        req, rep = pair("drift")
        for key in ("coverage", "findings"):
            row = deepcopy(rep[key][0])
            row["scope"] = row["evidence"][0]["path"] = "core/other.py"
            rep[key].append(row)
        rep["findings"][1]["finding_id"] = digest(
            ["demo", "app", "core", "core/other.py", [["app", "core/other.py", 1]]])
        result = inventory(req["baseline"], req["baseline_digest"], req["snapshot"],
                           request=req, report=seal(rep))
        self.assertEqual(len(result["rules"]), 1)
        self.assertEqual(len(result["rules"][0]["finding_ids"]), 2)

    def test_manager_wrapper_never_supplies_authority(self):
        req, rep = pair("drift")
        req_sha, rep_sha = (sha256_bytes((GOLD / f"drift.{key}.json").read_bytes())
                            for key in ("request", "report"))
        prop = dict(role="qa", repository_id="app", project_id="demo", run_id="manual",
                    rule_id="core", finding_id=rep["findings"][0]["finding_id"],
                    paths=["core/service.py"], objective="test", request_sha256=req_sha,
                    report_sha256=rep_sha, baseline_sha256=req["baseline_digest"],
                    vector_sha256=digest(req["snapshot"]))
        wrapper = dict(schema="sensei.manager.architecture.followup/1.0", proposal=prop,
                       proposal_sha256=digest(prop), approval=dict(owner="owner", authority_ref="ref",
                                                                  proposal_sha256=digest(prop)))
        args = dict(request=req, report=rep, wrapper=wrapper, request_sha=req_sha, report_sha=rep_sha)
        self.assertTrue(inventory(req["baseline"], None, req["snapshot"], **args)["inventory_only"])
        prop["paths"].append("docs/notes.md")
        wrapper["proposal_sha256"] = wrapper["approval"]["proposal_sha256"] = digest(prop)
        self.assertTrue(inventory(req["baseline"], None, req["snapshot"], **args)["inventory_only"])
        with patch("qasensei_v2.architecture.intake.MAX_PROPOSAL_PATHS", 1):
            with self.assertRaisesRegex(QAError, "invalid proposal paths"):
                inventory(req["baseline"], None, req["snapshot"], **args)
        prop["role"] = "code"
        wrapper["proposal_sha256"] = wrapper["approval"]["proposal_sha256"] = digest(prop)
        with self.assertRaises(QAError):
            inventory(req["baseline"], None, req["snapshot"], **args)


class ArchitectureDesign(unittest.TestCase):
    def setUp(self):
        self.base, self.mapping, self.approval = [read(FIX / "standalone" / f"{k}.json")
                                                  for k in ("baseline", "mapping", "approval")]

    def frozen(self):
        return freeze(self.base, digest(self.base), self.mapping, self.approval)

    def test_native_required_and_separate_landed_obligations(self):
        obj = self.frozen()
        verify_frozen(obj)
        oracle = obj["oracles"]["candidate"]
        pre, landed = sorted(oracle["obligations"], key=lambda o: o["stage"], reverse=True)
        self.assertEqual(pre["required_check_ids"], ["CoreCLI", "INT-Cold"])
        self.assertEqual(landed["required_check_ids"], ["INT-Landed"])
        self.assertEqual(pre["obligation_id"], obligation(self.base, self.base["rules"][0]))
        self.assertFalse(oracle["inventory"]["criteria"][0]["waivable"])
        self.assertTrue(all(c["comparator"] == "exact_json" for c in oracle["checks"]))
        probes = {c["check_id"]: c for c in oracle["checks"] if c["check_id"].startswith("INT-")}
        self.assertEqual(set(probes), {"INT-Cold", "INT-Landed"})
        mapping_id = digest([digest(self.base), self.mapping["mappings"][0]])
        for probe in probes.values():
            self.assertEqual([a["action"] for a in probe["actions"]], ["assert_json"])
            self.assertEqual(len(probe["setup"]["boundary_assertions"]), 1)
            self.assertIs(probe["setup"]["preserves_unrelated_data"], False)
            self.assertIn("approved mapping " + mapping_id, probe["setup"]["setup_steps"])

    def test_drift_forces_new_approval(self):
        for change in (
            {"expected": {"type": "null"}}, {"fixture": "core-status/1"},
            {"profile": "fixture-double/1"}, {"waived": True}, {"argv": ["status"]},
            {"recipe_sha256": "a" * 64}, {"negative": {"type": "changed"}},
        ):
            mapping = deepcopy(self.mapping)
            mapping["mappings"][0].update(change)
            with self.assertRaises(QAError):
                freeze(self.base, digest(self.base), mapping, self.approval)
        with patch("qasensei_v2.architecture.design._runner_sha256", return_value="c" * 64):
            with self.assertRaises(QAError):
                self.frozen()
        self.base["rules"][0]["expected"] = "revised"
        self.mapping["baseline_digest"] = digest(self.base)
        with self.assertRaises(QAError):
            self.frozen()

    def test_no_self_approval_and_frozen_substitution(self):
        obj = self.frozen()
        obj["oracles"]["candidate"]["checks"][0]["expected"] = {"type": "null"}
        with self.assertRaises(QAError):
            verify_frozen(obj)
        self.approval["approver"] = self.mapping["author"]
        with self.assertRaises(QAError):
            self.frozen()

    def test_missing_mapping_and_zero_dispatch_replay(self):
        self.mapping["mappings"] = []
        plan = preview(self.base, digest(self.base), self.mapping)
        self.approval.update(preview_sha256=digest(plan), designs={})
        obj = self.frozen()
        vector = [{"repo_id": r, "commit": "a" * 40, "tree": "b" * 40} for r in ("manager", "qa")]
        ctx = dict(frozen_sha256=sha256_bytes(canon(obj)), subject_sha256="c" * 64,
                   audit=dict(request=None, report_sha=None),
                   subject=dict(schema="sensei.qa.architecture-subject/1.0", snapshot=vector,
                                stage="pre_merge", repositories={"qa": "/qa", "manager": "/manager"}, builds={}))
        with tempfile.TemporaryDirectory() as td, patch("subprocess.run", side_effect=AssertionError):
            root = Path(td) / "proof"
            index = _project(ctx, obj, root, execute=True)
            statuses = {r["rule_id"]: r["status"] for r in index["rules"]}
            self.assertEqual(statuses["boundary"], "unsupported")
            self.assertEqual(statuses["candidate"], "incomplete")
            self.assertEqual(statuses["manual"], "manual")
            path = root / "index.json"
            path.write_bytes(canon(index))
            pin = sha256_bytes(path.read_bytes())
            self.assertEqual(index, verify(path, pin, ctx["frozen_sha256"], vector, "pre_merge"))
            for stage, pins in (("landed", vector), ("pre_merge", vector[1:])):
                with self.assertRaises(QAError):
                    verify(path, pin, ctx["frozen_sha256"], pins, stage)
            index["rules"][0]["status"] = "passed"
            path.write_bytes(canon(index))
            with self.assertRaises(QAError):
                verify(path, sha256_bytes(path.read_bytes()), ctx["frozen_sha256"], vector, "pre_merge")

    def test_source_change_after_projection_leaves_no_verifiable_index(self):
        obj = self.frozen()
        frozen_sha = sha256_bytes(canon(obj))
        vector = [{"repo_id": "qa", "commit": "a" * 40, "tree": "b" * 40}]
        subject = dict(schema="sensei.qa.architecture-subject/1.0", snapshot=vector,
                       stage="pre_merge", repositories={"qa": "/qa"}, builds={})
        audit = dict(request=None, report=None, report_sha=None)
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "proof"
            with patch("qasensei_v2.architecture.execution._sources",
                       side_effect=[{"qa": vector[0]}, {"qa": dict(vector[0], tree="c" * 40)}]):
                with self.assertRaisesRegex(QAError, "source changed during run"):
                    run(root, obj, frozen_sha, subject, sha256_bytes(canon(subject)), audit)
            self.assertTrue((root / "context.json").is_file())
            index = root / "index.json"
            self.assertFalse(index.exists())
            with self.assertRaises(FileNotFoundError):
                verify(index, "0" * 64, frozen_sha, vector, "pre_merge")

    def test_absent_mandatory_observation_never_proves_drift(self):
        spec = dict(id="required", required=True, expected={"ready": True})
        check = dict(**spec, check_spec_sha256=digest(spec), status="failed", reason="expected_mismatch",
                     reported_status="passed", stdout={"path": "stdout"}, observed={"ready": False},
                     exit_code=0, timeout=False, output_capped=False)
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "stdout").write_bytes(canon(check["observed"]))
            self.assertEqual(_check(root, spec, check)["status"], "failed")
            failed = dict(check, observed=spec["expected"], reported_status="failed", reason="reported_failed")
            (root / "stdout").write_bytes(canon(failed["observed"]))
            self.assertEqual(_check(root, spec, failed)["status"], "incomplete")
            for value in ({}, {"different": False}, {"ready": True}, {"ready": None}):
                self.assertEqual(_check(root, spec, dict(check, observed=value))["status"], "incomplete")
            with self.assertRaises(QAError):
                _check(root, spec, dict(check, required=False))

    def test_stale_stage_build_and_post_fix_pin(self):
        pin = {"repo_id": "qa", "commit": "a" * 40, "tree": "b" * 40}
        receipt = dict(schema="sensei.code.build-receipt/1.0", repository="qa", base_commit=pin["commit"],
                       commit=pin["commit"], tree=pin["tree"], diff_sha256="a" * 64, output_sha256="b" * 64,
                       recipe_sha256="c" * 64, materials_sha256=digest(pin), builder_id="local",
                       builder_profile="offline-wheel", producer="operator", stage="pre_merge",
                       operation_id="original", output_kind="wheel", platform="py3-none-any",
                       digest_scope="wheel_archive", digest_algorithm="sha256")
        subject = dict(schema="sensei.qa.architecture-subject/1.0", snapshot=[pin], stage="pre_merge",
                       repositories={"qa": "/qa"}, builds={"qa": dict(wheel="/a.whl", lock="/lock", receipt=receipt)})
        _subject(self.base, subject)
        rule, item = self.base["rules"][0], self.mapping["mappings"][0]
        receipt["recipe_sha256"] = item["recipe_sha256"]
        ctx = {"subject": subject, "candidates": {"qa": deepcopy(receipt)}}
        frozen = self.frozen()
        for field in ("recipe_sha256", "builder_id", "builder_profile", "producer"):
            with self.subTest(field=field), patch.dict(receipt, {field: "0" * 64}):
                with self.assertRaisesRegex(QAError, "unapproved builder, recipe or source"):
                    _plan(ctx, frozen, rule, item)
        with patch.dict(receipt, repository="other"):
            with self.assertRaises(QAError):
                _subject(self.base, subject)
        with self.assertRaises(QAError):
            _subject(self.base, dict(subject, stage="landed"))
        pin["commit"] = "c" * 40
        with self.assertRaises(QAError):
            _subject(self.base, subject)
