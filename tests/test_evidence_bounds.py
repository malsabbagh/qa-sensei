"""Exercise the maximum native evidence index through only the installed QA CLI."""
import hashlib
import json
from pathlib import Path
import shutil
import sys
import tempfile
import unittest

from qasensei_v2.common import CAP, MAX_TOP_LEVEL_REFS
from qasensei_v2.evidence import MANAGER_RESULT_SCHEMA, check_manager_projection
from qualify_invoice import ROOT, command, completed, digest, git


# Keep both streams distinct for each invocation. One repeated empty stderr
# would exercise content deduplication instead of the 66-entry boundary.
CHECKER = """import json, sys

index = int(sys.argv[1])
with open(".observations", "a") as ledger:
    print(index, file=ledger)
print(json.dumps({"version": 1, "status": "passed", "observed": {"index": index}, "effects": []}))
print("diagnostic", index, file=sys.stderr)
"""


class BundleFixture(unittest.TestCase):
    def make_bundle(self, check_count=32, *, task_id="qa"):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = Path(temp.name).resolve()
        repo = root / "product"
        repo.mkdir()
        (repo / "check.py").write_text(CHECKER, encoding="utf-8")
        (repo / ".gitignore").write_text(".observations\n", encoding="utf-8")
        git(repo, "init", "--object-format=sha1", "-q")
        git(repo, "add", ".")
        git(repo, "commit", "-qm", "Distinct evidence streams")
        head = git(repo, "rev-parse", "HEAD")
        checks = [{"id": f"case-{i}", "required": True, "fixtures": ["check.py"],
                   "argv": [sys.executable, "check.py", str(i)], "expected": {"index": i},
                   "timeout_seconds": 10} for i in range(33)]
        spec = {"version": 1, "workflow_id": "closure", "repository": str(repo),
                "candidate_commit": head, "checks": checks}
        source, plan = root / "spec.json", root / "plan.json"
        source.write_text(json.dumps(spec), encoding="utf-8")
        refused = completed("plan", "--spec", source, "--out", plan, code=2)
        self.assertIn("checks", json.loads(refused)["error"])
        self.assertFalse(plan.exists())
        self.assertFalse((repo / ".observations").exists())

        del checks[check_count:]
        source.write_text(json.dumps(spec), encoding="utf-8")
        completed("plan", "--spec", source, "--out", plan)
        plan_sha = digest(plan)
        candidate, bundle = root / "candidate.json", root / "bundle"
        completed("candidate", "--plan", plan, "--base-commit", head, "--out", candidate)
        completed("run", "--plan", plan, "--plan-sha256", plan_sha, "--out", bundle)
        binding = ("--candidate", candidate, "--task-id", task_id, "--suite", "closure")
        export = root / "export.json"
        export.write_bytes(completed("export", "--bundle", bundle, *binding))
        verify = ("--export", export, "--export-sha256", digest(export), "--plan-sha256", plan_sha, *binding)
        self.assertEqual(completed("verify-export", "--bundle", bundle, *verify), export.read_bytes())
        self.assertEqual((repo / ".observations").read_text().splitlines(), list(map(str, range(check_count))))
        return root, repo, bundle, export, verify, plan_sha

    def assert_index_matches_files(self, bundle, entries, count):
        self.assertEqual(len(entries), count)
        streams = {str(f.relative_to(bundle)) for f in (bundle / "evidence").iterdir()}
        self.assertEqual(len(streams), count - 2)
        self.assertEqual({e["path"] for e in entries}, {"plan.json", "receipt.json"} | streams)
        for item in entries:
            path = bundle / item["path"]
            self.assertEqual((path.stat().st_size, digest(path)), (item["size"], item["sha256"]))

    def mutate(self, bad, case, limit):
        index = bad / "manifest.json"
        original = index.read_bytes()
        value = json.loads(original)
        items = value["artifacts"]
        stream = next(e for e in items if e["path"].endswith(".stdout.log"))
        leaf = bad / stream["path"]
        if case in ("67-entries", "unbound-stream"):
            data = b'{"version":1,"status":"passed","observed":{"index":32},"effects":[]}\n'
            path = f"evidence/{hashlib.sha256(data).hexdigest()}.stdout.log"
            extra = bad / path
            with extra.open("xb") as output:
                output.write(data)
            if case == "67-entries":
                items.append({"path": path, "size": len(data), "sha256": digest(extra)})
                items.sort(key=lambda entry: entry["path"])
                self.assert_index_matches_files(bad, items, 67)
        elif case == "duplicate":
            # Leave every original reference intact and stay below the count limit.
            items.insert(items.index(stream), stream.copy())
            self.assertLess(len(items), 66)
        elif case == "declared-oversize":
            # The verifier must reject the declaration before comparing file bytes.
            self.assertEqual((leaf.stat().st_size, digest(leaf)), (stream["size"], stream["sha256"]))
            stream["size"] = limit + 1
        elif case == "wrong-size":
            stream["size"] += 1
        elif case == "oversize":
            # Keep the in-range declaration. Reject the actual size before hashing.
            self.assertLessEqual(stream["size"], limit)
            leaf.write_bytes(b"x" * (limit + 1))
        elif case == "changed":
            leaf.write_bytes(b"x" * stream["size"])
        elif case == "missing":
            leaf.unlink()
        elif case == "missing-marker":
            (bad / "COMPLETE").unlink()
        elif case == "wrong-marker":
            marker = bad / "COMPLETE"
            marker.write_text(json.dumps(dict(json.loads(marker.read_bytes()), plan_sha256="0" * 64)),
                              encoding="utf-8")
        elif case == "extra-file":
            (bad / "unused.json").write_bytes(b"{}")
        elif case == "missing-ref":
            # Only the original receipt still requires this stream. No loose file remains.
            receipt = json.loads((bad / "receipt.json").read_bytes())
            self.assertIn(stream, receipt["artifact_manifest"])
            items.remove(stream)
            leaf.unlink()
            self.assert_index_matches_files(bad, items, 65)
        else:
            self.fail(f"Unknown transfer mutation: {case}")
        if value != json.loads(original):
            index.write_text(json.dumps(value), encoding="utf-8")
        return stream["path"]


class EvidenceBounds(BundleFixture):
    def test_maximum_native_closure_survives_relocation(self):
        root, repo, bundle, export, verify, plan_sha = self.make_bundle()
        manifest = json.loads((bundle / "manifest.json").read_bytes())
        self.assert_index_matches_files(bundle, manifest["artifacts"], 66)
        marker = (bundle / "COMPLETE").read_bytes()
        self.assertEqual(json.loads(marker)["plan_sha256"], plan_sha)
        self.assertEqual(json.loads(export.read_bytes())["coverage"], {"required": 32, "executed": 32, "not_run": 0})

        # Transfer the evidence, then remove access to the original checkout and bundle.
        transferred = root / "transferred"
        shutil.copytree(bundle, transferred)
        repo.rename(root / "retired")
        bundle.rename(root / "original")
        for _ in range(2):
            self.assertEqual(completed("verify-export", "--bundle", transferred, *verify), export.read_bytes())
            gate = json.loads(completed("gate", "--bundle", transferred))
            self.assertEqual(gate["verdict"], "passed")
        self.assertEqual((transferred / "COMPLETE").read_bytes(), marker)

        self.assertEqual((root / "retired/.observations").read_text().splitlines(), list(map(str, range(32))))

    def test_invalid_transfers_do_not_repeat_checks(self):
        profile = json.loads((ROOT / "fixtures/manager-m1/v1/evidence-limits.json").read_bytes())
        self.assertEqual((profile["version"], profile["operation"]), (1, "verify-export"))
        native = profile["native_profile"]
        self.assertEqual(native, {
            "checks": 32, "indexed_entries": 66, "max_bytes_per_indexed_entry": 1048576,
            "max_plan_bytes": 262144, "max_combined_output_bytes_per_check": 1048576,
            "marker": "COMPLETE", "marker_indexed": False,
            "retained_bytes": {"indexed": "sum_entry_sizes", "additional": ["export", "manifest", "COMPLETE"]},
        })
        limits = json.loads(completed("capabilities", "--json"))["limits"]
        self.assertEqual(native["checks"], limits["checks"])
        self.assertEqual(native["max_plan_bytes"], limits["plan_bytes"])
        self.assertEqual(native["max_combined_output_bytes_per_check"], limits["combined_output_bytes_per_check"])
        expected = profile["refusal"]
        self.assertEqual(expected, {"exit": 2, "status": "blocked", "verdict": "blocked", "additional_check_runs": 0})
        exact, with_path = profile["error_equals"], profile["error_contains"]
        self.assertEqual(set(with_path), {"wrong-size", "changed", "missing"})
        self.assertTrue(exact.keys().isdisjoint(with_path))
        cases = exact | with_path
        self.assertEqual(set(cases), {
            "67-entries", "duplicate", "declared-oversize", "oversize", "wrong-size", "changed", "missing",
            "missing-marker", "wrong-marker", "extra-file", "unbound-stream", "missing-ref",
        })
        maximum = self.make_bundle()
        for case, reason in cases.items():
            with self.subTest(case=case):
                sample = self.make_bundle(1) if case == "duplicate" else maximum
                root, repo, bundle, _, verify, _ = sample
                ledger = repo / ".observations"
                before = ledger.read_bytes()
                bad = root / case
                shutil.copytree(bundle, bad)
                stream_path = self.mutate(bad, case, native["max_bytes_per_indexed_entry"])
                result = command("verify-export", "--bundle", bad, *verify)
                self.assertEqual(ledger.read_bytes(), before)
                self.assertFalse((bad / ".observations").exists())
                self.assertEqual(result.returncode, expected["exit"], result.stdout)
                error = json.loads(result.stdout)
                self.assertEqual(error["status"], expected["status"])
                self.assertEqual(error["verdict"], expected["verdict"])
                if case in with_path:
                    self.assertIn(reason, error["error"])
                    self.assertIn(stream_path, error["error"])
                else:
                    self.assertEqual(error["error"], reason)

    def _ref(self, role, locator, size=1, sha="a" * 64):
        return {
            "role": role,
            "producer": "qasensei",
            "media_type": "application/json",
            "locator": locator,
            "bytes": size,
            "sha256": sha,
        }

    def test_format0_operator_attestation_and_profile_bounds(self):
        profile = json.loads((ROOT / "fixtures/manager-m1/v1/evidence-limits.json").read_bytes())
        operator = profile["operator_profile"]
        projection = profile["projection_profile"]
        cases = profile["format_0_cases"]

        self.assertEqual(operator["format"], 0)
        self.assertEqual(operator["proof_scope"], "operator_attestations")
        self.assertFalse(operator["native_evidence_complete"])
        self.assertFalse(operator["transitive_verification_from_manifest_only"])
        self.assertEqual(operator["max_top_level_artifacts"], MAX_TOP_LEVEL_REFS)
        self.assertEqual(operator["max_bytes_per_artifact"], CAP)
        self.assertEqual(projection["schema"], MANAGER_RESULT_SCHEMA)
        self.assertEqual(projection["max_top_level_refs"], MAX_TOP_LEVEL_REFS)
        self.assertEqual(projection["max_dependencies"], MAX_TOP_LEVEL_REFS - 4)
        self.assertEqual(
            projection["required_root_refs"],
            ["report_ref", "manifest_ref", "receipt_ref", "marker_ref"],
        )

        # Exact 16 accepted / 17 refused top-level artifact boundary for projections.
        roots = {
            "report_ref": self._ref("report", "report.json"),
            "manifest_ref": self._ref("manifest", "bundle/manifest.json"),
            "receipt_ref": self._ref("receipt", "bundle/receipt.json"),
            "marker_ref": self._ref("marker", "bundle/COMPLETE"),
        }
        deps_12 = [self._ref(f"dep-{i}", f"deps/d{i}.json") for i in range(12)]
        deps_13 = [*deps_12, self._ref("dep-12", "deps/d12.json")]
        ok_16 = check_manager_projection(None, {**roots, "dependencies": deps_12})
        self.assertTrue(ok_16["representable"])
        self.assertEqual(ok_16["schema"], MANAGER_RESULT_SCHEMA)
        self.assertEqual(ok_16["top_level_ref_count"], 16)
        self.assertEqual(ok_16["reasons"], [])
        self.assertTrue(cases["16-top-level-artifacts"]["accepted_as_operator_attestation"])
        self.assertFalse(cases["16-top-level-artifacts"]["accepted_as_native_verified"])
        self.assertEqual(cases["16-top-level-artifacts"]["top_level_count"], 16)

        bad_17 = check_manager_projection(None, {**roots, "dependencies": deps_13})
        self.assertFalse(bad_17["representable"])
        self.assertEqual(bad_17["top_level_ref_count"], 17)
        self.assertEqual(bad_17["reasons"], [operator["refusal"]["qa_projection_limit_reason"]])
        self.assertFalse(cases["17-top-level-artifacts"]["accepted_as_operator_attestation"])
        self.assertFalse(cases["17-top-level-artifacts"]["accepted_as_native_verified"])
        self.assertEqual(cases["17-top-level-artifacts"]["top_level_count"], 17)
        self.assertEqual(cases["17-top-level-artifacts"]["reason"], operator["refusal"]["qa_projection_limit_reason"])

        # Missing required root ref is refused without inventing bytes.
        for missing_key in projection["required_root_refs"]:
            with self.subTest(missing_root_ref=missing_key):
                incomplete = {k: v for k, v in roots.items() if k != missing_key}
                res = check_manager_projection(None, {**incomplete, "dependencies": []})
                self.assertFalse(res["representable"])
                self.assertIn(f"invalid_{missing_key}", res["reasons"])

        # Small positive fixture: 1 check -> 4 indexed entries + separate COMPLETE marker.
        root, repo, bundle, export, verify, plan_sha = self.make_bundle(1)
        manifest = json.loads((bundle / "manifest.json").read_bytes())
        self.assert_index_matches_files(bundle, manifest["artifacts"], 4)
        ledger = repo / ".observations"
        before = ledger.read_bytes()

        # Format 0 is never accepted as a native verified export or readback.
        f0_exp = cases["format-0-verify-export"]
        for subcmd, extra in (
            ("verify-export", ("--bundle", bundle, *verify)),
            ("report", ("--bundle", bundle)),
            ("gate", ("--bundle", bundle)),
        ):
            with self.subTest(format_0_subcmd=subcmd):
                res = command(subcmd, "--format", "0", *extra)
                self.assertEqual(res.returncode, f0_exp["exit"], res.stdout)
                body = json.loads(res.stdout)
                self.assertEqual(body["status"], f0_exp["status"])
                self.assertEqual(body["verdict"], f0_exp["verdict"])
                self.assertEqual(body["code"], f0_exp["code"])
                self.assertEqual(ledger.read_bytes(), before)

        # Never infer verified transitive evidence from a manifest alone or incomplete metadata.
        for case_name, files_to_copy in (
            ("manifest-only", ("manifest.json",)),
            ("manifest-and-complete-without-indexed-bytes", ("manifest.json", "COMPLETE")),
            ("metadata-without-stream-bytes", ("manifest.json", "COMPLETE", "plan.json", "receipt.json")),
        ):
            with self.subTest(transitive_case=case_name):
                dest = root / case_name
                dest.mkdir()
                for name in files_to_copy:
                    shutil.copy2(bundle / name, dest / name)
                res = command("verify-export", "--bundle", dest, *verify)
                exp = cases[case_name]
                self.assertEqual(res.returncode, exp["exit"], res.stdout)
                body = json.loads(res.stdout)
                self.assertEqual(body["status"], exp["status"])
                self.assertEqual(body["verdict"], exp["verdict"])
                if "error_contains" in exp:
                    self.assertIn(exp["error_contains"], body["error"])
                else:
                    self.assertEqual(body["error"], exp["error"])
                self.assertEqual(ledger.read_bytes(), before)

        # Refuse verified export claims outside the negotiated/pinned profile.
        prof_exp = cases["outside-negotiated-profile"]
        export_sha = digest(export)
        cand_path = root / "candidate.json"
        bad_cand = root / "bad-candidate.json"
        cand_data = json.loads(cand_path.read_bytes())
        cand_data["fixture_sha256"] = "0" * 64
        bad_cand.write_text(json.dumps(cand_data), encoding="utf-8")

        for label, args, expected_error in (
            (
                "plan-sha256",
                (
                    "--bundle", bundle, "--export", export, "--export-sha256", export_sha,
                    "--plan-sha256", "0" * 64, "--candidate", cand_path,
                    "--task-id", "qa", "--suite", "closure",
                ),
                prof_exp["plan_sha256_error"],
            ),
            (
                "task-id",
                (
                    "--bundle", bundle, "--export", export, "--export-sha256", export_sha,
                    "--plan-sha256", plan_sha, "--candidate", cand_path,
                    "--task-id", "other-task", "--suite", "closure",
                ),
                prof_exp["binding_error"],
            ),
            (
                "suite",
                (
                    "--bundle", bundle, "--export", export, "--export-sha256", export_sha,
                    "--plan-sha256", plan_sha, "--candidate", cand_path,
                    "--task-id", "qa", "--suite", "other-suite",
                ),
                prof_exp["binding_error"],
            ),
            (
                "export-sha256",
                (
                    "--bundle", bundle, "--export", export, "--export-sha256", "0" * 64,
                    "--plan-sha256", plan_sha, "--candidate", cand_path,
                    "--task-id", "qa", "--suite", "closure",
                ),
                prof_exp["export_sha256_error"],
            ),
            (
                "candidate",
                (
                    "--bundle", bundle, "--export", export, "--export-sha256", export_sha,
                    "--plan-sha256", plan_sha, "--candidate", bad_cand,
                    "--task-id", "qa", "--suite", "closure",
                ),
                prof_exp["candidate_error"],
            ),
        ):
            with self.subTest(outside_profile=label):
                res = command("verify-export", *args)
                self.assertEqual(res.returncode, prof_exp["exit"], res.stdout)
                body = json.loads(res.stdout)
                self.assertEqual(body["status"], prof_exp["status"])
                self.assertEqual(body["verdict"], prof_exp["verdict"])
                self.assertEqual(body["error"], expected_error)
                self.assertEqual(ledger.read_bytes(), before)
