"""Exercise the maximum native evidence index through only the installed QA CLI."""
import json
from pathlib import Path
import shutil
import sys
import tempfile
import unittest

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


class EvidenceBounds(unittest.TestCase):
    def make_bundle(self):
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

        checks.pop()
        source.write_text(json.dumps(spec), encoding="utf-8")
        completed("plan", "--spec", source, "--out", plan)
        plan_sha = digest(plan)
        candidate, bundle = root / "candidate.json", root / "bundle"
        completed("candidate", "--plan", plan, "--base-commit", head, "--out", candidate)
        completed("run", "--plan", plan, "--plan-sha256", plan_sha, "--out", bundle)
        binding = ("--candidate", candidate, "--task-id", "qa", "--suite", "closure")
        export = root / "export.json"
        export.write_bytes(completed("export", "--bundle", bundle, *binding))
        verify = ("--export", export, "--export-sha256", digest(export), "--plan-sha256", plan_sha, *binding)
        return root, repo, bundle, export, verify, plan_sha

    def test_maximum_native_closure_survives_relocation(self):
        root, repo, bundle, export, verify, plan_sha = self.make_bundle()
        manifest = json.loads((bundle / "manifest.json").read_bytes())
        entries = manifest["artifacts"]
        self.assertEqual(len(entries), 66)
        streams = {str(f.relative_to(bundle)) for f in (bundle / "evidence").iterdir()}
        self.assertEqual(len(streams), 64)
        self.assertEqual({e["path"] for e in entries}, {"plan.json", "receipt.json"} | streams)
        for item in entries:
            path = bundle / item["path"]
            self.assertEqual((path.stat().st_size, digest(path)), (item["size"], item["sha256"]))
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
        root, repo, bundle, _, verify, _ = self.make_bundle()
        manifest = json.loads((bundle / "manifest.json").read_bytes())
        marker = (bundle / "COMPLETE").read_bytes()
        profile = json.loads((ROOT / "fixtures/manager-m1/v1/evidence-limits.json").read_bytes())
        self.assertEqual((profile["version"], profile["operation"]), (1, "verify-export"))
        self.assertEqual(profile["native_profile"], {"checks": 32, "indexed_entries": 66,
                         "max_leaf_bytes": 1048576, "marker": "COMPLETE", "marker_indexed": False})
        expected = profile["refusal"]
        self.assertEqual(expected, {"exit": 2, "status": "blocked", "verdict": "blocked", "additional_check_runs": 0})
        self.assertEqual(set(profile["error_contains"]), {
            "67-entries", "duplicate", "declared-oversize", "oversize", "wrong-size", "changed", "missing",
            "missing-marker", "wrong-marker", "extra-file", "unbound-stream", "missing-ref",
        })
        for case, reason in profile["error_contains"].items():
            with self.subTest(case=case):
                bad = root / case
                shutil.copytree(bundle, bad)
                index = bad / "manifest.json"
                value = json.loads(index.read_bytes())
                items = value["artifacts"]
                stream = next(e for e in items if e["path"].endswith(".stdout.log"))
                leaf = bad / stream["path"]
                if case == "67-entries":
                    items.append(dict(stream, path="evidence/extra.stdout.log"))
                elif case == "duplicate":
                    items[-1] = items[0]
                elif case == "declared-oversize":
                    stream["size"] = 1048577
                elif case == "wrong-size":
                    stream["size"] += 1
                elif case == "oversize":
                    leaf.write_bytes(b"x" * 1048577)
                elif case == "changed":
                    leaf.write_bytes(b"x" * stream["size"])
                elif case == "missing":
                    leaf.unlink()
                elif case == "missing-marker":
                    (bad / "COMPLETE").unlink()
                elif case == "wrong-marker":
                    (bad / "COMPLETE").write_text(json.dumps(dict(json.loads(marker), plan_sha256="0" * 64)),
                                                  encoding="utf-8")
                elif case == "extra-file":
                    (bad / "unused.json").write_bytes(b"{}")
                elif case == "unbound-stream":
                    (bad / "evidence" / ("0" * 64 + ".stdout.log")).write_bytes(b"unbound")
                elif case == "missing-ref":
                    items.remove(stream)
                if value != manifest:
                    index.write_text(json.dumps(value), encoding="utf-8")
                result = command("verify-export", "--bundle", bad, *verify)
                self.assertEqual(result.returncode, expected["exit"], result.stdout)
                error = json.loads(result.stdout)
                self.assertEqual(error["status"], expected["status"])
                self.assertEqual(error["verdict"], expected["verdict"])
                self.assertIn(reason, error["error"])
        self.assertEqual((repo / ".observations").read_text().splitlines(), list(map(str, range(32))))
