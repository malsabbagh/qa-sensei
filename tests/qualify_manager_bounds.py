"""Explicit installed Manager/QA check; QA-only discovery has no Manager dependency."""
import json
import shutil

from qualify_invoice import ROOT, completed, digest, git
from qualify_manager import run
from test_evidence_bounds import BundleFixture


def save(path, data):
    path.write_text(json.dumps(data), encoding="utf-8")
    return path


def request(repo):
    def route(name, *operations):
        return {"profile_ref": "cli:" + name, "available": name == "qa-sensei",
                "reason": "Only the native QA import runs here.", "capabilities": list(operations)}

    return {
        "schema": "sensei.manager.request/1.0", "workflow_id": "closure",
        "behavior": {"goal": "Keep the complete QA transfer.", "examples": ["Check zero observes zero."],
                     "non_goals": ["Delivery."], "decision_owner": "fixture",
                     "acceptance": {"case-0": "Observe zero.", "continuity": "Replay without another check."}},
        "source": {"repository": str(repo), "base_commit": git(repo, "rev-parse", "HEAD")},
        "limits": {"max_handoffs": 5, "repair_limit": 0}, "write_paths": ["check.py"],
        "routes": {"qa": route("qa-sensei", "qualify_route", "verify_candidate"),
                   "code": route("code-sensei", "propose_patch"),
                   "manager": route("manager-sensei", "prove_continuity"),
                   "review": route("review-sensei:fixture", "review_candidate")},
    }


class ManagerTransfers(BundleFixture):
    def check_transfer(self, fixture, case, limit):
        root, repo, source, original_export, _, plan_sha = fixture
        dest = root / case
        dest.mkdir()

        def manager(operation, *args):
            reply = json.loads(run("manager-sensei", operation, *args, cwd=dest))
            self.assertTrue(reply["ok"])
            self.assertEqual(reply["command"], operation)
            return reply["data"]

        plan = manager("plan", "--native", "--input", save(dest / "request.json", request(repo)),
                       "--behavior-authority-ref", "fixture:existing",
                       "--implementation-authority-ref", "fixture:existing")
        db = dest / "journal.db"
        manager("init", "--native", "--db", db, "--plan", save(dest / "workflow.json", plan), "--operation-id", "init")
        bundle = shutil.copytree(source, dest / "bundle")
        export = dest / "export.json"
        export.write_bytes(original_export.read_bytes())
        if case in ("task", "suite", "candidate", "nested-only", "top-only"):
            record = json.loads(export.read_bytes())
            if case in ("task", "suite"):
                key = "task_id" if case == "task" else "suite"
                self.assertEqual(record[key], "qualify" if case == "task" else "closure")
                record[key] = "other"
            else:
                original = record["candidate"]["commit"]
                self.assertEqual(record["candidate_commit"], original)
                replacement = ("1" if original[0] == "0" else "0") + original[1:]
                if case != "top-only":
                    record["candidate"]["commit"] = replacement
                if case != "nested-only":
                    record["candidate_commit"] = replacement
                self.assertEqual(record["candidate"]["commit"] != original, case != "top-only")
                self.assertEqual(record["candidate_commit"] != original, case != "nested-only")
            save(export, record)
        elif case != "complete":
            self.mutate(bundle, case, limit)

        # Pin the mutated export itself, so a stale file hash cannot explain an identity rejection.
        settings = {"bundle": str(bundle), "export": str(export), "export_sha256": digest(export),
                    "plan_sha256": plan_sha, "suite": "closure", "expected_verdict": "passed"}
        ledger = repo / ".observations"
        before = ledger.read_bytes()
        report = manager("dispatch", "--db", db, "--task-id", "qualify", "--operation-id", "import",
                         "--expected-revision", "1", "--input", save(dest / "settings.json", settings))
        task, = [t for t in report["tasks"] if t["task_id"] == "qualify"]
        self.assertEqual(report["handoffs_used"], 1)
        if case == "complete":
            self.assertEqual(task["state"], "passed", task["receipt"]["reason"])
            refs = {a["kind"]: a for a in task["receipt"]["artifacts"]}
            self.assertLessEqual(len(task["receipt"]["artifacts"]), 16)
            for kind, path in (("qa_complete_marker", "COMPLETE"), ("qa_bundle_manifest", "manifest.json")):
                self.assertEqual(refs[kind]["sha256"], digest(source / path))
            self.assertEqual(refs["qa_export"]["sha256"], digest(original_export))
        else:
            self.assertEqual(task["state"], "blocked")
            self.assertEqual(task["receipt"]["effects"], "unknown")
            self.assertEqual(task["receipt"]["artifacts"], [])
        self.assertEqual(manager("report", "--db", db), report)
        self.assertEqual(manager("resume", "--db", db), report)
        self.assertEqual(ledger.read_bytes(), before)

    def test_installed_native_import(self):
        self.assertIn("verify-export", json.loads(completed("capabilities", "--json"))["operations"])
        profile = json.loads((ROOT / "fixtures/manager-m1/v1/evidence-limits.json").read_bytes())
        cases = profile["error_equals"] | profile["error_contains"]
        self.assertEqual(len(cases), 12)
        maximum = self.make_bundle(task_id="qualify")
        small = self.make_bundle(1, task_id="qualify")
        entries = json.loads((maximum[2] / "manifest.json").read_bytes())["artifacts"]
        self.assert_index_matches_files(maximum[2], entries, 66)
        limit = profile["native_profile"]["max_bytes_per_indexed_entry"]
        self.check_transfer(small, "complete", limit)
        for case in ("complete", *cases, "task", "suite", "candidate", "nested-only", "top-only"):
            with self.subTest(case=case):
                self.check_transfer(small if case == "duplicate" else maximum, case, limit)
