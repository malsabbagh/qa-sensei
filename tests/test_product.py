"""Installed-wheel qualification of a bounded invoice total regression."""
import json
import os
from pathlib import Path
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import unittest

from qualify_invoice import ARCHIVED, CLI, FIXTURE, TASK_SUITE, collect_pair, completed, digest, freeze, git


class ProductQualification(unittest.TestCase):
    def test_completed_run_survives_lost_acknowledgement(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            repo = collect_pair(root)
            out = root / "lost-ack"
            run = freeze(repo, out)
            reader, writer = os.pipe()
            os.close(reader)
            with os.fdopen(writer, "wb") as broken:
                result = subprocess.run([CLI, *run], stdout=broken, stderr=subprocess.PIPE, timeout=30)
            self.assertEqual(result.returncode, 2)
            bundle = out / "bundle"
            report = completed("report", "--bundle", bundle)
            self.assertEqual(json.loads(report)["verdict"], "passed")
            ledger = repo / ".invoices.jsonl"
            invoices = ledger.read_bytes()
            self.assertEqual(len(invoices.splitlines()), 3)
            # Durable state if finalization stopped between COMPLETE and its last unlink.
            receipt = json.loads((bundle / "receipt.json").read_bytes())
            progress = {"version": 1, "kind": "qa_run_marker", "state": "running",
                        "started_at": receipt["started_at"], "plan_sha256": receipt["plan_sha256"]}
            (bundle / "IN_PROGRESS").write_text(json.dumps(progress), encoding="utf-8")
            self.assertEqual(completed("gate", "--bundle", bundle), report)
            self.assertTrue((bundle / "IN_PROGRESS").exists())
            progress["plan_sha256"] = "0" * 64
            (bundle / "IN_PROGRESS").write_text(json.dumps(progress), encoding="utf-8")
            self.assertEqual(json.loads(completed("report", "--bundle", bundle, code=2))["error"], "conflicting run markers")
            completed(*run, code=2)
            self.assertEqual(ledger.read_bytes(), invoices)

    def test_installed_product_and_reporting(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            repo = collect_pair(root, archived=True)
            ledger = repo / ".invoices.jsonl"
            invoices = ledger.read_bytes()
            self.assertEqual([json.loads(line)["total_cents"] for line in invoices.splitlines()], [325, 725])
            for name, verdict, exit_code in (("baseline", "failed", 1), ("candidate", "passed", 0)):
                out = root / name
                bundle = out / "bundle"
                identity = json.loads((out / "candidate.json").read_bytes())
                golden = json.loads((ARCHIVED / name / "candidate.json").read_bytes())
                for field in ("base_commit", "commit", "tree", "diff_sha256", "fixture_sha256"):
                    self.assertEqual(identity[field], golden[field])
                historical = json.loads((ARCHIVED / name / "bundle" / "plan.json").read_bytes())
                fresh_plan = json.loads((bundle / "plan.json").read_bytes())
                self.assertEqual(fresh_plan["candidate"]["manifest"], historical["candidate"]["manifest"])
                retained = {path: digest(path) for path in bundle.rglob("*") if path.is_file()}
                manifest = json.loads((bundle / "manifest.json").read_bytes())
                self.assertEqual(set(retained), {bundle / entry["path"] for entry in manifest["artifacts"]}
                                 | {bundle / "COMPLETE", bundle / "manifest.json"})
                for path in [bundle, bundle / "evidence", *retained]:
                    self.assertEqual(path.stat().st_mode & 0o077, 0)
                report = completed("report", "--bundle", bundle)
                self.assertEqual(json.loads(report)["verdict"], verdict)
                self.assertEqual(completed("gate", "--bundle", bundle, code=exit_code), report)
                # Lose delivery of a completed report at the pipe boundary.
                reader, writer = os.pipe()
                os.close(reader)
                with os.fdopen(writer, "wb") as broken:
                    lost = subprocess.run([CLI, "report", "--bundle", bundle], stdout=broken,
                                          stderr=subprocess.PIPE, timeout=30)
                self.assertNotEqual(lost.returncode, 0)
                self.assertEqual(completed("report", "--bundle", bundle), report)
                completed("run", "--plan", out / "plan.json", "--plan-sha256", digest(out / "plan.json"),
                          "--out", bundle, code=2)
                self.assertEqual(ledger.read_bytes(), invoices)
                self.assertEqual({path: digest(path) for path in bundle.rglob("*") if path.is_file()}, retained)

            # Reusing the baseline plan in a new directory also refuses before invoicing.
            baseline = root / "baseline"
            stale_bundle = root / "stale-bundle"
            stale = completed("run", "--plan", baseline / "plan.json", "--plan-sha256", digest(baseline / "plan.json"),
                              "--out", stale_bundle, code=3)
            self.assertEqual(json.loads(stale)["counts"]["not_run"], 1)
            self.assertEqual(json.loads(completed("gate", "--bundle", stale_bundle, code=2))["verdict"], "incomplete")
            completed("export", "--bundle", stale_bundle, "--candidate", baseline / "candidate.json", *TASK_SUITE, code=2)
            self.assertEqual(ledger.read_bytes(), invoices)

    def test_current_oracle_measures_the_same_quantity_fix(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            repo = collect_pair(root)
            for name, cents, verdict in (("baseline", 325, "failed"), ("candidate", 725, "passed")):
                receipt = json.loads((root / name / "bundle" / "receipt.json").read_bytes())
                archived = json.loads((ARCHIVED / name / "bundle" / "receipt.json").read_bytes())
                self.assertEqual(receipt["checks"][0]["observed"], archived["checks"][0]["observed"])
                self.assertEqual(receipt["checks"][0]["observed"]["printed_total_cents"], cents)
                self.assertEqual(receipt["checks"][0]["observed"]["stored_total_cents"], cents)
                self.assertEqual(receipt["checks"][0]["effects"], [{"kind": "invoice_append", "count": 1}])
                self.assertEqual(receipt["verdict"], verdict)
            self.assertEqual(git(repo, "diff", "--name-only", "HEAD^", "HEAD"), "invoice.py")
            existing = subprocess.run([sys.executable, str(Path(__file__).with_name("qualify_invoice.py")),
                                       "--out", root], capture_output=True, text=True, timeout=5)
            self.assertEqual(existing.returncode, 2)
            self.assertIn("output already exists", existing.stderr)
            self.assertEqual(len((repo / ".invoices.jsonl").read_bytes().splitlines()), 2)

    def test_unusable_invoice_observations_are_incomplete(self):
        cases = {
            "command-error": ("raise SystemExit(5)", "invoice command exited 5"),
            "no-append": ("print(record)", "appended no record"),
            "changed-prefix": ("ledger.write_text(record + '\\n')\nprint(record)", "ledger prefix changed"),
            "wrong-shape": ("with ledger.open('a') as f: f.write(record + '\\n')\nprint('[]')", "integer total_cents"),
        }
        for name, (behavior, diagnostic) in cases.items():
            with self.subTest(name=name), tempfile.TemporaryDirectory() as temp:
                root = Path(temp).resolve()
                repo = root / "product"
                shutil.copytree(FIXTURE / "product", repo)
                (repo / ".invoices.jsonl").write_text('{"total_cents": 100}\n', encoding="utf-8")
                script = 'from pathlib import Path\nledger = Path(".invoices.jsonl")\nrecord = \'{"total_cents": 725}\'\n'
                (repo / "invoice.py").write_text(script + behavior, encoding="utf-8")
                git(repo, "init", "--object-format=sha1", "-q")
                git(repo, "add", ".")
                git(repo, "commit", "-qm", "Incomplete observation fixture")
                out = root / "result"
                completed(*freeze(repo, out))
                receipt = json.loads((out / "bundle" / "receipt.json").read_bytes())
                check, = receipt["checks"]
                self.assertEqual((receipt["verdict"], check["status"], check["reason"]),
                                 ("incomplete", "blocked", "reported_blocked"))
                self.assertIn(diagnostic, check["observed"]["diagnostic"])
                self.assertEqual(check["effects"], [])
                self.assertEqual(json.loads(completed("gate", "--bundle", out / "bundle", code=2))["verdict"], "incomplete")

    def test_interrupt_after_first_effect(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            repo = collect_pair(root)
            out = root / "interrupted"
            run = freeze(repo, out, interrupt=True)
            with subprocess.Popen([CLI, *run], stdout=subprocess.PIPE, stderr=subprocess.PIPE) as process:
                try:
                    deadline = time.monotonic() + 15
                    while not (repo / ".qa-waiting").exists():
                        if process.poll() is not None or time.monotonic() >= deadline:
                            self.fail("installed runner did not reach the checkpoint")
                        time.sleep(0.02)
                    process.send_signal(signal.SIGINT)
                    process.communicate(timeout=5)
                    self.assertNotEqual(process.returncode, 0)
                finally:
                    if process.poll() is None:
                        process.kill()
                        process.communicate()
            ledger = repo / ".invoices.jsonl"
            invoices = ledger.read_bytes()
            self.assertEqual(len(invoices.splitlines()), 3)
            marker = json.loads((out / "bundle" / "IN_PROGRESS").read_bytes())
            self.assertEqual(marker["plan_sha256"], digest(out / "plan.json"))
            self.assertFalse((out / "bundle" / "COMPLETE").exists())
            for operation in ("report", "gate", "report"):
                result = completed(operation, "--bundle", out / "bundle", code=2)
                self.assertEqual(json.loads(result)["error"], "unfinished bundle")
            completed(*run, code=2)
            self.assertEqual(ledger.read_bytes(), invoices)


if __name__ == "__main__":
    unittest.main()
