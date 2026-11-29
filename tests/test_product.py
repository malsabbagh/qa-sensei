"""Installed-wheel qualification of a bounded invoice total regression."""
import hashlib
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


ROOT = Path(__file__).resolve().parents[1]
FIXTURE = ROOT / "fixtures" / "invoice-v1"
CLI = Path(sys.executable).with_name("qa-sensei")
WORKFLOW = "cart-pilot"
TASK_SUITE = ("--task-id", "qa", "--suite", "invoice-total")
EXPECTED = {"printed_total_cents": 725, "stored_total_cents": 725,
            "preserved_previous_invoices": True, "invoices_added": 1}


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def command(*args):
    return subprocess.run([CLI, *args], capture_output=True, timeout=30)


def completed(*args, code=0):
    result = command(*args)
    if result.returncode != code:
        raise AssertionError((args, result.returncode, result.stdout, result.stderr))
    return result.stdout


def git(repo, *args):
    env = {**os.environ, "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull,
           "GIT_AUTHOR_NAME": "QA Fixture", "GIT_COMMITTER_NAME": "QA Fixture",
           "GIT_AUTHOR_EMAIL": "qa@example.invalid", "GIT_COMMITTER_EMAIL": "qa@example.invalid",
           "GIT_AUTHOR_DATE": "2025-01-01T00:00:00Z", "GIT_COMMITTER_DATE": "2025-01-01T00:00:00Z"}
    return subprocess.check_output(["git", "-C", repo, *args], env=env, text=True).strip()


def freeze(repo, out, interrupt=False):
    out.mkdir()
    checks = [{"id": "invoice-total", "required": True,
               "argv": [sys.executable, "check_invoice.py"],
               "expected": EXPECTED, "fixtures": ["check_invoice.py", "cart.json"],
               "timeout_seconds": 10}]
    if interrupt:
        checks.append({"id": "checkpoint", "required": True,
                       "argv": [sys.executable, "wait_for_interrupt.py"], "expected": {},
                       "fixtures": ["wait_for_interrupt.py"], "timeout_seconds": 15})
    spec = {"version": 1, "workflow_id": WORKFLOW, "repository": str(repo),
            "candidate_commit": git(repo, "rev-parse", "HEAD"), "checks": checks}
    (out / "spec.json").write_text(json.dumps(spec), encoding="utf-8")
    plan = out / "plan.json"
    completed("plan", "--spec", out / "spec.json", "--out", plan)
    return ("run", "--plan", plan, "--plan-sha256", digest(plan), "--out", out / "bundle")


def collect_pair(root):
    """Retain fresh native artifacts at both frozen revisions, using one oracle."""
    repo = root / "product"
    shutil.copytree(FIXTURE / "product", repo)
    git(repo, "init", "--object-format=sha1", "-q")
    git(repo, "add", ".")
    git(repo, "commit", "-qm", "Invoice fixture baseline")
    base = git(repo, "rev-parse", "HEAD")
    for name in ("baseline", "candidate"):
        if name == "candidate":
            git(repo, "apply", str(FIXTURE / "quantity.patch"))
            git(repo, "commit", "-qam", "Multiply each unit price by quantity")
        out = root / name
        run = freeze(repo, out)
        completed("candidate", "--plan", out / "plan.json", "--base-commit", base,
                  "--out", out / "candidate.json")
        completed(*run)
        export = completed("export", "--bundle", out / "bundle",
                           "--candidate", out / "candidate.json", *TASK_SUITE)
        (out / "export.json").write_bytes(export)
    return repo


class ProductQualification(unittest.TestCase):
    def test_installed_product_and_reporting(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            repo = collect_pair(root)
            ledger = repo / ".invoices.jsonl"
            invoices = ledger.read_bytes()
            self.assertEqual([json.loads(line)["total_cents"] for line in invoices.splitlines()], [325, 725])
            for name, verdict, exit_code in (("baseline", "failed", 1), ("candidate", "passed", 0)):
                out = root / name
                bundle = out / "bundle"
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
            for operation in ("report", "gate", "report"):
                result = completed(operation, "--bundle", out / "bundle", code=2)
                self.assertEqual(json.loads(result)["error"], "unfinished bundle")
            completed(*run, code=2)
            self.assertEqual(ledger.read_bytes(), invoices)


if __name__ == "__main__":
    unittest.main()
