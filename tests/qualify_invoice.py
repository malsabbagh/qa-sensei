"""Collect native baseline and candidate evidence with the installed wheel."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys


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
    env = {k: os.environ[k] for k in ("HOME", "PATH") if k in os.environ}
    env.update({"GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull, "LC_ALL": "C",
                "GIT_AUTHOR_NAME": "QA Fixture", "GIT_COMMITTER_NAME": "QA Fixture",
                "GIT_AUTHOR_EMAIL": "qa@example.invalid", "GIT_COMMITTER_EMAIL": "qa@example.invalid",
                "GIT_AUTHOR_DATE": "2025-01-01T00:00:00Z", "GIT_COMMITTER_DATE": "2025-01-01T00:00:00Z"})
    return subprocess.check_output(["git", "-c", "core.hooksPath=/dev/null", "-C", repo, *args],
                                   env=env, text=True).strip()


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


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, required=True, help="new directory for the local product and evidence")
    out = parser.parse_args().out.resolve()
    out.mkdir()
    collect_pair(out)
    print(out)
