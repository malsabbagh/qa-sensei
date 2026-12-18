"""Replay a closed, trusted Manager addition-pilot journal with two installed CLIs."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sysconfig
from tempfile import TemporaryDirectory


def require(condition, reason):
    if not condition:
        raise RuntimeError(reason)


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def run(tool, operation, *args, cwd, code=0):
    scripts = Path(sysconfig.get_path("scripts"))
    # Keep reproducibility settings, but do not let PYTHONPATH select an uninstalled checkout.
    allowed = ("HOME", "TMPDIR", "LANG", "PATH", "SOURCE_DATE_EPOCH", "PYTHONHASHSEED")
    env = {k: os.environ[k] for k in allowed if k in os.environ}
    env["PATH"] = str(scripts) + os.pathsep + env.get("PATH", os.defpath)
    # The export contract covers raw stdout, including line endings. Never decode or strip it.
    result = subprocess.run([scripts / tool, operation, *args], cwd=cwd, capture_output=True,
                            text=False, timeout=60, env=env)
    require(result.returncode == code, f"{tool} {operation}: exit {result.returncode}, expected {code}")
    return result.stdout


def manager(db, operation, *args):
    reply = json.loads(run("manager-sensei", operation, "--db", db, *args, cwd=db.parent))
    require(reply["ok"] is True and reply["command"] == operation, "Unexpected Manager reply")
    return reply["data"]


def restore(db, ref, target):
    manager(db, "export-artifact", "--sha256", ref["sha256"], "--output", target)
    raw = target.read_bytes()
    require(digest(raw) == ref["sha256"] and len(raw) == ref.get("size", ref.get("bytes")),
            "Manager returned changed artifact bytes")
    return raw


def replay_side(db, row, settings, other_candidate, verdict, observation, gate_exit):
    task, receipt = row["task_id"], row["receipt"]
    candidate = receipt["candidate"]
    require(row["attempts"] == 1 and row["state"] == "passed" and row["native_operation"]["component"] == "qa-sensei",
            "Expected one settled QA handoff")
    require(not os.path.lexists(candidate["repository"]) and not os.path.lexists(receipt["component_run_ref"]),
            "Move the disposable producer and original bundles away before replay")
    require(settings["expected_verdict"] == verdict and settings["suite"] == "addition", "Wrong QA reservation")
    refs = {ref["kind"]: ref for ref in receipt["artifacts"]}
    require(len(refs) == len(receipt["artifacts"]), "Duplicate QA receipt artifact")
    folder = db.parent / task
    bundle = folder / "bundle"
    (bundle / "evidence").mkdir(parents=True)
    manifest = json.loads(restore(db, refs["qa_bundle_manifest"], bundle / "manifest.json"))
    marker = restore(db, refs["qa_complete_marker"], bundle / "COMPLETE")
    entries = manifest["artifacts"]
    require(len(entries) == 4 and manifest["plan_sha256"] == settings["plan_sha256"], "Wrong QA manifest")
    for entry in entries:
        path = entry["path"]
        require(re.fullmatch(r"plan\.json|receipt\.json|evidence/[0-9a-f]{64}\.(stdout|stderr)\.log", path),
                "Unexpected indexed path")
        restore(db, entry, bundle / path)

    exported = folder / "export.json"
    original = restore(db, refs["qa_export"], exported)
    expected = folder / "candidate.json"
    expected.write_text(json.dumps(candidate), encoding="utf-8")
    args = ("--bundle", bundle, "--export", exported, "--export-sha256", digest(original),
            "--plan-sha256", settings["plan_sha256"])
    binding = ("--candidate", expected, "--task-id", task, "--suite", settings["suite"])
    verified = run("qa-sensei", "verify-export", *args, *binding, cwd=folder)
    require(isinstance(verified, bytes) and verified == original, "Verifier must return the exact original export")
    data = json.loads(verified)
    check, = data["checks"]
    require(data["candidate"] == candidate and data["verdict"] == verdict and check["id"] == "sum"
            and check["outcome"] == verdict and check["observed"] == {"sum": observation}
            and check["expected"] == {"sum": 5}, "Unexpected addition observation or verdict")
    # Report and gate have summary rows. Follow their digest to the retained observation.
    raw_receipt = (bundle / "receipt.json").read_bytes()
    observed, = json.loads(raw_receipt)["checks"]
    require(observed["id"] == "sum" and observed["status"] == verdict and observed["exit_code"] == 0
            and observed["observed"] == check["observed"], "Unexpected native sum observation")
    for op, status in (("report", 0), ("gate", gate_exit)):
        result = json.loads(run("qa-sensei", op, "--bundle", bundle, code=status, cwd=folder))
        require(result["verdict"] == verdict and result["evidence_integrity"] == "passed"
                and result["checks"] == [{"id": "sum", "required": True, "status": verdict}]
                and result["counts"][verdict] == 1 and result["receipt"]["sha256"] == digest(raw_receipt),
                f"Wrong native {op} for {task}")

    other = folder / "other-candidate.json"
    other.write_text(json.dumps(other_candidate), encoding="utf-8")
    for wrong_candidate, wrong_task, wrong_suite in (
        (other, task, "addition"), (expected, "other", "addition"), (expected, task, "other")
    ):
        refused = json.loads(run("qa-sensei", "verify-export", *args, "--candidate", wrong_candidate,
                                 "--task-id", wrong_task, "--suite", wrong_suite, code=2, cwd=folder))
        require(refused["status"] == refused["verdict"] == "blocked", "Expected a blocked identity mismatch")
    return {"verdict": verdict, "gate_exit": gate_exit, "observed_sum": observation,
            "export_sha256": digest(original), "manifest_sha256": refs["qa_bundle_manifest"]["sha256"],
            "marker_sha256": digest(marker), "indexed_sha256": sorted(e["sha256"] for e in entries)}


def normalized(value):
    try:
        return json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(",", ":"), allow_nan=False).encode()
    except ValueError as exc:
        raise RuntimeError("Expected finite fixture JSON") from exc


def check_keyed_subject(candidate, operation, freeze, accepted, review):
    """Compare the full subject across trusted fixture receipts. Never authorize a live action."""
    commits = {"base_commit", "commit", "tree"}
    digests = {"untracked_sha256", "fixture_sha256", "environment_sha256", "diff_sha256"}
    require(type(candidate) is dict and set(candidate) == commits | digests | {"repository", "schema", "dirty"}
            and type(candidate["repository"]) is str and Path(candidate["repository"]).is_absolute()
            and all(type(candidate[k]) is str and re.fullmatch("[0-9a-f]{40}", candidate[k]) for k in commits)
            and all(type(candidate[k]) is str and re.fullmatch("[0-9a-f]{64}", candidate[k]) for k in digests),
            "Need a complete SHA-1 fixture candidate")
    subject = normalized(candidate)
    require(candidate["schema"] == "sensei.candidate/1.0" and candidate["dirty"] is False
            and candidate["untracked_sha256"] == digest(b"[]") and normalized(freeze["candidate"]) == subject,
            "The Code checkpoint differs from QA's clean candidate")
    binding = freeze["binding"]
    require(binding["candidate_sha256"] == digest(subject) and binding["task_id"] == "implement"
            and binding["workflow_id"] == "addition-pilot" and operation["component"] == "code-sensei"
            and binding["operation_id"] == operation["operation_id"]
            and binding["attempt_id"] == operation["attempt_id"]
            and normalized(accepted["binding"]) == normalized(binding), "Inconsistent handoff or candidate binding")
    for item in (freeze, accepted):
        require(item["schema"] == "code-sensei.manager-handoff/1" and item["qualification"] == "synthetic"
                and item["run_id"] == operation["component_run_ref"] and item["run_id"]
                and item["publication"] is None and item["native_app_approval"] == "not_observed",
                "Need two local observations of the original fixture run")
    require(freeze["state"] == "candidate_observed" and freeze["independently_accepted"] is False
            and accepted["state"] == "accepted" and accepted["independently_accepted"] is True
            and accepted["frozen_sha256"] == digest(normalized(freeze)), "Invalid Code settlement")
    linked = accepted["review"]
    require(review["state"] == "passed" and review["effects"] == "confirmed" and review["obligations"] == []
            and review["task_id"] == linked["task_id"] == "review"
            and review["handoff_operation_id"] == linked["operation_id"]
            and normalized(review["candidate"]) == subject and linked["receipt_sha256"] == digest(normalized(review)),
            "Settlement did not reference the independent Review receipt for this candidate")
    return {"candidate_sha256": digest(subject), "frozen_sha256": accepted["frozen_sha256"],
            "review_receipt_sha256": linked["receipt_sha256"], "qualification": "synthetic"}


def keyed_replay(db, report, dispatches, receipts, candidate):
    """Recover Code's two observations via Manager's public, read-only artifact API."""
    tasks = [row for row in report["tasks"] if row["role"] == "code"]
    launches = [d for d in dispatches if d["task_id"] == "implement"]
    require(len(tasks) == 1, "Expected one Code task")
    require(len(launches) == 1, "Expected one Code dispatch")
    code, settings = tasks[0], launches[0]["settings"]
    transition = [r for r in receipts if r["task_id"] in {"implement", "review"}]
    require([r["task_id"] for r in transition] == ["implement", "review", "implement"],
            "Need a separate keyed freeze, review and settlement")
    initial, review, settled = transition
    operation = code["native_operation"]
    require(code["task_id"] == "implement" and code["attempts"] == 1 and code["state"] == "passed"
            and initial["state"] == "blocked" and initial["obligations"] == ["awaiting_independent_review"]
            and settled["state"] == "passed" and settled["obligations"] == [] and settled == code["receipt"]
            and settings["run_id"] == operation["component_run_ref"]
            and normalized(settings["candidate"]) == normalized(candidate), "Missing keyed Code transition")
    for item in (initial, settled):
        require(item["effects"] == "confirmed" and item["component_run_ref"] == operation["component_run_ref"]
                and item["handoff_operation_id"] == operation["operation_id"]
                and normalized(item["candidate"]) == normalized(candidate), "Changed freeze or settlement subject")
    refs = {a["kind"]: a for a in settled["artifacts"]}
    expected = {"code_freeze", "patch", "developer_tests", "candidate_manifest"}
    first = {a["kind"]: a for a in initial["artifacts"]}
    require(len(refs) == len(settled["artifacts"]) and set(refs) == expected | {"native_receipt"}
            and len(first) == len(initial["artifacts"]) and set(first) == expected
            and all(a["producer"] == "code-sensei" for a in refs.values())
            and all(refs[k] == original for k, original in first.items()),
            "Missing or replaced original Code checkpoint")
    manifest = restore(db, refs["candidate_manifest"], db.parent / "code-candidate.json")
    require(manifest == normalized(candidate), "Code candidate manifest differs from QA's subject")
    packets = []
    for kind in ("code_freeze", "native_receipt"):
        raw = restore(db, refs[kind], db.parent / (kind + ".json"))
        envelope = json.loads(raw)
        data = envelope["data"]
        require(envelope["command"] == "manager-handoff" and envelope["kind"] == "command_result"
                and envelope["ok"] is True and envelope["errors"] == [] and envelope["disposition"] == "observed"
                and envelope["run_id"] == data["run_id"] and envelope["state"] == data["state"],
                "Unexpected keyed Code result")
        packets.append(data)
    return check_keyed_subject(candidate, operation, *packets, review)



def replay(db, *, require_keyed=False):
    capabilities = json.loads(run("qa-sensei", "capabilities", "--json", cwd=db.parent))
    require("verify-export" in capabilities["operations"], "Installed QA lacks verify-export")
    before = digest(db.read_bytes())
    report = manager(db, "report")
    require(report["workflow_id"] == "addition-pilot" and report["proof_scope"] == "deterministic_fixture"
            and report["complete"] is True and report["native_evidence_complete"] is True
            and not report["unresolved_operations"], "Need a settled native addition fixture")
    events = manager(db, "events")
    dispatches = [e["payload"] for e in events["events"] if e["kind"] == "dispatch.v1"]
    receipts = [e["payload"]["receipt"] for e in events["events"] if e["kind"] == "native_receipt.v1"]
    rows = {t["task_id"]: t for t in report["tasks"] if t["role"] == "qa"}
    require(set(rows) == {"qualify", "qa"} and len(dispatches) == report["handoffs_used"] == 5,
            "Unexpected fixture tasks or dispatch count")
    baseline = rows["qualify"]["receipt"]["candidate"]
    candidate = rows["qa"]["receipt"]["candidate"]
    require(baseline["commit"] == baseline["base_commit"] == candidate["base_commit"] != candidate["commit"]
            and baseline["repository"] == candidate["repository"] and candidate == report["candidate"],
            "Expected the baseline and frozen implementation from one workflow")

    summary = {}
    if require_keyed:
        try:
            summary["keyed"] = keyed_replay(db, report, dispatches, receipts, candidate)
        except (KeyError, TypeError, json.JSONDecodeError) as exc:
            raise RuntimeError("Incomplete keyed fixture evidence") from exc
    sides = (("qualify", candidate, "failed", -1, 1), ("qa", baseline, "passed", 5, 0))
    for task, other, verdict, value, code in sides:
        settings, = [d["settings"] for d in dispatches if d["task_id"] == task]
        recorded, = [r for r in receipts if r["task_id"] == task]
        require(recorded == rows[task]["receipt"], "QA report differs from original settlement")
        summary[task] = replay_side(db, rows[task], settings, other, verdict, value, code)
    for _ in range(2):
        require(manager(db, "report") == report and manager(db, "resume") == report, "Report changed on restart")
    require(manager(db, "events") == events and digest(db.read_bytes()) == before, "Journal changed on replay")
    return summary


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("journal", type=Path, help="closed synthetic journal.db only, not a live database")
    parser.add_argument("--require-keyed", action="store_true",
                        help="also bind both Code observations and the independent review to the candidate")
    options = parser.parse_args()
    source = options.journal.resolve(strict=True)
    require(source.is_file() and not any(Path(str(source) + suffix).exists() for suffix in ("-wal", "-journal")),
            "Need a closed, self-contained fixture")
    with TemporaryDirectory() as temp:
        local = shutil.copyfile(source, Path(temp).resolve() / "journal.db")
        try:
            result = replay(local, require_keyed=options.require_keyed)
        except RuntimeError as exc:
            parser.error(str(exc))
        print(json.dumps(result, sort_keys=True, indent=2))
