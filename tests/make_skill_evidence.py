"""Regenerate the synthetic transfer sets bundled with the qa-sensei-verify skill.

Run with the Python that has the qa-sensei wheel installed, in a new work directory whose path
may be published (the evidence records producer paths and the interpreter path), for example:

    python tests/make_skill_evidence.py --work /private/tmp/qa-sensei-verify-example --out new-assets

v1 sets execute the synthetic cart check. v2 sets use the fixture-double/1 test double: they
exercise evidence verification and prove nothing about a product. Nothing is verified in place;
review the output and replace the skill assets deliberately.
"""
import argparse
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys

from qualify_invoice import CLI

ROOT = Path(__file__).resolve().parents[1]
CART = ROOT / ".agents" / "skills" / "qa-sensei-run" / "scripts" / "cart_candidate.py"
TRUST_POLICY = {
    "policy_id": "notes-build-trust",
    "trusted_producers": ["code-sensei"],
    "trusted_builders": ["builder-synthetic"],
    "allowed_attestation_prefixes": ["attest://code-sensei/"],
    "require_authenticated": True,
}


def cli(*args, stdout=None):
    result = subprocess.run([str(CLI), *map(str, args)], capture_output=True, timeout=120)
    if result.returncode:
        raise SystemExit(f"qa-sensei {args} exited {result.returncode}: {result.stdout.decode()}")
    if stdout is not None:
        stdout.write_bytes(result.stdout)
    return result.stdout


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def canonical_sha(value):
    encoded = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(encoded.encode("utf-8")).hexdigest()


def write_json(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, indent=2) + "\n", encoding="utf-8")


def make_v1(work, out, name, case):
    run = work / name
    created = json.loads(subprocess.run([sys.executable, str(CART), "--case", case, "--out", str(run)],
                                        check=True, capture_output=True, timeout=60).stdout)
    cli("plan", "--spec", run / "spec.json", "--out", run / "plan.json")
    cli("run", "--plan", run / "plan.json", "--plan-sha256", sha(run / "plan.json"), "--out", run / "bundle")
    cli("candidate", "--plan", run / "plan.json", "--base-commit", created["base_commit"],
        "--out", run / "candidate.json")
    cli("export", "--bundle", run / "bundle", "--candidate", run / "candidate.json",
        "--task-id", "cart", "--suite", "req-cart-1", stdout=run / "export.json")
    shutil.copytree(run / "bundle", out / "transfers" / name / "bundle")
    shutil.copyfile(run / "export.json", out / "transfers" / name / "export.json")
    retained = out / "retained" / name
    retained.mkdir(parents=True)
    shutil.copyfile(run / "candidate.json", retained / "candidate.json")
    (retained / "export.sha256").write_text(sha(run / "export.json") + "\n", encoding="ascii")
    (retained / "plan.sha256").write_text(sha(run / "plan.json") + "\n", encoding="ascii")


def notes_oracle(work):
    """Freeze a small fixture-double/1 oracle for the v2 sets."""
    design = work / "oracle"
    digest = "f4d4bd3ce406e92e1eb94679b0c8b1df570623d335b7f0069c6886e69a2e67b3"

    def check(check_id, purpose, actions, expected, setup):
        return {"check_id": check_id, "profile": "fixture-double/1", "profile_digest": digest,
                "purpose": purpose, "actions": actions, "setup": setup, "depends_on": [], "fixture_hashes": {},
                "inputs": [], "outputs": [], "expected": expected, "comparator": "exact_json",
                "required_evidence": ["check_receipt"], "effects": ["local_temp_state"], "timeout_seconds": 30,
                "resource_limits": {"max_output_bytes": 16384}, "teardown": {"action": "teardown", "required": True}}

    lost = {"found": False, "text": None}
    checks = [
        check("CHK-restart", "Prove C-restart: the note is readable after the app restarts.",
              [{"action": "ui_save", "body": "survives a restart"}, {"action": "replace_service"},
               {"action": "ui_reopen"}],
              {"found": True, "text": "survives a restart"},
              {"subject_outputs": {"volatile": lost, "lingering": lost},
               "capture": {"capture_id": "restart-lookup", "role": "lookup", "rel_path": "restart-lookup.json",
                           "media_type": "application/json", "optional": False,
                           "content": "{\"synthetic\": true, \"capture\": \"restart lookup\"}\n"}}),
        check("CHK-save", "Prove C-save: saving keeps the exact text.",
              [{"action": "ui_save", "body": "buy oat milk"}, {"action": "ui_reload"}],
              {"saved": True, "text": "buy oat milk"},
              {"subject_modes": {"lingering": "unresolved_cleanup"}}),
    ]
    requirement = "A saved note keeps its exact text and survives an app restart."
    criteria = [
        {"criterion_id": cid, "feature_or_story": story, "owner": "notes-team",
         "requirement_digest": hashlib.sha256(requirement.encode()).hexdigest(), "requirement_ref": f"REQ-{cid}",
         "scope": scope, "summary": summary, "text_ref": "requirement.md", "waivable": False}
        for cid, story, scope, summary in [
            ("C-restart", "F-persist", "integrated_feature", "A saved note survives an app restart."),
            ("C-save", "S-save", "story", "Saving a note keeps its exact text."),
        ]
    ]
    inventory = {"schema": "sensei.qa.inventory/1.0", "initiative_id": "INIT-notes-verify", "criteria": criteria}
    draft = {
        "schema": "sensei.qa.oracle-draft/1.0", "initiative_id": "INIT-notes-verify",
        "selected_scope": "integrated_feature", "selected_criteria": ["C-restart", "C-save"],
        "mappings": [{"criterion_id": "C-restart", "check_ids": ["CHK-restart"]},
                     {"criterion_id": "C-save", "check_ids": ["CHK-save"]}],
        "deferrals": [], "decisions": [], "questions": [], "checks": checks,
        "obligations": [{
            "obligation_id": "OBL-persist", "purpose": "Integrated persistence before merge.",
            "scope": "integrated_feature", "stage": "pre_merge", "subject_rule": "The named synthetic build",
            "check_ids": ["CHK-restart", "CHK-save"], "required_check_ids": ["CHK-restart", "CHK-save"],
            "expected_verdict": "passed", "expected_witness": None, "target_values": {},
        }],
    }
    policy = {"schema": "sensei.qa.policy/1.0", "policy_id": "notes-verify-policy", "version": "1.0",
              "allowed_effects": ["local_temp_state"], "revoked_authority_refs": []}
    catalog = {"schema": "sensei.qa.profile-catalog/1.0", "catalog_id": "notes-verify-catalog", "version": "1.0",
               "profiles": {"fixture-double/1": {"profile_digest": digest, "version": "1"}}}
    for name, value in (("inventory", inventory), ("draft", draft), ("policy", policy), ("catalog", catalog)):
        write_json(design / f"{name}.json", value)
    preview = json.loads(cli("oracle-preview", "--inventory", design / "inventory.json", "--draft",
                             design / "draft.json", "--policy", design / "policy.json",
                             "--catalog", design / "catalog.json"))
    write_json(design / "approval.json", {
        "schema": "sensei.qa.oracle-approval/1.0", "decision": "approved", "approver": "synthetic-reviewer",
        "approval_ref": "EXAMPLE-notes-verify-1", "design_sha256": preview["design_sha256"],
    })
    cli("oracle-freeze", "--inventory", design / "inventory.json", "--draft", design / "draft.json",
        "--approval", design / "approval.json", "--policy", design / "policy.json",
        "--catalog", design / "catalog.json", "--out", design / "oracle.json")
    return design / "oracle.json"


def make_v2(work, out, oracle, name, label):
    run = work / name
    output_sha = hashlib.sha256(f"synthetic notes build: {label}".encode()).hexdigest()
    operation = f"op-{label}"
    subject = {"kind": "service", "label": label, "source_qualified": False, "candidate_ref": f"notes-{label}",
               "operation_id": operation,
               "artifact": {"kind": "fixture", "platform": "any", "algorithm": "sha256",
                            "digest_scope": "fixture", "expected_sha256": output_sha}}
    write_json(run / "subject.json", subject)
    cli("bind", "--oracle", oracle, "--oracle-sha256", sha(oracle), "--obligation", "OBL-persist",
        "--scope", "integrated_feature", "--stage", "pre_merge", "--run-key", f"{label}-1",
        "--subject", run / "subject.json", "--profile", "fixture-double/1", "--task-id", "notes",
        "--suite", "notes-restart", "--out", run / "plan.json")
    (run / "captures").mkdir()
    cli("run", "--format", "2", "--plan", run / "plan.json", "--plan-sha256", sha(run / "plan.json"),
        "--out", run / "bundle", "--captures-dir", run / "captures")
    write_json(run / "build-receipt.json", {
        "schema": "sensei.code.build-receipt/1.0", "producer": "code-sensei", "operation_id": operation,
        "receipt_id": f"br-{label}", "plan_sha256": "7" * 64, "revision": "rev-1", "scope": "integrated_feature",
        "stage": "pre_merge", "repository": "/repos/notes", "base_commit": "1" * 40, "commit": "2" * 40,
        "tree": "3" * 40, "diff_sha256": "4" * 64, "recipe_sha256": "5" * 64, "materials_sha256": "6" * 64,
        "builder_id": "builder-synthetic", "builder_profile": "synthetic/1", "platform": "any",
        "output_kind": "fixture", "digest_algorithm": "sha256", "digest_scope": "fixture",
        "output_sha256": output_sha, "authenticated": True, "attestation_ref": f"attest://code-sensei/{label}",
        "created_at": "2026-12-21T00:00:00Z",
    })
    write_json(run / "trust.json", TRUST_POLICY)
    transfer = out / "transfers" / name
    transfer.mkdir(parents=True)
    cli("export", "--format", "2", "--bundle", run / "bundle", "--out", transfer / "export.json",
        "--report-out", transfer / "report.json", "--captures-dir", run / "captures",
        "--build-receipt", run / "build-receipt.json", "--policy", run / "trust.json")
    shutil.copytree(run / "bundle", transfer / "bundle")
    shutil.copytree(run / "captures", transfer / "captures")
    shutil.copyfile(run / "build-receipt.json", transfer / "build-receipt.json")
    plan = json.loads((run / "plan.json").read_bytes())
    retained = out / "retained" / name
    write_json(retained / "handoff.json", {
        "schema": "sensei.qa.handoff/2.0", "task_id": "notes", "suite": "notes-restart",
        "operation_id": operation, "scope": "integrated_feature", "stage": "pre_merge",
        "obligation_id": "OBL-persist", "plan_sha256": sha(run / "plan.json"), "oracle_sha256": sha(oracle),
        "subject_digest": plan["subject_digest"], "expected_artifact_sha256": output_sha,
        "trusted_policy_sha256": canonical_sha(TRUST_POLICY), "trusted_policy": TRUST_POLICY,
        "candidate": None, "expected_verdict": "passed",
    })
    (retained / "export.sha256").write_text(sha(transfer / "export.json") + "\n", encoding="ascii")


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--work", type=Path, required=True, help="new producer directory")
    parser.add_argument("--out", type=Path, required=True, help="new output directory")
    args = parser.parse_args()
    work, out = args.work.resolve(), args.out.resolve()
    if out.exists():
        if not out.is_dir():
            raise SystemExit(f"refused: --out is not a directory: {out}")
        if any(out.iterdir()):
            raise SystemExit(f"refused: --out already exists and is non-empty: {out}")
        raise SystemExit(f"refused: --out already exists: {out}")
    if work.exists():
        if not work.is_dir():
            raise SystemExit(f"refused: --work is not a directory: {work}")
        if any(work.iterdir()):
            raise SystemExit(f"refused: --work already exists and is non-empty: {work}")
        raise SystemExit(f"refused: --work already exists: {work}")
    work.mkdir(parents=True)
    out.mkdir(parents=True)
    make_v1(work, out, "v1-pass", "fix")
    make_v1(work, out, "v1-fail", "bug")
    oracle = notes_oracle(work)
    make_v2(work, out, oracle, "v2-pass", "durable")
    make_v2(work, out, oracle, "v2-fail", "volatile")
    make_v2(work, out, oracle, "v2-hold", "lingering")
    home = str(Path.home()).encode()
    leaked = [p for p in out.rglob("*") if p.is_file() and home in p.read_bytes()]
    if leaked:
        raise SystemExit(f"refusing to publish: home directory recorded in {leaked}")
    print(out)


if __name__ == "__main__":
    main()
