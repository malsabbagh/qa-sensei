"""Installed #62 local title delivery. Use an empty destination outside the source tree.

The bounded baseline permission and approvals are test data. No model, real
Code attestation, external inventory owner or production landing participates.
"""
import argparse
from hashlib import sha256
from importlib import metadata, util
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys

from qasensei_v2 import evidence
from qasensei_v2.common import QAError, canon, normalized_sha
from qasensei_v2.oracle import verify_source_candidate
from qasensei_v2.profiles.installed_package import PROFILE_ID, _runner_sha256, run_installed_package_plan

FIX = Path(__file__).resolve().parents[1] / "fixtures"
CLI = Path(sys.executable).with_name("qa-sensei")
EFFECTS = ["offline_venv_install", "local_process_exec", "local_temp_state"]
CASES = {
    "reject": ("Reject a whitespace-only title", ["normalize", "   "], {"accepted": False}),
    "trim": ("Trim outer whitespace and keep inner spaces", ["normalize", "  Hello  QA  "],
             {"accepted": True, "title": "Hello  QA"}),
    "history": ("Do not retain titles after normalization", ["history"], {"titles": []}),
}
ALLOWED = ["titles_cli/__init__.py"]
RECIPE_SHA256 = sha256(b"qasensei-ledger-builder:titles:1.0.0").hexdigest()
OMITTED = {"accepted": True, "title": ""}
LEAKED = {"titles": ["Hello  QA"]}


def require(condition, message):
    if not condition:
        raise AssertionError(message)


def new_directory(path):
    try:
        path.mkdir(mode=0o700)
    except FileExistsError as exc:
        raise FileExistsError(f"{path} already exists, use a new output directory") from exc


def save(path, value):
    with path.open("xb") as stream:
        stream.write(canon(value))
    return path


def read(path):
    return json.loads(path.read_bytes())


def digest(path):
    return sha256(path.read_bytes()).hexdigest()


def call(root, *args, code=0, refusal=None):
    proc = subprocess.run([CLI, *map(str, args)], cwd=root, capture_output=True, timeout=150)
    require(proc.returncode == code, (args[0], proc.returncode, proc.stdout[-350:], proc.stderr[-350:]))
    if refusal:
        require(json.loads(proc.stdout).get("code") == refusal, (refusal, proc.stdout[-300:]))
        return {"exit": code, "reason": refusal}
    if args[0] == "verify-export":
        require(proc.stdout == Path(args[args.index("--export") + 1]).read_bytes(), "verify changed export")
    return json.loads(proc.stdout)


def freeze(root):
    """Seal the expectations, including the negative witness, before building any target."""
    pin = _runner_sha256()
    catalog = {"schema": "sensei.qa.profile-catalog/1.0", "profiles": {PROFILE_ID: {
        "profile_digest": pin, "requires_teardown": True, "max_timeout_seconds": 60, "qualified": True}}}
    criteria, checks, mappings = [], [], []
    for name, (purpose, args, expected) in CASES.items():
        criterion, check = "C-" + name, "CHK-" + name
        criteria.append({"criterion_id": criterion, "owner": "fixture-qa", "feature_or_story": "titles",
                         "summary": purpose, "scope": "story", "waivable": False,
                         "requirement_ref": "qa-sensei#62/" + name, "text_ref": "contract.json",
                         "requirement_digest": normalized_sha([purpose, args, expected])})
        mappings.append({"criterion_id": criterion, "check_ids": [check]})
        checks.append({
            "check_id": check, "purpose": purpose, "profile": PROFILE_ID, "profile_digest": pin,
            "actions": [{"action": "assert_json", "op": "argv", "args": args, "parse_json": True}],
            "depends_on": ["CHK-trim"] if name == "history" else [], "setup": {},
            "fixture_hashes": {}, "inputs": [], "outputs": [], "expected": expected,
            "comparator": "exact_json", "required_evidence": ["receipt", "stdout"],
            "effects": EFFECTS, "timeout_seconds": 30, "resource_limits": {}, "teardown": {"required": True},
        })
    obligations = []
    for stage in ("baseline", "pre_merge", "landed"):
        ids = [c["check_id"] for c in checks]
        obligations.append({
            "obligation_id": "OBL-" + stage, "scope": "story", "stage": stage, "purpose": "Check titles",
            "subject_rule": "exact_subject", "check_ids": ids, "required_check_ids": ids,
            "expected_verdict": "failed" if stage == "baseline" else "passed",
            "expected_witness": {"check_id": "CHK-reject", "observed": OMITTED} if stage == "baseline" else None,
            "target_values": {c["check_id"]: c["expected"] for c in checks},
        })
    inventory = {"schema": "sensei.qa.inventory/1.0", "initiative_id": "qa-62", "criteria": criteria}
    draft = {"schema": "sensei.qa.oracle-draft/1.0", "initiative_id": "qa-62", "selected_scope": "story",
             "selected_criteria": [c["criterion_id"] for c in criteria], "checks": checks,
             "obligations": obligations, "mappings": mappings, "questions": [], "deferrals": [], "decisions": []}
    save(root / "contract.json", {"cases": CASES, "allowed_paths": ALLOWED,
                                  "baseline_witness": OMITTED, "history_witness": LEAKED})
    args = ["--inventory", save(root / "inventory.json", inventory), "--draft", save(root / "draft.json", draft),
            "--catalog", save(root / "catalog.json", catalog), "--policy", FIX / "notes-v2/policy.json"]
    preview = call(root, "oracle-preview", *args)
    require(preview["valid_for_freeze"], preview["refusals"])
    approval = save(root / "approval.json", {
        "schema": "sensei.qa.oracle-approval/1.0", "approval_ref": "test-only-62",
        "approver": "fixture-qa", "decision": "approved", "design_sha256": preview["design_sha256"]})
    save(root / "baseline-permission.json", {
        "approved": True, "permission_ref": "test-only-62-baseline", "scope": "story",
        "obligation_id": "OBL-baseline", "allowed_effects": EFFECTS})
    out = root / "oracle.json"
    call(root, "oracle-freeze", *args, "--approval", approval, "--out", out, "--ack-out", root / "ack.json")
    require(read(root / "ack.json")["oracle_sha256"] == digest(out), "oracle ack mismatch")
    return digest(out)


def git(repo, *args):
    return subprocess.check_output(["git", "-C", repo, *args], env=git_env(), text=True, timeout=30).strip()


def git_env():
    env = {"PATH": os.environ["PATH"], "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1"}
    for role in ("AUTHOR", "COMMITTER"):
        env.update({f"GIT_{role}_NAME": "QA Fixture", f"GIT_{role}_EMAIL": "fixture@example.invalid",
                    f"GIT_{role}_DATE": "2026-12-25T00:00:00Z"})
    return env


def build(root, repo, base, label, stage):
    """Use actual committed bytes and a local builder, with no Code attestation."""
    require(not git(repo, "status", "--porcelain"), "dirty source before build")
    source = FIX / "ledger-cli-v2/builder.py"
    spec = util.spec_from_file_location("fixture_builder", source)
    builder = util.module_from_spec(spec)
    spec.loader.exec_module(builder)
    info = builder.build_committed_wheel(
        repo, root / label, base_commit=base, env=git_env(), dist_name="titles-cli", version="1.0.0",
        variant="titles", operation_id="titles-" + label, scope="story", stage=stage, repo_label="fixture",
        producer="operator", authenticated=False,
    )
    # The pilot builds an unauthenticated local operator fixture receipt directly;
    # no upstream Code plan or attestation is emitted or claimed.
    rc = info["build_receipt"]
    require(rc.get("recipe_sha256") == info["expected_subject"].get("recipe_sha256") == RECIPE_SHA256,
            "title fixture builder recipe differs from the frozen expectation")
    require(rc.get("producer") == "operator" and rc.get("authenticated") is False
            and "attestation_ref" not in rc and "plan_sha256" not in rc,
            "local pilot receipt must be an explicit unauthenticated operator fixture")
    require(info["trusted_policy"].get("require_authenticated") is False,
            "local pilot policy must explicitly mark require_authenticated=False")
    return info


def candidates(root):
    repo = root / "repo"
    pkg = repo / "titles_cli"
    require([(pkg / "__init__.py").relative_to(repo).as_posix()] == ALLOWED, "title fixture scope changed")
    pkg.mkdir(parents=True)
    git(repo, "init", "-q", "-b", "main")
    git(repo, "commit", "-qm", "Empty fixture", "--allow-empty")
    base = git(repo, "rev-parse", "HEAD")
    good = (FIX / "delivery-integrity/title_service.py").read_text() + "\nfrom .cli import main\n"
    missing = good.replace('raise ValueError("title must not be blank")', 'return ""')
    side_effect = good.replace("    return cleaned", '    from pathlib import Path\n'
                               '    Path("title-history.txt").write_text(cleaned)\n    return cleaned')
    require(len({missing, good, side_effect}) == 3, "negative controls disappeared")
    shutil.copyfile(FIX / "delivery-integrity/cli.py", pkg / "cli.py")

    def commit(source, label):
        (pkg / "__init__.py").write_text(source)
        git(repo, "add", "titles_cli")
        git(repo, "commit", "-qm", label)

    commit(missing, "Original missing rejection")
    original = build(root, repo, base, "original", "baseline")
    yield "original", original
    base = original["commit"]
    git(repo, "switch", "-qc", "candidate")
    commit(good, "Trim and reject empty titles")
    require(git(repo, "diff", "--name-only", base, "HEAD").splitlines() == ALLOWED, "scope changed")
    clean = build(root, repo, base, "clean", "pre_merge")
    for label, contents in (("omitted", missing), ("history", side_effect)):
        git(repo, "switch", "-qc", label, "candidate")
        commit(contents, label)
        require(git(repo, "diff", "--name-only", "candidate", "HEAD").splitlines() == ALLOWED, label)
        yield label, build(root, repo, base, label, "pre_merge")
    git(repo, "switch", "-q", "candidate")
    yield "clean", clean
    git(repo, "switch", "-q", "main")
    git(repo, "merge", "-q", "--no-ff", "candidate", "-m", "Disposable local landing")
    landed = build(root, repo, base, "landed", "landed")
    require(git(repo, "rev-parse", "HEAD^1") == base and git(repo, "rev-parse", "HEAD^2") == clean["commit"]
            and landed["tree"] == clean["tree"] and landed["wheel_sha256"] == clean["wheel_sha256"],
            "landing must be a separate merge of the same product bytes")
    yield "landed", landed


def skip_rejection(plan, out, captures):
    """Inject an omitted dispatch, never edit a completed bundle or count it as executed."""
    first, *rest = plan["checks"]
    require(first["id"] == "CHK-reject" and first.get("required", True), "wrong skipped check")
    result = run_installed_package_plan({**plan, "checks": rest}, out, captures)
    result["checks"].insert(0, {
        "status": "skipped", "reported_status": "skipped", "exit_code": 0,
        "reason": "test-only omitted dispatch", "observed": {},
    })
    return result


def lineage(folder):
    return ["--build-receipt", folder / "build.json", "--policy", folder / "policy.json",
            "--subject", folder / "expected.json"]


def verify(folder, pins, *, export=None, build=None, refusal=None):
    args = lineage(folder)
    if build:
        args[1] = build
    if pins["observed"]:
        args += ["--expected-artifact-sha256", pins["wheel_sha256"]]
    return call(folder, "verify-export", "--format", "2", "--export", export or folder / "export.json",
                "--export-sha256", pins["export_sha256"], "--bundle", folder / "bundle",
                "--report", folder / "report.json", "--oracle-sha256", pins["oracle_sha256"],
                "--plan-sha256", pins["plan_sha256"], "--subject-digest", pins["subject_digest"],
                "--stage", pins["stage"], "--operation-id", pins["operation_id"], *args,
                code=2 if refusal else 0, refusal=refusal)


def assess(folder, oracle, code):
    return call(folder, "gate", "--format", "2", "--export", folder / "export.json",
                "--oracle", oracle, "--require-lineage", code=code)


def source_for_build(info):
    candidate = verify_source_candidate(str(info["repo_dir"]), info["commit"], info["base_commit"])
    for key in ("repository", "base_commit", "commit", "tree", "diff_sha256"):
        require(candidate[key] == info["build_receipt"][key] == info["expected_subject"][key],
                f"build and source disagree at {key}")
    return candidate


def exercise(root, label, info, oracle_sha):
    stage = info["build_receipt"]["stage"]
    folder = root / label
    new_directory(folder)
    plan, bundle, oracle = folder / "plan.json", folder / "bundle", root / "oracle.json"
    profile = dict(info["runtime_profile"])
    skipped, unavailable = label == "skipped", label == "unavailable"
    if unavailable:
        profile["wheel_path"] = str(folder / Path(profile["wheel_path"]).name)
    extra = ["--baseline-permission", root / "baseline-permission.json"] if stage == "baseline" else []
    source = source_for_build(info)
    subject = dict(info["subject"], source_qualified=True, candidate_ref=normalized_sha(source))
    call(folder, "bind", "--oracle", oracle, "--oracle-sha256", oracle_sha,
         "--obligation", "OBL-" + stage, "--stage", stage, "--scope", "story",
         "--run-key", "qa-62-" + label, "--subject", save(folder / "subject.json", subject),
         "--candidate", save(folder / "candidate.json", source),
         "--profile", PROFILE_ID, "--runtime-profile", save(folder / "runtime.json", profile),
         "--task-id", "qa-62", "--suite", "titles", "--out", plan, *extra)
    plan_sha = digest(plan)
    if skipped:
        _, status = evidence.run_v2_plan(str(plan), plan_sha, str(bundle), runner_override=skip_rejection)
        require(status == 0, "skipped dispatch control did not complete")
    else:
        call(folder, "run", "--format", "2", "--plan", plan, "--plan-sha256", plan_sha,
             "--out", bundle, code=3 if unavailable else 0)
    receipt = read(bundle / "receipt.json")
    require(source == source_for_build(info) == read(plan)["candidate"] == receipt["source"],
            "candidate changed during execution")
    rows = receipt["checks"]
    require([r["id"] for r in rows] == ["CHK-" + key for key in CASES], "lost check identity or order")
    require(receipt["cleanup_status"] == "clean",
            (label, "cleanup", receipt["cleanup_status"], receipt["execution_phase"],
             [o.get("kind") for o in receipt.get("unresolved_obligations", [])]))
    require(all(r["required"] for r in rows),
            (label, "mandatory coverage", [r["id"] for r in rows if not r["required"]]))
    expected = {key: value[2] for key, value in CASES.items()}
    states = dict.fromkeys(CASES, "passed")
    if label in ("original", "omitted", "recheck"):
        states["reject"], expected["reject"] = "failed", OMITTED
    if label == "history":
        states["history"], expected["history"] = "failed", LEAKED
    if skipped:
        states["reject"], expected["reject"] = "skipped", {}
    if unavailable:
        expected, states = dict.fromkeys(CASES, {}), dict.fromkeys(CASES, "not_run")
        require(receipt["execution_phase"] == "pre_dispatch_refused", "unavailable wheel was dispatched")
    for row in rows:
        name = row["id"].removeprefix("CHK-")
        require((row["status"], row["observed"], row["exit_code"]) ==
                (states[name], expected[name], None if unavailable else 0), (label, name, row))
    code = 2 if skipped or unavailable else int("failed" in states.values())
    build_doc = info["build_receipt"]
    for filename, key in (("build", "build_receipt"), ("expected", "expected_subject"), ("policy", "trusted_policy")):
        save(folder / (filename + ".json"), info[key])
    provenance = [*lineage(folder), "--stage", stage, "--operation-id", build_doc["operation_id"]]
    report = call(folder, "report", "--format", "2", "--bundle", bundle, *provenance)
    exported = call(folder, "export", "--format", "2", "--bundle", bundle, "--out", folder / "export.json",
                    "--report-out", folder / "report.json", *provenance)
    require(report == read(folder / "report.json"), "recomputed report differs")
    require(exported["verdict"] == ("passed", "failed", "incomplete")[code], (label, exported["verdict"]))
    require(exported["lineage_status"] == ("unverified" if unavailable else "verified"), "unexpected lineage")
    require(exported["source_qualified"] is (not unavailable), "wrong source qualification")
    pins = {
        "oracle_sha256": oracle_sha, "plan_sha256": plan_sha, "build_sha256": digest(folder / "build.json"),
        "subject_digest": read(plan)["subject_digest"], "commit": info["commit"], "tree": info["tree"],
        "wheel_sha256": info["wheel_sha256"], "stage": stage, "operation_id": build_doc["operation_id"],
        "receipt_producer": build_doc["producer"], "receipt_authenticated": build_doc["authenticated"],
        "export_sha256": digest(folder / "export.json"), "receipt_sha256": digest(bundle / "receipt.json"),
        "observed": not unavailable, "gate_exit": code, "verdict": exported["verdict"],
        "source_qualified": exported["source_qualified"], "candidate_sha256": digest(folder / "candidate.json"),
        "checks": [{k: row[k] for k in ("id", "expected", "observed", "status", "exit_code", "reason")}
                   for row in rows],
    }
    require(verify(folder, pins) == exported, "offline verification changed evidence")
    gate = assess(folder, oracle, code)
    require(gate["exit_code"] == code, "gate summary differs")
    save(folder / "gate.json", gate)
    return pins


def controls(root, cases):
    """Supply exactly one wrong input per comparison, keeping all other pins fixed."""
    clean, omitted = cases["clean"], cases["omitted"]
    folder = root / "clean"
    report = save(root / "producer-claim.json", {
        "commit": omitted["commit"], "wheel_sha256": omitted["wheel_sha256"],
        "implemented": True, "tests": "all green", "verdict": "passed"})
    failures = {
        "prose_only": verify(root / "omitted", {**omitted, "export_sha256": digest(report)},
                             export=report, refusal="invalid_export"),
        "retained_digest": verify(folder, {**clean, "export_sha256": omitted["export_sha256"]},
                                  refusal="export_sha256_mismatch"),
        "artifact": verify(folder, {**clean, "wheel_sha256": omitted["wheel_sha256"]}, refusal="pin_mismatch"),
        "swapped_build": verify(folder, clean, build=root / "omitted/build.json", refusal="provenance_mismatch"),
        "pre_merge_as_landed": verify(root / "landed", cases["landed"], build=folder / "build.json",
                                      refusal="provenance_mismatch"),
    }
    # The actual report is still red on the exact artifact named by the green claim.
    require(verify(root / "omitted", omitted)["verdict"] == "failed", "claim displaced observations")
    return failures


def snapshot(folder):
    return {str(p.relative_to(folder)): (digest(p), p.stat().st_mtime_ns)
            for p in folder.rglob("*") if p.is_file()}


def replay(folder, cases):
    original = snapshot(folder)
    for label, pins in cases.items():
        saved = folder / label
        candidate = read(saved / "candidate.json")
        require(digest(saved / "candidate.json") == pins["candidate_sha256"]
                and candidate == read(saved / "plan.json")["candidate"] == read(saved / "bundle/receipt.json")["source"]
                and candidate["tree"] == pins["tree"] and candidate["commit"] == pins["commit"],
                "retained Git source changed")
        require(digest(saved / "build.json") == pins["build_sha256"]
                and digest(saved / "bundle/receipt.json") == pins["receipt_sha256"]
                and digest(folder / "oracle.json") == pins["oracle_sha256"], "changed retained evidence")
        require(not Path(read(saved / "runtime.json")["wheel_path"]).exists(), "producer still present")
        verified = verify(saved, pins)
        require(verified["verdict"] == pins["verdict"] and verified["source_qualified"] is pins["source_qualified"],
                "replay outcome changed")
        require(assess(saved, folder / "oracle.json", pins["gate_exit"]) == read(saved / "gate.json"),
                "replay gate changed")
    require(snapshot(folder) == original, "replay mutated retained evidence")


def qualify(root):
    # Library and CLI callers should bind the same canonical fixture location.
    root = root.resolve()
    require(CLI.is_file() and not util.find_spec("manager_sensei") and not shutil.which("manager-sensei")
            and not list(metadata.distributions(name="manager-sensei")), "use standalone installed QA")
    new_directory(root)
    producer, source = root / "producer", root / "producer/evidence"
    source.mkdir(parents=True)
    pin = freeze(source)
    save(root / "frozen-pins.json", {
        "oracle_sha256": pin, "contract_sha256": digest(source / "contract.json"), "recipe_sha256": RECIPE_SHA256,
    })
    runs = {}
    for label, info in candidates(producer):
        if label == "clean":
            for name in ("skipped", "unavailable"):
                runs[name] = exercise(source, name, info, pin)
        runs[label] = exercise(source, label, info, pin)
        if label == "omitted":
            runs["recheck"] = exercise(source, "recheck", info, pin)
            require(runs["recheck"]["checks"] == runs["omitted"]["checks"], "negative control lost")
        if label == "clean":
            # The inventory copy can diverge while the committed build remains clean.
            repo = shutil.copytree(info["repo_dir"], producer / "inventory-copy")
            extra = repo / "extra_note.txt"
            require(git(repo, "rev-parse", "HEAD") == info["commit"], "inventory on wrong candidate")
            with extra.open("x") as f:
                f.write("Untracked fixture note.\n")
            paths = git(repo, "ls-files", "--others", "--exclude-standard").splitlines()
            require(paths == ["extra_note.txt"], "expected one untracked file")
            try:
                verify_source_candidate(str(repo), info["commit"], info["base_commit"])
            except QAError as exc:
                inventory_refusal = exc.code
            else:
                raise AssertionError("verify_source_candidate must refuse a dirty inventory checkout")
            # Runtime executes the clean committed wheel only, proving runtime
            # checks alone cannot observe untracked files in another checkout.
            runs["extra_file"] = exercise(source, "extra_file", info, pin)
            require(runs["extra_file"]["checks"] == runs["clean"]["checks"], "file changed observations")
            require(not git(info["repo_dir"], "status", "--porcelain"), "build checkout changed")
    require(len({runs[k]["subject_digest"] for k in ("clean", "extra_file", "skipped", "unavailable")}) == 1,
            "control subject drift")
    require(runs["clean"]["subject_digest"] != runs["landed"]["subject_digest"], "landed proof reused")
    require(runs["recheck"]["subject_digest"] == runs["omitted"]["subject_digest"], "changed control")
    require(digest(source / "contract.json") == read(root / "frozen-pins.json")["contract_sha256"],
            "contract changed during qualification")
    failures = controls(source, runs)
    save(root / "retained-pins.json", runs)
    retained = root / "retained"
    shutil.copytree(source, retained)
    require(snapshot(retained) == snapshot(source), "evidence transfer differs")
    producer.rename(root / "archived-producer")
    for _ in range(2):
        replay(retained, read(root / "retained-pins.json"))
    return save(root / "qualification.json", {
        "scope": "local synthetic Git delivery with installed title CLI and QA. No cross-tool acceptance.",
        "oracle_sha256": pin, "profile_sha256": _runner_sha256(), "cases": runs, "refusals": failures,
        "authenticated_code_build": False,
        "build_receipt_mode": "unauthenticated_operator_fixture",
        "inventory": {"extra": paths, "allowed": ALLOWED, "upstream": "discrepancy",
                      "checkout": "inventory-copy", "commit": runs["clean"]["commit"],
                      "runtime": "not_observable", "runtime_subject": "clean_committed_wheel_only",
                      "source_verification_refusal": inventory_refusal, "exhaustive": False},
        "skip_method": "test runner suppressed mandatory dispatch before installed checks",
        "landing": "unauthenticated local operator fixture merge and rebuild (not an authenticated Code landing)",
        "offline_replays": 2,
        "producer_available_during_replay": False, "unchanged_files": len(snapshot(retained)),
    })


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", required=True, type=Path)
    print(qualify(parser.parse_args().out))
