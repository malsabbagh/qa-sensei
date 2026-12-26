"""Offline accounting control for #59. Run outside the checkout with an installed QA CLI.

The approvals and build receipts here are local fixtures. The solver checks an
abstract integer model. The installed ledger exercise measures runtime behavior
separately. Correspondence between the two remains unverified.
"""
import argparse
from hashlib import sha256
from importlib import metadata, util
import json
from pathlib import Path
import shutil
import subprocess
import sys

from qasensei_v2.common import canon, normalized_sha
from qasensei_v2.oracle import verify_source_candidate
from qasensei_v2.planner.acceptance import ACCEPTANCE_PLAN_SCHEMA, validate_acceptance_plan
from qasensei_v2.planner.envelope import build_stage_output
from qasensei_v2.planner.formal import FORMAL_PLAN_SCHEMA
from qasensei_v2.planner.verification import VERIFICATION_PLAN_SCHEMA, validate_verification_plan
from qasensei_v2.profiles.installed_package import PROFILE_ID, _runner_sha256

FIX = Path(__file__).resolve().parents[1] / "fixtures" / "ledger-cli-v2"
RULE = "R-ledger-cli-conservation"
CRITERION = "C-transfer"
GOOD = {"ok": True, "a_next": 6, "b_next": 9, "total": 15}
BAD = {"ok": True, "a_next": 6, "b_next": 5, "total": 11}
CLI = Path(sys.executable).with_name("qa-sensei")
# Keep the two independently expressed fixtures paired even if either translation changes.
FIXTURE_PINS = {
    "valid": ("f3df78e80f94a4f12270eebb4830ef573ffac4444b77e26c759804b1f7ef0d78",
              "6af0a91884a619dce61cf166af9fa5734d57b858f10ec2c76ec3cb4e91234975"),
    "missing-credit": ("321135e8b770704ebd693a24ad5be7c2307fc36cfda8cc8a58a84aec9a4286df",
                       "dedc02c7d0c7668542c1a58cb0f9ed79e6c6e79334721541c5103ada73cd568d"),
}


def check(condition, message):
    if not condition:
        raise RuntimeError(message)


def save(path, value):
    with path.open("xb") as f:
        f.write(canon(value))
    return path


def read(path):
    return json.loads(path.read_bytes())


def digest(path):
    return sha256(path.read_bytes()).hexdigest()


def call(folder, *args, code=0):
    proc = subprocess.run([CLI, *map(str, args)], cwd=folder, capture_output=True, timeout=150)
    check(proc.returncode == code, (args[0], proc.returncode, proc.stdout[-500:], proc.stderr[-500:]))
    return json.loads(proc.stdout)


def stage(name, subject, payload, parent=None):
    # Deterministic test projection from the selected requirement, with no model calls.
    route = {"provider": "local", "requested_model": "none", "observed_model": "none",
             "base_url_host": "", "mode": "replay", "calls": 0, "repair_attempts": 0,
             "usage": {"known": True, "total_tokens": 0, "input_tokens": 0, "output_tokens": 0,
                       "cost_usd": None}}
    return build_stage_output(
        stage=name, request_id=name, operation_id="qa-59", attempt_id="fixture",
        subject=subject, projected_input=payload, sanitized_input_digest=normalized_sha(payload),
        prompt_version="accounting-fixture/1", route=route, status="completed",
        payload_schema=payload["schema"], payload=payload, parent_artifact_digest=parent,
    )


def project(root):
    raw = read(FIX / "requirement.json")
    rule, = [r for r in raw["requirements"] if r["id"] == RULE]
    check(normalized_sha(rule) == "7dcef8d7a5e29ca67e842c5926111982af40b5054c2058700ce047ca0d703e99",
          "accounting requirement changed, review the mapping before qualification")
    story = {"story_id": "transfer", "title": "Conserve balances", "requirements": [dict(rule, mandatory=True)]}
    subject = {"source_id": "transfer", "base": "none", "head": None, "repo": "ledger-cli-v2",
               "content_sha256": normalized_sha(story)}
    save(root / "subject.json", subject)
    criteria = [{"criterion_id": CRITERION, "requirement_ids": [RULE], "origin": "owner_requirement",
                 "mandatory": True, "waivable": False, "summary": rule["text"],
                 "pass_condition": "The total after a legal transfer is unchanged.",
                 "fail_condition": "Either balance changes by the wrong amount."}]
    acceptance = validate_acceptance_plan({
        "schema": ACCEPTANCE_PLAN_SCHEMA, "story_id": "transfer", "revision": 1, "prior_revision_digest": None,
        "ambiguity_status": "clear", "independence_statement": {"isolated_from_candidate": True,
                                                               "limitations": ["Accounting fixture only"]},
        "criteria": criteria, "scope_exclusions": [], "unresolved_questions": [],
    }, story)
    acc = stage("acceptance", subject, acceptance)
    save(root / "acceptance.json", acc)
    native = {"check_id": "transfer", "criterion_ids": [CRITERION], "level": "component",
              "profile": PROFILE_ID, "proof_tier": "required", "fixture_ref": RULE,
              "independent_observable": "Check both balances and their sum in the installed CLI output.",
              "expected_observable": GOOD, "negative_control": {"description": "Missing credit",
                                                               "discriminating_observable": BAD},
              "evidence_type": "cli_json_stdout", "inconclusive_disposition": "incomplete_fail_closed",
              "clarification_owner": "qa-owner"}
    ver = validate_verification_plan({
        "schema": VERIFICATION_PLAN_SCHEMA, "story_id": "transfer", "acceptance_revision": 1,
        "parent_artifact_digest": acc["artifact_digest"], "checks": [native],
        "boundary_obligations": [], "risk_selection": None,
    }, acceptance, expected_parent_digest=acc["artifact_digest"], qualified_profiles={PROFILE_ID})
    save(root / "verification.json", stage("verification", subject, ver, acc["artifact_digest"]))
    save(root / "catalog.json", {"schema": "sensei.qa.profile-catalog/1.0", "profiles": {
        PROFILE_ID: {"profile_digest": _runner_sha256(), "requires_teardown": True,
                     "max_timeout_seconds": 60, "qualified": True}}})
    save(root / "policy.json", {"schema": "sensei.qa.policy/1.0",
         "limits": {"max_criteria": 8, "max_obligations": 8, "max_checks": 8,
                    "design_bytes": 262144, "plan_bytes": 262144},
         "allowed_effects": ["offline_venv_install", "local_process_exec"]})
    save(root / "checks.json", {"transfer": {
        "actions": [{"action": "cli_show", "op": "argv", "parse_json": True,
                     "args": ["transfer", "--a", "10", "--b", "5", "--amt", "4", "--json"]}],
        "expected": GOOD, "comparator": "exact_json", "teardown": {"action": "teardown", "required": True},
    }})


def model(fault):
    return {
        "schema": FORMAL_PLAN_SCHEMA, "plan_id": "FP-transfer", "criterion_id": CRITERION,
        "requested": True, "required": True, "representation": "abstract_model",
        "correspondence_verified": False,
        "variables": {"a": {"min": 0, "max": 10}, "b": {"min": 0, "max": 10}, "amt": {"min": 0, "max": 5}},
        "assumptions": ["amt >= 0", "amt <= a"],
        "transition": {"a": "a - amt", "b": "b" if fault else "b + amt", "amt": "amt"},
        "claim": "a_next + b_next == a + b",
        "independent_review": {"reviewed": False, "translation_checked": False,
                               "non_vacuity_checked": False, "reviewer": "pending-fixture"},
    }


def solver_query(fault):
    """Use independent integer constraints. No checker implementation or parser is shared."""
    # Check a nonzero admissible example and then ask for any violation of the invariant.
    credit = "b" if fault else "(+ b amount)"
    query = f"""(set-logic QF_LIA)
(set-option :timeout 5000)
(declare-const a Int)
(declare-const b Int)
(declare-const amount Int)
(define-fun debit () Int (- a amount))
(define-fun credit () Int {credit})
(assert (and (<= 0 amount) (<= amount a)))
(push)
(assert (and (= a 10) (= b 5) (= amount 4)))
(check-sat)
(pop)
(assert (distinct (+ debit credit) (+ a b)))
(check-sat)
"""
    if fault:
        query += """(assert (and (= a 10) (= b 5) (= amount 4)))
(check-sat)
(get-value (a b amount debit credit))
"""
    return query


def solver_check(folder, solver, fault):
    query = solver_query(fault)
    path = folder / "transfer.smt2"
    path.write_bytes(query.encode("ascii"))
    key = "missing-credit" if fault else "valid"
    check(digest(path) == FIXTURE_PINS[key][1], "different accounting query")
    proc = subprocess.run([solver, "-T:7", "-smt2", "transfer.smt2"], cwd=folder,
                          capture_output=True, text=True, check=True, timeout=10)
    (folder / "solver.txt").write_text(proc.stdout, encoding="ascii")
    statuses = [line for line in proc.stdout.splitlines() if line in ("sat", "unsat", "unknown")]
    if fault:
        check(all(pair in proc.stdout for pair in ("(a 10)", "(b 5)", "(amount 4)", "(debit 6)", "(credit 5)")),
              "missing concrete solver witness")
    check(statuses == (["sat", "sat", "sat"] if fault else ["sat", "unsat"]), "solver disagreement")
    return {"assumptions": statuses[0], "violation": statuses[1], "query_sha256": digest(folder / "transfer.smt2"),
            "output_sha256": digest(folder / "solver.txt")}


def freeze(root, name, solver):
    folder = root / name
    folder.mkdir()
    fault = name == "missing-credit"
    draft = save(folder / "draft-formal.json", model(fault))
    independent = solver_check(folder, solver, fault)
    frozen = folder / "formal.json"
    call(folder, "formal-freeze", "--plan", draft, "--reviewer", "qualification-fixture-only", "--out", frozen)
    plan = read(frozen)
    check({k: v for k, v in plan.items() if k != "independent_review"} ==
          {k: v for k, v in model(fault).items() if k != "independent_review"}, "different property")
    check(normalized_sha(plan) == FIXTURE_PINS[name][0], "different accounting translation")
    compiled = folder / "compiled"
    call(folder, "compile-oracle", "--subject", root / "subject.json", "--acceptance", root / "acceptance.json",
         "--verification", root / "verification.json", "--formal-plan", frozen, "--catalog", root / "catalog.json",
         "--check-overrides", root / "checks.json", "--out-dir", compiled)
    args = ["--inventory", compiled / "inventory.json", "--draft", compiled / "draft.json",
            "--policy", root / "policy.json", "--catalog", root / "catalog.json"]
    preview = call(folder, "oracle-preview", *args)
    check(preview["valid_for_freeze"], preview["refusals"])
    approval = save(folder / "fixture-approval.json", {"schema": "sensei.qa.oracle-approval/1.0",
                    "approval_ref": "test-only-accounting-59", "approver": "qualification-fixture-only",
                    "decision": "approved", "design_sha256": preview["design_sha256"]})
    call(folder, "oracle-freeze", *args, "--approval", approval, "--out", folder / "oracle.json",
         "--ack-out", folder / "ack.json")
    check(digest(folder / "oracle.json") == read(folder / "ack.json")["oracle_sha256"], "different oracle")
    return {**independent, "plan_digest": normalized_sha(plan), "oracle_sha256": digest(folder / "oracle.json")}


def exercise(root, design, variant, build):
    """Cross a frozen model with an independently built runtime, without editing a result."""
    folder = root / design / variant
    folder.mkdir()
    oracle = folder.parent / "oracle.json"
    frozen = folder.parent / "formal.json"
    plan = folder / "plan.json"
    result = folder / "result.json"
    bundle = folder / "bundle"
    candidate = verify_source_candidate(str(build["repo_dir"]), build["commit"], build["base_commit"])
    for key in ("repository", "base_commit", "commit", "tree", "diff_sha256"):
        check(candidate[key] == build["expected_subject"][key] == build["build_receipt"][key],
              f"source differs from the build at {key}")
    subject = save(folder / "subject.json", dict(build["subject"], source_qualified=True,
                                                  candidate_ref=normalized_sha(candidate)))
    profile = save(folder / "runtime.json", build["runtime_profile"])
    call(folder, "bind", "--oracle", oracle, "--oracle-sha256", digest(oracle),
         "--obligation", "OBL-transfer-pre_merge", "--scope", "story", "--stage", "pre_merge",
         "--run-key", f"qa-59-{design}-{variant}", "--subject", subject, "--profile", PROFILE_ID,
         "--candidate", save(folder / "source.json", candidate), "--runtime-profile", profile,
         "--task-id", "qa-59", "--suite", "accounting", "--out", plan)
    subject_digest = read(plan)["subject_digest"]
    faulty_model = design == "missing-credit"
    call(folder, "formal-check", "--plan", frozen, "--subject-digest", subject_digest,
         "--oracle-sha256", digest(oracle), "--max-states", "1000", "--timeout-seconds", "5",
         "--out", result, code=2 if faulty_model else 0)
    proof = read(result)
    check(proof["plan_digest"] == normalized_sha(read(frozen)) and proof["oracle_sha256"] == digest(oracle)
          and proof["subject_digest"] == subject_digest, "checker returned different evidence")
    check(not proof["implementation_proof_claimed"] and not proof["replaces_behavioral_qa"], "overclaim")
    if faulty_model:
        check(proof["status"] == "counterexample", "counterexample required")
        before, after = (proof["counterexample"][k] for k in ("pre_state", "post_state"))
        check(0 < before["amt"] <= before["a"]
              and after["a"] + after["b"] != before["a"] + before["b"]
              and after["a"] == before["a"] - before["amt"]
              and after["b"] == before["b"], "unexpected counterexample")
    else:
        check(proof["status"] == "proved_under_assumptions", "native proof missing")

    call(folder, "run", "--format", "2", "--plan", plan, "--plan-sha256", digest(plan), "--out", bundle)
    receipt = read(bundle / "receipt.json")
    check(receipt["source"] == candidate, "runtime observed different source")
    row, = receipt["checks"]
    faulty_runtime = variant == "faulty_zero_exit"
    check(row["exit_code"] == 0 and row["observed"] == (BAD if faulty_runtime else GOOD), row["observed"])
    check(row["status"] == ("failed" if faulty_runtime else "passed") and receipt["cleanup_status"] == "clean",
          "runtime verdict or cleanup differs")
    export, report = folder / "export.json", folder / "report.json"
    # Local fixture evidence carries no claim of a signed CodeSensei attestation.
    receipt_doc = {k: v for k, v in build["build_receipt"].items()
                   if k not in ("authenticated", "attestation_ref", "plan_sha256")}
    receipt_doc["producer"] = "operator"
    policy = {"trusted_producers": ["operator"], "trusted_builders": [receipt_doc["builder_id"]],
              "require_authenticated": False, "allowed_attestation_prefixes": []}
    lineage = ["--build-receipt", save(folder / "build.json", receipt_doc),
               "--policy", save(folder / "policy.json", policy),
               "--subject", save(folder / "expected.json", build["expected_subject"])]
    call(folder, "export", "--format", "2", "--bundle", bundle, "--out", export, "--report-out", report,
         *lineage, "--stage", "pre_merge", "--operation-id", receipt_doc["operation_id"])
    exported = read(export)
    check(exported["source_qualified"] and exported["lineage_status"] == "verified", "missing local build lineage")
    call(folder, "verify-export", "--format", "2", "--export", export, "--export-sha256", digest(export),
         "--bundle", bundle, "--report", report, "--oracle-sha256", digest(oracle), "--plan-sha256", digest(plan),
         "--stage", "pre_merge", "--operation-id", receipt_doc["operation_id"], "--subject-digest", subject_digest,
         "--expected-artifact-sha256", build["wheel_sha256"], *lineage)
    gate_args = ["gate", "--format", "2", "--export", export, "--oracle", oracle, "--require-lineage"]
    gate = call(folder, *gate_args, "--formal-result", result, code=int(faulty_runtime or faulty_model))
    check(gate["source_qualified"], "gate lost the Git binding")
    check(("formal_counterexample:FP-transfer" in gate["reasons"]) == faulty_model, "wrong model verdict")
    check(("required_check_failed" in gate["reasons"]) == faulty_runtime, "wrong runtime verdict")
    save(folder / "gate.json", gate)
    return {"subject_digest": subject_digest, "candidate_ref": normalized_sha(candidate),
            "checker": proof["checker_id"], "version": proof["checker_version"],
            "formal": proof["status"], "counterexample": proof["counterexample"], "proof_sha256": digest(result),
            "wheel_sha256": build["wheel_sha256"], "commit": build["commit"], "tree": build["tree"],
            "observed": row["observed"], "process_exit": row["exit_code"], "check": row["status"],
            "export_sha256": digest(export), "gate_exit": gate["exit_code"], "reasons": gate["reasons"]}


def qualify(root, solver, pin):
    check(digest(solver) == pin, "independently pinned solver executable required")
    version = subprocess.check_output([solver, "-version"], text=True, timeout=10).strip()
    check(version.startswith("Z3 version 4.13.4 "), "use the pinned Z3 release")
    check(not util.find_spec("manager_sensei") and not shutil.which("manager-sensei")
          and not list(metadata.distributions(name="manager-sensei")), "standalone QA environment required")
    root.mkdir(mode=0o700)
    project(root)
    # Both test-only designs are sealed before either candidate artifact exists.
    designs = {key: freeze(root, key, solver) for key in ("valid", "missing-credit")}
    check(len({v["oracle_sha256"] for v in designs.values()}) == 2, "mutation retained original oracle")
    spec = util.spec_from_file_location("ledger_fixture", FIX / "builder.py")
    builder = util.module_from_spec(spec)
    spec.loader.exec_module(builder)
    builds = {name: builder.build_ledger_git_repo_and_wheel(
        root / ("source-" + name), root / ("wheels-" + name), variant=name, operation_id="transfer-" + name)
        for name in ("good", "faulty_zero_exit")}
    runs = {key: {name: exercise(root, key, name, build) for name, build in builds.items()} for key in designs}
    # Keep the passing model and behavior fixed. Change or omit one proof binding at a time.
    valid = root / "valid" / "good"
    subject = runs["valid"]["good"]["subject_digest"]
    oracle = designs["valid"]["oracle_sha256"]
    for label, who, which, field in (
        ("other-subject", runs["valid"]["faulty_zero_exit"]["subject_digest"], oracle, "subject"),
        ("other-oracle", subject, designs["missing-credit"]["oracle_sha256"], "oracle"),
        ("missing-subject", None, oracle, "subject"),
        ("missing-oracle", subject, None, "oracle"),
    ):
        result = root / f"{label}-result.json"
        args = (["--subject-digest", who] if who else []) + (["--oracle-sha256", which] if which else [])
        call(valid, "formal-check", "--plan", valid.parent / "formal.json", *args,
             "--max-states", "1000", "--timeout-seconds", "5", "--out", result)
        proof = read(result)
        check(proof["plan_digest"] == designs["valid"]["plan_digest"]
              and proof["status"] == "proved_under_assumptions", "expected the same passing model")
        held = call(valid, "gate", "--format", "2", "--export", valid / "export.json",
                    "--oracle", valid.parent / "oracle.json", "--formal-result", result, code=2)
        check(held["reasons"] == [f"formal_{field}_mismatch:FP-transfer"], "unexpected hold")
        save(root / (label + ".json"), held)

    return save(root / "qualification.json", {
        "scope": "synthetic accounting controls with real installed CLIs and offline Z3",
        "independent_human_review": False, "implementation_proof": False, "criterion": CRITERION,
        "requirement": RULE, "requirement_sha256": digest(FIX / "requirement.json"),
        "solver": version, "executable_sha256": pin, "installed_profile_sha256": _runner_sha256(),
        "designs": designs, "runs": runs,
    })


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--z3", type=Path, required=True)
    parser.add_argument("--z3-sha256", required=True)
    args = parser.parse_args()
    print(qualify(args.out.resolve(), args.z3.resolve(), args.z3_sha256))
