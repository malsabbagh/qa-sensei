"""Bind trusted local build handoffs, dispatch native obligations, replay portable evidence."""
from collections import Counter
from pathlib import Path
import platform
import sys

from .. import evidence
from ..common import (CAP, S40, S64, QAError, canon, ensure_dir_0700, fp, is_witnessed_mismatch,
                      loads_strict, normalized_sha as digest, read_regular, sha256_bytes, write_exclusive)
from ..oracle import _run_git, bind_plan, verify_source_candidate
from ..profiles.installed_package import PROFILE_ID, _validate_and_extract_config
from .design import verify_frozen
from .intake import audit_refs, closed, obligation, pinned, require, snapshot, string, unique

INDEX = "sensei.qa.architecture-evidence/1.0"


def _subject(base, subject):
    """Bind receipt identities by equality to validated pins and the allowed stage.

    Every build key must be a supplied repository and a validated snapshot ID.
    Before dispatch, _plan additionally requires the builder, producer, profile
    and recipe to equal the independently approved mapping for that rule.
    """
    closed(subject, "schema stage snapshot repositories builds", "sensei.qa.architecture-subject/1.0")
    pins = snapshot(subject["snapshot"], unique(base["repositories"], "repo_id"))
    repos = subject["repositories"]
    builds = subject["builds"]
    require(subject["stage"] in ("pre_merge", "landed") and isinstance(repos, dict)
            and isinstance(builds, dict) and builds.keys() <= repos.keys() <= pins.keys(),
            "unexpected stage, repository or build")
    for path in repos.values():
        require(Path(string(path)).is_absolute(), "absolute repository paths required")
    require(len(set(repos.values())) == len(repos), "duplicate repository location")
    for repo, build in builds.items():
        closed(build, "wheel lock receipt")
        require(all(Path(string(build[k])).is_absolute() for k in ("wheel", "lock")),
                "absolute build paths required")
        rc = build["receipt"]
        closed(rc, "schema repository base_commit commit tree diff_sha256 output_sha256 recipe_sha256 "
                   "materials_sha256 builder_id builder_profile producer stage operation_id output_kind "
                   "platform digest_scope digest_algorithm", "sensei.code.build-receipt/1.0")
        require(rc["repository"] == repo and rc["commit"] == pins[repo]["commit"]
                and rc["tree"] == pins[repo]["tree"] and rc["stage"] == subject["stage"]
                and rc["materials_sha256"] == digest(pins[repo])
                and S40.fullmatch(string(rc["base_commit"]))
                and all(S64.fullmatch(string(rc[k])) for k in ("output_sha256", "recipe_sha256", "diff_sha256"))
                and rc["output_kind"] == "wheel" and rc["digest_algorithm"] == "sha256"
                and rc["digest_scope"] == "wheel_archive" and rc["platform"] == "py3-none-any"
                and string(rc["operation_id"]), "stale or incomparable build receipt")
    return pins


def _sources(base, subject, report, out):
    pins = _subject(base, subject)
    repos = subject["repositories"]
    candidates = {}
    require(len({Path(path).resolve() for path in repos.values()}) == len(repos),
            "ambiguous repository location")
    for repo, path in repos.items():
        require(not out.resolve().is_relative_to(Path(path).resolve()), "output inside source")
        pin = pins[repo]
        build = subject["builds"].get(repo)
        rc = build["receipt"] if build else None
        candidate = verify_source_candidate(path, pin["commit"], rc["base_commit"] if rc else pin["commit"])
        require(candidate["tree"] == pin["tree"], "source tree mismatch")
        if rc:
            require(candidate["diff_sha256"] == rc["diff_sha256"] and fp(build["wheel"])[0] == rc["output_sha256"],
                    "source diff or wheel mismatch")
        candidates[repo] = candidate
    checked_documents = set()
    for rule in base["rules"]:
        doc = rule["document"]
        key = digest(doc)
        if doc["repo_id"] in repos and key not in checked_documents:
            checked_documents.add(key)
            raw = _run_git(repos[doc["repo_id"]], ["--no-replace-objects", "cat-file", "blob",
                                                 doc["commit"] + ":" + doc["path"]])
            require(sha256_bytes(raw) == doc["sha256"], "policy document mismatch")
    if report:
        for row in report["coverage"]:
            for anchor in row["evidence"]:
                repo = anchor["repo_id"]
                require(repo in repos, "missing referenced evidence repository")
                # Resolve against the exact Git tree, never ignored local files.
                ref = pins[repo]["commit"] + ":" + anchor["path"]
                oid = _run_git(repos[repo], ["--no-replace-objects", "rev-parse", "--verify", ref])
                require(oid.decode().strip() == anchor["blob"], "stale evidence blob")
                raw = read_regular(Path(repos[repo]) / anchor["path"])
                require(max(1, len(raw.splitlines())) >= anchor["end_line"], "stale evidence lines")
    return candidates


def _plan(ctx, frozen, rule, item):
    subject = ctx["subject"]
    repo = rule["repo_id"]
    stage = subject["stage"]
    build = subject["builds"][repo]
    rc = build["receipt"]
    candidate = ctx["candidates"][repo]
    require(all(rc[k] == item[k] for k in ("builder_id", "producer", "builder_profile", "recipe_sha256"))
            and all(rc[k] == candidate[k] for k in ("base_commit", "commit", "tree", "diff_sha256")),
            "unapproved builder, recipe or source")
    oracle = frozen["oracles"][rule["rule_id"]]
    obl, = [o for o in oracle["obligations"] if o["stage"] == stage]
    raw = canon(oracle)
    runtime = {key: item[key] for key in ("version", "dist_name", "module_name", "entry_point")}
    runtime.update(wheel_path=build["wheel"], lock_path=build["lock"], expected_wheel_sha256=rc["output_sha256"])
    bound = {
        "kind": "package", "source_qualified": True, "operation_id": rc["operation_id"],
        "snapshot": subject["snapshot"], "repo_id": repo, "build_sha256": digest(rc),
        "baseline_digest": digest(frozen["baseline"]), "frozen_sha256": ctx["frozen_sha256"],
        "artifact": {"kind": "wheel", "platform": rc["platform"], "algorithm": "sha256",
                     "digest_scope": "wheel_archive", "expected_sha256": rc["output_sha256"]},
    }
    _, plan, _ = bind_plan(
        raw, sha256_bytes(raw), obl["obligation_id"], "story", stage, "run-" + digest(bound),
        bound, PROFILE_ID, candidate_obj=candidate, runtime_profile=runtime,
        task_id=oracle["initiative_id"], suite="architecture", environment=ctx["environment"],
    )
    # The separately entrusted exact subject bytes authorize this local build only.
    # No receipt-supplied authentication flag or candidate-selected trust policy.
    policy = {"trusted_builders": [item["builder_id"]], "trusted_producers": [item["producer"]],
              "require_authenticated": False, "allowed_attestation_prefixes": []}
    return plan, {"build_receipt": rc, "trusted_policy": policy, "expected_subject": rc}


def _present(expected, observed):
    """A missing field or null placeholder cannot witness a behavioral mismatch."""
    if isinstance(expected, dict):
        return (isinstance(observed, dict) and expected.keys() <= observed.keys()
                and all(_present(v, observed[k]) for k, v in expected.items()))
    return observed is not None or expected is None


def _check(bundle, spec, check):
    expected, observed = spec["expected"], check["observed"]
    require(check["id"] == spec["id"] and check["required"] is True
            and check["check_spec_sha256"] == digest(spec) and canon(check["expected"]) == canon(expected)
            and spec["required"] is True, "wrong mandatory check")
    complete = (check["exit_code"] == 0 and not check["timeout"] and not check["output_capped"]
                and check["reported_status"] == "passed" and observed.keys() == expected.keys()
                and _present(expected, observed))
    if complete:
        try:
            stdout = loads_strict(read_regular(bundle / check["stdout"]["path"]))
        except QAError:
            stdout = None
        complete = canon(stdout) == canon(observed)
    if complete and is_witnessed_mismatch(check):
        status, reason = "failed", "expected_mismatch"
    elif complete and check["status"] == "passed" and canon(expected) == canon(observed):
        status, reason = "passed", None
    else:
        status, reason = "incomplete", "missing_mandatory_observation"
    return {"check_id": spec["id"], "required": True, "status": status, "reason": reason,
            "expected": expected, "observed": observed if complete else None}


def _verify_native(directory, plan, provenance, oracle):
    bundle = directory / "bundle"
    export = directory / "export.json"
    pin = fp(export)[0]
    pins = {k: plan[k] for k in ("operation_id", "scope", "stage", "obligation_id",
                                 "oracle_sha256", "subject_digest", "task_id", "suite")}
    pins["plan_sha256"] = sha256_bytes(canon(plan))
    _, exp, report = evidence.verify_export_v2(str(export), pin, str(bundle),
                                              expected_pins=pins, **provenance)
    receipt = loads_strict(read_regular(bundle / "receipt.json"))
    require(receipt["source"] == plan["candidate"] and receipt["candidate_unchanged"] is True
            and len(receipt["checks"]) == len(plan["checks"]), "wrong native source or checks")
    gate = evidence.gate_v2(exp, oracle_bytes=canon(oracle))
    checks = [_check(bundle, spec, check)
              for spec, check in zip(plan["checks"], receipt["checks"], strict=True)]
    states = {c["status"] for c in checks}
    if not report["source_qualified"] or gate["exit_code"] == 2:
        status, reason = "incomplete", "native_gate_hold"
    elif "incomplete" in states:
        status, reason = "incomplete", "missing_mandatory_observation"
    elif "failed" in states and gate["exit_code"] == 1:
        status, reason = "failed", "expected_mismatch"
    elif states == {"passed"} and gate["exit_code"] == 0:
        status, reason = "passed", None
    else:
        status, reason = "incomplete", "inconsistent_verdict"
    return status, reason, {
        "oracle_sha256": plan["oracle_sha256"], "plan_sha256": pins["plan_sha256"],
        "export_sha256": pin, "receipt_sha256": exp["receipt_ref"]["sha256"],
        "artifact_sha256": exp["observed_artifact_sha256"], "checks": checks,
        "export": directory.name + "/export.json", "gate": gate,
    }


def _project(ctx, frozen, root, *, execute):
    base, subject = frozen["baseline"], ctx["subject"]
    items = verify_frozen(frozen)
    _subject(base, subject)
    refs = audit_refs(base, subject["snapshot"], **ctx["audit"])
    repos = subject["repositories"]
    rules = []
    jobs = []
    for rid, rule in sorted(unique(base["rules"], "rule_id").items()):
        repo = rule["repo_id"]
        oid = obligation(base, rule)
        row = {"rule_id": rid, "repo_id": repo, "obligation_id": oid, "finding_ids": refs.get(rid, []),
               "status": "incomplete", "reason": None, "evidence": None,
               "exceptions": [e for e in base["exceptions"] if e["rule_id"] == rid]}
        rules.append(row)
        if repo not in repos or (rule["peer"] and rule["peer"] not in repos):
            row["reason"] = "missing_peer" if repo in repos else "missing_repository"
        elif rule["document"]["repo_id"] not in repos:
            row["reason"] = "missing_policy_repository"
        elif rule["peer"]:
            row.update(status="unsupported", reason="no_peer_fixture")
        elif rid not in items:
            if rule["kind"] == "semantic":
                row.update(status="manual", reason="manual_review_required")
            else:
                row["reason"] = "missing_approved_mapping"
        elif repo not in subject["builds"]:
            row["reason"] = "missing_build"
        else:
            plan, prov = _plan(ctx, frozen, rule, items[rid])
            row["obligation_id"] = plan["obligation_id"]
            directory = root / oid
            if execute:
                _validate_and_extract_config(plan, str(directory / "bundle"))
            jobs.append((row, directory, plan, prov))

    if execute:
        ensure_dir_0700(root)
        write_exclusive(root / "context.json", canon(ctx))
        write_exclusive(root / "frozen.json", canon(frozen))
    for row, directory, plan, prov in jobs:
        require(not directory.is_symlink(), "unexpected evidence link")
        if execute:
            ensure_dir_0700(directory)
            plan_path = directory / "plan.json"
            bundle = directory / "bundle"
            write_exclusive(plan_path, canon(plan))
            evidence.run_v2_plan(str(plan_path), sha256_bytes(canon(plan)), str(bundle))
            evidence.export_v2(str(bundle), str(directory), **prov)
        require(read_regular(directory / "plan.json") == canon(plan), "plan substitution")
        oracle = frozen["oracles"][row["rule_id"]]
        row["status"], row["reason"], row["evidence"] = _verify_native(directory, plan, prov, oracle)
    counts = Counter(r["status"] for r in rules)
    return {
        "schema": INDEX, "project_id": base["project_id"], "baseline_digest": digest(base),
        "baseline_revision": base["revision"], "snapshot": subject["snapshot"], "stage": subject["stage"],
        "frozen_sha256": ctx["frozen_sha256"], "context_sha256": sha256_bytes(canon(ctx)),
        "subject_sha256": ctx["subject_sha256"], "report_sha256": ctx["audit"]["report_sha"],
        "rules": rules, "coverage": {"declared": len(rules), "eligible": len(items),
            "tested": counts["passed"] + counts["failed"],
            **{k: counts[k] for k in ("manual", "unsupported", "incomplete", "passed", "failed")}},
    }


def run(root, frozen, frozen_sha, subject, subject_sha, audit):
    verify_frozen(frozen)
    require(sha256_bytes(canon(frozen)) == frozen_sha, "noncanonical frozen handoff")
    base = frozen["baseline"]
    audit_refs(base, subject["snapshot"], **audit)
    candidates = _sources(base, subject, audit["report"], root)
    ctx = {"frozen_sha256": frozen_sha, "subject_sha256": subject_sha, "subject": subject,
           "audit": audit, "candidates": candidates,
           "environment": {"python": platform.python_version(), "platform": sys.platform,
                           "machine": platform.machine(), "interpreter_sha256": fp(Path(sys.executable).resolve())[0]}}
    require(len(canon(ctx)) <= CAP and len(canon(frozen)) <= CAP, "handoff exceeds limit")
    index = _project(ctx, frozen, root, execute=True)
    require(candidates == _sources(base, subject, audit["report"], root), "source changed during run")
    raw = canon(index)
    require(len(raw) <= CAP, "index exceeds limit")
    write_exclusive(root / "index.json", raw)
    return {"index_sha256": sha256_bytes(raw), "coverage": index["coverage"]}


def verify(path, index_sha, frozen_sha, vector, stage):
    index = pinned(path, index_sha)
    require(index["schema"] == INDEX and index["stage"] == stage and index["snapshot"] == vector
            and index["frozen_sha256"] == frozen_sha, "wrong index subject, stage or approval")
    root = path.parent
    frozen = pinned(root / "frozen.json", frozen_sha)
    ctx = pinned(root / "context.json", index["context_sha256"])
    rebuilt = _project(ctx, frozen, root, execute=False)
    require(canon(index) == canon(rebuilt), "index disagrees with verified native evidence")
    return rebuilt


def collect_redacted_checks(plan, oracle, observe, *, staged, before_execute=None):
    """Run a native plan and project only validated observations and binding hashes."""
    from tempfile import TemporaryDirectory

    with TemporaryDirectory(prefix="qa-impact-") as scratch:
        root = Path(scratch)
        paths = {}
        for original, data in staged.items():
            path = root / Path(original).name
            write_exclusive(path, data, mode=0o400)
            paths[original] = str(path)
        runtime = dict(plan["runtime_profile"])
        for field in ("wheel_path", "lock_path"):
            runtime[field] = paths[runtime[field]]
        runtime["extra_wheels"] = [paths[path] for path in runtime["extra_wheels"]]
        plan = {**plan, "runtime_profile": runtime}
        raw = canon(plan)
        plan_sha = sha256_bytes(raw)
        bundle = root / "bundle"
        plan_file = root / "plan.json"
        write_exclusive(plan_file, raw)
        _validate_and_extract_config(plan, str(bundle))
        if before_execute is not None:
            before_execute(plan_sha, plan["oracle_sha256"],
                           [digest(check["actions"]) for check in plan["checks"]])
        receipt, _ = evidence.run_v2_plan(str(plan_file), plan_sha, str(bundle))
        receipt_sha = sha256_bytes(read_regular(bundle / "receipt.json"))
        consistent = (
            receipt["plan_sha256"] == plan_sha and receipt["oracle_sha256"] == sha256_bytes(canon(oracle))
            and receipt["subject_digest"] == plan["subject_digest"]
            and receipt["source"] == plan["candidate"]
            and receipt["cleanup_status"] == "clean" and receipt["candidate_unchanged"] is True
            and (receipt["artifact"] or {}).get("observed_artifact_sha256")
            == runtime["expected_wheel_sha256"] and len(receipt["checks"]) == len(plan["checks"])
        )
        rows = []
        if consistent:
            rows = [observe(bundle, spec, row) for spec, row in zip(plan["checks"], receipt["checks"], strict=True)]
        return rows, {"native_plan_sha256": plan_sha, "native_receipt_sha256": receipt_sha,
                      "frozen_oracle_sha256": receipt["oracle_sha256"]}
