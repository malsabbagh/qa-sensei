"""R6 retry-amplification independent oracle, bound trace validation, and offline replay."""
from pathlib import Path
import platform
import re
import sys

from .. import evidence
from ..common import (CAP, S40, S64, QAError, canon, canon_no_lf, ensure_dir_0700, fp,
                      is_int, is_witnessed_mismatch, loads_strict, normalized_sha as digest,
                      read_regular, sha256_bytes, write_exclusive)
from ..oracle import bind_plan, oracle_freeze, oracle_preview, verify_source_candidate
from ..planner.acceptance import ACCEPTANCE_PLAN_SCHEMA, validate_acceptance_plan
from ..planner.compiler import compile_plans_to_native
from ..planner.integration import INTEGRATION_PLAN_SCHEMA, validate_integration_plan
from ..planner.verification import VERIFICATION_PLAN_SCHEMA, validate_verification_plan
from ..profiles.installed_package import PROFILE_ID, _runner_sha256, _validate_and_extract_config
from .design import POLICY, _stage
from .intake import (audit_refs, closed, extract_retry_estimates, obligation, pinned, require,
                     snapshot, string, unique, validate_baseline)

TRACE_SCHEMA = "sensei.qa.retry-trace/1.0"
MAX_TRACE_EVENTS = 10_000
MAX_VIRTUAL_SLEEP_MS = 86_400_000
RETRY_INDEX = "sensei.qa.retry-evidence/1.0"
RETRY_FROZEN = "sensei.qa.retry-frozen/1.0"
RETRY_PREVIEW = "sensei.qa.retry-preview/1.0"
RETRY_MAPPING = "sensei.qa.retry-mapping/1.0"
RETRY_APPROVAL = "sensei.qa.retry-approval/1.0"
RETRY_SUBJECT = "sensei.qa.retry-subject/1.0"

FIXTURES = {
    "retry-amplification/1": {
        "mode": "retryable_503",
        "control_kind": "retryable_amplification",
        "expected_final_status": "error_503",
        "check_id": "RetryBudget",
    },
    "retry-amplification-non-retryable/1": {
        "mode": "non_retryable_400",
        "control_kind": "non_retryable_control",
        "expected_final_status": "error_400",
        "check_id": "NonRetryableControl",
    },
}

MODE_SPECS = {
    "retryable_503": {
        "fixture": "retry-amplification/1",
        "control_kind": "retryable_amplification",
        "expected_final_status": "error_503",
    },
    "non_retryable_400": {
        "fixture": "retry-amplification-non-retryable/1",
        "control_kind": "non_retryable_control",
        "expected_final_status": "error_400",
    },
    "missing_trace": {
        "fixture": "retry-amplification/1",
        "control_kind": "missing_trace_control",
        "expected_final_status": "missing_trace",
    },
}


def expected_verdict(retry_policy, mode="retryable_503"):
    """Compute the frozen expected verdict solely from the approved baseline policy."""
    spec = MODE_SPECS[mode]
    return {
        "basis": "runtime_observed_count",
        "budget_ok": True,
        "completed": True,
        "control_kind": spec["control_kind"],
        "dependency": retry_policy["dependency"],
        "failure_mode": mode,
        "jitter_obligation": "unverified",
        "limit": retry_policy["max_total_attempts"],
        "operation": retry_policy["operation"],
        "owner_obligation": "unverified",
        "reached_dependency": True,
    }


def bind_request_id(frozen_sha, subject_sha, rule_id, mode, stage):
    """Derive a unique, deterministic single-request ID bound to all run pins."""
    return "req-" + digest([frozen_sha, subject_sha, rule_id, mode, stage])[:24]


def _check_mapping_item(item, rule):
    closed(item, "rule_id profile fixture expected negative dist_name module_name entry_point "
                 "version producer builder_id builder_profile recipe_sha256 "
                 "probe_dist_name probe_module_name probe_entry_point probe_version probe_wheel_sha256")
    require(rule["kind"] == "retry_amplification", "retry mapping requires kind retry_amplification")
    require(item["profile"] == PROFILE_ID and string(item["fixture"]) in FIXTURES,
            "unsupported retry profile or fixture")
    for key in ("dist_name", "module_name", "entry_point", "version", "producer", "builder_id",
                "builder_profile", "probe_dist_name", "probe_module_name", "probe_entry_point",
                "probe_version"):
        require(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.+-]{0,127}", string(item[key])),
                f"invalid {key}")
    require(S64.fullmatch(string(item["recipe_sha256"])), "invalid recipe pin")
    require(S64.fullmatch(string(item["probe_wheel_sha256"])), "invalid probe wheel pin")
    fix = FIXTURES[item["fixture"]]
    derived = expected_verdict(rule["retry_policy"], fix["mode"])
    require(canon(item["expected"]) == canon(derived),
            "retry expected value must match approved baseline retry_policy")
    neg = dict(derived, budget_ok=False)
    require(canon(item["negative"]) == canon(neg),
            "retry negative control must differ only in budget_ok=false")


def _project_design(base, rule, item, catalog):
    oid = obligation(base, rule)
    rp = rule["retry_policy"]
    fix = FIXTURES[item["fixture"]]
    mode = fix["mode"]
    summary = (
        f"Single {rp['operation']} -> {rp['dependency']} request under {mode} completes with "
        f"at most {rp['max_total_attempts']} total dependency attempts (owner and jitter unverified)"
    )
    subject = {"source_id": oid, "repo": rule["repo_id"], "base": "none", "head": None,
               "content_sha256": digest([digest(base), item])}
    expected = item["expected"]
    story = {"story_id": oid, "title": summary,
             "requirements": [{"id": rule["rule_id"], "text": summary, "mandatory": True}]}
    criterion = {
        "criterion_id": "RetryCount", "requirement_ids": [rule["rule_id"]],
        "origin": "owner_requirement", "mandatory": True, "waivable": False,
        "summary": summary,
        "pass_condition": f"Complete dependency trace with observed_attempts <= {rp['max_total_attempts']}",
        "fail_condition": "Observed dependency attempts exceed limit, or trace is missing/incomplete",
    }
    acceptance = validate_acceptance_plan({
        "schema": ACCEPTANCE_PLAN_SCHEMA, "story_id": oid, "revision": 1,
        "prior_revision_digest": None, "ambiguity_status": "clear",
        "independence_statement": {"isolated_from_candidate": True, "limitations": [
            "owner obligation unverified by count probe",
            "jitter obligation unverified by count probe",
        ]},
        "criteria": [criterion], "scope_exclusions": [], "unresolved_questions": [],
    }, story)
    acc = _stage("acceptance", subject, acceptance)
    check = {
        "check_id": fix["check_id"], "criterion_ids": ["RetryCount"], "level": "component",
        "profile": PROFILE_ID, "proof_tier": "required", "fixture_ref": item["fixture"],
        "independent_observable": summary, "expected_observable": expected,
        "negative_control": {"description": "Retry amplification exceeds approved limit",
                             "discriminating_observable": item["negative"]},
        "evidence_type": "cli_json_stdout", "inconclusive_disposition": "incomplete_fail_closed",
        "clarification_owner": "qa-owner",
    }
    verification = validate_verification_plan({
        "schema": VERIFICATION_PLAN_SCHEMA, "story_id": oid, "acceptance_revision": 1,
        "parent_artifact_digest": acc["artifact_digest"], "checks": [check],
        "boundary_obligations": ["owner_and_jitter_unverified"],
        "risk_selection": None,
    }, acceptance, expected_parent_digest=acc["artifact_digest"], qualified_profiles={PROFILE_ID})
    ver = _stage("verification", subject, verification, acc["artifact_digest"])
    scenarios = [{
        "scenario_id": name, "criterion_ids": ["RetryCount"], "profile": PROFILE_ID, "stage": stage,
        "steps": [{"step_id": "observe", "action": "assert_json", "target": item["fixture"],
                   "criterion_ids": ["RetryCount"], "expected_effect": summary}],
        "boundary_assertions": ["owner_and_jitter_unverified"],
        "failure_restart_control": {"control_type": "absent_dependency",
                                    "description": "Missing or zero-attempt trace fails closed as incomplete",
                                    "fails_when": "Trace absent, zero observations, or early harness failure"},
        "preserves_unrelated_data": False, "evidence_types": ["cli_json_stdout"],
    } for name, stage in (("PreMerge", "pre_merge"), ("Landed", "landed"))]
    integration = validate_integration_plan({
        "schema": INTEGRATION_PLAN_SCHEMA, "story_id": oid, "applicability": "applicable",
        "not_applicable_reason": None, "parent_artifact_digest": ver["artifact_digest"],
        "stage_scope": "both", "components": ["gateway", "service", "http-client"],
        "setup_steps": ["Install hash-pinned probe and candidate wheels offline",
                        "approved mapping " + subject["content_sha256"]],
        "scenarios": scenarios, "cleanup_steps": ["Remove disposable environment"],
    }, verification, expected_parent_digest=ver["artifact_digest"],
        qualified_environments={PROFILE_ID}, require_landed_scenario=True)
    integ = _stage("integration", subject, integration, ver["artifact_digest"])
    # Placeholders are overwritten deterministically with bound request_id at bind/run time.
    base_args = ["run", "--mode", mode, "--request-id", "template", "--limit", str(rp["max_total_attempts"])]
    override = {
        "actions": [{"action": "assert_json", "op": "argv", "args": base_args, "parse_json": True}],
        "expected": expected, "comparator": "exact_json",
        "teardown": {"action": "teardown", "required": True},
    }
    return compile_plans_to_native(
        subject=subject, acceptance_output=acc, verification_output=ver, integration_output=integ,
        catalog=catalog, obligation_id=oid, scope="story", stage="pre_merge", require_landed_scenario=True,
        check_overrides={k: override for k in (fix["check_id"], "INT-PreMerge", "INT-Landed")},
    )


def preview_retry(base, approved, mapping):
    """Build a deterministic, candidate-blind R6 preview from an approved baseline."""
    rules = validate_baseline(base)
    require(approved == digest(base), "independent approved baseline digest required")
    closed(mapping, "schema baseline_digest author mappings", RETRY_MAPPING)
    require(mapping["baseline_digest"] == approved, "mapping baseline mismatch")
    string(mapping["author"])
    items = mapping["mappings"]
    require(isinstance(items, list) and 1 <= len(items) <= 32, "nonempty bounded mappings required")
    seen_keys = set()
    catalog = {"schema": "sensei.qa.profile-catalog/1.0", "profiles": {
        PROFILE_ID: {"profile_digest": _runner_sha256(), "requires_teardown": True,
                     "max_timeout_seconds": 60, "qualified": True},
    }}
    designs = {}
    for item in items:
        require(isinstance(item, dict), "mapping item must be an object")
        rid = string(item.get("rule_id"))
        fixture = string(item.get("fixture"))
        key = f"{rid}:{fixture}"
        require(rid in rules and key not in seen_keys, "unknown or duplicate retry mapping")
        seen_keys.add(key)
        _check_mapping_item(item, rules[rid])
        compiled = _project_design(base, rules[rid], item, catalog)
        inv, draft = compiled["inventory"], compiled["draft"]
        result = oracle_preview(inv, draft, policy=POLICY, catalog=catalog)
        require(result["valid_for_freeze"], f"invalid native retry design {result['refusals']}")
        designs[key] = {"inventory": inv, "draft": draft, "design_sha256": result["design_sha256"]}
    return {
        "schema": RETRY_PREVIEW,
        "baseline": base,
        "mapping": mapping,
        "catalog": catalog,
        "policy": POLICY,
        "designs": designs,
    }


def freeze_retry(base, approved, mapping, approval, *, _verifying=False):
    """Freeze an independently approved R6 retry oracle before observing any candidate."""
    from ..planner.route_boundary import current_route_boundary
    from ..runtime_observer import record_runtime_event, suppress_approval_observation

    if not _verifying and current_route_boundary() is not None:
        raise QAError("route boundary cannot authorize retry probe approval", code="route_boundary_hold")
    plan = preview_retry(base, approved, mapping)
    closed(approval, "schema preview_sha256 approver approval_ref decision designs", RETRY_APPROVAL)
    require(approval["preview_sha256"] == digest(plan) and approval["decision"] == "approved"
            and string(approval["approver"]).strip().casefold() != mapping["author"].strip().casefold()
            and string(approval["approval_ref"]), "independent exact preview approval required")
    require(approval["designs"] == {k: d["design_sha256"] for k, d in plan["designs"].items()},
            "stale retry design approval")
    oracles = {}
    with suppress_approval_observation():
        for key, design in plan["designs"].items():
            native = {k: approval[k] for k in ("approver", "approval_ref", "decision")}
            native.update(schema="sensei.qa.oracle-approval/1.0", design_sha256=approval["designs"][key])
            raw, _ = oracle_freeze(design["inventory"], design["draft"], native, POLICY, plan["catalog"])
            oracle = loads_strict(raw)
            require(all(c["expected"] == design["draft"]["checks"][0]["expected"]
                        for c in oracle["checks"]), "unsupported expectation normalization")
            oracles[key] = oracle
    frozen = {
        "schema": RETRY_FROZEN,
        "baseline": base,
        "mapping": mapping,
        "approval": approval,
        "oracles": oracles,
    }
    if not _verifying:
        record_runtime_event(
            "approval",
            boundary="qasensei_v2.architecture.retry.freeze_retry",
            details={"kind": "retry_freeze", "frozen_sha256": sha256_bytes(canon(frozen))},
        )
    return frozen


def verify_frozen_retry(frozen):
    """Reconstruct and verify a frozen R6 oracle strictly from its approved baseline."""
    closed(frozen, "schema baseline mapping approval oracles", RETRY_FROZEN)
    base = frozen["baseline"]
    rebuilt = freeze_retry(base, digest(base), frozen["mapping"], frozen["approval"], _verifying=True)
    require(canon(rebuilt) == canon(frozen), "frozen retry oracle mismatch")
    return {f"{m['rule_id']}:{m['fixture']}": m for m in frozen["mapping"]["mappings"]}


def validate_trace(trace, *, expected_request_id, expected_operation, expected_dependency,
                   expected_mode, expected_control_kind, expected_final_status, limit):
    """Independently validate a raw dependency trace without trusting self-reported flags.

    Raises QAError for integrity, reordering, unrelated request, or tampering violations.
    Returns status="incomplete" when trace is missing, zero-observation, uninstrumented,
    or ended in an early harness failure (never pass, never witnessed count mismatch).
    """
    require(is_int(limit) and limit >= 1, "invalid frozen limit")
    if trace is None:
        return {
            "status": "incomplete",
            "reason": "missing_trace",
            "basis": "runtime_observed_count",
            "request_id": expected_request_id,
            "control_kind": expected_control_kind,
            "failure_mode": expected_mode,
            "observed_attempts": None,
            "limit": limit,
            "reached_dependency": False,
            "completed": False,
            "final_status": None,
            "trace_sha256": None,
            "obligations": {"budget": "incomplete", "owner": "unverified", "jitter": "unverified"},
        }
    require(isinstance(trace, dict) and trace.get("schema") == TRACE_SCHEMA,
            "invalid retry trace schema")
    require(trace.get("basis") == "runtime_observed_count", "unexpected retry trace basis")
    require(trace.get("operation") == expected_operation, "trace operation mismatch")
    require(trace.get("dependency") == expected_dependency, "trace dependency mismatch")
    require(trace.get("request_id") == expected_request_id, "unrelated request trace")
    require(trace.get("failure_mode") == expected_mode, "trace failure_mode mismatch")
    require(trace.get("control_kind") == expected_control_kind, "trace control_kind mismatch")
    require(is_int(trace.get("real_sleep_ms")) and trace["real_sleep_ms"] == 0,
            "real sleep detected in fake-clock fixture")
    require(is_int(trace.get("virtual_sleep_ms"))
            and 0 <= trace["virtual_sleep_ms"] <= MAX_VIRTUAL_SLEEP_MS,
            "invalid virtual_sleep_ms")
    obligations = trace.get("obligations")
    require(isinstance(obligations, dict)
            and obligations.get("owner") == "unverified"
            and obligations.get("jitter") == "unverified",
            "owner and jitter obligations must remain unverified")

    events = trace.get("events")
    require(isinstance(events, list), "trace events must be a list")
    require(len(events) <= MAX_TRACE_EVENTS, "trace events exceed MAX_TRACE_EVENTS")
    require(trace.get("trace_sha256") == digest(events), "trace_sha256 mismatch")
    require(is_int(trace.get("observed_attempts")) and trace["observed_attempts"] == len(events),
            "observed_attempts disagrees with raw events")

    prev_time = -1
    for idx, ev in enumerate(events, start=1):
        require(isinstance(ev, dict), "trace event must be an object")
        require(ev.get("seq") == idx, "reordered or noncontiguous trace events")
        require(ev.get("request_id") == expected_request_id, "unrelated request event in trace")
        require(ev.get("dependency") == expected_dependency, "wrong dependency event in trace")
        require(ev.get("failure_mode") == expected_mode, "mixed failure_mode in trace")
        vt = ev.get("virtual_time_ms")
        require(is_int(vt) and prev_time <= vt <= MAX_VIRTUAL_SLEEP_MS, "reordered trace timestamps")
        prev_time = vt

    trace_present = bool(trace.get("trace_present"))
    reached = bool(trace.get("reached_dependency")) and len(events) > 0
    completed = bool(trace.get("completed"))
    final_status = trace.get("final_status")
    observed = len(events)

    if not trace_present or not reached or not completed or final_status != expected_final_status:
        return {
            "status": "incomplete",
            "reason": trace.get("reason") or "incomplete_dependency_observation",
            "basis": "runtime_observed_count",
            "request_id": expected_request_id,
            "control_kind": expected_control_kind,
            "failure_mode": expected_mode,
            "observed_attempts": observed if trace_present else None,
            "limit": limit,
            "reached_dependency": reached,
            "completed": completed,
            "final_status": final_status,
            "virtual_sleep_ms": trace["virtual_sleep_ms"],
            "real_sleep_ms": 0,
            "trace_sha256": trace["trace_sha256"],
            "obligations": {"budget": "incomplete", "owner": "unverified", "jitter": "unverified"},
        }

    if expected_mode == "non_retryable_400":
        passed = observed == 1 and observed <= limit
    else:
        passed = observed <= limit
    status = "passed" if passed else "failed"
    return {
        "status": status,
        "reason": None if passed else "expected_mismatch",
        "basis": "runtime_observed_count",
        "request_id": expected_request_id,
        "control_kind": expected_control_kind,
        "failure_mode": expected_mode,
        "observed_attempts": observed,
        "limit": limit,
        "reached_dependency": True,
        "completed": True,
        "final_status": final_status,
        "virtual_sleep_ms": trace["virtual_sleep_ms"],
        "real_sleep_ms": 0,
        "trace_sha256": trace["trace_sha256"],
        "obligations": {"budget": "pass" if passed else "fail",
                        "owner": "unverified", "jitter": "unverified"},
    }


def _subject(base, subject):
    closed(subject, "schema stage snapshot repositories builds probe", RETRY_SUBJECT)
    pins = snapshot(subject["snapshot"], unique(base["repositories"], "repo_id"))
    repos = subject["repositories"]
    builds = subject["builds"]
    require(subject["stage"] in ("pre_merge", "landed")
            and isinstance(repos, dict) and isinstance(builds, dict)
            and builds.keys() <= repos.keys() <= pins.keys(),
            "unexpected stage, repository or build")
    probe = subject["probe"]
    closed(probe, "wheel lock")
    require(all(Path(string(probe[k])).is_absolute() for k in ("wheel", "lock")),
            "absolute probe paths required")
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


def _sources(base, subject, out):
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
    return candidates


PROBE_REPOSITORY = "qa-sensei/probe"
PROBE_SOURCE_KIND = "bundled_probe"
PROBE_RECIPE_SHA256 = digest(["qa-r6-probe", "SOURCE_DATE_EPOCH=1766707200", "python -m build --wheel --no-isolation"])


def _make_probe_receipt(cand_rc, pin, probe_sha, mode, request_id, *, probe_wheel_path=None):
    if probe_wheel_path is not None:
        actual_sha = fp(probe_wheel_path)[0]
        require(actual_sha == probe_sha, "probe wheel file digest mismatch")
    probe_ref = digest([PROBE_REPOSITORY, PROBE_SOURCE_KIND, probe_sha])[:40]
    return {
        "schema": "sensei.code.build-receipt/1.0",
        "repository": PROBE_REPOSITORY,
        "probe_source": PROBE_SOURCE_KIND,
        "base_commit": probe_ref,
        "commit": probe_ref,
        "tree": probe_ref,
        "diff_sha256": digest([PROBE_SOURCE_KIND, probe_sha]),
        "materials_sha256": digest([pin, cand_rc["output_sha256"], mode, request_id]),
        "output_sha256": probe_sha,
        "recipe_sha256": PROBE_RECIPE_SHA256,
        "builder_id": cand_rc["builder_id"],
        "builder_profile": cand_rc["builder_profile"],
        "producer": cand_rc["producer"],
        "stage": cand_rc["stage"],
        "operation_id": cand_rc["operation_id"] + "-" + mode,
        "output_kind": "wheel",
        "platform": "py3-none-any",
        "digest_scope": "wheel_archive",
        "digest_algorithm": "sha256",
        "bound_candidate_repository": cand_rc["repository"],
        "bound_candidate_base_commit": cand_rc["base_commit"],
        "bound_candidate_commit": cand_rc["commit"],
        "bound_candidate_tree": cand_rc["tree"],
        "bound_candidate_diff_sha256": cand_rc["diff_sha256"],
        "bound_candidate_wheel_sha256": cand_rc["output_sha256"],
    }


def _bind_retry_plan(ctx, frozen, rule, item, mode, request_id, *, verify_probe_file=True):
    subject = ctx["subject"]
    repo = rule["repo_id"]
    stage = subject["stage"]
    build = subject["builds"][repo]
    cand_rc = build["receipt"]
    candidate = ctx["candidates"][repo]
    require(all(cand_rc[k] == item[k] for k in ("builder_id", "producer", "builder_profile", "recipe_sha256"))
            and all(cand_rc[k] == candidate[k] for k in ("base_commit", "commit", "tree", "diff_sha256")),
            "unapproved builder, recipe or source")
    pin = snapshot(subject["snapshot"])[repo]
    probe = subject["probe"]
    probe_sha = ctx["probe_wheel_sha256"]
    require(probe_sha == item["probe_wheel_sha256"], "unapproved probe wheel")
    probe_rc = _make_probe_receipt(
        cand_rc, pin, probe_sha, mode, request_id,
        probe_wheel_path=probe["wheel"] if verify_probe_file else None,
    )
    key = f"{rule['rule_id']}:{item['fixture']}"
    oracle = frozen["oracles"][key]
    obl, = [o for o in oracle["obligations"] if o["stage"] == stage]
    raw = canon(oracle)
    runtime = {
        "wheel_path": probe["wheel"],
        "lock_path": probe["lock"],
        "dist_name": item["probe_dist_name"],
        "version": item["probe_version"],
        "module_name": item["probe_module_name"],
        "entry_point": item["probe_entry_point"],
        "expected_wheel_sha256": probe_sha,
        "extra_wheels": [build["wheel"]],
    }
    bound = {
        "kind": "package",
        "source_qualified": True,
        "operation_id": probe_rc["operation_id"],
        "snapshot": subject["snapshot"],
        "repo_id": repo,
        "mode": mode,
        "request_id": request_id,
        "candidate_wheel_sha256": cand_rc["output_sha256"],
        "candidate_build_sha256": digest(cand_rc),
        "probe_build_sha256": digest(probe_rc),
        "baseline_digest": digest(frozen["baseline"]),
        "frozen_sha256": ctx["frozen_sha256"],
        "artifact": {"kind": "wheel", "platform": "py3-none-any", "algorithm": "sha256",
                     "digest_scope": "wheel_archive", "expected_sha256": probe_sha},
    }
    _, plan, _ = bind_plan(
        raw, sha256_bytes(raw), obl["obligation_id"], "story", stage, "run-" + digest(bound),
        bound, PROFILE_ID, candidate_obj=candidate, runtime_profile=runtime,
        task_id=oracle["initiative_id"], suite="architecture-r6", environment=ctx["environment"],
    )
    rp = rule["retry_policy"]
    argv = ["run", "--mode", mode, "--request-id", request_id, "--limit", str(rp["max_total_attempts"])]
    for chk in plan["checks"]:
        chk["actions"] = [{"action": "assert_json", "op": "argv", "args": argv, "parse_json": True}]
    policy = {"trusted_builders": [item["builder_id"]], "trusted_producers": [item["producer"]],
              "require_authenticated": False, "allowed_attestation_prefixes": []}
    return plan, {"build_receipt": probe_rc, "trusted_policy": policy, "expected_subject": probe_rc}, oracle


def _verify_native_retry(directory, plan, provenance, oracle, rule, mode, request_id):
    bundle = directory / "bundle"
    export = directory / "export.json"
    pin = fp(export)[0]
    pins = {k: plan[k] for k in ("operation_id", "scope", "stage", "obligation_id",
                                 "oracle_sha256", "subject_digest", "task_id", "suite")}
    pins["plan_sha256"] = sha256_bytes(canon(plan))
    _, exp, report = evidence.verify_export_v2(str(export), pin, str(bundle),
                                              expected_pins=pins, **provenance)
    receipt = loads_strict(read_regular(bundle / "receipt.json"))
    prov_rc = provenance["build_receipt"]
    cand = plan["candidate"]
    require(receipt["source"] == cand and receipt["candidate_unchanged"] is True
            and len(receipt["checks"]) == len(plan["checks"])
            and prov_rc.get("bound_candidate_commit") == cand["commit"]
            and prov_rc.get("bound_candidate_tree") == cand["tree"]
            and prov_rc.get("bound_candidate_diff_sha256") == cand["diff_sha256"]
            and prov_rc.get("bound_candidate_wheel_sha256") == plan["subject"]["candidate_wheel_sha256"],
            "wrong native source or checks")
    gate = evidence.gate_v2(exp, oracle_bytes=canon(oracle))
    rp = rule["retry_policy"]
    mode_spec = MODE_SPECS[mode]
    check_results = []
    trace_results = []
    for spec, check in zip(plan["checks"], receipt["checks"], strict=True):
        expected = spec["expected"]
        stderr_ref = check.get("stderr") if isinstance(check, dict) else None
        stdout_ref = check.get("stdout") if isinstance(check, dict) else None
        raw_trace = None
        trace_error = None
        if stderr_ref is not None:
            if not (isinstance(stderr_ref, dict) and isinstance(stderr_ref.get("path"), str)
                    and isinstance(stderr_ref.get("sha256"), str)):
                trace_error = "invalid_stderr_ref"
            else:
                raw_bytes = read_regular(bundle / stderr_ref["path"])
                require(sha256_bytes(raw_bytes) == stderr_ref["sha256"], "stderr trace digest mismatch")
                try:
                    text = raw_bytes.decode("utf-8").strip()
                except UnicodeDecodeError:
                    trace_error = "malformed_trace_encoding"
                else:
                    if text:
                        try:
                            raw_trace = loads_strict(text)
                        except QAError:
                            trace_error = "malformed_trace_json"
        if trace_error is not None:
            tr = {
                "status": "incomplete",
                "reason": trace_error,
                "basis": "runtime_observed_count",
                "request_id": request_id,
                "control_kind": mode_spec["control_kind"],
                "failure_mode": mode,
                "observed_attempts": None,
                "limit": rp["max_total_attempts"],
                "reached_dependency": False,
                "completed": False,
                "final_status": None,
                "trace_sha256": None,
                "obligations": {"budget": "incomplete", "owner": "unverified", "jitter": "unverified"},
            }
        else:
            tr = validate_trace(
                raw_trace,
                expected_request_id=request_id,
                expected_operation=rp["operation"],
                expected_dependency=rp["dependency"],
                expected_mode=mode,
                expected_control_kind=mode_spec["control_kind"],
                expected_final_status=mode_spec["expected_final_status"],
                limit=rp["max_total_attempts"],
            )
        trace_results.append(tr)
        observed = check.get("observed") if isinstance(check, dict) else None
        stdout_error = None
        complete_stdout = (
            isinstance(check, dict)
            and check.get("exit_code") == 0
            and not check.get("timeout")
            and not check.get("output_capped")
            and check.get("reported_status") == "passed"
            and isinstance(observed, dict)
            and set(observed.keys()) == set(expected.keys())
        )
        if complete_stdout:
            if not (isinstance(stdout_ref, dict) and isinstance(stdout_ref.get("path"), str)):
                complete_stdout = False
                stdout_error = "invalid_stdout_ref"
            else:
                try:
                    stdout_bytes = read_regular(bundle / stdout_ref["path"])
                    stdout_obj = loads_strict(stdout_bytes)
                    complete_stdout = canon(stdout_obj) == canon(observed)
                except QAError:
                    complete_stdout = False
                    stdout_error = "malformed_stdout_json"

        if tr["status"] == "incomplete" or not complete_stdout:
            status = "incomplete"
            reason = tr["reason"] or stdout_error or "missing_mandatory_observation"
        elif tr["status"] == "failed" and is_witnessed_mismatch(check):
            status, reason = "failed", "expected_mismatch"
        elif tr["status"] == "passed" and check.get("status") == "passed" and canon(expected) == canon(observed):
            status, reason = "passed", None
        else:
            status, reason = "incomplete", "inconsistent_verdict"
        check_results.append({
            "check_id": spec["id"],
            "required": True,
            "status": status,
            "reason": reason,
            "expected": expected,
            "observed": observed if complete_stdout else None,
            "trace": tr,
        })
    states = {c["status"] for c in check_results}
    if not report["source_qualified"]:
        status, reason = "incomplete", "native_gate_hold"
    elif "incomplete" in states:
        status, reason = "incomplete", check_results[0]["reason"]
    elif "failed" in states and gate["exit_code"] == 1:
        status, reason = "failed", "expected_mismatch"
    elif states == {"passed"} and gate["exit_code"] == 0:
        status, reason = "passed", None
    else:
        status, reason = "incomplete", "inconsistent_verdict"
    return status, reason, {
        "oracle_sha256": plan["oracle_sha256"],
        "plan_sha256": pins["plan_sha256"],
        "export_sha256": pin,
        "receipt_sha256": exp["receipt_ref"]["sha256"],
        "probe_wheel_sha256": exp["observed_artifact_sha256"],
        "candidate_wheel_sha256": plan["subject"]["candidate_wheel_sha256"],
        "candidate_build_sha256": plan["subject"]["candidate_build_sha256"],
        "export": directory.name + "/export.json",
        "gate": gate,
        "request_id": request_id,
        "failure_mode": mode,
        "control_kind": mode_spec["control_kind"],
        "runtime_observation": trace_results[0],
        "checks": check_results,
    }


def _execute_or_verify(ctx, frozen, root, *, execute):
    base = frozen["baseline"]
    subject = ctx["subject"]
    items = verify_frozen_retry(frozen)
    _subject(base, subject)
    rule_map = unique(base["rules"], "rule_id")
    mode = ctx["mode"]
    mode_spec = MODE_SPECS[mode]
    rule_id = ctx["rule_id"]
    rule = rule_map[rule_id]
    fixture_key = f"{rule_id}:{mode_spec['fixture']}"
    require(fixture_key in items, f"frozen oracle missing mapping for {fixture_key}")
    item = items[fixture_key]
    request_id = ctx["request_id"]
    require(request_id == bind_request_id(ctx["frozen_sha256"], ctx["subject_sha256"],
                                          rule_id, mode, subject["stage"]),
            "request_id does not match run pins")
    plan, prov, oracle = _bind_retry_plan(ctx, frozen, rule, item, mode, request_id,
                                          verify_probe_file=execute)
    directory = root / plan["obligation_id"]
    require(not directory.is_symlink(), "unexpected evidence link")
    if execute:
        _validate_and_extract_config(plan, str(directory / "bundle"))
        ensure_dir_0700(root)
        write_exclusive(root / "context.json", canon(ctx))
        write_exclusive(root / "frozen.json", canon(frozen))
        ensure_dir_0700(directory)
        require(not directory.is_symlink(), "unexpected evidence link")
        plan_path = directory / "plan.json"
        bundle = directory / "bundle"
        write_exclusive(plan_path, canon(plan))
        evidence.run_v2_plan(str(plan_path), sha256_bytes(canon(plan)), str(bundle))
        evidence.export_v2(str(bundle), str(directory), **prov)
    require(read_regular(directory / "plan.json") == canon(plan), "plan substitution")
    status, reason, ev = _verify_native_retry(directory, plan, prov, oracle, rule, mode, request_id)
    review_est = ctx.get("review_static_estimate")
    return {
        "schema": RETRY_INDEX,
        "project_id": base["project_id"],
        "baseline_digest": digest(base),
        "baseline_revision": base["revision"],
        "rule_id": rule_id,
        "snapshot": subject["snapshot"],
        "stage": subject["stage"],
        "frozen_sha256": ctx["frozen_sha256"],
        "context_sha256": sha256_bytes(canon(ctx)),
        "subject_sha256": ctx["subject_sha256"],
        "report_sha256": ctx["audit"]["report_sha"],
        "mode": mode,
        "control_kind": mode_spec["control_kind"],
        "request_id": request_id,
        "status": status,
        "reason": reason,
        "basis": "runtime_observed_count",
        "limit": rule["retry_policy"]["max_total_attempts"],
        "observed_attempts": ev["runtime_observation"]["observed_attempts"],
        "obligations": ev["runtime_observation"]["obligations"],
        "review_static_estimate": review_est,
        "evidence": ev,
    }


def run_retry(root, frozen, frozen_sha, subject, subject_sha, audit, *, rule_id=None, mode="retryable_503"):
    """Run an isolated R6 retry-amplification check and emit a pinned evidence index."""
    from ..planner.route_boundary import current_route_boundary

    if current_route_boundary() is not None:
        raise QAError("route boundary cannot authorize retry probe execution", code="route_boundary_hold")
    require(mode in MODE_SPECS, f"unsupported mode: {mode}")
    items = verify_frozen_retry(frozen)
    require(sha256_bytes(canon(frozen)) == frozen_sha, "noncanonical frozen retry handoff")
    base = frozen["baseline"]
    rules = unique(base["rules"], "rule_id")
    if rule_id is None:
        retry_rules = sorted(rid for rid, r in rules.items() if r["kind"] == "retry_amplification")
        require(len(retry_rules) == 1, "explicit rule_id required")
        rule_id = retry_rules[0]
    require(rule_id in rules, "unknown rule_id")
    require(f"{rule_id}:{MODE_SPECS[mode]['fixture']}" in items,
            f"missing frozen fixture for {rule_id} mode {mode}")
    if audit.get("report") is not None:
        require(audit["report"]["snapshot"] == subject["snapshot"],
                "stale Review report snapshot")
        audit_refs(base, subject["snapshot"], **audit)
    review_estimates = extract_retry_estimates(audit.get("report"))
    review_est = review_estimates.get(rule_id)
    candidates = _sources(base, subject, root)
    probe_sha = fp(subject["probe"]["wheel"])[0]
    request_id = bind_request_id(frozen_sha, subject_sha, rule_id, mode, subject["stage"])
    ctx = {
        "frozen_sha256": frozen_sha,
        "subject_sha256": subject_sha,
        "subject": subject,
        "audit": audit,
        "candidates": candidates,
        "probe_wheel_sha256": probe_sha,
        "rule_id": rule_id,
        "mode": mode,
        "request_id": request_id,
        "review_static_estimate": review_est,
        "environment": {
            "python": platform.python_version(),
            "platform": sys.platform,
            "machine": platform.machine(),
            "interpreter_sha256": fp(Path(sys.executable).resolve())[0],
        },
    }
    require(len(canon(ctx)) <= CAP and len(canon(frozen)) <= CAP, "retry handoff exceeds limit")
    index = _execute_or_verify(ctx, frozen, root, execute=True)
    require(candidates == _sources(base, subject, root), "source changed during run")
    raw = canon(index)
    require(len(raw) <= CAP, "retry index exceeds limit")
    write_exclusive(root / "index.json", raw)
    return {
        "index_sha256": sha256_bytes(raw),
        "status": index["status"],
        "reason": index["reason"],
        "request_id": index["request_id"],
        "mode": index["mode"],
        "control_kind": index["control_kind"],
        "basis": index["basis"],
        "observed_attempts": index["observed_attempts"],
        "limit": index["limit"],
        "obligations": index["obligations"],
    }


def verify_retry(path, index_sha, frozen_sha, vector, stage):
    """Offline zero-call replay verifying a relocated R6 retry evidence directory."""
    index = pinned(path, index_sha)
    require(index["schema"] == RETRY_INDEX and index["stage"] == stage
            and index["snapshot"] == vector and index["frozen_sha256"] == frozen_sha,
            "wrong retry index subject, stage or approval")
    root = path.parent
    frozen = pinned(root / "frozen.json", frozen_sha)
    ctx = pinned(root / "context.json", index["context_sha256"])
    rebuilt = _execute_or_verify(ctx, frozen, root, execute=False)
    require(canon(index) == canon(rebuilt), "retry index disagrees with verified native evidence")
    return rebuilt


CLIENT_RETRY_POLICY = {
    "schema": "sensei.qa.client-retry-policy/1.0",
    "operation": "checkout.read",
    "dependency": "inventory.read",
    "layer_order": ["gateway", "service", "client"],
    "owner": "client",
    "max_total_attempts": 3,
    "includes_initial_call": True,
}
CLIENT_RETRY_REQUIRED = ("RetryBound", "FinalError", "SuccessfulCall")
CLIENT_RETRY_OPTIONAL = {
    "NonRetryable": ("gateway", "service"), "RetryRecovery": ("service", "client"),
}
CLIENT_RETRY_JITTER = {"base_ms": 10, "entropy_bound": 5, "samples": [0, 4]}
CLIENT_RETRY_MODULES = {role: f"retry_{role}" for role in CLIENT_RETRY_POLICY["layer_order"]}


def client_retry_verdict(check, observation, limit):
    """Apply the frozen QA behavior to a probe observation."""
    count = observation["count"]
    failure = observation["error_status"]
    error_preserved = observation["error_preserved"]
    success_preserved = observation["success_preserved"]
    if check == "RetryBound":
        return count <= limit
    if check == "FinalError":
        return failure == 503 and error_preserved
    if check == "SuccessfulCall":
        return count == 1 and success_preserved
    if check == "NonRetryable":
        return count == 1 and failure == 400 and error_preserved
    if check == "RetryRecovery":
        return count == 2 and success_preserved
    raise QAError("unapproved client retry check", code="architecture_refused")
