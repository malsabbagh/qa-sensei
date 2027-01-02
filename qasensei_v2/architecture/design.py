"""Candidate-blind adapter from reviewed mappings to the existing native planner."""
import re

from ..common import S64, canon, loads_strict, normalized_sha as digest, sha256_bytes
from ..oracle import oracle_freeze, oracle_preview
from ..planner.acceptance import ACCEPTANCE_PLAN_SCHEMA, validate_acceptance_plan
from ..planner.compiler import compile_plans_to_native
from ..planner.envelope import build_stage_output
from ..planner.integration import INTEGRATION_PLAN_SCHEMA, validate_integration_plan
from ..planner.verification import VERIFICATION_PLAN_SCHEMA, validate_verification_plan
from ..profiles.installed_package import CORE_PROBES as FIXTURES, PROFILE_ID, _runner_sha256
from .intake import closed, obligation, require, string, unique, validate_baseline

POLICY = {
    "schema": "sensei.qa.policy/1.0",
    "limits": {"max_criteria": 64, "max_obligations": 64, "max_checks": 64,
               "design_bytes": 262144, "plan_bytes": 262144},
    "allowed_effects": ["offline_venv_install", "local_process_exec"],
}


def _stage(stage, subject, payload, parent=None):
    # Deterministic projection, no provider or model call.
    route = {
        "provider": "local", "requested_model": "none", "observed_model": "none",
        "base_url_host": "", "mode": "replay", "calls": 0, "repair_attempts": 0,
        "usage": {"known": True, "total_tokens": 0, "input_tokens": 0, "output_tokens": 0,
                  "cost_usd": None},
    }
    return build_stage_output(
        stage=stage, request_id=stage, operation_id=subject["source_id"], attempt_id="projection",
        subject=subject, projected_input=payload, sanitized_input_digest=digest(payload),
        prompt_version="architecture-mapping/1", route=route, status="completed",
        payload_schema=payload["schema"], payload=payload, parent_artifact_digest=parent,
    )


def _project(base, rule, item, catalog):
    oid = obligation(base, rule)
    subject = {"source_id": oid, "repo": rule["repo_id"], "base": "none", "head": None,
               "content_sha256": digest([digest(base), item])}
    expected = item["expected"]
    summary = "Isolated installed CLI returns the approved JSON without optional adapters"
    story = {"story_id": oid, "title": summary,
             "requirements": [{"id": rule["rule_id"], "text": summary, "mandatory": True}]}
    criterion = {
        "criterion_id": "Core", "requirement_ids": [rule["rule_id"]], "origin": "owner_requirement",
        "mandatory": True, "waivable": False, "summary": summary,
        "pass_condition": f"Exact observed JSON digest {digest(expected)}",
        "fail_condition": "Installed CLI returns a different observation",
    }
    acceptance = validate_acceptance_plan({
        "schema": ACCEPTANCE_PLAN_SCHEMA, "story_id": oid, "revision": 1, "prior_revision_digest": None,
        "ambiguity_status": "clear", "independence_statement": {"isolated_from_candidate": True,
                                                                "limitations": []},
        "criteria": [criterion], "scope_exclusions": [], "unresolved_questions": [],
    }, story)
    acc = _stage("acceptance", subject, acceptance)
    check = {
        "check_id": "CoreCLI", "criterion_ids": ["Core"], "level": "component",
        "profile": PROFILE_ID, "proof_tier": "required", "fixture_ref": item["fixture"],
        "independent_observable": summary, "expected_observable": expected,
        "negative_control": {"description": "Core requires optional adapter",
                             "discriminating_observable": item["negative"]},
        "evidence_type": "cli_json_stdout", "inconclusive_disposition": "incomplete_fail_closed",
        "clarification_owner": "qa-owner",
    }
    verification = validate_verification_plan({
        "schema": VERIFICATION_PLAN_SCHEMA, "story_id": oid, "acceptance_revision": 1,
        "parent_artifact_digest": acc["artifact_digest"], "checks": [check],
        "boundary_obligations": ["optional_adapter_absent"], "risk_selection": None,
    }, acceptance, expected_parent_digest=acc["artifact_digest"], qualified_profiles={PROFILE_ID})
    ver = _stage("verification", subject, verification, acc["artifact_digest"])
    # Fresh process after the component probe exercises the installed boundary.
    scenarios = [{
        "scenario_id": name, "criterion_ids": ["Core"], "profile": PROFILE_ID, "stage": stage,
        "steps": [{"step_id": "observe", "action": "assert_json", "target": item["fixture"],
                   "criterion_ids": ["Core"], "expected_effect": summary}],
        "boundary_assertions": [summary],
        "failure_restart_control": {"control_type": "absent_dependency",
                                    "description": "Cold process without adapter",
                                    "fails_when": "Adapter is required for the core operation"},
        "preserves_unrelated_data": False, "evidence_types": ["cli_json_stdout"],
    } for name, stage in (("Cold", "pre_merge"), ("Landed", "landed"))]
    # Bind the approved mapping to frozen setup metadata. Only the allowlisted
    # CLI JSON probe below is dispatched. The digest is never a second assertion.
    integration = validate_integration_plan({
        "schema": INTEGRATION_PLAN_SCHEMA, "story_id": oid, "applicability": "applicable",
        "not_applicable_reason": None, "parent_artifact_digest": ver["artifact_digest"],
        "stage_scope": "both", "components": ["core", "optional_adapter"],
        "setup_steps": ["Install only the pinned wheel offline", "approved mapping " + subject["content_sha256"]], "scenarios": scenarios,
        "cleanup_steps": ["Remove disposable environment"],
    }, verification, expected_parent_digest=ver["artifact_digest"],
        qualified_environments={PROFILE_ID}, require_landed_scenario=True)
    integ = _stage("integration", subject, integration, ver["artifact_digest"])
    override = {
        "actions": [{"action": "assert_json", "op": "argv", "args": FIXTURES[item["fixture"]],
                     "parse_json": True}],
        "expected": expected, "comparator": "exact_json",
        "teardown": {"action": "teardown", "required": True},
    }
    return compile_plans_to_native(
        subject=subject, acceptance_output=acc, verification_output=ver, integration_output=integ,
        catalog=catalog, obligation_id=oid, scope="story", stage="pre_merge", require_landed_scenario=True,
        check_overrides={k: override for k in ("CoreCLI", "INT-Cold", "INT-Landed")},
    )


def _mapping(item):
    closed(item, "rule_id profile fixture expected negative dist_name module_name entry_point "
                 "version producer builder_id builder_profile recipe_sha256")
    require(item["profile"] == PROFILE_ID and string(item["fixture"]) in FIXTURES,
            "unsupported architecture profile or fixture")
    for key in ("dist_name", "module_name", "entry_point", "version", "producer", "builder_id",
                "builder_profile"):
        require(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.+-]{0,127}", string(item[key])),
                f"invalid {key}")
    require(S64.fullmatch(string(item["recipe_sha256"])), "invalid recipe pin")
    for key in ("expected", "negative"):
        obj = item[key]
        require(isinstance(obj, dict) and obj and len(canon(obj)) <= 8192, "bounded JSON object required")


def preview(base, approved, mapping):
    rules = validate_baseline(base)
    require(approved == digest(base), "independent approved baseline digest required")
    closed(mapping, "schema baseline_digest author mappings", "sensei.qa.architecture-mapping/1.0")
    require(mapping["baseline_digest"] == approved, "mapping baseline mismatch")
    string(mapping["author"])
    items = unique(mapping["mappings"], "rule_id")
    require(items.keys() <= rules.keys() and len(items) <= 32, "unknown or excessive mappings")
    catalog = {"schema": "sensei.qa.profile-catalog/1.0", "profiles": {
        PROFILE_ID: {"profile_digest": _runner_sha256(), "requires_teardown": True,
                     "max_timeout_seconds": 60, "qualified": True},
    }}
    designs = {}
    for rid, item in sorted(items.items()):
        _mapping(item)
        require(not rules[rid]["peer"], "single-wheel fixture cannot verify a peer contract")
        compiled = _project(base, rules[rid], item, catalog)
        inv, draft = compiled["inventory"], compiled["draft"]
        result = oracle_preview(inv, draft, policy=POLICY, catalog=catalog)
        require(result["valid_for_freeze"], f"invalid native design {result['refusals']}")
        designs[rid] = {"inventory": inv, "draft": draft, "design_sha256": result["design_sha256"]}
    return {"schema": "sensei.qa.architecture-preview/1.0", "baseline": base, "mapping": mapping,
            "catalog": catalog, "policy": POLICY, "designs": designs,
            "unmapped_rule_ids": sorted(rules.keys() - items.keys())}


def freeze(base, approved, mapping, approval, *, _verifying=False):
    from ..runtime_observer import record_runtime_event, suppress_approval_observation

    plan = preview(base, approved, mapping)
    closed(approval, "schema preview_sha256 approver approval_ref decision designs",
           "sensei.qa.architecture-approval/1.0")
    require(approval["preview_sha256"] == digest(plan) and approval["decision"] == "approved"
            and string(approval["approver"]).strip().casefold() != mapping["author"].strip().casefold()
            and string(approval["approval_ref"]), "independent exact preview approval required")
    require(approval["designs"] == {rid: d["design_sha256"] for rid, d in plan["designs"].items()},
            "stale design approval")
    oracles = {}
    with suppress_approval_observation():
        for rid, design in plan["designs"].items():
            native = {key: approval[key] for key in ("approver", "approval_ref", "decision")}
            native.update(schema="sensei.qa.oracle-approval/1.0", design_sha256=approval["designs"][rid])
            raw, _ = oracle_freeze(design["inventory"], design["draft"], native, POLICY, plan["catalog"])
            oracle = loads_strict(raw)
            require(all(c["expected"] == design["draft"]["checks"][0]["expected"]
                        for c in oracle["checks"]), "unsupported expectation normalization")
            oracles[rid] = oracle
    frozen = {"schema": "sensei.qa.architecture-frozen/1.0", "baseline": base, "mapping": mapping,
              "approval": approval, "oracles": oracles}
    if not _verifying:
        record_runtime_event(
            "approval",
            boundary="qasensei_v2.architecture.design.freeze",
            details={"kind": "architecture_freeze", "frozen_sha256": sha256_bytes(canon(frozen))},
        )
    return frozen


def verify_frozen(frozen):
    closed(frozen, "schema baseline mapping approval oracles", "sensei.qa.architecture-frozen/1.0")
    base = frozen["baseline"]
    rebuilt = freeze(base, digest(base), frozen["mapping"], frozen["approval"], _verifying=True)
    require(canon(rebuilt) == canon(frozen), "frozen native oracle mismatch")
    return unique(frozen["mapping"]["mappings"], "rule_id")


def plan_test_impact(required, optional, components, changed, limit, *, knowledge=None, mandatory_edges=()):
    """Use admitted observations only to rank optional, QA-owned test IDs."""
    from ..planner.budgets import allocate_verification_checks

    # `components` maps trusted repo/path pairs to the owner's component and
    # entry symbol. Edges outside this map are gaps, never discovered commands.
    owners = {symbol: name for name, symbol in components.values()}
    impacted = set(changed)
    dependencies = set()
    gaps = 0
    if knowledge is not None:
        for fact in knowledge.observed:
            if fact["kind"] not in ("call", "import"):
                continue
            owner = components.get((fact["repo"], fact["path"]))
            target = owners.get(fact["target"])
            if owner is None or target is None:
                gaps += 1
                continue
            dependencies.add((owner[0], target))
    for _ in range(len(components)):
        reverse_callers = {caller for caller, callee in dependencies if callee in impacted}
        if reverse_callers <= impacted:
            break
        impacted.update(reverse_callers)
    ranked = sorted(optional, key=lambda test: (-len(impacted.intersection(optional[test])), test))
    selected, reason = allocate_verification_checks(required, ranked, limit)
    omitted = {test: "check_budget" if reason is None else reason for test in ranked if test not in selected}
    missing_edges = len(set(mandatory_edges) - dependencies) if knowledge is not None else 0
    return {"required": list(required), "selected": list(selected), "omitted": omitted,
            "impacted_components": sorted(impacted), "unmapped_dependencies": gaps,
            "missing_required_knowledge_edges": missing_edges, "reason": reason}
