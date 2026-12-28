"""Deterministic compiler from validated stage plans into native QA oracle inputs (#58).

Compiles:
- `AcceptancePlan/v1` (`stage-output/1.0`, status `completed`)
- `VerificationPlan/v1` (`stage-output/1.0`, status `completed`)
- Optional `IntegrationPlan/v1` (`stage-output/1.0`, status `completed` or `not_applicable`)

into native:
- `sensei.qa.inventory/1.0`
- `sensei.qa.oracle-draft/1.0`
- `sensei.qa.compile-manifest/1.0` (binds all upstream digests & resulting `design_sha256`)

Never auto-approves, never executes checks, and never mutates verdicts.
Any revised upstream plan produces a new `design_sha256` requiring fresh
operator approval and fresh evidence.
"""
from __future__ import annotations

from copy import deepcopy
import re

from ..common import MAX_CHECKS, MAX_CRITERIA, QAError, S64, is_int, normalized_sha
from ..oracle import (
    ALLOWLISTED_ACTIONS,
    DRAFT_SCHEMA,
    INVENTORY_SCHEMA,
    oracle_preview,
)
from .envelope import verify_upstream_chain
from .integration import _check_no_commands, assertions_by_step, validate_integration_plan

COMPILE_MANIFEST_SCHEMA = "sensei.qa.compile-manifest/1.0"

_SAFE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$")

# Closed allowlisted translation from IntegrationPlan/v1 structured step actions
# into each target native profile's ALLOWLISTED_ACTIONS. Unlisted actions/profiles
# fail closed as `unresolved_integration_scenario`.
_FIXTURE_ACTIONS = {
    "arrange": "arrange",
    "seed_data": "arrange",
    "write_note": "write_note",
    "c_store_write": "write_note",
    "c_store_reconnect_read": "reconnect_read",
    "ui_save": "ui_save",
    "ui_reload": "ui_reload",
    "ui_reopen": "ui_reopen",
    "replace_service": "replace_service",
    "restart_service": "replace_service",
    "assert_persisted": "reconnect_read",
    "assert_json": "assert_json",
    "assert_unrelated_preserved": "assert_json",
    "teardown": "teardown",
}


def _unresolved(scenario: dict, message: str):
    raise QAError(f"integration scenario {scenario['scenario_id']!r}: {message}",
                  code="unresolved_integration_scenario")


def _selected_profile(profiles: dict, profile_id: str, *, code: str) -> dict:
    """Validate fields used by the compiler before building either kind of check."""
    if not isinstance(profiles, dict) or profile_id not in profiles:
        raise QAError(
            f"profile {profile_id!r} missing from native catalog",
            code=code,
            details={"profile_id": profile_id},
        )
    entry = profiles[profile_id]
    if not isinstance(entry, dict):
        raise QAError(f"profile {profile_id!r} malformed in native catalog", code=code)
    digest = entry.get("profile_digest")
    actions = entry.get("allowed_actions", [])
    timeout = entry.get("max_timeout_seconds", 60)
    if (not isinstance(digest, str) or not S64.fullmatch(digest)
            or not isinstance(actions, list) or any(not isinstance(a, str) for a in actions)
            or not is_int(timeout) or timeout <= 0
            or not isinstance(entry.get("requires_teardown", False), bool)):
        raise QAError(f"invalid catalog entry for profile {profile_id!r}", code=code)
    return entry


def _installed_observations(sc: dict, override: dict) -> tuple[list[dict], dict]:
    """Bind each required read to a specific row. No model-provided argv or shell."""
    from ..profiles.installed_package import CORE_PROBES

    steps = sc["steps"]
    names = [step["action"] for step in steps]
    if names == ["assert_json"]:
        target = steps[0]["target"]
        expected = override.get("expected")
        args = CORE_PROBES.get(target)
        if not args and target in ("retry-amplification/1", "retry-amplification-non-retryable/1"):
            mode = "non_retryable_400" if target.endswith("non-retryable/1") else "retryable_503"
            limit = expected.get("limit") if isinstance(expected, dict) else None
            if (isinstance(expected, dict) and expected.get("failure_mode") == mode
                    and expected.get("basis") == "runtime_observed_count"
                    and type(limit) is int and 1 <= limit <= 1_000_000):
                args = ["run", "--mode", mode, "--request-id", "template", "--limit", str(limit)]
        if not args or not isinstance(expected, dict) or not expected or sc["preserves_unrelated_data"]:
            _unresolved(sc, "a registered JSON probe with exact operator expectations is required")
        return [{"action": "assert_json", "op": "argv", "args": list(args), "parse_json": True}], expected

    sequence = list(steps)
    actions = []
    if sequence[0]["action"] == "arrange":
        actions.append({"action": "cli_boot", "op": "version"})
        sequence.pop(0)
    if sequence and sequence[-1]["action"] == "teardown":
        sequence.pop()
    seed = None
    if sequence and sequence[0]["action"] == "seed_data":
        seed = sequence.pop(0)["expected_effect"]
    if not sequence or sequence[0]["action"] not in ("write_note", "c_store_write"):
        _unresolved(sc, "expected an installed CLI write before reading")
    text = sequence.pop(0)["expected_effect"]
    preserve = sc["preserves_unrelated_data"] or "assert_unrelated_preserved" in names
    if seed is not None or preserve:
        seed = seed or "qa-unrelated-" + normalized_sha(sc)[:16]
        if seed == text:
            _unresolved(sc, "seed and new entry need distinct contents")
        actions.append({"action": "cli_add", "op": "add", "text": seed, "capture_seed": True})
    actions.append({"action": "cli_add", "op": "add", "text": text})
    if sequence and sequence[0]["action"] in ("replace_service", "restart_service"):
        actions.append({"action": "cli_boot", "op": "version"})
        sequence.pop(0)

    observations = {}
    seen = set()

    def add_read(step_id, ref, value):
        if ref in seen or step_id in observations:
            _unresolved(sc, "two assertions cannot reuse the same row or observation ID")
        seen.add(ref)
        actions.append({"action": "cli_show", "op": "show", "note_id": ref, "observe_as": step_id})
        observations[step_id] = {"id": ref, "text": value}

    for step in sequence:
        if step["action"] in ("assert_persisted", "c_store_reconnect_read"):
            add_read(step["step_id"], "$last_id", text)
        elif step["action"] == "assert_unrelated_preserved":
            add_read(step["step_id"], "$seed_id", seed)
        else:
            _unresolved(sc, f"cannot execute {step['action']!r} as an installed CLI read")
    if preserve and "$seed_id" not in seen:
        if any(step["step_id"].strip() == "preserve_unrelated" for step in steps):
            _unresolved(sc, "implicit preservation conflicts with a declared step ID")
        add_read("preserve_unrelated", "$seed_id", seed)
    return actions, {"observations": observations}


def installed_integration_writes(scenario: dict) -> tuple[str, ...]:
    """Project the ordered appends from a validated installed ledger journey for fixture setup."""
    if scenario["profile"] != "installed-package/1":
        _unresolved(scenario, "ledger writes require an installed package")
    actions, _ = _installed_observations(scenario, {})
    return tuple(action["text"] for action in actions if action["op"] == "add")


def _compile_integration_actions(scenario: dict, prof_id: str, prof_entry: dict, override: dict) -> tuple[list[dict], dict]:
    """Use the same catalog and allowlist for generated and operator-specified actions."""
    if not isinstance(override, dict):
        _unresolved(scenario, "override must be an object")
    if prof_id not in ALLOWLISTED_ACTIONS or prof_entry.get("qualified") is not True:
        _unresolved(scenario, "profile must be explicitly qualified")
    allowed_set = ALLOWLISTED_ACTIONS[prof_id]
    if isinstance(prof_entry.get("allowed_actions"), list):
        allowed_set = allowed_set & frozenset(prof_entry["allowed_actions"])
    if prof_id == "installed-package/1":
        actions, expected = _installed_observations(scenario, override)
    else:
        actions, expected = _profile_observations(scenario, prof_id, prof_entry)
    if any(a["action"] not in allowed_set for a in actions):
        _unresolved(scenario, "profile cannot execute all required actions")
    if override.get("actions", actions) != actions or override.get("expected", expected) != expected:
        _unresolved(scenario, "an override cannot replace the required observations")
    if override.get("comparator", "exact_json") != "exact_json":
        _unresolved(scenario, "all observed values require exact comparison")
    return actions, expected


def _profile_observations(sc: dict, profile: str, entry: dict) -> tuple[list[dict], dict]:
    """Emit only journeys that the selected runner can actually execute and report."""
    if len(sc["boundary_assertions"]) != 1:
        _unresolved(sc, "profile exposes only one read per scenario")
    names = [step["action"] for step in sc["steps"]]
    if profile == "fixture-double/1":
        # These are synthetic checks. Do not translate a requested live profile into a fixture.
        actions = [_FIXTURE_ACTIONS[name] for name in names]
        if entry.get("requires_teardown") and "teardown" not in actions:
            actions.append("teardown")
        expected = {field: deepcopy(sc[field]) for field in (
            "scenario_id", "boundary_assertions", "failure_restart_control", "preserves_unrelated_data")}
        return [{"action": name} for name in actions], expected

    if sc["preserves_unrelated_data"] or profile not in ("container-service/1", "browser-journey/1"):
        _unresolved(sc, "profile cannot represent all required observations")
    if names[0] == "arrange":
        names.pop(0)
    if names and names[-1] == "teardown":
        names.pop()
    if len(names) < 2:
        _unresolved(sc, "a native write and persistence read are required")
    first, *middle, last = names
    replace = any(action in ("replace_service", "restart_service") for action in middle)
    if profile == "container-service/1":
        if (first not in ("write_note", "c_store_write") or last not in ("assert_persisted", "c_store_reconnect_read")
                or (middle and not (len(middle) == 1 and replace))):
            _unresolved(sc, "unsupported container write, replace and read sequence")
        actions = ["c_store_write"] + (["replace_service"] if replace else []) + ["c_store_reconnect_read"]
        if entry.get("requires_teardown"):
            actions.append("teardown")
    else:
        if middle and middle[0] == "ui_reload":
            middle.pop(0)
        if (first != "ui_save" or last not in ("ui_reopen", "assert_persisted")
                or (last == "ui_reopen" and not replace) or (middle and not (len(middle) == 1 and replace))):
            _unresolved(sc, "unsupported browser save, reload and reopen sequence")
        actions = ["open_clean_context", "navigate", "fill", "submit_once", "capture_id", "reload"]
        if replace:
            actions += ["close_context", "replace_service", "open_clean_context", "reopen_route"]
        actions += ["assert_visible_text", "close_context"]
    write = next(step for step in sc["steps"] if step["action"] == first)
    expected = {"found": True, "same_id": True, "text": write["expected_effect"]}
    return [{"action": name} for name in actions], expected


def _sanitize_id(raw: str, prefix: str) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9._:/-]", "-", raw.strip())
    if not cleaned or not cleaned[0].isalnum():
        cleaned = f"{prefix}-{cleaned}"
    if len(cleaned) > 128:
        # Preserve distinct IDs with identical long prefixes.
        cleaned = f"{cleaned[:95]}-{normalized_sha(raw)[:32]}"
    if not _SAFE_ID_RE.fullmatch(cleaned):
        return f"{prefix}-{normalized_sha({'raw': raw})[:12]}"
    return cleaned


def _default_actions_for_profile(profile_id: str, *, requires_teardown: bool = False) -> list[dict]:
    allowed = ALLOWLISTED_ACTIONS.get(profile_id, frozenset({"assert_json", "teardown"}))
    if profile_id == "python-json-check/1":
        actions = [{"action": "run_python_check"}]
        if requires_teardown and "teardown" in allowed:
            actions.append({"action": "teardown"})
        return actions
    if profile_id == "fixture-double/1":
        actions = [
            {"action": "arrange"},
            {"action": "write_note"},
            {"action": "reconnect_read"},
            {"action": "assert_json"},
        ]
        if "teardown" in allowed:
            actions.append({"action": "teardown"})
        return actions
    ordered = sorted(allowed)
    actions = [{"action": act} for act in ordered if act not in ("assert_json", "teardown")]
    if "assert_json" in allowed:
        actions.append({"action": "assert_json"})
    if requires_teardown and "teardown" in allowed:
        actions.append({"action": "teardown"})
    return actions or [{"action": "assert_json"}]


def _default_effects_for_profile(profile_id: str) -> list[str]:
    if profile_id == "python-json-check/1":
        return ["local_process_exec"]
    if profile_id == "fixture-double/1":
        return ["fixture_write"]
    if profile_id == "installed-package/1":
        return ["offline_venv_install", "local_process_exec"]
    if profile_id == "container-service/1":
        return ["local_service_start", "local_service_replace", "local_datastore_write"]
    if profile_id == "browser-journey/1":
        return ["local_browser_context"]
    return ["none"]


def compile_plans_to_native(
    *,
    subject: dict,
    acceptance_output: dict,
    verification_output: dict,
    catalog: dict,
    owner: str = "qa-lead",
    scope: str = "story",
    stage: str = "pre_merge",
    integration_output: dict | None = None,
    formal_plans: list[dict] | None = None,
    risk_selection: dict | None = None,
    check_overrides: dict[str, dict] | None = None,
    workflow_manifest: dict | None = None,
    obligation_id: str | None = None,
    expected_verdict: str = "passed",
    require_landed_scenario: bool = False,
) -> dict:
    """Deterministically compile validated planner stage envelopes into native QA oracle inputs."""
    acc = verify_upstream_chain(
        acceptance_output,
        expected_stage="acceptance",
        expected_subject=subject,
        allowed_statuses=("completed",),
    )
    ver = verify_upstream_chain(
        verification_output,
        expected_stage="verification",
        expected_subject=subject,
        allowed_statuses=("completed",),
    )
    if ver["parent_artifact_digest"] != acc["artifact_digest"]:
        raise QAError(
            "verification stage parent_artifact_digest does not match acceptance artifact_digest",
            code="stale_digest",
            details={
                "expected": acc["artifact_digest"],
                "actual": ver["parent_artifact_digest"],
            },
        )
    integ = None
    if integration_output is not None:
        integ = verify_upstream_chain(
            integration_output,
            expected_stage="integration",
            expected_subject=subject,
            allowed_statuses=("completed", "not_applicable"),
        )
        if integ["parent_artifact_digest"] != ver["artifact_digest"]:
            raise QAError(
                "integration stage parent_artifact_digest does not match verification artifact_digest",
                code="stale_digest",
                details={
                    "expected": ver["artifact_digest"],
                    "actual": integ["parent_artifact_digest"],
                },
            )

    acc_payload = acc["payload"]
    ver_payload = ver["payload"]
    if len(acc_payload.get("criteria", [])) > MAX_CRITERIA or len(ver_payload.get("checks", [])) > MAX_CHECKS:
        raise QAError(f"planner input exceeds {MAX_CRITERIA} criteria or {MAX_CHECKS} checks",
                      code="plan_capacity_exceeded")
    if acc_payload["story_id"] != ver_payload["story_id"]:
        raise QAError("cross-plan story_id mismatch between acceptance and verification", code="cross_plan_swap")

    boundary_obs = ver_payload.get("boundary_obligations") or []
    if (boundary_obs or require_landed_scenario) and integ is None:
        raise QAError(
            "required integration plan was omitted",
            code="missing_integration_plan",
            details={"boundary_obligations": list(boundary_obs)},
        )

    integ_payload = None
    if integ is not None:
        integ_payload = integ["payload"]
        if integ_payload.get("story_id") != acc_payload["story_id"]:
            raise QAError(
                "cross-plan story_id mismatch between acceptance and integration",
                code="cross_plan_swap",
            )
        if integ["status"] == "not_applicable":
            reason = integ_payload.get("not_applicable_reason")
            if not isinstance(reason, str) or not reason.strip():
                raise QAError(
                    "not_applicable integration plan requires a nonempty reason",
                    code="missing_not_applicable_reason",
                )
            if boundary_obs or require_landed_scenario:
                raise QAError(
                    "required integration plan is not_applicable",
                    code="unresolved_integration_obligations",
                    details={"boundary_obligations": list(boundary_obs)},
                )
        else:
            _check_no_commands(integ_payload, "integration_plan")
            if integ_payload.get("applicability") != "applicable":
                raise QAError(
                    "completed integration plan must declare applicability='applicable'",
                    code="invalid_integration_plan",
                )
            if not integ_payload.get("scenarios"):
                raise QAError(
                    "applicable integration plan has no scenarios to compile",
                    code="unresolved_integration_scenario",
                )
            clean_steps = integ_payload.get("cleanup_steps")
            if not isinstance(clean_steps, list) or not clean_steps or not all(isinstance(s, str) and s.strip() for s in clean_steps):
                raise QAError(
                    "applicable integration plan must declare non-empty cleanup_steps",
                    code="unresolved_integration_scenario",
                )

    catalog_profiles = catalog.get("profiles") if isinstance(catalog, dict) else None
    if not isinstance(catalog_profiles, dict) or not catalog_profiles:
        raise QAError("catalog must define a nonempty 'profiles' map", code="invalid_catalog")

    story_id = _sanitize_id(acc_payload["story_id"], "story")
    inventory_criteria = []
    selected_criteria = []
    mappings = []

    for crit in sorted(acc_payload["criteria"], key=lambda c: c["criterion_id"]):
        cid = _sanitize_id(crit["criterion_id"], "C")
        req_ref = (
            f"req:{story_id}:{crit['requirement_ids'][0]}"
            if crit["requirement_ids"]
            else f"inferred:{story_id}:{cid}"
        )
        req_digest = normalized_sha({
            "story_id": story_id,
            "criterion_id": cid,
            "requirement_ids": sorted(crit["requirement_ids"]),
            "pass_condition": crit["pass_condition"],
            "fail_condition": crit["fail_condition"],
        })
        inventory_criteria.append({
            "criterion_id": cid,
            "feature_or_story": story_id,
            "owner": owner,
            "requirement_digest": req_digest,
            "requirement_ref": req_ref,
            "scope": scope,
            "summary": crit["summary"],
            "text_ref": f"acceptance:{acc['artifact_digest'][:16]}#{cid}",
            "waivable": bool(crit["waivable"]),
        })
        selected_criteria.append(cid)

    # Apply #60 risk selection if provided (or embedded in verification plan).
    # Mandatory (proof_tier='required') checks can NEVER be waived or dropped.
    effective_risk = risk_selection if risk_selection is not None else ver_payload.get("risk_selection")
    risk_deprioritized_decisions: list[dict] = []
    deprioritized_opt_map: dict[str, str] = {}
    if effective_risk is not None:
        if not isinstance(effective_risk, dict) or effective_risk.get("status") != "selected":
            raise QAError(
                "risk_selection must be a selected sensei.qa.risk-selection/1.0 object",
                code="risk_selection_hold",
            )
        for item in effective_risk.get("deprioritized_optional") or []:
            if isinstance(item, dict) and isinstance(item.get("check_id"), str) and item["check_id"]:
                deprioritized_opt_map[item["check_id"]] = str(item.get("reason") or "deferred_by_risk_selection")

    overrides = check_overrides or {}
    checks = []
    crit_to_checks: dict[str, list[str]] = {cid: [] for cid in selected_criteria}
    required_check_ids: list[str] = []
    all_check_ids: list[str] = []

    for chk in sorted(ver_payload["checks"], key=lambda c: c["check_id"]):
        chk_id = _sanitize_id(chk["check_id"], "CHK")
        if chk["proof_tier"] == "optional" and (
            chk["check_id"] in deprioritized_opt_map or chk_id in deprioritized_opt_map
        ):
            reason = deprioritized_opt_map.get(chk["check_id"]) or deprioritized_opt_map.get(chk_id)
            opt_cids = sorted({_sanitize_id(cid, "C") for cid in chk["criterion_ids"] if _sanitize_id(cid, "C") in crit_to_checks})
            risk_deprioritized_decisions.append({
                "decision_ref": _sanitize_id(f"RISK-{chk_id}", "RISK"),
                "kind": "risk_deprioritized_optional",
                "status": "approved",
                "check_id": chk_id,
                "reason": reason,
                "criterion_ids": opt_cids,
                "scope": scope,
                "stale": False,
            })
            continue
        prof_id = chk["profile"]
        prof_entry = _selected_profile(catalog_profiles, prof_id, code="unsupported_required_profile")
        prof_digest = prof_entry["profile_digest"]
        ovr = overrides.get(chk_id, {})
        requires_teardown = bool(prof_entry.get("requires_teardown"))
        allowed_actions = ALLOWLISTED_ACTIONS.get(prof_id, frozenset({"assert_json", "teardown"}))
        actions = deepcopy(
            ovr.get("actions", _default_actions_for_profile(prof_id, requires_teardown=requires_teardown))
        )
        has_teardown_action = any(a.get("action") == "teardown" for a in actions)
        setup = deepcopy(ovr.get("setup", {"fixture_ref": chk["fixture_ref"]}))
        fixture_hashes = deepcopy(ovr.get("fixture_hashes", {}))
        expected = deepcopy(ovr.get("expected", chk["expected_observable"]))
        comparator = ovr.get("comparator", "subset_json")
        effects = deepcopy(ovr.get("effects", _default_effects_for_profile(prof_id)))
        timeout_seconds = ovr.get("timeout_seconds", min(30, prof_entry.get("max_timeout_seconds", 60)))
        default_teardown = (
            {"action": "teardown", "required": True}
            if requires_teardown and "teardown" in allowed_actions and has_teardown_action
            else {}
        )
        teardown = deepcopy(ovr.get("teardown", default_teardown))
        checks.append({
            "check_id": chk_id,
            "profile": prof_id,
            "profile_digest": prof_digest,
            "purpose": f"{chk['independent_observable']} ({chk['proof_tier']})",
            "actions": actions,
            "setup": setup,
            "depends_on": [],
            "fixture_hashes": fixture_hashes,
            "inputs": deepcopy(ovr.get("inputs", [])),
            "outputs": deepcopy(ovr.get("outputs", [])),
            "expected": expected,
            "comparator": comparator,
            "required_evidence": [chk["evidence_type"]],
            "effects": effects,
            "timeout_seconds": timeout_seconds,
            "resource_limits": deepcopy(ovr.get("resource_limits", {"max_output_bytes": 16384})),
            "teardown": teardown,
        })
        all_check_ids.append(chk_id)
        if chk["proof_tier"] == "required":
            required_check_ids.append(chk_id)
        for cid in chk["criterion_ids"]:
            norm_cid = _sanitize_id(cid, "C")
            if norm_cid in crit_to_checks:
                crit_to_checks[norm_cid].append(chk_id)

    for cid in selected_criteria:
        cids = sorted(set(crit_to_checks[cid]))
        if cids:
            mappings.append({
                "criterion_id": cid,
                "check_ids": cids,
            })

    # Compile applicable IntegrationPlan/v1 scenarios into executable native checks & obligations (#76).
    compiled_integration_check_ids: list[str] = []
    compiled_integration_scenarios: list[dict] = []
    landed_check_ids: list[str] = []
    pre_merge_integration_check_ids: list[str] = []
    crit_to_checks_map: dict[str, set[str]] = {
        m["criterion_id"]: set(m["check_ids"]) for m in mappings
    }

    if integ_payload is not None and integ["status"] == "completed":
        # Revalidate persisted envelopes as strictly as live designer output.
        try:
            validate_integration_plan(
                integ_payload, ver_payload, expected_parent_digest=ver["artifact_digest"],
                qualified_environments=set(catalog_profiles),
                require_landed_scenario=require_landed_scenario,
            )
        except QAError as exc:
            if exc.code != "unavailable_integration_environment":
                raise
            raise QAError(str(exc), code="unresolved_integration_scenario") from exc
        existing_ids = set(all_check_ids)
        for scenario in sorted(integ_payload["scenarios"], key=lambda s: s["scenario_id"]):
            sc_id = _sanitize_id(scenario["scenario_id"], "SC")
            chk_id = _sanitize_id(f"INT-{sc_id}", "INT")
            if chk_id in existing_ids:
                raise QAError(
                    f"duplicate compiled integration check_id: {chk_id}",
                    code="duplicate_id",
                )
            existing_ids.add(chk_id)
            prof_id = scenario["profile"]
            prof_entry = _selected_profile(catalog_profiles, prof_id, code="unresolved_integration_scenario")
            prof_digest = prof_entry["profile_digest"]
            ovr = overrides.get(chk_id, {})
            actions, expected = _compile_integration_actions(scenario, prof_id, prof_entry, ovr)

            # Validation ensures every step is a subset and every criterion has a read.
            sc_criteria = [_sanitize_id(cid, "C") for cid in scenario["criterion_ids"]]
            if any(cid not in crit_to_checks for cid in sc_criteria):
                raise QAError("scenario criterion missing from inventory", code="unknown_criterion_id")
            for step in scenario["steps"]:
                step_criteria = [_sanitize_id(cid, "C") for cid in step.get("criterion_ids", ())]
                if any(cid not in crit_to_checks for cid in step_criteria):
                    raise QAError("step criterion missing from inventory", code="unknown_criterion_id")
            assertions = list(scenario["boundary_assertions"])
            ctrl = deepcopy(scenario["failure_restart_control"])
            assertions_sha = normalized_sha(assertions)
            ctrl_sha = normalized_sha(ctrl)
            sc_stage = scenario["stage"]

            # Bind each original step and assertion to its native observation before freeze.
            bindings = assertions_by_step(scenario)
            if any(a.get("observe_as") == "preserve_unrelated" for a in actions):
                bindings.setdefault("preserve_unrelated", "preserves_unrelated_data")
            setup = {
                "integration_scenario_id": sc_id,
                "integration_stage": sc_stage,
                "integration_steps": deepcopy(scenario["steps"]),
                "assertions_by_step": bindings,
                "components": list(integ_payload["components"]),
                "setup_steps": list(integ_payload["setup_steps"]),
                "cleanup_steps": list(integ_payload["cleanup_steps"]),
                "boundary_assertions": assertions,
                "boundary_assertions_sha256": assertions_sha,
                "failure_restart_control": ctrl,
                "failure_restart_control_sha256": ctrl_sha,
                "preserves_unrelated_data": scenario["preserves_unrelated_data"],
            }
            replace = any(a["action"] == "replace_service" for a in actions)
            if prof_id == "container-service/1":
                setup["container_check"] = "C-restart" if replace else "C-store"
            elif prof_id == "browser-journey/1":
                setup["include_replace"] = replace
            if "setup" in ovr:
                _unresolved(scenario, "integration setup is determined by the selected profile")
            effects = deepcopy(ovr.get("effects", _default_effects_for_profile(prof_id)))
            timeout_seconds = ovr.get("timeout_seconds", min(30, prof_entry.get("max_timeout_seconds", 60)))
            teardown = {"action": "teardown", "required": True} if prof_entry.get("requires_teardown") else {}
            if ovr.get("teardown", teardown) != teardown:
                _unresolved(scenario, "cannot change mandatory cleanup")
            ev_types = list(scenario["evidence_types"])

            checks.append({
                "check_id": chk_id,
                "profile": prof_id,
                "profile_digest": prof_digest,
                "purpose": f"Integration scenario {sc_id} ({sc_stage}, required)",
                "actions": actions,
                "setup": setup,
                "depends_on": deepcopy(ovr.get("depends_on", [])),
                "fixture_hashes": deepcopy(ovr.get("fixture_hashes", {})),
                "inputs": deepcopy(ovr.get("inputs", [])),
                "outputs": deepcopy(ovr.get("outputs", [])),
                "expected": expected,
                "comparator": "exact_json",
                "required_evidence": ev_types,
                "effects": effects,
                "timeout_seconds": timeout_seconds,
                "resource_limits": deepcopy(ovr.get("resource_limits", {"max_output_bytes": 16384})),
                "teardown": teardown,
            })
            all_check_ids.append(chk_id)
            required_check_ids.append(chk_id)
            compiled_integration_check_ids.append(chk_id)
            compiled_integration_scenarios.append({
                "scenario_id": sc_id,
                "check_id": chk_id,
                "profile": prof_id,
                "stage": sc_stage,
                "criterion_ids": sorted(set(sc_criteria)),
                "boundary_assertions_sha256": assertions_sha,
                "failure_restart_control_sha256": ctrl_sha,
            })
            if sc_stage == "landed":
                landed_check_ids.append(chk_id)
            else:
                pre_merge_integration_check_ids.append(chk_id)
            for norm_cid in sc_criteria:
                crit_to_checks_map.setdefault(norm_cid, set()).add(chk_id)


        # Rebuild mappings sorted by criterion_id including compiled integration checks.
        mappings = [
            {"criterion_id": cid, "check_ids": sorted(crit_to_checks_map[cid])}
            for cid in selected_criteria
            if crit_to_checks_map.get(cid)
        ]

    # Ensure #60 risk deprioritization never leaves a criterion with zero coverage (RS-053807).
    if risk_deprioritized_decisions:
        deprioritized_cids = {
            cid
            for dec in risk_deprioritized_decisions
            for cid in (dec.get("criterion_ids") or [])
        }
        uncovered = sorted(cid for cid in deprioritized_cids if not crit_to_checks_map.get(cid))
        if uncovered:
            raise QAError(
                f"risk selection removed sole check coverage for criteria: {uncovered}",
                code="unresolved_criterion_after_risk_selection",
                details={"criteria": uncovered},
            )

    obl_id = obligation_id or _sanitize_id(f"OBL-{story_id}-{stage}", "OBL")
    primary_check_ids = sorted(set(all_check_ids) - set(landed_check_ids)) if landed_check_ids else sorted(all_check_ids)
    if max(len(primary_check_ids), len(landed_check_ids)) > MAX_CHECKS:
        raise QAError(f"compiled obligation exceeds {MAX_CHECKS} checks", code="plan_capacity_exceeded")
    primary_required_ids = sorted(set(required_check_ids) - set(landed_check_ids)) if landed_check_ids else sorted(required_check_ids)
    obligations = [{
        "obligation_id": obl_id,
        "purpose": f"Compiled behavioral obligation for {story_id} ({stage})",
        "scope": scope,
        "stage": stage,
        "subject_rule": f"Exact bound subject for {story_id}",
        "check_ids": primary_check_ids,
        "required_check_ids": primary_required_ids,
        "expected_verdict": expected_verdict,
        "expected_witness": None,
        "target_values": {
            chk["check_id"]: chk["expected"] for chk in checks if chk["check_id"] in primary_required_ids
        },
    }]
    if landed_check_ids:
        landed_obl_id = _sanitize_id(f"OBL-{story_id}-landed", "OBL")
        obligations.append({
            "obligation_id": landed_obl_id,
            "purpose": f"Compiled landed integration obligation for {story_id} (landed)",
            "scope": scope,
            "stage": "landed",
            "subject_rule": f"Exact landed artifact subject for {story_id}",
            "check_ids": sorted(landed_check_ids),
            "required_check_ids": sorted(landed_check_ids),
            "expected_verdict": expected_verdict,
            "expected_witness": None,
            "target_values": {
                chk["check_id"]: chk["expected"] for chk in checks if chk["check_id"] in landed_check_ids
            },
        })

    # Bind optional/required FormalPlan/v1 obligations into oracle decisions (#78).
    # Formal proofs NEVER replace behavioral check coverage.
    decisions: list[dict] = list(risk_deprioritized_decisions)
    formal_obligations: list[dict] = []
    if formal_plans:
        from .formal import CHECKER_ID, FORMAL_PLAN_SCHEMA, validate_formal_plan_draft

        seen_formal_ids: set[str] = set()
        for fp in sorted(formal_plans, key=lambda p: str(p.get("plan_id", "")) if isinstance(p, dict) else ""):
            if not isinstance(fp, dict) or fp.get("schema") != FORMAL_PLAN_SCHEMA:
                raise QAError(f"formal plan must have schema {FORMAL_PLAN_SCHEMA}", code="invalid_formal_plan")
            pid = fp.get("plan_id")
            if not isinstance(pid, str) or not pid or pid in seen_formal_ids:
                raise QAError(f"invalid or duplicate formal plan_id: {pid!r}", code="invalid_formal_plan")
            seen_formal_ids.add(pid)
            cid = _sanitize_id(str(fp.get("criterion_id", "")), "C")
            if cid not in selected_criteria:
                raise QAError(
                    f"formal plan '{pid}' targets unknown/unselected criterion '{fp.get('criterion_id')}'",
                    code="unknown_criterion_id",
                )
            if not crit_to_checks_map.get(cid):
                raise QAError(
                    f"formal plan '{pid}' criterion '{cid}' lacks behavioral check coverage; "
                    "formal verification cannot replace behavioral QA",
                    code="formal_cannot_replace_behavioral",
                )
            validate_formal_plan_draft(
                fp,
                allowed_criterion_ids={fp["criterion_id"]},
                require_unreviewed=False,
            )
            review = fp.get("independent_review") or {}
            is_reviewed = (
                review.get("reviewed") is True
                and review.get("translation_checked") is True
                and review.get("non_vacuity_checked") is True
            )
            if fp.get("required") is True and not is_reviewed:
                raise QAError(
                    f"required formal plan '{pid}' must be frozen with independent_review before oracle compile",
                    code="formal_review_required",
                )
            p_digest = normalized_sha(fp)
            dec_ref = _sanitize_id(f"FORMAL-{pid}", "FORMAL")
            formal_entry = {
                "plan_id": pid,
                "criterion_id": cid,
                "plan_digest": p_digest,
                "checker_id": CHECKER_ID,
                "required": bool(fp.get("required", False)),
                "representation": fp["representation"],
                "decision_ref": dec_ref,
            }
            formal_obligations.append(formal_entry)
            decisions.append({
                "decision_ref": dec_ref,
                "kind": "formal_obligation",
                "status": "approved" if is_reviewed else "pending_review",
                "criterion_ids": [cid],
                "scope": scope,
                "stale": False,
                "plan_id": pid,
                "plan_digest": p_digest,
                "checker_id": CHECKER_ID,
                "required": bool(fp.get("required", False)),
                "representation": fp["representation"],
            })

    inventory = {
        "schema": INVENTORY_SCHEMA,
        "initiative_id": story_id,
        "criteria": inventory_criteria,
    }
    draft = {
        "schema": DRAFT_SCHEMA,
        "initiative_id": story_id,
        "selected_scope": scope,
        "selected_criteria": selected_criteria,
        "mappings": mappings,
        "deferrals": [],
        "decisions": decisions,
        "checks": checks,
        "obligations": obligations,
        "questions": [],
    }
    preview_obj = oracle_preview(inventory, draft, catalog=catalog)
    computed_design_sha = preview_obj["design_sha256"]
    workflow_provenance = None
    if workflow_manifest is not None:
        from .workflow import verify_workflow_manifest

        verified_wf = verify_workflow_manifest(
            workflow_manifest,
            expected_subject=subject,
            acceptance_digest=acc["artifact_digest"],
            verification_digest=ver["artifact_digest"],
            integration_digest=integ["artifact_digest"] if integ is not None else None,
        )
        specialist_digests = {
            s["id"]: s["artifact_digest"]
            for s in (verified_wf.get("stages") or [])
            if isinstance(s, dict) and s.get("builtin") is False
        }
        workflow_provenance = {
            "recipe_id": verified_wf["recipe_id"],
            "overlay_applied": bool(verified_wf.get("overlay_applied", False)),
            "overlay_sha256": verified_wf.get("overlay_sha256"),
            "effective_recipe_sha256": verified_wf.get("effective_recipe_sha256"),
            "workflow_manifest_sha256": verified_wf["manifest_sha256"],
            "specialist_digests": specialist_digests,
            "advisory_only": True,
        }

    manifest = {
        "schema": COMPILE_MANIFEST_SCHEMA,
        "story_id": story_id,
        "acceptance_artifact_digest": acc["artifact_digest"],
        "acceptance_revision": acc_payload["revision"],
        "verification_artifact_digest": ver["artifact_digest"],
        "integration_artifact_digest": integ["artifact_digest"] if integ is not None else None,
        "integration_status": integ["status"] if integ is not None else "not_provided",
        "compiled_integration_check_ids": sorted(compiled_integration_check_ids),
        "compiled_integration_scenarios": compiled_integration_scenarios,
        "formal_obligations": formal_obligations,
        "inventory_sha256": normalized_sha(inventory),
        "draft_sha256": normalized_sha(draft),
        "design_sha256": computed_design_sha,
        "operator_approval_required": True,
        "auto_approved": False,
    }
    if workflow_provenance is not None:
        manifest["workflow_provenance"] = workflow_provenance
    return {
        "inventory": inventory,
        "draft": draft,
        "compile_manifest": manifest,
    }
