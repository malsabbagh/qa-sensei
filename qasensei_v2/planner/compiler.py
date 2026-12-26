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

from ..common import QAError, normalized_sha
from ..oracle import (
    ALLOWLISTED_ACTIONS,
    DRAFT_SCHEMA,
    INVENTORY_SCHEMA,
    oracle_preview,
)
from .envelope import verify_upstream_chain
from .integration import _check_no_commands

COMPILE_MANIFEST_SCHEMA = "sensei.qa.compile-manifest/1.0"

_SAFE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$")

# Closed allowlisted translation from IntegrationPlan/v1 structured step actions
# into each target native profile's ALLOWLISTED_ACTIONS. Unlisted actions/profiles
# fail closed as `unresolved_integration_scenario`.
_INTEGRATION_ACTION_MAP: dict[str, dict[str, str | None]] = {
    "fixture-double/1": {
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
    },
    "container-service/1": {
        "arrange": "preflight",
        "seed_data": "start_service",
        "write_note": "c_store_write",
        "c_store_write": "c_store_write",
        "c_store_reconnect_read": "c_store_reconnect_read",
        "ui_save": "c_store_write",
        "ui_reload": "c_store_reconnect_read",
        "ui_reopen": "c_store_reconnect_read",
        "replace_service": "replace_service",
        "restart_service": "replace_service",
        "assert_persisted": "c_store_reconnect_read",
        "assert_json": "assert_json",
        "assert_unrelated_preserved": "assert_json",
        "teardown": "teardown",
    },
    "installed-package/1": {
        "arrange": "cli_boot",
        "seed_data": "cli_add",
        "write_note": "cli_add",
        "c_store_write": "cli_add",
        "c_store_reconnect_read": "cli_show",
        "ui_save": "cli_add",
        "ui_reload": "cli_show",
        "ui_reopen": "cli_show",
        "replace_service": "cli_boot",
        "restart_service": "cli_boot",
        "assert_persisted": "cli_show",
        "assert_json": "assert_json",
        "assert_unrelated_preserved": "assert_json",
        "teardown": None,  # Handled by installed-package/1 lifecycle finally block + teardown spec
    },
    "browser-journey/1": {
        "arrange": "open_clean_context",
        "seed_data": "fill",
        "write_note": "submit_once",
        "c_store_write": "submit_once",
        "c_store_reconnect_read": "assert_visible_text",
        "ui_save": "submit_once",
        "ui_reload": "reload",
        "ui_reopen": "reopen_route",
        "replace_service": "replace_service",
        "restart_service": "replace_service",
        "assert_persisted": "assert_visible_text",
        "assert_json": "assert_json",
        "assert_unrelated_preserved": "assert_visible_text",
        "teardown": "teardown",
    },
}


def _compile_integration_actions(scenario: dict, prof_id: str, prof_entry: dict) -> list[dict]:
    """Translate structured IntegrationPlan steps into allowlisted native profile actions."""
    sc_id = scenario["scenario_id"]
    if prof_id not in ALLOWLISTED_ACTIONS or prof_id not in _INTEGRATION_ACTION_MAP:
        raise QAError(
            f"integration scenario '{sc_id}' uses unrepresentable profile '{prof_id}'",
            code="unresolved_integration_scenario",
            details={"scenario_id": sc_id, "profile": prof_id},
        )
    if prof_entry.get("qualified") is False:
        raise QAError(
            f"integration scenario '{sc_id}' requires unqualified profile '{prof_id}'",
            code="unresolved_integration_scenario",
            details={"scenario_id": sc_id, "profile": prof_id},
        )
    profile_map = _INTEGRATION_ACTION_MAP[prof_id]
    allowed_set = ALLOWLISTED_ACTIONS[prof_id]
    if isinstance(prof_entry.get("allowed_actions"), list):
        allowed_set = allowed_set & frozenset(prof_entry["allowed_actions"])

    compiled_actions: list[dict] = []
    for step in scenario.get("steps") or []:
        if not isinstance(step, dict):
            raise QAError(
                f"integration scenario '{sc_id}' has non-object step",
                code="unresolved_integration_scenario",
            )
        src_action = step.get("action")
        if src_action not in profile_map:
            raise QAError(
                f"integration scenario '{sc_id}' step '{step.get('step_id')}' action "
                f"{src_action!r} cannot be mapped to profile '{prof_id}'",
                code="unresolved_integration_scenario",
                details={"scenario_id": sc_id, "action": src_action, "profile": prof_id},
            )
        native_action = profile_map[src_action]
        if native_action is None:
            continue
        if native_action not in allowed_set:
            raise QAError(
                f"mapped action {native_action!r} is not allowlisted for profile '{prof_id}'",
                code="unresolved_integration_scenario",
                details={"scenario_id": sc_id, "action": native_action, "profile": prof_id},
            )
        if prof_id == "installed-package/1":
            if native_action == "cli_boot":
                compiled_actions.append({"action": native_action, "op": "version"})
            elif native_action == "cli_add":
                compiled_actions.append({
                    "action": native_action,
                    "op": "add",
                    "text": str(step.get("expected_effect") or sc_id),
                })
            elif native_action in ("cli_show", "assert_json"):
                compiled_actions.append({
                    "action": native_action,
                    "op": "show",
                    "note_id": "$last_id",
                })
            else:
                raise QAError(
                    f"unhandled installed-package/1 action mapping: {native_action!r}",
                    code="unresolved_integration_scenario",
                )
        else:
            compiled_actions.append({"action": native_action})

    if not compiled_actions:
        raise QAError(
            f"integration scenario '{sc_id}' produced zero executable actions for '{prof_id}'",
            code="unresolved_integration_scenario",
            details={"scenario_id": sc_id, "profile": prof_id},
        )
    if prof_id != "installed-package/1" and prof_entry.get("requires_teardown") and "teardown" in allowed_set:
        if not any(a.get("action") == "teardown" for a in compiled_actions):
            compiled_actions.append({"action": "teardown"})
    return compiled_actions


def _sanitize_id(raw: str, prefix: str) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9._:/-]", "-", raw.strip())
    if not cleaned or not cleaned[0].isalnum():
        cleaned = f"{prefix}-{cleaned}"
    cleaned = cleaned[:128]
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
    if acc_payload["story_id"] != ver_payload["story_id"]:
        raise QAError("cross-plan story_id mismatch between acceptance and verification", code="cross_plan_swap")

    boundary_obs = ver_payload.get("boundary_obligations") or []
    if boundary_obs and integ is None:
        raise QAError(
            "verification plan declares mandatory boundary_obligations but integration plan was omitted",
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
            if boundary_obs:
                raise QAError(
                    "verification plan declares boundary_obligations but integration plan is not_applicable",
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
        if prof_id not in catalog_profiles:
            raise QAError(
                f"check '{chk_id}' profile '{prof_id}' missing from native catalog",
                code="unsupported_required_profile",
            )
        prof_entry = catalog_profiles[prof_id]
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
        components = list(integ_payload.get("components") or [])
        setup_steps = list(integ_payload.get("setup_steps") or [])
        cleanup_steps = list(integ_payload.get("cleanup_steps") or [])
        require_restart_obs = any(
            any(tok in str(o).lower() for tok in ("persist", "durab", "restart", "storage", "datastore"))
            for o in boundary_obs
        )
        has_compiled_restart_flow = False
        existing_ids = set(all_check_ids)
        for scenario in sorted(integ_payload["scenarios"], key=lambda s: s["scenario_id"]):
            step_actions = [st.get("action") for st in (scenario.get("steps") or []) if isinstance(st, dict)]
            w_idx = next((i for i, a in enumerate(step_actions) if a in ("write_note", "c_store_write", "ui_save")), None)
            r_idx = next((i for i, a in enumerate(step_actions) if a in ("replace_service", "restart_service")), None)
            rd_idx = next((i for i, a in enumerate(step_actions) if a in ("c_store_reconnect_read", "ui_reopen", "assert_persisted")), None)
            if w_idx is not None and r_idx is not None and rd_idx is not None and w_idx < r_idx < rd_idx:
                has_compiled_restart_flow = True
            sc_id = _sanitize_id(scenario["scenario_id"], "SC")
            chk_id = _sanitize_id(f"INT-{sc_id}", "INT")
            if chk_id in existing_ids:
                raise QAError(
                    f"duplicate compiled integration check_id: {chk_id}",
                    code="duplicate_id",
                )
            existing_ids.add(chk_id)
            prof_id = scenario["profile"]
            if prof_id not in catalog_profiles:
                raise QAError(
                    f"integration scenario '{sc_id}' profile '{prof_id}' missing from native catalog",
                    code="unresolved_integration_scenario",
                    details={"scenario_id": sc_id, "profile": prof_id},
                )
            prof_entry = catalog_profiles[prof_id]
            prof_digest = prof_entry["profile_digest"]
            ovr = overrides.get(chk_id, {})
            if "actions" in ovr:
                # Explicitly overridden actions must still pass allowlist checks in oracle_preview.
                actions = deepcopy(ovr["actions"])
            else:
                actions = _compile_integration_actions(scenario, prof_id, prof_entry)

            # Validate every scenario/step criterion maps to the inventory.
            sc_criteria: list[str] = []
            for raw_cid in scenario.get("criterion_ids") or []:
                norm_cid = _sanitize_id(raw_cid, "C")
                if norm_cid not in crit_to_checks:
                    raise QAError(
                        f"integration scenario '{sc_id}' references unknown criterion '{raw_cid}'",
                        code="unknown_criterion_id",
                    )
                sc_criteria.append(norm_cid)
            for step in scenario.get("steps") or []:
                for raw_cid in step.get("criterion_ids") or []:
                    norm_cid = _sanitize_id(raw_cid, "C")
                    if norm_cid not in crit_to_checks:
                        raise QAError(
                            f"integration scenario '{sc_id}' step '{step.get('step_id')}' references unknown criterion '{raw_cid}'",
                            code="unknown_criterion_id",
                        )
                    if norm_cid not in sc_criteria:
                        sc_criteria.append(norm_cid)
            if not sc_criteria:
                raise QAError(
                    f"integration scenario '{sc_id}' maps zero criteria",
                    code="unresolved_integration_scenario",
                )

            assertions = list(scenario.get("boundary_assertions") or [])
            ctrl = deepcopy(scenario.get("failure_restart_control") or {})
            if not assertions or not all(isinstance(a, str) and a.strip() for a in assertions):
                raise QAError(
                    f"integration scenario '{sc_id}' must declare at least one nonempty boundary_assertion",
                    code="unresolved_integration_scenario",
                )
            for cfield in ("control_type", "description", "fails_when"):
                if not isinstance(ctrl.get(cfield), str) or not ctrl[cfield].strip():
                    raise QAError(
                        f"integration scenario '{sc_id}' failure_restart_control.{cfield} must be nonempty",
                        code="unresolved_integration_scenario",
                    )
            assertions_sha = normalized_sha(assertions)
            ctrl_sha = normalized_sha(ctrl)
            sc_stage = scenario.get("stage", "pre_merge")
            if sc_stage not in ("pre_merge", "landed"):
                raise QAError(
                    f"integration scenario '{sc_id}' has invalid stage {sc_stage!r}",
                    code="unresolved_integration_scenario",
                )

            # Always bind scenario identity, assertions digest, control digest, and cleanup into setup.
            default_setup = {
                "integration_scenario_id": sc_id,
                "integration_stage": sc_stage,
                "components": components,
                "setup_steps": setup_steps,
                "cleanup_steps": cleanup_steps,
                "boundary_assertions": assertions,
                "boundary_assertions_sha256": assertions_sha,
                "failure_restart_control": ctrl,
                "failure_restart_control_sha256": ctrl_sha,
                "preserves_unrelated_data": bool(scenario.get("preserves_unrelated_data", True)),
            }
            setup = {**deepcopy(ovr.get("setup", {})), **default_setup}
            default_expected = {
                "scenario_id": sc_id,
                "boundary_assertions": assertions,
                "failure_restart_control": ctrl,
                "preserves_unrelated_data": bool(scenario.get("preserves_unrelated_data", True)),
            }
            expected = deepcopy(ovr.get("expected", default_expected))
            effects = deepcopy(ovr.get("effects", _default_effects_for_profile(prof_id)))
            timeout_seconds = ovr.get("timeout_seconds", min(30, prof_entry.get("max_timeout_seconds", 60)))
            has_teardown_action = any(a.get("action") == "teardown" for a in actions)
            requires_teardown = bool(prof_entry.get("requires_teardown"))
            allowed_actions = ALLOWLISTED_ACTIONS.get(prof_id, frozenset({"assert_json", "teardown"}))
            default_teardown = (
                {"action": "teardown", "required": True}
                if requires_teardown and "teardown" in allowed_actions and (has_teardown_action or prof_id == "installed-package/1")
                else {}
            )
            teardown = deepcopy(ovr.get("teardown", default_teardown))
            ev_types = list(scenario.get("evidence_types") or ["json_stdout"])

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
                "comparator": ovr.get("comparator", "subset_json"),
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

        if require_restart_obs and not has_compiled_restart_flow:
            raise QAError(
                "persistence boundary obligation requires write -> restart/replace -> read verification order",
                code="missing_restart_control",
            )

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
