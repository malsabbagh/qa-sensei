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

COMPILE_MANIFEST_SCHEMA = "sensei.qa.compile-manifest/1.0"

_SAFE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$")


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
    check_overrides: dict[str, dict] | None = None,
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

    overrides = check_overrides or {}
    checks = []
    crit_to_checks: dict[str, list[str]] = {cid: [] for cid in selected_criteria}
    required_check_ids: list[str] = []
    all_check_ids: list[str] = []

    for chk in sorted(ver_payload["checks"], key=lambda c: c["check_id"]):
        chk_id = _sanitize_id(chk["check_id"], "CHK")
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

    obl_id = obligation_id or _sanitize_id(f"OBL-{story_id}-{stage}", "OBL")
    obligations = [{
        "obligation_id": obl_id,
        "purpose": f"Compiled behavioral obligation for {story_id} ({stage})",
        "scope": scope,
        "stage": stage,
        "subject_rule": f"Exact bound subject for {story_id}",
        "check_ids": sorted(all_check_ids),
        "required_check_ids": sorted(required_check_ids),
        "expected_verdict": expected_verdict,
        "expected_witness": None,
        "target_values": {
            chk["check_id"]: chk["expected"] for chk in checks if chk["check_id"] in required_check_ids
        },
    }]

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
        "decisions": [],
        "checks": checks,
        "obligations": obligations,
        "questions": [],
    }
    preview_obj = oracle_preview(inventory, draft, catalog=catalog)
    computed_design_sha = preview_obj["design_sha256"]
    manifest = {
        "schema": COMPILE_MANIFEST_SCHEMA,
        "story_id": story_id,
        "acceptance_artifact_digest": acc["artifact_digest"],
        "acceptance_revision": acc_payload["revision"],
        "verification_artifact_digest": ver["artifact_digest"],
        "integration_artifact_digest": integ["artifact_digest"] if integ is not None else None,
        "integration_status": integ["status"] if integ is not None else "not_provided",
        "inventory_sha256": normalized_sha(inventory),
        "draft_sha256": normalized_sha(draft),
        "design_sha256": computed_design_sha,
        "operator_approval_required": True,
        "auto_approved": False,
    }
    return {
        "inventory": inventory,
        "draft": draft,
        "compile_manifest": manifest,
    }
