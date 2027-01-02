"""QA-Sensei v2 evidence bundle execution, capture inspection, offline verification, reporting, export, and gate."""
from copy import deepcopy
import html
import os
import stat

from .common import (
    CAP,
    CLEANUP_STATUSES,
    CRITERION_PLAN_STATUSES,
    LINEAGE_STATUSES,
    MAX_CAPTURES,
    MAX_CAPTURE_BYTES,
    MAX_CAPTURE_TOTAL_BYTES,
    MAX_CHECKS,
    MAX_INDEXED,
    MAX_TOP_LEVEL_REFS,
    OBS_CAP,
    OUTCOMES,
    PLAN_CAP,
    QAError,
    S64,
    VERDICTS,
    canon,
    canon_no_lf,
    check_path_no_symlink,
    check_prerequisites,
    counts_of,
    ensure_dir_0700,
    fp,
    is_int,
    is_witnessed_mismatch,
    loads_strict,
    normalized_sha,
    now_iso,
    read_regular,
    safe_rel,
    sanitize_bytes,
    sha256_bytes,
    write_exclusive,
)
from . import provenance
from .oracle import PLAN_SCHEMA
from .outbound_privacy import PrivacyRefusal, authorize_artifact, current_privacy, screen_artifact
from .runtime_observer import record_runtime_event

MARKER_SCHEMA = "sensei.qa.marker/2.0"
RECEIPT_SCHEMA = "sensei.qa.receipt/2.0"
MANIFEST_SCHEMA = "sensei.qa.manifest/2.0"
REPORT_SCHEMA = "sensei.qa.report/2.0"
EXPORT_SCHEMA = "sensei.qa/2.0"
MANAGER_RESULT_SCHEMA = "sensei.result/1.0"

_ALLOWED_BUNDLE_FILES = frozenset(
    {"COMPLETE", "IN_PROGRESS", "plan.json", "receipt.json", "manifest.json"}
)


def _is_inside(path, parent):
    real_parent = os.path.realpath(parent)
    real_path = os.path.realpath(path)
    try:
        return os.path.commonpath([real_parent, real_path]) == real_parent
    except ValueError:
        return False


def _validate_effect(effect):
    if not isinstance(effect, dict):
        raise QAError("effect must be an object", code="invalid_effect")
    kind = effect.get("kind")
    count = effect.get("count")
    if not isinstance(kind, str) or not kind:
        raise QAError("effect kind must be a nonempty string", code="invalid_effect")
    if not is_int(count) or count < 0:
        raise QAError("effect count must be a nonnegative integer", code="invalid_effect")
    status = effect.get("status")
    if status is None:
        if set(effect.keys()) != {"kind", "count"}:
            raise QAError("settled effect must have exact keys {kind, count}", code="invalid_effect")
        return False  # settled
    if status == "unresolved":
        recovery_ref = effect.get("recovery_ref")
        if (
            set(effect.keys()) != {"kind", "count", "status", "recovery_ref"}
            or not isinstance(recovery_ref, str)
            or not recovery_ref
        ):
            raise QAError(
                "unresolved effect must have exact keys {kind, count, status, recovery_ref}",
                code="invalid_effect",
            )
        return True  # unresolved
    raise QAError(f"invalid effect status: {status!r}", code="invalid_effect")


def _validate_effects(effects):
    if not isinstance(effects, list):
        raise QAError("effects must be a list", code="invalid_effect")
    has_unresolved = False
    for eff in effects:
        if _validate_effect(eff):
            has_unresolved = True
    return has_unresolved


def _derive_verdict(checks, candidate_unchanged=True, cleanup_status="clean"):
    if not checks:
        return "incomplete"
    for check in checks:
        if check["status"] == "failed" and (
            check.get("required", True) or is_witnessed_mismatch(check)
        ):
            return "failed"
    if cleanup_status == "unresolved":
        return "incomplete"
    if not candidate_unchanged:
        return "incomplete"
    for check in checks:
        if check["status"] in ("blocked", "skipped", "flaky", "not_run"):
            return "incomplete"
        if check.get("required", True) and check["status"] != "passed":
            return "incomplete"
    return "passed"


def _parse_proto_obs(data):
    """Parse optional JSON observation protocol from stdout bytes."""
    if not data:
        return None
    stripped = data.strip()
    if not stripped.startswith(b"{"):
        return None
    try:
        obj = loads_strict(stripped)
    except QAError:
        return None
    if not isinstance(obj, dict):
        return None
    if "status" in obj and "observed" in obj and "effects" in obj:
        if obj["status"] in OUTCOMES and isinstance(obj["observed"], dict) and isinstance(obj["effects"], list):
            return obj
    return None


def _write_log_file(evidence_dir, stream_name, raw_bytes):
    digest = sha256_bytes(raw_bytes)
    filename = f"{digest}.{stream_name}.log"
    rel = f"evidence/{filename}"
    dest = os.path.join(evidence_dir, filename)
    if not os.path.lexists(dest):
        write_exclusive(dest, raw_bytes, mode=0o600)
    return {"path": rel, "sha256": digest, "size": len(raw_bytes)}


def _normalize_plan_checks(plan):
    checks = plan.get("checks")
    if checks is None and isinstance(plan.get("spec"), dict):
        checks = plan["spec"].get("checks")
    if not isinstance(checks, list):
        raise QAError("plan checks must be a list", code="invalid_plan")
    if len(checks) == 0 or len(checks) > MAX_CHECKS:
        raise QAError(
            f"plan check count must be between 1 and {MAX_CHECKS}",
            code="limit_exceeded",
            details={"count": len(checks), "limit": MAX_CHECKS},
        )
    # A retained plan may predate dependency-aware binding. Do not reorder a
    # pinned plan or treat a premature observation as evidence on replay.
    seen = set()
    for item in checks:
        if not isinstance(item, dict):
            raise QAError("invalid plan check", code="invalid_plan")
        cid = item.get("id", item.get("check_id"))
        if "check_id" in item and item["check_id"] != cid:
            raise QAError("conflicting plan check IDs", code="invalid_plan")
        if not isinstance(cid, str) or not cid or cid in seen:
            raise QAError("missing or duplicate plan check ID", code="invalid_plan")
        missing = sorted(check_prerequisites(item).difference(seen))
        if missing:
            raise QAError(
                f"unsatisfied prerequisites for {cid}: {', '.join(missing)}",
                code="invalid_dependency_order",
                details={"consumer_id": cid, "missing_prerequisite_ids": missing},
            )
        seen.add(cid)
    # Bound v2 plans declare an inventory. Legacy check-only inputs may omit it.
    # Compare membership, since execution order can differ from inventory order.
    if plan.get("schema") == PLAN_SCHEMA or "check_ids" in plan:
        inventory = plan.get("check_ids")
        if (not isinstance(inventory, list) or len(inventory) != len(seen)
                or not all(isinstance(cid, str) for cid in inventory) or set(inventory) != seen):
            raise QAError("check_ids must list each plan check exactly once", code="invalid_plan")
    return checks


def _plan_declared_captures(plan):
    caps = plan.get("declared_captures")
    if caps is None:
        caps = plan.get("captures")
    if caps is None:
        return []
    return caps


def _build_run_key(plan, plan_sha256):
    existing = plan.get("run_key")
    if isinstance(existing, str) and existing:
        return existing
    op_id = plan.get("operation_id") or ""
    stage = plan.get("stage") or ""
    return sha256_bytes(f"{plan_sha256}:{op_id}:{stage}".encode("utf-8"))


def _make_not_run_check(spec, started_at, ended_at, evidence_dir, reason):
    empty_out = _write_log_file(evidence_dir, "stdout", b"")
    empty_err = _write_log_file(evidence_dir, "stderr", b"")
    obs = {}
    effs = []
    if len(canon_no_lf([obs, effs])) > OBS_CAP:
        raise QAError("observation exceeds byte limit", code="byte_limit_exceeded")
    criterion_ids = spec.get("criterion_ids")
    if criterion_ids is None:
        cid = spec.get("criterion_id")
        criterion_ids = [cid] if isinstance(cid, str) and cid else []
    return {
        "id": spec.get("id") or spec.get("check_id"),
        "required": bool(spec.get("required", True)),
        "criterion_ids": list(criterion_ids),
        "check_spec_sha256": normalized_sha(spec),
        "started_at": started_at,
        "ended_at": ended_at,
        "exit_code": None,
        "timeout": False,
        "output_capped": False,
        "expected": spec.get("expected") if isinstance(spec.get("expected"), dict) else {},
        "observed": obs,
        "effects": effs,
        "reported_status": None,
        "status": "not_run",
        "reason": reason,
        "stdout": empty_out,
        "stderr": empty_err,
    }


def _normalize_runner_check(spec, raw_rc, started_at, ended_at, out_bundle, evidence_dir):
    check_id = spec.get("id") or spec.get("check_id")
    if not isinstance(raw_rc, dict):
        raise QAError(f"runner check result for {check_id} must be an object", code="invalid_runner_output")

    expected = raw_rc.get("expected")
    if not isinstance(expected, dict):
        expected = spec.get("expected") if isinstance(spec.get("expected"), dict) else {}

    observed = raw_rc.get("observed")
    if observed is None:
        observed = {}
    if not isinstance(observed, dict):
        raise QAError(f"check {check_id} observed must be an object", code="invalid_runner_output")

    effects = raw_rc.get("effects")
    if effects is None:
        effects = []
    has_unresolved_eff = _validate_effects(effects)

    if len(canon_no_lf([observed, effects])) > OBS_CAP:
        raise QAError(
            f"check {check_id} canonical [observed, effects] exceeds {OBS_CAP} bytes",
            code="byte_limit_exceeded",
        )

    status = raw_rc.get("status", "not_run")
    if status not in OUTCOMES:
        raise QAError(f"check {spec['id']} has invalid status {status!r}", code="invalid_runner_output")

    exit_code = raw_rc.get("exit_code")
    if exit_code is not None and not is_int(exit_code):
        raise QAError(f"check {spec['id']} exit_code must be int or None", code="invalid_runner_output")

    timeout = bool(raw_rc.get("timeout", False))
    output_capped = bool(raw_rc.get("output_capped", False))
    reported_status = raw_rc.get("reported_status")
    if reported_status is not None and reported_status not in OUTCOMES:
        raise QAError(f"check {spec['id']} has invalid reported_status", code="invalid_runner_output")

    reason = raw_rc.get("reason")
    if reason is not None and not isinstance(reason, str):
        raise QAError(f"check {spec['id']} reason must be str or None", code="invalid_runner_output")

    # Resolve stdout/stderr logs.
    if isinstance(raw_rc.get("stdout"), dict) and isinstance(raw_rc.get("stderr"), dict):
        stdout_entry = raw_rc["stdout"]
        stderr_entry = raw_rc["stderr"]
        for label, entry in (("stdout", stdout_entry), ("stderr", stderr_entry)):
            path = entry.get("path")
            if not safe_rel(path) or not path.startswith("evidence/"):
                raise QAError(f"invalid {label} path for check {spec['id']}", code="unsafe_path")
            resolved = check_path_no_symlink(out_bundle, path)
            actual_sha, actual_size = fp(resolved)
            if actual_sha != entry.get("sha256") or actual_size != entry.get("size"):
                raise QAError(f"{label} digest mismatch for check {spec['id']}", code="artifact_mismatch")
    else:
        stdout_bytes = raw_rc.get("stdout_bytes")
        stderr_bytes = raw_rc.get("stderr_bytes")
        if stdout_bytes is None:
            if exit_code is not None:
                proto = {
                    "version": 2,
                    "status": reported_status if reported_status is not None else status,
                    "observed": observed,
                    "effects": effects,
                }
                stdout_bytes = canon(proto)
            else:
                stdout_bytes = b""
        if stderr_bytes is None:
            stderr_bytes = b""
        if not isinstance(stdout_bytes, (bytes, bytearray)) or not isinstance(stderr_bytes, (bytes, bytearray)):
            raise QAError(f"check {spec['id']} stream bytes must be bytes", code="invalid_runner_output")
        stdout_bytes = bytes(stdout_bytes)
        stderr_bytes = bytes(stderr_bytes)
        if len(stdout_bytes) + len(stderr_bytes) > CAP:
            raise QAError(
                f"check {spec['id']} combined stdout+stderr exceeds {CAP} bytes",
                code="byte_limit_exceeded",
            )
        stdout_entry = _write_log_file(evidence_dir, "stdout", stdout_bytes)
        stderr_entry = _write_log_file(evidence_dir, "stderr", stderr_bytes)

    if stdout_entry["size"] + stderr_entry["size"] > CAP:
        raise QAError(
            f"check {spec['id']} combined stdout+stderr exceeds {CAP} bytes",
            code="byte_limit_exceeded",
        )

    criterion_ids = raw_rc.get("criterion_ids")
    if criterion_ids is None:
        criterion_ids = spec.get("criterion_ids")
    if criterion_ids is None:
        cid = spec.get("criterion_id")
        criterion_ids = [cid] if isinstance(cid, str) and cid else []

    normalized = {
        "id": spec.get("id") or spec.get("check_id"),
        "required": bool(raw_rc.get("required", spec.get("required", True))),
        "criterion_ids": list(criterion_ids),
        "check_spec_sha256": normalized_sha(spec),
        "started_at": raw_rc.get("started_at") or started_at,
        "ended_at": raw_rc.get("ended_at") or ended_at,
        "exit_code": exit_code,
        "timeout": timeout,
        "output_capped": output_capped,
        "expected": expected,
        "observed": observed,
        "effects": effects,
        "reported_status": reported_status,
        "status": status,
        "reason": reason,
        "stdout": stdout_entry,
        "stderr": stderr_entry,
    }
    return normalized, has_unresolved_eff


def _finalize_bundle(
    *,
    out_bundle,
    plan,
    plan_sha256,
    run_key,
    started_at,
    ended_at,
    checks,
    cleanup_status,
    unresolved_obligations,
    candidate_unchanged,
    observed_artifact,
    declared_captures,
    error,
    execution_phase,
):
    if cleanup_status not in CLEANUP_STATUSES:
        raise QAError(f"invalid cleanup_status: {cleanup_status!r}", code="invalid_cleanup_status")
    if unresolved_obligations and cleanup_status != "unresolved":
        cleanup_status = "unresolved"

    # Build receipt first.
    plan_sha_check, plan_size = fp(os.path.join(out_bundle, "plan.json"))
    if plan_sha_check != plan_sha256:
        raise QAError("plan.json mutated during run", code="integrity_failure")

    ev_entries = {}
    for check in checks:
        for stream in ("stdout", "stderr"):
            ent = check[stream]
            ev_entries[ent["path"]] = ent

    receipt_obj = {
        "schema": RECEIPT_SCHEMA,
        "kind": "qa_report",
        "producer": "qasensei",
        "run_key": run_key,
        "task_id": plan.get("task_id"),
        "suite": plan.get("suite"),
        "workflow_id": plan.get("workflow_id") or (plan.get("spec") or {}).get("workflow_id") or "default",
        "operation_id": plan.get("operation_id"),
        "scope": plan.get("scope"),
        "stage": plan.get("stage"),
        "obligation_id": plan.get("obligation_id"),
        "profile_id": plan.get("profile_id"),
        "plan_sha256": plan_sha256,
        "oracle_sha256": plan.get("oracle_sha256"),
        "subject_digest": plan.get("subject_digest"),
        "source": plan.get("source") if plan.get("source") is not None else plan.get("candidate"),
        "candidate": plan.get("candidate"),
        "candidate_unchanged": bool(candidate_unchanged),
        "artifact": observed_artifact,
        "declared_captures": declared_captures,
        "started_at": started_at,
        "ended_at": ended_at,
        "execution_phase": execution_phase,
        "cleanup_status": cleanup_status,
        "unresolved_obligations": list(unresolved_obligations),
        "checks": checks,
        "counts": counts_of(checks),
        "verdict": _derive_verdict(
            checks,
            candidate_unchanged=bool(candidate_unchanged),
            cleanup_status=cleanup_status,
        ),
        "error": error,
    }
    receipt_bytes = canon(receipt_obj)
    if len(receipt_bytes) > CAP:
        raise QAError(f"receipt exceeds {CAP} bytes", code="byte_limit_exceeded")
    receipt_path = os.path.join(out_bundle, "receipt.json")
    write_exclusive(receipt_path, receipt_bytes, mode=0o600)
    receipt_sha = sha256_bytes(receipt_bytes)

    artifacts = [
        {"path": "plan.json", "sha256": plan_sha256, "size": plan_size},
        {"path": "receipt.json", "sha256": receipt_sha, "size": len(receipt_bytes)},
    ]
    for path in sorted(ev_entries.keys()):
        artifacts.append(ev_entries[path])

    if len(artifacts) > MAX_INDEXED:
        raise QAError(
            f"manifest artifact count {len(artifacts)} exceeds limit ({MAX_INDEXED})",
            code="limit_exceeded",
        )

    manifest_obj = {
        "schema": MANIFEST_SCHEMA,
        "kind": "qa_bundle_manifest",
        "plan_sha256": plan_sha256,
        "receipt_sha256": receipt_sha,
        "artifacts": sorted(artifacts, key=lambda x: x["path"]),
    }
    manifest_bytes = canon(manifest_obj)
    if len(manifest_bytes) > CAP:
        raise QAError(f"manifest exceeds {CAP} bytes", code="byte_limit_exceeded")
    manifest_path = os.path.join(out_bundle, "manifest.json")
    write_exclusive(manifest_path, manifest_bytes, mode=0o600)
    manifest_sha = sha256_bytes(manifest_bytes)

    complete_marker = {
        "schema": MARKER_SCHEMA,
        "kind": "qa_run_marker",
        "state": "complete",
        "plan_sha256": plan_sha256,
        "receipt_sha256": receipt_sha,
        "manifest_sha256": manifest_sha,
        "run_key": run_key,
        "ended_at": ended_at,
    }
    write_exclusive(os.path.join(out_bundle, "COMPLETE"), canon(complete_marker), mode=0o600)

    try:
        os.unlink(os.path.join(out_bundle, "IN_PROGRESS"))
    except FileNotFoundError:
        pass

    return receipt_obj


def run_v2_plan(plan_path, plan_sha256, out_bundle, captures_dir=None, runner_override=None):
    """Execute a frozen v2 plan into a newly created, bounded, self-contained bundle."""
    if not isinstance(plan_sha256, str) or not S64.fullmatch(plan_sha256):
        raise QAError("plan_sha256 must be a 64-hex sha256", code="invalid_plan_sha256")

    plan_bytes = read_regular(plan_path, limit=PLAN_CAP)
    actual_plan_sha = sha256_bytes(plan_bytes)
    if actual_plan_sha != plan_sha256:
        raise QAError("plan digest mismatch", code="plan_sha256_mismatch")

    plan = loads_strict(plan_bytes)
    if not isinstance(plan, dict):
        raise QAError("plan must be a JSON object", code="invalid_plan")

    check_specs = _normalize_plan_checks(plan)

    candidate = plan.get("candidate")
    if isinstance(candidate, dict) and isinstance(candidate.get("repository"), str):
        if _is_inside(out_bundle, candidate["repository"]):
            raise QAError(
                "bundle output directory must be outside candidate repository",
                code="bundle_inside_checkout",
            )

    ensure_dir_0700(out_bundle)
    evidence_dir = os.path.join(out_bundle, "evidence")
    os.mkdir(evidence_dir, 0o700)

    started_at = now_iso()
    run_key = _build_run_key(plan, actual_plan_sha)
    write_exclusive(os.path.join(out_bundle, "plan.json"), plan_bytes, mode=0o600)

    running_marker = {
        "schema": MARKER_SCHEMA,
        "kind": "qa_run_marker",
        "state": "running",
        "started_at": started_at,
        "plan_sha256": actual_plan_sha,
        "run_key": run_key,
    }
    write_exclusive(os.path.join(out_bundle, "IN_PROGRESS"), canon(running_marker), mode=0o600)

    # Pre-dispatch verification.
    pre_dispatch_reason = None
    runner = runner_override
    if plan.get("pre_dispatch_error"):
        pre_dispatch_reason = str(plan["pre_dispatch_error"])
    elif runner is None:
        profile_id = plan.get("profile_id")
        if not isinstance(profile_id, str) or not profile_id:
            pre_dispatch_reason = "missing_profile_id"
        else:
            try:
                from .profiles import get_profile_runner

                runner = get_profile_runner(profile_id)
            except Exception as exc:
                pre_dispatch_reason = f"profile_unavailable:{profile_id}:{exc}"

    declared_captures = _plan_declared_captures(plan)
    observed_artifact = plan.get("artifact") if isinstance(plan.get("artifact"), dict) else None

    if pre_dispatch_reason is not None:
        ended_at = now_iso()
        checks = [
            _make_not_run_check(spec, started_at, ended_at, evidence_dir, pre_dispatch_reason)
            for spec in check_specs
        ]
        receipt_obj = _finalize_bundle(
            out_bundle=out_bundle,
            plan=plan,
            plan_sha256=actual_plan_sha,
            run_key=run_key,
            started_at=started_at,
            ended_at=ended_at,
            checks=checks,
            cleanup_status="clean",
            unresolved_obligations=[],
            candidate_unchanged=True,
            observed_artifact=observed_artifact,
            declared_captures=declared_captures,
            error=pre_dispatch_reason,
            execution_phase="pre_dispatch_refused",
        )
        record_runtime_event(
            "refusal",
            boundary="qasensei_v2.evidence.run_v2_plan",
            operation_id=plan.get("operation_id"),
            subject_sha256=plan.get("subject_digest"),
            details={
                "reason": pre_dispatch_reason,
                "plan_sha256": actual_plan_sha,
                "oracle_sha256": plan.get("oracle_sha256"),
                "missing_obligations": [spec["id"] for spec in check_specs if spec.get("required", True)],
            },
        )
        record_runtime_event(
            "external_write",
            boundary="qasensei_v2.evidence.run_v2_plan",
            operation_id=plan.get("operation_id"),
            subject_sha256=plan.get("subject_digest"),
            target_path=out_bundle,
            details={"kind": "bundle_pre_dispatch_refused"},
        )
        return receipt_obj, 3

    # Dispatch runner.
    try:
        raw_result = runner(plan, out_bundle, captures_dir)
    except QAError as exc:
        if exc.code == "pre_dispatch_refusal":
            ended_at = now_iso()
            checks = [
                _make_not_run_check(spec, started_at, ended_at, evidence_dir, str(exc))
                for spec in check_specs
            ]
            receipt_obj = _finalize_bundle(
                out_bundle=out_bundle,
                plan=plan,
                plan_sha256=actual_plan_sha,
                run_key=run_key,
                started_at=started_at,
                ended_at=ended_at,
                checks=checks,
                cleanup_status="clean",
                unresolved_obligations=[],
                candidate_unchanged=True,
                observed_artifact=observed_artifact,
                declared_captures=declared_captures,
                error=str(exc),
                execution_phase="pre_dispatch_refused",
            )
            record_runtime_event(
                "refusal",
                boundary="qasensei_v2.evidence.run_v2_plan",
                operation_id=plan.get("operation_id"),
                subject_sha256=plan.get("subject_digest"),
                details={
                    "reason": str(exc),
                    "plan_sha256": actual_plan_sha,
                    "oracle_sha256": plan.get("oracle_sha256"),
                    "missing_obligations": [spec["id"] for spec in check_specs if spec.get("required", True)],
                },
            )
            record_runtime_event(
                "external_write",
                boundary="qasensei_v2.evidence.run_v2_plan",
                operation_id=plan.get("operation_id"),
                subject_sha256=plan.get("subject_digest"),
                target_path=out_bundle,
                details={"kind": "bundle_pre_dispatch_refused"},
            )
            return receipt_obj, 3
        raise

    if not isinstance(raw_result, dict):
        raise QAError("runner result must be an object", code="invalid_runner_output")

    raw_checks = raw_result.get("checks")
    if not isinstance(raw_checks, list) or len(raw_checks) != len(check_specs):
        raise QAError("runner check result count mismatch", code="invalid_runner_output")

    ended_at = raw_result.get("ended_at") or now_iso()
    checks = []
    any_unresolved_effect = False
    for spec, raw_rc in zip(check_specs, raw_checks):
        normalized, has_unres = _normalize_runner_check(
            spec, raw_rc, started_at, ended_at, out_bundle, evidence_dir
        )
        if has_unres:
            any_unresolved_effect = True
        checks.append(normalized)

    unresolved_obligations = list(raw_result.get("unresolved_obligations") or [])
    cleanup_status = raw_result.get("cleanup_status", "clean")
    if cleanup_status not in CLEANUP_STATUSES:
        raise QAError(f"invalid cleanup_status from runner: {cleanup_status!r}", code="invalid_cleanup_status")
    if any_unresolved_effect or unresolved_obligations:
        cleanup_status = "unresolved"
        if not unresolved_obligations and any_unresolved_effect:
            unresolved_obligations.append(
                {
                    "kind": "unresolved_check_effects",
                    "count": 1,
                    "status": "unresolved",
                    "recovery_ref": f"bundle:{run_key}",
                }
            )

    runner_artifact = raw_result.get("observed_artifact")
    if runner_artifact is None:
        runner_artifact = raw_result.get("artifact")
    if isinstance(runner_artifact, dict):
        observed_artifact = runner_artifact
    runner_captures = raw_result.get("captures")
    if runner_captures is None:
        runner_captures = raw_result.get("declared_captures")
    if runner_captures is not None:
        declared_captures = runner_captures

    raw_unchanged = raw_result.get("candidate_unchanged", True)
    candidate_unchanged = True if raw_unchanged is None else bool(raw_unchanged)
    receipt_obj = _finalize_bundle(
        out_bundle=out_bundle,
        plan=plan,
        plan_sha256=actual_plan_sha,
        run_key=run_key,
        started_at=started_at,
        ended_at=ended_at,
        checks=checks,
        cleanup_status=cleanup_status,
        unresolved_obligations=unresolved_obligations,
        candidate_unchanged=candidate_unchanged,
        observed_artifact=observed_artifact,
        declared_captures=declared_captures,
        error=raw_result.get("error"),
        execution_phase="completed",
    )
    skipped_obs = [c["id"] for c in checks if c.get("status") == "skipped"]
    missing_obs = [c["id"] for c in checks if c.get("status") in ("blocked", "not_run", "flaky")]
    observed_obs = [c["id"] for c in checks if c.get("status") in ("passed", "failed")]
    record_runtime_event(
        "test_entry",
        boundary="qasensei_v2.evidence.run_v2_plan",
        operation_id=plan.get("operation_id"),
        subject_sha256=plan.get("subject_digest"),
        stage=plan.get("stage"),
        details={
            "phase": "native_plan_execution",
            "verdict": receipt_obj.get("verdict"),
            "check_count": len(checks),
            "observed_obligations": observed_obs,
            "skipped_obligations": skipped_obs,
            "missing_obligations": missing_obs,
            "plan_sha256": actual_plan_sha,
            "oracle_sha256": plan.get("oracle_sha256"),
        },
    )
    record_runtime_event(
        "external_write",
        boundary="qasensei_v2.evidence.run_v2_plan",
        operation_id=plan.get("operation_id"),
        subject_sha256=plan.get("subject_digest"),
        target_path=out_bundle,
        details={"kind": "bundle_completed", "plan_sha256": actual_plan_sha},
    )
    return receipt_obj, 0


def _validate_declared_captures(declared_captures):
    notices = []
    if declared_captures is None:
        return [], notices
    if not isinstance(declared_captures, list):
        return None, ["invalid_declared_captures"]
    if len(declared_captures) > MAX_CAPTURES:
        return None, ["capture_count_limit_exceeded"]

    seen_ids = set()
    seen_paths = set()
    total_declared = 0
    valid = []
    for idx, entry in enumerate(declared_captures):
        if not isinstance(entry, dict):
            notices.append(f"invalid_capture_declaration:{idx}")
            continue
        cid = entry.get("capture_id") or entry.get("id")
        rel = entry.get("path") or entry.get("rel_path")
        sha = entry.get("sha256")
        size = entry.get("size")
        optional = entry.get("optional", False)

        if not isinstance(cid, str) or not cid or cid in seen_ids:
            notices.append(f"invalid_capture_id:{idx}")
            continue
        if not safe_rel(rel) or rel in seen_paths:
            notices.append(f"unsafe_capture_path:{cid}")
            continue
        if not isinstance(sha, str) or not S64.fullmatch(sha):
            notices.append(f"invalid_capture_sha256:{cid}")
            continue
        if not is_int(size) or size < 0 or size > MAX_CAPTURE_BYTES:
            notices.append(f"invalid_capture_size:{cid}")
            continue
        if not isinstance(optional, bool):
            notices.append(f"invalid_capture_optional:{cid}")
            continue
        total_declared += size
        if total_declared > MAX_CAPTURE_TOTAL_BYTES:
            notices.append("capture_total_size_limit_exceeded")
            continue
        seen_ids.add(cid)
        seen_paths.add(rel)
        valid.append(
            {
                "capture_id": cid,
                "path": rel,
                "sha256": sha,
                "size": size,
                "optional": optional,
            }
        )
    if notices:
        return None, notices
    return valid, []


def _scan_capture_tree(root, rel_prefix=""):
    """Collect all relative regular-file paths and detect symlinks/special files."""
    files = set()
    bad_entries = []
    with os.scandir(root) as entries:
        for entry in sorted(entries, key=lambda e: e.name):
            rel = f"{rel_prefix}{entry.name}" if not rel_prefix else f"{rel_prefix}/{entry.name}"
            if entry.is_symlink():
                bad_entries.append(f"symlink_in_captures:{rel}")
                continue
            if entry.is_dir(follow_symlinks=False):
                sub_files, sub_bad = _scan_capture_tree(entry.path, rel)
                files.update(sub_files)
                bad_entries.extend(sub_bad)
            elif entry.is_file(follow_symlinks=False):
                files.add(rel)
            else:
                bad_entries.append(f"non_regular_in_captures:{rel}")
    return files, bad_entries


def inspect_captures(captures_dir, declared_captures):
    """Validate and inspect declared captures. Precedence: tampered > absent > complete."""
    valid_declared, decl_errors = _validate_declared_captures(declared_captures)
    if decl_errors:
        return "tampered", decl_errors

    if captures_dir is None:
        if valid_declared:
            return "absent", ["captures_dir_not_supplied"]
        return "complete", []

    # Supplied captures_dir must be a real directory (not a symlink).
    try:
        st = os.lstat(captures_dir)
    except OSError:
        return "tampered", ["captures_dir_missing_or_unreadable"]
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
        return "tampered", ["captures_dir_not_real_directory"]

    has_tampered = False
    has_absent = False
    notices = []

    present_files, bad_entries = _scan_capture_tree(captures_dir)
    if bad_entries:
        has_tampered = True
        notices.extend(bad_entries)

    declared_paths = {d["path"] for d in valid_declared}
    for rel in sorted(present_files - declared_paths):
        has_tampered = True
        notices.append(f"unexpected_capture_file:{rel}")

    total_actual = 0
    for item in valid_declared:
        cid = item["capture_id"]
        rel = item["path"]
        if rel not in present_files:
            # Check if a symlink or bad entry existed at that exact path already recorded.
            if any(n == f"symlink_in_captures:{rel}" or n == f"non_regular_in_captures:{rel}" for n in bad_entries):
                has_tampered = True
                continue
            if item["optional"]:
                has_absent = True
                notices.append(f"missing_optional_capture:{cid}")
            else:
                has_tampered = True
                notices.append(f"missing_required_capture:{cid}")
            continue

        try:
            resolved = check_path_no_symlink(captures_dir, rel)
            actual_sha, actual_size = fp(resolved)
        except QAError as exc:
            has_tampered = True
            notices.append(f"unsafe_capture_file:{cid}:{exc.code}")
            continue

        total_actual += actual_size
        if actual_size > MAX_CAPTURE_BYTES or total_actual > MAX_CAPTURE_TOTAL_BYTES:
            has_tampered = True
            notices.append(f"oversized_capture:{cid}")
        if actual_size != item["size"]:
            has_tampered = True
            notices.append(f"capture_size_mismatch:{cid}")
        if actual_sha != item["sha256"]:
            has_tampered = True
            notices.append(f"capture_sha256_mismatch:{cid}")

    if has_tampered:
        return "tampered", notices
    if has_absent:
        return "absent", notices
    return "complete", notices


def _check_bundle_root(bundle_dir):
    try:
        st = os.lstat(bundle_dir)
    except OSError as exc:
        raise QAError(f"bundle directory unavailable: {exc}", code="invalid_bundle") from exc
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
        raise QAError("bundle root must be a real directory (not a symlink)", code="invalid_bundle")

    seen = set()
    with os.scandir(bundle_dir) as entries:
        for entry in entries:
            if entry.name == "evidence":
                if not entry.is_dir(follow_symlinks=False):
                    raise QAError("evidence must be a real directory", code="invalid_bundle")
            elif entry.name in _ALLOWED_BUNDLE_FILES:
                if not entry.is_file(follow_symlinks=False):
                    raise QAError(f"{entry.name} must be a regular file", code="invalid_bundle")
            else:
                raise QAError(f"unexpected entry in bundle root: {entry.name}", code="invalid_bundle")
            seen.add(entry.name)

    required = {"COMPLETE", "plan.json", "receipt.json", "manifest.json", "evidence"}
    missing = required - seen
    if missing:
        raise QAError(f"unfinished or incomplete bundle (missing: {sorted(missing)})", code="unfinished_bundle")


def verify_v2_bundle(bundle_dir):
    """Verify a v2 bundle offline without mutating it."""
    verified, _ = _verify_v2_bundle(bundle_dir)
    return verified


def _verify_v2_bundle(bundle_dir):
    """Return the verified bundle and the original bytes used for export references."""
    _check_bundle_root(bundle_dir)

    complete_bytes = read_regular(os.path.join(bundle_dir, "COMPLETE"), limit=CAP)
    complete_obj = loads_strict(complete_bytes)
    if (
        not isinstance(complete_obj, dict)
        or complete_obj.get("schema") != MARKER_SCHEMA
        or complete_obj.get("state") != "complete"
    ):
        raise QAError("invalid COMPLETE marker", code="invalid_bundle")

    plan_bytes = read_regular(os.path.join(bundle_dir, "plan.json"), limit=PLAN_CAP)
    plan_sha = sha256_bytes(plan_bytes)
    plan = loads_strict(plan_bytes)
    if not isinstance(plan, dict):
        raise QAError("invalid plan.json", code="invalid_bundle")
    plan_checks = _normalize_plan_checks(plan)

    receipt_bytes = read_regular(os.path.join(bundle_dir, "receipt.json"), limit=CAP)
    receipt_sha = sha256_bytes(receipt_bytes)
    receipt = loads_strict(receipt_bytes)
    if not isinstance(receipt, dict) or receipt.get("schema") != RECEIPT_SCHEMA:
        raise QAError("invalid receipt.json", code="invalid_bundle")

    manifest_bytes = read_regular(os.path.join(bundle_dir, "manifest.json"), limit=CAP)
    manifest_sha = sha256_bytes(manifest_bytes)
    manifest = loads_strict(manifest_bytes)
    if not isinstance(manifest, dict) or manifest.get("schema") != MANIFEST_SCHEMA:
        raise QAError("invalid manifest.json", code="invalid_bundle")

    if complete_obj.get("plan_sha256") != plan_sha:
        raise QAError("COMPLETE marker plan_sha256 mismatch", code="invalid_bundle")
    if complete_obj.get("receipt_sha256") is not None and complete_obj["receipt_sha256"] != receipt_sha:
        raise QAError("COMPLETE marker receipt_sha256 mismatch", code="invalid_bundle")
    if complete_obj.get("manifest_sha256") is not None and complete_obj["manifest_sha256"] != manifest_sha:
        raise QAError("COMPLETE marker manifest_sha256 mismatch", code="invalid_bundle")
    if complete_obj.get("run_key") is not None and complete_obj["run_key"] != receipt.get("run_key"):
        raise QAError("COMPLETE marker run_key mismatch", code="invalid_bundle")

    # Optional IN_PROGRESS marker left by crash before unlink must match.
    progress_path = os.path.join(bundle_dir, "IN_PROGRESS")
    try:
        progress_bytes = read_regular(progress_path, limit=CAP)
    except FileNotFoundError:
        pass
    else:
        running = loads_strict(progress_bytes)
        if (
            not isinstance(running, dict)
            or running.get("schema") != MARKER_SCHEMA
            or running.get("state") != "running"
            or running.get("plan_sha256") != plan_sha
            or running.get("started_at") != receipt.get("started_at")
            or (
                running.get("run_key") is not None
                and running["run_key"] != receipt.get("run_key")
            )
        ):
            raise QAError("conflicting IN_PROGRESS marker", code="conflicting_markers")

    if manifest.get("plan_sha256") != plan_sha or manifest.get("receipt_sha256") != receipt_sha:
        raise QAError("manifest plan/receipt digest mismatch", code="invalid_bundle")

    artifacts_list = manifest.get("artifacts")
    if not isinstance(artifacts_list, list) or len(artifacts_list) < 2 or len(artifacts_list) > MAX_INDEXED:
        raise QAError("manifest artifacts count out of bounds", code="invalid_bundle")

    arts = {}
    for entry in artifacts_list:
        if not isinstance(entry, dict):
            raise QAError("manifest entry must be an object", code="invalid_bundle")
        path = entry.get("path")
        sha = entry.get("sha256")
        size = entry.get("size")
        if not safe_rel(path) or path in arts:
            raise QAError(f"invalid or duplicate manifest path: {path!r}", code="invalid_bundle")
        if not isinstance(sha, str) or not S64.fullmatch(sha) or not is_int(size) or size < 0 or size > CAP:
            raise QAError(f"invalid manifest entry metadata for {path}", code="invalid_bundle")
        resolved = check_path_no_symlink(bundle_dir, path)
        actual_sha, actual_size = fp(resolved)
        if actual_sha != sha or actual_size != size:
            raise QAError(f"artifact digest mismatch: {path}", code="artifact_mismatch")
        arts[path] = entry

    if "plan.json" not in arts or "receipt.json" not in arts:
        raise QAError("manifest missing plan.json or receipt.json", code="invalid_bundle")
    if receipt.get("plan_sha256") != plan_sha:
        raise QAError("receipt plan_sha256 mismatch", code="invalid_bundle")

    checks = receipt.get("checks")
    if not isinstance(checks, list) or len(checks) != len(plan_checks) or len(checks) > MAX_CHECKS:
        raise QAError("receipt check count mismatch", code="invalid_bundle")

    expected_ev_names = set()
    any_unresolved_eff = False
    for rc, sc in zip(checks, plan_checks):
        if not isinstance(rc, dict) or rc.get("id") != sc.get("id"):
            raise QAError("check receipt id mismatch", code="invalid_bundle")
        if rc.get("status") not in OUTCOMES:
            raise QAError(f"invalid check status: {rc.get('status')!r}", code="invalid_bundle")
        stdout_ent = rc.get("stdout")
        stderr_ent = rc.get("stderr")
        if not isinstance(stdout_ent, dict) or not isinstance(stderr_ent, dict):
            raise QAError("missing check stream entries", code="invalid_bundle")
        for stream, ent in (("stdout", stdout_ent), ("stderr", stderr_ent)):
            epath = ent.get("path")
            if not safe_rel(epath) or not epath.startswith("evidence/") or arts.get(epath) != ent:
                raise QAError(f"check {stream} manifest mismatch", code="invalid_bundle")
            expected_ev_names.add(os.path.basename(epath))
        if stdout_ent["size"] + stderr_ent["size"] > CAP:
            raise QAError("check combined output exceeds byte limit", code="byte_limit_exceeded")

        observed = rc.get("observed")
        effects = rc.get("effects")
        if not isinstance(observed, dict):
            raise QAError("check observed must be an object", code="invalid_bundle")
        if _validate_effects(effects):
            any_unresolved_eff = True
        if len(canon_no_lf([observed, effects])) > OBS_CAP:
            raise QAError("check canonical [observed, effects] exceeds byte limit", code="byte_limit_exceeded")

        if rc.get("exit_code") is None and rc["status"] not in ("not_run", "blocked"):
            raise QAError("unexecuted check has invalid outcome", code="invalid_bundle")
        if (rc.get("timeout") or rc.get("output_capped")) and rc["status"] != "blocked":
            raise QAError("timed-out or capped check must be blocked", code="invalid_bundle")
        if rc.get("exit_code") is not None and not rc.get("timeout") and not rc.get("output_capped") and rc.get("reason") != "stdout_redacted":
            stdout_bytes = read_regular(os.path.join(bundle_dir, stdout_ent["path"]), limit=CAP)
            proto = _parse_proto_obs(stdout_bytes)
            if proto is not None:
                if canon_no_lf(proto["observed"]) != canon_no_lf(observed) or canon_no_lf(proto["effects"]) != canon_no_lf(effects):
                    raise QAError("check observation disagrees with retained stdout", code="invalid_bundle")
                if rc["exit_code"] != 0:
                    derived_status = "failed"
                elif proto["status"] == "passed":
                    expected_obj = rc.get("expected") if isinstance(rc.get("expected"), dict) else {}
                    derived_status = (
                        "passed"
                        if canon_no_lf(proto["observed"]) == canon_no_lf(expected_obj)
                        else "failed"
                    )
                else:
                    derived_status = proto["status"]
                if rc["status"] != derived_status:
                    raise QAError(
                        f"check {rc['id']} status mismatch: got {rc['status']!r}, derived {derived_status!r}",
                        code="invalid_bundle",
                    )

    # Verify evidence/ has no unexpected files, symlinks, or subdirectories.
    with os.scandir(os.path.join(bundle_dir, "evidence")) as entries:
        for entry in entries:
            if not entry.is_file(follow_symlinks=False) or entry.name not in expected_ev_names:
                raise QAError(f"unexpected entry in evidence/: {entry.name}", code="invalid_bundle")

    if set(arts.keys()) != {"plan.json", "receipt.json"} | {f"evidence/{n}" for n in expected_ev_names}:
        raise QAError("manifest artifact set mismatch", code="invalid_bundle")

    if receipt.get("counts") != counts_of(checks):
        raise QAError("receipt counts mismatch", code="invalid_bundle")

    cleanup_status = receipt.get("cleanup_status")
    unresolved_obligations = receipt.get("unresolved_obligations") or []
    if cleanup_status not in CLEANUP_STATUSES:
        raise QAError("invalid receipt cleanup_status", code="invalid_bundle")
    if (any_unresolved_eff or unresolved_obligations) and cleanup_status != "unresolved":
        raise QAError("cleanup_status must be unresolved when obligations/effects are unresolved", code="invalid_bundle")

    recomputed_verdict = _derive_verdict(
        checks,
        candidate_unchanged=bool(receipt.get("candidate_unchanged", True)),
        cleanup_status=cleanup_status,
    )
    if receipt.get("verdict") != recomputed_verdict:
        raise QAError(
            f"receipt verdict mismatch: got {receipt.get('verdict')!r}, expected {recomputed_verdict!r}",
            code="invalid_bundle",
        )

    return (receipt, plan, manifest, plan_sha), {
        "manifest.json": manifest_bytes,
        "receipt.json": receipt_bytes,
        "COMPLETE": complete_bytes,
    }


def _aggregate_criteria(plan, checks):
    default_scope = plan.get("scope") or "story"
    plan_criteria = plan.get("criteria") if isinstance(plan.get("criteria"), list) else []

    crit_meta = {}
    for item in plan_criteria:
        if not isinstance(item, dict):
            continue
        cid = item.get("id")
        if not isinstance(cid, str) or not cid:
            continue
        plan_status = item.get("plan_status") or item.get("criterion_plan_status") or "mapped"
        if plan_status not in CRITERION_PLAN_STATUSES:
            plan_status = "unmapped"
        crit_meta[cid] = {
            "criterion_id": cid,
            "scope": item.get("scope") or default_scope,
            "criterion_plan_status": plan_status,
            "deferral_decision": item.get("deferral_decision"),
        }

    checks_by_crit = {}
    for chk in checks:
        cids = chk.get("criterion_ids") or []
        for cid in cids:
            checks_by_crit.setdefault(cid, []).append(chk)
            if cid not in crit_meta:
                crit_meta[cid] = {
                    "criterion_id": cid,
                    "scope": default_scope,
                    "criterion_plan_status": "mapped",
                    "deferral_decision": None,
                }

    criteria_out = []
    counts = {"passed": 0, "failed": 0, "not_verified": 0, "deferred": 0}
    for cid in sorted(crit_meta.keys()):
        meta = crit_meta[cid]
        linked = sorted(checks_by_crit.get(cid, []), key=lambda c: c["id"])
        check_ids = [c["id"] for c in linked]

        if meta["criterion_plan_status"] == "deferred":
            entry = {
                "criterion_id": cid,
                "scope": meta["scope"],
                "criterion_plan_status": "deferred",
                "result": "not_verified",
                "deferral_decision": meta["deferral_decision"],
                "check_ids": check_ids,
            }
            counts["deferred"] += 1
        else:
            req_checks = [c for c in linked if c.get("required", True)]
            if not linked:
                result = "not_verified"
            elif any(c["status"] == "failed" for c in req_checks):
                result = "failed"
            elif any(c["status"] != "passed" for c in req_checks):
                result = "not_verified"
            elif not req_checks and any(c["status"] != "passed" for c in linked):
                result = "not_verified"
            else:
                result = "passed"
            entry = {
                "criterion_id": cid,
                "scope": meta["scope"],
                "criterion_plan_status": meta["criterion_plan_status"],
                "result": result,
                "deferral_decision": None,
                "check_ids": check_ids,
            }
            counts[result] += 1
        criteria_out.append(entry)

    criteria_out.sort(key=lambda x: (x["scope"], x["criterion_id"]))
    return criteria_out, counts


def _compute_missing_proof_and_next_action(
    *, verdict, cleanup_status, unresolved_obligations, capture_status, capture_notices, prov, criteria
):
    missing = []
    if capture_status == "absent":
        missing.extend(capture_notices or ["captures_absent"])
    elif capture_status == "tampered":
        missing.extend(capture_notices or ["captures_tampered"])
    if prov["lineage_status"] == "unverified":
        missing.append(f"lineage:{prov['lineage_reason']}")
    for crit in criteria:
        if crit["criterion_plan_status"] != "deferred" and crit["result"] == "not_verified":
            missing.append(f"criterion_not_verified:{crit['criterion_id']}")
    if cleanup_status == "unresolved":
        missing.append("cleanup_unresolved")
        for obl in unresolved_obligations:
            missing.append(f"obligation:{obl}")

    if capture_status == "tampered":
        next_action = "Re-collect untampered captures before proceeding."
    elif cleanup_status == "unresolved":
        next_action = "Reconcile unresolved cleanup obligations."
    elif prov["lineage_status"] == "mismatch":
        next_action = "Resolve provenance conflict between artifact and build receipt."
    elif verdict == "failed":
        next_action = "Fix failing required behavioral checks and re-run QA."
    elif prov["lineage_status"] == "unverified":
        next_action = f"Provide verified build receipt ({prov['lineage_reason']})."
    elif verdict == "incomplete":
        next_action = "Complete missing or blocked QA checks."
    else:
        next_action = "None"
    return missing, next_action


def build_report_v2(
    bundle_dir,
    *,
    captures_dir=None,
    build_receipt=None,
    trusted_policy=None,
    expected_subject=None,
    expected_stage=None,
    expected_operation=None,
    verification_obj=None,
):
    """Build deterministic sensei.qa.report/2.0 from a verified v2 bundle."""
    return _build_report_v2(
        verify_v2_bundle(bundle_dir),
        captures_dir=captures_dir,
        build_receipt=build_receipt,
        trusted_policy=trusted_policy,
        expected_subject=expected_subject,
        expected_stage=expected_stage,
        expected_operation=expected_operation,
        verification_obj=verification_obj,
    )


def _build_report_v2(
    verified_bundle,
    *,
    captures_dir=None,
    build_receipt=None,
    trusted_policy=None,
    expected_subject=None,
    expected_stage=None,
    expected_operation=None,
    verification_obj=None,
):
    receipt, plan, _, plan_sha = verified_bundle
    declared_captures = receipt.get("declared_captures")
    if declared_captures is None:
        declared_captures = _plan_declared_captures(plan)
    capture_status, capture_notices = inspect_captures(captures_dir, declared_captures)

    observed_artifact = receipt.get("artifact")
    if not isinstance(observed_artifact, dict):
        observed_artifact = {
            "kind": None,
            "os_arch": None,
            "algorithm": "sha256",
            "digest_scope": None,
            "observed_artifact_sha256": None,
            "reason": "no_observed_artifact_recorded",
        }

    eff_stage = expected_stage if expected_stage is not None else receipt.get("stage")
    eff_op = expected_operation if expected_operation is not None else receipt.get("operation_id")

    if isinstance(verification_obj, dict):
        prov = {
            "artifact_match": verification_obj.get("artifact_match"),
            "lineage_status": verification_obj.get("lineage_status", "unverified"),
            "lineage_verified": verification_obj.get("lineage_status") == "verified",
            "lineage_reason": verification_obj.get("lineage_reason", "unverified"),
            "build_ref": verification_obj.get("build_ref"),
            "conflicts": list(verification_obj.get("conflicts") or []),
        }
    else:
        prov = provenance.evaluate_provenance(
            observed_artifact,
            build_receipt,
            trusted_policy,
            expected_subject=expected_subject,
            expected_stage=eff_stage,
            expected_operation=eff_op,
        )

    source = receipt.get("source")
    source_qualified = (
        prov["lineage_status"] == "verified"
        and prov["artifact_match"] is True
        and source is not None
    )

    criteria, criterion_counts = _aggregate_criteria(plan, receipt["checks"])
    unresolved_obligations = list(receipt.get("unresolved_obligations") or [])
    cleanup_status = receipt["cleanup_status"]

    missing_proof, next_action = _compute_missing_proof_and_next_action(
        verdict=receipt["verdict"],
        cleanup_status=cleanup_status,
        unresolved_obligations=unresolved_obligations,
        capture_status=capture_status,
        capture_notices=capture_notices,
        prov=prov,
        criteria=criteria,
    )

    report = {
        "schema": REPORT_SCHEMA,
        "kind": "qa_report",
        "producer": "qasensei",
        "execution_status": "completed",
        "evidence_integrity": "passed",
        "run_key": receipt.get("run_key"),
        "task_id": receipt.get("task_id"),
        "suite": receipt.get("suite"),
        "workflow_id": receipt.get("workflow_id"),
        "operation_id": eff_op,
        "scope": receipt.get("scope") or plan.get("scope") or "story",
        "stage": eff_stage,
        "obligation_id": receipt.get("obligation_id"),
        "profile_id": receipt.get("profile_id"),
        "plan_sha256": plan_sha,
        "oracle_sha256": receipt.get("oracle_sha256"),
        "subject_digest": receipt.get("subject_digest"),
        "source": source,
        "artifact": observed_artifact,
        "provenance": prov,
        "artifact_match": prov["artifact_match"],
        "lineage_status": prov["lineage_status"],
        "lineage_verified": prov["lineage_verified"],
        "lineage_reason": prov["lineage_reason"],
        "build_ref": prov["build_ref"],
        "conflicts": list(prov["conflicts"]),
        "source_qualified": source_qualified,
        "cleanup_status": cleanup_status,
        "unresolved_obligations": unresolved_obligations,
        "optional_captures_status": capture_status,
        "capture_notices": capture_notices,
        "counts": receipt["counts"],
        "criterion_counts": criterion_counts,
        "criteria": criteria,
        "checks": [
            {
                "id": c["id"],
                "required": c["required"],
                "status": c["status"],
                "criterion_ids": c.get("criterion_ids", []),
                "reason": c.get("reason"),
            }
            for c in sorted(receipt["checks"], key=lambda x: x["id"])
        ],
        "verdict": receipt["verdict"],
        "missing_proof": missing_proof,
        "next_unresolved_action": next_action,
        "error": receipt.get("error"),
    }
    if isinstance(plan.get("formal_obligations"), list) and plan["formal_obligations"]:
        report["formal_obligations"] = deepcopy(plan["formal_obligations"])
    return report


def _esc(value):
    if value is None:
        return "none"
    escaped = html.escape(str(value), quote=True).replace("\n", " ").replace("|", "\\|")
    return escaped.replace("![", "\\![").replace("](", "]\\(")


def render_markdown_v2(report, out_path=None, *, bundle_dir=None):
    """Render deterministic, HTML-escaped Markdown summary with no active HTML or external loads."""
    if not isinstance(report, dict):
        raise QAError("report must be an object", code="invalid_input")

    scope = report.get("scope") or "story"
    artifact = report.get("artifact") if isinstance(report.get("artifact"), dict) else {}
    lines = [
        "# QA-Sensei v2 Report",
        "",
        "## Header Metadata",
        "",
        "| Field | Value |",
        "| --- | --- |",
        f"| Schema | {_esc(report.get('schema'))} |",
        f"| Task ID | {_esc(report.get('task_id'))} |",
        f"| Suite | {_esc(report.get('suite'))} |",
        f"| Operation ID | {_esc(report.get('operation_id'))} |",
        f"| Scope | {_esc(scope)} |",
        f"| Stage | {_esc(report.get('stage'))} |",
        f"| Plan SHA-256 | {_esc(report.get('plan_sha256'))} |",
        f"| Verdict | {_esc(report.get('verdict'))} |",
        f"| Evidence Integrity | {_esc(report.get('evidence_integrity'))} |",
        f"| Cleanup Status | {_esc(report.get('cleanup_status'))} |",
        f"| Optional Captures Status | {_esc(report.get('optional_captures_status'))} |",
        "",
        "## Artifact & Provenance",
        "",
        "| Field | Value |",
        "| --- | --- |",
        f"| Kind | {_esc(artifact.get('kind'))} |",
        f"| OS/Arch | {_esc(artifact.get('os_arch'))} |",
        f"| Observed SHA-256 | {_esc(artifact.get('observed_artifact_sha256'))} |",
        f"| Artifact Match | {_esc(report.get('artifact_match'))} |",
        f"| Lineage Status | {_esc(report.get('lineage_status'))} |",
        f"| Lineage Verified | {_esc(report.get('lineage_verified'))} |",
        f"| Lineage Reason | {_esc(report.get('lineage_reason'))} |",
        f"| Build Ref | {_esc(report.get('build_ref'))} |",
        f"| Source Qualified | {_esc(report.get('source_qualified'))} |",
        "",
        "## Criteria",
        "",
        "| Scope | Criterion ID | Check ID | Plan Status | Result |",
        "| --- | --- | --- | --- | --- |",
    ]

    rows = []
    checks_by_id = {c["id"]: c for c in report.get("checks", []) if isinstance(c, dict)}
    for crit in report.get("criteria", []):
        c_scope = crit.get("scope") or scope
        cid = crit.get("criterion_id") or ""
        check_ids = crit.get("check_ids") or [""]
        for ch_id in check_ids:
            rows.append(
                (
                    str(c_scope),
                    str(cid),
                    str(ch_id),
                    str(crit.get("criterion_plan_status") or ""),
                    str(crit.get("result") or ""),
                )
            )
    if not rows:
        for ch_id in sorted(checks_by_id.keys()):
            chk = checks_by_id[ch_id]
            rows.append((str(scope), "", str(ch_id), "unmapped", str(chk.get("status") or "")))
    rows.sort(key=lambda r: (r[0], r[1], r[2]))
    for r_scope, r_cid, r_chk, r_plan, r_res in rows:
        lines.append(
            f"| {_esc(r_scope)} | {_esc(r_cid)} | {_esc(r_chk)} | {_esc(r_plan)} | {_esc(r_res)} |"
        )

    lines.extend(["", "## Missing Proof", ""])
    missing = report.get("missing_proof") or []
    if missing:
        for item in sorted(str(x) for x in missing):
            lines.append(f"- {_esc(item)}")
    else:
        lines.append("- None")

    lines.extend(["", "## Conflicts", ""])
    conflicts = report.get("conflicts") or []
    if conflicts:
        for item in sorted(str(x) for x in conflicts):
            lines.append(f"- {_esc(item)}")
    else:
        lines.append("- None")

    lines.extend(["", "## Cleanup & Unresolved Obligations", ""])
    lines.append(f"- Cleanup status: {_esc(report.get('cleanup_status'))}")
    obligations = report.get("unresolved_obligations") or []
    if obligations:
        for item in sorted(str(x) for x in obligations):
            lines.append(f"- Unresolved: {_esc(item)}")
    else:
        lines.append("- Unresolved: None")

    lines.extend(
        [
            "",
            "## Next Unresolved Action",
            "",
            f"{_esc(report.get('next_unresolved_action') or 'None')}",
            "",
        ]
    )

    sanitized = sanitize_bytes("\n".join(lines).encode("utf-8"))
    screen_artifact("report-markdown", sanitized, text=True)
    if out_path is not None:
        bundle_hint = bundle_dir or report.get("bundle")
        if isinstance(bundle_hint, str) and bundle_hint and _is_inside(out_path, bundle_hint):
            raise QAError("markdown output must be outside bundle directory", code="output_inside_bundle")
        authorize_artifact("report-markdown")
        write_exclusive(out_path, sanitized, mode=0o600)
    return sanitized.decode("utf-8")


def _validate_ref_obj(ref_obj):
    if not isinstance(ref_obj, dict):
        return False
    required = {"role", "producer", "media_type", "locator", "bytes", "sha256"}
    if not required.issubset(ref_obj.keys()):
        return False
    if not safe_rel(ref_obj["locator"]):
        return False
    if not isinstance(ref_obj["sha256"], str) or not S64.fullmatch(ref_obj["sha256"]):
        return False
    if not is_int(ref_obj["bytes"]) or ref_obj["bytes"] < 0:
        return False
    return True


def check_manager_projection(report, export_obj):
    """Check whether a v2 export is representable under sensei.result/1.0 bounds."""
    reasons = []
    if not isinstance(export_obj, dict):
        return {
            "representable": False,
            "schema": MANAGER_RESULT_SCHEMA,
            "top_level_ref_count": None,
            "reasons": ["invalid_export_object"],
        }
    deps = export_obj.get("dependencies")
    if not isinstance(deps, list):
        reasons.append("invalid_dependencies")
        dep_count = 0
    else:
        dep_count = len(deps)
        for dep in deps:
            if not _validate_ref_obj(dep):
                reasons.append("invalid_dependency_ref")
                break
    for key in ("report_ref", "manifest_ref", "receipt_ref", "marker_ref"):
        if not _validate_ref_obj(export_obj.get(key)):
            reasons.append(f"invalid_{key}")

    top_level_count = 4 + dep_count
    if top_level_count > MAX_TOP_LEVEL_REFS:
        reasons.append("top_level_ref_limit_exceeded")

    return {
        "representable": len(reasons) == 0,
        "schema": MANAGER_RESULT_SCHEMA,
        "top_level_ref_count": top_level_count,
        "reasons": reasons,
    }


def export_v2(
    bundle_dir,
    out_path_or_dir,
    *,
    report_out=None,
    task_id=None,
    suite=None,
    captures_dir=None,
    build_receipt=None,
    trusted_policy=None,
    expected_subject=None,
    expected_stage=None,
    expected_operation=None,
    extra_dependencies=None,
):
    """Export sensei.qa/2.0 and report.json exclusively outside the bundle directory."""
    if _is_inside(out_path_or_dir, bundle_dir):
        raise QAError("export output must be outside bundle", code="output_inside_bundle")
    if report_out is not None and _is_inside(report_out, bundle_dir):
        raise QAError("report output must be outside bundle", code="output_inside_bundle")

    verified_bundle, bundle_files = _verify_v2_bundle(bundle_dir)
    report_obj = _build_report_v2(
        verified_bundle,
        captures_dir=captures_dir,
        build_receipt=build_receipt,
        trusted_policy=trusted_policy,
        expected_subject=expected_subject,
        expected_stage=expected_stage,
        expected_operation=expected_operation,
    )
    if task_id is not None:
        report_obj["task_id"] = task_id
    if suite is not None:
        report_obj["suite"] = suite

    dependencies = list(extra_dependencies or [])
    privacy = current_privacy()
    if privacy is not None and dependencies:
        raise PrivacyRefusal("external evidence dependencies need a separately verified reader")
    for dep in dependencies:
        if not _validate_ref_obj(dep):
            raise QAError("invalid dependency ref in export", code="invalid_dependency_ref")

    top_level_ref_count = 4 + len(dependencies)
    if top_level_ref_count > MAX_TOP_LEVEL_REFS:
        raise QAError(
            f"top-level artifact ref count {top_level_ref_count} exceeds limit ({MAX_TOP_LEVEL_REFS})",
            code="top_level_ref_limit_exceeded",
        )

    if report_out is not None:
        export_path = out_path_or_dir
        report_path = report_out
        report_locator = os.path.basename(report_path)
    else:
        export_path = os.path.join(out_path_or_dir, "export.json")
        report_path = os.path.join(out_path_or_dir, "report.json")
        report_locator = "report.json"

    report_bytes = canon(report_obj)
    if len(report_bytes) > CAP:
        raise QAError("report exceeds byte limit", code="byte_limit_exceeded")
    if not safe_rel(report_locator):
        raise QAError("report export locator must be relative", code="unsafe_path")
    report_ref = {
        "role": "report", "producer": "qasensei", "media_type": "application/json",
        "locator": report_locator, "bytes": len(report_bytes), "sha256": sha256_bytes(report_bytes),
    }

    def bundle_ref(role, name):
        data = bundle_files[name]
        if privacy is not None:
            screen_artifact(f"export-{role}", data)
        return {
            "role": role, "producer": "qasensei", "media_type": "application/json",
            "locator": f"bundle/{name}", "bytes": len(data), "sha256": sha256_bytes(data),
        }

    manifest_ref = bundle_ref("manifest", "manifest.json")
    receipt_ref = bundle_ref("receipt", "receipt.json")
    marker_ref = bundle_ref("marker", "COMPLETE")

    export_obj = {
        "schema": EXPORT_SCHEMA,
        "task_id": report_obj.get("task_id"),
        "suite": report_obj.get("suite"),
        "workflow_id": report_obj.get("workflow_id"),
        "run_key": report_obj.get("run_key"),
        "operation_id": report_obj.get("operation_id"),
        "scope": report_obj.get("scope"),
        "stage": report_obj.get("stage"),
        "obligation_id": report_obj.get("obligation_id"),
        "plan_sha256": report_obj.get("plan_sha256"),
        "oracle_sha256": report_obj.get("oracle_sha256"),
        "subject_digest": report_obj.get("subject_digest"),
        "observed_artifact_sha256": report_obj["artifact"].get("observed_artifact_sha256"),
        "artifact_match": report_obj["artifact_match"],
        "lineage_status": report_obj["lineage_status"],
        "lineage_verified": report_obj["lineage_verified"],
        "source_qualified": report_obj["source_qualified"],
        "cleanup_status": report_obj["cleanup_status"],
        "optional_captures_status": report_obj["optional_captures_status"],
        "counts": report_obj["counts"],
        "criterion_counts": report_obj["criterion_counts"],
        "verdict": report_obj["verdict"],
        "execution_status": "completed",
        "evidence_integrity": "passed",
        "top_level_ref_count": top_level_ref_count,
        "report_ref": report_ref,
        "manifest_ref": manifest_ref,
        "receipt_ref": receipt_ref,
        "marker_ref": marker_ref,
        "dependencies": dependencies,
    }
    if isinstance(report_obj.get("formal_obligations"), list) and report_obj["formal_obligations"]:
        export_obj["formal_obligations"] = deepcopy(report_obj["formal_obligations"])

    proj = check_manager_projection(report_obj, export_obj)
    if not proj["representable"]:
        raise QAError(
            f"export is not representable under {MANAGER_RESULT_SCHEMA}: {proj['reasons']}",
            code="unrepresentable_projection",
            details=proj,
        )

    export_bytes = canon(export_obj)
    if len(export_bytes) > CAP:
        raise QAError("export exceeds byte limit", code="byte_limit_exceeded")
    screen_artifact("export-report", report_bytes)
    screen_artifact("export-handoff", export_bytes)
    if report_out is None and not os.path.isdir(out_path_or_dir):
        ensure_dir_0700(out_path_or_dir)
    authorize_artifact("export-report")
    write_exclusive(report_path, report_bytes, mode=0o600)
    authorize_artifact("export-handoff")
    write_exclusive(export_path, export_bytes, mode=0o600)
    record_runtime_event(
        "external_write",
        boundary="qasensei_v2.evidence.export_v2",
        operation_id=export_obj.get("operation_id"),
        subject_sha256=export_obj.get("subject_digest"),
        target_path=export_path,
        details={"kind": "export_v2", "oracle_sha256": export_obj.get("oracle_sha256")},
    )
    return export_bytes, export_obj, report_bytes, report_obj


def verify_export_v2(
    export_path,
    export_sha256,
    bundle_dir,
    *,
    report_path=None,
    expected_pins=None,
    captures_dir=None,
    verification_path=None,
    build_receipt=None,
    trusted_policy=None,
    expected_subject=None,
    return_report_bytes=False,
):
    """Verify export bytes, bundle, report, handoff pins, captures, and optional linked verification.

    The third result defaults to the parsed report. For checkpoint retention,
    return_report_bytes yields the exact bytes checked against the export instead.
    """
    if not isinstance(export_sha256, str) or not S64.fullmatch(export_sha256):
        raise QAError("export_sha256 must be a 64-hex sha256", code="invalid_export_sha256")

    raw_export = read_regular(export_path, limit=CAP)
    if sha256_bytes(raw_export) != export_sha256:
        raise QAError("retained export digest mismatch", code="export_sha256_mismatch")

    export_obj = loads_strict(raw_export)
    if not isinstance(export_obj, dict) or export_obj.get("schema") != EXPORT_SCHEMA:
        raise QAError("unsupported export schema", code="invalid_export")

    proj = check_manager_projection(None, export_obj)
    if not proj["representable"]:
        raise QAError(
            f"export violates projection/ref bounds: {proj['reasons']}",
            code="invalid_export",
            details=proj,
        )
    if export_obj.get("top_level_ref_count") != proj["top_level_ref_count"]:
        raise QAError("export top_level_ref_count mismatch", code="invalid_export")

    if report_path is None:
        report_path = os.path.join(os.path.dirname(os.path.abspath(export_path)), "report.json")
    raw_report = read_regular(report_path, limit=CAP)
    report_ref = export_obj["report_ref"]
    if sha256_bytes(raw_report) != report_ref["sha256"] or len(raw_report) != report_ref["bytes"]:
        raise QAError("report.json digest or size mismatch against export", code="report_mismatch")
    report_obj = loads_strict(raw_report)
    if not isinstance(report_obj, dict) or report_obj.get("schema") != REPORT_SCHEMA:
        raise QAError("invalid report schema", code="invalid_report")

    # Verify bundle root and refs without following symlinks.
    _check_bundle_root(bundle_dir)
    for ref_key, filename in (
        ("manifest_ref", "manifest.json"),
        ("receipt_ref", "receipt.json"),
        ("marker_ref", "COMPLETE"),
    ):
        ref_obj = export_obj[ref_key]
        resolved_ref = check_path_no_symlink(bundle_dir, filename)
        actual_sha, actual_size = fp(resolved_ref)
        if actual_sha != ref_obj["sha256"] or actual_size != ref_obj["bytes"]:
            raise QAError(f"{filename} mismatch against export {ref_key}", code="artifact_mismatch")

    # Verify handoff pins if provided.
    pins = expected_pins if isinstance(expected_pins, dict) else {}
    pin_fields = (
        "task_id",
        "suite",
        "operation_id",
        "scope",
        "stage",
        "obligation_id",
        "plan_sha256",
        "oracle_sha256",
        "subject_digest",
    )
    for field in pin_fields:
        if field in pins and pins[field] is not None:
            if export_obj.get(field) != pins[field] or report_obj.get(field) != pins[field]:
                raise QAError(
                    f"handoff pin mismatch for {field}",
                    code="pin_mismatch",
                    details={"field": field},
                )
    if "expected_artifact_sha256" in pins and pins["expected_artifact_sha256"] is not None:
        exp_art = pins["expected_artifact_sha256"]
        obs_art = (report_obj.get("artifact") or {}).get("observed_artifact_sha256")
        if obs_art != exp_art or export_obj.get("observed_artifact_sha256") != exp_art:
            raise QAError(
                "handoff pin mismatch for expected_artifact_sha256",
                code="pin_mismatch",
                details={"field": "expected_artifact_sha256"},
            )

    # Optional linked verification.
    verification_obj = None
    if verification_path is not None:
        verification_obj = loads_strict(read_regular(verification_path, limit=CAP))
        provenance.verify_linked_verification(
            verification_obj,
            export_bytes=raw_export,
            report_obj=report_obj,
            expected_subject=expected_subject,
            expected_stage=pins.get("stage") if "stage" in pins else report_obj.get("stage"),
            expected_operation=pins.get("operation_id") if "operation_id" in pins else report_obj.get("operation_id"),
            build_receipt=build_receipt,
            trusted_policy=trusted_policy,
        )

    # Recompute decisions from retained bundle observations.
    recomputed = build_report_v2(
        bundle_dir,
        captures_dir=captures_dir,
        build_receipt=build_receipt,
        trusted_policy=trusted_policy,
        expected_subject=expected_subject,
        expected_stage=report_obj.get("stage"),
        expected_operation=report_obj.get("operation_id"),
        verification_obj=verification_obj,
    )
    if recomputed["optional_captures_status"] == "tampered":
        raise QAError("supplied captures are tampered", code="tampered_captures", details={"notices": recomputed["capture_notices"]})

    # Recomputed fields must match retained report and export decisions.
    compare_report_fields = (
        "plan_sha256",
        "oracle_sha256",
        "subject_digest",
        "operation_id",
        "scope",
        "stage",
        "counts",
        "criterion_counts",
        "criteria",
        "cleanup_status",
        "verdict",
    )
    for field in compare_report_fields:
        if report_obj.get(field) != recomputed.get(field):
            raise QAError(
                f"report summary altered or disagrees with bundle: {field}",
                code="report_mismatch",
                details={"field": field},
            )
    if report_obj.get("optional_captures_status") != recomputed["optional_captures_status"]:
        raise QAError("report optional_captures_status disagrees with inspected captures", code="capture_mismatch")
    if build_receipt is not None or trusted_policy is not None or verification_obj is not None:
        for field in ("artifact_match", "lineage_status", "lineage_verified", "conflicts", "source_qualified"):
            if report_obj.get(field) != recomputed.get(field):
                raise QAError(
                    f"report provenance disagrees with recomputed evaluation: {field}",
                    code="provenance_mismatch",
                    details={"field": field},
                )

    for field in (
        "verdict",
        "counts",
        "criterion_counts",
        "cleanup_status",
        "plan_sha256",
        "oracle_sha256",
        "subject_digest",
        "operation_id",
        "scope",
        "stage",
        "artifact_match",
        "lineage_status",
        "lineage_verified",
        "source_qualified",
    ):
        if export_obj.get(field) != report_obj.get(field):
            raise QAError(
                f"export disagrees with report for {field}",
                code="export_report_mismatch",
                details={"field": field},
            )

    return raw_export, export_obj, raw_report if return_report_bytes else report_obj


def _extract_expected_formal_obligations(
    report_or_export,
    *,
    oracle=None,
    oracle_bytes=None,
    expected_formal_obligations=None,
):
    """Resolve frozen expected formal obligations and any oracle-identity errors."""
    errors = []
    if oracle_bytes is not None:
        actual_sha = sha256_bytes(oracle_bytes)
        if report_or_export.get("oracle_sha256") != actual_sha:
            errors.append("formal_oracle_mismatch")
        try:
            oracle = loads_strict(oracle_bytes)
        except QAError:
            errors.append("formal_oracle_invalid")
            return None, errors
    if oracle is not None:
        if not isinstance(oracle, dict) or oracle.get("schema") != "sensei.qa.oracle/1.0":
            errors.append("formal_oracle_invalid")
            return None, errors
        if oracle_bytes is None:
            actual_sha = sha256_bytes(canon(oracle))
            if report_or_export.get("oracle_sha256") and report_or_export.get("oracle_sha256") != actual_sha:
                errors.append("formal_oracle_mismatch")
        exp_criteria = None
        if isinstance(report_or_export.get("criteria"), list):
            exp_criteria = {
                c["criterion_id"] for c in report_or_export["criteria"]
                if isinstance(c, dict) and isinstance(c.get("criterion_id"), str)
            }
        elif isinstance(report_or_export.get("obligation_id"), str) and report_or_export["obligation_id"]:
            obl_id = report_or_export["obligation_id"]
            obl_entry = next(
                (o for o in (oracle.get("obligations") or []) if isinstance(o, dict) and o.get("obligation_id") == obl_id),
                None,
            )
            if obl_entry is not None:
                obl_check_ids = set(obl_entry.get("check_ids") or [])
                exp_criteria = {
                    cov["criterion_id"]
                    for cov in (oracle.get("coverage") or [])
                    if isinstance(cov, dict)
                    and cov.get("criterion_plan_status") == "mapped"
                    and set(cov.get("check_ids") or []) & obl_check_ids
                }
        extracted = []
        for dec in oracle.get("decisions") or []:
            if not isinstance(dec, dict) or dec.get("kind") != "formal_obligation":
                continue
            dec_cids = list(dec.get("criterion_ids") or [])
            cid = dec_cids[0] if dec_cids else None
            if exp_criteria is not None and cid not in exp_criteria:
                continue
            extracted.append({
                "plan_id": dec.get("plan_id"),
                "criterion_id": cid,
                "plan_digest": dec.get("plan_digest"),
                "checker_id": dec.get("checker_id"),
                "required": bool(dec.get("required", False)),
                "representation": dec.get("representation"),
                "decision_ref": dec.get("decision_ref"),
            })
        return extracted, errors
    if expected_formal_obligations is not None:
        if not isinstance(expected_formal_obligations, list):
            errors.append("invalid_expected_formal_obligations")
            return None, errors
        return list(expected_formal_obligations), errors
    if isinstance(report_or_export.get("formal_obligations"), list) and report_or_export["formal_obligations"]:
        # Never trust self-declared formal_obligations inside an export/report without
        # a caller-verified frozen oracle or expected_formal_obligations set (RS-4DE7F5 / RS-D5C067).
        errors.append("formal_expected_obligations_untrusted")
        return None, errors
    return None, errors


def gate_v2(
    report_or_export,
    *,
    require_lineage=True,
    allow_unverified_lineage=False,
    formal_results=None,
    expected_formal_obligations=None,
    oracle=None,
    oracle_bytes=None,
):
    """Evaluate gate decision in exact #19 precedence order and emit ALL reasons."""
    if not isinstance(report_or_export, dict):
        return {
            "schema": "sensei.qa.gate/2.0",
            "exit_code": 2,
            "verdict": "blocked",
            "cleanup_status": "unknown",
            "lineage_status": "unverified",
            "source_qualified": False,
            "reasons": ["invalid_report_or_export"],
        }

    if require_lineage and allow_unverified_lineage:
        return {
            "schema": "sensei.qa.gate/2.0",
            "exit_code": 2,
            "verdict": report_or_export.get("verdict", "blocked"),
            "cleanup_status": report_or_export.get("cleanup_status", "unknown"),
            "lineage_status": report_or_export.get("lineage_status", "unverified"),
            "source_qualified": False,
            "reasons": ["conflicting_lineage_flags"],
        }

    verdict = report_or_export.get("verdict")
    cleanup_status = report_or_export.get("cleanup_status")
    capture_status = report_or_export.get("optional_captures_status")
    lineage_status = report_or_export.get("lineage_status")
    artifact_match = report_or_export.get("artifact_match")
    conflicts = report_or_export.get("conflicts") or []
    unresolved_obligations = report_or_export.get("unresolved_obligations") or []
    evidence_integrity = report_or_export.get("evidence_integrity")

    if isinstance(report_or_export.get("artifact"), dict):
        observed_sha = report_or_export["artifact"].get("observed_artifact_sha256")
    else:
        observed_sha = report_or_export.get("observed_artifact_sha256")

    hold_reasons = []
    fail_reasons = []
    incomplete_reasons = []

    # 1. Invalid required proof.
    if evidence_integrity != "passed" or report_or_export.get("invalid_proof"):
        hold_reasons.append("invalid_required_proof")

    # 2. Tampered supplied captures.
    if capture_status == "tampered":
        hold_reasons.append("tampered_captures")

    # 3. Unresolved cleanup.
    if cleanup_status == "unresolved" or bool(unresolved_obligations):
        hold_reasons.append("unresolved_cleanup")

    # 4. Lineage policy.
    effective_source_qualified = bool(report_or_export.get("source_qualified", False))
    if lineage_status == "mismatch" or bool(conflicts):
        hold_reasons.append("lineage_mismatch")
        effective_source_qualified = False
    elif lineage_status == "unverified":
        effective_source_qualified = False
        if allow_unverified_lineage and not require_lineage and observed_sha is not None:
            pass  # Permitted under explicit waiver for an actually identified artifact.
        else:
            hold_reasons.append("unverified_lineage")
            if observed_sha is None:
                hold_reasons.append("missing_observed_artifact_sha256")
    elif lineage_status == "verified":
        if artifact_match is not True:
            hold_reasons.append("unverified_lineage")
            effective_source_qualified = False
    else:
        hold_reasons.append("invalid_lineage_status")
        effective_source_qualified = False

    # 5. Behavioral verdict.
    if verdict == "failed":
        fail_reasons.append("required_check_failed")
    elif verdict == "incomplete":
        incomplete_reasons.append("incomplete_coverage")
    elif verdict != "passed":
        hold_reasons.append("invalid_verdict")

    # 6. Optional/required formal-verification results (#78, round-2 P0-2).
    # Reconciles supplied results strictly against the frozen expected set.
    # Formal proofs NEVER override failed or incomplete behavioral QA.
    valid_formal_statuses = (
        "proved_under_assumptions",
        "no_counterexample_within_bounds",
        "counterexample",
        "unknown_timeout",
        "unsupported",
        "not_requested",
    )
    expected_obs, oracle_errs = _extract_expected_formal_obligations(
        report_or_export,
        oracle=oracle,
        oracle_bytes=oracle_bytes,
        expected_formal_obligations=expected_formal_obligations,
    )
    hold_reasons.extend(oracle_errs)
    formal_summary = None
    has_expected = isinstance(expected_obs, list) and len(expected_obs) > 0
    if has_expected or formal_results is not None:
        expected_map = {}
        if has_expected:
            for idx, ob in enumerate(expected_obs):
                if (
                    not isinstance(ob, dict)
                    or not isinstance(ob.get("plan_id"), str)
                    or not ob["plan_id"]
                    or not isinstance(ob.get("criterion_id"), str)
                    or not ob["criterion_id"]
                    or not isinstance(ob.get("plan_digest"), str)
                    or not S64.fullmatch(ob["plan_digest"])
                    or not isinstance(ob.get("checker_id"), str)
                    or not ob["checker_id"]
                    or not isinstance(ob.get("required"), bool)
                ):
                    hold_reasons.append(f"invalid_expected_formal_obligation:{idx}")
                    continue
                if ob["plan_id"] in expected_map:
                    hold_reasons.append(f"duplicate_expected_formal_obligation:{ob['plan_id']}")
                    continue
                expected_map[ob["plan_id"]] = ob

        required_pids = {pid for pid, ob in expected_map.items() if ob["required"] is True}
        formal_summary = []
        seen_pids = set()
        seen_digests = set()

        if formal_results is None:
            for pid in sorted(required_pids):
                hold_reasons.append(f"formal_missing_required:{pid}")
        elif not isinstance(formal_results, list):
            hold_reasons.append("invalid_formal_results")
            for pid in sorted(required_pids):
                hold_reasons.append(f"formal_missing_required:{pid}")
        else:
            for idx, fres in enumerate(formal_results):
                if not isinstance(fres, dict) or fres.get("schema") != "sensei.qa.formal-result/1.0":
                    hold_reasons.append(f"invalid_formal_result:{idx}")
                    continue
                if fres.get("replaces_behavioral_qa") is not False:
                    hold_reasons.append(f"formal_replaces_behavioral_refused:{fres.get('plan_id', idx)}")
                    continue
                pid = fres.get("plan_id")
                p_digest = fres.get("plan_digest")
                checker_id = fres.get("checker_id")
                if not isinstance(pid, str) or not pid or not isinstance(p_digest, str) or not S64.fullmatch(p_digest) or not isinstance(checker_id, str) or not checker_id:
                    hold_reasons.append(f"invalid_formal_provenance:{fres.get('plan_id', idx)}")
                    continue
                f_status = fres.get("status")
                if f_status not in valid_formal_statuses:
                    hold_reasons.append(f"invalid_formal_status:{pid}")
                    continue
                if pid in seen_pids or p_digest in seen_digests:
                    hold_reasons.append(f"formal_duplicate_result:{pid}")
                    continue
                seen_pids.add(pid)
                seen_digests.add(p_digest)

                if has_expected:
                    exp = expected_map.get(pid)
                    if exp is None:
                        hold_reasons.append(f"formal_unexpected_plan:{pid}")
                        continue
                    if p_digest != exp["plan_digest"]:
                        hold_reasons.append(f"formal_digest_mismatch:{pid}")
                    if fres.get("criterion_id") != exp["criterion_id"]:
                        hold_reasons.append(f"formal_criterion_mismatch:{pid}")
                    if checker_id != exp["checker_id"]:
                        hold_reasons.append(f"formal_checker_mismatch:{pid}")
                    if type(fres.get("required")) is not bool or fres["required"] != exp["required"]:
                        hold_reasons.append(f"formal_required_mismatch:{pid}")
                    if exp.get("representation") is not None and fres.get("representation") != exp["representation"]:
                        hold_reasons.append(f"formal_representation_mismatch:{pid}")
                    effective_req = exp["required"]
                else:
                    effective_req = bool(fres.get("required", False))

                # A frozen required proof must identify the same subject and oracle as
                # this observation. Historical optional checks may omit these fields.
                for field, label in (("subject_digest", "subject"), ("oracle_sha256", "oracle")):
                    actual = fres.get(field)
                    bound = report_or_export.get(field)
                    must_bind = has_expected and effective_req
                    result_present = field in fres
                    observation_present = field in report_or_export
                    result_valid = isinstance(actual, str) and S64.fullmatch(actual)
                    observation_valid = isinstance(bound, str) and S64.fullmatch(bound)
                    if (
                        ((must_bind or result_present) and not result_valid)
                        or ((must_bind or observation_present) and not observation_valid)
                        or (result_present and observation_present and actual != bound)
                    ):
                        hold_reasons.append(f"formal_{label}_mismatch:{pid}")

                formal_summary.append({
                    "plan_id": pid,
                    "criterion_id": fres.get("criterion_id"),
                    "plan_digest": p_digest,
                    "checker_id": checker_id,
                    "status": f_status,
                    "required": effective_req,
                    "implementation_proof_claimed": bool(fres.get("implementation_proof_claimed", False)),
                    "replaces_behavioral_qa": False,
                })
                if effective_req:
                    if f_status == "counterexample":
                        fail_reasons.append(f"formal_counterexample:{pid}")
                    elif f_status in ("unknown_timeout", "unsupported", "no_counterexample_within_bounds", "not_requested"):
                        hold_reasons.append(f"formal_required_{f_status}:{pid}")

            if has_expected:
                for pid in sorted(required_pids - seen_pids):
                    hold_reasons.append(f"formal_missing_required:{pid}")

    # Precedence: holds (2) > verified failure (1) > incomplete (2) > pass (0).
    if hold_reasons:
        exit_code = 2
    elif fail_reasons:
        exit_code = 1
    elif incomplete_reasons:
        exit_code = 2
    else:
        exit_code = 0

    reasons = hold_reasons + fail_reasons + incomplete_reasons
    out = {
        "schema": "sensei.qa.gate/2.0",
        "exit_code": exit_code,
        "verdict": verdict,
        "cleanup_status": cleanup_status,
        "optional_captures_status": capture_status,
        "lineage_status": lineage_status,
        "source_qualified": effective_source_qualified,
        "reasons": reasons,
    }
    if formal_summary is not None:
        out["formal_summary"] = formal_summary
    return out
