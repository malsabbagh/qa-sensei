"""Deterministic Stage 1 fixture runner for QA-Sensei v2 (`fixture-double/1`)."""
from copy import deepcopy
from pathlib import Path
import time

from ..common import (
    MAX_CAPTURES,
    MAX_CHECKS,
    QAError,
    S64,
    canon_no_lf,
    counts_of,
    now_iso,
    normalized_sha,
    safe_rel,
    sanitize_bytes,
    sha256_bytes,
    write_atomic,
)
from ..contracts import validate_v2

FIXTURE_MODES = (
    "pass",
    "expected_mismatch",
    "reported_failed",
    "nonzero_exit",
    "timeout",
    "output_cap",
    "blocked",
    "skipped",
    "flaky",
    "not_run",
    "missing_observation",
    "missing_replacement_proof",
    "unresolved_cleanup",
    "missing_capture",
    "tampered_capture",
)

CLEAN_SUBJECT_LABELS = ("O", "A", "B", "faulty-memory", "B_landed")


def _runner_sha256():
    return sha256_bytes(Path(__file__).read_bytes())


def _write_evidence_log(evidence_dir, raw_bytes, suffix):
    sanitized = sanitize_bytes(raw_bytes)
    digest = sha256_bytes(sanitized)
    rel_path = f"evidence/{digest}.{suffix}"
    target = evidence_dir / f"{digest}.{suffix}"
    if not target.exists():
        write_atomic(str(target), sanitized, mode=0o600)
    return {"path": rel_path, "sha256": digest, "size": len(sanitized)}


def _mutate_expected(expected):
    if not isinstance(expected, dict) or not expected:
        return {"value": "mismatch"}
    mutated = deepcopy(expected)
    key = sorted(mutated.keys())[0]
    val = mutated[key]
    if isinstance(val, bool):
        mutated[key] = not val
    elif type(val) is int:
        mutated[key] = val + 1
    elif type(val) is float:
        mutated[key] = val + 1.0
    elif isinstance(val, str):
        mutated[key] = f"{val}_mismatch"
    elif isinstance(val, list):
        mutated[key] = val + ["mismatch"]
    elif isinstance(val, dict):
        mutated[key] = {**val, "_mismatch": True}
    else:
        mutated[key] = "mismatch"
    return mutated


def _resolve_mode(check, subject_label):
    setup = check.get("setup") if isinstance(check.get("setup"), dict) else {}
    if "fixture_mode" in setup and setup["fixture_mode"] is not None:
        mode = setup["fixture_mode"]
        if mode not in FIXTURE_MODES:
            raise QAError(
                f"unsupported fixture_mode: {mode!r}",
                code="invalid_fixture_mode",
                details={"check_id": check.get("id"), "fixture_mode": mode},
            )
        return mode, None

    subject_modes = setup.get("subject_modes")
    if isinstance(subject_modes, dict) and subject_label in subject_modes:
        mode = subject_modes[subject_label]
        if mode not in FIXTURE_MODES:
            raise QAError(
                f"unsupported fixture_mode for subject {subject_label!r}: {mode!r}",
                code="invalid_fixture_mode",
                details={"check_id": check.get("id"), "subject": subject_label, "fixture_mode": mode},
            )
        return mode, None

    subject_outputs = setup.get("subject_outputs")
    if isinstance(subject_outputs, dict) and subject_label in subject_outputs:
        observed = deepcopy(subject_outputs[subject_label])
        expected = check.get("expected", {})
        if isinstance(observed, dict) and canon_no_lf(observed) == canon_no_lf(expected):
            return "pass", observed
        return "expected_mismatch", observed

    if subject_label == "faulty-memory":
        check_id = str(check.get("id", "")).lower()
        if setup.get("requires_replacement_proof"):
            return "missing_replacement_proof", None
        if setup.get("requires_persistence") or any(
            token in check_id for token in ("persist", "reload", "memory", "replace")
        ):
            return "expected_mismatch", None

    return "pass", None


def _write_capture_file(captures_dir, rel_path, content):
    if not safe_rel(rel_path):
        raise QAError(f"unsafe capture rel_path: {rel_path!r}", code="unsafe_path")
    root = Path(captures_dir).resolve()
    target = root / rel_path
    resolved_parent = target.parent.resolve()
    if resolved_parent != root and root not in resolved_parent.parents:
        raise QAError(f"capture path escapes captures_dir: {rel_path}", code="path_escape")
    target.parent.mkdir(parents=True, exist_ok=True)
    if target.is_symlink():
        raise QAError(f"capture target is a symlink: {rel_path}", code="symlink_rejected")
    write_atomic(str(target), content, mode=0o600)


def _capture_spec(check, index, default_optional=True):
    setup = check.get("setup") if isinstance(check.get("setup"), dict) else {}
    raw = setup.get("capture") if isinstance(setup.get("capture"), dict) else {}
    check_id = str(check["id"])
    capture_id = raw.get("capture_id") or f"cap-{index + 1}-{check_id}"
    role = raw.get("role") or "screenshot"
    rel_path = raw.get("rel_path") or f"captures/{check_id}.json"
    media_type = raw.get("media_type") or "application/json"
    optional = bool(raw.get("optional", default_optional))
    payload = raw.get("content")
    if isinstance(payload, bytes):
        content = payload
    elif isinstance(payload, str):
        content = payload.encode("utf-8")
    else:
        content = canon_no_lf(
            {
                "capture_id": capture_id,
                "check_id": check_id,
                "role": role,
                "synthetic": True,
            }
        ) + b"\n"
    return capture_id, role, rel_path, media_type, optional, content


def _build_observed_artifact(plan):
    subject = plan.get("subject") if isinstance(plan.get("subject"), dict) else {}
    artifact = subject.get("artifact") if isinstance(subject.get("artifact"), dict) else {}
    runtime_profile = plan.get("runtime_profile") if isinstance(plan.get("runtime_profile"), dict) else {}

    kind = artifact.get("kind") or "fixture"
    os_arch = artifact.get("platform") or "any"
    algorithm = artifact.get("algorithm") or "sha256"
    digest_scope = artifact.get("digest_scope") or "fixture"

    if "observed_artifact_sha256" in runtime_profile:
        observed_sha = runtime_profile["observed_artifact_sha256"]
    else:
        expected_sha = artifact.get("expected_sha256")
        observed_sha = expected_sha if isinstance(expected_sha, str) and S64.fullmatch(expected_sha) else None

    if observed_sha is not None and (not isinstance(observed_sha, str) or not S64.fullmatch(observed_sha)):
        raise QAError(
            "observed_artifact_sha256 must be a 64-hex sha256 or null",
            code="invalid_artifact_digest",
        )

    reason = None if observed_sha is not None else runtime_profile.get("artifact_reason", "no_expected_artifact_digest")
    image_details = deepcopy(runtime_profile["image_details"]) if isinstance(runtime_profile.get("image_details"), dict) else None

    return validate_v2(
        "observed-artifact",
        {
            "kind": kind,
            "os_arch": os_arch,
            "algorithm": algorithm,
            "digest_scope": digest_scope,
            "observed_artifact_sha256": observed_sha,
            "reason": reason,
            "image_details": image_details,
        },
    )


def _compute_verdict(check_receipts, cleanup_status):
    required_checks = [c for c in check_receipts if c["required"]]
    if any(c["status"] == "failed" for c in required_checks):
        return "failed"
    if any(c["status"] != "passed" for c in required_checks):
        return "incomplete"
    if cleanup_status == "unresolved":
        return "incomplete"
    if any(c["status"] == "not_run" for c in check_receipts):
        return "incomplete"
    return "passed"


def run_fixture_plan(plan, bundle_dir, captures_dir=None):
    """Execute a v2 plan deterministically with no Docker, Playwright, Manager, or Code."""
    if not isinstance(plan, dict):
        raise QAError("plan must be an object", code="invalid_plan")
    checks = plan.get("checks")
    if not isinstance(checks, list) or not (1 <= len(checks) <= MAX_CHECKS):
        raise QAError(f"plan must contain 1..{MAX_CHECKS} checks", code="invalid_plan")

    subject = plan.get("subject") if isinstance(plan.get("subject"), dict) else {}
    subject_label = subject.get("label", "B")

    bundle_path = Path(bundle_dir)
    evidence_dir = bundle_path / "evidence"
    evidence_dir.mkdir(parents=True, exist_ok=True)

    run_t0 = time.monotonic()
    run_started_at = now_iso()

    check_receipts = []
    evidence_by_path = {}
    captures = []
    unresolved_obligations = []
    cleanup_status = "clean"

    for idx, check in enumerate(checks):
        check_id = check["id"]
        setup = check.get("setup") if isinstance(check.get("setup"), dict) else {}
        expected = deepcopy(check.get("expected", {}))
        mode, preset_observed = _resolve_mode(check, subject_label)
        check_spec_sha = normalized_sha(check)

        check_t0 = time.monotonic()
        started_at = now_iso()

        exit_code = 0
        timeout = False
        output_capped = False
        reported_status = "passed"
        status = "passed"
        reason = None
        observed = deepcopy(expected)
        effects = []
        prerequisite_witnesses = [{"kind": "fixture_environment", "verified": True, "subject": subject_label}]

        if mode == "pass":
            if isinstance(preset_observed, dict):
                observed = preset_observed
            elif isinstance(setup.get("observed"), dict):
                observed = deepcopy(setup["observed"])
            if canon_no_lf(observed) != canon_no_lf(expected):
                reported_status = "passed"
                status = "failed"
                exit_code = 0
                reason = "expected_mismatch"
        elif mode == "expected_mismatch":
            observed = (
                preset_observed
                if isinstance(preset_observed, dict)
                else deepcopy(setup["observed"])
                if isinstance(setup.get("observed"), dict)
                else _mutate_expected(expected)
            )
            reported_status = "passed"
            status = "failed"
            exit_code = 0
            reason = "expected_mismatch"
        elif mode == "reported_failed":
            observed = (
                deepcopy(setup["observed"])
                if isinstance(setup.get("observed"), dict)
                else _mutate_expected(expected)
            )
            reported_status = "failed"
            status = "failed"
            exit_code = 0
            reason = "reported_failed"
        elif mode == "nonzero_exit":
            observed = (
                deepcopy(setup["observed"])
                if isinstance(setup.get("observed"), dict)
                else _mutate_expected(expected)
            )
            reported_status = "failed"
            status = "failed"
            exit_code = 1
            reason = "nonzero_exit"
        elif mode == "timeout":
            observed = {}
            reported_status = None
            status = "blocked"
            exit_code = None
            timeout = True
            reason = "timeout"
        elif mode == "output_cap":
            observed = {}
            reported_status = None
            status = "blocked"
            exit_code = 0
            output_capped = True
            reason = "output_capped"
        elif mode == "blocked":
            observed = {}
            reported_status = "blocked"
            status = "blocked"
            exit_code = None
            reason = str(setup.get("reason") or "prerequisite_blocked")
        elif mode == "skipped":
            observed = {}
            reported_status = "skipped"
            status = "skipped"
            exit_code = 0
            reason = str(setup.get("reason") or "skipped_by_fixture")
        elif mode == "flaky":
            observed = deepcopy(setup["observed"]) if isinstance(setup.get("observed"), dict) else {}
            reported_status = "flaky"
            status = "flaky"
            exit_code = 0
            reason = str(setup.get("reason") or "flaky_fixture")
        elif mode == "not_run":
            observed = {}
            reported_status = "not_run"
            status = "not_run"
            exit_code = None
            reason = str(setup.get("reason") or "not_run")
        elif mode == "missing_observation":
            observed = {}
            reported_status = "passed"
            status = "blocked"
            exit_code = 0
            reason = "missing_observation"
        elif mode == "missing_replacement_proof":
            observed = deepcopy(setup["observed"]) if isinstance(setup.get("observed"), dict) else {}
            reported_status = "passed"
            status = "blocked"
            exit_code = 0
            reason = "missing_replacement_proof"
            prerequisite_witnesses = [
                {
                    "kind": "service_replacement",
                    "verified": False,
                    "reason": "missing_replacement_proof",
                }
            ]
        elif mode == "unresolved_cleanup":
            if isinstance(setup.get("observed"), dict):
                observed = deepcopy(setup["observed"])
            obligation = {
                "kind": str(setup.get("cleanup_kind") or "fixture_resource"),
                "count": 1,
                "status": "unresolved",
                "recovery_ref": str(setup.get("recovery_ref") or f"fixture-cleanup:{check_id}"),
            }
            validate_v2("unresolved-obligation", obligation)
            effects.append(obligation)
            unresolved_obligations.append(obligation)
            cleanup_status = "unresolved"
        elif mode == "missing_capture":
            if len(captures) < MAX_CAPTURES:
                capture_id, role, rel_path, media_type, optional, content = _capture_spec(check, idx, default_optional=True)
                cap_record = {
                    "capture_id": capture_id,
                    "role": role,
                    "rel_path": rel_path,
                    "media_type": media_type,
                    "size": len(content),
                    "sha256": sha256_bytes(content),
                    "optional": optional,
                }
                validate_v2("capture", cap_record)
                captures.append(cap_record)
        elif mode == "tampered_capture":
            if len(captures) < MAX_CAPTURES:
                capture_id, role, rel_path, media_type, optional, content = _capture_spec(check, idx, default_optional=True)
                cap_record = {
                    "capture_id": capture_id,
                    "role": role,
                    "rel_path": rel_path,
                    "media_type": media_type,
                    "size": len(content),
                    "sha256": sha256_bytes(content),
                    "optional": optional,
                }
                validate_v2("capture", cap_record)
                captures.append(cap_record)
                if captures_dir is not None:
                    _write_capture_file(captures_dir, rel_path, content + b"TAMPERED\n")

        if mode not in ("missing_capture", "tampered_capture") and captures_dir is not None and setup.get("capture"):
            if len(captures) < MAX_CAPTURES:
                capture_id, role, rel_path, media_type, optional, content = _capture_spec(check, idx, default_optional=True)
                _write_capture_file(captures_dir, rel_path, content)
                cap_record = {
                    "capture_id": capture_id,
                    "role": role,
                    "rel_path": rel_path,
                    "media_type": media_type,
                    "size": len(content),
                    "sha256": sha256_bytes(content),
                    "optional": optional,
                }
                validate_v2("capture", cap_record)
                captures.append(cap_record)

        if isinstance(setup.get("effects"), list):
            for eff in setup["effects"]:
                validate_v2("effect", eff)
                effects.append(deepcopy(eff))

        raw_stdout = setup.get("stdout")
        if isinstance(raw_stdout, str):
            stdout_bytes = raw_stdout.encode("utf-8")
        elif isinstance(raw_stdout, bytes):
            stdout_bytes = raw_stdout
        else:
            stdout_bytes = canon_no_lf(
                {
                    "check_id": check_id,
                    "subject": subject_label,
                    "mode": mode,
                    "status": reported_status,
                    "observed": observed,
                    "effects": effects,
                }
            ) + b"\n"

        raw_stderr = setup.get("stderr")
        if isinstance(raw_stderr, str):
            stderr_bytes = raw_stderr.encode("utf-8")
        elif isinstance(raw_stderr, bytes):
            stderr_bytes = raw_stderr
        else:
            stderr_bytes = f"{reason}\n".encode("utf-8") if reason else b""

        stdout_file = _write_evidence_log(evidence_dir, stdout_bytes, "stdout.log")
        stderr_file = _write_evidence_log(evidence_dir, stderr_bytes, "stderr.log")
        evidence_by_path[stdout_file["path"]] = stdout_file
        evidence_by_path[stderr_file["path"]] = stderr_file

        ended_at = now_iso()
        elapsed = max(0.0, time.monotonic() - check_t0)

        check_receipt = validate_v2(
            "check-receipt-v2",
            {
                "id": check_id,
                "check_spec_sha256": check_spec_sha,
                "criterion_ids": list(check.get("criterion_ids", [])),
                "required": bool(check.get("required", True)),
                "started_at": started_at,
                "ended_at": ended_at,
                "exit_code": exit_code,
                "timeout": timeout,
                "output_capped": output_capped,
                "expected": expected,
                "observed": observed,
                "effects": effects,
                "reported_status": reported_status,
                "status": status,
                "reason": reason,
                "stdout": stdout_file,
                "stderr": stderr_file,
            },
        )
        check_receipt_with_meta = dict(check_receipt)
        check_receipt_with_meta["profile_id"] = str(check.get("profile_id") or plan.get("profile_id") or "fixture-double/1")
        check_receipt_with_meta["elapsed_seconds"] = elapsed
        check_receipt_with_meta["prerequisite_witnesses"] = prerequisite_witnesses
        check_receipt_with_meta["evidence_refs"] = [stdout_file["sha256"]]
        check_receipts.append(check_receipt_with_meta)

    run_ended_at = now_iso()
    run_elapsed = max(0.0, time.monotonic() - run_t0)
    counts = validate_v2("counts", counts_of(check_receipts))
    observed_artifact = _build_observed_artifact(plan)
    execution_status = "not_run" if all(c["status"] == "not_run" for c in check_receipts) else "completed"
    verdict = _compute_verdict(check_receipts, cleanup_status)

    return {
        "checks": check_receipts,
        "observed_artifact": observed_artifact,
        "cleanup_status": cleanup_status,
        "unresolved_obligations": unresolved_obligations,
        "captures": captures,
        "counts": counts,
        "verdict": verdict,
        "execution_status": execution_status,
        "runner_sha256": _runner_sha256(),
        "started_at": run_started_at,
        "ended_at": run_ended_at,
        "elapsed_seconds": run_elapsed,
        "candidate_unchanged": True if subject.get("source_qualified") else None,
        "evidence_files": [evidence_by_path[p] for p in sorted(evidence_by_path)],
    }
