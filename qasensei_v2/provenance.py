"""Code #100 provenance evaluation and linked verification (sensei.qa.verification/2.0)."""
from .common import (
    CAP,
    LINEAGE_STATUSES,
    QAError,
    S64,
    canon,
    normalized_sha,
    now_iso,
    sha256_bytes,
    write_exclusive,
)
from .outbound_privacy import screen_artifact

VERIFICATION_SCHEMA = "sensei.qa.verification/2.0"
BUILD_RECEIPT_SCHEMA = "sensei.code.build-receipt/1.0"

_CONFLICT_SUBJECT_FIELDS = (
    "repository",
    "base_commit",
    "commit",
    "tree",
    "diff_sha256",
    "recipe_sha256",
    "materials_sha256",
    "builder_id",
    "builder_profile",
    "platform",
    "stage",
    "operation_id",
)

_REQUIRED_DERIVATION_FIELDS = (
    "repository",
    "base_commit",
    "commit",
    "tree",
    "diff_sha256",
    "recipe_sha256",
    "materials_sha256",
    "builder_id",
    "builder_profile",
    "platform",
)


_PURE_PYTHON_WHEEL_PLATFORMS = frozenset(
    {"py3-none-any", "py2.py3-none-any", "none-any", "any"}
)
_WHEEL_ARTIFACT_KINDS = frozenset({"wheel", "python_wheel"})


def _is_nonempty_str(value):
    return isinstance(value, str) and bool(value)


def _platform_compatible(obs, rc):
    obs_os_arch = obs.get("os_arch")
    rc_platform = rc.get("platform")
    if not _is_nonempty_str(obs_os_arch) or not _is_nonempty_str(rc_platform):
        return False
    if obs_os_arch == rc_platform:
        return True
    obs_kind = obs.get("kind")
    rc_kind = rc.get("output_kind") or rc.get("kind")
    if (
        obs_kind in _WHEEL_ARTIFACT_KINDS
        and rc_kind in _WHEEL_ARTIFACT_KINDS
        and rc_platform in _PURE_PYTHON_WHEEL_PLATFORMS
    ):
        details = obs.get("image_details")
        wheel_filename = details.get("wheel_filename") if isinstance(details, dict) else None
        if not isinstance(wheel_filename, str) or not wheel_filename.endswith("-none-any.whl"):
            return False
        if rc_platform in {"py3-none-any", "py2.py3-none-any"}:
            return wheel_filename.endswith(f"-{rc_platform}.whl")
        return True
    return False


def _add_unique(items, value):
    if value not in items:
        items.append(value)


def _extract_build_ref(build_receipt):
    if not isinstance(build_receipt, dict):
        return None
    for key in ("build_ref", "receipt_id", "id"):
        val = build_receipt.get(key)
        if _is_nonempty_str(val):
            return val
    return None


def _extract_observed_artifact(report_obj):
    if not isinstance(report_obj, dict):
        return {}
    art = report_obj.get("artifact")
    if isinstance(art, dict):
        return art
    art = report_obj.get("observed_artifact")
    if isinstance(art, dict):
        return art
    return {}


def evaluate_provenance(
    observed_artifact,
    build_receipt,
    trusted_policy,
    expected_subject=None,
    expected_stage=None,
    expected_operation=None,
):
    """Evaluate artifact comparability and build lineage per #19 / Code #100 truth table.

    Conflict always takes priority over missing information.
    Never copies build_receipt['output_sha256'] into observed_artifact_sha256.
    """
    conflicts = []
    build_ref = _extract_build_ref(build_receipt)

    obs = observed_artifact if isinstance(observed_artifact, dict) else {}
    observed_sha = obs.get("observed_artifact_sha256")
    obs_invalid = observed_sha is not None and (
        not isinstance(observed_sha, str) or not S64.fullmatch(observed_sha)
    )
    if obs_invalid:
        _add_unique(conflicts, "invalid_observed_artifact_sha256")

    rc = None
    receipt_sha = None
    if build_receipt is not None:
        if not isinstance(build_receipt, dict):
            _add_unique(conflicts, "invalid_build_receipt")
        else:
            rc = build_receipt
            rc_schema = rc.get("schema")
            if rc_schema is not None and rc_schema != BUILD_RECEIPT_SCHEMA:
                _add_unique(conflicts, "unsupported_build_receipt_schema")

            raw_out_sha = rc.get("output_sha256")
            if raw_out_sha is not None:
                if not isinstance(raw_out_sha, str) or not S64.fullmatch(raw_out_sha):
                    _add_unique(conflicts, "invalid_receipt_output_sha256")
                else:
                    receipt_sha = raw_out_sha

            if isinstance(expected_subject, dict):
                for field in _CONFLICT_SUBJECT_FIELDS:
                    exp_val = expected_subject.get(field)
                    rc_val = rc.get(field)
                    if (
                        exp_val is not None
                        and exp_val != ""
                        and rc_val is not None
                        and rc_val != ""
                        and rc_val != exp_val
                    ):
                        if field == "stage" and exp_val == "landed" and rc_val == "pre_merge":
                            _add_unique(conflicts, "pre_merge_receipt_for_landed")
                        else:
                            _add_unique(conflicts, f"conflict:{field}")

            if expected_stage is not None:
                rc_stage = rc.get("stage")
                copied_from = rc.get("copied_from_stage")
                if expected_stage == "landed" and (
                    rc_stage == "pre_merge" or copied_from == "pre_merge"
                ):
                    _add_unique(conflicts, "pre_merge_receipt_for_landed")
                elif rc_stage is not None and rc_stage != "" and rc_stage != expected_stage:
                    _add_unique(conflicts, "conflict:stage")

            if expected_operation is not None:
                rc_op = rc.get("operation_id")
                if rc_op is not None and rc_op != "" and rc_op != expected_operation:
                    _add_unique(conflicts, "conflict:operation_id")

    # Comparability check for artifact_match.
    comparable = False
    if (
        isinstance(observed_artifact, dict)
        and rc is not None
        and not obs_invalid
        and isinstance(observed_sha, str)
        and S64.fullmatch(observed_sha)
        and isinstance(receipt_sha, str)
        and S64.fullmatch(receipt_sha)
    ):
        obs_kind = obs.get("kind")
        obs_os_arch = obs.get("os_arch")
        obs_alg = obs.get("algorithm")
        obs_scope = obs.get("digest_scope")
        rc_kind = rc.get("output_kind") or rc.get("kind")
        rc_platform = rc.get("platform")
        rc_alg = rc.get("digest_algorithm")
        rc_scope = rc.get("digest_scope")
        comparable = (
            _is_nonempty_str(obs_kind)
            and _is_nonempty_str(obs_os_arch)
            and _is_nonempty_str(obs_alg)
            and _is_nonempty_str(obs_scope)
            and obs_kind == rc_kind
            and _platform_compatible(obs, rc)
            and obs_alg == rc_alg
            and obs_scope == rc_scope
        )

    if comparable:
        if observed_sha != receipt_sha:
            artifact_match = False
            _add_unique(conflicts, "artifact_output_sha256_mismatch")
        else:
            artifact_match = True
    else:
        artifact_match = None

    # Conflict always takes priority over missing information.
    if conflicts:
        lineage_status = "mismatch"
        lineage_reason = conflicts[0]
    elif artifact_match is not True:
        lineage_status = "unverified"
        if rc is None:
            lineage_reason = "missing_build_receipt"
        elif observed_sha is None:
            reason = obs.get("reason")
            lineage_reason = reason if _is_nonempty_str(reason) else "missing_observed_artifact_sha256"
        elif receipt_sha is None:
            lineage_reason = "missing_receipt_output_sha256"
        else:
            lineage_reason = "incomparable_artifact_representation"
    else:
        # artifact_match is True and no proven conflict: verify trust, auth, attestation, derivation.
        reason = _check_trust_and_derivation(
            rc,
            trusted_policy,
            expected_subject=expected_subject,
            expected_stage=expected_stage,
            expected_operation=expected_operation,
        )
        if reason is None:
            lineage_status = "verified"
            lineage_reason = "verified"
        else:
            lineage_status = "unverified"
            lineage_reason = reason

    lineage_verified = lineage_status == "verified"
    return {
        "artifact_match": artifact_match,
        "lineage_status": lineage_status,
        "lineage_verified": lineage_verified,
        "lineage_reason": lineage_reason,
        "build_ref": build_ref,
        "conflicts": conflicts,
    }


def _check_trust_and_derivation(
    rc,
    trusted_policy,
    *,
    expected_subject=None,
    expected_stage=None,
    expected_operation=None,
):
    if rc.get("schema") != BUILD_RECEIPT_SCHEMA:
        return "missing_derivation"

    if not isinstance(trusted_policy, dict):
        return "missing_trusted_policy"

    require_auth = trusted_policy.get("require_authenticated", True)
    if require_auth and rc.get("authenticated") is not True:
        return "unauthenticated_receipt"

    trusted_producers = trusted_policy.get("trusted_producers")
    producer = rc.get("producer")
    if (
        not isinstance(trusted_producers, (list, tuple, set))
        or not _is_nonempty_str(producer)
        or producer not in trusted_producers
    ):
        return "untrusted_producer"

    trusted_builders = trusted_policy.get("trusted_builders")
    builder_id = rc.get("builder_id")
    if (
        not isinstance(trusted_builders, (list, tuple, set))
        or not _is_nonempty_str(builder_id)
        or builder_id not in trusted_builders
    ):
        return "untrusted_builder"

    allowed_prefixes = trusted_policy.get("allowed_attestation_prefixes")
    att_ref = rc.get("attestation_ref")
    if not isinstance(allowed_prefixes, (list, tuple)):
        return "untrusted_attestation_ref"
    if allowed_prefixes:
        if not _is_nonempty_str(att_ref) or not any(
            isinstance(prefix, str) and prefix and att_ref.startswith(prefix)
            for prefix in allowed_prefixes
        ):
            return "untrusted_attestation_ref"
    elif require_auth:
        return "untrusted_attestation_ref"

    for field in _REQUIRED_DERIVATION_FIELDS:
        if not _is_nonempty_str(rc.get(field)):
            return "missing_derivation"

    if isinstance(expected_subject, dict):
        for field in _CONFLICT_SUBJECT_FIELDS:
            if expected_subject.get(field) is not None and not _is_nonempty_str(rc.get(field)):
                return "missing_derivation"

    if expected_stage is not None and rc.get("stage") != expected_stage:
        return "missing_derivation"

    if expected_operation is not None and rc.get("operation_id") != expected_operation:
        return "missing_derivation"

    return None


def create_linked_verification(
    *,
    export_bytes,
    report_obj,
    build_receipt,
    trusted_policy,
    expected_subject,
    expected_stage,
    expected_operation,
    out_path,
):
    """Evaluate provenance without mutating original artifacts and write linked verification."""
    if not isinstance(export_bytes, (bytes, bytearray)):
        raise QAError("export_bytes must be bytes", code="invalid_input")
    if not isinstance(report_obj, dict):
        raise QAError("report_obj must be an object", code="invalid_input")

    observed_artifact = _extract_observed_artifact(report_obj)
    prov = evaluate_provenance(
        observed_artifact,
        build_receipt,
        trusted_policy,
        expected_subject=expected_subject,
        expected_stage=expected_stage,
        expected_operation=expected_operation,
    )

    exp_subject_sha = normalized_sha(expected_subject) if isinstance(expected_subject, dict) else None
    report_subject_digest = report_obj.get("subject_digest")
    subject_digest = (
        report_subject_digest
        if isinstance(report_subject_digest, str)
        else exp_subject_sha
    )
    operation_id = expected_operation if expected_operation is not None else report_obj.get("operation_id")
    stage = expected_stage if expected_stage is not None else report_obj.get("stage")

    verification = {
        "schema": VERIFICATION_SCHEMA,
        "created_at": now_iso(),
        "original_export_sha256": sha256_bytes(bytes(export_bytes)),
        "original_report_sha256": normalized_sha(report_obj),
        "run_key": report_obj.get("run_key"),
        "operation_id": operation_id,
        "stage": stage,
        "subject_digest": subject_digest,
        "expected_subject_sha256": exp_subject_sha,
        "observed_artifact_sha256": observed_artifact.get("observed_artifact_sha256"),
        "policy_id": trusted_policy.get("policy_id") if isinstance(trusted_policy, dict) else None,
        "build_ref": prov["build_ref"],
        "artifact_match": prov["artifact_match"],
        "lineage_status": prov["lineage_status"],
        "lineage_verified": prov["lineage_verified"],
        "lineage_reason": prov["lineage_reason"],
        "conflicts": prov["conflicts"],
        "source_qualified": (
            prov["lineage_status"] == "verified"
            and prov["artifact_match"] is True
            and report_obj.get("source") is not None
        ),
    }

    data = canon(verification)
    if len(data) > CAP:
        raise QAError("verification exceeds byte limit", code="byte_limit_exceeded")
    screen_artifact("export-verification", data)
    write_exclusive(out_path, data, mode=0o600)
    return data, verification


def verify_linked_verification(
    verification_obj,
    *,
    export_bytes,
    report_obj,
    expected_subject,
    expected_stage,
    expected_operation,
    build_receipt=None,
    trusted_policy=None,
):
    """Verify link hashes, identity bindings, and (if supplied) recomputed provenance."""
    if not isinstance(verification_obj, dict):
        raise QAError("verification object must be a JSON object", code="verification_mismatch")
    if verification_obj.get("schema") != VERIFICATION_SCHEMA:
        raise QAError("unsupported verification schema", code="verification_mismatch")
    if not isinstance(export_bytes, (bytes, bytearray)):
        raise QAError("export_bytes must be bytes", code="invalid_input")
    if not isinstance(report_obj, dict):
        raise QAError("report_obj must be an object", code="invalid_input")

    if verification_obj.get("original_export_sha256") != sha256_bytes(bytes(export_bytes)):
        raise QAError(
            "linked verification export digest mismatch",
            code="verification_mismatch",
            details={"field": "original_export_sha256"},
        )
    if verification_obj.get("original_report_sha256") != normalized_sha(report_obj):
        raise QAError(
            "linked verification report digest mismatch",
            code="verification_mismatch",
            details={"field": "original_report_sha256"},
        )
    if verification_obj.get("run_key") != report_obj.get("run_key"):
        raise QAError(
            "linked verification run_key mismatch",
            code="verification_mismatch",
            details={"field": "run_key"},
        )

    rep_op = report_obj.get("operation_id")
    if expected_operation is not None and verification_obj.get("operation_id") != expected_operation:
        raise QAError(
            "linked verification operation_id mismatch",
            code="verification_mismatch",
            details={"field": "operation_id"},
        )
    if rep_op is not None and verification_obj.get("operation_id") != rep_op:
        raise QAError(
            "linked verification operation_id disagrees with report",
            code="verification_mismatch",
            details={"field": "operation_id"},
        )

    rep_stage = report_obj.get("stage")
    if expected_stage is not None and verification_obj.get("stage") != expected_stage:
        raise QAError(
            "linked verification stage mismatch",
            code="verification_mismatch",
            details={"field": "stage"},
        )
    if rep_stage is not None and verification_obj.get("stage") != rep_stage:
        raise QAError(
            "linked verification stage disagrees with report",
            code="verification_mismatch",
            details={"field": "stage"},
        )

    exp_subject_sha = normalized_sha(expected_subject) if isinstance(expected_subject, dict) else None
    rep_subject_digest = report_obj.get("subject_digest")
    if rep_subject_digest is not None:
        if verification_obj.get("subject_digest") != rep_subject_digest:
            raise QAError(
                "linked verification subject_digest mismatch",
                code="verification_mismatch",
                details={"field": "subject_digest"},
            )
    elif exp_subject_sha is not None and verification_obj.get("subject_digest") != exp_subject_sha:
        raise QAError(
            "linked verification subject_digest mismatch",
            code="verification_mismatch",
            details={"field": "subject_digest"},
        )

    if (
        verification_obj.get("expected_subject_sha256") is not None
        and exp_subject_sha is not None
        and verification_obj.get("expected_subject_sha256") != exp_subject_sha
    ):
        raise QAError(
            "linked verification expected_subject mismatch",
            code="verification_mismatch",
            details={"field": "expected_subject_sha256"},
        )

    observed_artifact = _extract_observed_artifact(report_obj)
    if verification_obj.get("observed_artifact_sha256") != observed_artifact.get("observed_artifact_sha256"):
        raise QAError(
            "linked verification observed_artifact_sha256 mismatch",
            code="verification_mismatch",
            details={"field": "observed_artifact_sha256"},
        )

    lineage_status = verification_obj.get("lineage_status")
    if lineage_status not in LINEAGE_STATUSES:
        raise QAError("invalid lineage_status in verification", code="verification_mismatch")
    expected_verified = lineage_status == "verified"
    if verification_obj.get("lineage_verified") is not expected_verified:
        raise QAError("inconsistent lineage_verified flag", code="verification_mismatch")

    expected_sq = (
        lineage_status == "verified"
        and verification_obj.get("artifact_match") is True
        and report_obj.get("source") is not None
    )
    if verification_obj.get("source_qualified") is not expected_sq:
        raise QAError("inconsistent source_qualified flag", code="verification_mismatch")

    if build_receipt is not None or trusted_policy is not None:
        if isinstance(trusted_policy, dict):
            if verification_obj.get("policy_id") != trusted_policy.get("policy_id"):
                raise QAError(
                    "linked verification policy_id mismatch",
                    code="verification_mismatch",
                    details={"field": "policy_id"},
                )
        recomputed = evaluate_provenance(
            observed_artifact,
            build_receipt,
            trusted_policy,
            expected_subject=expected_subject,
            expected_stage=expected_stage,
            expected_operation=expected_operation,
        )
        for field in (
            "artifact_match",
            "lineage_status",
            "lineage_verified",
            "lineage_reason",
            "build_ref",
            "conflicts",
        ):
            if verification_obj.get(field) != recomputed[field]:
                raise QAError(
                    f"linked verification provenance mismatch: {field}",
                    code="verification_mismatch",
                    details={"field": field},
                )

    return verification_obj
