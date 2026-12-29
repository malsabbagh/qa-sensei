"""Closed Draft 2020-12 JSON Schemas and stdlib-only validator for QA-Sensei v2."""
from importlib import resources
import json
import math
from pathlib import Path
import re

from .common import (
    CAPTURE_STATUSES,
    CLEANUP_STATUSES,
    CRITERION_PLAN_STATUSES,
    CRITERION_RESULTS,
    LINEAGE_STATUSES,
    MAX_CAPTURES,
    MAX_CHECKS,
    MAX_CRITERIA,
    MAX_INDEXED,
    MAX_OBLIGATIONS,
    MAX_TOP_LEVEL_REFS,
    OUTCOMES,
    SCOPES,
    STAGES,
    VERDICTS,
    canon_no_lf,
    sha256_bytes,
)
from .lifecycle import HANDLE_SCHEMA, HANDLE_STATUSES
from .api_profiles import QA_PROVIDERS

DIALECT = "https://json-schema.org/draft/2020-12/schema"


def _record(**properties):
    return {
        "type": "object",
        "properties": properties,
        "required": list(properties),
        "additionalProperties": False,
    }


def _with_optional(schema, **optional_props):
    out = dict(schema)
    props = dict(schema["properties"])
    props.update(optional_props)
    out["properties"] = props
    return out


def _array(items, low=None, high=None):
    result = {"type": "array", "items": items}
    if low is not None:
        result["minItems"] = low
    if high is not None:
        result["maxItems"] = high
    return result


def _ref(name):
    return {"$ref": "#/$defs/" + name}


def _fixed(value):
    return {"const": value}


def _choice(*values):
    return {"enum": list(values)}


def _relative_path(excluded_segment):
    end = r"(?![\s\S])"
    segment = rf"(?!{excluded_segment}(?:/|{end}))[^/]+"
    return {"type": "string", "pattern": rf"^{segment}(?:/{segment})*{end}"}


STRING = {"type": "string"}
TEXT = {"type": "string", "minLength": 1}
NULLABLE_TEXT = {"type": ["string", "null"]}
BOOL = {"type": "boolean"}
NULLABLE_BOOL = {"type": ["boolean", "null"]}
OBJECT = {"type": "object"}
NULLABLE_OBJECT = {"type": ["object", "null"]}
UINT = {"type": "integer", "minimum": 0}
POS_INT = {"type": "integer", "minimum": 1}
NUMBER = {"type": "number", "minimum": 0}
SHA = {"type": "string", "maxLength": 64, "pattern": "^[0-9a-f]{64}$"}
NULLABLE_SHA = {"anyOf": [SHA, {"type": "null"}]}
OID = {"type": "string", "maxLength": 40, "pattern": "^[0-9a-f]{40}$"}
ABS = {"type": "string", "pattern": "^/"}
LOOPBACK_ORIGIN = {"type": "string", "pattern": r"^http://127\.0\.0\.1:([1-9][0-9]{0,4})$"}
FIXTURE = _relative_path(r"\.\.")
REL = _relative_path(r"\.{1,2}")

SHA_MAP = {"type": "object", "propertyNames": TEXT, "additionalProperties": SHA}
FIXTURE_DIGESTS = {"type": "object", "propertyNames": FIXTURE, "additionalProperties": SHA}

VERDICT = _choice(*VERDICTS)
STATUS = _choice(*OUTCOMES)
SCOPE = _choice(*SCOPES)
STAGE = _choice(*STAGES)
PLAN_STATUS = _choice(*CRITERION_PLAN_STATUSES)
CRITERION_RESULT = _choice(*CRITERION_RESULTS)
LINEAGE_STATUS = _choice(*LINEAGE_STATUSES)
CLEANUP_STATUS = _choice(*CLEANUP_STATUSES)
CAPTURE_STATUS = _choice(*CAPTURE_STATUSES)
EXECUTION_STATUS = _choice("completed", "not_run")

# Explicit output allowances are optional wire settings, independent of
# local message/response bytes, protocol artifact size and deadlines.
_BUDGET_FIELDS = {
    "max_output_tokens": {"anyOf": [POS_INT, {"type": "null"}]},
    "timeout_seconds": POS_INT,
    "max_retries": {"type": "integer", "minimum": 0, "maximum": 3},
    "max_calls": UINT,
    "max_input_bytes": POS_INT,
    "planning_headroom_bytes": UINT,
    "max_response_bytes": POS_INT,
    "deadline_seconds": POS_INT,
    "max_total_calls": UINT,
    "total_timeout_seconds": POS_INT,
}
_BUDGET_VALUES = _record(**{
    key: {"anyOf": [spec, {"type": "null"}]}
    if key in ("max_calls", "max_input_bytes", "deadline_seconds", "max_total_calls", "total_timeout_seconds")
    else spec
    for key, spec in _BUDGET_FIELDS.items()
})


_NATIVE_CONTROLS = {
    **_BUDGET_FIELDS,
    "max_tokens": _BUDGET_FIELDS["max_output_tokens"],
    "max_repair_attempts": _BUDGET_FIELDS["max_retries"],
}
_STAGE_CONTROLS = {
    name: spec for name, spec in _NATIVE_CONTROLS.items()
    if name not in ("max_total_calls", "total_timeout_seconds")
}


def _planner_route(controls):
    return {
        "type": "object",
        "properties": {
            "provider": _choice(*QA_PROVIDERS),
            "model": TEXT,
            "base_url": TEXT,
            "credential_env": NULLABLE_TEXT,
            **controls,
            "reasoning": _choice("off", "none", "minimal", "low", "medium", "high", "xhigh", "max"),
            "provider_options": {
                "type": "object",
                "minProperties": 1,
                "propertyNames": {"pattern": "^[a-z][a-z0-9_-]{0,63}$"},
                "additionalProperties": {
                    "type": "object",
                    "minProperties": 1,
                    "propertyNames": {"pattern": "^[a-z][a-z0-9_-]{0,63}$"},
                },
            },
            "reasoning_capabilities": {
                "type": "array",
                "minItems": 1,
                "uniqueItems": True,
                "items": {"anyOf": [
                    {"type": "boolean"},
                    {"type": "string", "pattern": "^[a-z][a-z0-9_-]{0,63}$"},
                ]},
            },
        },
        "required": ["provider", "model"],
        "additionalProperties": False,
    }


DEFS_V2 = {
    "file": _record(path=REL, sha256=SHA, size=UINT),
    "counts": _record(**{status: UINT for status in OUTCOMES}),
    "criterion-counts": _record(passed=UINT, failed=UINT, not_verified=UINT, deferred=UINT),
    "candidate": _record(
        schema=_fixed("sensei.candidate/1.0"),
        repository=ABS,
        base_commit=OID,
        commit=OID,
        tree=OID,
        diff_sha256=SHA,
        dirty=_fixed(False),
        untracked_sha256=SHA,
        fixture_sha256=SHA,
        environment_sha256=SHA,
    ),
    "nullable-candidate": {"anyOf": [_ref("candidate"), {"type": "null"}]},
    "settled-effect": _record(kind=TEXT, count=UINT),
    "unresolved-effect": _record(
        kind=TEXT,
        count=UINT,
        status=_fixed("unresolved"),
        recovery_ref=TEXT,
    ),
    "effect": {"anyOf": [_ref("settled-effect"), _ref("unresolved-effect")]},
    "unresolved-obligation": _record(
        kind=TEXT,
        count=UINT,
        status=_fixed("unresolved"),
        recovery_ref=TEXT,
    ),
    "profile-descriptor": _record(
        id=TEXT,
        version=TEXT,
        installed=BOOL,
        qualified=BOOL,
        available=BOOL,
        supported_operations=_array(TEXT),
        missing_prerequisites=_array(TEXT),
        effects=_array(TEXT),
        limits=OBJECT,
        platforms=_array(TEXT),
    ),
    "limits": _record(
        cap_bytes=UINT,
        plan_bytes=UINT,
        observation_bytes_per_check=UINT,
        design_bytes=UINT,
        max_checks=UINT,
        max_indexed=UINT,
        max_top_level_refs=UINT,
        max_criteria=UINT,
        max_obligations=UINT,
        max_captures=UINT,
        max_capture_bytes=UINT,
        max_capture_total_bytes=UINT,
        timeout_seconds_per_check=UINT,
    ),
    "inventory-criterion": _record(
        criterion_id=TEXT,
        feature_or_story=TEXT,
        owner=TEXT,
        requirement_digest=SHA,
        requirement_ref=TEXT,
        scope=SCOPE,
        summary=TEXT,
        text_ref=TEXT,
        waivable=BOOL,
    ),
    "deferred-criterion": _record(
        criterion_id=TEXT,
        owner=TEXT,
        authority_ref=TEXT,
        reason=TEXT,
        scope=SCOPE,
    ),
    "check-design": _record(
        check_id=TEXT,
        profile=TEXT,
        profile_digest=SHA,
        purpose=TEXT,
        actions=_array({"anyOf": [OBJECT, TEXT]}),
        setup=OBJECT,
        depends_on=_array(TEXT),
        fixture_hashes=FIXTURE_DIGESTS,
        inputs=_array(OBJECT),
        outputs=_array(OBJECT),
        expected=OBJECT,
        comparator=TEXT,
        required_evidence=_array(TEXT),
        effects=_array(TEXT),
        timeout_seconds=NUMBER,
        resource_limits=OBJECT,
        teardown=OBJECT,
    ),
    "bound-check": _record(
        check_id=TEXT,
        id=TEXT,
        profile=TEXT,
        profile_id=TEXT,
        profile_digest=SHA,
        criterion_ids=_array(TEXT, 0, MAX_CRITERIA),
        required=BOOL,
        purpose=TEXT,
        actions=_array({"anyOf": [OBJECT, TEXT]}),
        setup=OBJECT,
        depends_on=_array(TEXT),
        fixture_hashes=FIXTURE_DIGESTS,
        inputs=_array(OBJECT),
        outputs=_array(OBJECT),
        expected=OBJECT,
        comparator=TEXT,
        required_evidence=_array(TEXT),
        effects=_array(TEXT),
        allowed_effects=_array(TEXT),
        timeout_seconds=NUMBER,
        timeouts=OBJECT,
        resource_limits=OBJECT,
        teardown=OBJECT,
    ),
    "obligation": {
        "type": "object",
        "properties": {
            "obligation_id": TEXT,
            "purpose": TEXT,
            "scope": SCOPE,
            "stage": STAGE,
            "subject_rule": {"anyOf": [TEXT, OBJECT]},
            "check_ids": _array(TEXT, 0, MAX_CHECKS),
            "required_check_ids": _array(TEXT, 0, MAX_CHECKS),
            "expected_verdict": VERDICT,
            "expected_witness": {"anyOf": [TEXT, OBJECT, {"type": "null"}]},
            "target_values": OBJECT,
        },
        "required": [
            "obligation_id",
            "purpose",
            "scope",
            "stage",
            "subject_rule",
            "check_ids",
            "expected_verdict",
            "expected_witness",
            "target_values",
        ],
        "additionalProperties": False,
    },
    "coverage-entry": _record(
        criterion_id=TEXT,
        scope=SCOPE,
        criterion_plan_status=PLAN_STATUS,
        result=CRITERION_RESULT,
        check_ids=_array(TEXT),
        deferral_ref=NULLABLE_TEXT,
        missing=_array(TEXT),
    ),
    "refusal": _record(
        code=TEXT,
        message=TEXT,
        offending_id=NULLABLE_TEXT,
    ),
    "subject-artifact": _record(
        kind=TEXT,
        platform=TEXT,
        algorithm=TEXT,
        digest_scope=TEXT,
        expected_sha256=NULLABLE_SHA,
    ),
    "subject": _record(
        kind=TEXT,
        label=TEXT,
        source_qualified=BOOL,
        candidate_ref=NULLABLE_TEXT,
        artifact=_ref("subject-artifact"),
    ),
    "observed-artifact": _record(
        kind=TEXT,
        os_arch=TEXT,
        algorithm=TEXT,
        digest_scope=TEXT,
        observed_artifact_sha256=NULLABLE_SHA,
        reason=NULLABLE_TEXT,
        image_details=NULLABLE_OBJECT,
    ),
    "capture": _record(
        capture_id=TEXT,
        role=TEXT,
        rel_path=REL,
        media_type=TEXT,
        size=UINT,
        sha256=SHA,
        optional=BOOL,
    ),
    "check-receipt-v2": _record(
        id=TEXT,
        check_spec_sha256=SHA,
        criterion_ids=_array(TEXT, 0, MAX_CRITERIA),
        required=BOOL,
        started_at=TEXT,
        ended_at=TEXT,
        exit_code={"type": ["integer", "null"]},
        timeout=BOOL,
        output_capped=BOOL,
        expected=OBJECT,
        observed=OBJECT,
        effects=_array(_ref("effect")),
        reported_status=_choice(None, *OUTCOMES),
        status=STATUS,
        reason=NULLABLE_TEXT,
        stdout=_ref("file"),
        stderr=_ref("file"),
    ),
    "report-check": _record(
        id=TEXT,
        required=BOOL,
        status=STATUS,
        criterion_ids=_array(TEXT, 0, MAX_CRITERIA),
        reason=NULLABLE_TEXT,
    ),
    "report-criterion": _record(
        criterion_id=TEXT,
        scope=SCOPE,
        criterion_plan_status=PLAN_STATUS,
        deferral_decision={"anyOf": [TEXT, OBJECT, {"type": "null"}]},
        check_ids=_array(TEXT),
        result=CRITERION_RESULT,
    ),
    "v2-ref": _record(
        role=TEXT,
        producer=TEXT,
        media_type=TEXT,
        locator=TEXT,
        bytes=UINT,
        sha256=SHA,
    ),
    # 17 Public v2 schemas:
    "capabilities": _record(
        schema=_fixed("sensei.qa.capabilities/2.0"),
        cli_version=TEXT,
        schema_digests=SHA_MAP,
        default_profile=TEXT,
        profiles=_array(_ref("profile-descriptor"), 1),
        formats=_fixed([1, 2]),
        canonical_outcomes=_array(STATUS, 1),
        verdicts=_array(VERDICT, 1),
        criterion_plan_statuses=_array(PLAN_STATUS, 1),
        criterion_results=_array(CRITERION_RESULT, 1),
        lineage_statuses=_array(LINEAGE_STATUS, 1),
        cleanup_statuses=_array(CLEANUP_STATUS, 1),
        capture_statuses=_array(CAPTURE_STATUS, 1),
        limits=_ref("limits"),
    ),
    "requirement-inventory": _record(
        schema=_fixed("sensei.qa.inventory/1.0"),
        initiative_id=TEXT,
        criteria=_array(_ref("inventory-criterion"), 1, MAX_CRITERIA),
    ),
    "oracle-draft": _record(
        schema=_fixed("sensei.qa.oracle-draft/1.0"),
        initiative_id=TEXT,
        selected_scope=SCOPE,
        selected_criteria=_array(TEXT, 0, MAX_CRITERIA),
        mappings=_array(OBJECT),
        deferrals=_array(_ref("deferred-criterion"), 0, MAX_CRITERIA),
        decisions=_array(OBJECT),
        checks=_array(_ref("check-design"), 0, 64),
        obligations=_array(_ref("obligation"), 0, MAX_OBLIGATIONS),
        questions=_array(TEXT),
    ),
    "oracle-preview": _record(
        schema=_fixed("sensei.qa.oracle-preview/1.0"),
        design_sha256=SHA,
        initiative_id=TEXT,
        selected_scope=SCOPE,
        coverage=_array(_ref("coverage-entry"), 0, MAX_CRITERIA),
        deferred_work=_array(_ref("deferred-criterion"), 0, MAX_CRITERIA),
        questions=_array(TEXT),
        refusals=_array(_ref("refusal")),
        valid_for_freeze=BOOL,
    ),
    "oracle": _record(
        schema=_fixed("sensei.qa.oracle/1.0"),
        initiative_id=TEXT,
        selected_scope=SCOPE,
        design_sha256=SHA,
        approval_ref=TEXT,
        inventory=_ref("requirement-inventory"),
        selected_criteria=_array(TEXT, 0, MAX_CRITERIA),
        coverage=_array(_ref("coverage-entry"), 0, MAX_CRITERIA),
        deferred_work=_array(_ref("deferred-criterion"), 0, MAX_CRITERIA),
        checks=_array(_ref("check-design"), 0, 64),
        obligations=_array(_ref("obligation"), 0, MAX_OBLIGATIONS),
        decisions=_array(OBJECT),
        policy=OBJECT,
        policy_sha256=SHA,
        catalog=OBJECT,
        catalog_sha256=SHA,
        limits=OBJECT,
    ),
    "oracle-ack": _record(
        schema=_fixed("sensei.qa.oracle-ack/1.0"),
        oracle_sha256=SHA,
        design_sha256=SHA,
        initiative_id=TEXT,
        selected_scope=SCOPE,
        criterion_count=UINT,
        obligation_count=UINT,
        check_count=UINT,
        output_path=NULLABLE_TEXT,
    ),
    "plan-v2": _with_optional(
        _record(
            schema=_fixed("sensei.qa.plan/2.0"),
            oracle_sha256=SHA,
            design_sha256=SHA,
            initiative_id=TEXT,
            obligation_id=TEXT,
            operation_id=TEXT,
            scope=SCOPE,
            stage=STAGE,
            run_key=TEXT,
            task_id=STRING,
            suite=STRING,
            phase=STRING,
            profile_id=TEXT,
            profile_digest=SHA,
            expected_verdict=VERDICT,
            expected_witness={"anyOf": [TEXT, OBJECT, {"type": "null"}]},
            subject=_ref("subject"),
            subject_digest=SHA,
            candidate=_ref("nullable-candidate"),
            baseline_permission=NULLABLE_OBJECT,
            build_evidence_refs=_array(TEXT),
            fixture_digests=FIXTURE_DIGESTS,
            runtime_profile=OBJECT,
            environment=OBJECT,
            environment_sha256=SHA,
            check_ids=_array(TEXT, 1, MAX_CHECKS),
            checks=_array(_ref("bound-check"), 1, MAX_CHECKS),
            criterion_ids=_array(TEXT, 0, MAX_CRITERIA),
            deferred_work=_array(_ref("deferred-criterion"), 0, MAX_CRITERIA),
            limits=OBJECT,
        ),
        formal_obligations=_array(_ref("formal-obligation-ref")),
    ),
    "receipt-v2": _record(
        schema=_fixed("sensei.qa.receipt/2.0"),
        kind=_fixed("qa_report"),
        producer=_fixed("qasensei"),
        run_key=TEXT,
        task_id=STRING,
        suite=STRING,
        workflow_id=TEXT,
        operation_id=TEXT,
        scope=SCOPE,
        stage=STAGE,
        obligation_id=TEXT,
        profile_id=TEXT,
        plan_sha256=SHA,
        oracle_sha256=SHA,
        subject_digest=NULLABLE_SHA,
        source=NULLABLE_OBJECT,
        candidate=_ref("nullable-candidate"),
        candidate_unchanged=BOOL,
        artifact=NULLABLE_OBJECT,
        declared_captures=_array(_ref("capture"), 0, MAX_CAPTURES),
        started_at=TEXT,
        ended_at=TEXT,
        execution_phase=_choice("completed", "pre_dispatch_refused"),
        cleanup_status=CLEANUP_STATUS,
        unresolved_obligations=_array(_ref("unresolved-obligation")),
        checks=_array(_ref("check-receipt-v2"), 1, MAX_CHECKS),
        counts=_ref("counts"),
        verdict=VERDICT,
        error=NULLABLE_TEXT,
    ),
    "manifest-v2": _record(
        schema=_fixed("sensei.qa.manifest/2.0"),
        kind=_fixed("qa_bundle_manifest"),
        plan_sha256=SHA,
        receipt_sha256=SHA,
        artifacts=_array(_ref("file"), 2, MAX_INDEXED),
    ),
    "running-marker-v2": _record(
        schema=_fixed("sensei.qa.marker/2.0"),
        kind=_fixed("qa_run_marker"),
        state=_fixed("running"),
        run_key=TEXT,
        started_at=TEXT,
        plan_sha256=SHA,
    ),
    "complete-marker-v2": _record(
        schema=_fixed("sensei.qa.marker/2.0"),
        kind=_fixed("qa_run_marker"),
        state=_fixed("complete"),
        run_key=TEXT,
        plan_sha256=SHA,
        receipt_sha256=SHA,
        manifest_sha256=SHA,
        ended_at=TEXT,
    ),
    "handoff-v2": _record(
        schema=_fixed("sensei.qa.handoff/2.0"),
        task_id=STRING,
        suite=STRING,
        operation_id=TEXT,
        scope=SCOPE,
        stage=STAGE,
        obligation_id=TEXT,
        plan_sha256=SHA,
        oracle_sha256=SHA,
        subject_digest=SHA,
        expected_artifact_sha256=NULLABLE_SHA,
        trusted_policy_sha256=SHA,
        trusted_policy=NULLABLE_OBJECT,
        candidate=_ref("nullable-candidate"),
        expected_verdict=VERDICT,
    ),
    "build-receipt": _record(
        schema=_fixed("sensei.code.build-receipt/1.0"),
        producer=TEXT,
        operation_id=TEXT,
        receipt_id=TEXT,
        plan_sha256=SHA,
        revision=TEXT,
        scope=SCOPE,
        stage=STAGE,
        repository=ABS,
        base_commit=OID,
        commit=OID,
        tree=OID,
        diff_sha256=SHA,
        recipe_sha256=SHA,
        materials_sha256=SHA,
        builder_id=TEXT,
        builder_profile=TEXT,
        platform=TEXT,
        output_kind=TEXT,
        digest_algorithm=TEXT,
        digest_scope=TEXT,
        output_sha256=SHA,
        authenticated=BOOL,
        attestation_ref=TEXT,
        created_at=TEXT,
    ),
    "report-v2": _with_optional(
        _record(
            schema=_fixed("sensei.qa.report/2.0"),
            kind=_fixed("qa_report"),
            producer=_fixed("qasensei"),
            run_key=TEXT,
            task_id=STRING,
            suite=STRING,
            workflow_id=TEXT,
            operation_id=TEXT,
            scope=SCOPE,
            stage=STAGE,
            obligation_id=TEXT,
            profile_id=TEXT,
            plan_sha256=SHA,
            oracle_sha256=SHA,
            subject_digest=NULLABLE_SHA,
            source=NULLABLE_OBJECT,
            artifact=NULLABLE_OBJECT,
            artifact_match=NULLABLE_BOOL,
            lineage_status=LINEAGE_STATUS,
            lineage_verified=BOOL,
            lineage_reason=NULLABLE_TEXT,
            source_qualified=BOOL,
            build_ref=NULLABLE_TEXT,
            conflicts=_array(TEXT),
            provenance=OBJECT,
            execution_status=EXECUTION_STATUS,
            evidence_integrity=_fixed("passed"),
            cleanup_status=CLEANUP_STATUS,
            unresolved_obligations=_array(_ref("unresolved-obligation")),
            optional_captures_status=CAPTURE_STATUS,
            capture_notices=_array(TEXT),
            missing_proof=_array(TEXT),
            next_unresolved_action=NULLABLE_TEXT,
            criteria=_array(_ref("report-criterion"), 0, MAX_CRITERIA),
            checks=_array(_ref("report-check"), 1, MAX_CHECKS),
            counts=_ref("counts"),
            criterion_counts=_ref("criterion-counts"),
            verdict=VERDICT,
            error=NULLABLE_TEXT,
        ),
        formal_obligations=_array(_ref("formal-obligation-ref")),
    ),
    "export-v2": _with_optional(
        _record(
            schema=_fixed("sensei.qa/2.0"),
            task_id=STRING,
            suite=STRING,
            workflow_id=TEXT,
            run_key=TEXT,
            operation_id=TEXT,
            scope=SCOPE,
            stage=STAGE,
            obligation_id=TEXT,
            plan_sha256=SHA,
            oracle_sha256=SHA,
            subject_digest=NULLABLE_SHA,
            observed_artifact_sha256=NULLABLE_SHA,
            artifact_match=NULLABLE_BOOL,
            lineage_status=LINEAGE_STATUS,
            lineage_verified=BOOL,
            source_qualified=BOOL,
            cleanup_status=CLEANUP_STATUS,
            optional_captures_status=CAPTURE_STATUS,
            counts=_ref("counts"),
            criterion_counts=_ref("criterion-counts"),
            verdict=VERDICT,
            execution_status=EXECUTION_STATUS,
            evidence_integrity=_fixed("passed"),
            top_level_ref_count={"type": "integer", "minimum": 1, "maximum": MAX_TOP_LEVEL_REFS},
            report_ref=_ref("v2-ref"),
            manifest_ref=_ref("v2-ref"),
            receipt_ref=_ref("v2-ref"),
            marker_ref=_ref("v2-ref"),
            dependencies=_array(_ref("v2-ref"), 0, 12),
        ),
        formal_obligations=_array(_ref("formal-obligation-ref")),
    ),
    "verification-v2": _record(
        schema=_fixed("sensei.qa.verification/2.0"),
        original_export_sha256=SHA,
        original_report_sha256=SHA,
        run_key=TEXT,
        operation_id=TEXT,
        stage=STAGE,
        subject_digest=NULLABLE_SHA,
        expected_subject_sha256=NULLABLE_SHA,
        observed_artifact_sha256=NULLABLE_SHA,
        build_ref=NULLABLE_TEXT,
        policy_id=NULLABLE_TEXT,
        artifact_match=NULLABLE_BOOL,
        lineage_status=LINEAGE_STATUS,
        lineage_verified=BOOL,
        lineage_reason=NULLABLE_TEXT,
        conflicts=_array(TEXT),
        source_qualified=BOOL,
        created_at=TEXT,
    ),
    "service-handle": _record(
        schema=_fixed(HANDLE_SCHEMA),
        run_id=TEXT,
        operation_id=TEXT,
        subject_digest=SHA,
        generation=POS_INT,
        origin=LOOPBACK_ORIGIN,
        app_instance_id=TEXT,
        datastore_instance_id=TEXT,
        datastore_start_identity=TEXT,
        volume_id=TEXT,
        image_digest=SHA,
        platform=TEXT,
        scope=SCOPE,
        readiness_proof_sha256=SHA,
        created_at=TEXT,
        deadline_monotonic=NUMBER,
        status=_choice(*HANDLE_STATUSES),
    ),
    "installed-package-profile": {
        "type": "object",
        "properties": {
            "wheel_path": ABS,
            "lock_path": ABS,
            "dist_name": {"type": "string", "pattern": r"^[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?$"},
            "version": TEXT,
            "module_name": {"type": "string", "pattern": r"^[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*$"},
            "entry_point": {"type": "string", "pattern": r"^[A-Za-z0-9][A-Za-z0-9._-]*$"},
            "expected_wheel_sha256": SHA,
            "expected_wheel_size": {"type": "integer", "minimum": 1, "maximum": 67108864},
            "extra_wheels": _array(ABS, high=16),
            "install_timeout_seconds": {"type": "number", "minimum": 0.1, "maximum": 60.0},
            "boot_timeout_seconds": {"type": "number", "minimum": 0.1, "maximum": 10.0},
            "op_timeout_seconds": {"type": "number", "minimum": 0.1, "maximum": 15.0},
            "teardown_timeout_seconds": {"type": "number", "minimum": 0.1, "maximum": 15.0},
            "wall_timeout_seconds": {"type": "number", "minimum": 1.0, "maximum": 120.0},
            "private_root_parent": ABS,
            "journal_path": ABS,
            "allow_shell": {"const": False},
        },
        "required": ["wheel_path", "lock_path", "dist_name", "version", "module_name", "entry_point"],
        "additionalProperties": False,
    },
    "container-service-profile": {
        "type": "object",
        "properties": {
            "profile_id": {"const": "container-service/1"},
            "image_digest": SHA,
            "platform": TEXT,
            "run_id": TEXT,
            "owner_nonce": TEXT,
            "journal_path": TEXT,
            "budgets": _record(
                load_seconds={"type": "integer", "minimum": 1},
                start_seconds={"type": "integer", "minimum": 1},
                readiness_seconds={"type": "integer", "minimum": 1},
                assertions_seconds={"type": "integer", "minimum": 1},
                replacement_seconds={"type": "integer", "minimum": 1},
                teardown_seconds={"type": "integer", "minimum": 1},
                total_seconds={"type": "integer", "minimum": 1},
            ),
            "container_hardening": _record(
                user=TEXT,
                cap_drop=TEXT,
                no_new_privileges=BOOL,
                read_only=BOOL,
                tmpfs=TEXT,
                cpus=TEXT,
                memory=TEXT,
                pids_limit=TEXT,
            ),
        },
        "required": [
            "profile_id",
            "image_digest",
            "platform",
            "run_id",
            "owner_nonce",
            "journal_path",
            "budgets",
            "container_hardening",
        ],
        "additionalProperties": False,
    },
    "browser-journey-profile": {
        "title": "QA-Sensei browser-journey/1 action and assertion record",
        "type": "object",
        "properties": {
            "profile_id": {"const": "browser-journey/1"},
            "include_replace": BOOL,
            "note_text": TEXT,
            "confirmation_text": TEXT,
            "routes": _record(
                health={"type": "string", "pattern": r"^/[^\\]*$"},
                save={"type": "string", "pattern": r"^/[^\\]*$"},
                reopen={"type": "string", "pattern": r"^/[^\\]*$"},
            ),
            "actions": {
                "type": "array",
                "minItems": 1,
                "items": {
                    "type": "object",
                    "properties": {
                        "action": {
                            "enum": [
                                "navigate",
                                "fill",
                                "submit_once",
                                "assert_visible_text",
                                "capture_id",
                                "reload",
                                "reopen_route",
                                "replace_service",
                                "close_context",
                                "open_clean_context",
                            ]
                        },
                        "route": {"type": "string", "pattern": r"^/[^\\]*$"},
                        "target": TEXT,
                        "value": STRING,
                    },
                    "required": ["action"],
                    "additionalProperties": False,
                },
            },
            "reopen_assertion": _record(
                found=BOOL,
                same_id=BOOL,
                text=NULLABLE_TEXT,
            ),
        },
        "required": ["profile_id", "include_replace", "note_text", "confirmation_text", "routes"],
        "additionalProperties": False,
    },
    "source-subject-v2": _record(
        schema=_fixed("sensei.source-subject/2.0"),
        repository_id={
            "type": "string",
            "minLength": 1,
            "pattern": (
                r"^(?:(?:https?|ssh|git)://(?:[A-Za-z0-9._-]+@)?[A-Za-z0-9._-]+"
                r"(?::[0-9]{1,5})?(?:/[A-Za-z0-9._-]+)+|"
                r"git@[A-Za-z0-9.-]+:[A-Za-z0-9._-]+(?:/[A-Za-z0-9._-]+)*|"
                r"[A-Za-z0-9][A-Za-z0-9._-]*(?:/[A-Za-z0-9][A-Za-z0-9._-]*)+)$"
            ),
        },
        base_commit=OID,
        merge_base_commit=OID,
        commit=OID,
        tree=OID,
        diff_sha256=SHA,
        dirty=_fixed(False),
        untracked_sha256=SHA,
    ),
    "verification-contract-v2": _record(
        schema=_fixed("sensei.verification-contract/2.0"),
        policy_sha256=SHA,
        suite_id=TEXT,
        oracle_sha256=SHA,
        fixture_sha256=SHA,
        required_roles={
            "type": "array",
            "items": _choice("code", "manager", "qa", "review"),
            "minItems": 1,
            "maxItems": 4,
            "uniqueItems": True,
        },
    ),
    "execution-binding-v2": _record(
        schema=_fixed("sensei.execution-binding/2.0"),
        component=_choice("manager", "code", "qa", "review"),
        execution_id=TEXT,
        workspace_digest=SHA,
        environment_sha256=SHA,
        tool_version=TEXT,
        generation_profile=TEXT,
    ),
    "candidate-v2": _record(
        schema=_fixed("sensei.candidate/2.0"),
        source_subject=_ref("source-subject-v2"),
        source_subject_sha256=SHA,
        verification_contract=_ref("verification-contract-v2"),
        verification_contract_sha256=SHA,
        portable_identity_sha256=SHA,
        execution_binding=_ref("execution-binding-v2"),
        execution_binding_sha256=SHA,
        v1_projection_sha256=NULLABLE_SHA,
    ),
    # Epic #53 planner foundation schemas (#54):
    "planner-route": _planner_route(_NATIVE_CONTROLS),
    "planner-stage-route": _planner_route(_STAGE_CONTROLS),
    "planner-config": {
        "type": "object",
        "properties": {
            "schema": _fixed("sensei.qa.planner-config/1.0"),
            "default_route": _ref("planner-route"),
            "stage_overrides": {
                "type": "object",
                "propertyNames": _choice(
                    "acceptance",
                    "verification",
                    "integration",
                    "formal",
                    "failure-analysis",
                ),
                "additionalProperties": {"anyOf": [
                    _ref("planner-stage-route"),
                    {
                        "type": "object", "minProperties": 1, "additionalProperties": False,
                        "properties": _STAGE_CONTROLS,
                    },
                ]},
            },
        },
        "required": ["schema", "default_route"],
        "additionalProperties": False,
    },
    "stage-subject": _record(
        repo=TEXT,
        base={"anyOf": [OID, _fixed("none")]},
        head={"anyOf": [OID, {"type": "null"}]},
        source_id=TEXT,
        content_sha256=SHA,
    ),
    "stage-upstream-ref": _record(
        artifact_id=TEXT,
        artifact_digest=SHA,
        projection_digest=SHA,
    ),
    "stage-method-ref": _record(
        method_id=TEXT,
        version=TEXT,
        pin_sha256=SHA,
        role=TEXT,
        passive_only=BOOL,
        included=BOOL,
        reason=TEXT,
    ),
    "stage-usage": _record(
        input_tokens={"type": ["integer", "null"], "minimum": 0},
        output_tokens={"type": ["integer", "null"], "minimum": 0},
        total_tokens={"type": ["integer", "null"], "minimum": 0},
        cost_usd={"type": ["number", "null"], "minimum": 0},
        known=BOOL,
    ),
    "stage-reasoning-receipt": _record(
        profile=_fixed("openai.chat.text.v1"),
        catalog_schema=_fixed("sensei.provider-capability-catalog/1"),
        catalog_sha256=SHA,
        status=_fixed("documented-contract-not-live-qualified"),
        reasoning_effort=_choice("none", "minimal", "low", "medium", "high", "xhigh", "max"),
    ),
    "planner-budget-values": _BUDGET_VALUES,
    "stage-execution": _record(
        profile_sha256=SHA,
        budget=_record(
            requested=_with_optional(_record(), **_BUDGET_FIELDS),
            effective=_ref("planner-budget-values"),
            sources=_record(**dict.fromkeys(_BUDGET_FIELDS, TEXT)),
            defaults=_ref("planner-budget-values"),
            artifact_bytes=POS_INT,
        ),
        available_calls=UINT,
        finish_reasons=_array(TEXT),
        packet_digests=_array(SHA),
        batch_digests=_array(SHA, 1),
        result_digests=_array(SHA),
        next_batch={"anyOf": [POS_INT, {"type": "null"}]},
    ),
    "stage-route-receipt": _with_optional(
        _record(
            provider=TEXT,
            requested_model=TEXT,
            observed_model=TEXT,
            base_url_host=STRING,
            calls=UINT,
            repair_attempts=UINT,
            usage=_ref("stage-usage"),
            mode=_choice("live", "replay", "mock"),
        ),
        reasoning=_ref("stage-reasoning-receipt"),
        execution=_ref("stage-execution"),
    ),
    "stage-sanitization": _record(
        policy_id=TEXT,
        sanitizer_id=TEXT,
        sanitizer_version=TEXT,
        categories_checked=_array(TEXT),
        replacements_count=UINT,
        fields_replaced_count=UINT,
        status=_choice("applied", "clean", "not_applied", "failed"),
    ),
    "stage-input": _record(
        schema=_choice(
            "sensei.qa.stage-input/1.0",
            "sensei.qa.acceptance-input/1.0",
            "sensei.qa.verification-input/1.0",
            "sensei.qa.integration-input/1.0",
            "sensei.qa.formal-input/1.0",
            "sensei.qa.failure-analysis-input/1.0",
        ),
        request_id=TEXT,
        stage=TEXT,
        subject=_ref("stage-subject"),
        request_digest=SHA,
        upstream=_array(_ref("stage-upstream-ref")),
        projection_spec=_record(
            allowlist=_array(TEXT, 1),
            source_schema=TEXT,
        ),
        prompt_version=TEXT,
        qualified_methods=_array(_ref("stage-method-ref")),
        payload=OBJECT,
        status=_choice("ready", "blocked"),
    ),
    "stage-output": _with_optional(
        _record(
            schema=_fixed("sensei.qa.stage-output/1.0"),
            stage=TEXT,
            request_id=TEXT,
            operation_id=TEXT,
            attempt_id=TEXT,
            subject=_ref("stage-subject"),
            upstream=_array(_ref("stage-upstream-ref")),
            parent_artifact_digest=NULLABLE_SHA,
            projected_input_digest=SHA,
            input_digest=SHA,
            output_digest=SHA,
            prompt_version=TEXT,
            approved_methods=_array(_ref("stage-method-ref")),
            route=_ref("stage-route-receipt"),
            sanitization=_ref("stage-sanitization"),
            status=_choice("completed", "hold", "clarification_required", "not_applicable", "failed"),
            hold_reasons=_array(TEXT),
            limitations=_array(TEXT),
            payload_schema=TEXT,
            payload=NULLABLE_OBJECT,
            artifact_digest=SHA,
        ),
        advisory_only=_fixed(True),
        verdict_mutated=_fixed(False),
        native_verdict=TEXT,
        export_digest=SHA,
    ),
    # Acceptance Analyst (#55):
    "acceptance-criterion": _record(
        criterion_id=TEXT,
        requirement_ids=_array(TEXT),
        origin=_choice("owner_requirement", "inferred_addition"),
        mandatory=BOOL,
        summary=TEXT,
        pass_condition=TEXT,
        fail_condition=TEXT,
        waivable=BOOL,
    ),
    "acceptance-question": _record(
        question_id=TEXT,
        requirement_id=NULLABLE_TEXT,
        question=TEXT,
        blocking=BOOL,
        owner=TEXT,
    ),
    "acceptance-plan": _record(
        schema=_fixed("sensei.qa.acceptance-plan/1.0"),
        story_id=TEXT,
        revision=POS_INT,
        prior_revision_digest=NULLABLE_SHA,
        ambiguity_status=_choice("clear", "clarification_required"),
        independence_statement=_record(
            isolated_from_candidate=BOOL,
            limitations=_array(TEXT),
        ),
        criteria=_array(_ref("acceptance-criterion"), 1, MAX_CRITERIA),
        scope_exclusions=_array(TEXT),
        unresolved_questions=_array(_ref("acceptance-question")),
    ),
    # Verification Designer (#56):
    "verification-negative-control": _record(
        description=TEXT,
        discriminating_observable=OBJECT,
    ),
    "verification-check": _record(
        check_id=TEXT,
        criterion_ids=_array(TEXT, 1, MAX_CRITERIA),
        level=_choice("unit", "contract", "component", "integration", "end_to_end"),
        profile=TEXT,
        proof_tier=_choice("required", "optional"),
        fixture_ref=TEXT,
        independent_observable=TEXT,
        expected_observable=OBJECT,
        negative_control=_ref("verification-negative-control"),
        evidence_type=_choice(
            "structured_observation",
            "persisted_state",
            "http_response",
            "browser_assertion",
            "cli_json_stdout",
            "capture_artifact",
        ),
        inconclusive_disposition=_choice("hold", "incomplete_fail_closed"),
        clarification_owner=TEXT,
    ),
    "verification-plan": _record(
        schema=_fixed("sensei.qa.verification-plan/1.0"),
        story_id=TEXT,
        acceptance_revision=POS_INT,
        parent_artifact_digest=SHA,
        checks=_array(_ref("verification-check"), 1, MAX_CHECKS),
        boundary_obligations=_array(TEXT),
        risk_selection=NULLABLE_OBJECT,
    ),
    # Risk-based optional selection (#60):
    "risk-deprioritized": _record(
        check_id=TEXT,
        risk_score=UINT,
        estimated_cost_seconds=UINT,
        reason=TEXT,
    ),
    "risk-selection": _record(
        schema=_fixed("sensei.qa.risk-selection/1.0"),
        story_id=TEXT,
        status=_choice("selected", "hold"),
        hold_reasons=_array(TEXT),
        tie_break_rule=TEXT,
        budget_seconds={"type": ["integer", "null"], "minimum": 0},
        estimated_mandatory_cost_seconds=UINT,
        estimated_optional_cost_seconds=UINT,
        selected_mandatory_check_ids=_array(TEXT),
        selected_optional_check_ids=_array(TEXT),
        deprioritized_optional=_array(_ref("risk-deprioritized")),
        ignored_mandatory_waive_attempts=_array(TEXT),
        unknowns=_array(TEXT),
        selection_digest=SHA,
    ),
    # Integration Designer (#57):
    "integration-step": _record(
        step_id=TEXT,
        action=TEXT,
        target=TEXT,
        criterion_ids=_array(TEXT, 1, MAX_CRITERIA),
        expected_effect=TEXT,
    ),
    "integration-failure-control": _record(
        control_type=TEXT,
        description=TEXT,
        fails_when=TEXT,
    ),
    "integration-scenario": _record(
        scenario_id=TEXT,
        criterion_ids=_array(TEXT, 1, MAX_CRITERIA),
        profile=TEXT,
        stage=_choice("pre_merge", "landed"),
        steps=_array(_ref("integration-step"), 1),
        boundary_assertions=_array(TEXT),
        failure_restart_control=_ref("integration-failure-control"),
        preserves_unrelated_data=BOOL,
        evidence_types=_array(TEXT),
    ),
    "integration-plan": _record(
        schema=_fixed("sensei.qa.integration-plan/1.0"),
        story_id=TEXT,
        applicability=_choice("applicable", "not_applicable"),
        not_applicable_reason=NULLABLE_TEXT,
        parent_artifact_digest=SHA,
        stage_scope=_choice("pre_merge", "landed", "both"),
        components=_array(TEXT),
        setup_steps=_array(TEXT),
        scenarios=_array(_ref("integration-scenario")),
        cleanup_steps=_array(TEXT),
    ),
    # Compiler manifest (#58, #76):
    "compiled-integration-scenario": _record(
        scenario_id=TEXT,
        check_id=TEXT,
        profile=TEXT,
        stage=_choice("pre_merge", "landed"),
        criterion_ids=_array(TEXT, 1),
        boundary_assertions_sha256=SHA,
        failure_restart_control_sha256=SHA,
    ),
    "formal-obligation-ref": _record(
        plan_id=TEXT,
        criterion_id=TEXT,
        plan_digest=SHA,
        checker_id=TEXT,
        required=BOOL,
        representation=_choice("abstract_model", "implementation"),
        decision_ref=TEXT,
    ),
    "workflow-provenance": _record(
        recipe_id=TEXT,
        overlay_applied=BOOL,
        overlay_sha256=NULLABLE_SHA,
        effective_recipe_sha256=SHA,
        workflow_manifest_sha256=SHA,
        specialist_digests=SHA_MAP,
        advisory_only=_fixed(True),
    ),
    "compile-manifest": _with_optional(
        _record(
            schema=_fixed("sensei.qa.compile-manifest/1.0"),
            story_id=TEXT,
            acceptance_artifact_digest=SHA,
            acceptance_revision=POS_INT,
            verification_artifact_digest=SHA,
            integration_artifact_digest=NULLABLE_SHA,
            integration_status=TEXT,
            compiled_integration_check_ids=_array(TEXT),
            compiled_integration_scenarios=_array(_ref("compiled-integration-scenario")),
            formal_obligations=_array(_ref("formal-obligation-ref")),
            inventory_sha256=SHA,
            draft_sha256=SHA,
            design_sha256=SHA,
            operator_approval_required=BOOL,
            auto_approved=BOOL,
        ),
        workflow_provenance=_ref("workflow-provenance"),
    ),
    # Formal verification lane (#59):
    "formal-plan": _record(
        schema=_fixed("sensei.qa.formal-plan/1.0"),
        plan_id=TEXT,
        criterion_id=TEXT,
        requested=BOOL,
        required=BOOL,
        representation=_choice("abstract_model", "implementation"),
        correspondence_verified=BOOL,
        variables=OBJECT,
        assumptions=_array(TEXT),
        transition=OBJECT,
        claim=TEXT,
        independent_review=_record(
            reviewed=BOOL,
            translation_checked=BOOL,
            non_vacuity_checked=BOOL,
            reviewer=TEXT,
        ),
    ),
    "formal-result": _with_optional(
        _record(
            schema=_fixed("sensei.qa.formal-result/1.0"),
            plan_id=TEXT,
            criterion_id=TEXT,
            plan_digest=SHA,
            checker_id=TEXT,
            checker_version=TEXT,
            status=_choice(
                "proved_under_assumptions",
                "no_counterexample_within_bounds",
                "counterexample",
                "unknown_timeout",
                "unsupported",
                "not_requested",
            ),
            required=BOOL,
            gate_hold=BOOL,
            representation=_choice("abstract_model", "implementation"),
            correspondence_verified=BOOL,
            implementation_proof_claimed=BOOL,
            states_checked=UINT,
            counterexample=NULLABLE_OBJECT,
            reason=NULLABLE_TEXT,
            replaces_behavioral_qa=BOOL,
        ),
        subject_digest=NULLABLE_SHA,
        oracle_sha256=NULLABLE_SHA,
    ),
    # Failure analyst (#61):
    "failure-hypothesis": _record(
        label=TEXT,
        explanation=TEXT,
    ),
    "failure-explanation": _record(
        schema=_fixed("sensei.qa.failure-explanation/1.0"),
        native_verdict=VERDICT,
        advisory_only=BOOL,
        verdict_mutated=BOOL,
        category=_choice(
            "product_mismatch",
            "missing_proof",
            "unsupported_profile",
            "environment_failure",
            "unresolved_cleanup",
            "indeterminate",
        ),
        observed_failure=TEXT,
        evidence_refs=_array(TEXT),
        hypotheses=_array(_ref("failure-hypothesis"), 1),
        uncertainty=TEXT,
        next_action=TEXT,
        owner=TEXT,
    ),
}

PUBLIC_V2 = (
    "capabilities",
    "requirement-inventory",
    "oracle-draft",
    "oracle-preview",
    "oracle",
    "oracle-ack",
    "plan-v2",
    "receipt-v2",
    "manifest-v2",
    "running-marker-v2",
    "complete-marker-v2",
    "handoff-v2",
    "build-receipt",
    "report-v2",
    "export-v2",
    "verification-v2",
    "service-handle",
    "installed-package-profile",
    "container-service-profile",
    "browser-journey-profile",
    "source-subject-v2",
    "verification-contract-v2",
    "execution-binding-v2",
    "candidate-v2",
    "planner-config",
    "stage-input",
    "stage-output",
    "acceptance-plan",
    "verification-plan",
    "risk-selection",
    "integration-plan",
    "compile-manifest",
    "formal-plan",
    "formal-result",
    "failure-explanation",
)


def standalone_v2(name):
    """Build a standalone Draft 2020-12 schema with local $defs only."""
    if name not in DEFS_V2:
        raise KeyError(f"unknown v2 schema: {name}")
    definitions = {}

    def include(node):
        if isinstance(node, list):
            for item in node:
                include(item)
        elif isinstance(node, dict):
            if "$ref" in node:
                key = node["$ref"].split("/")[-1]
                if key not in definitions:
                    definitions[key] = DEFS_V2[key]
                    include(DEFS_V2[key])
            else:
                for value in node.values():
                    include(value)

    schema = DEFS_V2[name]
    include(schema)
    result = {
        "$schema": DIALECT,
        "$id": f"urn:qasensei:schema:2.0:{name}",
        "$comment": (
            "Native JSON uses UTF-8, unique keys, finite numbers, and integer tokens for integer fields. "
            "The CLI additionally enforces byte limits, linked records, digests, and execution identity."
        ),
        **schema,
    }
    if definitions:
        result["$defs"] = definitions
    return result


def schema_digests_v2():
    """Return {schema_name: sha256} for the exact packaged .schema.json bytes."""
    digests = {}
    fallback_dir = Path(__file__).resolve().parent.parent / "qasensei_contracts" / "v2"
    pkg_dir = None
    try:
        pkg_dir = resources.files("qasensei_contracts.v2")
    except Exception:
        pkg_dir = None
    for name in sorted(PUBLIC_V2):
        filename = f"{name}.schema.json"
        data = None
        if pkg_dir is not None:
            candidate = pkg_dir.joinpath(filename)
            if candidate.is_file():
                data = candidate.read_bytes()
        if data is None:
            data = (fallback_dir / filename).read_bytes()
        digests[name] = sha256_bytes(data)
    return digests


class InvalidV2(ValueError):
    """A JSON value does not satisfy a QA-Sensei v2 structural contract."""


_TYPES = {
    "object": (dict,),
    "array": (list,),
    "string": (str,),
    "boolean": (bool,),
    "integer": (int,),
    "number": (int, float),
    "null": (type(None),),
}


def validate_v2(name, value):
    """Validate `value` against `DEFS_V2[name]` using stdlib only."""
    if name not in DEFS_V2:
        raise InvalidV2(f"unknown v2 schema: {name}")
    _validate(DEFS_V2[name], value, name)
    return value


def _validate(schema, value, path):
    if "$ref" in schema:
        return _validate(DEFS_V2[schema["$ref"].split("/")[-1]], value, path)
    if "anyOf" in schema:
        last_error = None
        for branch in schema["anyOf"]:
            try:
                _validate(branch, value, path)
                return
            except InvalidV2 as exc:
                last_error = exc
        raise InvalidV2(f"{path} did not match any allowed schema ({last_error})")
    kinds = schema.get("type", [])
    if isinstance(kinds, str):
        kinds = [kinds]
    if kinds and not any(type(value) in _TYPES[kind] for kind in kinds):
        raise InvalidV2(f"{path} has an invalid type")
    if "const" in schema:
        literal = schema["const"]
        if type(value) is not type(literal) or value != literal:
            raise InvalidV2(f"{path} has an invalid constant")
    if "enum" in schema and value not in schema["enum"]:
        raise InvalidV2(f"{path} has an unsupported value")
    if type(value) in (int, float):
        if (
            (isinstance(value, float) and not math.isfinite(value))
            or ("minimum" in schema and value < schema["minimum"])
            or ("maximum" in schema and value > schema["maximum"])
        ):
            raise InvalidV2(f"{path} is out of range")
    if isinstance(value, str):
        if (
            len(value) < schema.get("minLength", 0)
            or ("maxLength" in schema and len(value) > schema["maxLength"])
            or ("pattern" in schema and not re.search(schema["pattern"], value))
        ):
            raise InvalidV2(f"{path} is an invalid string")
    if isinstance(value, list):
        if (
            len(value) < schema.get("minItems", 0)
            or ("maxItems" in schema and len(value) > schema["maxItems"])
        ):
            raise InvalidV2(f"{path} has an invalid length")
        prefix = schema.get("prefixItems", [])
        seen = set() if schema.get("uniqueItems") else None
        for idx, item in enumerate(value):
            child = prefix[idx] if idx < len(prefix) else schema.get("items", {})
            _validate(child, item, f"{path}[{idx}]")
            if seen is not None:
                key = canon_no_lf(item)
                if key in seen:
                    raise InvalidV2(f"{path} contains duplicate items")
                seen.add(key)
    if isinstance(value, dict):
        if len(value) < schema.get("minProperties", 0):
            raise InvalidV2(f"{path} has too few properties")
        properties = schema.get("properties", {})
        missing = set(schema.get("required", ())) - value.keys()
        if missing:
            raise InvalidV2(f"{path} has missing properties: {sorted(missing)}")
        additional = schema.get("additionalProperties", True)
        extra_keys = value.keys() - properties.keys()
        if additional is False and extra_keys:
            raise InvalidV2(f"{path} has unexpected properties: {sorted(extra_keys)}")
        prop_names = schema.get("propertyNames")
        if prop_names is not None:
            for key in value:
                _validate(prop_names, key, f"{path}.<key:{key}>")
        for field, child in properties.items():
            if field in value:
                _validate(child, value[field], f"{path}.{field}")
        if isinstance(additional, dict):
            for field in extra_keys:
                _validate(additional, value[field], f"{path}.{field}")


def _emit_schemas():
    directory = Path(__file__).resolve().parent.parent / "qasensei_contracts" / "v2"
    directory.mkdir(parents=True, exist_ok=True)
    for name in PUBLIC_V2:
        text = json.dumps(standalone_v2(name), indent=2, ensure_ascii=False)
        (directory / f"{name}.schema.json").write_text(text + "\n", encoding="utf-8")


if __name__ == "__main__":
    _emit_schemas()
