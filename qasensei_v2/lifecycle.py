"""Shared #20 <-> #23 service lifecycle contract and verification helpers."""
from typing import Protocol, runtime_checkable

from .common import QAError, S64, is_int, valid_loopback_origin

HANDLE_SCHEMA = "sensei.qa.service-handle/1.0"
HANDLE_STATUSES = ("active", "invalidated", "released")


class LifecycleError(QAError):
    """Raised when a service lifecycle contract or replacement invariant fails."""


@runtime_checkable
class LifecycleController(Protocol):
    """Minimal typed interface exposed by #20 (`container-service/1`) to #23 (`browser-journey/1`)."""

    def start_service(self, *, run_id, operation_id, subject_digest, scope, image_digest,
                      platform, deadline_monotonic, fixture_config=None):
        ...

    def replace_service(self, handle, *, deadline_monotonic):
        ...

    def teardown(self, handle, *, deadline_monotonic):
        ...

    def reconcile(self, journal_path):
        ...


def verify_handle_contract(
    handle,
    *,
    expected_run_id=None,
    expected_operation_id=None,
    expected_subject_digest=None,
    expected_image_digest=None,
    expected_platform=None,
    expected_scope=None,
    require_active=True,
    min_generation=1,
):
    if not isinstance(handle, dict):
        raise LifecycleError("service handle must be an object", code="invalid_handle")
    if handle.get("schema") != HANDLE_SCHEMA:
        raise LifecycleError("unsupported service handle schema", code="invalid_handle")
    required = (
        "schema",
        "run_id",
        "operation_id",
        "subject_digest",
        "generation",
        "origin",
        "app_instance_id",
        "datastore_instance_id",
        "datastore_start_identity",
        "volume_id",
        "image_digest",
        "platform",
        "scope",
        "readiness_proof_sha256",
        "created_at",
        "deadline_monotonic",
        "status",
    )
    missing = set(required) - set(handle.keys())
    extra = set(handle.keys()) - set(required)
    if missing or extra:
        raise LifecycleError(
            "service handle has missing or unexpected fields",
            code="invalid_handle",
            details={"missing": sorted(missing), "extra": sorted(extra)},
        )
    if handle["status"] not in HANDLE_STATUSES:
        raise LifecycleError("invalid service handle status", code="invalid_handle")
    if require_active and handle["status"] != "active":
        raise LifecycleError(
            f"service handle is not active ({handle['status']})",
            code="handle_not_active",
        )
    if not is_int(handle["generation"]) or handle["generation"] < min_generation:
        raise LifecycleError("invalid service handle generation", code="generation_mismatch")
    if not valid_loopback_origin(handle["origin"]):
        raise LifecycleError(
            "service handle origin must be http://127.0.0.1:<port>",
            code="invalid_origin",
        )
    for sha_field in ("subject_digest", "image_digest", "readiness_proof_sha256"):
        if not isinstance(handle[sha_field], str) or not S64.fullmatch(handle[sha_field]):
            raise LifecycleError(
                f"service handle {sha_field} must be a 64-hex sha256",
                code="invalid_handle",
            )
    checks = (
        ("run_id", expected_run_id),
        ("operation_id", expected_operation_id),
        ("subject_digest", expected_subject_digest),
        ("image_digest", expected_image_digest),
        ("platform", expected_platform),
        ("scope", expected_scope),
    )
    for field, expected in checks:
        if expected is not None and handle[field] != expected:
            raise LifecycleError(
                f"service handle {field} mismatch",
                code="handle_identity_mismatch",
                details={"field": field},
            )
    return handle


def verify_replacement_transition(before, after):
    """Enforce #20/#23 replacement proof invariants."""
    verify_handle_contract(before, require_active=False)
    verify_handle_contract(after, require_active=True, min_generation=before["generation"] + 1)
    if before["status"] != "invalidated":
        raise LifecycleError(
            "previous service handle must be invalidated before replacement succeeds",
            code="previous_handle_still_active",
        )
    for field in ("run_id", "operation_id", "subject_digest", "image_digest", "platform", "scope"):
        if before[field] != after[field]:
            raise LifecycleError(
                f"replacement changed immutable handle field: {field}",
                code="replacement_identity_changed",
                details={"field": field},
            )
    if after["generation"] != before["generation"] + 1:
        raise LifecycleError(
            "replacement generation must increment by exactly 1",
            code="replacement_generation_invalid",
        )
    if after["app_instance_id"] == before["app_instance_id"]:
        raise LifecycleError(
            "replacement did not create a new app instance",
            code="same_app_instance",
        )
    for field in ("datastore_instance_id", "datastore_start_identity", "volume_id"):
        if after[field] != before[field]:
            raise LifecycleError(
                f"replacement mutated persistent store field: {field}",
                code="datastore_changed",
                details={"field": field},
            )
    return True
