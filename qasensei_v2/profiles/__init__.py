"""Profile registry, discovery, and capabilities v2 payload for QA-Sensei."""
from copy import deepcopy
import importlib.util
import shutil
import sys

from .. import __version__
from ..common import (
    CAP,
    CAPTURE_STATUSES,
    CLEANUP_STATUSES,
    CRITERION_PLAN_STATUSES,
    CRITERION_RESULTS,
    DESIGN_CAP,
    LINEAGE_STATUSES,
    MAX_CAPTURES,
    MAX_CAPTURE_BYTES,
    MAX_CAPTURE_TOTAL_BYTES,
    MAX_CHECKS,
    MAX_CRITERIA,
    MAX_INDEXED,
    MAX_OBLIGATIONS,
    MAX_TOP_LEVEL_REFS,
    OBS_CAP,
    OUTCOMES,
    PLAN_CAP,
    QAError,
    VERDICTS,
)
from ..contracts import schema_digests_v2, validate_v2
from .fixture_runner import run_fixture_plan

_DESCRIPTORS = {}
_DESCRIPTOR_FNS = {}
_RUNNERS = {}


def validate_required_observations(spec, expected, observed):
    """Fail-closed validation of required observations declared on a check or integration plan.

    Returns `(ok: bool, status: str, reason: str | None)`.
    - Never silently passes when required keys are missing, omitted, or None.
    - Distinguishes missing/omitted required keys (`missing_required_observation`)
      from present-but-mismatched values (`expected_mismatch`).
    - When a required check declares `setup.required_observations` or
      `setup.boundary_assertions`, empty `expected` or empty `observed` fails closed
      as `incomplete` / `missing_required_observation`.
    """
    from ..common import canon_no_lf

    setup = spec.get("setup") if isinstance(spec.get("setup"), dict) else {}
    req_obs = setup.get("required_observations")
    boundary_assertions = setup.get("boundary_assertions")
    is_required = bool(spec.get("required", True))
    has_boundaries = isinstance(boundary_assertions, list) and len(boundary_assertions) > 0

    if not isinstance(observed, dict):
        return False, "failed", "missing_required_observation"

    if req_obs is not None:
        if not isinstance(req_obs, list) or not req_obs or not all(
            isinstance(k, str) and bool(k.strip()) for k in req_obs
        ):
            return False, "blocked", "invalid_required_observations"
        for key in req_obs:
            if key not in observed or observed[key] is None:
                return False, "failed", "missing_required_observation"

    if is_required and has_boundaries and not observed:
        return False, "blocked", "missing_required_observation"

    if not isinstance(expected, dict):
        return False, "blocked", "missing_required_observation"

    if is_required and not expected and (has_boundaries or bool(req_obs)):
        return False, "blocked", "missing_required_observation"

    if expected:
        missing_keys = [k for k in expected.keys() if k not in observed]
        if missing_keys:
            return False, "failed", "missing_required_observation"
        if canon_no_lf(observed) != canon_no_lf(expected):
            return False, "failed", "expected_mismatch"

    return True, "passed", None


def register_profile(profile_id, descriptor, runner=None, *, descriptor_fn=None):
    """Register or replace a profile descriptor and optional runner callable."""
    if not isinstance(profile_id, str) or not profile_id:
        raise QAError("profile_id must be a non-empty string", code="invalid_profile")
    validate_v2("profile-descriptor", descriptor)
    if descriptor["id"] != profile_id:
        raise QAError(
            f"descriptor id {descriptor['id']!r} does not match profile_id {profile_id!r}",
            code="invalid_profile",
        )
    if runner is not None and not callable(runner):
        raise QAError("profile runner must be callable or None", code="invalid_profile")
    if descriptor_fn is not None and not callable(descriptor_fn):
        raise QAError("profile descriptor_fn must be callable or None", code="invalid_profile")
    _DESCRIPTORS[profile_id] = deepcopy(descriptor)
    if descriptor_fn is None:
        _DESCRIPTOR_FNS.pop(profile_id, None)
    else:
        _DESCRIPTOR_FNS[profile_id] = descriptor_fn
    if runner is None:
        _RUNNERS.pop(profile_id, None)
    else:
        _RUNNERS[profile_id] = runner


def discover_profiles():
    """Return sorted list of registered profile descriptors."""
    out = []
    for pid in sorted(_DESCRIPTORS):
        fn = _DESCRIPTOR_FNS.get(pid)
        if fn is not None:
            desc = fn()
            validate_v2("profile-descriptor", desc)
            out.append(deepcopy(desc))
        else:
            out.append(deepcopy(_DESCRIPTORS[pid]))
    return out


list_profiles = discover_profiles


def get_profile_runner(profile_id):
    """Return the runner callable for `profile_id` or raise QAError."""
    if profile_id not in _DESCRIPTORS:
        raise QAError(f"unknown profile: {profile_id}", code="profile_not_found")
    runner = _RUNNERS.get(profile_id)
    if runner is None:
        raise QAError(
            f"profile is unavailable: {profile_id}",
            code="profile_unavailable",
            details={"missing_prerequisites": list(_DESCRIPTORS[profile_id]["missing_prerequisites"])},
        )
    return runner


def capabilities_v2():
    """Return the validated `sensei.qa.capabilities/2.0` descriptor."""
    payload = {
        "schema": "sensei.qa.capabilities/2.0",
        "cli_version": __version__,
        "schema_digests": schema_digests_v2(),
        "default_profile": "python-json-check/1",
        "profiles": discover_profiles(),
        "formats": [1, 2],
        "canonical_outcomes": list(OUTCOMES),
        "verdicts": list(VERDICTS),
        "criterion_plan_statuses": list(CRITERION_PLAN_STATUSES),
        "criterion_results": list(CRITERION_RESULTS),
        "lineage_statuses": list(LINEAGE_STATUSES),
        "cleanup_statuses": list(CLEANUP_STATUSES),
        "capture_statuses": list(CAPTURE_STATUSES),
        "limits": {
            "cap_bytes": CAP,
            "plan_bytes": PLAN_CAP,
            "observation_bytes_per_check": OBS_CAP,
            "design_bytes": DESIGN_CAP,
            "max_checks": MAX_CHECKS,
            "max_indexed": MAX_INDEXED,
            "max_top_level_refs": MAX_TOP_LEVEL_REFS,
            "max_criteria": MAX_CRITERIA,
            "max_obligations": MAX_OBLIGATIONS,
            "max_captures": MAX_CAPTURES,
            "max_capture_bytes": MAX_CAPTURE_BYTES,
            "max_capture_total_bytes": MAX_CAPTURE_TOTAL_BYTES,
            "timeout_seconds_per_check": 60,
        },
    }
    return validate_v2("capabilities", payload)


def _register_builtin_profiles():
    register_profile(
        "python-json-check/1",
        {
            "id": "python-json-check/1",
            "version": "1.0.0",
            "installed": True,
            "qualified": True,
            "available": True,
            "supported_operations": ["plan", "run", "replay", "export", "verify"],
            "missing_prerequisites": [],
            "effects": ["local_subprocess", "bundle_write"],
            "limits": {
                "timeout_seconds_per_check": 60,
                "max_checks": MAX_CHECKS,
                "combined_output_bytes_per_check": CAP,
            },
            "platforms": [sys.platform],
        },
    )
    register_profile(
        "fixture-double/1",
        {
            "id": "fixture-double/1",
            "version": "1.0.0",
            "installed": True,
            "qualified": True,
            "available": True,
            "supported_operations": ["plan", "run", "replay", "export", "verify"],
            "missing_prerequisites": [],
            "effects": ["bundle_write", "synthetic_capture"],
            "limits": {
                "timeout_seconds_per_check": 60,
                "max_checks": MAX_CHECKS,
                "max_captures": MAX_CAPTURES,
                "max_capture_bytes": MAX_CAPTURE_BYTES,
            },
            "platforms": ["any"],
        },
        runner=run_fixture_plan,
    )
    from .installed_package import (
        PROFILE_DESCRIPTOR as installed_pkg_descriptor,
        run_installed_package_plan,
    )

    register_profile(
        "installed-package/1",
        installed_pkg_descriptor,
        runner=run_installed_package_plan,
    )

    from .container_service import (
        PROFILE_DESCRIPTOR as container_svc_descriptor,
        build_profile_descriptor as build_container_service_descriptor,
        run_container_service_plan,
    )

    register_profile(
        "container-service/1",
        container_svc_descriptor,
        runner=run_container_service_plan,
        descriptor_fn=build_container_service_descriptor,
    )

    from .browser_journey import (
        PROFILE_DESCRIPTOR as browser_journey_descriptor,
        build_profile_descriptor as build_browser_journey_descriptor,
        run_browser_journey_plan,
    )

    register_profile(
        "browser-journey/1",
        browser_journey_descriptor,
        runner=run_browser_journey_plan,
        descriptor_fn=build_browser_journey_descriptor,
    )


_register_builtin_profiles()

__all__ = [
    "capabilities_v2",
    "discover_profiles",
    "get_profile_runner",
    "register_profile",
    "validate_required_observations",
]
