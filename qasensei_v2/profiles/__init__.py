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
_RUNNERS = {}


def register_profile(profile_id, descriptor, runner=None):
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
    _DESCRIPTORS[profile_id] = deepcopy(descriptor)
    if runner is None:
        _RUNNERS.pop(profile_id, None)
    else:
        _RUNNERS[profile_id] = runner


def discover_profiles():
    """Return sorted list of registered profile descriptors."""
    return [deepcopy(_DESCRIPTORS[pid]) for pid in sorted(_DESCRIPTORS)]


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
    register_profile(
        "installed-package/1",
        {
            "id": "installed-package/1",
            "version": "1.0.0",
            "installed": False,
            "qualified": False,
            "available": False,
            "supported_operations": ["plan", "run", "replay", "export", "verify"],
            "missing_prerequisites": ["profile_not_installed"],
            "effects": ["isolated_venv", "subprocess", "bundle_write"],
            "limits": {
                "timeout_seconds_per_check": 60,
                "max_checks": MAX_CHECKS,
            },
            "platforms": ["darwin", "linux"],
        },
    )

    container_missing = ["profile_not_installed"]
    if shutil.which("docker") is None:
        container_missing.append("docker_cli_missing")
    register_profile(
        "container-service/1",
        {
            "id": "container-service/1",
            "version": "1.0.0",
            "installed": False,
            "qualified": False,
            "available": False,
            "supported_operations": ["plan", "run", "replay", "export", "verify"],
            "missing_prerequisites": container_missing,
            "effects": ["container_lifecycle", "loopback_http", "persistent_volume", "bundle_write"],
            "limits": {
                "timeout_seconds_per_check": 120,
                "max_checks": MAX_CHECKS,
            },
            "platforms": ["darwin", "linux"],
        },
    )

    browser_missing = ["profile_not_installed"]
    if importlib.util.find_spec("playwright") is None:
        browser_missing.append("playwright_not_installed")
    register_profile(
        "browser-journey/1",
        {
            "id": "browser-journey/1",
            "version": "1.0.0",
            "installed": False,
            "qualified": False,
            "available": False,
            "supported_operations": ["plan", "run", "replay", "export", "verify"],
            "missing_prerequisites": browser_missing,
            "effects": ["browser_automation", "loopback_http", "screenshot_capture", "bundle_write"],
            "limits": {
                "timeout_seconds_per_check": 120,
                "max_checks": MAX_CHECKS,
                "max_captures": MAX_CAPTURES,
                "max_capture_bytes": MAX_CAPTURE_BYTES,
            },
            "platforms": ["darwin", "linux"],
        },
    )


_register_builtin_profiles()

__all__ = [
    "capabilities_v2",
    "discover_profiles",
    "get_profile_runner",
    "register_profile",
]
