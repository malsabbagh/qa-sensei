"""Independent operational controls for planner calls. No model catalog or routing."""
from __future__ import annotations

from threading import TIMEOUT_MAX

from ..common import CAP, QAError, is_int

# The legacy repair ceiling is a deliberate bound on automatic *validation*
# repairs. More initial batches require a separate explicit call allowance.
MAX_RETRIES = 3
ALIASES = {"max_tokens": "max_output_tokens", "max_repair_attempts": "max_retries"}
DEFAULTS = {
    "max_output_tokens": None,  # Omit the wire parameter unless explicitly selected.
    "timeout_seconds": 60,
    "max_retries": 1,
    "max_calls": None,  # By default one initial request plus allowed repairs.
    "max_input_bytes": None,
    "planning_headroom_bytes": 0,
    "max_response_bytes": CAP,
    "deadline_seconds": None,
    "max_total_calls": None,
    "total_timeout_seconds": None,
}
AGGREGATE = frozenset({"max_total_calls", "total_timeout_seconds"})
NONNEGATIVE = frozenset({"max_retries", "max_calls", "max_total_calls", "planning_headroom_bytes"})
FIELDS = frozenset(DEFAULTS)
NATIVE_FIELDS = FIELDS.union(ALIASES)


def validate_controls(layer: dict, path: str, *, stage: bool = False) -> dict:
    """Normalize only supplied controls. Never materialize defaults on an overlay."""
    out = {}
    for name, value in layer.items():
        if name not in NATIVE_FIELDS:
            continue
        key = ALIASES.get(name, name)
        if key in out and out[key] != value:
            raise QAError(f"{path} specifies conflicting values for {key}", code="invalid_routing_config")
        if stage and key in AGGREGATE:
            raise QAError(f"{path}.{key} must be set at tool or global scope", code="invalid_routing_config")
        if key == "max_output_tokens" and value is None:
            out[key] = None
            continue
        minimum = 0 if key in NONNEGATIVE else 1
        if not is_int(value) or value < minimum:
            raise QAError(f"{path}.{key} must be an integer >= {minimum}", code="invalid_routing_config")
        if key == "max_retries" and value > MAX_RETRIES:
            raise QAError(f"{path}.{key} exceeds the {MAX_RETRIES} validation repair limit",
                          code="invalid_routing_config")
        if key.endswith("_seconds") and value > TIMEOUT_MAX:
            raise QAError(f"{path}.{key} exceeds the runtime timeout range", code="invalid_routing_config")
        out[key] = value
    return out


def environment_controls(env, prefix: str) -> dict:
    values = {}
    for key in DEFAULTS:
        name = f"{prefix}_{key.upper()}"
        raw = env.get(name, "").strip()
        if not raw:
            continue
        try:
            if not raw.isascii() or not raw.isdecimal():
                raise ValueError
            values[key] = int(raw)
        except ValueError:
            raise QAError(f"{name} must be a decimal integer", code="invalid_routing_config") from None
    return validate_controls(values, prefix, stage=prefix.startswith("SENSEI_QA_"))


def resolve_budget(layers) -> dict:
    requested = {}
    sources = dict.fromkeys(DEFAULTS, "default")
    for source, layer in reversed(layers):
        controls = validate_controls(layer, source, stage=source.endswith((".stage", ".overlay")))
        requested.update(controls)
        sources.update(dict.fromkeys(controls, source))
    effective = {**DEFAULTS, **requested}
    if effective["max_calls"] is None:
        effective["max_calls"] = 1 + effective["max_retries"]
    if effective["max_total_calls"] is not None:
        effective["max_calls"] = min(effective["max_calls"], effective["max_total_calls"])
    effective["max_retries"] = min(effective["max_retries"], max(0, effective["max_calls"] - 1))
    capacity = effective["max_input_bytes"]
    reserve = effective["planning_headroom_bytes"]
    if reserve and (capacity is None or reserve >= capacity):
        raise QAError("planning_headroom_bytes needs a larger explicit max_input_bytes",
                      code="invalid_routing_config")
    return {
        "requested": requested, "effective": effective, "sources": sources,
        "defaults": dict(DEFAULTS), "artifact_bytes": CAP,
    }


def allocate_verification_checks(required, ranked_optional, limit):
    """Allocate native test slots independently of model call budgets."""
    if not is_int(limit) or not 0 <= limit <= 32:
        raise QAError("verification check limit must be an integer from 0 to 32", code="invalid_check_budget")
    if len(required) > limit:
        return (), "mandatory_check_budget_exhausted"
    available = limit - len(required)
    return (*required, *ranked_optional[:available]), None
