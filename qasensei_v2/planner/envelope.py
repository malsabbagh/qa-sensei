"""Closed, versioned stage input/output envelopes and allowlisted projection (#54).

Aligns with the Dec 25, 2026 Sensei Target Workflows shared contract:
- Input envelopes use `sensei.qa.<stage>-input/1.0` (or `sensei.qa.stage-input/1.0`).
- Output/receipt envelopes use `sensei.qa.stage-output/1.0`.
- `project_fields()` copies ONLY explicitly allowlisted fields; upstream-only
  fields, prior prompts, response metadata, and unused evidence are dropped.
- `verify_upstream_chain()` enforces digest integrity, subject match, and
  blocks stale/cross-plan swaps.
"""
from __future__ import annotations

from copy import deepcopy
from typing import Any, Iterable

from ..common import CAP, QAError, S40, S64, canon, is_int, normalized_sha
from ..contracts import InvalidV2, validate_v2

STAGE_INPUT_SCHEMAS = {
    "acceptance": "sensei.qa.acceptance-input/1.0",
    "verification": "sensei.qa.verification-input/1.0",
    "integration": "sensei.qa.integration-input/1.0",
    "formal": "sensei.qa.formal-input/1.0",
    "failure-analysis": "sensei.qa.failure-analysis-input/1.0",
}

GENERIC_STAGE_INPUT_SCHEMA = "sensei.qa.stage-input/1.0"
STAGE_OUTPUT_SCHEMA = "sensei.qa.stage-output/1.0"

STAGE_STATUSES = (
    "completed",
    "hold",
    "clarification_required",
    "not_applicable",
    "failed",
)

ROUTE_MODES = ("live", "replay", "mock")

_SUBJECT_KEYS = frozenset({"repo", "base", "head", "source_id", "content_sha256"})
_UPSTREAM_REF_KEYS = frozenset({"artifact_id", "artifact_digest", "projection_digest"})
_PROJECTION_SPEC_KEYS = frozenset({"allowlist", "source_schema"})
_METHOD_REF_KEYS = frozenset({
    "method_id",
    "version",
    "pin_sha256",
    "role",
    "passive_only",
    "included",
    "reason",
})
_INPUT_KEYS = frozenset({
    "schema",
    "request_id",
    "stage",
    "subject",
    "request_digest",
    "upstream",
    "projection_spec",
    "prompt_version",
    "qualified_methods",
    "payload",
    "status",
})
_OUTPUT_KEYS = frozenset({
    "schema",
    "stage",
    "request_id",
    "operation_id",
    "attempt_id",
    "subject",
    "upstream",
    "parent_artifact_digest",
    "projected_input_digest",
    "input_digest",
    "output_digest",
    "prompt_version",
    "approved_methods",
    "route",
    "sanitization",
    "status",
    "hold_reasons",
    "limitations",
    "payload_schema",
    "payload",
    "artifact_digest",
})
_ROUTE_RECEIPT_KEYS = frozenset({
    "provider",
    "requested_model",
    "observed_model",
    "base_url_host",
    "calls",
    "repair_attempts",
    "usage",
    "mode",
})
_USAGE_KEYS = frozenset({
    "input_tokens",
    "output_tokens",
    "total_tokens",
    "cost_usd",
    "known",
})
_SANITIZATION_KEYS = frozenset({
    "policy_id",
    "sanitizer_id",
    "sanitizer_version",
    "categories_checked",
    "replacements_count",
    "fields_replaced_count",
    "status",
})


def _assert_exact_keys(obj: object, expected: frozenset[str], name: str) -> dict:
    if not isinstance(obj, dict):
        raise QAError(f"{name} must be an object", code="invalid_envelope")
    actual = set(obj.keys())
    missing = sorted(expected - actual)
    extra = sorted(actual - expected)
    if missing:
        raise QAError(
            f"{name} missing required fields: {missing}",
            code="invalid_envelope",
            details={"missing": missing},
        )
    if extra:
        raise QAError(
            f"{name} has unexpected fields: {extra}",
            code="invalid_envelope",
            details={"unexpected": extra},
        )
    return obj


def _validate_nonempty_str(value: object, name: str) -> str:
    if not isinstance(value, str) or not value:
        raise QAError(f"{name} must be a nonempty string", code="invalid_envelope")
    return value


def _validate_sha(value: object, name: str, *, nullable: bool = False) -> str | None:
    if value is None and nullable:
        return None
    if not isinstance(value, str) or not S64.fullmatch(value):
        raise QAError(f"{name} must be a 64-hex sha256 digest", code="invalid_digest")
    return value


def normalize_subject(subject: dict) -> dict:
    """Validate and normalize a stage subject identity object."""
    obj = _assert_exact_keys(subject, _SUBJECT_KEYS, "subject")
    repo = _validate_nonempty_str(obj["repo"], "subject.repo")
    base = obj["base"]
    if not isinstance(base, str) or not (S40.fullmatch(base) or base == "none"):
        raise QAError("subject.base must be a 40-hex commit OID or 'none'", code="invalid_envelope")
    head = obj["head"]
    if head is not None and (not isinstance(head, str) or not S40.fullmatch(head)):
        raise QAError("subject.head must be a 40-hex commit OID or null", code="invalid_envelope")
    source_id = _validate_nonempty_str(obj["source_id"], "subject.source_id")
    content_sha = _validate_sha(obj["content_sha256"], "subject.content_sha256")
    return {
        "repo": repo,
        "base": base,
        "head": head,
        "source_id": source_id,
        "content_sha256": content_sha,
    }


def _normalize_upstream_refs(upstream: object) -> list[dict]:
    if not isinstance(upstream, list):
        raise QAError("upstream must be a list", code="invalid_envelope")
    out = []
    seen_ids = set()
    for idx, entry in enumerate(upstream):
        ref = _assert_exact_keys(entry, _UPSTREAM_REF_KEYS, f"upstream[{idx}]")
        aid = _validate_nonempty_str(ref["artifact_id"], f"upstream[{idx}].artifact_id")
        if aid in seen_ids:
            raise QAError(f"duplicate upstream artifact_id: {aid}", code="invalid_envelope")
        seen_ids.add(aid)
        out.append({
            "artifact_id": aid,
            "artifact_digest": _validate_sha(ref["artifact_digest"], f"upstream[{idx}].artifact_digest"),
            "projection_digest": _validate_sha(ref["projection_digest"], f"upstream[{idx}].projection_digest"),
        })
    return out


def _normalize_methods(methods: object, name: str) -> list[dict]:
    if not isinstance(methods, list):
        raise QAError(f"{name} must be a list", code="invalid_envelope")
    out = []
    for idx, entry in enumerate(methods):
        m = _assert_exact_keys(entry, _METHOD_REF_KEYS, f"{name}[{idx}]")
        if not isinstance(m["passive_only"], bool) or not isinstance(m["included"], bool):
            raise QAError(f"{name}[{idx}] boolean flags must be booleans", code="invalid_envelope")
        out.append({
            "method_id": _validate_nonempty_str(m["method_id"], f"{name}[{idx}].method_id"),
            "version": _validate_nonempty_str(m["version"], f"{name}[{idx}].version"),
            "pin_sha256": _validate_sha(m["pin_sha256"], f"{name}[{idx}].pin_sha256"),
            "role": _validate_nonempty_str(m["role"], f"{name}[{idx}].role"),
            "passive_only": m["passive_only"],
            "included": m["included"],
            "reason": _validate_nonempty_str(m["reason"], f"{name}[{idx}].reason"),
        })
    return out


def default_sanitization_summary(*, status: str = "not_applied") -> dict:
    """Return a clean closed sanitization metadata summary block."""
    return {
        "policy_id": "qa-local-sanitize/1.0",
        "sanitizer_id": "none" if status == "not_applied" else "builtin-local/1",
        "sanitizer_version": "0.0.0" if status == "not_applied" else "1.0.0",
        "categories_checked": [],
        "replacements_count": 0,
        "fields_replaced_count": 0,
        "status": status,
    }


def _validate_sanitization(summary: object) -> dict:
    obj = _assert_exact_keys(summary, _SANITIZATION_KEYS, "sanitization")
    if not isinstance(obj["categories_checked"], list) or not all(
        isinstance(c, str) and c for c in obj["categories_checked"]
    ):
        raise QAError("sanitization.categories_checked must be a list of strings", code="invalid_envelope")
    if not is_int(obj["replacements_count"]) or obj["replacements_count"] < 0:
        raise QAError("sanitization.replacements_count must be a nonnegative int", code="invalid_envelope")
    if not is_int(obj["fields_replaced_count"]) or obj["fields_replaced_count"] < 0:
        raise QAError("sanitization.fields_replaced_count must be a nonnegative int", code="invalid_envelope")
    if obj["status"] not in ("applied", "clean", "not_applied", "failed"):
        raise QAError(f"invalid sanitization status: {obj['status']!r}", code="invalid_envelope")
    return {
        "policy_id": _validate_nonempty_str(obj["policy_id"], "sanitization.policy_id"),
        "sanitizer_id": _validate_nonempty_str(obj["sanitizer_id"], "sanitization.sanitizer_id"),
        "sanitizer_version": _validate_nonempty_str(obj["sanitizer_version"], "sanitization.sanitizer_version"),
        "categories_checked": list(obj["categories_checked"]),
        "replacements_count": obj["replacements_count"],
        "fields_replaced_count": obj["fields_replaced_count"],
        "status": obj["status"],
    }


def _validate_route_receipt(route: object) -> dict:
    # Verify historical evidence without resolving today's route or catalog.
    extra = {}
    if isinstance(route, dict) and "reasoning" in route:
        try:
            validate_v2("stage-reasoning-receipt", route["reasoning"])
        except InvalidV2 as exc:
            raise QAError("invalid route.reasoning receipt", code="invalid_envelope") from exc
        if route.get("provider") not in {"openai", "openai-compatible"} or route.get("base_url_host") != "api.openai.com":
            raise QAError("reasoning receipt does not match the adapter", code="invalid_envelope")
        extra["reasoning"] = dict(route["reasoning"])
    if isinstance(route, dict) and "execution" in route:
        try:
            extra["execution"] = validate_v2("stage-execution", route["execution"])
        except InvalidV2 as exc:
            raise QAError("invalid route.execution receipt", code="invalid_envelope") from exc
    obj = _assert_exact_keys(route, _ROUTE_RECEIPT_KEYS.union(extra), "route")
    if obj["mode"] not in ROUTE_MODES:
        raise QAError(f"invalid route.mode: {obj['mode']!r}", code="invalid_envelope")
    if not is_int(obj["calls"]) or obj["calls"] < 0:
        raise QAError("route.calls must be a nonnegative int", code="invalid_envelope")
    if not is_int(obj["repair_attempts"]) or obj["repair_attempts"] < 0:
        raise QAError("route.repair_attempts must be a nonnegative int", code="invalid_envelope")
    if "execution" in extra:
        execution = extra["execution"]
        effective = execution["budget"]["effective"]
        calls = obj["calls"]
        completed = len(execution["result_digests"])
        next_batch = completed + 1 if completed < len(execution["batch_digests"]) else None
        if (execution["next_batch"] != next_batch
                or len(execution["finish_reasons"]) != calls or len(execution["packet_digests"]) != calls
                or effective["max_calls"] is None
                or not calls <= execution["available_calls"] <= effective["max_calls"]
                or obj["repair_attempts"] > min(calls, effective["max_retries"])
                or len(execution["result_digests"]) > min(calls, len(execution["batch_digests"]))):
            raise QAError("inconsistent route execution counts", code="invalid_envelope")
    usage = _assert_exact_keys(obj["usage"], _USAGE_KEYS, "route.usage")
    if not isinstance(usage["known"], bool):
        raise QAError("route.usage.known must be a boolean", code="invalid_envelope")
    for k in ("input_tokens", "output_tokens", "total_tokens"):
        val = usage[k]
        if val is not None and (not is_int(val) or val < 0):
            raise QAError(f"route.usage.{k} must be a nonnegative int or null", code="invalid_envelope")
    cost = usage["cost_usd"]
    if cost is not None and (isinstance(cost, bool) or not isinstance(cost, (int, float)) or cost < 0):
        raise QAError("route.usage.cost_usd must be a nonnegative number or null", code="invalid_envelope")
    if not isinstance(obj["base_url_host"], str):
        raise QAError("route.base_url_host must be a string", code="invalid_envelope")
    return {
        "provider": _validate_nonempty_str(obj["provider"], "route.provider"),
        "requested_model": _validate_nonempty_str(obj["requested_model"], "route.requested_model"),
        "observed_model": _validate_nonempty_str(obj["observed_model"], "route.observed_model"),
        "base_url_host": obj["base_url_host"],
        "calls": obj["calls"],
        "repair_attempts": obj["repair_attempts"],
        "usage": dict(usage),
        "mode": obj["mode"],
        **extra,
    }


def _project_nested(value: Any, path_parts: list[str]) -> Any:
    if not path_parts:
        return deepcopy(value)
    head, *rest = path_parts
    if isinstance(value, dict):
        if head not in value:
            return _MISSING
        sub = _project_nested(value[head], rest)
        return sub
    if isinstance(value, list) and head == "*":
        out = []
        for item in value:
            sub = _project_nested(item, rest)
            if sub is not _MISSING:
                out.append(sub)
        return out
    return _MISSING


def _assign_nested(target: dict, path_parts: list[str], value: Any) -> None:
    cur = target
    for part in path_parts[:-1]:
        if part not in cur or not isinstance(cur[part], dict):
            cur[part] = {}
        cur = cur[part]
    cur[path_parts[-1]] = value


_MISSING = object()


def project_fields(source_obj: dict, allowlist: Iterable[str]) -> dict:
    """Copy ONLY declared allowlisted top-level or dotted field paths from `source_obj`.

    Never mutates `source_obj`. Supports simple top-level keys (`"story_id"`)
    and dotted nested paths (`"criteria.*.criterion_id"`). Non-allowlisted fields,
    prior prompts, response metadata, and unused evidence are dropped completely.
    """
    if not isinstance(source_obj, dict):
        raise QAError("projection source must be an object", code="invalid_projection")
    allow_list = list(allowlist)
    if not allow_list or not all(isinstance(k, str) and k for k in allow_list):
        raise QAError("projection allowlist must contain nonempty field paths", code="invalid_projection")
    projected: dict[str, Any] = {}
    for field in sorted(set(allow_list)):
        parts = field.split(".")
        if "*" in parts:
            star_idx = parts.index("*")
            if star_idx == 0 or star_idx != len(parts) - 2:
                raise QAError(f"unsupported wildcard projection path: {field}", code="invalid_projection")
            item_key = parts[-1]
            raw_list = _project_nested(source_obj, parts[:star_idx])
            if isinstance(raw_list, list):
                existing = _project_nested(projected, parts[:star_idx])
                if existing is _MISSING:
                    existing = [{} for _ in raw_list]
                elif not isinstance(existing, list):
                    raise QAError(
                        f"conflicting projection path for wildcard list: {field}",
                        code="invalid_projection",
                    )
                else:
                    if len(existing) < len(raw_list):
                        existing.extend({} for _ in range(len(raw_list) - len(existing)))
                    elif len(existing) > len(raw_list):
                        raise QAError(
                            f"incompatible list length during wildcard projection: {field}",
                            code="invalid_projection",
                        )
                for idx, item in enumerate(raw_list):
                    if not isinstance(item, dict) or item_key not in item:
                        raise QAError(
                            f"wildcard projection item at {field}[{idx}] missing required key '{item_key}'",
                            code="invalid_projection",
                        )
                    if not isinstance(existing[idx], dict):
                        raise QAError(
                            f"wildcard projection item at {field}[{idx}] conflicts with non-object",
                            code="invalid_projection",
                        )
                    existing[idx][item_key] = deepcopy(item[item_key])
                _assign_nested(projected, parts[:star_idx], existing)
            continue
        val = _project_nested(source_obj, parts)
        if val is not _MISSING:
            _assign_nested(projected, parts, val)
    return projected


def build_stage_input(
    *,
    stage: str,
    request_id: str,
    subject: dict,
    payload: dict,
    allowlist: Iterable[str],
    source_schema: str,
    prompt_version: str,
    upstream: list[dict] | None = None,
    qualified_methods: list[dict] | None = None,
    schema_name: str | None = None,
    status: str = "ready",
) -> dict:
    """Build a closed, digest-bound stage input envelope."""
    if not isinstance(payload, dict):
        raise QAError("stage input payload must be an object", code="invalid_envelope")
    norm_subject = normalize_subject(subject)
    norm_upstream = _normalize_upstream_refs(upstream or [])
    norm_allow = sorted(set(allowlist))
    projected_payload = project_fields(payload, norm_allow)
    norm_methods = _normalize_methods(qualified_methods or [], "qualified_methods")
    expected_schema = schema_name or STAGE_INPUT_SCHEMAS.get(stage, GENERIC_STAGE_INPUT_SCHEMA)
    if expected_schema != GENERIC_STAGE_INPUT_SCHEMA and expected_schema not in STAGE_INPUT_SCHEMAS.values():
        raise QAError(f"unsupported stage input schema: {expected_schema}", code="invalid_envelope")
    if status not in ("ready", "blocked"):
        raise QAError(f"invalid stage input status: {status!r}", code="invalid_envelope")
    body = {
        "schema": expected_schema,
        "request_id": _validate_nonempty_str(request_id, "request_id"),
        "stage": _validate_nonempty_str(stage, "stage"),
        "subject": norm_subject,
        "upstream": norm_upstream,
        "projection_spec": {
            "allowlist": norm_allow,
            "source_schema": _validate_nonempty_str(source_schema, "projection_spec.source_schema"),
        },
        "prompt_version": _validate_nonempty_str(prompt_version, "prompt_version"),
        "qualified_methods": norm_methods,
        "payload": projected_payload,
        "status": status,
    }
    request_digest = normalized_sha(body)
    return {**body, "request_digest": request_digest}


def build_stage_output(
    *,
    stage: str,
    request_id: str,
    operation_id: str,
    attempt_id: str,
    subject: dict,
    projected_input: dict,
    sanitized_input_digest: str,
    prompt_version: str,
    route: dict,
    status: str,
    payload_schema: str,
    payload: dict | None,
    upstream: list[dict] | None = None,
    parent_artifact_digest: str | None = None,
    approved_methods: list[dict] | None = None,
    sanitization: dict | None = None,
    hold_reasons: list[str] | None = None,
    limitations: list[str] | None = None,
) -> dict:
    """Build a closed, digest-bound `sensei.qa.stage-output/1.0` receipt envelope."""
    if status not in STAGE_STATUSES:
        raise QAError(f"invalid stage output status: {status!r}", code="invalid_envelope")
    if payload is not None and not isinstance(payload, dict):
        raise QAError("stage output payload must be an object or null", code="invalid_envelope")
    norm_subject = normalize_subject(subject)
    norm_upstream = _normalize_upstream_refs(upstream or [])
    norm_parent = _validate_sha(parent_artifact_digest, "parent_artifact_digest", nullable=True)
    norm_input_digest = _validate_sha(sanitized_input_digest, "input_digest")
    projected_digest = normalized_sha(projected_input)
    output_digest = normalized_sha(payload) if payload is not None else normalized_sha(None)
    norm_route = _validate_route_receipt(route)
    norm_methods = _normalize_methods(approved_methods or [], "approved_methods")
    norm_san = _validate_sanitization(sanitization or default_sanitization_summary())
    norm_holds = list(hold_reasons or [])
    norm_limits = list(limitations or [])
    if not all(isinstance(x, str) and x for x in norm_holds):
        raise QAError("hold_reasons must contain nonempty strings", code="invalid_envelope")
    if not all(isinstance(x, str) and x for x in norm_limits):
        raise QAError("limitations must contain nonempty strings", code="invalid_envelope")
    body = {
        "schema": STAGE_OUTPUT_SCHEMA,
        "stage": _validate_nonempty_str(stage, "stage"),
        "request_id": _validate_nonempty_str(request_id, "request_id"),
        "operation_id": _validate_nonempty_str(operation_id, "operation_id"),
        "attempt_id": _validate_nonempty_str(attempt_id, "attempt_id"),
        "subject": norm_subject,
        "upstream": norm_upstream,
        "parent_artifact_digest": norm_parent,
        "projected_input_digest": projected_digest,
        "input_digest": norm_input_digest,
        "output_digest": output_digest,
        "prompt_version": _validate_nonempty_str(prompt_version, "prompt_version"),
        "approved_methods": norm_methods,
        "route": norm_route,
        "sanitization": norm_san,
        "status": status,
        "hold_reasons": norm_holds,
        "limitations": norm_limits,
        "payload_schema": _validate_nonempty_str(payload_schema, "payload_schema"),
        "payload": deepcopy(payload),
    }
    return _seal_stage_output(body)


_FAILURE_CONTEXT = frozenset({"advisory_only", "verdict_mutated", "native_verdict", "export_digest"})


def bind_failure_context(artifact: dict, native_verdict: str, export_digest: str) -> dict:
    """Include analyst-only summary fields before the final digest and byte check."""
    body = {k: v for k, v in artifact.items() if k != "artifact_digest"}
    body.update(advisory_only=True, verdict_mutated=False, native_verdict=native_verdict,
                export_digest=export_digest)
    return _seal_stage_output(body)


def _seal_stage_output(body: dict) -> dict:
    # Replay reads the canonical file, including its trailing newline, not
    # just provider content. Never emit or checkpoint an unreadable success.
    artifact = {**body, "artifact_digest": normalized_sha(body)}
    size = len(canon(artifact))
    if size > CAP:
        if body["payload"] is None:
            raise QAError(f"stage receipt metadata requires {size} bytes (limit {CAP})",
                          code="artifact_too_large")
        output_digest = body["output_digest"]
        body.update(status="hold", payload=None, output_digest=normalized_sha(None),
                    hold_reasons=[f"artifact_too_large: {size} bytes exceeds {CAP}, payload_sha256={output_digest}"])
        artifact = {**body, "artifact_digest": normalized_sha(body)}
        if len(canon(artifact)) > CAP:
            raise QAError("stage receipt metadata exceeds replay capacity", code="artifact_too_large")
    return artifact


def verify_stage_input(envelope: object) -> dict:
    """Verify structure and `request_digest` of a stage input envelope."""
    obj = _assert_exact_keys(envelope, _INPUT_KEYS, "stage-input")
    allowed_schemas = set(STAGE_INPUT_SCHEMAS.values()) | {GENERIC_STAGE_INPUT_SCHEMA}
    if obj["schema"] not in allowed_schemas:
        raise QAError(f"unsupported stage-input schema: {obj['schema']!r}", code="invalid_envelope")
    normalize_subject(obj["subject"])
    _normalize_upstream_refs(obj["upstream"])
    _assert_exact_keys(obj["projection_spec"], _PROJECTION_SPEC_KEYS, "projection_spec")
    _normalize_methods(obj["qualified_methods"], "qualified_methods")
    if obj["status"] not in ("ready", "blocked"):
        raise QAError(f"invalid stage-input status: {obj['status']!r}", code="invalid_envelope")
    if not isinstance(obj["payload"], dict):
        raise QAError("stage-input.payload must be an object", code="invalid_envelope")
    allowlist = obj["projection_spec"].get("allowlist")
    if not isinstance(allowlist, list) or not allowlist or not all(
        isinstance(k, str) and k for k in allowlist
    ):
        raise QAError("projection_spec.allowlist must be a nonempty list of strings", code="invalid_projection")
    reprojected = project_fields(obj["payload"], allowlist)
    if reprojected != obj["payload"]:
        raise QAError(
            "stage-input payload contains non-allowlisted fields",
            code="invalid_projection",
        )
    expected = normalized_sha({k: v for k, v in obj.items() if k != "request_digest"})
    if obj["request_digest"] != expected:
        raise QAError(
            "stage-input request_digest mismatch",
            code="digest_mismatch",
            details={"expected": expected, "actual": obj["request_digest"]},
        )
    return obj


def verify_stage_output(envelope: object, *, expected_stage: str | None = None) -> dict:
    """Verify closed shape, digests, and optional stage pin of a stage-output envelope."""
    keys = _OUTPUT_KEYS
    if isinstance(envelope, dict) and envelope.get("stage") == "failure-analysis" and _FAILURE_CONTEXT.intersection(envelope):
        keys = keys.union(_FAILURE_CONTEXT)
        if envelope.get("advisory_only") is not True or envelope.get("verdict_mutated") is not False:
            raise QAError("invalid failure advisory summary", code="invalid_envelope")
        _validate_sha(envelope.get("export_digest"), "export_digest")
        _validate_nonempty_str(envelope.get("native_verdict"), "native_verdict")
    obj = _assert_exact_keys(envelope, keys, "stage-output")
    if obj["schema"] != STAGE_OUTPUT_SCHEMA:
        raise QAError(
            f"unsupported stage-output schema: {obj['schema']!r}",
            code="invalid_envelope",
        )
    if expected_stage is not None and obj["stage"] != expected_stage:
        raise QAError(
            f"stage mismatch: expected {expected_stage!r}, got {obj['stage']!r}",
            code="stage_mismatch",
        )
    normalize_subject(obj["subject"])
    _normalize_upstream_refs(obj["upstream"])
    _validate_sha(obj["parent_artifact_digest"], "parent_artifact_digest", nullable=True)
    _validate_sha(obj["projected_input_digest"], "projected_input_digest")
    _validate_sha(obj["input_digest"], "input_digest")
    _validate_sha(obj["output_digest"], "output_digest")
    _validate_route_receipt(obj["route"])
    execution = obj["route"].get("execution")
    if execution and obj["status"] in ("completed", "clarification_required"):
        if (obj["payload"] is None
                or len(execution["result_digests"]) != len(execution["batch_digests"])
                or any(reason not in ("stop", "unspecified") for reason in execution["finish_reasons"])):
            raise QAError("incomplete provider execution cannot be completed", code="invalid_envelope")
    _validate_sanitization(obj["sanitization"])
    _normalize_methods(obj["approved_methods"], "approved_methods")
    if obj["status"] not in STAGE_STATUSES:
        raise QAError(f"invalid stage-output status: {obj['status']!r}", code="invalid_envelope")
    expected_out = normalized_sha(obj["payload"]) if obj["payload"] is not None else normalized_sha(None)
    if obj["output_digest"] != expected_out:
        raise QAError(
            "stage-output output_digest mismatch",
            code="digest_mismatch",
            details={"expected": expected_out, "actual": obj["output_digest"]},
        )
    body = {k: v for k, v in obj.items() if k != "artifact_digest"}
    expected_art = normalized_sha(body)
    if obj["artifact_digest"] != expected_art:
        raise QAError(
            "stage-output artifact_digest mismatch",
            code="digest_mismatch",
            details={"expected": expected_art, "actual": obj["artifact_digest"]},
        )
    return obj


def verify_upstream_chain(
    parent_envelope: dict,
    *,
    expected_stage: str,
    expected_subject: dict,
    expected_parent_digest: str | None = None,
    allowed_statuses: tuple[str, ...] = ("completed",),
) -> dict:
    """Verify parent stage artifact before allowing a downstream stage to consume it."""
    verified = verify_stage_output(parent_envelope, expected_stage=expected_stage)
    norm_expected_subject = normalize_subject(expected_subject)
    if verified["subject"] != norm_expected_subject:
        raise QAError(
            "cross-plan subject mismatch against upstream artifact",
            code="cross_plan_swap",
            details={
                "expected_source_id": norm_expected_subject["source_id"],
                "actual_source_id": verified["subject"]["source_id"],
            },
        )
    if expected_parent_digest is not None and verified["artifact_digest"] != expected_parent_digest:
        raise QAError(
            "stale or mismatched parent_artifact_digest",
            code="stale_digest",
            details={
                "expected": expected_parent_digest,
                "actual": verified["artifact_digest"],
            },
        )
    if verified["status"] not in allowed_statuses:
        raise QAError(
            f"upstream stage '{expected_stage}' has status '{verified['status']}', "
            f"expected one of {list(allowed_statuses)}",
            code="upstream_not_ready",
            details={"stage": expected_stage, "status": verified["status"]},
        )
    return verified
