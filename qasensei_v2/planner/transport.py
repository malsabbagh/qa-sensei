"""Stateless pure-stdlib HTTP model transport, bounded repair loop, and offline replay (#54).

Every call (initial and repair) follows the target outbound path:
  projected input + selected instructions + qualified skills
  -> local sanitization (fail-closed if configured/required)
  -> exact outbound packet digest & validation
  -> stateless `[system, user]` call (zero accumulated chat history)
  -> closed JSON validation
  -> bounded stage-local repair loop OR typed `stage-output/1.0` receipt.
"""
from __future__ import annotations

from copy import deepcopy
import json
import os
from typing import Any, Callable
import urllib.error
import urllib.request

from ..common import CAP, QAError, canon_no_lf, loads_strict, normalized_sha, read_regular
from .envelope import (
    build_stage_output,
    default_sanitization_summary,
    verify_stage_output,
)
from .reasoning import FIRST_PARTY_OPENAI_BASE, qualified_request_options
from .sanitizer import LocalPseudonymVault, evaluate_outbound_request, resolve_sanitizer

MAX_RESPONSE_BYTES = CAP


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise QAError(
            f"refusing HTTP redirect (status {code}) from model endpoint",
            code="unexpected_redirect",
        )


def _extract_ollama_response(body: dict, requested_model: str) -> tuple[str, str, dict]:
    msg = body.get("message")
    if not isinstance(msg, dict) or not isinstance(msg.get("content"), str):
        raise QAError("invalid Ollama /api/chat response shape", code="invalid_provider_response")
    observed = body.get("model")
    if not isinstance(observed, str) or not observed:
        observed = "unknown"
    in_tok = body.get("prompt_eval_count")
    out_tok = body.get("eval_count")
    known = type(in_tok) is int and type(out_tok) is int and in_tok >= 0 and out_tok >= 0
    usage = {
        "input_tokens": in_tok if known else None,
        "output_tokens": out_tok if known else None,
        "total_tokens": (in_tok + out_tok) if known else None,
        "cost_usd": None,
        "known": known,
    }
    return msg["content"], observed, usage


def _extract_openai_response(body: dict, requested_model: str) -> tuple[str, str, dict]:
    choices = body.get("choices")
    if not isinstance(choices, list) or not choices:
        raise QAError("invalid OpenAI-compatible response shape", code="invalid_provider_response")
    msg = choices[0].get("message") if isinstance(choices[0], dict) else None
    if not isinstance(msg, dict) or not isinstance(msg.get("content"), str):
        raise QAError("invalid OpenAI-compatible message shape", code="invalid_provider_response")
    observed = body.get("model")
    if not isinstance(observed, str) or not observed:
        observed = "unknown"
    raw_usage = body.get("usage")
    if isinstance(raw_usage, dict):
        in_tok = raw_usage.get("prompt_tokens")
        out_tok = raw_usage.get("completion_tokens")
        tot_tok = raw_usage.get("total_tokens")
        known = (
            type(in_tok) is int
            and type(out_tok) is int
            and in_tok >= 0
            and out_tok >= 0
        )
        total = tot_tok if (type(tot_tok) is int and tot_tok >= 0) else ((in_tok + out_tok) if known else None)
    else:
        known = False
        in_tok = out_tok = total = None
    usage = {
        "input_tokens": in_tok if known else None,
        "output_tokens": out_tok if known else None,
        "total_tokens": total if known else None,
        "cost_usd": None,
        "known": known,
    }
    return msg["content"], observed, usage


def _http_post_json(
    url: str,
    payload: dict,
    *,
    headers: dict[str, str],
    timeout_seconds: int,
) -> dict:
    raw_body = canon_no_lf(payload)
    req = urllib.request.Request(url, data=raw_body, headers=headers, method="POST")
    opener = urllib.request.build_opener(_NoRedirectHandler)
    try:
        with opener.open(req, timeout=timeout_seconds) as resp:
            status = getattr(resp, "status", 200)
            if status != 200:
                raise QAError(
                    f"model endpoint returned HTTP {status}",
                    code="unavailable_route",
                    details={"http_status": status},
                )
            data = resp.read(MAX_RESPONSE_BYTES + 1)
            if len(data) > MAX_RESPONSE_BYTES:
                raise QAError(
                    f"model response exceeded {MAX_RESPONSE_BYTES} bytes",
                    code="response_too_large",
                )
    except QAError:
        raise
    except urllib.error.HTTPError as exc:
        raise QAError(
            f"model endpoint returned HTTP {exc.code}",
            code="unavailable_route",
            details={"http_status": exc.code},
        ) from exc
    except (urllib.error.URLError, OSError, TimeoutError) as exc:
        raise QAError(
            f"model endpoint unreachable: {exc}",
            code="unavailable_route",
        ) from exc
    return loads_strict(data)


def _default_transport_call(
    route: dict,
    messages: list[dict[str, str]],
) -> tuple[str, str, dict]:
    request_options = qualified_request_options(route)
    provider = route["provider"]
    base_url = route["base_url"].rstrip("/")
    cred_env = route.get("credential_env")
    headers = {"Content-Type": "application/json", "Accept": "application/json"}
    if cred_env:
        token = os.environ.get(cred_env)
        if not token:
            raise QAError(
                f"missing required credential env var '{cred_env}'",
                code="missing_credentials",
                details={"credential_env": cred_env},
            )
        headers["Authorization"] = f"Bearer {token}"

    if provider in ("local-ollama", "cloud-ollama"):
        url = f"{base_url}/chat"
        options: dict[str, Any] = {"temperature": 0}
        if route.get("max_tokens") is not None:
            options["num_predict"] = route["max_tokens"]
        body = {
            "model": route["model"],
            "messages": messages,
            "stream": False,
            "format": "json",
            "options": options,
        }
        body.update(request_options)
        resp = _http_post_json(
            url, body, headers=headers, timeout_seconds=route["timeout_seconds"]
        )
        return _extract_ollama_response(resp, route["model"])

    if provider == "openai-compatible":
        url = f"{base_url}/chat/completions"
        first_party = base_url == FIRST_PARTY_OPENAI_BASE
        body = {
            "model": route["model"],
            "messages": messages,
            "response_format": {"type": "json_object"},
        }
        # The first-party Chat Completions profile may reject custom
        # sampling and the legacy token field. Preserve custom endpoint
        # behavior instead of guessing by model name or retrying a route.
        body.update(request_options)
        if not first_party and not request_options:
            body["temperature"] = 0
        if route.get("max_tokens") is not None:
            cap_key = "max_completion_tokens" if first_party else "max_tokens"
            body[cap_key] = route["max_tokens"]
        resp = _http_post_json(
            url, body, headers=headers, timeout_seconds=route["timeout_seconds"]
        )
        return _extract_openai_response(resp, route["model"])

    raise QAError(f"unsupported provider: {provider!r}", code="invalid_routing_config")


def _strip_json_fences(text: str) -> str:
    stripped = text.strip()
    if stripped.startswith("```"):
        lines = stripped.splitlines()
        if len(lines) >= 3 and lines[-1].strip() == "```":
            return "\n".join(lines[1:-1]).strip()
    return stripped


def _merge_usage(acc: dict, new: dict) -> dict:
    if not acc["known"] or not new["known"]:
        return {
            "input_tokens": None,
            "output_tokens": None,
            "total_tokens": None,
            "cost_usd": None,
            "known": False,
        }
    return {
        "input_tokens": acc["input_tokens"] + new["input_tokens"],
        "output_tokens": acc["output_tokens"] + new["output_tokens"],
        "total_tokens": acc["total_tokens"] + new["total_tokens"],
        "cost_usd": (
            (acc["cost_usd"] + new["cost_usd"])
            if acc["cost_usd"] is not None and new["cost_usd"] is not None
            else None
        ),
        "known": True,
    }


def _merge_sanitization(acc: dict | None, new: dict) -> dict:
    if acc is None:
        return dict(new)
    return {
        "policy_id": new["policy_id"],
        "sanitizer_id": new["sanitizer_id"],
        "sanitizer_version": new["sanitizer_version"],
        "categories_checked": sorted(set(acc["categories_checked"]) | set(new["categories_checked"])),
        "replacements_count": acc["replacements_count"] + new["replacements_count"],
        "fields_replaced_count": acc["fields_replaced_count"] + new["fields_replaced_count"],
        "status": "applied" if (acc["status"] == "applied" or new["status"] == "applied") else new["status"],
    }


def _apply_sanitizer(
    sanitizer: Callable[[dict], tuple[dict, dict]] | None,
    packet: dict,
    *,
    required: bool,
) -> tuple[dict, dict]:
    if sanitizer is None:
        if required:
            raise QAError(
                "local sanitizer is required but unavailable; refusing outbound transmission",
                code="sanitization_unavailable",
            )
        return packet, default_sanitization_summary(status="not_applied")
    try:
        sanitized, summary = sanitizer(packet)
    except QAError:
        raise
    except Exception as exc:
        raise QAError(
            f"local sanitization failed: {exc}",
            code="sanitization_failed",
        ) from exc
    if not isinstance(sanitized, dict) or not isinstance(summary, dict):
        raise QAError(
            "local sanitizer returned invalid structure; refusing outbound transmission",
            code="sanitization_failed",
        )
    if (
        "system_prompt" not in sanitized
        or not isinstance(sanitized["system_prompt"], str)
        or "projected_input" not in sanitized
        or not isinstance(sanitized["projected_input"], dict)
        or "qualified_skills" not in sanitized
        or not isinstance(sanitized["qualified_skills"], list)
    ):
        raise QAError(
            "local sanitizer dropped required outbound packet fields; refusing transmission",
            code="sanitization_failed",
        )
    return sanitized, summary


def call_stage_model(
    *,
    stage: str,
    request_id: str,
    operation_id: str,
    attempt_id: str,
    subject: dict,
    route: dict,
    system_prompt: str,
    projected_input: dict,
    payload_schema: str,
    prompt_version: str,
    validator: Callable[[dict], dict],
    upstream: list[dict] | None = None,
    parent_artifact_digest: str | None = None,
    approved_methods: list[dict] | None = None,
    qualified_skill_texts: list[str] | None = None,
    sanitizer: Callable[[dict], tuple[dict, dict]] | None = None,
    require_sanitizer: bool = True,
    transport_fn: Callable[[dict, list[dict[str, str]]], tuple[str, str, dict]] | None = None,
    mode: str = "live",
    limitations: list[str] | None = None,
) -> dict:
    """Execute a stateless stage model call with bounded stage-local repair.

    Repair calls NEVER receive accumulated chat history, prior raw responses,
    or unprojected upstream fields. Each attempt rebuilds a fresh packet with
    only the declared projected input, system instructions, qualified skills,
    and (on repair) the targeted validation error summary, passing through
    sanitization before dispatch.
    """
    if mode != "live" and transport_fn is None:
        raise QAError("non-live planner mode requires an explicit fixture transport", code="invalid_routing_config")
    if any(
        not isinstance(route.get(field), str) or not route[field].strip()
        or route[field] in {"none", "unconfigured"} for field in ("provider", "model")
    ):
        raise QAError(
            f"stage '{stage}' has no configured LLM route",
            code="llm_route_unconfigured",
            details={"stage": stage},
        )
    options = qualified_request_options(route)
    # Bind the requested wire setting, not an assertion about provider behavior.
    evidence = {"reasoning": {**route["reasoning_capability"], **options}} if options else {}
    # Every repair uses the admitted route, regardless of a later env change
    # or an injected transport mutating the dictionary it receives.
    route = deepcopy(route)
    sender = transport_fn or _default_transport_call
    max_repairs = route.get("max_repair_attempts", 1)
    if type(max_repairs) is not int or max_repairs < 0:
        max_repairs = 0

    calls = 0
    repairs = 0
    observed_model = "unknown"
    usage_acc = {
        "input_tokens": 0,
        "output_tokens": 0,
        "total_tokens": 0,
        "cost_usd": None,
        "known": True,
    }
    san_acc: dict | None = None
    last_error: str | None = None
    last_input_digest: str | None = None
    skill_list = list(qualified_skill_texts or [])
    task_vault = LocalPseudonymVault(task_id=request_id)
    active_sanitizer = sanitizer
    if active_sanitizer is None and require_sanitizer:
        active_sanitizer = resolve_sanitizer(vault=task_vault)

    for attempt in range(max_repairs + 1):
        packet = {
            "system_prompt": system_prompt,
            "qualified_skills": skill_list,
            "projected_input": projected_input,
        }
        if attempt > 0 and last_error is not None:
            packet["repair_diagnostic"] = {
                "attempt": attempt,
                "validation_error": last_error,
                "instruction": (
                    "Return a single valid JSON object matching the required schema. "
                    "Fix only the reported validation error."
                ),
            }

        sanitized_packet, san_summary = _apply_sanitizer(
            active_sanitizer, packet, required=require_sanitizer
        )
        san_acc = _merge_sanitization(san_acc, san_summary)
        packet_digest = normalized_sha(sanitized_packet)
        last_input_digest = packet_digest

        user_obj: dict[str, Any] = {
            "payload_schema": payload_schema,
            "input": sanitized_packet["projected_input"],
        }
        if sanitized_packet.get("qualified_skills"):
            user_obj["qualified_skills"] = sanitized_packet["qualified_skills"]
        if "repair_diagnostic" in sanitized_packet:
            user_obj["repair_diagnostic"] = sanitized_packet["repair_diagnostic"]

        messages = [
            {"role": "system", "content": str(sanitized_packet["system_prompt"])},
            {"role": "user", "content": json.dumps(user_obj, sort_keys=True, ensure_ascii=False)},
        ]

        # Route the exact serialized outbound request through any registered
        # authorized evaluator (e.g. Daybreak) on BOTH initial and repair calls.
        evaluate_outbound_request(
            {
                "context_kind": "repair" if attempt > 0 else "initial",
                "attempt": attempt,
                "stage": stage,
                "request_id": request_id,
                "route": {
                    "provider": route.get("provider"),
                    "model": route.get("model"),
                    "base_url_host": route.get("base_url_host", ""),
                },
                "messages": messages,
                "sanitization": san_summary,
                "packet_digest": packet_digest,
            },
            evaluator_id=route.get("outbound_evaluator_id"),
            required=bool(route.get("require_outbound_evaluator", False)),
        )

        if attempt > 0:
            repairs += 1
        calls += 1
        raw_content, obs_model, call_usage = sender(deepcopy(route), messages)
        observed_model = obs_model if (isinstance(obs_model, str) and obs_model) else "unknown"
        usage_acc = _merge_usage(usage_acc, call_usage)

        try:
            parsed = loads_strict(_strip_json_fences(raw_content))
            if not isinstance(parsed, dict):
                raise QAError("model output must be a JSON object", code="invalid_model_output")
            validated_payload = validator(parsed)
            return build_stage_output(
                stage=stage,
                request_id=request_id,
                operation_id=operation_id,
                attempt_id=attempt_id,
                subject=subject,
                projected_input=projected_input,
                sanitized_input_digest=last_input_digest,
                prompt_version=prompt_version,
                route={
                    "provider": route["provider"],
                    "requested_model": route["model"],
                    "observed_model": observed_model,
                    **evidence,
                    "base_url_host": route.get("base_url_host", ""),
                    "calls": calls,
                    "repair_attempts": repairs,
                    "usage": usage_acc if usage_acc["known"] else {
                        "input_tokens": None,
                        "output_tokens": None,
                        "total_tokens": None,
                        "cost_usd": None,
                        "known": False,
                    },
                    "mode": mode,
                },
                status="completed",
                payload_schema=payload_schema,
                payload=validated_payload,
                upstream=upstream,
                parent_artifact_digest=parent_artifact_digest,
                approved_methods=approved_methods,
                sanitization=san_acc,
                limitations=limitations,
            )
        except QAError as exc:
            last_error = f"{exc.code}: {exc}"

    return build_stage_output(
        stage=stage,
        request_id=request_id,
        operation_id=operation_id,
        attempt_id=attempt_id,
        subject=subject,
        projected_input=projected_input,
        sanitized_input_digest=last_input_digest or normalized_sha(projected_input),
        prompt_version=prompt_version,
        route={
            "provider": route["provider"],
            "requested_model": route["model"],
            "observed_model": observed_model,
            **evidence,
            "base_url_host": route.get("base_url_host", ""),
            "calls": calls,
            "repair_attempts": repairs,
            "usage": usage_acc if usage_acc["known"] else {
                "input_tokens": None,
                "output_tokens": None,
                "total_tokens": None,
                "cost_usd": None,
                "known": False,
            },
            "mode": mode,
        },
        status="hold",
        payload_schema=payload_schema,
        payload=None,
        upstream=upstream,
        parent_artifact_digest=parent_artifact_digest,
        approved_methods=approved_methods,
        sanitization=san_acc,
        hold_reasons=[last_error or "invalid_model_output"],
        limitations=limitations,
    )


def replay_stage_artifact(path: str, *, expected_stage: str | None = None) -> dict:
    """Offline zero-call verification and replay of a frozen stage-output artifact."""
    data = loads_strict(read_regular(path, limit=CAP))
    verified = verify_stage_output(data, expected_stage=expected_stage)
    replayed_route = {
        **verified["route"],
        "mode": "replay",
        "calls": 0,
        "repair_attempts": 0,
    }
    return {
        "schema": verified["schema"],
        "replayed": True,
        "model_calls_dispatched": 0,
        "artifact_digest": verified["artifact_digest"],
        "stage": verified["stage"],
        "status": verified["status"],
        "hold_reasons": verified["hold_reasons"],
        "route": verified["route"],
        "replay_route": replayed_route,
        "artifact": verified,
    }
