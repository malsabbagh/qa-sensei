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

from contextlib import suppress
from copy import deepcopy
from dataclasses import dataclass
import http.client
import json
import os
import time
from typing import Any, Callable
import urllib.error
import urllib.request
from urllib.parse import quote, unquote, urlsplit

from ..common import CAP, QAError, canon_no_lf, loads_strict, normalized_sha, read_regular, sha256_bytes
from ..api_profiles import NATIVE_API_PROFILES
from ..outbound_privacy import (
    PrivacyRefusal, check_model_input, check_route_input, check_unsupported_tools, current_privacy, screen_artifact,
)
from ..runtime_observer import record_runtime_event
from .batches import BatchPolicy, partition_input
from .protected_host import current_protected_task
from .route_boundary import current_route_boundary, validate_selected_route
from .usage_receipts import usage_record
from .budgets import resolve_budget
from .envelope import (
    build_stage_output,
    default_sanitization_summary,
    verify_stage_output,
)
from .reasoning import FIRST_PARTY_OPENAI_BASE, qualified_request_options
from .routing import route_identity
from .sanitizer import (
    BuiltinLocalSanitizer, LocalPseudonymVault, evaluate_outbound_request, resolve_sanitizer,
)

MAX_RESPONSE_BYTES = CAP
_HTTP_HEADERS = {"Content-Type": "application/json", "Accept": "application/json"}


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise QAError(
            f"refusing HTTP redirect (status {code}) from model endpoint",
            code="unexpected_redirect",
        )


def _finish_reason(body: dict, key: str) -> str:
    # Some existing compatible servers omit the field altogether. Explicit
    # null, incomplete and unknown stop signals cannot attest completion.
    if key not in body:
        return "unspecified"
    reason = body[key]
    if reason in ("stop", "length", "max_tokens", "content_filter", "tool_calls",
                  "function_call", "refusal", "incomplete", "error"):
        return reason
    return "incomplete"


def _extract_ollama_response(body: dict, requested_model: str) -> tuple[str, str, dict]:
    msg = body.get("message") if isinstance(body, dict) else None
    if not isinstance(msg, dict) or (msg.get("content") is not None and not isinstance(msg["content"], str)):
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
    usage["finish_reason"] = (_finish_reason(body, "done_reason")
                              if body.get("done", True) is True else "incomplete")
    if msg.get("tool_calls") or msg.get("function_call"):
        usage["finish_reason"] = "incomplete"
    return msg.get("content") or "", observed, usage


def _extract_openai_response(body: dict, requested_model: str) -> tuple[str, str, dict]:
    choices = body.get("choices") if isinstance(body, dict) else None
    if not isinstance(choices, list) or not choices:
        raise QAError("invalid OpenAI-compatible response shape", code="invalid_provider_response")
    msg = choices[0].get("message") if isinstance(choices[0], dict) else None
    if not isinstance(msg, dict) or (msg.get("content") is not None and not isinstance(msg["content"], str)):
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
    if known and current_route_boundary() is not None and isinstance(raw_usage, dict):
        for details, key, name, overlap in (
            ("prompt_tokens_details", "cached_tokens", "cached_input_tokens", "cached_in_input"),
            ("completion_tokens_details", "reasoning_tokens", "reasoning_tokens", "reasoning_in_output"),
        ):
            counts = raw_usage.get(details)
            value = counts.get(key) if isinstance(counts, dict) else None
            if type(value) is int and value >= 0:
                usage.update({name: value, overlap: True})
    usage["finish_reason"] = _finish_reason(choices[0], "finish_reason")
    if msg.get("refusal") or msg.get("tool_calls") or msg.get("function_call") or body.get("status") in ("failed", "incomplete"):
        usage["finish_reason"] = "incomplete"
    return msg.get("content") or "", observed, usage


def _extract_gemini_response(body: dict) -> tuple[str, str, dict]:
    if not isinstance(body, dict):
        raise QAError("invalid Gemini generateContent response", code="invalid_provider_response")
    observed = body.get("modelVersion")
    if not isinstance(observed, str) or not observed:
        observed = "unknown"
    raw = body.get("usageMetadata")
    raw = raw if isinstance(raw, dict) else {}
    input_tokens = raw.get("promptTokenCount")
    output_parts = (raw.get("candidatesTokenCount"), raw.get("thoughtsTokenCount", 0))
    total = raw.get("totalTokenCount")
    known = (all(type(v) is int and v >= 0 for v in (input_tokens, *output_parts, total))
             and total == input_tokens + sum(output_parts))
    usage = {"input_tokens": input_tokens if known else None,
             "output_tokens": sum(output_parts) if known else None,
             "total_tokens": total if known else None, "cost_usd": None, "known": known}
    feedback = body.get("promptFeedback")
    if isinstance(feedback, dict) and feedback.get("blockReason"):
        usage["finish_reason"] = "content_filter"
        return "", observed, usage
    candidates = body.get("candidates")
    if not isinstance(candidates, list) or len(candidates) != 1 or not isinstance(candidates[0], dict):
        raise QAError("invalid Gemini candidate shape", code="invalid_provider_response")
    candidate = candidates[0]
    reason = candidate.get("finishReason")
    usage["finish_reason"] = {"STOP": "stop", "MAX_TOKENS": "length", "SAFETY": "content_filter"}.get(
        reason if isinstance(reason, str) else "", "incomplete",
    )
    if usage["finish_reason"] != "stop":
        return "", observed, usage
    content = candidate.get("content")
    parts = content.get("parts") if isinstance(content, dict) else None
    if (not isinstance(parts, list) or not parts
            or any(not isinstance(part, dict) or not isinstance(part.get("text"), str) for part in parts)):
        raise QAError("invalid Gemini text response", code="invalid_provider_response")
    text = "".join(part["text"] for part in parts if part.get("thought") is not True)
    if not text.strip():
        usage["finish_reason"] = "incomplete"
    return text, observed, usage


def _http_post_json(
    url: str,
    payload: dict,
    *,
    headers: dict[str, str],
    timeout_seconds: float,
    max_response_bytes: int = MAX_RESPONSE_BYTES,
    wire_binding=None,
    wire_limit=None,
    before_send=None,
    on_acknowledged=None,
    model=None,
) -> dict:
    request_deadline = time.monotonic() + timeout_seconds
    raw_body = canon_no_lf(payload)
    req = urllib.request.Request(url, data=raw_body, headers=headers, method="POST")
    privacy = current_privacy()
    if privacy is None and current_route_boundary() is None:
        if wire_binding is not None:
            raise PrivacyRefusal("HTTP privacy task binding is no longer active")
        opener = urllib.request.build_opener(_NoRedirectHandler)
    else:
        # Eliminate ambient proxy routing. Only the selected provider sees
        # its separately admitted HTTP authentication header.
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirectHandler)
        if wire_binding != _wire_binding(req.full_url, req.data) or before_send is None or wire_limit is None:
            raise PrivacyRefusal("HTTP request changed after privacy filtering")
        if len(req.data) > wire_limit:
            raise QAError("sealed HTTP request exceeds capacity", code="input_capacity_exceeded")
        if privacy is not None:
            _check_http_request(privacy, req.full_url, req.data, model=model, limit=wire_limit)
        if wire_binding != _wire_binding(req.full_url, req.data):
            raise PrivacyRefusal("HTTP request changed during privacy verification")
        if time.monotonic() >= request_deadline:
            raise PrivacyRefusal("planner deadline expired during privacy verification")
        before_send()
    try:
        with opener.open(req, timeout=timeout_seconds) as resp:
            status = getattr(resp, "status", 200)
            if status != 200:
                raise QAError(
                    f"model endpoint returned HTTP {status}",
                    code="unavailable_route",
                    details={"http_status": status},
                )
            data = bytearray()
            while len(data) <= max_response_bytes:
                chunk = resp.read1(min(65536, max_response_bytes + 1 - len(data)))
                if time.monotonic() >= request_deadline:
                    raise QAError("response exceeded the request deadline", code="deadline_exceeded")
                if not chunk:
                    break
                data.extend(chunk)
            if len(data) > max_response_bytes:
                raise QAError(
                    f"model response exceeded {max_response_bytes} bytes",
                    code="response_too_large",
                )
            if on_acknowledged is not None and getattr(resp, "length", None) not in (None, 0):
                # HTTPResponse.read1 can return EOF before Content-Length.
                raise QAError("model endpoint closed before finishing the body", code="unavailable_route")
    except QAError:
        raise
    except urllib.error.HTTPError as exc:
        with suppress(OSError):
            exc.close()
        raise QAError(
            f"model endpoint returned HTTP {exc.code}",
            code="unavailable_route",
            details={"http_status": exc.code},
        ) from exc
    except http.client.HTTPException as exc:
        if on_acknowledged is None:
            raise
        raise QAError("model endpoint did not complete its HTTP response", code="unavailable_route") from exc
    except (urllib.error.URLError, OSError, TimeoutError) as exc:
        raise QAError(
            f"model endpoint unreachable: {exc}",
            code="unavailable_route",
        ) from exc
    # Delivery is settled once the bounded HTTP response is complete.
    # Envelope screening and decoding can still withhold the result.
    if on_acknowledged is not None:
        on_acknowledged()
    if privacy is not None:
        screen_artifact("provider-envelope", bytes(data), destination=url)
    return loads_strict(bytes(data))


def _http_payload(route, messages):
    """Compose the adapter's real payload and bind the native destination."""
    request_options = qualified_request_options(route)
    provider = route["provider"]
    base_url = route["base_url"].rstrip("/")
    cred_env = route.get("credential_env")
    if provider in NATIVE_API_PROFILES and (base_url, cred_env) != NATIVE_API_PROFILES[provider]:
        raise QAError("native model route does not match its endpoint and credential binding",
                      code="invalid_routing_config")

    if provider in ("local-ollama", "cloud-ollama"):
        options: dict[str, Any] = {"temperature": 0}
        if route.get("max_tokens") is not None:
            options["num_predict"] = route["max_tokens"]
        return f"{base_url}/chat", {
            "model": route["model"], "messages": messages, "stream": False, "format": "json",
            "options": options, **request_options,
        }

    if provider == "gemini":
        generation = {"responseMimeType": "application/json", "candidateCount": 1}
        if route.get("max_tokens") is not None:
            generation["maxOutputTokens"] = route["max_tokens"]
        return f"{base_url}/models/{quote(route['model'], safe='')}:generateContent", {
            "systemInstruction": {"parts": [{"text": messages[0]["content"]}]},
            "contents": [{"role": "user", "parts": [{"text": messages[1]["content"]}]}],
            "generationConfig": generation,
        }

    if provider in ("openai", "openai-compatible", "openrouter"):
        first_party = base_url == FIRST_PARTY_OPENAI_BASE
        body = {
            "model": route["model"], "messages": messages,
            "response_format": {"type": "json_object"}, **request_options,
        }
        if provider == "openrouter":
            body["provider"] = {"allow_fallbacks": False, "require_parameters": True}
        if not first_party and not request_options:
            body["temperature"] = 0
        if route.get("max_tokens") is not None:
            cap_key = "max_completion_tokens" if first_party else "max_tokens"
            body[cap_key] = route["max_tokens"]
        return f"{base_url}/chat/completions", body

    raise QAError(f"unsupported provider: {provider!r}", code="invalid_routing_config")


def _wire_binding(url, raw_body):
    return normalized_sha([url, raw_body.decode("utf-8")])


def _check_http_request(privacy, url, raw_body, *, model, limit):
    """Apply the same native policy to the assembled body at preflight and send."""
    target = urlsplit(url)
    if (target.scheme not in ("http", "https") or not target.hostname
            or target.username is not None or target.password is not None or target.query or target.fragment):
        raise PrivacyRefusal("HTTP route has unverified destination metadata")
    if len(raw_body) > limit:
        raise PrivacyRefusal("filtered HTTP body exceeds the input byte limit")
    body = loads_strict(raw_body)
    clean, _ = BuiltinLocalSanitizer().sanitize_packet(body)
    if clean != body:
        raise PrivacyRefusal("final HTTP body violates native sanitization")
    privacy.verify("model-request", url, {
        "method": "POST", "model": model, "path": unquote(target.path),
        "headers": _HTTP_HEADERS, "body": body,
    })


@dataclass(frozen=True)
class _PrivacyHTTPStageSender:
    """Native journal effect, executed only at the screened HTTP boundary."""

    before_send: Callable[[], None]


@dataclass(frozen=True)
class _BoundStageSender:
    bind: Callable[[dict], None]
    finish: Callable[[dict], None]


def _default_transport_call(
    route: dict,
    messages: list[dict[str, str]],
    *,
    wire_binding=None,
    wire_limit=None,
    before_send=None,
    on_acknowledged=None,
    claim_dispatch_event=None,
) -> tuple[str, str, dict]:
    # The wire tuple can carry provider usage even when not complete. Callers
    # must inspect finish_reason before treating its text as a planner result.
    privacy = current_privacy()
    if privacy is not None and (wire_binding is None or before_send is None):
        raise PrivacyRefusal("HTTP dispatch requires a sealed planner request")
    provider = route["provider"]
    if "_native_cli" in route:
        from .native_cli import call

        qualified_request_options(route)
        return call(
            route,
            messages,
            **({"before_launch": before_send} if before_send else {}),
            _claim_dispatch_event=claim_dispatch_event,
        )

    url, body = _http_payload(route, messages)
    headers = dict(_HTTP_HEADERS)
    cred_env = route.get("credential_env")
    if cred_env:
        token = os.environ.get(cred_env)
        if not token:
            raise QAError(
                f"missing required credential env var '{cred_env}'",
                code="missing_credentials",
                details={"credential_env": cred_env},
            )
        if provider == "gemini":
            headers["x-goog-api-key"] = token
        else:
            headers["Authorization"] = f"Bearer {token}"

    privacy_kwargs = {}
    if privacy is not None or current_route_boundary() is not None:
        privacy_kwargs = {
            "wire_binding": wire_binding, "wire_limit": wire_limit, "before_send": before_send, "model": route["model"],
        }
    if on_acknowledged is not None:
        privacy_kwargs["on_acknowledged"] = on_acknowledged
    resp = _http_post_json(
        url, body, headers=headers, timeout_seconds=route["timeout_seconds"],
        max_response_bytes=route.get("budget", {}).get("effective", {}).get("max_response_bytes", MAX_RESPONSE_BYTES),
        **privacy_kwargs,
    )
    if provider in ("local-ollama", "cloud-ollama"):
        return _extract_ollama_response(resp, route["model"])
    if provider == "gemini":
        return _extract_gemini_response(resp)
    if provider == "openrouter" and isinstance(resp, dict) and resp.get("error"):
        raise QAError("OpenRouter returned an error envelope", code="invalid_provider_response")
    content, observed, usage = _extract_openai_response(resp, route["model"])
    if provider == "openrouter" and observed != route["model"]:
        return "", observed, {**usage, "finish_reason": "incomplete"}
    return content, observed, usage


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


def _messages(packet: dict, payload_schema: str) -> list[dict[str, str]]:
    user = {"payload_schema": payload_schema, "input": packet["projected_input"]}
    if packet.get("qualified_skills"):
        user["qualified_skills"] = packet["qualified_skills"]
    if "repair_diagnostic" in packet:
        user["repair_diagnostic"] = packet["repair_diagnostic"]
    return [
        {"role": "system", "content": packet["system_prompt"]},
        {"role": "user", "content": json.dumps(user, sort_keys=True, ensure_ascii=False)},
    ]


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
    batching: BatchPolicy | None = None,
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
    privacy = current_privacy()
    selected = current_route_boundary()
    protected_task = current_protected_task()
    check_unsupported_tools({"projected_input": projected_input, "qualified_skills": qualified_skill_texts or []})
    if selected is not None:
        if not isinstance(transport_fn, _BoundStageSender) or not require_sanitizer:
            raise QAError("selected route requires one sealed native reservation", code="route_boundary_hold")
        check_route_input({"projected_input": projected_input, "qualified_skills": qualified_skill_texts or []})
        validate_selected_route(route)
    if privacy is not None:
        if "_native_cli" in route or route["provider"] in {"codex", "gemini-cli", "muse"}:
            raise PrivacyRefusal("native CLI workspace and provider wire are not verifiable")
        if transport_fn not in (None, _default_transport_call) and not isinstance(transport_fn, (_PrivacyHTTPStageSender, _BoundStageSender)):
            raise PrivacyRefusal("custom planner transport has no verified outbound boundary")
        if not require_sanitizer:
            raise PrivacyRefusal("outbound privacy requires QA native sanitization")
        check_model_input({"projected_input": projected_input, "qualified_skills": qualified_skill_texts or []})
    if protected_task is not None and protected_task.max_calls is not None and protected_task.calls_used >= protected_task.max_calls:
        raise QAError(
            f"protected planning task '{protected_task.task_id}' has no remaining call budget",
            code="insufficient_call_budget",
        )
    options = qualified_request_options(route)
    # Bind the requested wire setting, not an assertion about provider behavior.
    evidence = {"reasoning": {**route["reasoning_capability"], **options}} if options else {}
    # Every repair uses the admitted route, regardless of a later env change
    # or an injected transport mutating the dictionary it receives.
    route = deepcopy(route)
    sender = transport_fn or _default_transport_call
    budget = route.get("budget") or resolve_budget([("invocation", route)])
    effective = budget["effective"]
    available = min(effective["max_calls"], route.pop("_available_calls", effective["max_calls"]))
    start = time.monotonic()
    deadlines = [start + effective[key] for key in ("deadline_seconds", "total_timeout_seconds")
                 if effective[key] is not None]
    if "_workflow_deadline" in route:
        deadlines.append(route.pop("_workflow_deadline"))
    deadline = min(deadlines, default=float("inf"))
    # Legacy library callers can still pass a complete raw route. Synchronize
    # its wire fields once, before digesting it or handing it to a sender.
    for key, field in (("max_tokens", "max_output_tokens"), ("timeout_seconds", "timeout_seconds"),
                       ("max_repair_attempts", "max_retries")):
        if "budget" in route and key in route and route[key] != effective[field]:
            raise QAError(f"admitted budget disagrees with route.{key}", code="invalid_routing_config")
        route[key] = effective[field]
    route.setdefault("stage", stage)
    route["budget"] = budget
    route_sha256 = normalized_sha(route_identity(route))
    execution = {
        "profile_sha256": route_sha256,
        "budget": budget, "available_calls": available,
        "finish_reasons": [], "packet_digests": [],
        "batch_digests": [normalized_sha(projected_input)], "result_digests": [],
    }
    evidence["execution"] = execution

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
    task_vault = privacy.planner_vault if privacy is not None else LocalPseudonymVault(task_id=request_id)
    active_sanitizer = sanitizer
    if active_sanitizer is None and require_sanitizer:
        active_sanitizer = resolve_sanitizer(vault=task_vault)

    def receipt(*, payload=None, reason=None):
        if not reason and time.monotonic() >= deadline:
            reason = "deadline_exceeded: validation finished after the admitted deadline"
            payload = None
        completed = len(execution["result_digests"])
        execution["next_batch"] = completed + 1 if completed < len(execution["batch_digests"]) else None
        output = build_stage_output(
            stage=stage, request_id=request_id, operation_id=operation_id, attempt_id=attempt_id,
            subject=subject, projected_input=projected_input,
            sanitized_input_digest=last_input_digest or normalized_sha(projected_input),
            prompt_version=prompt_version,
            route={
                "provider": route["provider"], "requested_model": route["model"],
                "observed_model": observed_model, **evidence,
                "base_url_host": route.get("base_url_host", ""),
                "calls": calls, "repair_attempts": repairs,
                "usage": usage_acc, "mode": mode,
            },
            status="hold" if reason else "completed",
            payload_schema=payload_schema, payload=payload, upstream=upstream,
            parent_artifact_digest=parent_artifact_digest,
            approved_methods=approved_methods, sanitization=san_acc,
            hold_reasons=[reason] if reason else [], limitations=limitations,
        )
        if privacy is not None:
            screen_artifact("planner-receipt", canon_no_lf(output))
        return output

    # Even an empty JSON object must fit inside the selected wire envelope.
    minimal = {"message": {"content": "{}"}}
    if route["provider"] in ("openai", "openai-compatible", "openrouter"):
        minimal = {"choices": [minimal]}
    elif route["provider"] == "gemini":
        minimal = {"candidates": [{"finishReason": "STOP", "content": {"parts": [{"text": "{}"}]}}]}
    if effective["max_response_bytes"] < len(canon_no_lf(minimal)):
        return receipt(reason="response_capacity_exceeded: max_response_bytes cannot fit a JSON response")

    def packet_for(part, extra=""):
        return {"system_prompt": system_prompt + extra, "qualified_skills": skill_list,
                "projected_input": part}

    def fits(part, extra):
        limit = effective["max_input_bytes"]
        return (limit is None or
                len(canon_no_lf(_messages(packet_for(part, extra), payload_schema)))
                <= limit - effective["planning_headroom_bytes"])

    try:
        parts = partition_input(projected_input, batching, fits)
    except QAError as exc:
        return receipt(reason=f"{exc.code}: {exc}")
    execution["batch_digests"] = [normalized_sha(part) for part in parts]
    if selected is not None and len(parts) != 1:
        return receipt(reason="selected_route_requires_one_request")
    # A legacy repair allowance is never consent to extra initial requests.
    initial_limit = available if "max_calls" in budget["requested"] else min(1, available)
    if len(parts) > initial_limit:
        return receipt(reason=f"insufficient_call_budget: {len(parts)} initial batches require explicit "
                              f"max_calls, available {initial_limit}")

    def part_prompt(index):
        if len(parts) == 1:
            return ""
        if not batching.output_field:
            return batching.prompt()
        # Keep at least one output slot for each remaining nonempty part.
        allowance = batching.max_parts - (len(parts) - 1 - index)
        return batching.prompt(allowance)

    def prepare(packet, repair=False):
        if privacy is None:
            sanitized, summary = _apply_sanitizer(active_sanitizer, packet, required=require_sanitizer)
        else:
            check_model_input(packet)
            try:
                sanitized, summary = _apply_sanitizer(active_sanitizer, deepcopy(packet), required=True)
            except Exception:
                raise PrivacyRefusal("QA native sanitization refused the packet") from None
            sanitized = privacy.project(sanitized)
            clean, _ = BuiltinLocalSanitizer().sanitize_packet(sanitized)
            if clean != sanitized:
                raise PrivacyRefusal("privacy projection violates QA native sanitization")
        if selected is not None and BuiltinLocalSanitizer().sanitize_packet(sanitized)[0] != sanitized:
            raise QAError("sealed request violates native sanitization", code="route_boundary_hold")
        messages = _messages(sanitized, payload_schema)
        limit = effective["max_input_bytes"]
        reserve = 0 if repair else effective["planning_headroom_bytes"]
        if limit is not None and len(canon_no_lf(messages)) > limit - reserve:
            return None
        binding, wire_limit, url = None, None, None
        if privacy is not None or selected is not None:
            wire_limit = min(CAP, limit - reserve) if limit is not None else CAP
            if "_native_cli" in route:
                from .native_cli import stdin_payload

                raw_body = stdin_payload(route, messages)
                binding = sha256_bytes(raw_body)
            else:
                url, body = _http_payload(route, messages)
                raw_body = canon_no_lf(body)
                if privacy is not None:
                    _check_http_request(privacy, url, raw_body, model=route["model"], limit=wire_limit)
                binding = _wire_binding(url, raw_body)
            if len(raw_body) > wire_limit:
                return None
        return messages, summary, normalized_sha(sanitized), binding, wire_limit, url

    # Check *every* sanitized initial request before the first paid effect.
    prepared = [prepare(packet_for(part, part_prompt(i))) for i, part in enumerate(parts)]
    if any(item is None for item in prepared):
        return receipt(reason="input_capacity_exceeded: sanitized message exceeds max_input_bytes")
    # An oversized subject, methods list or coverage manifest cannot be fixed
    # by retrying a model. Verify that receipt metadata alone can be persisted.
    receipt(reason="capacity_preflight")
    if mode == "live" and "_native_cli" in route:
        from .native_cli import preflight

        # Local version/login probes occur before any paid-stage send intent.
        # A failed probe cannot debit calls or start a recoverable turn.
        try:
            preflight(route["_native_cli"], min(deadline - time.monotonic(), effective["timeout_seconds"]))
        except QAError as exc:
            return receipt(reason=f"{exc.code}: {exc}")
    results = []
    for index, part in enumerate(parts):
        attempt = 0
        extra = part_prompt(index)
        if len(parts) > 1 and batching.output_field:
            used = sum(len(p[batching.output_field]) for p in results)
            allowance = batching.max_parts - used - (len(parts) - index - 1)
            extra = batching.prompt(allowance)
            if extra != part_prompt(index):
                prepared[index] = prepare(packet_for(part, extra))
                if prepared[index] is None:
                    return receipt(reason="input_capacity_exceeded: sanitized batch exceeds max_input_bytes")
        while True:
            if attempt:
                packet = packet_for(part, extra)
                packet["repair_diagnostic"] = {
                    "attempt": attempt, "validation_error": last_error,
                    "instruction": ("Return a single valid JSON object matching the required schema. "
                                    "Fix only the reported validation error."),
                }
                dispatch = prepare(packet, repair=True)
                if dispatch is None:
                    return receipt(reason="input_capacity_exceeded: validation repair exceeds max_input_bytes")
            else:
                dispatch = prepared[index]
            messages, san_summary, packet_digest, wire_binding, wire_limit, wire_url = dispatch
            san_acc = _merge_sanitization(san_acc, san_summary)
            last_input_digest = packet_digest
            # Route the exact serialized outbound request through any registered
            # authorized evaluator (e.g. Daybreak) on BOTH initial and repair calls.
            try:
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
            except QAError:
                if privacy is not None:
                    raise PrivacyRefusal("QA native outbound evaluator refused the request") from None
                raise

            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return receipt(reason="deadline_exceeded: no time left for dispatch")
            admitted = deepcopy(route)
            admitted["timeout_seconds"] = min(remaining, effective["timeout_seconds"])
            dispatched = False
            http_acknowledged = False
            dispatch_recorded = False
            charge_recorded = False

            def claim_dispatch_event() -> bool:
                """Return True if already emitted; otherwise claim emission and return False."""
                nonlocal dispatch_recorded
                if dispatch_recorded:
                    return True
                dispatch_recorded = True
                return False

            def record_send():
                nonlocal dispatched, calls, repairs
                if protected_task is not None:
                    protected_task.reserve_call_slot()
                if selected is not None:
                    if current_route_boundary() is not selected:
                        raise QAError("selected route grant changed", code="route_boundary_hold")
                    validate_selected_route(route)
                    if "_native_cli" in route:
                        from .native_cli import stdin_payload

                        if wire_binding != sha256_bytes(stdin_payload(admitted, messages)):
                            raise QAError("native stdin changed after admission", code="route_boundary_hold")
                    transport_fn.bind({"request_sha256": wire_binding, "route_sha256": route_sha256,
                                       "grant_sha256": selected.grant_sha256})
                elif isinstance(transport_fn, _PrivacyHTTPStageSender):
                    transport_fn.before_send()
                if attempt:
                    repairs += 1
                calls += 1
                execution["packet_digests"].append(packet_digest)
                dispatched = True
                if not claim_dispatch_event():
                    record_runtime_event(
                        "dispatch",
                        boundary="qasensei_v2.planner.transport.call_stage_model",
                        operation_id=operation_id,
                        subject_sha256=normalized_sha(subject),
                        stage=stage,
                        details={
                            "attempt_id": attempt_id,
                            "provider": route.get("provider"),
                            "request_sha256": wire_binding or packet_digest,
                            "route_sha256": route_sha256,
                        },
                    )

            def acknowledge_http():
                nonlocal http_acknowledged
                http_acknowledged = True

            def finish_dispatch(outcome, usage=None):
                nonlocal charge_recorded
                rec = usage_record(
                    subject=subject, operation=operation_id, stage=stage, attempt=attempt_id,
                    request=request_id, route=route, usage=usage, outcome=outcome,
                )
                transport_fn.finish(rec)
                if not charge_recorded:
                    charge_recorded = True
                    record_runtime_event(
                        "charge",
                        boundary="qasensei_v2.planner.transport.call_stage_model",
                        operation_id=operation_id,
                        subject_sha256=normalized_sha(subject),
                        stage=stage,
                        details={
                            "attempt_id": attempt_id,
                            "outcome": rec["outcome"],
                            "unit_basis": rec["unit_basis"],
                            "units": rec["units"],
                            "estimated_cost_usd": None,
                        },
                    )

            try:
                if selected is not None:
                    validate_selected_route(route)
                    raw_content, obs_model, call_usage = _default_transport_call(
                        admitted, messages, wire_binding=wire_binding, wire_limit=wire_limit,
                        before_send=record_send, on_acknowledged=acknowledge_http,
                        claim_dispatch_event=claim_dispatch_event,
                    )
                    if not dispatched:
                        raise QAError("native delivery hook was not reached", code="route_boundary_hold")
                elif privacy is None:
                    record_send()
                    if sender is _default_transport_call:
                        raw_content, obs_model, call_usage = _default_transport_call(
                            admitted, messages, claim_dispatch_event=claim_dispatch_event,
                        )
                    else:
                        raw_content, obs_model, call_usage = sender(admitted, messages)
                else:
                    if current_privacy() is not privacy:
                        raise PrivacyRefusal("HTTP privacy task binding changed")
                    raw_content, obs_model, call_usage = _default_transport_call(
                        admitted, messages, wire_binding=wire_binding, wire_limit=wire_limit,
                        before_send=record_send,
                        claim_dispatch_event=claim_dispatch_event,
                    )
            except QAError as exc:
                if selected is not None and dispatched:
                    http_status = exc.details.get("http_status")
                    if exc.code == "native_launch_not_started":
                        calls -= 1
                        execution["packet_digests"].pop()
                        finish_dispatch("not_sent")
                        return receipt(reason="native_launch_not_started")
                    if http_acknowledged:
                        finish_dispatch("acknowledged")
                    elif type(http_status) is int and 400 <= http_status < 500 and http_status != 408:
                        # The response establishes rejection, including auth errors.
                        # The status alone cannot attest invoice or token usage.
                        finish_dispatch("rejected")
                    else:
                        raise QAError(
                            "The selected request may have been sent. Reconcile the original native attempt.",
                            code="planner_reconciliation_required",
                            details={"stage_id": stage, "attempt_id": attempt_id,
                                     "reason": "selected_dispatch_unsettled"},
                        ) from None
                if isinstance(exc, PrivacyRefusal):
                    if not dispatched:
                        raise
                    usage_acc = _merge_usage(usage_acc, {"known": False})
                    execution["finish_reasons"].append("invalid_provider_response")
                    return receipt(reason="outbound_privacy_refused: provider response withheld")
                # Dispatch may have taken effect. Do not retry an outage, an
                # invalid wire response or an unknown result as a JSON repair.
                if exc.code not in {"unavailable_route", "invalid_provider_response", "invalid_json",
                                    "response_too_large", "deadline_exceeded"}:
                    raise
                usage_acc = _merge_usage(usage_acc, {"known": False})
                execution["finish_reasons"].append(exc.code)
                status = exc.details.get("http_status")
                suffix = f" (HTTP {status})" if type(status) is int else ""
                return receipt(reason=f"{exc.code}{suffix}: provider response unavailable, no replay")
            if selected is not None:
                # The transport returned an observation. Stage validation below
                # decides usability independently of delivery and usage.
                finish_dispatch("acknowledged", call_usage)
            if not charge_recorded:
                charge_recorded = True
                rec = usage_record(
                    subject=subject, operation=operation_id, stage=stage, attempt=attempt_id,
                    request=request_id, route=route, usage=call_usage, outcome="acknowledged",
                )
                record_runtime_event(
                    "charge",
                    boundary="qasensei_v2.planner.transport.call_stage_model",
                    operation_id=operation_id,
                    subject_sha256=normalized_sha(subject),
                    stage=stage,
                    details={
                        "attempt_id": attempt_id,
                        "outcome": rec["outcome"],
                        "unit_basis": rec["unit_basis"],
                        "units": rec["units"],
                        "estimated_cost_usd": None,
                    },
                )
            observed_model = obs_model if (isinstance(obs_model, str) and obs_model) else "unknown"
            usage_acc = _merge_usage(usage_acc, call_usage)
            reason = call_usage.get("finish_reason", "unspecified")
            if reason in ("stop", "unspecified") and (not isinstance(raw_content, str) or not raw_content.strip()):
                reason = "no_output"
            execution["finish_reasons"].append(reason)
            if time.monotonic() >= deadline:
                return receipt(reason="deadline_exceeded: response arrived after the admitted deadline")
            if reason not in ("stop", "unspecified"):
                return receipt(reason=f"incomplete_provider_output: {reason}")
            if len(raw_content.encode("utf-8")) > effective["max_response_bytes"]:
                return receipt(reason="response_too_large: content exceeds max_response_bytes")

            try:
                parsed = loads_strict(_strip_json_fences(raw_content))
                if privacy is not None:
                    privacy.verify("provider-content", wire_url, parsed)
                if not isinstance(parsed, dict):
                    raise QAError("model output must be a JSON object", code="invalid_model_output")
                if len(parts) > 1 and batching.validate_part:
                    result = batching.validate_part(parsed, part)
                    if batching.output_field and len(result[batching.output_field]) > allowance:
                        raise QAError(f"batch exceeds remaining capacity of {allowance} {batching.output_field}",
                                      code="plan_capacity_exceeded")
                else:
                    result = validator(parsed)
            except PrivacyRefusal:
                execution["finish_reasons"][-1] = "invalid_provider_response"
                return receipt(reason="outbound_privacy_refused: provider content withheld")
            except QAError as exc:
                last_error = ("invalid_model_output: response did not satisfy the stage schema"
                              if privacy is not None else f"{exc.code}: {exc}")
                # Repairs share the stage allowance and cannot consume calls
                # needed for subsequent complete batches.
                if (selected is not None or repairs >= effective["max_retries"] or calls + len(parts) - index > available
                        or exc.code == "plan_capacity_exceeded"):
                    return receipt(reason=last_error)
                attempt += 1
                continue
            results.append(result)
            execution["result_digests"].append(normalized_sha(result))
            break

    if len(results) == 1:
        return receipt(payload=results[0])
    try:
        merged = validator(batching.combine(results))
    except QAError as exc:
        reason = ("invalid_model_output: combined response did not satisfy the stage schema"
                  if privacy is not None else f"{exc.code}: {exc}")
        return receipt(reason=reason)
    return receipt(payload=merged)


def replay_stage_artifact(path: str, *, expected_stage: str | None = None) -> dict:
    """Offline zero-call verification and replay of a frozen stage-output artifact."""
    data = loads_strict(read_regular(path, limit=CAP))
    verified = verify_stage_output(data, expected_stage=expected_stage)
    if current_privacy() is not None:
        screen_artifact("planner-replay", canon_no_lf(verified))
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
