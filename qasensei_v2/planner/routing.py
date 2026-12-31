"""Configuration and explicit per-stage model routing for QA-Sensei planning (#54).

Enforces:
- Closed versioned config schema (`sensei.qa.planner-config/1.0`).
- QA-wide `default_route` plus explicit per-stage `stage_overrides`.
- Caller-owned credentials via env var name only (never raw secrets in config).
- Zero silent fallback: invalid configs, missing credentials, or unavailable
  required routes raise typed `QAError` holds immediately.
"""
from __future__ import annotations

import ipaddress
import os
import re
from typing import Mapping
from urllib.parse import urlsplit

from ..common import CAP, QAError, loads_strict, read_regular
from ..api_profiles import CLI_PROVIDERS, NATIVE_API_PROFILES, QA_PROVIDERS
from .budgets import NATIVE_FIELDS, environment_controls, resolve_budget, validate_controls
from .reasoning import (
    FIRST_PARTY_OPENAI_BASE as _FIRST_PARTY_OPENAI_BASE,
    _matches_option_binding,
    known_first_party_model,
    resolve_reasoning,
    validate_capabilities,
    validate_intent,
    validate_option_map,
)
from .repository_routing import (
    check_stage_ids,
    parse_hosted_stage_routes,
    stage_env_suffix,
    validate_pair,
    validate_repository_routing,
)

PLANNER_CONFIG_SCHEMA = "sensei.qa.planner-config/1.0"

PLANNER_STAGES = (
    "acceptance",
    "verification",
    "integration",
    "formal",
    "failure-analysis",
)

SUPPORTED_PROVIDERS = QA_PROVIDERS

DEFAULT_BASE_URLS = {
    "local-ollama": "http://127.0.0.1:11434/api",
    "cloud-ollama": "https://ollama.com/api",
    **{key: profile[0] for key, profile in NATIVE_API_PROFILES.items()},
}

# Canonical adapter capabilities, not default provider or model selections.

DEFAULT_CREDENTIAL_ENVS = {
    "local-ollama": None,
    "cloud-ollama": "OLLAMA_API_KEY",
    "openai-compatible": "OPENAI_API_KEY",
    **{key: profile[1] for key, profile in NATIVE_API_PROFILES.items()},
    **dict.fromkeys(CLI_PROVIDERS),
}

_FORBIDDEN_SECRET_KEYS = frozenset({
    "api_key",
    "apikey",
    "token",
    "access_token",
    "auth_token",
    "secret",
    "client_secret",
    "password",
    "authorization",
    "bearer",
    "private_key",
})

_ENV_NAME_RE = re.compile(r"^[A-Z_][A-Z0-9_]{0,127}$")
_MODEL_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$")
_ROUTE_KEYS = frozenset({
    "provider",
    "model",
    "base_url",
    "credential_env",
    *NATIVE_FIELDS,
    "reasoning",
    "provider_options",
    "reasoning_capabilities",
})
_CONFIG_KEYS = frozenset({
    "schema",
    "default_route",
    "stage_overrides",
})


def _is_loopback_host(host: str | None) -> bool:
    if not host:
        return False
    if host.lower() == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def _reject_secret_keys(obj: object, path: str) -> None:
    if isinstance(obj, dict):
        for key, val in obj.items():
            if isinstance(key, str) and key.lower() in _FORBIDDEN_SECRET_KEYS:
                raise QAError(
                    f"forbidden raw secret field in routing config: {path}.{key}",
                    code="invalid_routing_config",
                    details={"field": f"{path}.{key}"},
                )
            _reject_secret_keys(val, f"{path}.{key}")
    elif isinstance(obj, list):
        for idx, item in enumerate(obj):
            _reject_secret_keys(item, f"{path}[{idx}]")


def _validate_base_url(provider: str, raw_url: str, path: str) -> str:
    if not isinstance(raw_url, str) or not raw_url.strip():
        raise QAError(
            f"{path}.base_url must be a nonempty URL string",
            code="invalid_routing_config",
        )
    cleaned = raw_url.strip().rstrip("/")
    try:
        parsed = urlsplit(cleaned)
        _ = parsed.port  # Validate the port as well as the split URL.
    except ValueError:
        raise QAError(f"{path}.base_url has an invalid hostname or port",
                      code="invalid_routing_config") from None
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise QAError(
            f"{path}.base_url must use http/https with a valid hostname",
            code="invalid_routing_config",
            details={"base_url_host": parsed.hostname or ""},
        )
    if parsed.username is not None or parsed.password is not None or parsed.query or parsed.fragment:
        raise QAError(
            f"{path}.base_url must not contain credentials, query, or fragment",
            code="invalid_routing_config",
        )
    if provider == "local-ollama":
        if not _is_loopback_host(parsed.hostname):
            raise QAError(
                f"{path}.base_url for local-ollama must target a loopback host",
                code="invalid_routing_config",
                details={"base_url_host": parsed.hostname},
            )
    elif provider == "cloud-ollama":
        if parsed.scheme != "https":
            raise QAError(
                f"{path}.base_url for cloud-ollama must use https",
                code="invalid_routing_config",
                details={"base_url_host": parsed.hostname},
            )
    elif provider == "openai-compatible":
        if parsed.scheme != "https" and not _is_loopback_host(parsed.hostname):
            raise QAError(
                f"{path}.base_url for openai-compatible must use https or loopback",
                code="invalid_routing_config",
                details={"base_url_host": parsed.hostname},
            )
    return cleaned


def _normalize_route(route: object, path: str, *, stage: str | None = None) -> dict:
    if not isinstance(route, dict):
        raise QAError(f"{path} must be an object", code="invalid_routing_config")
    _reject_secret_keys(route, path)
    extra = sorted(set(route.keys()) - _ROUTE_KEYS)
    if extra:
        raise QAError(
            f"{path} has unexpected keys: {extra}",
            code="invalid_routing_config",
            details={"unexpected_keys": extra},
        )
    if route and set(route) <= NATIVE_FIELDS and path.startswith("stage_overrides."):
        return validate_controls(route, path, stage=True)
    provider = route.get("provider")
    if provider not in SUPPORTED_PROVIDERS:
        raise QAError(
            f"{path}.provider must be one of {list(SUPPORTED_PROVIDERS)}",
            code="invalid_routing_config",
            details={"provider": provider},
        )
    model = route.get("model")
    if not isinstance(model, str) or not _MODEL_RE.fullmatch(model):
        raise QAError(
            f"{path}.model must be a valid nonempty model identifier",
            code="invalid_routing_config",
        )
    if provider in CLI_PROVIDERS:
        if route.get("base_url") is not None or route.get("credential_env") is not None:
            raise QAError(f"{path}: native CLI routes do not accept API endpoints or credential aliases",
                          code="invalid_routing_config")
        base_url = None
    elif "base_url" in route and route["base_url"] is not None:
        base_url = _validate_base_url(provider, route["base_url"], path)
    elif provider in DEFAULT_BASE_URLS:
        base_url = DEFAULT_BASE_URLS[provider]
    else:
        raise QAError(
            f"{path}.base_url is required for provider {provider}",
            code="invalid_routing_config",
        )

    if provider in NATIVE_API_PROFILES and base_url != DEFAULT_BASE_URLS[provider]:
        raise QAError(f"{path}.base_url must match the native {provider} endpoint",
                      code="invalid_routing_config")

    # Check the actual pair for every source, including native profiles.
    # Unrecognized names remain usable without optional model capabilities.
    if (
        model in {"none", "unconfigured"}
        or (provider == "local-ollama" and model.endswith((":cloud", "-cloud")))
        or (provider in {"local-ollama", "cloud-ollama"} and known_first_party_model(model))
        or (provider in {"openai", "openai-compatible"} and base_url == _FIRST_PARTY_OPENAI_BASE
            and ":" in model and not model.startswith("ft:"))
        or (provider == "openai" and "/" in model)
        or (provider == "gemini" and not re.fullmatch(r"gemini-[A-Za-z0-9._-]+", model))
        or (provider == "openrouter" and (not re.fullmatch(r"[a-zA-Z0-9._-]+/[a-zA-Z0-9._:-]+", model)
                                           or model.startswith("openrouter/")))
    ):
        if stage is not None:
            raise _route_missing(stage, "incompatible_model")
        raise QAError(
            f"{path}.model is incompatible with the selected provider",
            code="invalid_routing_config", details={"provider": provider, "model": model},
        )

    if "credential_env" in route:
        cred_env = route["credential_env"]
        if cred_env is not None and (
            not isinstance(cred_env, str) or not _ENV_NAME_RE.fullmatch(cred_env)
        ):
            raise QAError(
                f"{path}.credential_env must be a valid env var name or null",
                code="invalid_routing_config",
            )
    else:
        cred_env = DEFAULT_CREDENTIAL_ENVS[provider]

    if provider in NATIVE_API_PROFILES and cred_env != DEFAULT_CREDENTIAL_ENVS[provider]:
        raise QAError(f"{path}.credential_env must match the native {provider} key binding",
                      code="invalid_routing_config")
    if provider == "cloud-ollama" and not cred_env:
        raise QAError(
            f"{path}.credential_env is required for cloud-ollama",
            code="invalid_routing_config",
        )
    if provider == "openai-compatible" and not cred_env and not _is_loopback_host(urlsplit(base_url).hostname):
        raise QAError(
            f"{path}.credential_env is required for non-loopback openai-compatible endpoints",
            code="invalid_routing_config",
        )

    normalized = {
        "provider": provider,
        "model": model,
        "base_url": base_url,
        "credential_env": cred_env,
        **validate_controls(route, path, stage=path.startswith("stage_overrides.")),
    }
    if "reasoning" in route:
        normalized["reasoning"] = validate_intent(route["reasoning"], f"{path}.reasoning")
    if "provider_options" in route:
        normalized["provider_options"] = validate_option_map(route["provider_options"], f"{path}.provider_options")
    if "reasoning_capabilities" in route:
        normalized["reasoning_capabilities"] = validate_capabilities(
            provider, route["reasoning_capabilities"], f"{path}.reasoning_capabilities",
        )
    return normalized


def validate_planner_config(config: object) -> dict:
    """Validate and normalize a `sensei.qa.planner-config/1.0` object."""
    if not isinstance(config, dict):
        raise QAError("planner config must be a JSON object", code="invalid_routing_config")
    _reject_secret_keys(config, "config")
    extra = sorted(set(config.keys()) - _CONFIG_KEYS)
    if extra:
        raise QAError(
            f"planner config has unexpected keys: {extra}",
            code="invalid_routing_config",
            details={"unexpected_keys": extra},
        )
    if config.get("schema") != PLANNER_CONFIG_SCHEMA:
        raise QAError(
            f"planner config schema must be {PLANNER_CONFIG_SCHEMA}",
            code="invalid_routing_config",
        )
    default_route = _normalize_route(config.get("default_route"), "default_route")
    raw_overrides = config.get("stage_overrides", {})
    if not isinstance(raw_overrides, dict):
        raise QAError(
            "stage_overrides must be an object",
            code="invalid_routing_config",
        )
    overrides: dict[str, dict] = {}
    for stage_name in sorted(raw_overrides.keys()):
        if stage_name not in PLANNER_STAGES:
            raise QAError(
                f"unknown stage override: {stage_name!r} (allowed: {list(PLANNER_STAGES)})",
                code="invalid_routing_config",
                details={"stage": stage_name},
            )
        overrides[stage_name] = _normalize_route(
            raw_overrides[stage_name],
            f"stage_overrides.{stage_name}",
        )
    return {
        "schema": PLANNER_CONFIG_SCHEMA,
        "default_route": default_route,
        "stage_overrides": overrides,
    }


def load_planner_config(path: str) -> dict:
    """Load and strictly validate a planner config JSON file."""
    data = loads_strict(read_regular(path, limit=CAP))
    return validate_planner_config(data)


def _env_pair(env: Mapping[str, str], prefix: str) -> dict:
    pair = environment_controls(env, prefix)
    for key in ("provider", "model", "reasoning"):
        value = env.get(f"{prefix}_{key.upper()}")
        if value and value.strip():
            pair[key] = value.strip()
    return pair


def _route_missing(stage: str, reason: str) -> QAError:
    return QAError(
        f"stage '{stage}' has no compatible configured LLM route ({reason}); "
        "set SENSEI provider/model environment overrides or explicit repository/native configuration",
        code="llm_route_unconfigured",
        details={"stage": stage, "reason": reason},
    )


def route_identity(route: dict) -> dict:
    """Stable identity shared by route admission, receipts and checkpoint reuse."""
    identity = {
        key: route.get(key)
        for key in ("stage", "provider", "model", "base_url", "credential_env",
                    "timeout_seconds", "max_tokens", "max_repair_attempts", "budget")
    }
    if "_native_cli" in route:
        from .native_cli import profile_binding

        identity["native_cli"] = profile_binding(route["_native_cli"])
    if route.get("request_options"):
        identity["request_options"] = route["request_options"]
        identity["reasoning_capability"] = route["reasoning_capability"]
    return identity


def resolve_stage_route(
    config: dict | None,
    stage: str,
    *,
    env: Mapping[str, str] | None = None,
    shared_config: dict | None = None,
    invocation: dict | None = None,
    native_stage: dict | None = None,
    advisory_ids: tuple[str, ...] = (),
    require_credentials: bool = True,
) -> dict:
    """Freeze a registered stage's explicit provider/model route before dispatch.

    Selected compatibility-only resolution returns credential_present=None.
    True and False are observations made by native credential lookup.
    """
    advisory_stages = tuple(f"advice-{sid}" for sid in advisory_ids)
    registered = (*PLANNER_STAGES, *advisory_stages)
    check_stage_ids(registered, "registered QA planner stages")
    if stage not in registered:
        raise QAError(
            f"unknown planner stage: {stage!r}",
            code="invalid_routing_config",
            details={"stage": stage},
        )
    environ = env if env is not None else os.environ
    cfg = validate_planner_config(config) if config is not None else None
    shared = validate_repository_routing(shared_config) if shared_config is not None else {}
    shared_tool = shared.get("tools", {}).get("qa", {})
    hosted = parse_hosted_stage_routes(environ.get("SENSEI_STAGE_ROUTES"))
    configured_stages = {*hosted, *shared_tool.get("stages", {})}
    check_stage_ids((*registered, *sorted(configured_stages)), "QA route stage IDs")
    unknown = sorted(s for s in configured_stages if s not in PLANNER_STAGES and not s.startswith("advice-"))
    if unknown:
        raise QAError(
            f"unknown QA route stage(s): {', '.join(unknown)}",
            code="invalid_routing_config",
            details={"stages": unknown},
        )
    stage_env = _env_pair(environ, f"SENSEI_QA_{stage_env_suffix(stage)}")
    for key, value in hosted.get(stage, {}).items():
        if key in stage_env and stage_env[key] != value:
            raise QAError(
                f"conflicting stage environment routes for stage '{stage}', field '{key}'",
                code="invalid_routing_config",
                details={"stage": stage, "field": key},
            )
        stage_env[key] = value

    layers = [
        ("invocation", validate_pair(invocation, "invocation") if invocation else {}),
        ("env.stage", stage_env),
        ("env.tool", _env_pair(environ, "SENSEI_QA")),
        ("env.global", _env_pair(environ, "SENSEI")),
        ("shared.stage", shared_tool.get("stages", {}).get(stage, {})),
        ("shared.tool", shared_tool.get("default", {})),
        ("shared.global", shared.get("default", {})),
        ("native.overlay", native_stage or {}),
        ("native.stage", cfg["stage_overrides"].get(stage, {}) if cfg else {}),
        ("native.tool", cfg["default_route"] if cfg else {}),
    ]
    provider_entry = next(((source, layer) for source, layer in layers if "provider" in layer), None)
    model_index = next((idx for idx, (_, layer) in enumerate(layers) if "model" in layer), None)
    if provider_entry is None:
        raise _route_missing(stage, "missing_provider" if model_index is not None else "missing_provider_and_model")
    if model_index is None:
        raise _route_missing(stage, "missing_model")
    provider_source, profile = provider_entry
    provider = profile["provider"]
    model_source, model_layer = layers[model_index]
    model = model_layer["model"]
    # When a model was configured under a different provider, don't move it
    # to the new provider. A higher-priority model-only override applies to
    # the explicit provider resolved below it.
    model_profile = next((layer for _, layer in layers[model_index:] if "provider" in layer), {})
    if model_profile.get("provider", provider) != provider:
        raise _route_missing(stage, "missing_or_incompatible_model")

    budget = resolve_budget(layers)
    controls = budget["effective"]
    raw = {
        **{key: profile[key] for key in ("provider", "base_url", "credential_env") if key in profile},
        "model": model,
    }
    if not provider_source.startswith("native."):
        # An explicitly selected provider uses its canonical adapter profile,
        # not an endpoint or a model bound to a lower-priority custom profile.
        endpoint = _FIRST_PARTY_OPENAI_BASE if provider == "openai-compatible" else DEFAULT_BASE_URLS.get(provider)
        if model_profile.get("base_url") not in (None, endpoint):
            raise _route_missing(stage, "missing_or_incompatible_model")
        if provider == "openai-compatible":
            raw["base_url"] = endpoint

    route = _normalize_route(raw, f"{stage}.route", stage=stage)
    endpoints = {**DEFAULT_BASE_URLS, "openai-compatible": _FIRST_PARTY_OPENAI_BASE}
    route_sources = {"provider": provider_source, "model": model_source}
    if provider in CLI_PROVIDERS:
        from .native_cli import public_profile, resolve_profile

        if controls["max_output_tokens"] is not None:
            raise QAError("native CLI profile does not implement a wire output-token limit",
                          code="invalid_routing_config")
        options = {}
        selected_cli, effort = None, None
        for idx, (source, layer) in enumerate(layers):
            option_map = layer.get("provider_options", {})
            if option_map and source != "shared.global" and set(option_map) - set(SUPPORTED_PROVIDERS):
                raise QAError("unknown QA provider options", code="invalid_routing_config")
            if not _matches_option_binding(layers, idx, route, endpoints):
                continue
            if (option_map and provider not in option_map
                    and (source == "invocation" or layer.get("provider") == provider)):
                raise QAError("explicit options do not name the selected native CLI",
                              code="invalid_routing_config")
            if selected_cli is None and provider in option_map:
                selected_cli = option_map[provider]
                route_sources["provider_options"] = source
            if effort is None and "reasoning" in layer:
                effort = layer["reasoning"]
                route_sources["reasoning"] = source
        profile = resolve_profile(provider, selected_cli or {}, effort, environ)
        options["_native_cli"] = profile
        options["native_cli"] = public_profile(profile)
    else:
        options = resolve_reasoning(layers, route, stage, endpoints)
    reasoning_source = options.pop("reasoning_source", None)
    if reasoning_source:
        route_sources["reasoning"] = reasoning_source
    native_options_source = options.pop("provider_options_source", None)
    if native_options_source:
        route_sources["provider_options"] = native_options_source
    route.update(options)
    parsed = urlsplit(route["base_url"] or "")
    resolved = {
        **route,
        "budget": budget,
        "timeout_seconds": controls["timeout_seconds"],
        "max_tokens": controls["max_output_tokens"],
        "max_repair_attempts": controls["max_retries"],
        "stage": stage,
        "override_applied": any(source != "native.tool" for source in route_sources.values()),
        "base_url_host": parsed.hostname or "",
        "route_sources": route_sources,
    }
    from .route_boundary import current_route_boundary, validate_selected_route

    compatibility = validate_selected_route(resolved)
    if compatibility is not None:
        resolved["_compatibility_sha256"] = compatibility
    cred_env = resolved["credential_env"]
    # Selected compatibility-only resolution must not inspect credentials.
    has_cred = None
    if cred_env and (require_credentials or current_route_boundary() is None):
        has_cred = bool(environ.get(cred_env))
    if require_credentials and cred_env and not has_cred:
        raise QAError(
            f"missing required credential env var '{cred_env}' for stage '{stage}' "
            f"(provider={route['provider']}, model={route['model']}); no fallback permitted",
            code="missing_credentials",
            details={"stage": stage, "provider": route["provider"], "model": route["model"], "credential_env": cred_env},
        )
    return {**resolved, "credential_present": has_cred}
