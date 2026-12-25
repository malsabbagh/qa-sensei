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

from ..common import CAP, QAError, is_int, loads_strict, read_regular

PLANNER_CONFIG_SCHEMA = "sensei.qa.planner-config/1.0"

PLANNER_STAGES = (
    "acceptance",
    "verification",
    "integration",
    "formal",
    "failure-analysis",
)

SUPPORTED_PROVIDERS = (
    "local-ollama",
    "cloud-ollama",
    "openai-compatible",
)

DEFAULT_BASE_URLS = {
    "local-ollama": "http://127.0.0.1:11434/api",
    "cloud-ollama": "https://ollama.com/api",
}

DEFAULT_CREDENTIAL_ENVS = {
    "local-ollama": None,
    "cloud-ollama": "OLLAMA_API_KEY",
    "openai-compatible": "OPENAI_API_KEY",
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
    "timeout_seconds",
    "max_tokens",
    "max_repair_attempts",
})
_CONFIG_KEYS = frozenset({
    "schema",
    "default_route",
    "stage_overrides",
})
_MAX_TIMEOUT_SECONDS = 300
_MAX_REPAIR_ATTEMPTS = 3
_MAX_TOKENS_CAP = 32768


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
    parsed = urlsplit(cleaned)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise QAError(
            f"{path}.base_url must use http/https with a valid hostname",
            code="invalid_routing_config",
            details={"base_url_host": parsed.hostname or ""},
        )
    if parsed.username or parsed.password or parsed.query or parsed.fragment:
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


def _normalize_route(route: object, path: str) -> dict:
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
    if provider == "local-ollama" and model.endswith(":cloud"):
        raise QAError(
            f"{path}.model '{model}' uses ':cloud' suffix which is disallowed for local-ollama; use cloud-ollama",
            code="invalid_routing_config",
            details={"provider": provider, "model": model},
        )

    if "base_url" in route and route["base_url"] is not None:
        base_url = _validate_base_url(provider, route["base_url"], path)
    elif provider in DEFAULT_BASE_URLS:
        base_url = DEFAULT_BASE_URLS[provider]
    else:
        raise QAError(
            f"{path}.base_url is required for provider {provider}",
            code="invalid_routing_config",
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

    timeout = route.get("timeout_seconds", 60)
    if not is_int(timeout) or timeout < 1 or timeout > _MAX_TIMEOUT_SECONDS:
        raise QAError(
            f"{path}.timeout_seconds must be an integer in [1, {_MAX_TIMEOUT_SECONDS}]",
            code="invalid_routing_config",
        )

    max_tokens = route.get("max_tokens", None)
    if max_tokens is not None and (
        not is_int(max_tokens) or max_tokens < 1 or max_tokens > _MAX_TOKENS_CAP
    ):
        raise QAError(
            f"{path}.max_tokens must be an integer in [1, {_MAX_TOKENS_CAP}] or null",
            code="invalid_routing_config",
        )

    max_repair = route.get("max_repair_attempts", 1)
    if not is_int(max_repair) or max_repair < 0 or max_repair > _MAX_REPAIR_ATTEMPTS:
        raise QAError(
            f"{path}.max_repair_attempts must be an integer in [0, {_MAX_REPAIR_ATTEMPTS}]",
            code="invalid_routing_config",
        )

    return {
        "provider": provider,
        "model": model,
        "base_url": base_url,
        "credential_env": cred_env,
        "timeout_seconds": timeout,
        "max_tokens": max_tokens,
        "max_repair_attempts": max_repair,
    }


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


def resolve_stage_route(
    config: dict,
    stage: str,
    *,
    env: Mapping[str, str] | None = None,
    require_credentials: bool = True,
) -> dict:
    """Resolve the exact route for `stage` with zero silent fallback."""
    if stage not in PLANNER_STAGES:
        raise QAError(
            f"unknown planner stage: {stage!r}",
            code="invalid_routing_config",
            details={"stage": stage},
        )
    normalized = validate_planner_config(config)
    overrides = normalized["stage_overrides"]
    is_override = stage in overrides
    route = dict(overrides[stage] if is_override else normalized["default_route"])
    cred_env = route["credential_env"]
    environ = env if env is not None else os.environ
    has_cred = bool(cred_env and environ.get(cred_env))
    if require_credentials and cred_env and not has_cred:
        raise QAError(
            f"missing required credential env var '{cred_env}' for stage '{stage}' "
            f"(provider={route['provider']}, model={route['model']}); no fallback permitted",
            code="missing_credentials",
            details={
                "stage": stage,
                "provider": route["provider"],
                "model": route["model"],
                "credential_env": cred_env,
            },
        )
    parsed = urlsplit(route["base_url"])
    return {
        **route,
        "stage": stage,
        "override_applied": is_override,
        "base_url_host": parsed.hostname or "",
        "credential_present": has_cred if cred_env else None,
    }
