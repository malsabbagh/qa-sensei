"""Qualify optional reasoner controls against an exact model and adapter profile."""
from __future__ import annotations

import re

from ..common import QAError

FIRST_PARTY_OPENAI_BASE = "https://api.openai.com/v1"
_OPENAI_EFFORTS = frozenset({"none", "minimal", "low", "medium", "high", "xhigh", "max"})
_REASONING_INTENTS = _OPENAI_EFFORTS | {"off"}
_LEVEL_RE = re.compile(r"[a-z][a-z0-9_-]{0,63}")
_PARAMETER = {
    "openai-compatible": "reasoning_effort",
    "local-ollama": "think",
    "cloud-ollama": "think",
}
# Exact Chat Completions capabilities collected from the first-party model
# and reasoning guides. This is not a model allowlist or provider default.
# In particular, Responses-only effort levels do not become Chat options.
_DOCUMENTED_CHAT_EFFORTS = {
    "gpt-6.2-sol": frozenset({"low", "medium", "high", "xhigh"}),
    "gpt-6.2-astra": frozenset({"low", "medium", "high", "xhigh"}),
    "gpt-6.3-astra": frozenset({"low", "medium", "high", "xhigh"}),
    "gpt-5.5": frozenset({"none", "low", "medium", "high"}),
}


def validate_intent(value: object, path: str) -> str:
    if not isinstance(value, str) or value not in _REASONING_INTENTS:
        raise QAError(f"{path} is not a recognized reasoning intent", code="invalid_routing_config")
    return value


def validate_option_map(value: object, path: str) -> dict:
    # Validate the shared syntax without applying QA's adapters to other tools.
    if not isinstance(value, dict) or not value:
        raise QAError(f"{path} must map provider names to options", code="invalid_routing_config")
    result = {}
    for provider, options in value.items():
        if (
            not isinstance(provider, str) or not _LEVEL_RE.fullmatch(provider)
            or not isinstance(options, dict) or not options
            or not all(isinstance(key, str) and _LEVEL_RE.fullmatch(key) for key in options)
        ):
            raise QAError(f"{path} contains an invalid provider options map", code="invalid_routing_config")
        result[provider] = dict(options)
    return result


def _is_wire_value(provider: str, value: object) -> bool:
    if provider == "openai-compatible":
        return isinstance(value, str) and value in _OPENAI_EFFORTS
    if provider in {"local-ollama", "cloud-ollama"}:
        return type(value) is bool or (isinstance(value, str) and bool(_LEVEL_RE.fullmatch(value)))
    return False


def validate_capabilities(provider: str, values: object, path: str) -> list:
    if (
        not isinstance(values, list) or not values
        or not all(_is_wire_value(provider, value) for value in values)
        or len(set(values)) != len(values)
    ):
        raise QAError(f"{path} must list distinct supported native adapter values", code="invalid_routing_config")
    return list(values)


def _same_scope(layer: dict, route: dict) -> bool:
    return all(key not in layer or layer[key] == route[key] for key in ("provider", "model", "base_url"))


def resolve_reasoning(layers: list[tuple[str, dict]], route: dict, stage: str) -> dict:
    """Return only the explicit proven wire option; omission means no preference."""
    provider = route["provider"]
    invocation_options = layers[0][1].get("provider_options", {}) if layers[0][0] == "invocation" else {}
    if invocation_options and provider not in invocation_options:
        raise QAError(
            "invocation provider options do not name the selected adapter",
            code="invalid_routing_config",
            details={"stage": stage, "provider": provider},
        )
    portable = next(((source, layer) for source, layer in layers if "reasoning" in layer), None)
    native = next((
        (source, layer, layer["provider_options"][provider])
        for source, layer in layers
        if provider in layer.get("provider_options", {})
    ), None)
    if not portable and not native:
        return {}
    detail = {"stage": stage, "provider": provider, "model": route["model"]}
    if native and not _same_scope(native[1], route):
        raise QAError(
            "native reasoning options were bound to a different provider, model or endpoint",
            code="reasoning_scope_mismatch",
            details={**detail, "source": native[0]},
        )
    parameter = _PARAMETER[provider]
    intent = validate_intent(portable[1]["reasoning"], "reasoning") if portable else None
    wire_from_intent = (("none" if provider == "openai-compatible" else False) if intent == "off" else intent)
    wire_from_native = None
    if native:
        options = native[2]
        if set(options) != {parameter} or not _is_wire_value(provider, options[parameter]):
            raise QAError(
                f"unsupported option for {provider}; QA supports only {parameter!r} on this adapter",
                code="invalid_routing_config",
                details=detail,
            )
        wire_from_native = options[parameter]
    if portable and native and wire_from_intent != wire_from_native:
        raise QAError("reasoning intent contradicts native provider option", code="reasoning_conflict", details=detail)
    wire_value = wire_from_native if native else wire_from_intent
    declared = next((
        layer["reasoning_capabilities"] for source, layer in layers
        if source.startswith("native.") and "reasoning_capabilities" in layer and _same_scope(layer, route)
    ), None)
    known = None
    if provider == "openai-compatible" and route["base_url"] == FIRST_PARTY_OPENAI_BASE:
        known = _DOCUMENTED_CHAT_EFFORTS.get(route["model"])
    capabilities = set(declared) if declared else known
    if capabilities is not None and known is not None:
        capabilities = capabilities & known
    if not capabilities or wire_value not in capabilities:
        raise QAError(
            "the selected adapter, endpoint and model do not have an exact capability declaration for the requested reasoning",
            code="unsupported_reasoning",
            details={**detail, "parameter": parameter, "requested": wire_value},
        )
    return {
        "reasoning": intent,
        "request_options": {parameter: wire_value},
        "reasoning_source": portable[0] if portable else native[0],
        **({"provider_options_source": native[0]} if native else {}),
    }


def qualified_request_options(route: dict) -> dict:
    """Enforce the closed wire vocabulary even for direct stage-library callers."""
    options = route.get("request_options", {})
    if not isinstance(options, dict) or ("provider_options" in route) or (route.get("reasoning") is not None and not options):
        raise QAError("reasoning settings must be resolved before dispatch", code="invalid_routing_config")
    if options:
        provider = route.get("provider")
        key = _PARAMETER.get(provider)
        if key is None or set(options) != {key} or not _is_wire_value(provider, options[key]):
            raise QAError("route carries unsupported adapter request options", code="invalid_routing_config")
    return options
