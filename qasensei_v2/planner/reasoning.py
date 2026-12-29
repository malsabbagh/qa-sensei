"""Qualify optional reasoner controls against an exact model and adapter profile."""
from __future__ import annotations

from functools import lru_cache
from importlib.resources import files
import re

from ..common import QAError, loads_strict, sha256_bytes
from ..api_profiles import CLI_PROVIDERS, OPENAI_BASE as FIRST_PARTY_OPENAI_BASE

_OPENAI_EFFORTS = frozenset({"none", "minimal", "low", "medium", "high", "xhigh", "max"})
_PORTABLE_INTENTS = frozenset({"off", "low", "medium", "high"})
_REASONING_INTENTS = _OPENAI_EFFORTS | _PORTABLE_INTENTS
_LEVEL_RE = re.compile(r"[a-z][a-z0-9_-]{0,63}")
_PARAMETER = {
    "openai-compatible": "reasoning_effort",
    "openai": "reasoning_effort",
    "local-ollama": "think",
    "cloud-ollama": "think",
}
_CATALOG_SCHEMA = "sensei.provider-capability-catalog/1"
_CHAT_PROFILE = "openai.chat.text.v1"


@lru_cache(maxsize=1)
def _catalog() -> tuple[dict, str]:
    """Load packaged, non-selecting capability evidence (never user credentials)."""
    try:
        raw = files(__package__).joinpath("provider-capabilities-v1.json").read_bytes()
        catalog = loads_strict(raw)
        if catalog["schema"] != _CATALOG_SCHEMA or catalog["status"] != "documented-contract-not-live-qualified":
            raise ValueError
        chat = catalog["profiles"][_CHAT_PROFILE]
        if (
            chat["provider_identity"] != "openai" or chat["api"] != "chat-completions"
            or chat["endpoint"] != f"{FIRST_PARTY_OPENAI_BASE}/chat/completions"
            or chat["effort_field"] != "reasoning_effort"
            or chat["output_budget_field"] != "max_completion_tokens"
        ):
            raise ValueError
        rows = set()
        for row in catalog["models"]:
            key = (row["profile"], row["model"])
            native = set(row["native_efforts"])
            portable = row["portable_to_native"]
            if (
                key in rows or row["profile"] not in catalog["profiles"]
                or not isinstance(row["model"], str) or not row["model"]
                or not native or not native <= _OPENAI_EFFORTS
                or len(native) != len(row["native_efforts"])
                or set(portable) - _PORTABLE_INTENTS or set(portable.values()) - native
            ):
                raise ValueError
            rows.add(key)
    except (OSError, ValueError, KeyError, TypeError, AttributeError, QAError):
        raise QAError("installed provider capability catalog is invalid or unavailable", code="invalid_capability_catalog") from None
    return catalog, sha256_bytes(raw)


@lru_cache(maxsize=1)
def _identity_models() -> frozenset[str]:
    try:
        raw = files(__package__).joinpath("provider-model-identities-v1.json").read_bytes()
        identity = loads_strict(raw)
        models = identity["models"]
        if (
            identity["schema"] != "sensei.provider-model-identities/1" or identity["profile"] != _CHAT_PROFILE
            or not isinstance(models, dict)
            or not all(isinstance(model, str) and model and isinstance(source, str) for model, source in models.items())
        ):
            raise ValueError
        return frozenset(models)
    except (OSError, KeyError, ValueError, TypeError, QAError):
        raise QAError("installed provider identity catalog is invalid or unavailable", code="invalid_capability_catalog") from None


def known_first_party_model(model: str) -> bool:
    catalog, _ = _catalog()
    return model in _identity_models() or any(row["model"] == model for row in catalog["models"])


def _exact_capability(route: dict) -> tuple[dict | None, dict | None]:
    if route.get("provider") not in {"openai", "openai-compatible"} or route.get("base_url") != FIRST_PARTY_OPENAI_BASE:
        return None, None
    catalog, digest = _catalog()
    record = next(
        (row for row in catalog["models"] if row["profile"] == _CHAT_PROFILE and row["model"] == route["model"]),
        None,
    )
    if record is None:
        return None, None
    return record, {
        "profile": _CHAT_PROFILE, "catalog_schema": _CATALOG_SCHEMA,
        "catalog_sha256": digest, "status": catalog["status"],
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
    if provider in {"openai", "openai-compatible"}:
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


def _matches_option_binding(
    layers: list[tuple[str, dict]], index: int, route: dict, adapter_endpoints: dict,
) -> bool:
    """Do not carry an option set attached to an overridden route tuple."""
    # Even an options-only layer can inherit a lower model or endpoint.
    # Native controls remain tied to that tuple if a higher layer replaces it.
    available = layers[index:]
    profile = next((candidate for _, candidate in available if "provider" in candidate), None)
    model = next((candidate["model"] for _, candidate in available if "model" in candidate), route["model"])
    provider = profile["provider"] if profile else route["provider"]
    endpoint = (profile.get("base_url") or adapter_endpoints.get(provider)) if profile else route["base_url"]
    return (provider, model, endpoint) == (route["provider"], route["model"], route["base_url"])


def resolve_reasoning(layers: list[tuple[str, dict]], route: dict, stage: str, adapter_endpoints: dict) -> dict:
    """Return only the explicit proven wire option; omission means no preference."""
    provider = route["provider"]
    # Only QA owns the invocation, native routes and QA tool/stage maps.
    # A shared global map can also contain other products' adapters.
    for index, (source, layer) in enumerate(layers):
        options = layer.get("provider_options", {})
        if not options:
            continue
        if source == "shared.global":
            invalid = layer.get("provider") == provider and provider not in options
        else:
            # The outer map is keyed by adapter; inner HTTP wire fields
            # are still validated against _PARAMETER[provider] below. Native
            # CLI siblings may coexist but cannot supply HTTP reasoning.
            supported_options = _PARAMETER.keys() | set(CLI_PROVIDERS)
            cli_only_for_bound_http = (
                provider not in options and bool(options.keys() & set(CLI_PROVIDERS))
                and _matches_option_binding(layers, index, route, adapter_endpoints)
            )
            invalid = (bool(options.keys() - supported_options) or cli_only_for_bound_http
                       or (source == "invocation" and provider not in options))
        if invalid:
            raise QAError(
                f"provider options in {source} do not name a valid QA adapter for this route",
                code="invalid_routing_config", details={"stage": stage, "source": source},
            )
    portable = native = None
    dropped = []
    for index, (source, layer) in enumerate(layers):
        consider_reasoning = "reasoning" in layer and portable is None
        consider_options = "provider_options" in layer and native is None
        if not consider_reasoning and not consider_options:
            continue
        is_bound = _matches_option_binding(layers, index, route, adapter_endpoints)
        if consider_reasoning:
            # Only independent portable intent may follow a route change.
            if is_bound or not any(key in layer for key in ("provider", "model", "base_url")):
                portable = (source, layer)
            else:
                dropped.append({"field": "reasoning", "source": source, "reason": "different_route"})
        if consider_options:
            if not is_bound:
                dropped.append({"field": "provider_options", "source": source, "reason": "different_route"})
            elif provider in layer["provider_options"]:
                native = (source, layer, layer["provider_options"][provider])
            else:
                dropped.append({"field": "provider_options", "source": source, "reason": "different_adapter"})
    provenance = {"reasoning_dropped": dropped} if dropped else {}
    if not portable and not native:
        return provenance
    detail = {"stage": stage, "provider": provider, "model": route["model"]}
    parameter = _PARAMETER.get(provider)
    if parameter is None:
        raise QAError("the selected native adapter has no admitted reasoning option",
                      code="unsupported_reasoning", details=detail)
    intent = validate_intent(portable[1]["reasoning"], "reasoning") if portable else None
    record, capability = _exact_capability(route)
    if record is None:
        raise QAError(
            "requested reasoning has no admitted exact adapter, endpoint and model",
            code="unsupported_reasoning",
            details={**detail, "parameter": parameter},
        )
    wire_from_intent = record["portable_to_native"].get(intent) if intent in _PORTABLE_INTENTS else intent
    if portable and wire_from_intent is None:
        raise QAError(
            "the selected profile does not admit the requested portable reasoning intent",
            code="unsupported_reasoning",
            details={**detail, "parameter": parameter, "requested": intent},
        )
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
    capabilities = set(record["native_efforts"])
    if declared is not None:
        capabilities.intersection_update(declared)
    if wire_value not in capabilities:
        raise QAError(
            "the selected adapter, endpoint and model do not have an exact capability declaration for the requested reasoning",
            code="unsupported_reasoning",
            details={**detail, "parameter": parameter, "requested": wire_value},
        )
    return {
        "reasoning": intent,
        "request_options": {parameter: wire_value},
        "reasoning_capability": capability,
        "reasoning_source": portable[0] if portable else native[0],
        **({"provider_options_source": native[0]} if native else {}),
        **provenance,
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
        record, evidence = _exact_capability(route)
        if record is None or options[key] not in record["native_efforts"] or route.get("reasoning_capability") != evidence:
            raise QAError("route has no matching qualified capability for its request options", code="unsupported_reasoning")
    return options
