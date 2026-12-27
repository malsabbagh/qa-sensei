"""Shared .sensei.yml input vocabulary; native QA policy is kept separate."""
from __future__ import annotations

from pathlib import Path
import re

from ..common import QAError, loads_strict, read_regular
from .budgets import FIELDS, validate_controls
from .reasoning import validate_intent, validate_option_map

_MAX_ROUTING_BYTES = 65536
_TOOL_NAMES = frozenset({"manager", "code", "qa", "review"})
_STAGE_ID = re.compile(r"^[a-z][a-z0-9_-]{0,95}$")
_PAIR_FIELDS = frozenset({"provider", "model", "reasoning", "provider_options", *FIELDS})


def stage_env_suffix(stage_id: str) -> str:
    return re.sub(r"[^A-Za-z0-9]", "_", stage_id).upper()


def check_stage_ids(stages, path: str) -> None:
    """Refuse two distinct registered stage identities sharing an env name."""
    seen = {}
    for stage in stages:
        if not isinstance(stage, str) or not _STAGE_ID.fullmatch(stage):
            raise QAError(f"{path} contains an invalid stage ID", code="invalid_routing_config")
        suffix = stage_env_suffix(stage)
        if suffix in seen and seen[suffix] != stage:
            raise QAError(
                f"{path} stage IDs {seen[suffix]!r} and {stage!r} share an environment suffix",
                code="routing_stage_collision",
            )
        seen[suffix] = stage


def validate_pair(value: object, path: str, *, allow_options: bool = True) -> dict:
    allowed = _PAIR_FIELDS if allow_options else _PAIR_FIELDS - {"provider_options"}
    if not isinstance(value, dict) or not value or set(value) - allowed:
        raise QAError(f"{path} must be a nonempty routing mapping", code="invalid_routing_config")
    out = validate_controls(value, path, stage=".stages." in path or path.startswith("SENSEI_STAGE_ROUTES."))
    for key, val in value.items():
        if key in FIELDS:
            continue
        if key == "provider_options":
            out[key] = validate_option_map(val, f"{path}.{key}")
        elif not isinstance(val, str) or not val.strip():
            raise QAError(f"{path}.{key} must be a nonempty string", code="invalid_routing_config")
        elif key == "reasoning":
            out[key] = validate_intent(val.strip(), f"{path}.{key}")
        else:
            out[key] = val.strip()
    return out


def _validate_stages(value: object, path: str, *, allow_options: bool = True) -> dict:
    if not isinstance(value, dict):
        raise QAError(f"{path} must be a stage mapping", code="invalid_routing_config")
    check_stage_ids(value, path)
    return {stage: validate_pair(route, f"{path}.{stage}", allow_options=allow_options) for stage, route in value.items()}


def validate_repository_routing(config: object) -> dict:
    if (
        not isinstance(config, dict)
        or set(config) != {"schema", "llm"}
        or type(config["schema"]) is not int
        or config["schema"] != 1
    ):
        raise QAError(".sensei.yml must contain schema: 1 and llm", code="invalid_routing_config")
    llm = config["llm"]
    if not isinstance(llm, dict) or set(llm) - {"default", "tools"}:
        raise QAError(".sensei.yml llm must be a default/tools mapping", code="invalid_routing_config")
    tools = llm.get("tools", {})
    if not isinstance(tools, dict) or set(tools) - _TOOL_NAMES:
        raise QAError(".sensei.yml llm.tools contains an unknown tool", code="invalid_routing_config")
    normal_tools = {}
    for name, tool in tools.items():
        path = f".sensei.yml llm.tools.{name}"
        if not isinstance(tool, dict) or set(tool) - {"default", "stages"}:
            raise QAError(f"{path} must be a default/stages mapping", code="invalid_routing_config")
        normal_tools[name] = {
            "default": validate_pair(tool["default"], f"{path}.default") if "default" in tool else {},
            "stages": _validate_stages(tool.get("stages", {}), f"{path}.stages"),
        }
    return {
        "default": validate_pair(llm["default"], ".sensei.yml llm.default") if "default" in llm else {},
        "tools": normal_tools,
    }


def load_repository_routing(path: str | Path | None = None, *, cwd: Path | None = None) -> dict | None:
    """Read the explicit file or the checkout root's optional .sensei.yml."""
    explicit = path is not None
    if explicit:
        target = Path(path)
    else:
        here = (cwd or Path.cwd()).resolve()
        root = next((p for p in (here, *here.parents) if (p / ".git").exists()), here)
        target = root / ".sensei.yml"
    try:
        data = read_regular(target, limit=_MAX_ROUTING_BYTES)
    except FileNotFoundError:
        if not explicit:
            return None
        raise QAError("explicit .sensei.yml file was not found", code="invalid_routing_config") from None

    try:
        import yaml
    except ImportError:
        raise QAError(
            ".sensei.yml requires the installed qa-sensei[routing-yaml] extra",
            code="routing_yaml_unavailable",
        ) from None

    class RouteLoader(yaml.SafeLoader):
        """Same closed configuration semantics as the existing strict JSON input."""

        def construct_mapping(self, node, deep=False):
            keys = set()
            for key, _ in node.value:
                if not isinstance(key, yaml.ScalarNode):
                    raise QAError(".sensei.yml keys must be scalars", code="invalid_routing_config")
                decoded = self.construct_object(key, deep=deep)
                if decoded in keys:
                    raise QAError(".sensei.yml contains a duplicate key", code="invalid_routing_config")
                keys.add(decoded)
            return super().construct_mapping(node, deep=deep)

    # Use YAML 1.2's true/false booleans. In particular, reasoning: off is a
    # string intent, not YAML 1.1's legacy spelling of false.
    RouteLoader.yaml_implicit_resolvers = {
        first: [(tag, regex) for tag, regex in pairs if tag != "tag:yaml.org,2002:bool"]
        for first, pairs in yaml.SafeLoader.yaml_implicit_resolvers.items()
    }
    RouteLoader.add_implicit_resolver(
        "tag:yaml.org,2002:bool", re.compile(r"^(?:true|false)$", re.IGNORECASE), "tTfF",
    )

    try:
        # Config is a small tree; aliases are not part of this input vocabulary.
        if any(isinstance(token, yaml.AliasToken) for token in yaml.scan(data)):
            raise QAError(".sensei.yml aliases are not supported", code="invalid_routing_config")
        config = yaml.load(data, Loader=RouteLoader)
    except (yaml.YAMLError, UnicodeError, TypeError, RecursionError):
        raise QAError(".sensei.yml is not valid routing YAML", code="invalid_routing_config") from None
    validate_repository_routing(config)
    return config


def parse_hosted_stage_routes(value: str | None) -> dict:
    """Decode the optional non-secret explicit Actions stage bridge."""
    if value is None or not value.strip():
        return {}
    raw = value.encode("utf-8")
    if len(raw) > _MAX_ROUTING_BYTES:
        raise QAError("SENSEI_STAGE_ROUTES is too large", code="invalid_routing_config")
    try:
        decoded = loads_strict(raw)
    except (QAError, ValueError, RecursionError):
        raise QAError("SENSEI_STAGE_ROUTES must be strict JSON", code="invalid_routing_config") from None
    if not isinstance(decoded, dict) or set(decoded) - _TOOL_NAMES:
        raise QAError("SENSEI_STAGE_ROUTES must map known tools to stages", code="invalid_routing_config")
    validated = {
        key: _validate_stages(stages, f"SENSEI_STAGE_ROUTES.{key}", allow_options=False)
        for key, stages in decoded.items()
    }
    return validated.get("qa", {})
