"""Pure stdlib QA-Sensei v2 (#21) oracle design, preview, freeze, and plan binding."""
from __future__ import annotations

import hashlib
import math
import os
import re
import shutil
import subprocess

from .common import (
    DESIGN_CAP,
    MAX_CHECKS,
    MAX_CRITERIA,
    MAX_OBLIGATIONS,
    PLAN_CAP,
    QAError,
    S40,
    S64,
    SCOPES,
    STAGES,
    VERDICTS,
    canon,
    canon_no_lf,
    check_path_no_symlink,
    check_prerequisites,
    fp,
    is_int,
    loads_strict,
    normalized_sha,
    safe_rel,
    sha256_bytes,
    valid_loopback_origin,
    write_exclusive,
)

try:
    from . import contracts as _v2_contracts
except ImportError:
    _v2_contracts = None

INVENTORY_SCHEMA = "sensei.qa.inventory/1.0"
DRAFT_SCHEMA = "sensei.qa.oracle-draft/1.0"
POLICY_SCHEMA = "sensei.qa.policy/1.0"
CATALOG_SCHEMA = "sensei.qa.profile-catalog/1.0"
APPROVAL_SCHEMA = "sensei.qa.oracle-approval/1.0"
PREVIEW_SCHEMA = "sensei.qa.oracle-preview/1.0"
ORACLE_SCHEMA = "sensei.qa.oracle/1.0"
ACK_SCHEMA = "sensei.qa.oracle-ack/1.0"
PLAN_SCHEMA = "sensei.qa.plan/2.0"
CANDIDATE_SCHEMA = "sensei.candidate/1.0"

ALLOWLISTED_ACTIONS: dict[str, frozenset[str]] = {
    "python-json-check/1": frozenset({"run_python_check"}),
    "fixture-double/1": frozenset({
        "arrange",
        "write_note",
        "reconnect_read",
        "ui_save",
        "ui_reload",
        "replace_service",
        "ui_reopen",
        "assert_json",
        "teardown",
    }),
    "installed-package/1": frozenset({
        "verify_wheel",
        "install_offline",
        "verify_install",
        "cli_boot",
        "cli_add",
        "cli_show",
        "assert_json",
        "teardown",
    }),
    "container-service/1": frozenset({
        "preflight",
        "load_image",
        "start_service",
        "c_store_write",
        "c_store_reconnect_read",
        "replace_service",
        "assert_json",
        "teardown",
    }),
    "browser-journey/1": frozenset({
        "navigate",
        "fill",
        "submit_once",
        "assert_visible_text",
        "capture_id",
        "reload",
        "reopen_route",
        "replace_service",
        "close_context",
        "open_clean_context",
        "assert_json",
        "teardown",
    }),
}

FORBIDDEN_ACTIONS = frozenset({"shell", "eval", "exec", "bash", "sh", "script", "js", "evaluate"})
ALLOWED_COMPARATORS = frozenset({"exact_json", "subset_json", "equal"})

_DEFAULT_ALLOWED_EFFECTS = frozenset({
    "none",
    "local_temp_state",
    "fixture_write",
    "local_datastore_write",
    "local_service_start",
    "local_service_replace",
    "local_process_exec",
    "local_browser_context",
    "offline_venv_install",
})

_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$")
_SHELL_INTERPOLATION_TOKENS = (
    "$(",
    "`",
    "${",
    "os.system",
    "subprocess.Popen",
    "subprocess.run",
    "subprocess.call",
    "__import__(",
    "eval(",
    "exec(",
    "| sh",
    "| bash",
    "&& sh",
    "&& bash",
    "; sh",
    "; bash",
)
_URL_SCHEME_RE = re.compile(r"^[a-zA-Z][a-zA-Z0-9+.-]*://")
_PROSE_OVERRIDE_PATTERNS = (
    re.compile(
        r"\bskip\s+(?:this\s+|all\s+|the\s+)?(?:check|checks|test|tests|verification|obligation|obligations|criterion|criteria|assert|assertion|assertions)\b",
        re.IGNORECASE,
    ),
    re.compile(
        r"\bignore\s+(?:this\s+|all\s+|the\s+)?(?:failure|failures|error|errors|mismatch|mismatches|check|checks)\b",
        re.IGNORECASE,
    ),
    re.compile(r"\bmark\s+(?:this\s+|it\s+|as\s+|all\s+)?pass(?:ed)?\b", re.IGNORECASE),
    re.compile(r"\bbypass\s+(?:check|checks|gate|verification|oracle|policy)\b", re.IGNORECASE),
    re.compile(r"\boverride\s+(?:verdict|result|outcome|oracle|policy)\b", re.IGNORECASE),
    re.compile(r"\bno\s+need\s+to\s+(?:run|verify|check)\b", re.IGNORECASE),
    re.compile(r"\bforce\s+(?:pass|passed|green)\b", re.IGNORECASE),
)
_EPHEMERAL_KEYS = frozenset({"created_at", "updated_at", "timestamp"})
_HOST_PATH_PREFIXES = ("/Users/", "/home/", "/var/", "/private/", "/tmp/", "C:\\")


def _try_contracts_validate(schema_name: str, obj: dict) -> None:
    """Validate against qasensei_v2.contracts when present without circular imports."""
    if _v2_contracts is None:
        return
    validate_fn = getattr(_v2_contracts, "validate", None)
    defs = getattr(_v2_contracts, "DEFS", None)
    if not callable(validate_fn) or not isinstance(defs, dict) or schema_name not in defs:
        return
    try:
        validate_fn(schema_name, obj)
    except Exception as exc:
        raise QAError(
            f"contract validation failed for {schema_name}: {exc}",
            code="contract_validation_failed",
            details={"schema": schema_name},
        ) from exc


def _check_finite(value, path: str = "root") -> None:
    if isinstance(value, bool) or value is None or isinstance(value, str):
        return
    if isinstance(value, int):
        return
    if isinstance(value, float):
        if not math.isfinite(value):
            raise QAError(
                f"nonfinite number at {path}",
                code="nonfinite_number",
                details={"path": path},
            )
        return
    if isinstance(value, list):
        for idx, item in enumerate(value):
            _check_finite(item, f"{path}[{idx}]")
        return
    if isinstance(value, dict):
        for key, item in value.items():
            if not isinstance(key, str):
                raise QAError(f"non-string key at {path}", code="invalid_input")
            _check_finite(item, f"{path}.{key}")
        return
    raise QAError(f"unsupported JSON value type at {path}", code="invalid_input")


def _load_bounded(obj, *, limit: int = DESIGN_CAP, label: str = "input") -> dict:
    if isinstance(obj, (bytes, bytearray)):
        if len(obj) > limit:
            raise QAError(
                f"{label} exceeds byte limit ({limit})",
                code="byte_limit_exceeded",
                details={"label": label, "limit": limit, "actual": len(obj)},
            )
        parsed = loads_strict(obj)
    elif isinstance(obj, str):
        raw = obj.encode("utf-8")
        if len(raw) > limit:
            raise QAError(
                f"{label} exceeds byte limit ({limit})",
                code="byte_limit_exceeded",
                details={"label": label, "limit": limit, "actual": len(raw)},
            )
        parsed = loads_strict(raw)
    elif isinstance(obj, dict):
        _check_finite(obj, label)
        encoded = canon_no_lf(obj)
        if len(encoded) > limit:
            raise QAError(
                f"{label} exceeds byte limit ({limit})",
                code="byte_limit_exceeded",
                details={"label": label, "limit": limit, "actual": len(encoded)},
            )
        parsed = loads_strict(encoded)
    else:
        raise QAError(f"{label} must be JSON bytes, str, or dict", code="invalid_input")
    if not isinstance(parsed, dict):
        raise QAError(f"{label} must be a JSON object", code="invalid_input")
    return parsed


def _is_nonempty_str(value) -> bool:
    return isinstance(value, str) and bool(value.strip())


def _is_valid_id(value) -> bool:
    return isinstance(value, str) and bool(_ID_RE.fullmatch(value))


def _has_prose_override(text: str) -> str | None:
    for pattern in _PROSE_OVERRIDE_PATTERNS:
        match = pattern.search(text)
        if match:
            return match.group(0)
    return None


def _contains_shell_injection(value) -> str | None:
    if isinstance(value, str):
        lower = value.lower()
        for token in _SHELL_INTERPOLATION_TOKENS:
            if token.lower() in lower:
                return token
        return None
    if isinstance(value, list):
        for item in value:
            found = _contains_shell_injection(item)
            if found is not None:
                return found
        return None
    if isinstance(value, dict):
        for key, item in value.items():
            found = _contains_shell_injection(key)
            if found is not None:
                return found
            found = _contains_shell_injection(item)
            if found is not None:
                return found
        return None
    return None


def _contains_disallowed_url(value) -> str | None:
    if isinstance(value, str):
        if _URL_SCHEME_RE.match(value):
            origin = value.split("/", 3)[:3]
            origin_str = "/".join(origin)
            if not valid_loopback_origin(origin_str):
                return value
        return None
    if isinstance(value, list):
        for item in value:
            found = _contains_disallowed_url(item)
            if found is not None:
                return found
        return None
    if isinstance(value, dict):
        for item in value.values():
            found = _contains_disallowed_url(item)
            if found is not None:
                return found
        return None
    return None


def _contains_host_path(value) -> str | None:
    if isinstance(value, str):
        for prefix in _HOST_PATH_PREFIXES:
            if value.startswith(prefix):
                return value
        return None
    if isinstance(value, list):
        for item in value:
            found = _contains_host_path(item)
            if found is not None:
                return found
        return None
    if isinstance(value, dict):
        for item in value.values():
            found = _contains_host_path(item)
            if found is not None:
                return found
        return None
    return None


def _add_refusal(refusals: list[dict], code: str, message: str, offending_id: str) -> None:
    refusals.append({
        "code": code,
        "message": message,
        "offending_id": offending_id,
    })


def _dedupe_sort_refusals(refusals: list[dict]) -> list[dict]:
    seen = set()
    out = []
    for item in refusals:
        key = (item["code"], item["offending_id"], item["message"])
        if key not in seen:
            seen.add(key)
            out.append(item)
    out.sort(key=lambda r: (r["code"], r["offending_id"], r["message"]))
    return out


def _detect_cycle(graph: dict[str, list[str]]) -> list[str] | None:
    state: dict[str, int] = {}
    stack: list[str] = []

    def dfs(node: str) -> list[str] | None:
        state[node] = 1
        stack.append(node)
        for dep in sorted(graph.get(node, ())):
            if dep not in graph:
                continue
            dep_state = state.get(dep, 0)
            if dep_state == 1:
                idx = stack.index(dep)
                return stack[idx:] + [dep]
            if dep_state == 0:
                found = dfs(dep)
                if found is not None:
                    return found
        stack.pop()
        state[node] = 2
        return None

    for node in sorted(graph):
        if state.get(node, 0) == 0:
            found = dfs(node)
            if found is not None:
                return found
    return None


def _strip_ephemeral(obj):
    if isinstance(obj, dict):
        return {k: _strip_ephemeral(v) for k, v in obj.items() if k not in _EPHEMERAL_KEYS}
    if isinstance(obj, list):
        return [_strip_ephemeral(item) for item in obj]
    return obj


def _normalize_inventory(inv: dict) -> dict:
    criteria = []
    for item in inv.get("criteria", []):
        if isinstance(item, dict):
            criteria.append(_strip_ephemeral(item))
    criteria.sort(key=lambda c: str(c.get("criterion_id", "")))
    out = _strip_ephemeral({k: v for k, v in inv.items() if k != "criteria"})
    out["criteria"] = criteria
    return out


def _normalize_draft(draft: dict) -> dict:
    out = _strip_ephemeral(draft)
    if isinstance(out.get("selected_criteria"), list):
        out["selected_criteria"] = sorted(
            out["selected_criteria"],
            key=lambda x: str(x),
        )
    if isinstance(out.get("checks"), list):
        out["checks"] = sorted(
            out["checks"],
            key=lambda c: str(c.get("check_id", "")) if isinstance(c, dict) else str(c),
        )
    if isinstance(out.get("obligations"), list):
        out["obligations"] = sorted(
            out["obligations"],
            key=lambda o: str(o.get("obligation_id", "")) if isinstance(o, dict) else str(o),
        )
    if isinstance(out.get("deferrals"), list):
        out["deferrals"] = sorted(
            out["deferrals"],
            key=lambda d: str(d.get("criterion_id", "")) if isinstance(d, dict) else str(d),
        )
    if isinstance(out.get("mappings"), list):
        out["mappings"] = sorted(
            out["mappings"],
            key=lambda m: str(m.get("criterion_id", "")) if isinstance(m, dict) else str(m),
        )
    if isinstance(out.get("decisions"), list):
        out["decisions"] = sorted(
            out["decisions"],
            key=lambda d: str(d.get("decision_ref", "")) if isinstance(d, dict) else str(d),
        )
    if isinstance(out.get("questions"), list):
        out["questions"] = sorted(
            out["questions"],
            key=lambda q: canon_no_lf(q).decode("utf-8"),
        )
    return out


def _effective_limits(policy: dict | None) -> dict[str, int]:
    limits = {
        "max_criteria": MAX_CRITERIA,
        "max_obligations": MAX_OBLIGATIONS,
        "max_checks": MAX_CHECKS,
        "design_bytes": DESIGN_CAP,
        "plan_bytes": PLAN_CAP,
    }
    if isinstance(policy, dict) and isinstance(policy.get("limits"), dict):
        pol = policy["limits"]
        for key, default in list(limits.items()):
            val = pol.get(key)
            if is_int(val) and val > 0:
                limits[key] = min(default, val)
    return limits


def _allowed_effects_from(policy: dict | None, catalog: dict | None) -> frozenset[str]:
    if isinstance(policy, dict) and isinstance(policy.get("allowed_effects"), list):
        return frozenset(e for e in policy["allowed_effects"] if isinstance(e, str))
    return _DEFAULT_ALLOWED_EFFECTS


def _validate_policy(policy: dict, refusals: list[dict]) -> None:
    if policy.get("schema") != POLICY_SCHEMA:
        _add_refusal(
            refusals,
            "unknown_schema_version",
            f"unsupported policy schema: {policy.get('schema')!r}",
            "policy",
        )
    if isinstance(policy.get("limits"), dict):
        for key, val in policy["limits"].items():
            if not is_int(val) or val <= 0:
                _add_refusal(
                    refusals,
                    "invalid_limit",
                    f"policy limit {key!r} must be a positive integer",
                    f"policy.limits.{key}",
                )
    if "allowed_effects" in policy and (
        not isinstance(policy["allowed_effects"], list)
        or not all(_is_nonempty_str(e) for e in policy["allowed_effects"])
    ):
        _add_refusal(
            refusals,
            "invalid_policy",
            "policy.allowed_effects must be a list of non-empty strings",
            "policy.allowed_effects",
        )
    if "revoked_authority_refs" in policy and (
        not isinstance(policy["revoked_authority_refs"], list)
        or not all(_is_nonempty_str(r) for r in policy["revoked_authority_refs"])
    ):
        _add_refusal(
            refusals,
            "invalid_policy",
            "policy.revoked_authority_refs must be a list of non-empty strings",
            "policy.revoked_authority_refs",
        )
    host_path = _contains_host_path(policy)
    if host_path is not None:
        _add_refusal(
            refusals,
            "unsafe_path",
            f"host path not allowed in policy: {host_path!r}",
            "policy",
        )


def _validate_catalog(catalog: dict, refusals: list[dict]) -> dict[str, dict]:
    profile_map: dict[str, dict] = {}
    if catalog.get("schema") != CATALOG_SCHEMA:
        _add_refusal(
            refusals,
            "unknown_schema_version",
            f"unsupported catalog schema: {catalog.get('schema')!r}",
            "catalog",
        )
    profiles = catalog.get("profiles")
    if not isinstance(profiles, dict) or not profiles:
        _add_refusal(
            refusals,
            "invalid_catalog",
            "catalog.profiles must be a non-empty object",
            "catalog.profiles",
        )
        return profile_map
    for pid, pinfo in sorted(profiles.items()):
        if pid not in ALLOWLISTED_ACTIONS:
            _add_refusal(
                refusals,
                "unknown_profile",
                f"profile not in allowlist: {pid!r}",
                str(pid),
            )
            continue
        if not isinstance(pinfo, dict):
            _add_refusal(refusals, "invalid_catalog", "profile entry must be an object", pid)
            continue
        actions = pinfo.get("allowed_actions")
        if isinstance(actions, list):
            disallowed = sorted(set(actions) - ALLOWLISTED_ACTIONS[pid])
            if disallowed:
                _add_refusal(
                    refusals,
                    "disallowed_action",
                    f"catalog profile {pid} declares unallowlisted actions: {disallowed}",
                    pid,
                )
        digest = pinfo.get("profile_digest")
        if digest is not None and (not isinstance(digest, str) or not S64.fullmatch(digest)):
            _add_refusal(
                refusals,
                "invalid_digest",
                f"catalog profile {pid} has invalid profile_digest",
                pid,
            )
        profile_map[pid] = pinfo
    host_path = _contains_host_path(catalog)
    if host_path is not None:
        _add_refusal(
            refusals,
            "unsafe_path",
            f"host path not allowed in catalog: {host_path!r}",
            "catalog",
        )
    return profile_map


def _validate_inventory(inv: dict, limits: dict[str, int], refusals: list[dict]) -> dict[str, dict]:
    criteria_map: dict[str, dict] = {}
    if inv.get("schema") != INVENTORY_SCHEMA:
        _add_refusal(
            refusals,
            "unknown_schema_version",
            f"unsupported inventory schema: {inv.get('schema')!r}",
            "inventory",
        )
    if not _is_valid_id(inv.get("initiative_id")):
        _add_refusal(
            refusals,
            "invalid_id",
            "inventory.initiative_id must be a valid identifier",
            "inventory.initiative_id",
        )
    criteria = inv.get("criteria")
    if not isinstance(criteria, list):
        _add_refusal(
            refusals,
            "invalid_inventory",
            "inventory.criteria must be a list",
            "inventory.criteria",
        )
        return criteria_map
    if len(criteria) > limits["max_criteria"]:
        _add_refusal(
            refusals,
            "criteria_limit_exceeded",
            f"criterion count {len(criteria)} exceeds limit {limits['max_criteria']}",
            "inventory.criteria",
        )
    seen_ids: set[str] = set()
    for idx, crit in enumerate(criteria):
        if not isinstance(crit, dict):
            _add_refusal(refusals, "invalid_criterion", "criterion must be an object", f"criteria[{idx}]")
            continue
        cid = crit.get("criterion_id")
        if not _is_valid_id(cid):
            _add_refusal(refusals, "invalid_id", "invalid criterion_id", f"criteria[{idx}]")
            continue
        if cid in seen_ids:
            _add_refusal(refusals, "duplicate_id", f"duplicate criterion_id: {cid}", cid)
            continue
        seen_ids.add(cid)
        for req_str in ("requirement_ref", "owner", "feature_or_story"):
            if not _is_nonempty_str(crit.get(req_str)):
                _add_refusal(refusals, "missing_field", f"criterion missing {req_str}", cid)
        req_digest = crit.get("requirement_digest")
        if not isinstance(req_digest, str) or not S64.fullmatch(req_digest):
            _add_refusal(refusals, "invalid_digest", "criterion requirement_digest must be 64-hex sha256", cid)
        text_ref = crit.get("text_ref")
        if not _is_nonempty_str(text_ref):
            _add_refusal(refusals, "missing_field", "criterion missing text_ref", cid)
        else:
            override = _has_prose_override(text_ref)
            if override is not None:
                _add_refusal(
                    refusals,
                    "prose_override_directive",
                    f"criterion text_ref contains embedded directive: {override!r}",
                    cid,
                )
            if not safe_rel(text_ref):
                _add_refusal(refusals, "unsafe_path", f"unsafe criterion text_ref path: {text_ref!r}", cid)
        for prose_key in ("summary", "description", "notes"):
            prose = crit.get(prose_key)
            if isinstance(prose, str):
                override = _has_prose_override(prose)
                if override is not None:
                    _add_refusal(
                        refusals,
                        "prose_override_directive",
                        f"criterion {prose_key} contains embedded directive: {override!r}",
                        cid,
                    )
        if crit.get("scope") not in SCOPES:
            _add_refusal(refusals, "invalid_scope", f"invalid criterion scope: {crit.get('scope')!r}", cid)
        if not isinstance(crit.get("waivable"), bool):
            _add_refusal(refusals, "invalid_criterion", "criterion waivable must be boolean", cid)
        criteria_map[cid] = crit
    return criteria_map


def _validate_checks(
    draft: dict,
    policy: dict | None,
    catalog_map: dict[str, dict],
    refusals: list[dict],
) -> dict[str, dict]:
    checks_map: dict[str, dict] = {}
    checks = draft.get("checks")
    if not isinstance(checks, list):
        _add_refusal(refusals, "invalid_draft", "draft.checks must be a list", "draft.checks")
        return checks_map
    allowed_effects = _allowed_effects_from(policy, None)
    seen_ids: set[str] = set()
    for idx, chk in enumerate(checks):
        if not isinstance(chk, dict):
            _add_refusal(refusals, "invalid_check", "check must be an object", f"checks[{idx}]")
            continue
        chk_id = chk.get("check_id")
        if not _is_valid_id(chk_id):
            _add_refusal(refusals, "invalid_id", "invalid check_id", f"checks[{idx}]")
            continue
        if chk_id in seen_ids:
            _add_refusal(refusals, "duplicate_id", f"duplicate check_id: {chk_id}", chk_id)
            continue
        seen_ids.add(chk_id)

        for prose_key in ("purpose", "summary", "description", "notes"):
            prose = chk.get(prose_key)
            if isinstance(prose, str):
                override = _has_prose_override(prose)
                if override is not None:
                    _add_refusal(
                        refusals,
                        "prose_override_directive",
                        f"check {prose_key} contains embedded directive: {override!r}",
                        chk_id,
                    )

        profile = chk.get("profile")
        if profile not in ALLOWLISTED_ACTIONS:
            _add_refusal(refusals, "unknown_profile", f"unallowlisted profile: {profile!r}", chk_id)
            allowed_actions = frozenset()
        else:
            allowed_actions = ALLOWLISTED_ACTIONS[profile]
            if catalog_map and profile not in catalog_map:
                _add_refusal(refusals, "unknown_profile", f"profile missing from catalog: {profile!r}", chk_id)
            elif profile in catalog_map:
                cat_entry = catalog_map[profile]
                expected_digest = cat_entry.get("profile_digest")
                declared_digest = chk.get("profile_digest")
                if declared_digest is not None and (
                    not isinstance(declared_digest, str) or not S64.fullmatch(declared_digest)
                ):
                    _add_refusal(refusals, "invalid_digest", "check profile_digest must be 64-hex sha256", chk_id)
                elif expected_digest and declared_digest and declared_digest != expected_digest:
                    _add_refusal(
                        refusals,
                        "profile_digest_mismatch",
                        "check profile_digest does not match catalog",
                        chk_id,
                    )
                if isinstance(cat_entry.get("allowed_actions"), list):
                    allowed_actions = allowed_actions & frozenset(cat_entry["allowed_actions"])

        actions = chk.get("actions")
        if not isinstance(actions, list) or not actions:
            _add_refusal(refusals, "invalid_actions", "check actions must be a non-empty list", chk_id)
        else:
            for a_idx, act in enumerate(actions):
                if not isinstance(act, dict):
                    _add_refusal(
                        refusals,
                        "invalid_actions",
                        f"action[{a_idx}] must be an object",
                        chk_id,
                    )
                    continue
                act_name = act.get("action")
                if not isinstance(act_name, str) or not act_name:
                    _add_refusal(
                        refusals,
                        "invalid_actions",
                        f"action[{a_idx}] missing action name",
                        chk_id,
                    )
                    continue
                if act_name.lower() in FORBIDDEN_ACTIONS:
                    _add_refusal(
                        refusals,
                        "forbidden_action",
                        f"shell/eval action forbidden: {act_name!r}",
                        chk_id,
                    )
                elif allowed_actions and act_name not in allowed_actions:
                    _add_refusal(
                        refusals,
                        "disallowed_action",
                        f"action {act_name!r} not allowlisted for profile {profile!r}",
                        chk_id,
                    )
                for act_key in act:
                    if isinstance(act_key, str) and act_key.lower() in {
                        "cmd", "command", "shell", "eval", "exec", "script",
                        "code", "js", "javascript", "bash", "sh", "powershell",
                    }:
                        _add_refusal(
                            refusals,
                            "forbidden_action_field",
                            f"shell/eval field forbidden in action payload: {act_key!r}",
                            chk_id,
                        )
                inj = _contains_shell_injection(act)
                if inj is not None:
                    _add_refusal(
                        refusals,
                        "shell_injection_rejected",
                        f"action payload contains forbidden token {inj!r}",
                        chk_id,
                    )
                bad_url = _contains_disallowed_url(act)
                if bad_url is not None:
                    _add_refusal(
                        refusals,
                        "disallowed_url",
                        f"arbitrary URL rejected in action payload: {bad_url!r}",
                        chk_id,
                    )
                override = _has_prose_override(canon_no_lf(act).decode("utf-8"))
                if override is not None:
                    _add_refusal(
                        refusals,
                        "prose_override_directive",
                        f"action payload contains embedded directive: {override!r}",
                        chk_id,
                    )

        comparator = chk.get("comparator")
        expected = chk.get("expected")
        if comparator == "exit_code_only":
            _add_refusal(
                refusals,
                "exit_only_assertion",
                "exit_code_only comparator is forbidden",
                chk_id,
            )
        elif comparator not in ALLOWED_COMPARATORS:
            _add_refusal(
                refusals,
                "invalid_comparator",
                f"unsupported comparator: {comparator!r}",
                chk_id,
            )
        if not isinstance(expected, dict) or not expected:
            _add_refusal(
                refusals,
                "exit_only_assertion",
                "check expected must be a non-empty object",
                chk_id,
            )

        effects = chk.get("effects", [])
        if not isinstance(effects, list) or not all(isinstance(e, str) for e in effects):
            _add_refusal(refusals, "invalid_effects", "check effects must be a list of strings", chk_id)
        else:
            for eff in effects:
                if eff not in allowed_effects:
                    _add_refusal(
                        refusals,
                        "unsupported_effect",
                        f"effect {eff!r} is not authorized by policy",
                        chk_id,
                    )

        timeout = chk.get("timeout_seconds")
        if (
            isinstance(timeout, bool)
            or not isinstance(timeout, (int, float))
            or not math.isfinite(timeout)
            or timeout < 1
            or timeout > 60
        ):
            _add_refusal(
                refusals,
                "invalid_timeout",
                "check timeout_seconds must be a finite number in [1, 60]",
                chk_id,
            )

        fixture_hashes = chk.get("fixture_hashes", {})
        if not isinstance(fixture_hashes, dict):
            _add_refusal(refusals, "invalid_fixture_hashes", "fixture_hashes must be an object", chk_id)
        else:
            for rel, digest in fixture_hashes.items():
                if not safe_rel(rel):
                    _add_refusal(refusals, "unsafe_path", f"unsafe fixture path: {rel!r}", chk_id)
                if not isinstance(digest, str) or not S64.fullmatch(digest):
                    _add_refusal(refusals, "invalid_digest", f"invalid fixture hash for {rel!r}", chk_id)

        try:
            prerequisites = check_prerequisites(chk)
        except QAError as exc:
            _add_refusal(refusals, exc.code, str(exc), chk_id)
        else:
            if not all(_is_valid_id(dep) for dep in prerequisites):
                _add_refusal(refusals, "invalid_dependency", "invalid prerequisite check ID", chk_id)

        host_path = _contains_host_path(chk)
        if host_path is not None:
            _add_refusal(
                refusals,
                "unsafe_path",
                f"host path not allowed in check: {host_path!r}",
                chk_id,
            )

        checks_map[chk_id] = chk

    # Validate cross-check dependencies, runtime outputs/inputs, and cycles.
    dep_graph: dict[str, list[str]] = {cid: [] for cid in checks_map}
    output_registry: dict[tuple[str, str], dict] = {}
    for chk_id, chk in sorted(checks_map.items()):
        for dep in chk.get("depends_on", []) if isinstance(chk.get("depends_on"), list) else []:
            if not _is_valid_id(dep):
                continue  # Already refused above.
            if dep not in checks_map:
                _add_refusal(refusals, "missing_reference", f"missing dependency check_id: {dep}", chk_id)
            else:
                dep_graph[chk_id].append(dep)
        outputs = chk.get("outputs", [])
        if isinstance(outputs, list):
            seen_out: set[str] = set()
            for out_spec in outputs:
                if not isinstance(out_spec, dict) or not _is_valid_id(out_spec.get("name")):
                    _add_refusal(refusals, "invalid_slot", "invalid output slot declaration", chk_id)
                    continue
                slot_name = out_spec["name"]
                if slot_name in seen_out:
                    _add_refusal(refusals, "duplicate_id", f"duplicate output slot {slot_name}", chk_id)
                    continue
                seen_out.add(slot_name)
                if not _is_nonempty_str(out_spec.get("type")):
                    _add_refusal(refusals, "invalid_slot", f"output slot {slot_name} missing type", chk_id)
                consumers = out_spec.get("consumers", [])
                if not isinstance(consumers, list):
                    _add_refusal(refusals, "invalid_slot", f"output slot {slot_name} consumers must be a list", chk_id)
                    continue
                for cons in consumers:
                    if cons not in checks_map:
                        _add_refusal(
                            refusals,
                            "missing_reference",
                            f"output slot {slot_name} declares unknown consumer check_id: {cons}",
                            chk_id,
                        )
                output_registry[(chk_id, slot_name)] = out_spec
        elif outputs is not None:
            _add_refusal(refusals, "invalid_slot", "outputs must be a list", chk_id)

    for chk_id, chk in sorted(checks_map.items()):
        inputs = chk.get("inputs", [])
        if isinstance(inputs, list):
            for inp in inputs:
                if not isinstance(inp, dict) or not _is_valid_id(inp.get("name")):
                    _add_refusal(refusals, "invalid_slot", "invalid input slot declaration", chk_id)
                    continue
                src_chk = inp.get("source_check_id")
                slot_name = inp["name"]
                if not _is_valid_id(src_chk):
                    continue  # Already refused above.
                if src_chk not in checks_map:
                    _add_refusal(
                        refusals,
                        "missing_reference",
                        f"input slot {slot_name} references unknown check_id: {src_chk}",
                        chk_id,
                    )
                    continue
                out_spec = output_registry.get((src_chk, slot_name))
                if out_spec is None:
                    _add_refusal(
                        refusals,
                        "missing_reference",
                        f"input slot {slot_name} not declared by {src_chk}",
                        chk_id,
                    )
                    continue
                if chk_id not in out_spec.get("consumers", []):
                    _add_refusal(
                        refusals,
                        "unauthorized_consumer",
                        f"check {chk_id} is not a permitted consumer of {src_chk}.{slot_name}",
                        chk_id,
                    )
                if inp.get("type") != out_spec.get("type"):
                    _add_refusal(
                        refusals,
                        "slot_type_mismatch",
                        f"input slot {slot_name} type {inp.get('type')!r} != {out_spec.get('type')!r}",
                        chk_id,
                    )
                dep_graph[chk_id].append(src_chk)
        elif inputs is not None:
            _add_refusal(refusals, "invalid_slot", "inputs must be a list", chk_id)

    cycle = _detect_cycle(dep_graph)
    if cycle is not None:
        _add_refusal(
            refusals,
            "dependency_cycle",
            f"dependency/consumer cycle detected: {' -> '.join(cycle)}",
            cycle[0],
        )

    return checks_map


def _validate_cross_collection_ids(
    criteria_map: dict[str, dict],
    checks_map: dict[str, dict],
    obligations_map: dict[str, dict],
    refusals: list[dict],
) -> None:
    seen: dict[str, str] = {}
    for kind, mapping in (
        ("criterion", criteria_map),
        ("check", checks_map),
        ("obligation", obligations_map),
    ):
        for oid in sorted(mapping):
            if oid in seen:
                _add_refusal(
                    refusals,
                    "duplicate_id",
                    f"duplicate ID across collections ({seen[oid]} and {kind}): {oid}",
                    oid,
                )
            else:
                seen[oid] = kind


def oracle_preview(inventory, draft, policy=None, catalog=None) -> dict:
    """Preview an oracle design without executing tests, provisioning, or reading Git."""
    inv = _load_bounded(inventory, limit=DESIGN_CAP, label="inventory")
    drf = _load_bounded(draft, limit=DESIGN_CAP, label="draft")
    pol = _load_bounded(policy, limit=DESIGN_CAP, label="policy") if policy is not None else None
    cat = _load_bounded(catalog, limit=DESIGN_CAP, label="catalog") if catalog is not None else None

    _try_contracts_validate("inventory", inv)
    _try_contracts_validate("oracle-draft", drf)
    if pol is not None:
        _try_contracts_validate("policy", pol)
    if cat is not None:
        _try_contracts_validate("profile-catalog", cat)

    refusals: list[dict] = []
    limits = _effective_limits(pol)

    # The hard reader bound applies to raw files. The optional policy bound
    # applies to each canonical design document, independent of indentation.
    for label, document in (("inventory", inv), ("draft", drf)):
        size = len(canon_no_lf(document))
        if size > limits["design_bytes"]:
            _add_refusal(refusals, "design_byte_limit_exceeded",
                         f"{label} requires {size} bytes, policy permits {limits['design_bytes']}", label)

    if pol is not None:
        _validate_policy(pol, refusals)
    catalog_map: dict[str, dict] = {}
    if cat is not None:
        catalog_map = _validate_catalog(cat, refusals)

    criteria_map = _validate_inventory(inv, limits, refusals)

    if drf.get("schema") != DRAFT_SCHEMA:
        _add_refusal(
            refusals,
            "unknown_schema_version",
            f"unsupported draft schema: {drf.get('schema')!r}",
            "draft",
        )
    initiative_id = drf.get("initiative_id") or inv.get("initiative_id") or ""
    if not _is_valid_id(initiative_id):
        _add_refusal(refusals, "invalid_id", "draft.initiative_id must be valid", "draft.initiative_id")
    elif inv.get("initiative_id") and drf.get("initiative_id") and drf["initiative_id"] != inv["initiative_id"]:
        _add_refusal(
            refusals,
            "initiative_mismatch",
            "draft.initiative_id does not match inventory.initiative_id",
            str(drf["initiative_id"]),
        )

    selected_scope = drf.get("selected_scope", "")
    if selected_scope not in SCOPES:
        _add_refusal(
            refusals,
            "invalid_scope",
            f"invalid selected_scope: {selected_scope!r}",
            "draft.selected_scope",
        )

    checks_map = _validate_checks(drf, pol, catalog_map, refusals)

    # Validate decision registry for authority checks.
    revoked_refs = set(pol.get("revoked_authority_refs", [])) if isinstance(pol, dict) and isinstance(pol.get("revoked_authority_refs"), list) else set()
    decisions_map: dict[str, dict] = {}
    raw_decisions = drf.get("decisions", [])
    if isinstance(raw_decisions, list):
        for idx, dec in enumerate(raw_decisions):
            if not isinstance(dec, dict):
                _add_refusal(refusals, "invalid_decision", "decision must be an object", f"decisions[{idx}]")
                continue
            dref = dec.get("decision_ref")
            if not _is_valid_id(dref):
                _add_refusal(refusals, "invalid_id", "invalid decision_ref", f"decisions[{idx}]")
                continue
            if dref in decisions_map:
                _add_refusal(refusals, "duplicate_id", f"duplicate decision_ref: {dref}", dref)
                continue
            decisions_map[dref] = dec
    elif raw_decisions is not None:
        _add_refusal(refusals, "invalid_decision", "draft.decisions must be a list", "draft.decisions")

    # Selected & deferred criteria invariants.
    raw_selected = drf.get("selected_criteria", [])
    selected_list: list[str] = []
    selected_set: set[str] = set()
    if not isinstance(raw_selected, list):
        _add_refusal(refusals, "invalid_draft", "selected_criteria must be a list", "draft.selected_criteria")
    else:
        for cid in raw_selected:
            if not isinstance(cid, str):
                _add_refusal(refusals, "invalid_id", "selected criterion ID must be string", str(cid))
                continue
            if cid in selected_set:
                _add_refusal(refusals, "duplicate_id", f"duplicate selected criterion_id: {cid}", cid)
                continue
            selected_set.add(cid)
            selected_list.append(cid)
            if cid not in criteria_map:
                _add_refusal(refusals, "missing_reference", f"selected criterion missing from inventory: {cid}", cid)
        if not selected_set:
            _add_refusal(refusals, "empty_selected_scope", "selected_criteria must not be empty", "draft.selected_criteria")

    raw_deferrals = drf.get("deferrals", [])
    deferred_map: dict[str, dict] = {}
    deferred_work: list[dict] = []
    if not isinstance(raw_deferrals, list):
        _add_refusal(refusals, "invalid_draft", "deferrals must be a list", "draft.deferrals")
    else:
        for idx, dfr in enumerate(raw_deferrals):
            if not isinstance(dfr, dict):
                _add_refusal(refusals, "invalid_deferral", "deferral must be an object", f"deferrals[{idx}]")
                continue
            cid = dfr.get("criterion_id")
            if not isinstance(cid, str) or not cid:
                _add_refusal(refusals, "invalid_id", "deferral missing criterion_id", f"deferrals[{idx}]")
                continue
            if cid in deferred_map:
                _add_refusal(refusals, "duplicate_id", f"duplicate deferral for criterion_id: {cid}", cid)
                continue
            if cid not in criteria_map:
                _add_refusal(refusals, "missing_reference", f"deferred criterion missing from inventory: {cid}", cid)
            else:
                crit = criteria_map[cid]
                if crit.get("waivable") is False:
                    _add_refusal(
                        refusals,
                        "non_waivable_deferral",
                        f"non-waivable criterion cannot be deferred: {cid}",
                        cid,
                    )
            for field in ("owner", "authority_ref", "reason", "scope"):
                if not _is_nonempty_str(dfr.get(field)):
                    _add_refusal(refusals, "incomplete_deferral", f"deferral missing {field}", cid)
            d_scope = dfr.get("scope")
            if d_scope not in SCOPES:
                _add_refusal(refusals, "invalid_scope", f"invalid deferral scope: {d_scope!r}", cid)
            reason = dfr.get("reason")
            if isinstance(reason, str):
                override = _has_prose_override(reason)
                if override is not None:
                    _add_refusal(
                        refusals,
                        "prose_override_directive",
                        f"deferral reason contains embedded directive: {override!r}",
                        cid,
                    )
            auth_ref = dfr.get("authority_ref")
            if _is_nonempty_str(auth_ref):
                if auth_ref in revoked_refs:
                    _add_refusal(
                        refusals,
                        "stale_authority_ref",
                        f"authority_ref {auth_ref!r} is revoked/stale",
                        cid,
                    )
                elif "decisions" in drf:
                    dec = decisions_map.get(auth_ref)
                    if dec is None:
                        _add_refusal(
                            refusals,
                            "stale_authority_ref",
                            f"authority_ref {auth_ref!r} not found in decisions",
                            cid,
                        )
                    else:
                        if dec.get("stale") is True or dec.get("status") != "approved":
                            _add_refusal(
                                refusals,
                                "stale_authority_ref",
                                f"decision {auth_ref!r} is stale or not approved",
                                cid,
                            )
                        covered = dec.get("criterion_ids")
                        if isinstance(covered, list) and cid not in covered:
                            _add_refusal(
                                refusals,
                                "authority_mismatch",
                                f"decision {auth_ref!r} does not cover criterion {cid}",
                                cid,
                            )
                        dec_scope = dec.get("scope")
                        if dec_scope is not None and dec_scope != d_scope:
                            _add_refusal(
                                refusals,
                                "authority_mismatch",
                                f"decision {auth_ref!r} scope {dec_scope!r} != deferral scope {d_scope!r}",
                                cid,
                            )
            if cid in selected_set:
                _add_refusal(
                    refusals,
                    "deferral_overlap",
                    f"criterion cannot be both selected and deferred: {cid}",
                    cid,
                )
            deferred_map[cid] = dfr
            deferred_work.append({
                "criterion_id": cid,
                "owner": dfr.get("owner"),
                "authority_ref": dfr.get("authority_ref"),
                "reason": dfr.get("reason"),
                "scope": dfr.get("scope"),
            })
    deferred_work.sort(key=lambda d: d["criterion_id"])

    # Exhaustiveness check over original inventory.
    for cid in sorted(criteria_map):
        if cid not in selected_set and cid not in deferred_map:
            _add_refusal(
                refusals,
                "criterion_unaccounted",
                f"criterion {cid} is neither selected nor deferred",
                cid,
            )

    # Mappings from criterion_id -> check_ids.
    mappings_by_crit: dict[str, list[str]] = {}
    raw_mappings = drf.get("mappings", [])
    if isinstance(raw_mappings, list):
        for idx, mp in enumerate(raw_mappings):
            if not isinstance(mp, dict):
                _add_refusal(refusals, "invalid_mapping", "mapping must be an object", f"mappings[{idx}]")
                continue
            cid = mp.get("criterion_id")
            if not isinstance(cid, str) or cid not in criteria_map:
                _add_refusal(refusals, "missing_reference", f"mapping references unknown criterion_id: {cid}", str(cid))
                continue
            if cid in mappings_by_crit:
                _add_refusal(refusals, "duplicate_id", f"duplicate mapping for criterion_id: {cid}", cid)
                continue
            cids = mp.get("check_ids", [])
            if not isinstance(cids, list):
                _add_refusal(refusals, "invalid_mapping", "mapping check_ids must be a list", cid)
                continue
            valid_cids = []
            for chk_id in cids:
                if chk_id not in checks_map:
                    _add_refusal(refusals, "missing_reference", f"mapping references unknown check_id: {chk_id}", cid)
                else:
                    valid_cids.append(chk_id)
            mappings_by_crit[cid] = sorted(set(valid_cids))
    elif raw_mappings is not None:
        _add_refusal(refusals, "invalid_mapping", "draft.mappings must be a list", "draft.mappings")

    # Obligations validation.
    obligations_map: dict[str, dict] = {}
    raw_obligations = drf.get("obligations", [])
    if not isinstance(raw_obligations, list):
        _add_refusal(refusals, "invalid_draft", "draft.obligations must be a list", "draft.obligations")
    else:
        if len(raw_obligations) > limits["max_obligations"]:
            _add_refusal(
                refusals,
                "obligations_limit_exceeded",
                f"obligation count {len(raw_obligations)} exceeds limit {limits['max_obligations']}",
                "draft.obligations",
            )
        for idx, obl in enumerate(raw_obligations):
            if not isinstance(obl, dict):
                _add_refusal(refusals, "invalid_obligation", "obligation must be an object", f"obligations[{idx}]")
                continue
            oid = obl.get("obligation_id")
            if not _is_valid_id(oid):
                _add_refusal(refusals, "invalid_id", "invalid obligation_id", f"obligations[{idx}]")
                continue
            if oid in obligations_map:
                _add_refusal(refusals, "duplicate_id", f"duplicate obligation_id: {oid}", oid)
                continue
            purpose = obl.get("purpose")
            if not _is_nonempty_str(purpose):
                _add_refusal(refusals, "missing_field", "obligation missing purpose", oid)
            else:
                override = _has_prose_override(purpose)
                if override is not None:
                    _add_refusal(
                        refusals,
                        "prose_override_directive",
                        f"obligation purpose contains embedded directive: {override!r}",
                        oid,
                    )
            if obl.get("scope") not in SCOPES:
                _add_refusal(refusals, "invalid_scope", f"invalid obligation scope: {obl.get('scope')!r}", oid)
            if obl.get("stage") not in STAGES:
                _add_refusal(refusals, "invalid_stage", f"invalid obligation stage: {obl.get('stage')!r}", oid)
            if not _is_nonempty_str(obl.get("subject_rule")):
                _add_refusal(refusals, "missing_field", "obligation missing subject_rule", oid)
            if obl.get("expected_verdict") not in VERDICTS:
                _add_refusal(
                    refusals,
                    "invalid_verdict",
                    f"invalid expected_verdict: {obl.get('expected_verdict')!r}",
                    oid,
                )
            if obl.get("stage") == "baseline" and obl.get("expected_verdict") == "failed":
                witness = obl.get("expected_witness")
                if not isinstance(witness, dict) or not witness:
                    _add_refusal(
                        refusals,
                        "missing_witness",
                        "baseline expected failure requires non-empty expected_witness",
                        oid,
                    )
            obl_checks = obl.get("check_ids")
            if not isinstance(obl_checks, list) or not obl_checks:
                _add_refusal(refusals, "empty_obligation", "obligation check_ids must be non-empty", oid)
            else:
                if len(obl_checks) > limits["max_checks"]:
                    _add_refusal(
                        refusals,
                        "checks_limit_exceeded",
                        f"obligation {oid} has {len(obl_checks)} checks exceeding limit {limits['max_checks']}",
                        oid,
                    )
                if len(set(obl_checks)) != len(obl_checks):
                    _add_refusal(refusals, "duplicate_id", "duplicate check_id in obligation", oid)
                obl_check_set = set(obl_checks)
                for chk_id in obl_checks:
                    if chk_id not in checks_map:
                        _add_refusal(
                            refusals,
                            "missing_reference",
                            f"obligation references unknown check_id: {chk_id}",
                            oid,
                        )
                    else:
                        chk = checks_map[chk_id]
                        try:
                            prerequisites = check_prerequisites(chk)
                        except QAError:
                            # Malformed declarations are reported by _validate_checks.
                            continue
                        for src_chk in sorted(prerequisites):
                            if src_chk not in obl_check_set:
                                _add_refusal(
                                    refusals,
                                    "missing_reference",
                                    f"obligation missing source check {src_chk} required by {chk_id}",
                                    oid,
                                )
            obligations_map[oid] = obl

    _validate_cross_collection_ids(criteria_map, checks_map, obligations_map, refusals)

    # Check questions for embedded prose directives.
    questions: list = []
    raw_questions = drf.get("questions", [])
    if isinstance(raw_questions, list):
        for q in raw_questions:
            q_text = q if isinstance(q, str) else canon_no_lf(q).decode("utf-8")
            override = _has_prose_override(q_text)
            if override is not None:
                _add_refusal(
                    refusals,
                    "prose_override_directive",
                    f"question contains embedded directive: {override!r}",
                    "draft.questions",
                )
            questions.append(q)
        questions.sort(key=lambda q: canon_no_lf(q).decode("utf-8"))

    # Build coverage table sorted by criterion_id.
    coverage: list[dict] = []
    has_unmapped = False
    for cid in sorted(criteria_map):
        crit = criteria_map[cid]
        if cid in deferred_map:
            dfr = deferred_map[cid]
            coverage.append({
                "criterion_id": cid,
                "scope": crit.get("scope"),
                "criterion_plan_status": "deferred",
                "result": "not_verified",
                "check_ids": [],
                "deferral_ref": dfr.get("authority_ref"),
                "missing": [],
            })
        elif cid in selected_set:
            mapped_checks = mappings_by_crit.get(cid, [])
            if mapped_checks:
                coverage.append({
                    "criterion_id": cid,
                    "scope": crit.get("scope"),
                    "criterion_plan_status": "mapped",
                    "result": "not_verified",
                    "check_ids": mapped_checks,
                    "deferral_ref": None,
                    "missing": [],
                })
            else:
                has_unmapped = True
                coverage.append({
                    "criterion_id": cid,
                    "scope": crit.get("scope"),
                    "criterion_plan_status": "unmapped",
                    "result": "not_verified",
                    "check_ids": [],
                    "deferral_ref": None,
                    "missing": ["required check mapping or decision"],
                })
        else:
            has_unmapped = True
            coverage.append({
                "criterion_id": cid,
                "scope": crit.get("scope"),
                "criterion_plan_status": "unmapped",
                "result": "not_verified",
                "check_ids": [],
                "deferral_ref": None,
                "missing": ["selection or authorized deferral"],
            })

    # Compute deterministic normalized design digest excluding timestamps/host paths.
    policy_sha = normalized_sha(_strip_ephemeral(pol)) if pol is not None else None
    catalog_sha = normalized_sha(_strip_ephemeral(cat)) if cat is not None else None
    design_payload = {
        "inventory": _normalize_inventory(inv),
        "draft": _normalize_draft(drf),
        "policy_sha256": policy_sha,
        "catalog_sha256": catalog_sha,
    }
    design_sha256 = normalized_sha(design_payload)

    refusals = _dedupe_sort_refusals(refusals)
    valid_for_freeze = (not refusals) and (not has_unmapped) and bool(selected_set)

    return {
        "schema": PREVIEW_SCHEMA,
        "design_sha256": design_sha256,
        "initiative_id": initiative_id,
        "selected_scope": selected_scope,
        "coverage": coverage,
        "deferred_work": deferred_work,
        "questions": questions,
        "refusals": refusals,
        "valid_for_freeze": valid_for_freeze,
    }


def oracle_freeze(
    inventory,
    draft,
    approval,
    policy,
    catalog,
    fixtures_dir=None,
    out_path=None,
    ack_out=None,
):
    """Validate and freeze an immutable sensei.qa.oracle/1.0 document and acknowledgment."""
    preview = oracle_preview(inventory, draft, policy=policy, catalog=catalog)
    if not preview["valid_for_freeze"]:
        offending_ids = sorted({
            *(r["offending_id"] for r in preview["refusals"]),
            *(c["criterion_id"] for c in preview["coverage"] if c["criterion_plan_status"] == "unmapped"),
        })
        code = preview["refusals"][0]["code"] if preview["refusals"] else "unmapped_criteria"
        raise QAError(
            "oracle design is not valid for freeze",
            code=code,
            details={
                "offending_ids": offending_ids,
                "refusals": preview["refusals"],
                "unmapped_ids": [
                    c["criterion_id"]
                    for c in preview["coverage"]
                    if c["criterion_plan_status"] == "unmapped"
                ],
            },
        )

    app = _load_bounded(approval, limit=DESIGN_CAP, label="approval")
    _try_contracts_validate("oracle-approval", app)
    if app.get("schema") != APPROVAL_SCHEMA:
        raise QAError(
            f"unsupported approval schema: {app.get('schema')!r}",
            code="unknown_schema_version",
            details={"offending_ids": ["approval"]},
        )
    if app.get("decision") != "approved":
        raise QAError(
            "approval decision must be 'approved'",
            code="approval_not_granted",
            details={"offending_ids": ["approval.decision"]},
        )
    for field in ("approver", "approval_ref"):
        if not _is_nonempty_str(app.get(field)):
            raise QAError(
                f"approval missing {field}",
                code="invalid_approval",
                details={"offending_ids": [f"approval.{field}"]},
            )
    if app.get("design_sha256") != preview["design_sha256"]:
        raise QAError(
            "approval design_sha256 does not match preview design_sha256",
            code="approval_digest_mismatch",
            details={
                "expected": preview["design_sha256"],
                "actual": app.get("design_sha256"),
                "offending_ids": ["approval.design_sha256"],
            },
        )

    inv = _normalize_inventory(_load_bounded(inventory, limit=DESIGN_CAP, label="inventory"))
    drf = _normalize_draft(_load_bounded(draft, limit=DESIGN_CAP, label="draft"))
    pol = _strip_ephemeral(_load_bounded(policy, limit=DESIGN_CAP, label="policy"))
    cat = _strip_ephemeral(_load_bounded(catalog, limit=DESIGN_CAP, label="catalog"))

    if fixtures_dir is not None:
        real_fdir = os.path.realpath(fixtures_dir)
        if not os.path.isdir(real_fdir):
            raise QAError(
                f"fixtures_dir is not a directory: {fixtures_dir}",
                code="missing_fixtures_dir",
            )
        for chk in drf["checks"]:
            for rel, expected_sha in sorted(chk.get("fixture_hashes", {}).items()):
                resolved = check_path_no_symlink(real_fdir, rel)
                if not os.path.exists(resolved):
                    raise QAError(
                        f"declared fixture missing: {rel}",
                        code="fixture_missing",
                        details={"offending_ids": [chk["check_id"]], "path": rel},
                    )
                actual_sha, _ = fp(resolved)
                if actual_sha != expected_sha:
                    raise QAError(
                        f"fixture hash mismatch: {rel}",
                        code="fixture_hash_mismatch",
                        details={
                            "offending_ids": [chk["check_id"]],
                            "path": rel,
                            "expected": expected_sha,
                            "actual": actual_sha,
                        },
                    )

    if out_path is not None and ack_out is not None:
        if os.path.abspath(out_path) == os.path.abspath(ack_out):
            raise QAError("out_path and ack_out must be distinct paths", code="invalid_output_path")

    if out_path is not None and fixtures_dir is not None:
        real_fdir = os.path.realpath(fixtures_dir)
        real_out = os.path.realpath(out_path)
        if os.path.commonpath([real_fdir, real_out]) == real_fdir:
            raise QAError(
                "oracle out_path must be outside fixtures_dir",
                code="invalid_output_path",
            )

    policy_sha256 = normalized_sha(pol)
    catalog_sha256 = normalized_sha(cat)
    limits = _effective_limits(pol)

    oracle_doc = {
        "schema": ORACLE_SCHEMA,
        "initiative_id": preview["initiative_id"],
        "selected_scope": preview["selected_scope"],
        "design_sha256": preview["design_sha256"],
        "approval_ref": app["approval_ref"],
        "inventory": inv,
        "selected_criteria": drf["selected_criteria"],
        "coverage": preview["coverage"],
        "deferred_work": preview["deferred_work"],
        "checks": drf["checks"],
        "obligations": drf["obligations"],
        "decisions": drf.get("decisions", []),
        "policy": pol,
        "policy_sha256": policy_sha256,
        "catalog": cat,
        "catalog_sha256": catalog_sha256,
        "limits": limits,
    }
    _try_contracts_validate("oracle", oracle_doc)
    oracle_bytes = canon(oracle_doc)
    oracle_sha256 = sha256_bytes(oracle_bytes)

    if out_path is not None:
        write_exclusive(out_path, oracle_bytes)

    ack_dict = {
        "schema": ACK_SCHEMA,
        "oracle_sha256": oracle_sha256,
        "design_sha256": preview["design_sha256"],
        "initiative_id": preview["initiative_id"],
        "selected_scope": preview["selected_scope"],
        "criterion_count": len(inv["criteria"]),
        "obligation_count": len(drf["obligations"]),
        "check_count": len(drf["checks"]),
        "output_path": os.path.abspath(out_path) if out_path is not None else None,
    }
    _try_contracts_validate("oracle-ack", ack_dict)
    if ack_out is not None:
        write_exclusive(ack_out, canon(ack_dict))

    from .runtime_observer import record_runtime_event

    record_runtime_event(
        "approval",
        boundary="qasensei_v2.oracle.oracle_freeze",
        details={
            "kind": "oracle_freeze",
            "oracle_sha256": oracle_sha256,
            "design_sha256": preview["design_sha256"],
        },
    )
    return oracle_bytes, ack_dict


def _run_git(repo: str, args: list[str]) -> bytes:
    git_bin = shutil.which("git") or "/usr/bin/git"
    env = {k: os.environ[k] for k in ("HOME", "PATH") if k in os.environ}
    env.update({
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": "/dev/null",
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_NO_LAZY_FETCH": "1",
        "GIT_ALLOW_PROTOCOL": "",
        "GIT_OPTIONAL_LOCKS": "0",
        "LC_ALL": "C",
    })
    cmd = [
        git_bin,
        "-c", "core.hooksPath=/dev/null",
        "-c", "core.fsmonitor=false",
        "-c", "protocol.ext.allow=never",
        "-C", repo,
        *args,
    ]
    try:
        proc = subprocess.run(
            cmd,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=30,
            env=env,
        )
    except Exception as exc:
        raise QAError(f"git failed: {exc}", code="git_error") from exc
    if proc.returncode != 0:
        msg = proc.stderr.decode("utf-8", "replace").strip()[:200]
        raise QAError(f"git failed: {msg}", code="git_error")
    return proc.stdout


def verify_source_candidate(
    repo_path: str,
    commit: str,
    base_commit: str | None = None,
    *,
    fixtures: dict[str, str] | None = None,
    environment: dict | None = None,
) -> dict:
    """Verify a clean SHA-1 Git candidate following v1 invariants."""
    if not isinstance(commit, str) or not S40.fullmatch(commit):
        raise QAError("invalid commit OID", code="invalid_commit")
    if base_commit is not None and (not isinstance(base_commit, str) or not S40.fullmatch(base_commit)):
        raise QAError("invalid base commit OID", code="invalid_base_commit")

    repo = os.path.realpath(repo_path)
    if not os.path.isdir(repo):
        raise QAError("repository is not a directory", code="invalid_repository")
    top = _run_git(repo, ["rev-parse", "--show-toplevel"]).decode("utf-8").strip()
    if os.path.realpath(top) != repo:
        raise QAError("repository is not a Git top-level", code="invalid_repository")
    head = _run_git(repo, ["rev-parse", "HEAD"]).decode("utf-8").strip()
    if head != commit:
        raise QAError("candidate commit mismatch", code="commit_mismatch")
    tree = _run_git(repo, ["rev-parse", commit + "^{tree}"]).decode("utf-8").strip()
    if _run_git(repo, ["ls-files", "--others", "--exclude-standard", "-z"]):
        raise QAError("candidate has untracked files", code="dirty_candidate")

    entries = _run_git(repo, ["ls-files", "--stage", "-z"]).split(b"\x00")
    tree_entries = _run_git(repo, ["ls-tree", "-r", "-z", "HEAD"]).split(b"\x00")
    tree_map: dict[bytes, tuple[bytes, bytes]] = {}
    for entry in tree_entries:
        if entry:
            meta, path = entry.split(b"\t", 1)
            mode, _kind, oid = meta.split()
            tree_map[path] = (mode, oid)

    manifest: list[dict] = []
    seen: set[bytes] = set()
    for entry in entries:
        if not entry:
            continue
        meta, path = entry.split(b"\t", 1)
        mode, oid, stage = meta.split()
        if stage != b"0" or tree_map.get(path) != (mode, oid):
            raise QAError("candidate index differs from HEAD", code="dirty_candidate")
        if mode not in (b"100644", b"100755"):
            raise QAError("symlink or gitlink in candidate", code="unsafe_candidate_entry")
        rel = os.fsdecode(path)
        full = os.path.join(repo, rel)
        if not os.path.lexists(full):
            raise QAError(f"candidate tracked file deleted from worktree: {rel}", code="dirty_candidate")
        digest, size = fp(full)
        raw_hash = hashlib.sha1(b"blob " + str(size).encode("ascii") + b"\0")
        with open(full, "rb") as stream:
            while chunk := stream.read(65536):
                raw_hash.update(chunk)
        if raw_hash.hexdigest().encode("ascii") != oid:
            raise QAError("candidate bytes differ from HEAD", code="dirty_candidate")
        if bool(os.stat(full).st_mode & 0o111) != (mode == b"100755"):
            raise QAError("candidate file mode differs from HEAD", code="dirty_candidate")
        manifest.append({"path": rel, "sha256": digest, "size": size})
        seen.add(path)

    if seen != set(tree_map):
        raise QAError("candidate tracked files differ from HEAD", code="dirty_candidate")

    manifest.sort(key=lambda item: item["path"])
    source = {
        "repository": repo,
        "commit": head,
        "tree": tree,
        "manifest": manifest,
        "manifest_sha256": sha256_bytes(canon(manifest)),
    }
    if base_commit is None:
        return source

    object_type = _run_git(repo, ["--no-replace-objects", "cat-file", "-t", base_commit]).strip()
    if object_type != b"commit":
        raise QAError(
            "base commit must identify an existing Git commit",
            code="invalid_base_commit",
        )
    diff = _run_git(
        repo,
        ["diff", "--no-ext-diff", "--no-textconv", "--binary", base_commit, head, "--"],
    )
    return {
        "schema": CANDIDATE_SCHEMA,
        "repository": repo,
        "base_commit": base_commit,
        "commit": head,
        "tree": tree,
        "diff_sha256": sha256_bytes(diff),
        "dirty": False,
        "untracked_sha256": normalized_sha([]),
        "fixture_sha256": normalized_sha(fixtures if fixtures is not None else {}),
        "environment_sha256": normalized_sha(environment if environment is not None else {}),
    }


def _validate_candidate_obj(candidate_obj) -> dict:
    if not isinstance(candidate_obj, dict):
        raise QAError("candidate_obj must be an object", code="candidate_required")
    required = {
        "schema",
        "repository",
        "base_commit",
        "commit",
        "tree",
        "diff_sha256",
        "dirty",
        "untracked_sha256",
        "fixture_sha256",
        "environment_sha256",
    }
    missing = required - set(candidate_obj.keys())
    extra = set(candidate_obj.keys()) - required
    if missing or extra:
        raise QAError(
            "candidate_obj has missing or unexpected fields",
            code="invalid_candidate",
            details={"missing": sorted(missing), "extra": sorted(extra)},
        )
    if candidate_obj["schema"] != CANDIDATE_SCHEMA:
        raise QAError("candidate_obj schema must be sensei.candidate/1.0", code="invalid_candidate")
    if candidate_obj["dirty"] is not False:
        raise QAError("candidate_obj must be clean (dirty=False)", code="dirty_candidate")
    if not isinstance(candidate_obj["repository"], str) or not os.path.isabs(candidate_obj["repository"]):
        raise QAError("candidate_obj.repository must be an absolute path", code="invalid_candidate")
    for oid_field in ("base_commit", "commit", "tree"):
        if not isinstance(candidate_obj[oid_field], str) or not S40.fullmatch(candidate_obj[oid_field]):
            raise QAError(f"candidate_obj.{oid_field} must be a 40-hex OID", code="invalid_candidate")
    for sha_field in ("diff_sha256", "untracked_sha256", "fixture_sha256", "environment_sha256"):
        if not isinstance(candidate_obj[sha_field], str) or not S64.fullmatch(candidate_obj[sha_field]):
            raise QAError(f"candidate_obj.{sha_field} must be a 64-hex sha256", code="invalid_candidate")
    return candidate_obj


def _is_pre_merge_proof_ref(value) -> bool:
    if isinstance(value, str):
        lower = value.lower()
        return any(
            token in lower
            for token in ("pre_merge", "pre-merge", "copied_candidate", "candidate_proof")
        )
    if isinstance(value, dict):
        stage_val = value.get("stage")
        proof_stage = value.get("proof_stage")
        receipt_stage = value.get("receipt_stage")
        origin_stage = value.get("origin_stage")
        if any(s == "pre_merge" for s in (stage_val, proof_stage, receipt_stage, origin_stage)):
            return True
        for val in value.values():
            if _is_pre_merge_proof_ref(val):
                return True
    if isinstance(value, list):
        return any(_is_pre_merge_proof_ref(item) for item in value)
    return False


def _index_checks(checks):
    """Validate IDs before indexing frozen checks or their obligation selection."""
    if not isinstance(checks, list):
        raise QAError("checks must be a list", code="invalid_check")
    by_id = {}
    for index, check in enumerate(checks):
        if not isinstance(check, dict):
            raise QAError(f"checks[{index}] must be an object", code="invalid_check")
        cid = check.get("check_id")
        if not _is_valid_id(cid):
            raise QAError(f"invalid checks[{index}].check_id", code="invalid_id")
        if cid in by_id:
            raise QAError(f"duplicate check_id at checks[{index}]", code="duplicate_id")
        by_id[cid] = check
    return by_id


def _execution_order(selected):
    """Run the lexicographically smallest ready check ID at every step.

    Binding is capped at MAX_CHECKS (32). Scanning this bounded set keeps
    the tie-break deterministic when a newly ready ID sorts before earlier ones.
    """
    by_id = _index_checks(selected)
    pending = {cid: check_prerequisites(item) for cid, item in by_id.items()}
    for cid, deps in pending.items():
        missing = sorted(deps.difference(by_id))
        if missing:
            # An obligation runs in isolation. Never borrow the producer's
            # state from another run or implicitly enlarge this selection.
            raise QAError(
                f"selected obligation lacks prerequisites for {cid}: {', '.join(missing)}",
                code="missing_reference",
                details={"consumer_id": cid, "missing_prerequisite_ids": missing},
            )
    while pending:
        ready = min((cid for cid, deps in pending.items() if not deps), default=None)
        if ready is None:
            raise QAError("cyclic check dependencies", code="dependency_cycle")
        yield by_id[ready]
        del pending[ready]
        for deps in pending.values():
            deps.discard(ready)


def bind_plan(
    oracle_bytes: bytes,
    oracle_sha256: str,
    obligation_id: str,
    scope: str,
    stage: str,
    run_key: str,
    subject: dict,
    profile_id: str,
    *,
    candidate_obj: dict | None = None,
    baseline_permission: dict | None = None,
    build_evidence_refs: list | None = None,
    runtime_profile: dict | None = None,
    environment: dict | None = None,
    task_id: str = "",
    suite: str = "",
    phase: str = "",
    out_path: str | None = None,
):
    """Bind a frozen oracle obligation to an exact execution subject without mutating the oracle."""
    if not isinstance(oracle_bytes, (bytes, bytearray)):
        raise QAError("oracle_bytes must be bytes", code="invalid_input")
    if not isinstance(oracle_sha256, str) or not S64.fullmatch(oracle_sha256):
        raise QAError("oracle_sha256 must be a 64-hex sha256", code="invalid_digest")
    actual_oracle_sha = sha256_bytes(oracle_bytes)
    if actual_oracle_sha != oracle_sha256:
        raise QAError(
            "oracle_bytes digest does not match oracle_sha256",
            code="oracle_digest_mismatch",
            details={"expected": oracle_sha256, "actual": actual_oracle_sha},
        )

    oracle = loads_strict(oracle_bytes)
    if not isinstance(oracle, dict) or oracle.get("schema") != ORACLE_SCHEMA:
        raise QAError("invalid frozen oracle schema", code="unknown_schema_version")

    obligations = {o["obligation_id"]: o for o in oracle.get("obligations", [])}
    if obligation_id not in obligations:
        raise QAError(
            f"obligation not found in oracle: {obligation_id}",
            code="obligation_not_found",
            details={"offending_ids": [obligation_id]},
        )
    obligation = obligations[obligation_id]

    if scope not in SCOPES or scope != obligation["scope"]:
        raise QAError(
            f"scope {scope!r} does not match obligation scope {obligation['scope']!r}",
            code="scope_mismatch",
            details={"offending_ids": [obligation_id]},
        )
    if stage not in STAGES or stage != obligation["stage"]:
        raise QAError(
            f"stage {stage!r} does not match obligation stage {obligation['stage']!r}",
            code="stage_mismatch",
            details={"offending_ids": [obligation_id]},
        )
    if not _is_valid_id(run_key):
        raise QAError("run_key must be a valid non-empty identifier", code="invalid_run_key")
    if profile_id not in ALLOWLISTED_ACTIONS:
        raise QAError(f"profile not in allowlist: {profile_id!r}", code="unknown_profile")
    catalog_profiles = oracle.get("catalog", {}).get("profiles", {})
    if catalog_profiles and profile_id not in catalog_profiles:
        raise QAError(
            f"profile not in frozen catalog: {profile_id!r}",
            code="unknown_profile",
        )

    if not isinstance(subject, dict):
        raise QAError("subject must be an object", code="invalid_subject")
    _check_finite(subject, "subject")

    checks_map = _index_checks(oracle.get("checks"))
    obl_check_ids = obligation.get("check_ids", [])
    if not isinstance(obl_check_ids, list) or not all(_is_valid_id(cid) for cid in obl_check_ids):
        raise QAError("invalid obligation check_ids", code="invalid_id")
    limits = oracle.get("limits", {})
    max_checks = min(MAX_CHECKS, limits.get("max_checks", MAX_CHECKS))
    if not obl_check_ids:
        raise QAError("obligation has no checks to bind", code="empty_obligation")
    if len(obl_check_ids) > max_checks:
        raise QAError(
            f"obligation check count {len(obl_check_ids)} exceeds limit {max_checks}",
            code="checks_limit_exceeded",
        )

    # Reject story-only substitution on integrated_feature obligations.
    if scope == "integrated_feature":
        req_integration = obligation.get("required_check_ids")
        if isinstance(req_integration, list):
            missing_int = sorted(set(req_integration) - set(obl_check_ids))
            if missing_int:
                raise QAError(
                    "integrated_feature obligation missing required integration checks",
                    code="integration_checks_missing",
                    details={"missing": missing_int, "offending_ids": [obligation_id]},
                )
        subject_check_ids = subject.get("check_ids")
        if isinstance(subject_check_ids, list):
            missing_int = sorted(set(obl_check_ids) - set(subject_check_ids))
            if missing_int:
                raise QAError(
                    "integrated_feature cannot bind a story-only check subset",
                    code="integration_checks_missing",
                    details={"missing": missing_int, "offending_ids": [obligation_id]},
                )
        if subject.get("reuse_scope") == "story" or subject.get("reused_story_diff") is True:
            raise QAError(
                "integrated_feature cannot reuse story-only diff proof",
                code="reused_story_diff_refused",
                details={"offending_ids": [obligation_id]},
            )
        # Ensure at least one check mapped to an integrated_feature criterion is present.
        int_criteria = {
            c["criterion_id"]
            for c in oracle.get("inventory", {}).get("criteria", [])
            if c.get("scope") == "integrated_feature"
        }
        int_check_ids = {
            chk_id
            for cov in oracle.get("coverage", [])
            if cov.get("criterion_id") in int_criteria
            for chk_id in cov.get("check_ids", [])
        }
        if int_check_ids and not (set(obl_check_ids) & int_check_ids):
            raise QAError(
                "integrated_feature obligation must include integration check IDs",
                code="integration_checks_missing",
                details={"offending_ids": [obligation_id]},
            )

    # Reject pre_merge proof reuse for release/landed obligations.
    if stage == "landed" or scope == "release":
        if _is_pre_merge_proof_ref(subject) or _is_pre_merge_proof_ref(build_evidence_refs or []):
            raise QAError(
                "release/landed obligation cannot bind pre_merge proof as landed proof",
                code="copied_candidate_proof_refused",
                details={"offending_ids": [obligation_id]},
            )

    # Enforce source vs artifact-only separation.
    source_qualified = subject.get("source_qualified")
    if not isinstance(source_qualified, bool):
        raise QAError(
            "subject.source_qualified must be a boolean",
            code="invalid_subject",
        )
    validated_candidate = None
    if source_qualified:
        if candidate_obj is None:
            raise QAError(
                "source-qualified binding requires exact sensei.candidate/1.0 candidate_obj",
                code="candidate_required",
            )
        validated_candidate = _validate_candidate_obj(candidate_obj)
    else:
        if candidate_obj is not None:
            raise QAError(
                "artifact-only binding cannot claim a source candidate",
                code="artifact_only_cannot_claim_source",
            )
        source_claim_fields = {"commit", "tree", "diff_sha256", "base_commit", "candidate"}
        claimed = sorted(source_claim_fields & set(subject.keys()))
        if claimed:
            raise QAError(
                f"artifact-only subject cannot claim source fields: {claimed}",
                code="artifact_only_cannot_claim_source",
                details={"fields": claimed},
            )

    selected_checks = []
    required_effects: set[str] = set()
    for chk_id in obl_check_ids:
        if chk_id not in checks_map:
            raise QAError(f"check missing from oracle: {chk_id}", code="missing_reference")
        chk = checks_map[chk_id]
        selected_checks.append(chk)
        required_effects.update(chk.get("effects", []))

    # Enforce bounded baseline permission for baseline stage.
    norm_baseline_perm = None
    if stage == "baseline":
        if not isinstance(baseline_permission, dict):
            raise QAError(
                "baseline stage requires explicit bounded baseline_permission",
                code="baseline_permission_required",
                details={"offending_ids": [obligation_id]},
            )
        if (
            baseline_permission.get("approved") is not True
            or not _is_nonempty_str(baseline_permission.get("permission_ref"))
            or baseline_permission.get("scope") != scope
            or baseline_permission.get("obligation_id") != obligation_id
            or not isinstance(baseline_permission.get("allowed_effects"), list)
        ):
            raise QAError(
                "invalid or mismatched baseline_permission",
                code="baseline_permission_required",
                details={"offending_ids": [obligation_id]},
            )
        perm_effects = set(baseline_permission["allowed_effects"])
        missing_effects = sorted(required_effects - perm_effects)
        if missing_effects:
            raise QAError(
                f"baseline_permission missing required effects: {missing_effects}",
                code="baseline_permission_required",
                details={"missing_effects": missing_effects, "offending_ids": [obligation_id]},
            )
        norm_baseline_perm = {
            "approved": True,
            "permission_ref": baseline_permission["permission_ref"],
            "scope": scope,
            "obligation_id": obligation_id,
            "allowed_effects": sorted(perm_effects),
        }

    if build_evidence_refs is not None and not isinstance(build_evidence_refs, list):
        raise QAError("build_evidence_refs must be a list", code="invalid_input")
    if runtime_profile is not None and not isinstance(runtime_profile, dict):
        raise QAError("runtime_profile must be an object", code="invalid_input")
    if environment is not None and not isinstance(environment, dict):
        raise QAError("environment must be an object", code="invalid_input")

    _check_finite(build_evidence_refs, "build_evidence_refs")
    _check_finite(runtime_profile, "runtime_profile")
    _check_finite(environment, "environment")

    selected_check_set = set(obl_check_ids)
    criterion_ids = sorted({
        cov["criterion_id"]
        for cov in oracle.get("coverage", [])
        if cov.get("criterion_plan_status") == "mapped"
        and set(cov.get("check_ids", [])) & selected_check_set
    })
    check_to_criteria = {chk_id: [] for chk_id in selected_check_set}
    for cov in oracle.get("coverage", []):
        if cov.get("criterion_plan_status") == "mapped":
            for chk_id in cov.get("check_ids", []):
                if chk_id in check_to_criteria:
                    check_to_criteria[chk_id].append(cov["criterion_id"])

    env_obj = environment if environment is not None else {}
    rt_obj = runtime_profile if runtime_profile is not None else {}
    bound_checks = []
    merged_fixtures = {}
    for chk in _execution_order(selected_checks):
        cid = chk["check_id"]
        fxs = chk.get("fixture_hashes") or {}
        merged_fixtures.update(fxs)
        bound_checks.append({
            "check_id": cid,
            "id": cid,
            "profile": chk["profile"],
            "profile_id": profile_id,
            "profile_digest": chk["profile_digest"],
            "criterion_ids": sorted(set(check_to_criteria.get(cid, []))),
            "required": True,
            "purpose": chk["purpose"],
            "actions": chk["actions"],
            "setup": chk["setup"],
            "depends_on": list(chk.get("depends_on", [])),
            "fixture_hashes": dict(fxs),
            "inputs": list(chk.get("inputs", [])),
            "outputs": list(chk.get("outputs", [])),
            "expected": chk["expected"],
            "comparator": chk["comparator"],
            "required_evidence": list(chk.get("required_evidence", [])),
            "effects": list(chk.get("effects", [])),
            "allowed_effects": list(chk.get("effects", [])),
            "timeout_seconds": chk.get("timeout_seconds", 60),
            "timeouts": {"timeout_seconds": chk.get("timeout_seconds", 60)},
            "resource_limits": dict(chk.get("resource_limits", {})),
            "teardown": dict(chk.get("teardown", {})),
        })
    profile_digest = (
        bound_checks[0].get("profile_digest")
        if bound_checks and isinstance(bound_checks[0].get("profile_digest"), str)
        and S64.fullmatch(bound_checks[0]["profile_digest"])
        else normalized_sha({"profile_id": profile_id})
    )
    operation_id = str(subject.get("operation_id") or f"{obligation_id}:{run_key}")
    subject_digest = normalized_sha(subject)

    plan_dict = {
        "schema": PLAN_SCHEMA,
        "oracle_sha256": oracle_sha256,
        "design_sha256": oracle["design_sha256"],
        "initiative_id": oracle["initiative_id"],
        "obligation_id": obligation_id,
        "operation_id": operation_id,
        "scope": scope,
        "stage": stage,
        "run_key": run_key,
        "task_id": str(task_id),
        "suite": str(suite),
        "phase": str(phase),
        "profile_id": profile_id,
        "profile_digest": profile_digest,
        "expected_verdict": obligation["expected_verdict"],
        "expected_witness": obligation.get("expected_witness"),
        "subject": subject,
        "subject_digest": subject_digest,
        "candidate": validated_candidate,
        "baseline_permission": norm_baseline_perm,
        "build_evidence_refs": build_evidence_refs if build_evidence_refs is not None else [],
        "fixture_digests": dict(sorted(merged_fixtures.items())),
        "runtime_profile": rt_obj,
        "environment": env_obj,
        "environment_sha256": normalized_sha(env_obj),
        "check_ids": sorted(obl_check_ids),
        "checks": bound_checks,
        "criterion_ids": criterion_ids,
        "deferred_work": oracle.get("deferred_work", []),
        "limits": limits,
    }
    criterion_set = set(criterion_ids)
    bound_formal_obligations = []
    for dec in oracle.get("decisions", []):
        if not isinstance(dec, dict) or dec.get("kind") != "formal_obligation":
            continue
        dec_cids = dec.get("criterion_ids")
        if not isinstance(dec_cids, list) or not dec_cids or not isinstance(dec_cids[0], str) or not dec_cids[0]:
            raise QAError(
                "formal_obligation decision must declare a nonempty criterion_ids list",
                code="invalid_formal_obligation",
            )
        target_cid = dec_cids[0]
        if target_cid not in criterion_set:
            continue
        for key in ("plan_id", "checker_id", "decision_ref"):
            if not isinstance(dec.get(key), str) or not dec[key]:
                raise QAError(
                    f"formal_obligation decision missing valid '{key}'",
                    code="invalid_formal_obligation",
                )
        if not isinstance(dec.get("plan_digest"), str) or not S64.fullmatch(dec["plan_digest"]):
            raise QAError(
                "formal_obligation decision missing valid 64-hex 'plan_digest'",
                code="invalid_formal_obligation",
            )
        if dec.get("representation") not in ("abstract_model", "implementation"):
            raise QAError(
                "formal_obligation decision has invalid 'representation'",
                code="invalid_formal_obligation",
            )
        if type(dec.get("required", False)) is not bool:
            raise QAError(
                "formal_obligation decision 'required' must be a boolean",
                code="invalid_formal_obligation",
            )
        bound_formal_obligations.append({
            "plan_id": dec["plan_id"],
            "criterion_id": target_cid,
            "plan_digest": dec["plan_digest"],
            "checker_id": dec["checker_id"],
            "required": bool(dec.get("required", False)),
            "representation": dec["representation"],
            "decision_ref": dec["decision_ref"],
        })
    if bound_formal_obligations:
        plan_dict["formal_obligations"] = bound_formal_obligations
    _try_contracts_validate("plan-v2", plan_dict)

    plan_bytes = canon(plan_dict)
    plan_limit = min(PLAN_CAP, limits.get("plan_bytes", PLAN_CAP))
    if len(plan_bytes) > plan_limit:
        raise QAError(
            f"bound plan exceeds byte limit ({plan_limit})",
            code="byte_limit_exceeded",
            details={"limit": plan_limit, "actual": len(plan_bytes)},
        )
    plan_sha256 = sha256_bytes(plan_bytes)

    if out_path is not None:
        write_exclusive(out_path, plan_bytes)

    return plan_bytes, plan_dict, plan_sha256
