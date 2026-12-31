"""Read-only R1 and M1 admission. No imported text becomes an action or expectation."""
from datetime import datetime
from importlib.resources import files
import re

from ..common import QAError, S40, canon_no_lf, loads_strict, normalized_sha as digest, read_regular, safe_rel, sha256_bytes
from ..contracts import InvalidV2, _TYPES, _validate
import math


MAX_PROPOSAL_PATHS = 100_000


def require(ok, message):
    if not ok:
        raise QAError(message, code="architecture_refused")


def closed(obj, keys, schema=None):
    require(isinstance(obj, dict) and set(obj) == set(keys.split()), f"expected exactly {keys}")
    if schema:
        require(obj.get("schema") == schema, f"expected {schema}")


def string(value):
    require(isinstance(value, str) and value.strip(), "nonempty string required")
    return value


def pinned(path, sha):
    raw = read_regular(path)
    require(sha256_bytes(raw) == sha, "file digest mismatch")
    value = loads_strict(raw)
    require(isinstance(value, dict), 'pinned handoff must be a JSON object')
    return value


def unique(rows, key):
    require(isinstance(rows, list), "list required")
    result = {}
    for item in rows:
        require(isinstance(item, dict), "object required")
        identity = string(item.get(key))
        require(identity not in result, f"duplicate {key}")
        result[identity] = item
    return result


_SUPPORTED_SCHEMA_KEYWORDS = frozenset({
    "$schema", "$id", "$comment", "$defs", "$ref", "title",
    "type", "const", "enum", "anyOf", "not", "if", "then", "else",
    "minimum", "maximum", "minLength", "maxLength", "pattern",
    "minItems", "maxItems", "prefixItems", "items", "uniqueItems",
    "properties", "required", "additionalProperties", "propertyNames",
})


def _validate_local(schema, value, path, defs):
    """Validate JSON Schema subset including local $defs/$ref, if/then/else, and not."""
    if not isinstance(schema, dict):
        raise InvalidV2(f"{path} schema must be an object")
    unknown_kw = schema.keys() - _SUPPORTED_SCHEMA_KEYWORDS
    if unknown_kw:
        raise InvalidV2(f"{path} contains unsupported schema keyword(s): {sorted(unknown_kw)}")
    if "$ref" in schema:
        ref = schema["$ref"]
        prefix = "#/$defs/"
        if isinstance(ref, str) and ref.startswith(prefix):
            target = ref[len(prefix):]
            if not target or "/" in target or target not in defs:
                raise InvalidV2(f"{path} references unknown or invalid local $def: {ref!r}")
            return _validate_local(defs[target], value, path, defs)
        raise InvalidV2(f"{path} contains unsupported non-local $ref: {ref!r}")
    if "anyOf" in schema:
        last_error = None
        for branch in schema["anyOf"]:
            try:
                _validate_local(branch, value, path, defs)
                return
            except InvalidV2 as exc:
                last_error = exc
        raise InvalidV2(f"{path} did not match any allowed schema ({last_error})")
    if "not" in schema:
        matched = False
        try:
            _validate_local(schema["not"], value, path, defs)
            matched = True
        except InvalidV2:
            matched = False
        if matched:
            raise InvalidV2(f"{path} matched disallowed schema")
    kinds = schema.get("type", [])
    if isinstance(kinds, str):
        kinds = [kinds]
    if kinds and not any(type(value) in _TYPES[kind] for kind in kinds):
        raise InvalidV2(f"{path} has an invalid type")
    if "const" in schema:
        literal = schema["const"]
        if type(value) is not type(literal) or value != literal:
            raise InvalidV2(f"{path} has an invalid constant")
    if "enum" in schema and not any(
        type(value) is type(item) and value == item for item in schema["enum"]
    ):
        raise InvalidV2(f"{path} has an unsupported value")
    if type(value) in (int, float):
        if (
            (isinstance(value, float) and not math.isfinite(value))
            or ("minimum" in schema and value < schema["minimum"])
            or ("maximum" in schema and value > schema["maximum"])
        ):
            raise InvalidV2(f"{path} is out of range")
    if isinstance(value, str):
        if (
            len(value) < schema.get("minLength", 0)
            or ("maxLength" in schema and len(value) > schema["maxLength"])
            or ("pattern" in schema and not re.search(schema["pattern"], value))
        ):
            raise InvalidV2(f"{path} is an invalid string")
    if isinstance(value, list):
        if (
            len(value) < schema.get("minItems", 0)
            or ("maxItems" in schema and len(value) > schema["maxItems"])
        ):
            raise InvalidV2(f"{path} has an invalid length")
        prefix = schema.get("prefixItems", [])
        seen = set() if schema.get("uniqueItems") else None
        for idx, item in enumerate(value):
            child = prefix[idx] if idx < len(prefix) else schema.get("items", {})
            _validate_local(child, item, f"{path}[{idx}]", defs)
            if seen is not None:
                key = canon_no_lf(item)
                if key in seen:
                    raise InvalidV2(f"{path} contains duplicate items")
                seen.add(key)
    if isinstance(value, dict):
        properties = schema.get("properties", {})
        missing = set(schema.get("required", ())) - value.keys()
        if missing:
            raise InvalidV2(f"{path} has missing properties: {sorted(missing)}")
        additional = schema.get("additionalProperties", True)
        extra_keys = value.keys() - properties.keys()
        if additional is False and extra_keys:
            raise InvalidV2(f"{path} has unexpected properties: {sorted(extra_keys)}")
        prop_names = schema.get("propertyNames")
        if prop_names is not None:
            for key in value:
                _validate_local(prop_names, key, f"{path}.<key:{key}>", defs)
        for field, child in properties.items():
            if field in value:
                _validate_local(child, value[field], f"{path}.{field}", defs)
        if isinstance(additional, dict):
            for field in extra_keys:
                _validate_local(additional, value[field], f"{path}.{field}", defs)
    if "if" in schema:
        cond = False
        try:
            _validate_local(schema["if"], value, path, defs)
            cond = True
        except InvalidV2:
            cond = False
        branch_key = "then" if cond else "else"
        if branch_key in schema:
            _validate_local(schema[branch_key], value, path, defs)


def _validate_wire(kind, obj):
    schema = files(__package__).joinpath(f"architecture-{kind}-v1.schema.json")
    try:
        spec = loads_strict(schema.read_bytes())
        if kind == "request":
            baseline = files(__package__).joinpath("architecture-baseline-v1.schema.json")
            spec["properties"]["baseline"]["anyOf"][0] = loads_strict(baseline.read_bytes())
        defs = dict(spec.get("$defs", {}))
        _validate_local(spec, obj, kind, defs)
    except InvalidV2 as exc:
        raise QAError(str(exc), code="invalid_architecture_input") from exc


def utc(value):
    try:
        return datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ")
    except (TypeError, ValueError) as exc:
        raise QAError("invalid UTC timestamp", code="invalid_timestamp") from exc


def snapshot(rows, repositories=None):
    result = unique(rows, "repo_id")
    require(result and list(result) == sorted(result), "ordered nonempty snapshot required")
    for repo, pin in result.items():
        closed(pin, "repo_id commit tree")
        require(re.fullmatch(r"[a-zA-Z0-9_.-]{1,128}", repo), "invalid repo_id")
        require(repositories is None or repo in repositories, "unknown snapshot repository")
        for field in ("commit", "tree"):
            require(S40.fullmatch(string(pin[field])), "invalid snapshot OID")
    return result


def validate_baseline(base):
    _validate_wire("baseline", base)
    string(base["approved_by"])
    repos = unique(base["repositories"], "repo_id")
    modules = set()
    for module in base["modules"]:
        key = module["repo_id"], module["module_id"]
        require(key[0] in repos and key not in modules, "ambiguous module")
        modules.add(key)
    rules = unique(base["rules"], "rule_id")
    require("_inventory" not in rules, "reserved rule ID")
    for rule in rules.values():
        doc = rule["document"]
        require(rule["repo_id"] in repos and doc["repo_id"] in repos and safe_rel(doc["path"]),
                "invalid rule origin")
        if rule["kind"] == "contract":
            require(rule["peer"] in repos, "unknown or unexpected peer")
        elif rule["kind"] == "retry_amplification":
            require(not rule["peer"] or rule["peer"] in repos, "unknown or unexpected peer")
        else:
            require(not rule["peer"], "unknown or unexpected peer")
        string(rule["expected"])
        if rule["kind"] in ("contract", "forbidden_dependency", "forbidden_import", "retry_amplification"):
            string(rule["target"])
        else:
            require(rule["target"] == "", "unexpected rule target")
        if rule["kind"] == "contract":
            require(safe_rel(rule["target"]), "invalid peer target")
        if rule["kind"] == "retry_amplification":
            rp = rule["retry_policy"]
            layers = unique(rp["path"], "layer")
            require(rp["retry_owner"] in layers, "retry_owner must be a layer in retry_policy.path")
            for hop in rp["path"]:
                require(hop["repo_id"] in repos and safe_rel(hop["module"]), "invalid retry_policy hop")
            require(rp["max_total_attempts"] >= 1, "invalid max_total_attempts")
    exception_scopes = set()
    for exc in unique(base["exceptions"], "exception_id").values():
        key = exc["rule_id"], exc["path"]
        require(safe_rel(exc["path"]) and key not in exception_scopes, "ambiguous exception scope")
        exception_scopes.add(key)
        require(rules.get(exc["rule_id"], {}).get("repo_id") == exc["repo_id"], "unknown exception")
        utc(exc["expires_at"])
        string(exc["owner"])
        string(exc["rationale"])
    return rules


def _wrapper(wrapper, request, report, request_sha, report_sha, findings):
    closed(wrapper, "schema proposal proposal_sha256 approval", "sensei.manager.architecture.followup/1.0")
    prop = wrapper["proposal"]
    closed(prop, "project_id run_id role repository_id finding_id rule_id paths objective "
                 "request_sha256 report_sha256 baseline_sha256 vector_sha256")
    require(wrapper["proposal_sha256"] == digest(prop), "stale proposal")
    string(prop["run_id"])
    string(prop["objective"])
    match = findings.get(string(prop["finding_id"]))
    require(match and prop["rule_id"] == match["rule_id"] and prop["role"] == "qa"
            and prop["project_id"] == request["project_id"] and prop["repository_id"] == report["repo_id"]
            and prop["baseline_sha256"] == request["baseline_digest"]
            and prop["vector_sha256"] == digest(request["snapshot"])
            and prop["request_sha256"] == request_sha and prop["report_sha256"] == report_sha,
            "Manager proposal does not match audit")
    paths = prop["paths"]
    require(isinstance(paths, list) and 0 < len(paths) <= MAX_PROPOSAL_PATHS
            and all(safe_rel(p) for p in paths)
            and paths == sorted(set(paths)) and match["scope"] in paths, "invalid proposal paths")
    approval = wrapper["approval"]
    if approval is not None:
        closed(approval, "owner authority_ref proposal_sha256")
        string(approval["owner"])
        string(approval["authority_ref"])
        require(approval["proposal_sha256"] == digest(prop), "stale proposal approval")


def audit_refs(base, vector, request, report=None, wrapper=None, *, request_sha=None, report_sha=None):
    """Validate the advisory pair and group leads by stable rule.

    A request without a baseline still pins the inventory snapshot. It can
    describe inventory gaps but cannot supply rule findings or approval.
    """
    rules = validate_baseline(base) if base is not None else {}
    repos = unique(base["repositories"], "repo_id") if base else None
    pins = snapshot(vector, repos)
    if request is None:
        require(report is None and wrapper is None, "missing Review request")
        return {}
    _validate_wire("request", request)
    repo = request["repo_id"]
    require(request["snapshot"] == vector and repo in pins and request["baseline"] == base
            and request["baseline_digest"] == (digest(base) if base else None)
            and (not base or request["project_id"] == base["project_id"]), "stale Review request")
    when = utc(request["evaluated_at"])
    if report is None:
        require(wrapper is None, "missing Review report")
        return {}
    _validate_wire("report", report)
    content = {k: v for k, v in report.items() if k != "report_digest"}
    require(report["analyzer_version"] == "1.0.0" and report["report_digest"] == digest(content)
            and report["request_digest"] == digest(request)
            and report["baseline_revision"] == (base["revision"] if base else None)
            and all(report[k] == request[k] for k in ("project_id", "repo_id", "snapshot", "baseline_digest",
                                                     "evaluated_at", "mode", "profile")), "stale Review report")
    findings = unique(report["findings"], "finding_id")
    exceptions = unique(base["exceptions"], "exception_id") if base else {}
    refs = {}
    coverage = {}
    for entry in report["coverage"] + report["findings"]:
        rid = entry["rule_id"]
        key = (rid, entry["scope"])
        rule = rules.get(rid)
        require(entry["repo_id"] == repo and ((rule and rule["repo_id"] == repo)
                or (rid == "_inventory" and "finding_id" not in entry)), "foreign rule reference")
        anchors = entry["evidence"]
        for anchor in anchors:
            require(anchor["repo_id"] in pins and safe_rel(anchor["path"])
                    and anchor["line"] <= anchor["end_line"], "bad evidence anchor")
        if "finding_id" not in entry:
            require(key not in coverage, "ambiguous coverage")
            if rule:
                boundary = rule["kind"] in ("contract", "no_cycles", "retry_amplification")
                require((entry["kind"] == "boundary") == boundary, "coverage kind mismatch")
            if entry["status"] == "assessed":
                require(rule and anchors and anchors[0]["repo_id"] == repo
                        and anchors[0]["path"] == entry["scope"], "missing source anchor")
                if rule["kind"] == "contract":
                    require(len(anchors) == 2 and anchors[1]["repo_id"] == rule["peer"]
                            and anchors[1]["path"] == rule["target"], "missing peer anchor")
            coverage[key] = entry
            continue
        if rule["kind"] == "retry_amplification" and "obligation" in entry:
            rp = rule["retry_policy"]
            fid = digest([rid, entry["operation"], entry["dependency"], entry["obligation"]])
            require(fid == entry["finding_id"] and key in coverage
                    and coverage[key]["status"] == "assessed"
                    and coverage[key]["evidence"][0] == anchors[0]
                    and entry.get("basis") == "static_worst_case_bound"
                    and entry.get("limit") == rp["max_total_attempts"]
                    and entry.get("operation") == rp["operation"]
                    and entry.get("dependency") == rp["dependency"]
                    and rule["expected"] == entry["expected"], "unbound retry finding")
        else:
            fid = digest([request["project_id"], repo, rid, entry["scope"],
                          [[a["repo_id"], a["path"], a["line"]] for a in anchors]])
            require(fid == entry["finding_id"] and key in coverage
                    and coverage[key]["status"] == "assessed" and coverage[key]["evidence"] == anchors
                    and rule["expected"] == entry["expected"], "unbound finding")
        exc = exceptions.get(entry["exception_id"])
        if entry["disposition"] == "approved_exception":
            require(exc and exc["rule_id"] == rid and exc["path"] == entry["scope"]
                    and when < utc(exc["expires_at"]), "unapproved or expired exception")
        else:
            require(entry["exception_id"] is None, "unexpected exception")
        refs.setdefault(rid, []).append(fid)
    # Partial coverage stays advisory. A purported complete pair cannot drop a declared rule.
    if report["execution"] == "completed" and base:
        required = {rid for rid, rule in rules.items() if rule["repo_id"] == repo}
        require(required <= {rid for rid, _ in coverage}
                and all(row["status"] == "assessed" for row in coverage.values()),
                "missing required Review coverage")
    if wrapper is not None:
        _wrapper(wrapper, request, report, request_sha, report_sha, findings)
    return {rid: sorted(ids) for rid, ids in refs.items()}


def extract_retry_estimates(report):
    """Extract Review static_worst_case_bound estimates separately from QA runtime observations."""
    if report is None:
        return {}
    _validate_wire("report", report)
    estimates = {}
    for row in report.get("retry_assessments", []):
        require(row["basis"] == "static_worst_case_bound", "unexpected Review retry basis")
        rid = row["rule_id"]
        require(rid not in estimates, f"duplicate retry_assessments entry for {rid}")
        estimates[rid] = {
            "rule_id": rid,
            "basis": "static_worst_case_bound",
            "bound_status": row["bound_status"],
            "proven_bound": row["proven_bound"],
            "limit": row["limit"],
            "active_retry_layers": row["active_retry_layers"],
            "obligations": dict(row["obligations"]),
            "report_digest": report["report_digest"],
            "snapshot": report["snapshot"],
        }
    return estimates


def inventory(base, approved, vector, **audit):
    rules = validate_baseline(base) if base is not None else {}
    if approved is not None:
        require(base is not None and digest(base) == approved, "baseline approval mismatch")
    refs = audit_refs(base, vector, **audit)
    return {
        "schema": "sensei.qa.architecture-inventory/1.0",
        "baseline_revision": base["revision"] if base else None,
        "report_sha256": audit.get("report_sha"),
        "inventory_only": approved is None, "baseline_digest": digest(base) if base else None,
        "snapshot": vector, "rules": [
            {"rule_id": rid, "repo_id": rule["repo_id"], "finding_ids": refs.get(rid, []),
             "obligation_id": obligation(base, rule)} for rid, rule in sorted(rules.items())
        ],
    }


def obligation(base, rule):
    return "ARCH-" + digest([base["project_id"], rule["repo_id"], rule["rule_id"]])[:32]


def admit_knowledge(snapshot_path, grant_path, roots_path):
    """Load only explicitly selected local handoffs and redact refusal diagnostics."""
    from ..core_snapshot import SnapshotAdmission, admit_snapshot

    missing_reason = "missing_grant_input"
    try:
        grant = loads_strict(read_regular(grant_path))
        missing_reason = "missing_roots_input"
        roots = loads_strict(read_regular(roots_path))
        missing_reason = "missing_snapshot_input"
        raw = read_regular(snapshot_path)
    except FileNotFoundError:
        return SnapshotAdmission("incomplete", missing_reason)
    except (OSError, QAError) as exc:
        status = "incomplete" if isinstance(exc, OSError) or exc.code == "io_error" else "invalid"
        return SnapshotAdmission(status, "unreadable_snapshot_input")
    return admit_snapshot(raw, grant=grant, roots=roots)
