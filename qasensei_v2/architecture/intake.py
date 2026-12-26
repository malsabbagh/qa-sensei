"""Read-only R1 and M1 admission. No imported text becomes an action or expectation."""
from datetime import datetime
from importlib.resources import files
import re

from ..common import QAError, S40, loads_strict, normalized_sha as digest, read_regular, safe_rel, sha256_bytes
from ..contracts import InvalidV2, _validate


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


def _validate_wire(kind, obj):
    schema = files(__package__).joinpath(f"architecture-{kind}-v1.schema.json")
    try:
        spec = loads_strict(schema.read_bytes())
        if kind == "request":
            baseline = files(__package__).joinpath("architecture-baseline-v1.schema.json")
            spec["properties"]["baseline"]["anyOf"][0] = loads_strict(baseline.read_bytes())
        _validate(spec, obj, kind)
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
        require(rule["peer"] in repos if rule["kind"] == "contract" else not rule["peer"],
                "unknown or unexpected peer")
        string(rule["expected"])
        if rule["kind"] in ("contract", "forbidden_dependency", "forbidden_import"):
            string(rule["target"])
        else:
            require(rule["target"] == "", "unexpected rule target")
        if rule["kind"] == "contract":
            require(safe_rel(rule["target"]), "invalid peer target")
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
                boundary = rule["kind"] in ("contract", "no_cycles")
                require((entry["kind"] == "boundary") == boundary, "coverage kind mismatch")
            if entry["status"] == "assessed":
                require(rule and anchors and anchors[0]["repo_id"] == repo
                        and anchors[0]["path"] == entry["scope"], "missing source anchor")
                if rule["kind"] == "contract":
                    require(len(anchors) == 2 and anchors[1]["repo_id"] == rule["peer"]
                            and anchors[1]["path"] == rule["target"], "missing peer anchor")
            coverage[key] = entry
            continue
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
