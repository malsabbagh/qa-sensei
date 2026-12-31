"""QA-native admission, planning and execution for the client retry pilot."""

from io import BytesIO
from pathlib import Path
import re
import zipfile

from ..common import S40, S64, QAError, canon, is_int, loads_strict, normalized_sha, read_regular, sha256_bytes
from ..oracle import verify_source_candidate
from ..profiles.installed_package import PROFILE_ID
from .design import plan_test_impact
from .execution import _subject, collect_redacted_checks
from .intake import closed, require
from .retry import (
    CLIENT_RETRY_MODULES,
    CLIENT_RETRY_OPTIONAL,
    CLIENT_RETRY_POLICY,
    CLIENT_RETRY_REQUIRED,
    client_retry_verdict,
)

_POLICY_SHA = normalized_sha(CLIENT_RETRY_POLICY)
_SUBJECT = "sensei.qa.client-retry-subject/1.0"
_REPORT = "sensei.qa.client-retry-observations/1.0"
_PROBE = "qa_retry_impact_probe"


class _Hold(Exception):
    pass


def _check(ok, reason):
    if not ok:
        raise _Hold(reason)


def _local_path(path):
    return isinstance(path, str) and Path(path).is_absolute() and "\x00" not in path


def _sha(value, pattern=S64):
    return isinstance(value, str) and pattern.fullmatch(value) is not None


def _pinned_bytes(row, reason):
    try:
        raw = read_regular(row["path"])
    except (QAError, OSError):
        raise _Hold(reason) from None
    _check(sha256_bytes(raw) == row["sha256"], reason)
    return raw


def _validate_subject(subject):
    closed(subject, "schema policy_digest runtime probe lock changed", _SUBJECT)
    require(subject["policy_digest"] == _POLICY_SHA, "client retry policy mismatch")
    runtime = subject["runtime"]
    require(isinstance(runtime, dict) and runtime.keys() <= CLIENT_RETRY_MODULES.keys(), "invalid runtime roles")
    _check(runtime.keys() == CLIENT_RETRY_MODULES.keys(), "missing_runtime_peer")
    repo_ids = set()
    for row in runtime.values():
        closed(row, "repo root commit tree wheel receipt")
        repo = row["repo"]
        require(isinstance(repo, str) and re.fullmatch(r"[a-z0-9][a-z0-9._-]{0,63}", repo)
                and repo not in repo_ids, "invalid runtime repository ID")
        repo_ids.add(repo)
        require(_local_path(row["root"]) and _local_path(row["wheel"])
                and all(_sha(row[k], S40) for k in ("commit", "tree")), "invalid runtime pin")
    for field in ("probe", "lock"):
        pin = subject[field]
        closed(pin, "path sha256")
        require(_local_path(pin["path"]) and _sha(pin["sha256"]), "invalid probe or lock pin")
    vector = sorted(({"repo_id": row["repo"], "commit": row["commit"], "tree": row["tree"]}
                     for row in runtime.values()), key=lambda pin: pin["repo_id"])
    _subject({"repositories": vector}, {
        "schema": "sensei.qa.architecture-subject/1.0", "stage": "pre_merge", "snapshot": vector,
        "repositories": {row["repo"]: row["root"] for row in runtime.values()},
        "builds": {row["repo"]: {"wheel": row["wheel"], "lock": subject["lock"]["path"],
                                "receipt": row["receipt"]} for row in runtime.values()},
    })
    changed = subject["changed"]
    require(isinstance(changed, list) and len(changed) <= len(CLIENT_RETRY_MODULES)
            and all(isinstance(role, str) and role in CLIENT_RETRY_MODULES for role in changed)
            and len(set(changed)) == len(changed), "unknown changed component")


def _validate_wheel(raw, module, module_sha, *, probe=False):
    """The pilot accepts only single-module pure Python fixture wheels."""
    try:
        with zipfile.ZipFile(BytesIO(raw)) as wheel:
            names = wheel.namelist()
            metadata = [name for name in names if re.fullmatch(r"[A-Za-z0-9_.-]+\.dist-info/METADATA", name)]
            _check(len(metadata) == 1, "unsupported_wheel_layout")
            prefix = metadata[0].removesuffix("METADATA")
            expected = {module + ".py", *(prefix + part for part in ("METADATA", "WHEEL", "RECORD"))}
            if probe:
                expected.add(prefix + "entry_points.txt")
            _check(len(names) == len(expected) and set(names) == expected
                   and all(member.file_size <= 1048576 for member in wheel.infolist()), "unsupported_wheel_layout")
            _check(sha256_bytes(wheel.read(module + ".py")) == module_sha, "installed_source_mismatch")
            if probe:
                entry = "[console_scripts]\nqa-retry-impact-probe = qa_retry_impact_probe:main\n"
                _check(wheel.read(prefix + "entry_points.txt") == entry.encode(), "unapproved_probe")
    except (KeyError, OSError, RuntimeError, zipfile.BadZipFile):
        raise _Hold("invalid_pinned_wheel") from None


def _runtime_inputs(subject):
    paths = set()
    source_digests = []
    candidates = {}
    staged = {}
    for role, module in CLIENT_RETRY_MODULES.items():
        row = subject["runtime"][role]
        receipt = row["receipt"]
        try:
            root = Path(row["root"]).resolve(strict=True)
            candidate = verify_source_candidate(str(root), row["commit"], receipt["base_commit"])
            source = verify_source_candidate(str(root), row["commit"])
        except (QAError, OSError):
            raise _Hold("replaced_or_missing_source") from None
        _check(root not in paths and candidate["tree"] == row["tree"]
               and candidate["diff_sha256"] == receipt["diff_sha256"], "runtime_tree_mismatch")
        paths.add(root)
        module_path = module + ".py"
        registered = next((item["sha256"] for item in source["manifest"] if item["path"] == module_path), None)
        _check(registered is not None, "missing_approved_module")
        source_digests.append(registered)
        candidates[role] = candidate
        wheel_raw = _pinned_bytes({"path": row["wheel"], "sha256": receipt["output_sha256"]},
                                  "stale_runtime_wheel")
        _validate_wheel(wheel_raw, module, registered)
        staged[row["wheel"]] = wheel_raw

    probe_raw = _pinned_bytes(subject["probe"], "stale_probe_wheel")
    probe_sha = sha256_bytes(Path(__file__).with_name("retry_probe.py").read_bytes())
    _validate_wheel(probe_raw, _PROBE, probe_sha, probe=True)
    staged[subject["probe"]["path"]] = probe_raw
    staged[subject["lock"]["path"]] = _pinned_bytes(subject["lock"], "stale_install_lock")
    originals = [row["wheel"] for row in subject["runtime"].values()]
    originals.extend([subject["probe"]["path"], subject["lock"]["path"]])
    _check(len({Path(path).name for path in originals}) == len(originals), "duplicate_install_input")
    return candidates, source_digests, staged


def _check_receipt(bundle, spec, receipt):
    row = {"check_id": spec["id"], "required": spec["required"], "status": "incomplete"}
    if (receipt["id"] != spec["id"] or receipt["required"] != spec["required"]
            or receipt["check_spec_sha256"] != normalized_sha(spec)
            or receipt["expected"] != spec["expected"]
            or receipt["exit_code"] != 0 or receipt["timeout"] or receipt["output_capped"]
            or receipt["reported_status"] != "passed"):
        return row
    try:
        stderr = read_regular(bundle / receipt["stderr"]["path"])
        stdout = read_regular(bundle / receipt["stdout"]["path"])
        require(sha256_bytes(stderr) == receipt["stderr"]["sha256"]
                and sha256_bytes(stdout) == receipt["stdout"]["sha256"]
                and loads_strict(stdout) == receipt["observed"], "retry evidence mismatch")
        trace = loads_strict(stderr)
        closed(trace, "request_id count error_status error_preserved success_preserved")
        require(trace["request_id"] == spec["actions"][0]["args"][2] and is_int(trace["count"])
                and 1 <= trace["count"] <= 128 and type(trace["error_preserved"]) is bool
                and type(trace["success_preserved"]) is bool
                and (trace["error_status"] is None or is_int(trace["error_status"])), "invalid retry observation")
        satisfied = client_retry_verdict(spec["id"], trace, CLIENT_RETRY_POLICY["max_total_attempts"])
        require(receipt["observed"] == {"satisfied": satisfied}
                and type(receipt["observed"]["satisfied"]) is bool
                and receipt["status"] == ("passed" if satisfied else "failed"), "inconsistent retry observation")
    except (QAError, OSError):
        return row
    return {**row, "status": receipt["status"], "attempts": trace["count"],
            "error_preserved": trace["error_preserved"], "success_preserved": trace["success_preserved"]}


def _native_plan(oracle, subject, candidates, source_digests):
    oracle_sha = sha256_bytes(canon(oracle))
    probe = subject["probe"]
    limit = oracle["policy"]["max_total_attempts"]
    checks = []
    for item in oracle["checks"]:
        check_id = item["id"]
        request_id = "req-" + normalized_sha([oracle_sha, check_id])[:24]
        checks.append({**item, "criterion_ids": [check_id],
                       "actions": [{"action": "assert_json", "op": "argv", "parse_json": True,
                                    "args": [check_id, str(limit), request_id, *source_digests]}]})
    return {
        "task_id": "client-retry-pilot", "suite": "architecture", "stage": "pre_merge", "scope": "story",
        "obligation_id": "client-retry", "profile_id": PROFILE_ID, "operation_id": "retry-" + oracle_sha,
        "oracle_sha256": oracle_sha, "subject_digest": oracle["subject_sha256"], "candidate": candidates["service"],
        "checks": checks,
        "runtime_profile": {
            "wheel_path": probe["path"], "lock_path": subject["lock"]["path"],
            "extra_wheels": [subject["runtime"][role]["wheel"] for role in CLIENT_RETRY_MODULES],
            "dist_name": "qa-retry-impact-probe", "version": "1.0", "module_name": _PROBE,
            "entry_point": "qa-retry-impact-probe", "expected_wheel_sha256": probe["sha256"],
        },
    }


def prepare_retry_impact(subject, subject_sha, max_checks, knowledge):
    require(sha256_bytes(canon(subject)) == subject_sha, "independent canonical subject pin required")
    _validate_subject(subject)
    components = {(row["repo"], CLIENT_RETRY_MODULES[role] + ".py"):
                  (role, CLIENT_RETRY_MODULES[role] + ".invoke") for role, row in subject["runtime"].items()}
    if knowledge is not None:
        _check(knowledge.status == "verified", "knowledge_" + knowledge.status)
        expected = tuple(sorted((row["repo"], row["commit"], row["tree"]) for row in subject["runtime"].values()))
        _check(knowledge.policy_digest == _POLICY_SHA and knowledge.repositories == expected,
               "knowledge_runtime_binding_mismatch")
    layers = CLIENT_RETRY_POLICY["layer_order"]
    selection = plan_test_impact(
        CLIENT_RETRY_REQUIRED, CLIENT_RETRY_OPTIONAL, components, subject["changed"], max_checks,
        knowledge=knowledge, mandatory_edges=zip(layers[:-1], layers[1:], strict=True),
    )
    _check(selection["reason"] is None, selection["reason"])
    candidates, source_digests, staged = _runtime_inputs(subject)
    oracle = {
        "schema": "sensei.qa.client-retry-frozen/1.0", "policy": CLIENT_RETRY_POLICY,
        "subject_sha256": subject_sha, "source_sha256": source_digests,
        "knowledge_sha256": knowledge.digest if knowledge else None,
        "knowledge_grant_sha256": knowledge.grant_digest if knowledge else None,
        "selection_sha256": normalized_sha(selection),
        "runtime_vector_sha256": normalized_sha([
            (role, subject["runtime"][role]["commit"], subject["runtime"][role]["tree"])
            for role in CLIENT_RETRY_MODULES
        ]),
        "checks": [{"id": check_id, "required": check_id in CLIENT_RETRY_REQUIRED,
                    "expected": {"satisfied": True}, "comparator": "exact_json"}
                   for check_id in selection["selected"]],
    }
    plan = _native_plan(oracle, subject, candidates, source_digests)
    return selection, candidates, source_digests, staged, oracle, plan


def run_retry_impact(subject, subject_sha, *, max_checks=5, knowledge=None):
    """Run an explicitly pinned client-owner pilot through the native installed profile."""
    return _run_prepared_impact(subject, subject_sha, max_checks=max_checks, knowledge=knowledge)


def _run_prepared_impact(subject, subject_sha, *, max_checks, knowledge, before_execute=None, prepared=None):
    result = {"schema": _REPORT, "status": "incomplete", "observations": []}
    try:
        selection, candidates, source_digests, staged, oracle, plan = (
            prepared if prepared is not None else prepare_retry_impact(subject, subject_sha, max_checks, knowledge)
        )
        result["selection"] = selection
        observations, native = collect_redacted_checks(
            plan, oracle, _check_receipt, staged=staged,
            before_execute=(
                lambda plan_sha, oracle_sha, requests: before_execute(oracle, plan_sha, oracle_sha, requests)
            ) if before_execute is not None else None,
        )
        _check(_runtime_inputs(subject)[:2] == (candidates, source_digests), "runtime_changed_during_execution")
    except _Hold as exc:
        return {**result, "reason": str(exc)}
    except (QAError, ValueError, TypeError, OSError):
        return {**result, "reason": "invalid_or_unavailable_pinned_input"}
    required = [row for row in observations if row["required"]]
    if any(row["status"] == "failed" for row in observations):
        status, reason = "failed", "observed_behavior_mismatch"
    elif len(required) != len(CLIENT_RETRY_REQUIRED) or any(row["status"] != "passed" for row in required):
        status, reason = "incomplete", "missing_required_observation"
    else:
        status, reason = "passed", None
    return {**result, "status": status, "reason": reason, "observations": observations,
            "policy_digest": _POLICY_SHA, "subject_sha256": subject_sha, **native,
            "candidate_wheel_sha256": subject["runtime"]["service"]["receipt"]["output_sha256"],
            "candidate_receipt_sha256": normalized_sha(subject["runtime"]["service"]["receipt"]),
            "runtime_receipt_sha256": {role: normalized_sha(row["receipt"])
                                       for role, row in subject["runtime"].items()},
            "limitations": ["retry_owner_unverified", "jitter_unverified"]}
