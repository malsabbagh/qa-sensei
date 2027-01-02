"""QA-native admission, planning and execution for the client retry pilot."""

from base64 import urlsafe_b64encode
import csv
from io import BytesIO, StringIO
from pathlib import Path
import re
import zipfile

from ..common import CAP, S40, S64, QAError, canon, is_int, loads_strict, normalized_sha, read_regular, sha256_bytes
from ..oracle import verify_source_candidate
from ..profiles.installed_package import PROFILE_ID
from .design import plan_test_impact
from .execution import _subject, collect_redacted_checks
from .intake import closed, require
from .retry import (
    CLIENT_RETRY_JITTER,
    CLIENT_RETRY_MODULES,
    CLIENT_RETRY_OPTIONAL,
    CLIENT_RETRY_POLICY,
    CLIENT_RETRY_REQUIRED,
    client_retry_verdict,
)

_POLICY_SHA = normalized_sha(CLIENT_RETRY_POLICY)
_SUBJECT = "sensei.qa.client-retry-subject/1.0"
_REPORT = "sensei.qa.client-retry-observations/1.0"
_RUNTIME_CHANGED = "runtime_changed_during_execution"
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


def _wheel_member(wheel, info):
    _check(info.file_size <= CAP and info.compress_size <= CAP, "unsupported_wheel_layout")
    with wheel.open(info) as stream:
        data = stream.read(CAP + 1)
    _check(len(data) == info.file_size and len(data) <= CAP, "invalid_pinned_wheel")
    return data


def _validate_wheel_record(members, name):
    expected = {filename: ("sha256=" + urlsafe_b64encode(bytes.fromhex(sha256_bytes(data))).decode().rstrip("="),
                           str(len(data))) for filename, data in members.items() if filename != name}
    expected[name] = ("", "")
    rows = list(csv.reader(StringIO(members[name].decode("utf-8")), strict=True))
    _check(len(rows) == len(expected) and all(len(row) == 3 for row in rows)
           and {row[0]: tuple(row[1:]) for row in rows} == expected, "invalid_wheel_record")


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
            _check(len(names) == len(expected) and set(names) == expected, "unsupported_wheel_layout")
            members = {info.filename: _wheel_member(wheel, info) for info in wheel.infolist()}
            _validate_wheel_record(members, prefix + "RECORD")
            _check(sha256_bytes(members[module + ".py"]) == module_sha, "installed_source_mismatch")
            if probe:
                entry = "[console_scripts]\nqa-retry-impact-probe = qa_retry_impact_probe:main\n"
                _check(members[prefix + "entry_points.txt"] == entry.encode(), "unapproved_probe")
    except (KeyError, OSError, RuntimeError, UnicodeError, csv.Error, zipfile.BadZipFile):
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
        envelope = loads_strict(stderr)
        closed(envelope, "request_id trace jitter")
        args = spec["actions"][0]["args"]
        require(envelope["request_id"] == args[2], "wrong retry observation request")
        trace = _validated_trace(envelope["trace"])
        if spec["id"] == "RetryJitter":
            samples = envelope["jitter"]
            config = loads_strict(args[6])
            require(isinstance(samples, list) and len(samples) == len(config["samples"])
                    and trace == samples[0], "invalid jitter observations")
            samples = [_validated_trace(sample) for sample in samples]
            satisfied = _jitter_verdict(samples, config, int(args[1]))
        else:
            require(envelope["jitter"] is None, "unexpected jitter observations")
            satisfied = client_retry_verdict(spec["id"], trace, int(args[1]))
        reported = receipt["observed"]
        require(reported == {"satisfied": satisfied} and type(reported["satisfied"]) is bool
                and receipt["status"] == ("passed" if satisfied else "failed"), "inconsistent retry observation")
    except (QAError, OSError):
        return row
    observed = {**row, "status": receipt["status"], "attempts": trace["count"],
                "error_preserved": trace["error_preserved"], "success_preserved": trace["success_preserved"],
                "layer_calls": dict(zip(CLIENT_RETRY_MODULES, trace["edges"], strict=True)),
                "observation_sha256": receipt["stderr"]["sha256"]}
    if spec["id"] == "RetryBound":
        observed["retry_owner"] = _owner_verdict(trace)
    if spec["id"] == "RetryJitter":
        observed["client_virtual_delays_ms"] = [sample["delays"][2] for sample in samples]
    return observed


def _validated_trace(trace):
    closed(trace, "count edges delays entropy_bounds error_status error_preserved success_preserved")
    edges, delays, bounds = trace["edges"], trace["delays"], trace["entropy_bounds"]
    require(isinstance(edges, list) and len(edges) == 3
            and all(is_int(count) and 0 <= count <= 128 for count in edges)
            and is_int(trace["count"]) and 1 <= trace["count"] == edges[2]
            and isinstance(delays, list) and len(delays) == 3
            and all(isinstance(row, list) and len(row) <= 128
                    and all(type(delay) in (int, float) and 0 <= delay <= 60000 for delay in row) for row in delays)
            and isinstance(bounds, list) and len(bounds) <= 128
            and all(is_int(bound) and 0 < bound <= 128 for bound in bounds)
            and type(trace["error_preserved"]) is bool and type(trace["success_preserved"]) is bool
            and (trace["error_status"] is None or is_int(trace["error_status"])), "invalid retry observation")
    return trace


def _owner_verdict(trace):
    gateway, service, client = trace["edges"]
    if trace["error_status"] != 503 or not trace["error_preserved"] or not 1 <= gateway <= service <= client:
        return "unverified"
    if gateway > 1 or service > gateway:
        return "failed"
    return "passed" if client > service else "unverified"


def _jitter_verdict(samples, config, limit):
    for sample, draw in zip(samples, config["samples"], strict=True):
        count = sample["count"]
        if count != limit or _owner_verdict(sample) != "passed" or sample["delays"][:2] != [[], []]:
            return False
        if (sample["entropy_bounds"] != [config["entropy_bound"]] * (count - 1)
                or sample["delays"][2] != [config["base_ms"] + draw] * (count - 1)):
            return False
    return True


def _native_plan(oracle, subject, candidates, source_digests):
    oracle_sha = sha256_bytes(canon(oracle))
    probe = subject["probe"]
    limit = oracle["policy"]["max_total_attempts"]
    # Digit runs in a hex digest can be redacted from the native evidence.
    digest_letters = str.maketrans("0123456789", "ghijklmnop")
    checks = []
    for item in oracle["checks"]:
        check_id = item["id"]
        request_digest = normalized_sha([oracle_sha, check_id])[:24]
        request_id = "req-" + request_digest.translate(digest_letters)
        args = [check_id, str(limit), request_id, *source_digests]
        if check_id == "RetryJitter":
            args.append(canon(oracle["jitter"]).decode().strip())
        checks.append({**item, "criterion_ids": [check_id],
                       "actions": [{"action": "assert_json", "op": "argv", "parse_json": True, "args": args}]})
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
    from ..planner.route_boundary import current_route_boundary

    _check(current_route_boundary() is None, "route_boundary_not_test_authority")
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
    # The controlled entropy probe requires its own explicit extra slot.
    if max_checks > len(CLIENT_RETRY_REQUIRED) + len(CLIENT_RETRY_OPTIONAL):
        selection["selected"].append("RetryJitter")
    candidates, source_digests, staged = _runtime_inputs(subject)
    oracle = {
        "schema": "sensei.qa.client-retry-frozen/1.0", "policy": CLIENT_RETRY_POLICY,
        "jitter": CLIENT_RETRY_JITTER if "RetryJitter" in selection["selected"] else None,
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


def preview_retry_impact(subject, subject_sha, *, max_checks=5, knowledge=None, core_activation=None):
    """Non-executing retry-impact preview: resolves selection, mandatory IDs, and coverage with 0 effects."""
    from ..runtime_observer import record_runtime_event

    base = {
        "schema": "sensei.qa.client-retry-preview/1.0",
        "mode": "preview",
        "policy_digest": _POLICY_SHA,
        "subject_sha256": subject_sha,
        "mandatory_test_ids": list(CLIENT_RETRY_REQUIRED),
        "effects_occurred": False,
        "authorization_granted": False,
        "expected_cost": {
            "provider_calls": 0,
            "probe_launches": 0,
            "estimated_cost_usd": "0",
            "route_class": "offline",
        },
        "r6_approval": {
            "independent": True,
            "status": "held_independent_review_required",
            "granted_by_preview": False,
        },
    }
    if core_activation is not None:
        base["core_activation"] = {
            "effective_mode": core_activation.get("effective_mode"),
            "status": core_activation.get("status"),
            "reason_code": core_activation.get("reason_code"),
            "capability_digest": core_activation.get("capability_digest"),
        }
    try:
        selection, _candidates, _source_digests, _staged, oracle, plan = prepare_retry_impact(
            subject, subject_sha, max_checks, knowledge
        )
    except _Hold as exc:
        record_runtime_event(
            "planning",
            boundary="qasensei_v2.architecture.retry_impact.preview_retry_impact",
            subject_sha256=subject_sha,
            details={"status": "hold", "reason": str(exc)},
        )
        return {**base, "status": "hold", "reason": str(exc)}
    except (QAError, ValueError, TypeError, OSError):
        record_runtime_event(
            "planning",
            boundary="qasensei_v2.architecture.retry_impact.preview_retry_impact",
            subject_sha256=subject_sha,
            details={"status": "hold", "reason": "invalid_or_unavailable_pinned_input"},
        )
        return {**base, "status": "hold", "reason": "invalid_or_unavailable_pinned_input"}

    oracle_sha = sha256_bytes(canon(oracle))
    plan_sha = sha256_bytes(canon(plan))
    record_runtime_event(
        "planning",
        boundary="qasensei_v2.architecture.retry_impact.preview_retry_impact",
        operation_id=plan.get("operation_id"),
        subject_sha256=subject_sha,
        details={
            "status": "ready",
            "selected_test_ids": selection["selected"],
            "missing_required_knowledge_edges": selection["missing_required_knowledge_edges"],
        },
    )
    return {
        **base,
        "status": "ready",
        "reason": None,
        "selection": selection,
        "selected_test_ids": list(selection["selected"]),
        "omitted_test_ids": dict(selection["omitted"]),
        "impacted_components": list(selection["impacted_components"]),
        "missing_coverage": {
            "unmapped_dependencies": selection["unmapped_dependencies"],
            "missing_required_knowledge_edges": selection["missing_required_knowledge_edges"],
        },
        "selection_sha256": oracle["selection_sha256"],
        "frozen_oracle_sha256": oracle_sha,
        "native_plan_sha256": plan_sha,
        "knowledge_sha256": oracle["knowledge_sha256"],
        "knowledge_grant_sha256": oracle["knowledge_grant_sha256"],
    }


def run_retry_impact(subject, subject_sha, *, max_checks=5, knowledge=None):
    """Run an explicitly pinned client-owner pilot through the native installed profile."""
    return _run_prepared_impact(subject, subject_sha, max_checks=max_checks, knowledge=knowledge)


def _run_prepared_impact(subject, subject_sha, *, max_checks, knowledge, before_execute=None, prepared=None):
    from ..runtime_observer import operation_scope, record_runtime_event

    result = {"schema": _REPORT, "status": "incomplete", "observations": []}
    try:
        selection, candidates, source_digests, staged, oracle, plan = (
            prepared if prepared is not None else prepare_retry_impact(subject, subject_sha, max_checks, knowledge)
        )
        result["selection"] = selection
        with operation_scope(plan.get("operation_id"), subject_sha256=subject_sha):
            observations, native = collect_redacted_checks(
                plan, oracle, _check_receipt, staged=staged,
                before_execute=(
                    lambda plan_sha, oracle_sha, requests: before_execute(oracle, plan_sha, oracle_sha, requests)
                ) if before_execute is not None else None,
            )
    except _Hold as exc:
        record_runtime_event(
            "refusal",
            boundary="qasensei_v2.architecture.retry_impact._run_prepared_impact",
            subject_sha256=subject_sha,
            details={"reason": str(exc)},
        )
        return {**result, "reason": str(exc)}
    except (QAError, ValueError, TypeError, OSError):
        record_runtime_event(
            "refusal",
            boundary="qasensei_v2.architecture.retry_impact._run_prepared_impact",
            subject_sha256=subject_sha,
            details={"reason": "invalid_or_unavailable_pinned_input"},
        )
        return {**result, "reason": "invalid_or_unavailable_pinned_input"}
    native_evidence = {"policy_digest": _POLICY_SHA, "subject_sha256": subject_sha, **native}
    try:
        unchanged = _runtime_inputs(subject)[:2] == (candidates, source_digests)
    except (_Hold, QAError, ValueError, TypeError, KeyError, OSError):
        unchanged = False
    if not unchanged:
        # Keep the receipt identity for reconciliation, without promoting the collected rows.
        return {**result, **{key: value for key, value in native_evidence.items() if _sha(value)},
                "reason": _RUNTIME_CHANGED}
    required = [row for row in observations if row["required"]]
    owner = next((row.get("retry_owner") for row in observations if row["check_id"] == "RetryBound"), None)
    if owner == "failed" or any(row["status"] == "failed" for row in observations):
        status, reason = "failed", "observed_behavior_mismatch"
    elif len(required) != len(CLIENT_RETRY_REQUIRED) or any(row["status"] != "passed" for row in required):
        status, reason = "incomplete", "missing_required_observation"
    else:
        status, reason = "passed", None
    jitter = next((row["status"] for row in observations if row["check_id"] == "RetryJitter"), None)
    obs_by_id = {row["check_id"]: row for row in observations}
    retry_bound = obs_by_id.get("RetryBound") or {}
    final_error = obs_by_id.get("FinalError") or {}
    success_call = obs_by_id.get("SuccessfulCall") or {}
    observed_ids = [row["check_id"] for row in observations if row.get("status") in ("passed", "failed")]
    missing_ids = [cid for cid in CLIENT_RETRY_REQUIRED if cid not in observed_ids]
    skipped_ids = sorted((selection.get("omitted") or {}).keys())
    record_runtime_event(
        "test_entry",
        boundary="qasensei_v2.architecture.retry_impact._run_prepared_impact",
        operation_id=plan.get("operation_id"),
        subject_sha256=subject_sha,
        details={
            "phase": "retry_impact_summary",
            "status": status,
            "attempts": retry_bound.get("attempts"),
            "final_error_preserved": final_error.get("error_preserved"),
            "first_call_success": success_call.get("success_preserved"),
            "observed_obligations": observed_ids,
            "skipped_obligations": skipped_ids,
            "missing_obligations": missing_ids,
            "plan_sha256": native.get("native_plan_sha256"),
            "oracle_sha256": native.get("frozen_oracle_sha256"),
        },
    )
    return {**result, "status": status, "reason": reason, "observations": observations,
            **native_evidence,
            "candidate_wheel_sha256": subject["runtime"]["service"]["receipt"]["output_sha256"],
            "candidate_receipt_sha256": normalized_sha(subject["runtime"]["service"]["receipt"]),
            "runtime_receipt_sha256": {role: normalized_sha(row["receipt"])
                                       for role, row in subject["runtime"].items()},
            "runtime_owner": owner or "unverified", "runtime_jitter": jitter or "unverified",
            "limitations": [name for name, absent in (
                ("retry_owner_unverified", owner not in ("passed", "failed")),
                ("jitter_unverified", jitter not in ("passed", "failed")),
            ) if absent]}
