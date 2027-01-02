"""Private QA retry intent and terminal replay on the native writer boundary."""

from pathlib import Path

from ..common import QAError, S64, canon, loads_strict, normalized_sha, sha256_bytes
from ..planner.attempts import _sync_run_ancestry, planner_writer
from ..planner.record_io import read_planner_record, write_exclusive
from ..runtime_observer import operation_scope, record_runtime_event
from ..workspace import verify_private_native_run
from .retry_impact import (
    _POLICY_SHA, _REPORT, _RUNTIME_CHANGED, _Hold, _local_path, _run_prepared_impact, prepare_retry_impact,
)

_INTENT = "retry-dispatch.json"
_OUTCOME = "retry-completion.json"
_SCHEMA = "sensei.qa.retry-checkpoint/1"


class _IntentWriteError(Exception):
    """Stop the native runner when the original intent cannot be confirmed durable."""


def _hold(reason, *, error=None):
    outcome = {"schema": _REPORT, "status": "incomplete", "reason": reason, "observations": []}
    if isinstance(error, KeyError):
        outcome["error_type"] = "KeyError"
    elif isinstance(error, TypeError):
        outcome["error_type"] = "TypeError"
    return outcome


def _binding(subject_sha, max_checks, knowledge, *, admitted_mode=None):
    binding = {"role": "qa", "subject_sha256": subject_sha, "policy_digest": _POLICY_SHA, "max_checks": max_checks,
               "snapshot_sha256": knowledge.digest if knowledge else None,
               "scope_digest": knowledge.scope_digest if knowledge else None,
               "grant_sha256": knowledge.grant_digest if knowledge else None}
    if admitted_mode is not None:
        binding["admitted_mode"] = admitted_mode
    return binding


def _record_bytes(record):
    return canon({**record, "record_sha256": normalized_sha(record)})


def _read_record(root, name):
    data = read_planner_record(root / name, root=root)
    record = loads_strict(data)
    if not isinstance(record, dict):
        raise QAError("invalid private retry record", code="invalid_retry_checkpoint")
    expected = _record_bytes({k: v for k, v in record.items() if k != "record_sha256"})
    if data != expected or record.get("schema") != _SCHEMA:
        raise QAError("invalid private retry record", code="invalid_retry_checkpoint")
    return record


def _write_record(root, name, record):
    write_exclusive(root / name, _record_bytes(record), root=root)
    _sync_run_ancestry(root, root)
    record_runtime_event(
        "external_write",
        boundary="qasensei_v2.architecture.retry_checkpoint._write_record",
        target_path=root / name,
        details={"kind": record.get("kind", "retry_checkpoint")},
    )


def _intent_write_failure_reason(root, operation_id):
    try:
        try:
            read_planner_record(root / _INTENT, root=root)
        except FileNotFoundError:
            # The missing record must belong to the still-original locked run.
            verify_private_native_run(root, operation_id)
            return "retry_checkpoint_unavailable"
    except (QAError, OSError):
        pass
    return "retry_reconciliation_required"


def _matches_intent_receipt(intent, outcome):
    digest_fields = ("native_receipt_sha256", "native_plan_sha256", "frozen_oracle_sha256")
    return (isinstance(outcome, dict) and outcome.get("schema") == _REPORT
            and all(isinstance(outcome.get(key), str) and S64.fullmatch(outcome[key]) for key in digest_fields)
            and outcome.get("native_plan_sha256") == intent.get("native_plan_sha256")
            and outcome.get("frozen_oracle_sha256") == intent.get("frozen_oracle_sha256")
            and outcome.get("subject_sha256") == intent["binding"]["subject_sha256"]
            and outcome.get("policy_digest") == intent["binding"]["policy_digest"]
            and isinstance(outcome.get("selection"), dict)
            and normalized_sha(outcome["selection"]) == intent.get("selection_sha256"))


def _matches_observation(intent, outcome):
    if not _matches_intent_receipt(intent, outcome):
        return False
    status = outcome.get("status")
    if status == "incomplete":
        # The collector emits no rows when it cannot verify the native receipt.
        # Preserve known missing checks, but leave an unverified intent unsettled.
        observations = outcome.get("observations")
        if (outcome.get("reason") != "missing_required_observation"
                or not isinstance(observations, list) or not observations):
            return False
    return status in ("passed", "failed", "incomplete")


@planner_writer
def _execute(*, out_dir, operation_id, subject, binding, knowledge, prepared):
    # The prepared execution path does not repeat the independent subject pin check.
    if sha256_bytes(canon(subject)) != binding["subject_sha256"]:
        return _hold("missing_or_stale_subject")
    intent = None

    def before_execute(oracle, plan_sha, oracle_sha, requests):
        nonlocal intent
        record = {
            "schema": _SCHEMA, "kind": "dispatch_intent", "binding": binding,
            "selection_sha256": oracle["selection_sha256"], "runtime_vector_sha256": oracle["runtime_vector_sha256"],
            "frozen_oracle_sha256": oracle_sha, "native_plan_sha256": plan_sha, "request_sha256": requests,
        }
        try:
            _write_record(out_dir, _INTENT, record)
        except (QAError, OSError, TypeError, ValueError, KeyError) as exc:
            raise _IntentWriteError from exc
        intent = record

    try:
        outcome = _run_prepared_impact(
            subject, binding["subject_sha256"], max_checks=binding["max_checks"], knowledge=knowledge,
            before_execute=before_execute, prepared=prepared,
        )
    except _IntentWriteError as exc:
        return _hold(_intent_write_failure_reason(out_dir, operation_id), error=exc.__cause__)
    except (QAError, OSError, TypeError, ValueError, KeyError) as exc:
        if intent is None:
            raise
        return _hold("retry_reconciliation_required", error=exc)
    if intent is None:
        return outcome
    if not _matches_observation(intent, outcome):
        held = _hold("retry_reconciliation_required")
        if (_matches_intent_receipt(intent, outcome) and outcome.get("status") == "incomplete"
                and outcome.get("reason") == _RUNTIME_CHANGED):
            held["native_receipt_sha256"] = outcome["native_receipt_sha256"]
        return held
    try:
        _write_record(out_dir, _OUTCOME, {
            "schema": _SCHEMA, "kind": "completed", "intent_sha256": sha256_bytes(_record_bytes(intent)),
            "observation": outcome,
        })
    except (QAError, OSError):
        return _hold("retry_reconciliation_required")
    return outcome


def checkpoint_admitted_mode(root, subject_sha, max_checks):
    """Return 'enabled' only when `root` holds a verified enabled intent bound to this run/subject."""
    try:
        given = Path(root)
        if not given.is_absolute() or given.name in ("", ".", "..") or given.is_symlink():
            return None
        resolved = given.parent.resolve() / given.name
        intent = _read_record(resolved, _INTENT)
        if intent.get("kind") != "dispatch_intent":
            return None
        binding = intent.get("binding")
        if not isinstance(binding, dict):
            return None
        if (
            binding.get("role") != "qa"
            or binding.get("subject_sha256") != subject_sha
            or binding.get("policy_digest") != _POLICY_SHA
            or binding.get("max_checks") != max_checks
            or binding.get("admitted_mode") != "enabled"
        ):
            return None
        operation = "retry-" + normalized_sha(binding)
        verify_private_native_run(resolved, operation)
        if (resolved / _OUTCOME).exists():
            saved = _read_record(resolved, _OUTCOME)
            if (
                saved.get("kind") != "completed"
                or saved.get("intent_sha256") != sha256_bytes(canon(intent))
                or not _matches_observation(intent, saved.get("observation"))
            ):
                return None
    except (QAError, OSError, TypeError, ValueError):
        return None
    return "enabled"


def checkpoint_retry_impact(root, subject, subject_sha, *, max_checks=5, knowledge=None, resume=False,
                            admitted_mode=None):
    """Start a new verification or read its original terminal checkpoint without dispatch."""
    try:
        if sha256_bytes(canon(subject)) != subject_sha:
            return _hold("missing_or_stale_subject")
        if knowledge is not None and (knowledge.status != "verified" or not knowledge.grant_digest):
            return _hold("knowledge_" + knowledge.status if knowledge.status != "verified" else "missing_grant")
        binding = _binding(subject_sha, max_checks, knowledge, admitted_mode=admitted_mode)
        operation = "retry-" + normalized_sha(binding)
        given = Path(root)
        if not given.is_absolute() or given.name in ("", ".", "..") or given.is_symlink():
            return _hold("invalid_private_checkpoint_path")
        root = given.parent.resolve() / given.name
        runtime = subject.get("runtime") or {}
        if not isinstance(runtime, dict):
            return _hold("invalid_private_checkpoint_path")
        for row in runtime.values():
            path = row.get("root") if isinstance(row, dict) else None
            if not _local_path(path) or root.is_relative_to(Path(path).resolve()):
                return _hold("invalid_private_checkpoint_path")
        if not resume:
            if root.exists():
                reason = ("retry_reconciliation_required"
                          if (root / _INTENT).is_file() and not (root / _OUTCOME).is_file()
                          else "retry_checkpoint_already_exists")
                record_runtime_event(
                    "refusal",
                    boundary="qasensei_v2.architecture.retry_checkpoint.checkpoint_retry_impact",
                    operation_id=operation,
                    subject_sha256=subject_sha,
                    details={"reason": reason},
                )
                return _hold(reason)
            with operation_scope(operation, subject_sha256=subject_sha):
                prepared = prepare_retry_impact(subject, subject_sha, max_checks, knowledge)
                return _execute(out_dir=root, operation_id=operation, subject=subject, binding=binding,
                                knowledge=knowledge, prepared=prepared)
        verify_private_native_run(root, operation)
        intent = _read_record(root, _INTENT)
        saved = _read_record(root, _OUTCOME)
        if (intent.get("kind") != "dispatch_intent" or intent.get("binding") != binding
                or saved.get("kind") != "completed" or saved.get("intent_sha256") != sha256_bytes(canon(intent))
                or not _matches_observation(intent, saved.get("observation"))):
            record_runtime_event(
                "refusal",
                boundary="qasensei_v2.architecture.retry_checkpoint.checkpoint_retry_impact",
                operation_id=operation,
                subject_sha256=subject_sha,
                details={"reason": "retry_checkpoint_binding_mismatch"},
            )
            return _hold("retry_checkpoint_binding_mismatch")
        record_runtime_event(
            "checkpoint_readback",
            boundary="qasensei_v2.architecture.retry_checkpoint.checkpoint_retry_impact",
            operation_id=operation,
            subject_sha256=subject_sha,
            details={"status": saved["observation"].get("status")},
        )
        return saved["observation"]
    except _Hold as exc:
        record_runtime_event(
            "refusal",
            boundary="qasensei_v2.architecture.retry_checkpoint.checkpoint_retry_impact",
            subject_sha256=subject_sha,
            details={"reason": str(exc)},
        )
        return _hold(str(exc))
    except FileNotFoundError:
        return _hold("retry_reconciliation_required" if resume else "missing_checkpoint_parent")
    except (QAError, OSError, TypeError, ValueError, KeyError) as exc:
        return _hold("retry_checkpoint_unavailable", error=exc)
