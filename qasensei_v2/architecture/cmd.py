"""Opt-in CLI. The verify operation never opens a candidate or invokes a runner."""
from pathlib import Path

from ..common import (CAP, QAError, canon, emit, loads_strict, normalized_sha, read_regular,
                      sha256_bytes, write_exclusive)
from ..runtime_observer import record_runtime_event
from .design import freeze, preview
from .execution import run, verify
from .intake import admit_knowledge, inventory, pinned, require
from .retry import freeze_retry, preview_retry, run_retry, verify_retry


def _audit(args):
    result = {}
    for name in ("request", "report", "manager"):
        path = getattr(args, name)
        pin = getattr(args, name + "_sha256")
        require((path is None) == (pin is None), f"{name} requires both path and independent file SHA")
        result["wrapper" if name == "manager" else name] = pinned(path, pin) if path is not None else None
        if name != "manager":
            result[name + "_sha"] = pin
    return result


def dispatch(argv, parser_class):
    parser = parser_class(prog="qa-sensei architecture", allow_abbrev=False)
    commands = parser.add_subparsers(dest="operation", required=True)
    for op in ("inventory", "preview", "snapshot-preview", "freeze", "run", "verify",
               "retry-preview", "retry-freeze", "retry-run", "retry-verify", "retry-impact"):
        sub = commands.add_parser(op, allow_abbrev=False)
        if op in ("snapshot-preview", "preview", "retry-impact"):
            required = op == "snapshot-preview"
            sub.add_argument("--knowledge-snapshot", required=required)
            sub.add_argument("--knowledge-grant", required=required)
            sub.add_argument("--knowledge-roots", required=required)
        if op in ("inventory", "run", "retry-run"):
            for flag in ("request", "report", "manager"):
                sub.add_argument("--" + flag)
                sub.add_argument("--" + flag + "-sha256")
        if op in ("inventory", "preview", "freeze", "retry-preview", "retry-freeze"):
            sub.add_argument("--baseline", required=op != "inventory")
            sub.add_argument("--approved-baseline", required=op != "inventory")
        if op in ("preview", "freeze", "retry-preview", "retry-freeze"):
            sub.add_argument("--mapping", required=True)
        if op in ("inventory", "verify", "retry-verify"):
            sub.add_argument("--snapshot", required=True)
        if op in ("run", "verify", "retry-run", "retry-verify"):
            sub.add_argument("--frozen-sha256", required=True)
        if op in ("run", "freeze", "retry-run", "retry-freeze"):
            sub.add_argument("--out", required=True, type=Path)
        if op in ("freeze", "retry-freeze"):
            sub.add_argument("--approval", required=True)
            sub.add_argument("--approval-sha256", required=True)
        if op in ("run", "retry-run"):
            sub.add_argument("--frozen", required=True)
            sub.add_argument("--subject", required=True)
            sub.add_argument("--subject-sha256", required=True)
        if op == "retry-impact":
            sub.add_argument("--subject", required=True)
            sub.add_argument("--subject-sha256", required=True)
            sub.add_argument("--max-checks", type=int, default=5)
            sub.add_argument("--checkpoint-dir", type=Path)
            sub.add_argument("--resume", action="store_true")
            sub.add_argument("--out", type=Path)
        if op == "retry-run":
            sub.add_argument("--rule-id")
            sub.add_argument("--mode", choices=("retryable_503", "non_retryable_400", "missing_trace"),
                             default="retryable_503")
        if op in ("verify", "retry-verify"):
            sub.add_argument("--index", type=Path, required=True)
            sub.add_argument("--index-sha256", required=True)
            sub.add_argument("--stage", choices=("pre_merge", "landed"), required=True)
    flags = [arg.partition("=")[0] for arg in argv if arg.startswith("--")]
    require(len(flags) == len(set(flags)), "duplicate architecture option")
    args = parser.parse_args(argv)
    if args.operation in ("snapshot-preview", "preview", "retry-impact"):
        paths = (args.knowledge_snapshot, args.knowledge_grant, args.knowledge_roots)
        if any(path is not None for path in paths):
            require(all(path is not None for path in paths), "all knowledge inputs are required")
            admission = admit_knowledge(*paths)
            if args.operation == "snapshot-preview" or admission.status != "verified":
                record_runtime_event(
                    "file_inspection" if args.operation == "snapshot-preview" else "refusal",
                    boundary="qasensei_v2.architecture.cmd.dispatch",
                    details={"operation": args.operation, "status": admission.status},
                )
                emit(admission.summary())
                return 0 if admission.status == "verified" else 2
            if args.operation == "preview" and args.approved_baseline != admission.policy_digest:
                emit({"status": "denied", "reason": "approved_baseline_mismatch"})
                return 2
            args.knowledge = admission
    if args.operation == "retry-impact":
        return _retry_impact(args)
    try:
        emit(_invoke(args))
    except (KeyError, TypeError, ValueError, OSError, RecursionError) as exc:
        raise QAError(f"architecture handoff failed ({type(exc).__name__}): {exc}", code="architecture_refused") from exc
    return 0


def _retry_impact(args):
    from .retry_impact import run_retry_impact

    require(not args.resume or (args.checkpoint_dir is not None and args.out is None),
            "retry resume requires checkpoint-dir and emits to stdout")
    try:
        subject = pinned(args.subject, args.subject_sha256)
    except (QAError, OSError):
        emit({"status": "incomplete", "reason": "missing_or_stale_subject"})
        return 2
    if args.out is not None:
        require(not args.out.exists() and not args.out.is_symlink()
                and args.out.parent.is_dir(), "new observation file and existing output directory required")
        output = args.out.resolve()
        rows = subject.get("runtime", {})
        require(isinstance(rows, dict) and all(
            isinstance(row, dict) and isinstance(row.get("root"), str)
            and not output.is_relative_to(Path(row["root"]).resolve()) for row in rows.values()
        ), "observation output must be outside runtime source")
    options = {"max_checks": args.max_checks, "knowledge": getattr(args, "knowledge", None)}
    if args.checkpoint_dir is None:
        result = run_retry_impact(subject, args.subject_sha256, **options)
    else:
        from .retry_checkpoint import checkpoint_retry_impact
        result = checkpoint_retry_impact(args.checkpoint_dir, subject, args.subject_sha256, resume=args.resume,
                                         **options)
    if args.out is not None:
        write_exclusive(args.out, canon(result))
        record_runtime_event(
            "external_write",
            boundary="qasensei_v2.architecture.cmd._retry_impact",
            subject_sha256=args.subject_sha256,
            target_path=args.out,
            details={"kind": "retry_impact_observation"},
        )
    emit(result)
    return {"passed": 0, "failed": 1, "incomplete": 2}[result["status"]]


def _invoke(args):
    if args.operation == "retry-verify":
        record_runtime_event("file_inspection", boundary="qasensei_v2.architecture.cmd._invoke",
                             details={"operation": "retry-verify"})
        return verify_retry(args.index, args.index_sha256, args.frozen_sha256,
                            loads_strict(read_regular(args.snapshot)), args.stage)
    if args.operation == "retry-run":
        frozen = pinned(args.frozen, args.frozen_sha256)
        subject = pinned(args.subject, args.subject_sha256)
        return run_retry(args.out, frozen, args.frozen_sha256, subject, args.subject_sha256,
                         _audit(args), rule_id=args.rule_id, mode=args.mode)
    if args.operation == "retry-preview":
        record_runtime_event("planning", boundary="qasensei_v2.architecture.cmd._invoke",
                             details={"operation": "retry-preview"})
        base = loads_strict(read_regular(args.baseline))
        mapping = loads_strict(read_regular(args.mapping))
        plan = preview_retry(base, args.approved_baseline, mapping)
        return {"preview": plan, "preview_sha256": normalized_sha(plan)}
    if args.operation == "retry-freeze":
        base = loads_strict(read_regular(args.baseline))
        mapping = loads_strict(read_regular(args.mapping))
        approval = pinned(args.approval, args.approval_sha256)
        raw = canon(freeze_retry(base, args.approved_baseline, mapping, approval))
        require(len(raw) <= CAP, "frozen retry design exceeds handoff limit")
        write_exclusive(args.out, raw)
        record_runtime_event("external_write", boundary="qasensei_v2.architecture.cmd._invoke",
                             target_path=args.out, details={"kind": "retry_freeze"})
        return {"frozen_sha256": sha256_bytes(raw)}
    if args.operation == "verify":
        record_runtime_event("file_inspection", boundary="qasensei_v2.architecture.cmd._invoke",
                             details={"operation": "verify"})
        return verify(args.index, args.index_sha256, args.frozen_sha256,
                      loads_strict(read_regular(args.snapshot)), args.stage)
    if args.operation == "run":
        frozen = pinned(args.frozen, args.frozen_sha256)
        subject = pinned(args.subject, args.subject_sha256)
        return run(args.out, frozen, args.frozen_sha256, subject, args.subject_sha256, _audit(args))
    if args.operation == "inventory":
        record_runtime_event("file_inspection", boundary="qasensei_v2.architecture.cmd._invoke",
                             details={"operation": "inventory"})
        audit = _audit(args)
        request = audit["request"]
        base = (loads_strict(read_regular(args.baseline)) if args.baseline
                else (request or {}).get("baseline"))
        return inventory(base, args.approved_baseline, loads_strict(read_regular(args.snapshot)), **audit)
    base = loads_strict(read_regular(args.baseline))
    mapping = loads_strict(read_regular(args.mapping))
    if args.operation == "preview":
        record_runtime_event("planning", boundary="qasensei_v2.architecture.cmd._invoke",
                             details={"operation": "preview"})
        plan = preview(base, args.approved_baseline, mapping)
        result = {"preview": plan, "preview_sha256": normalized_sha(plan)}
        if hasattr(args, "knowledge"):
            result["knowledge"] = args.knowledge.summary()
        return result
    approval = pinned(args.approval, args.approval_sha256)
    raw = canon(freeze(base, args.approved_baseline, mapping, approval))
    require(len(raw) <= CAP, "frozen design exceeds handoff limit")
    write_exclusive(args.out, raw)
    record_runtime_event("external_write", boundary="qasensei_v2.architecture.cmd._invoke",
                         target_path=args.out, details={"kind": "architecture_freeze"})
    return {"frozen_sha256": sha256_bytes(raw)}
