"""Opt-in CLI. The verify operation never opens a candidate or invokes a runner."""
from pathlib import Path

from ..common import (CAP, QAError, canon, emit, loads_strict, normalized_sha, read_regular,
                      sha256_bytes, write_exclusive)
from .design import freeze, preview
from .execution import run, verify
from .intake import inventory, pinned, require


def _audit(args):
    result = {}
    for name in ("request", "report", "manager"):
        path = getattr(args, name)
        pin = getattr(args, name + "_sha256")
        require((path is None) == (pin is None), f"{name} requires both path and independent file SHA")
        result["wrapper" if name == "manager" else name] = pinned(path, pin) if path else None
        if name != "manager":
            result[name + "_sha"] = pin
    return result


def dispatch(argv, parser_class):
    parser = parser_class(prog="qa-sensei architecture", allow_abbrev=False)
    commands = parser.add_subparsers(dest="operation", required=True)
    for op in ("inventory", "preview", "freeze", "run", "verify"):
        sub = commands.add_parser(op, allow_abbrev=False)
        if op in ("inventory", "run"):
            for flag in ("request", "report", "manager"):
                sub.add_argument("--" + flag)
                sub.add_argument("--" + flag + "-sha256")
        if op in ("inventory", "preview", "freeze"):
            sub.add_argument("--baseline", required=op != "inventory")
            sub.add_argument("--approved-baseline", required=op != "inventory")
        if op in ("preview", "freeze"):
            sub.add_argument("--mapping", required=True)
        if op in ("inventory", "verify"):
            sub.add_argument("--snapshot", required=True)
        if op in ("run", "verify"):
            sub.add_argument("--frozen-sha256", required=True)
        if op in ("run", "freeze"):
            sub.add_argument("--out", required=True, type=Path)
        if op == "freeze":
            sub.add_argument("--approval", required=True)
            sub.add_argument("--approval-sha256", required=True)
        if op == "run":
            sub.add_argument("--frozen", required=True)
            sub.add_argument("--subject", required=True)
            sub.add_argument("--subject-sha256", required=True)
        if op == "verify":
            sub.add_argument("--index", type=Path, required=True)
            sub.add_argument("--index-sha256", required=True)
            sub.add_argument("--stage", choices=("pre_merge", "landed"), required=True)
    flags = [arg.partition("=")[0] for arg in argv if arg.startswith("--")]
    require(len(flags) == len(set(flags)), "duplicate architecture option")
    args = parser.parse_args(argv)
    try:
        emit(_invoke(args))
    except (KeyError, TypeError, ValueError, OSError, RecursionError) as exc:
        raise QAError(f"invalid architecture handoff: {exc}", code="architecture_refused") from exc
    return 0


def _invoke(args):
    if args.operation == "verify":
        return verify(args.index, args.index_sha256, args.frozen_sha256,
                      loads_strict(read_regular(args.snapshot)), args.stage)
    if args.operation == "run":
        frozen = pinned(args.frozen, args.frozen_sha256)
        subject = pinned(args.subject, args.subject_sha256)
        return run(args.out, frozen, args.frozen_sha256, subject, args.subject_sha256, _audit(args))
    if args.operation == "inventory":
        audit = _audit(args)
        request = audit["request"]
        require(request is None or isinstance(request, dict), "invalid request")
        base = (loads_strict(read_regular(args.baseline)) if args.baseline
                else (request or {}).get("baseline"))
        return inventory(base, args.approved_baseline, loads_strict(read_regular(args.snapshot)), **audit)
    base = loads_strict(read_regular(args.baseline))
    mapping = loads_strict(read_regular(args.mapping))
    if args.operation == "preview":
        plan = preview(base, args.approved_baseline, mapping)
        return {"preview": plan, "preview_sha256": normalized_sha(plan)}
    approval = pinned(args.approval, args.approval_sha256)
    raw = canon(freeze(base, args.approved_baseline, mapping, approval))
    require(len(raw) <= CAP, "frozen design exceeds handoff limit")
    write_exclusive(args.out, raw)
    return {"frozen_sha256": sha256_bytes(raw)}
