"""QA-Sensei v2 CLI detection and subcommand dispatcher."""
import argparse
import sys

from .common import (
    CAP,
    MAX_CAPTURES,
    MAX_CAPTURE_BYTES,
    MAX_CAPTURE_TOTAL_BYTES,
    MAX_CHECKS,
    MAX_CRITERIA,
    MAX_INDEXED,
    MAX_OBLIGATIONS,
    MAX_TOP_LEVEL_REFS,
    OBS_CAP,
    OUTCOMES,
    PLAN_CAP,
    QAError,
    VERDICTS,
    canon,
    emit as _emit_unchecked,
    loads_strict,
    read_regular,
    write_all,
)
from . import evidence
from .local_sanitizer import privacy_task
from .outbound_privacy import PrivacyRefusal, authorize_artifact, current_privacy, screen_artifact
from .planner.route_boundary import current_route_boundary
from .runtime_observer import record_runtime_event


_PRIVACY_COMMANDS = frozenset({
    "plan-workflow", "plan-acceptance", "plan-verification", "plan-integration", "plan-formal",
    "plan-prioritize", "explain-failure", "planner-replay", "planner-validate-config",
    "workflow-explain", "report", "export", "verify-export", "gate",
})

_ROUTE_BOUNDARY_COMMANDS = frozenset({
    "plan-workflow", "workflow-explain", "planner-validate-config", "planner-replay",
})


def emit(obj):
    if current_privacy() is None:
        return _emit_unchecked(obj)
    raw = canon(obj)
    screen_artifact("cli-stdout", raw)
    write_all(sys.stdout.fileno(), raw)



class _V2Parser(argparse.ArgumentParser):
    def error(self, message):
        raise QAError(message, code="invalid_arguments")


def _has_format_flag(args):
    return any(a == "--format" or a.startswith("--format=") for a in args)


def _extract_format_values(args):
    values = []
    i = 0
    while i < len(args):
        arg = args[i]
        if arg == "--format":
            if i + 1 < len(args):
                values.append(args[i + 1])
                i += 2
                continue
            values.append("")
        elif arg.startswith("--format="):
            values.append(arg.split("=", 1)[1])
        i += 1
    return values


def is_v2_invocation(argv):
    """Return True if argv targets any QA-Sensei v2 command or --format/--core-routed command."""
    if not argv:
        return False
    from .core_activation import has_core_flags

    if has_core_flags(argv):
        return True
    cmd = argv[0]
    rest = argv[1:]
    if cmd == "capabilities":
        return "--profiles" in rest
    if cmd == "schema":
        return "2" in _extract_format_values(rest)
    if cmd in (
        "architecture",
        "oracle-preview",
        "oracle-freeze",
        "bind",
        "planner-validate-config",
        "planner-replay",
        "workflow-explain",
        "plan-workflow",
        "plan-acceptance",
        "plan-verification",
        "plan-prioritize",
        "plan-integration",
        "compile-oracle",
        "plan-formal",
        "formal-freeze",
        "formal-check",
        "explain-failure",
        "workspace-capabilities",
        "workspace-resolve",
        "workspace-init",
        "workspace-adopt",
        "workspace-rollback",
        "workspace-run",
        "workspace-reconcile",
        "workspace-new-attempt",
        "workspace-inspect",
        "workspace-verify-export",
        "workspace-backup",
    ):
        return True
    if cmd in ("run", "report", "export", "verify-export", "gate", "reconcile"):
        return _has_format_flag(rest)
    return False


def _blocked(message, code="blocked", details=None):
    payload = {
        "version": 2,
        "status": "blocked",
        "verdict": "blocked",
        "error": message,
        "code": code,
    }
    if details:
        payload["details"] = details
    try:
        emit(payload)
    except (PrivacyRefusal, BrokenPipeError):
        pass
    return 2


def _load_optional_json(path, limit=CAP):
    if path is None:
        return None
    return loads_strict(read_regular(path, limit=limit))


def _require_v2_format(rest):
    values = _extract_format_values(rest)
    if not values:
        raise QAError("missing required --format 2", code="unsupported_format")
    if len(values) != 1 or values[0] != "2":
        raise QAError(
            f"unsupported or mixed --format values: {values!r} (only --format 2 is supported)",
            code="unsupported_format",
            details={"formats": values},
        )


def _cmd_capabilities(rest):
    parser = _V2Parser(prog="qa-sensei capabilities")
    parser.add_argument("--json", action="store_true")
    parser.add_argument("--profiles", action="store_true")
    parser.parse_args(rest)

    from .profiles import capabilities_v2

    emit(capabilities_v2())
    return 0


def _cmd_schema(rest):
    _require_v2_format(rest)
    parser = _V2Parser(prog="qa-sensei schema")
    parser.add_argument("name")
    parser.add_argument("--format", required=True)
    args = parser.parse_args(rest)

    from . import contracts as v2_contracts

    try:
        schema_obj = v2_contracts.standalone_v2(args.name)
    except Exception as exc:
        raise QAError(f"v2 schema not available: {args.name} ({exc})", code="unknown_schema") from exc
    emit(schema_obj)
    return 0


def _cmd_oracle(cmd, rest):
    parser = _V2Parser(prog=f"qa-sensei {cmd}")
    parser.add_argument("--format", default="2")
    if cmd == "oracle-preview":
        parser.add_argument("--inventory", required=True)
        parser.add_argument("--draft", required=True)
        parser.add_argument("--policy", default=None)
        parser.add_argument("--catalog", default=None)
        parser.add_argument("--out", default=None)
    elif cmd == "oracle-freeze":
        parser.add_argument("--inventory", required=True)
        parser.add_argument("--draft", required=True)
        parser.add_argument("--approval", required=True)
        parser.add_argument("--policy", required=True)
        parser.add_argument("--catalog", required=True)
        parser.add_argument("--fixtures-dir", default=None)
        parser.add_argument("--out", required=True)
        parser.add_argument("--ack-out", default=None)
    elif cmd == "bind":
        parser.add_argument("--oracle", required=True)
        parser.add_argument("--oracle-sha256", required=True)
        parser.add_argument("--obligation", required=True)
        parser.add_argument("--scope", required=True)
        parser.add_argument("--stage", required=True)
        parser.add_argument("--run-key", required=True)
        parser.add_argument("--subject", required=True)
        parser.add_argument("--profile", required=True)
        parser.add_argument("--candidate", default=None)
        parser.add_argument("--baseline-permission", default=None)
        parser.add_argument("--build-evidence-ref", action="append", default=None)
        parser.add_argument("--runtime-profile", default=None)
        parser.add_argument("--environment", default=None)
        parser.add_argument("--task-id", default="")
        parser.add_argument("--suite", default="")
        parser.add_argument("--phase", default="")
        parser.add_argument("--out", required=True)
    args = parser.parse_args(rest)
    if args.format != "2":
        raise QAError(f"unsupported --format {args.format!r}", code="unsupported_format")

    from . import oracle
    from .common import canon, write_exclusive

    if cmd == "oracle-preview":
        result = oracle.oracle_preview(
            read_regular(args.inventory, limit=CAP),
            read_regular(args.draft, limit=CAP),
            policy=read_regular(args.policy, limit=CAP) if args.policy else None,
            catalog=read_regular(args.catalog, limit=CAP) if args.catalog else None,
        )
        if args.out is not None:
            write_exclusive(args.out, canon(result), mode=0o600)
        emit(result)
        return 0
    if cmd == "oracle-freeze":
        _, ack = oracle.oracle_freeze(
            read_regular(args.inventory, limit=CAP),
            read_regular(args.draft, limit=CAP),
            read_regular(args.approval, limit=CAP),
            read_regular(args.policy, limit=CAP),
            read_regular(args.catalog, limit=CAP),
            fixtures_dir=args.fixtures_dir,
            out_path=args.out,
            ack_out=args.ack_out,
        )
        emit(ack)
        return 0

    _, plan_dict, plan_sha = oracle.bind_plan(
        read_regular(args.oracle, limit=CAP),
        args.oracle_sha256,
        args.obligation,
        args.scope,
        args.stage,
        args.run_key,
        loads_strict(read_regular(args.subject, limit=CAP)),
        args.profile,
        candidate_obj=_load_optional_json(args.candidate),
        baseline_permission=_load_optional_json(args.baseline_permission),
        build_evidence_refs=args.build_evidence_ref,
        runtime_profile=_load_optional_json(args.runtime_profile),
        environment=_load_optional_json(args.environment),
        task_id=args.task_id,
        suite=args.suite,
        phase=args.phase,
        out_path=args.out,
    )
    emit(
        {
            "schema": plan_dict["schema"],
            "status": "passed",
            "verdict": "passed",
            "plan_sha256": plan_sha,
            "plan": args.out,
            "obligation_id": plan_dict["obligation_id"],
            "run_key": plan_dict["run_key"],
            "oracle_sha256": plan_dict["oracle_sha256"],
        }
    )
    return 0


def _merge_handoff_args(args):
    handoff = _load_optional_json(getattr(args, "handoff", None)) or {}
    if not isinstance(handoff, dict):
        raise QAError("handoff must be a JSON object", code="invalid_handoff")
    return handoff


def _cmd_run(rest):
    _require_v2_format(rest)
    parser = _V2Parser(prog="qa-sensei run")
    parser.add_argument("--format", required=True)
    parser.add_argument("--plan", required=True)
    parser.add_argument("--plan-sha256", required=True)
    parser.add_argument("--out", required=True)
    parser.add_argument("--captures-dir", "--captures", dest="captures", default=None)
    args = parser.parse_args(rest)

    receipt, exit_code = evidence.run_v2_plan(
        args.plan,
        args.plan_sha256,
        args.out,
        captures_dir=args.captures,
    )
    emit(
        {
            "version": 2,
            "schema": receipt["schema"],
            "kind": "qa_report",
            "status": receipt["verdict"],
            "verdict": receipt["verdict"],
            "run_key": receipt["run_key"],
            "plan_sha256": receipt["plan_sha256"],
            "cleanup_status": receipt["cleanup_status"],
            "execution_phase": receipt["execution_phase"],
            "counts": receipt["counts"],
            "error": receipt["error"],
            "exit_code": exit_code,
        }
    )
    return exit_code


def _cmd_report(rest):
    _require_v2_format(rest)
    parser = _V2Parser(prog="qa-sensei report")
    parser.add_argument("--format", required=True)
    parser.add_argument("--bundle", required=True)
    parser.add_argument("--captures-dir", "--captures", dest="captures", default=None)
    parser.add_argument("--handoff", default=None)
    parser.add_argument("--build-receipt", default=None)
    parser.add_argument("--policy", default=None)
    parser.add_argument("--subject", default=None)
    parser.add_argument("--stage", default=None)
    parser.add_argument("--operation-id", default=None)
    parser.add_argument("--verification", default=None)
    parser.add_argument("--render-out", "--markdown", dest="markdown", default=None)
    args = parser.parse_args(rest)

    handoff = _merge_handoff_args(args)
    report = evidence.build_report_v2(
        args.bundle,
        captures_dir=args.captures,
        build_receipt=_load_optional_json(args.build_receipt),
        trusted_policy=_load_optional_json(args.policy) or handoff.get("trusted_policy"),
        expected_subject=_load_optional_json(args.subject) or handoff.get("subject"),
        expected_stage=args.stage or handoff.get("stage"),
        expected_operation=args.operation_id or handoff.get("operation_id"),
        verification_obj=_load_optional_json(args.verification),
    )
    raw = canon(report)
    screen_artifact("cli-stdout", raw)
    if args.markdown is not None:
        evidence.render_markdown_v2(report, out_path=args.markdown, bundle_dir=args.bundle)
        authorize_artifact("cli-stdout")
    write_all(sys.stdout.fileno(), raw)
    return 0


def _cmd_export(rest):
    _require_v2_format(rest)
    parser = _V2Parser(prog="qa-sensei export")
    parser.add_argument("--format", required=True)
    parser.add_argument("--bundle", required=True)
    parser.add_argument("--out", required=True)
    parser.add_argument("--report-out", default=None)
    parser.add_argument("--handoff", default=None)
    parser.add_argument("--task-id", default=None)
    parser.add_argument("--suite", default=None)
    parser.add_argument("--captures-dir", "--captures", dest="captures", default=None)
    parser.add_argument("--build-receipt", default=None)
    parser.add_argument("--policy", default=None)
    parser.add_argument("--subject", default=None)
    parser.add_argument("--stage", default=None)
    parser.add_argument("--operation-id", default=None)
    parser.add_argument("--dependencies", default=None)
    args = parser.parse_args(rest)

    handoff = _merge_handoff_args(args)
    _, export_obj, _, _ = evidence.export_v2(
        args.bundle,
        args.out,
        report_out=args.report_out,
        task_id=args.task_id if args.task_id is not None else handoff.get("task_id"),
        suite=args.suite if args.suite is not None else handoff.get("suite"),
        captures_dir=args.captures,
        build_receipt=_load_optional_json(args.build_receipt),
        trusted_policy=_load_optional_json(args.policy) or handoff.get("trusted_policy"),
        expected_subject=_load_optional_json(args.subject) or handoff.get("subject"),
        expected_stage=args.stage or handoff.get("stage"),
        expected_operation=args.operation_id or handoff.get("operation_id"),
        extra_dependencies=_load_optional_json(args.dependencies),
    )
    emit(export_obj)
    return 0


def _cmd_verify_export(rest):
    _require_v2_format(rest)
    parser = _V2Parser(prog="qa-sensei verify-export")
    parser.add_argument("--format", required=True)
    parser.add_argument("--export", required=True)
    parser.add_argument("--export-sha256", required=True)
    parser.add_argument("--bundle", required=True)
    parser.add_argument("--report", default=None)
    parser.add_argument("--handoff", default=None)
    parser.add_argument("--captures-dir", "--captures", dest="captures", default=None)
    parser.add_argument("--verification", default=None)
    parser.add_argument("--verification-out", default=None)
    parser.add_argument("--build-receipt", default=None)
    parser.add_argument("--policy", default=None)
    parser.add_argument("--subject", default=None)
    parser.add_argument("--task-id", default=None)
    parser.add_argument("--suite", default=None)
    parser.add_argument("--operation-id", default=None)
    parser.add_argument("--scope", default=None)
    parser.add_argument("--stage", default=None)
    parser.add_argument("--obligation-id", default=None)
    parser.add_argument("--plan-sha256", default=None)
    parser.add_argument("--oracle-sha256", default=None)
    parser.add_argument("--subject-digest", default=None)
    parser.add_argument("--expected-artifact-sha256", default=None)
    args = parser.parse_args(rest)

    handoff = _merge_handoff_args(args)
    expected_pins = {
        "task_id": args.task_id if args.task_id is not None else handoff.get("task_id"),
        "suite": args.suite if args.suite is not None else handoff.get("suite"),
        "operation_id": args.operation_id or handoff.get("operation_id"),
        "scope": args.scope or handoff.get("scope"),
        "stage": args.stage or handoff.get("stage"),
        "obligation_id": args.obligation_id or handoff.get("obligation_id"),
        "plan_sha256": args.plan_sha256 or handoff.get("plan_sha256"),
        "oracle_sha256": args.oracle_sha256 or handoff.get("oracle_sha256"),
        "subject_digest": args.subject_digest or handoff.get("subject_digest"),
        "expected_artifact_sha256": (
            args.expected_artifact_sha256 or handoff.get("expected_artifact_sha256")
        ),
    }
    build_receipt = _load_optional_json(args.build_receipt)
    trusted_policy = _load_optional_json(args.policy) or handoff.get("trusted_policy")
    expected_subject = _load_optional_json(args.subject) or handoff.get("subject")

    raw_export, _, report_obj = evidence.verify_export_v2(
        args.export,
        args.export_sha256,
        args.bundle,
        report_path=args.report,
        expected_pins=expected_pins,
        captures_dir=args.captures,
        verification_path=args.verification,
        build_receipt=build_receipt,
        trusted_policy=trusted_policy,
        expected_subject=expected_subject,
    )
    screen_artifact("verified-export-stdout", raw_export)
    if args.verification_out is not None:
        from . import provenance

        provenance.create_linked_verification(
            export_bytes=raw_export,
            report_obj=report_obj,
            build_receipt=build_receipt,
            trusted_policy=trusted_policy,
            expected_subject=expected_subject,
            expected_stage=expected_pins.get("stage"),
            expected_operation=expected_pins.get("operation_id"),
            out_path=args.verification_out,
        )
    authorize_artifact("verified-export-stdout")
    write_all(sys.stdout.fileno(), raw_export)
    return 0


def _cmd_gate(rest):
    _require_v2_format(rest)
    parser = _V2Parser(prog="qa-sensei gate")
    parser.add_argument("--format", required=True)
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--report", default=None)
    source.add_argument("--export", default=None)
    source.add_argument("--bundle", default=None)
    parser.add_argument("--handoff", default=None)
    parser.add_argument("--require-lineage", action="store_true", default=False)
    parser.add_argument("--allow-unverified-lineage", action="store_true", default=False)
    parser.add_argument("--captures-dir", "--captures", dest="captures", default=None)
    parser.add_argument("--build-receipt", default=None)
    parser.add_argument("--policy", default=None)
    parser.add_argument("--subject", default=None)
    parser.add_argument("--stage", default=None)
    parser.add_argument("--operation-id", default=None)
    parser.add_argument("--oracle", default=None)
    parser.add_argument("--formal-result", action="append", default=None)
    args = parser.parse_args(rest)

    if args.require_lineage and args.allow_unverified_lineage:
        return _blocked(
            "conflicting flags: --require-lineage and --allow-unverified-lineage",
            code="conflicting_lineage_flags",
        )

    handoff = _merge_handoff_args(args)
    if args.report is not None:
        obj = loads_strict(read_regular(args.report, limit=CAP))
    elif args.export is not None:
        obj = loads_strict(read_regular(args.export, limit=CAP))
    else:
        obj = evidence.build_report_v2(
            args.bundle,
            captures_dir=args.captures,
            build_receipt=_load_optional_json(args.build_receipt),
            trusted_policy=_load_optional_json(args.policy) or handoff.get("trusted_policy"),
            expected_subject=_load_optional_json(args.subject) or handoff.get("subject"),
            expected_stage=args.stage or handoff.get("stage"),
            expected_operation=args.operation_id or handoff.get("operation_id"),
        )

    require_lineage = not args.allow_unverified_lineage
    oracle_bytes = read_regular(args.oracle, limit=CAP) if args.oracle else None
    formal_results = (
        [loads_strict(read_regular(p, limit=CAP)) for p in args.formal_result]
        if args.formal_result
        else None
    )
    decision = evidence.gate_v2(
        obj,
        require_lineage=require_lineage,
        allow_unverified_lineage=args.allow_unverified_lineage,
        formal_results=formal_results,
        oracle_bytes=oracle_bytes,
    )
    emit(decision)
    return decision["exit_code"]


def _cmd_reconcile(rest):
    _require_v2_format(rest)
    parser = _V2Parser(prog="qa-sensei reconcile")
    parser.add_argument("--format", required=True)
    parser.add_argument("--profile", required=True, choices=("installed-package/1", "container-service/1"))
    parser.add_argument("--journal", required=True)
    args = parser.parse_args(rest)

    try:
        if args.profile == "installed-package/1":
            from .profiles.installed_package import reconcile_installed_package

            result = reconcile_installed_package(args.journal)
        else:
            from .profiles.container_service import ContainerLifecycleController, DockerEngine

            ctrl = ContainerLifecycleController(DockerEngine())
            result = ctrl.reconcile(args.journal)
    except OSError as exc:
        raise QAError(f"journal unreadable: {exc}", code="journal_unreadable") from exc

    cleanup_status = result.get("cleanup_status", "unresolved")
    payload = {
        "schema": "sensei.qa.reconcile/2.0",
        "profile": args.profile,
        "journal_path": args.journal,
        "cleanup_status": cleanup_status,
        "result": result,
    }
    emit(payload)
    return 0 if cleanup_status == "clean" else 2


def _add_planner_route_args(parser):
    from .planner.budgets import DEFAULTS

    for key in DEFAULTS:
        parser.add_argument("--" + key.replace("_", "-"), type=int, default=None)
    parser.add_argument("--config", default=None, help="Optional native QA planner JSON")
    parser.add_argument("--sensei-config", default=None, help="Optional explicit .sensei.yml path")
    parser.add_argument("--provider", default=None, help="Explicit provider for this invocation")
    parser.add_argument("--model", default=None, help="Explicit model for this invocation")
    parser.add_argument("--reasoning", default=None, help="Explicit supported reasoning effort for this invocation")
    parser.add_argument("--provider-options", default=None, help="JSON options keyed by the canonical provider")


def _planner_route_inputs(args):
    from .planner import load_planner_config
    from .planner.budgets import DEFAULTS
    from .planner.repository_routing import load_repository_routing

    native = load_planner_config(args.config) if args.config else None
    shared = load_repository_routing(args.sensei_config)
    invocation = {
        key: value for key, value in {
            "provider": args.provider, "model": args.model, "reasoning": args.reasoning,
            **{key: getattr(args, key) for key in DEFAULTS},
        }.items() if value is not None
    }
    if args.provider_options is not None:
        invocation["provider_options"] = loads_strict(args.provider_options.encode("utf-8"))
    return native, {"shared_config": shared, "invocation": invocation}


def _cmd_planner_validate_config(rest):
    parser = _V2Parser(prog="qa-sensei planner-validate-config")
    _add_planner_route_args(parser)
    parser.add_argument("--stage", default=None)
    parser.add_argument("--allow-missing-credentials", action="store_true", default=False)
    args = parser.parse_args(rest)

    from .planner import resolve_stage_route

    config, route_kwargs = _planner_route_inputs(args)
    if args.stage is not None:
        resolved = resolve_stage_route(
            config,
            args.stage,
            require_credentials=not args.allow_missing_credentials,
            **route_kwargs,
        )
        visible = {k: v for k, v in resolved.items() if not k.startswith("_")}
        emit({"schema": "sensei.qa.planner-config/1.0", "valid": True, "resolved_route": visible})
    else:
        if config is None:
            raise QAError("pass --stage to validate an effective route without native --config", code="invalid_arguments")
        emit({"schema": "sensei.qa.planner-config/1.0", "valid": True, "config": config})
    return 0


def _cmd_planner_replay(rest):
    parser = _V2Parser(prog="qa-sensei planner-replay")
    parser.add_argument("--artifact", required=True)
    parser.add_argument("--stage", default=None)
    parser.add_argument("--base-dir", default=None, help="Base workflow directory for verifying stage-manifest.json outputs")
    args = parser.parse_args(rest)

    from pathlib import Path
    from .planner import STAGE_MANIFEST_SCHEMA, replay_stage_artifact, verify_stage_manifest

    raw_doc = loads_strict(read_regular(args.artifact, limit=CAP))
    if isinstance(raw_doc, dict) and raw_doc.get("schema") == STAGE_MANIFEST_SCHEMA:
        art_path = Path(args.artifact).resolve()
        if args.base_dir:
            base_dir = Path(args.base_dir)
        elif len(art_path.parents) >= 3 and art_path.parent.parent.name == "stages":
            base_dir = art_path.parents[2]
        else:
            raise QAError(
                "stage manifest is not under stages/<id>/; pass --base-dir explicitly",
                code="invalid_arguments",
            )
        mf_obj, stage_art = verify_stage_manifest(
            raw_doc,
            base_dir=base_dir,
            expected_stage_id=args.stage,
            verify_output_bytes=True,
        )
        emit({
            "schema": STAGE_MANIFEST_SCHEMA,
            "verified": True,
            "stage_manifest": mf_obj,
            "artifact_digest": stage_art["artifact_digest"] if stage_art else None,
        })
        return 0
    emit(replay_stage_artifact(args.artifact, expected_stage=args.stage))
    return 0


def _cmd_plan_acceptance(rest):
    parser = _V2Parser(prog="qa-sensei plan-acceptance")
    _add_planner_route_args(parser)
    parser.add_argument("--story", required=True)
    parser.add_argument("--subject", required=True)
    parser.add_argument("--request-id", default="req-acceptance-1")
    parser.add_argument("--operation-id", default="op-acceptance-1")
    parser.add_argument("--attempt-id", default="att-acceptance-1")
    parser.add_argument("--prior", default=None)
    parser.add_argument("--out", default=None)
    args = parser.parse_args(rest)

    from .common import canon, write_exclusive
    from .planner import resolve_stage_route
    from .planner.acceptance import run_acceptance_stage

    config, route_kwargs = _planner_route_inputs(args)
    route = resolve_stage_route(config, "acceptance", **route_kwargs)
    story = loads_strict(read_regular(args.story, limit=CAP))
    subject = loads_strict(read_regular(args.subject, limit=CAP))
    prior = loads_strict(read_regular(args.prior, limit=CAP)) if args.prior else None
    result = run_acceptance_stage(
        request_id=args.request_id,
        operation_id=args.operation_id,
        attempt_id=args.attempt_id,
        subject=subject,
        story_input=story,
        route=route,
        prior_acceptance_output=prior,
        mode="live",
    )
    if args.out:
        raw = canon(result)
        screen_artifact("cli-file", raw)
        write_exclusive(args.out, raw)
    emit(result)
    return 0 if result["status"] == "completed" else 2


def _cmd_plan_verification(rest):
    parser = _V2Parser(prog="qa-sensei plan-verification")
    _add_planner_route_args(parser)
    parser.add_argument("--acceptance", required=True)
    parser.add_argument("--subject", required=True)
    parser.add_argument("--profiles", required=True, help="Comma-separated qualified profile IDs")
    parser.add_argument("--methods", default=None, help="JSON file containing requested passive QA P-Stack methods")
    parser.add_argument("--policy-constraint", action="append", default=[])
    parser.add_argument("--require-boundary-obligations", action="store_true", default=False)
    parser.add_argument("--request-id", default="req-verification-1")
    parser.add_argument("--operation-id", default="op-verification-1")
    parser.add_argument("--attempt-id", default="att-verification-1")
    parser.add_argument("--out", default=None)
    args = parser.parse_args(rest)

    from .common import canon, write_exclusive
    from .planner import resolve_stage_route
    from .planner.verification import run_verification_stage

    config, route_kwargs = _planner_route_inputs(args)
    route = resolve_stage_route(config, "verification", **route_kwargs)
    acceptance_out = loads_strict(read_regular(args.acceptance, limit=CAP))
    subject = loads_strict(read_regular(args.subject, limit=CAP))
    profiles = [p.strip() for p in args.profiles.split(",") if p.strip()]
    methods = loads_strict(read_regular(args.methods, limit=CAP)) if args.methods else None
    result = run_verification_stage(
        request_id=args.request_id,
        operation_id=args.operation_id,
        attempt_id=args.attempt_id,
        subject=subject,
        acceptance_output=acceptance_out,
        qualified_profiles=profiles,
        requested_methods=methods,
        policy_constraints=list(args.policy_constraint or []),
        require_boundary_obligations=bool(args.require_boundary_obligations),
        route=route,
        mode="live",
    )
    if args.out:
        raw = canon(result)
        screen_artifact("cli-file", raw)
        write_exclusive(args.out, raw)
    emit(result)
    return 0 if result["status"] == "completed" else 2


def _cmd_plan_prioritize(rest):
    parser = _V2Parser(prog="qa-sensei plan-prioritize")
    parser.add_argument("--verification", required=True)
    parser.add_argument("--budget-seconds", type=int, default=None)
    parser.add_argument("--profiles", default=None)
    parser.add_argument("--risk-signals", default=None)
    parser.add_argument("--mandatory-skip", action="append", default=[])
    parser.add_argument("--out", default=None)
    args = parser.parse_args(rest)

    from .common import canon, write_exclusive
    from .planner.risk_selection import prioritize_verification_checks

    ver_doc = loads_strict(read_regular(args.verification, limit=CAP))
    ver_plan = ver_doc.get("payload") if ver_doc.get("schema") == "sensei.qa.stage-output/1.0" else ver_doc
    profiles = (
        {p.strip() for p in args.profiles.split(",") if p.strip()}
        if args.profiles is not None
        else None
    )
    signals = loads_strict(read_regular(args.risk_signals, limit=CAP)) if args.risk_signals else None
    result = prioritize_verification_checks(
        ver_plan,
        budget_seconds=args.budget_seconds,
        available_profiles=profiles,
        risk_signals=signals,
        mandatory_skip_requests=list(args.mandatory_skip or []),
    )
    if args.out:
        raw = canon(result)
        screen_artifact("cli-file", raw)
        write_exclusive(args.out, raw)
    emit(result)
    return 0 if result["status"] == "selected" else 2


def _cmd_plan_integration(rest):
    parser = _V2Parser(prog="qa-sensei plan-integration")
    _add_planner_route_args(parser)
    parser.add_argument("--verification", required=True)
    parser.add_argument("--subject", required=True)
    parser.add_argument("--contracts", default=None)
    parser.add_argument("--environments", default="", help="Comma-separated qualified environment/profile IDs")
    parser.add_argument("--require-landed", action="store_true", default=False)
    parser.add_argument("--request-id", default="req-integration-1")
    parser.add_argument("--operation-id", default="op-integration-1")
    parser.add_argument("--attempt-id", default="att-integration-1")
    parser.add_argument("--out", default=None)
    args = parser.parse_args(rest)

    from .common import canon, write_exclusive
    from .planner import resolve_stage_route
    from .planner.integration import run_integration_stage

    ver_out = loads_strict(read_regular(args.verification, limit=CAP))
    subject = loads_strict(read_regular(args.subject, limit=CAP))
    contracts = loads_strict(read_regular(args.contracts, limit=CAP)) if args.contracts else None
    envs = [e.strip() for e in args.environments.split(",") if e.strip()]
    obligations = (ver_out.get("payload") or {}).get("boundary_obligations") or []
    route = {}
    if obligations:
        config, route_kwargs = _planner_route_inputs(args)
        route = resolve_stage_route(config, "integration", **route_kwargs)
    result = run_integration_stage(
        request_id=args.request_id,
        operation_id=args.operation_id,
        attempt_id=args.attempt_id,
        subject=subject,
        verification_output=ver_out,
        interface_contracts=contracts,
        qualified_environments=envs,
        route=route,
        require_landed_scenario=bool(args.require_landed),
        mode="live",
    )
    if args.out:
        raw = canon(result)
        screen_artifact("cli-file", raw)
        write_exclusive(args.out, raw)
    emit(result)
    return 0 if result["status"] in ("completed", "not_applicable") else 2


def _cmd_compile_oracle(rest):
    parser = _V2Parser(prog="qa-sensei compile-oracle")
    parser.add_argument("--subject", required=True)
    parser.add_argument("--acceptance", required=True)
    parser.add_argument("--verification", required=True)
    parser.add_argument("--integration", default=None)
    parser.add_argument("--formal-plan", action="append", default=None)
    parser.add_argument("--risk-selection", default=None)
    parser.add_argument("--require-landed", action="store_true",
                        help="Require both pre-merge and landed integration scenarios")
    parser.add_argument("--check-overrides", default=None)
    parser.add_argument("--workflow-manifest", default=None)
    parser.add_argument("--catalog", required=True)
    parser.add_argument("--owner", default="qa-lead")
    parser.add_argument("--scope", default="story")
    parser.add_argument("--stage", default="pre_merge")
    parser.add_argument("--out-dir", required=True)
    args = parser.parse_args(rest)

    from pathlib import Path
    from .common import canon, ensure_dir_0700, write_exclusive
    from .planner.compiler import compile_plans_to_native

    subject = loads_strict(read_regular(args.subject, limit=CAP))
    acc = loads_strict(read_regular(args.acceptance, limit=CAP))
    ver = loads_strict(read_regular(args.verification, limit=CAP))
    integ = loads_strict(read_regular(args.integration, limit=CAP)) if args.integration else None
    formal_plans = (
        [loads_strict(read_regular(p, limit=CAP)) for p in args.formal_plan]
        if args.formal_plan
        else None
    )
    risk_selection = loads_strict(read_regular(args.risk_selection, limit=CAP)) if args.risk_selection else None
    check_overrides = loads_strict(read_regular(args.check_overrides, limit=CAP)) if args.check_overrides else None
    workflow_manifest = loads_strict(read_regular(args.workflow_manifest, limit=CAP)) if args.workflow_manifest else None
    catalog = loads_strict(read_regular(args.catalog, limit=CAP))
    compiled = compile_plans_to_native(
        subject=subject,
        acceptance_output=acc,
        verification_output=ver,
        integration_output=integ,
        require_landed_scenario=args.require_landed,
        formal_plans=formal_plans,
        risk_selection=risk_selection,
        check_overrides=check_overrides,
        workflow_manifest=workflow_manifest,
        catalog=catalog,
        owner=args.owner,
        scope=args.scope,
        stage=args.stage,
    )
    ensure_dir_0700(args.out_dir)
    out = Path(args.out_dir)
    artifacts = [
        (out / "inventory.json", canon(compiled["inventory"])),
        (out / "draft.json", canon(compiled["draft"])),
        (out / "compile-manifest.json", canon(compiled["compile_manifest"])),
    ]
    written: list[Path] = []
    try:
        for target, payload in artifacts:
            write_exclusive(str(target), payload)
            written.append(target)
    except Exception:
        for target in written:
            try:
                target.unlink()
            except OSError:
                pass
        raise
    emit(compiled["compile_manifest"])
    return 0


def _cmd_plan_formal(rest):
    parser = _V2Parser(prog="qa-sensei plan-formal")
    _add_planner_route_args(parser)
    parser.add_argument("--verification", required=True)
    parser.add_argument("--subject", required=True)
    parser.add_argument("--criterion-id", action="append", default=[])
    parser.add_argument("--property-specs", default=None)
    parser.add_argument("--required", action="store_true", default=False)
    parser.add_argument("--not-requested", action="store_true", default=False)
    parser.add_argument("--request-id", default="req-formal-1")
    parser.add_argument("--operation-id", default="op-formal-1")
    parser.add_argument("--attempt-id", default="att-formal-1")
    parser.add_argument("--out", default=None)
    args = parser.parse_args(rest)

    from .common import canon, write_exclusive
    from .planner import resolve_stage_route
    from .planner.formal import run_formal_stage

    route = {}
    if not args.not_requested and args.criterion_id:
        config, route_kwargs = _planner_route_inputs(args)
        route = resolve_stage_route(config, "formal", **route_kwargs)
    ver_out = loads_strict(read_regular(args.verification, limit=CAP))
    subject = loads_strict(read_regular(args.subject, limit=CAP))
    specs = loads_strict(read_regular(args.property_specs, limit=CAP)) if args.property_specs else {}
    res = run_formal_stage(
        request_id=args.request_id,
        operation_id=args.operation_id,
        attempt_id=args.attempt_id,
        subject=subject,
        verification_output=ver_out,
        formalizable_criterion_ids=list(args.criterion_id or []),
        property_specs=specs,
        route=route,
        requested=not args.not_requested,
        required=bool(args.required),
        mode="live",
    )
    if args.out:
        raw = canon(res)
        screen_artifact("cli-file", raw)
        write_exclusive(args.out, raw)
    emit(res)
    return 0 if res["status"] in ("completed", "not_applicable") else 2


def _cmd_formal_freeze(rest):
    parser = _V2Parser(prog="qa-sensei formal-freeze")
    parser.add_argument("--plan", required=True)
    parser.add_argument("--reviewer", required=True)
    parser.add_argument("--out", default=None)
    args = parser.parse_args(rest)

    from .common import canon, write_exclusive
    from .planner.formal import freeze_formal_plan

    doc = loads_strict(read_regular(args.plan, limit=CAP))
    draft = doc.get("payload") if isinstance(doc, dict) and doc.get("schema") == "sensei.qa.stage-output/1.0" else doc
    frozen = freeze_formal_plan(draft, reviewer=args.reviewer)
    if args.out:
        write_exclusive(args.out, canon(frozen))
    emit(frozen)
    return 0


def _cmd_formal_check(rest):
    parser = _V2Parser(prog="qa-sensei formal-check")
    parser.add_argument("--plan", required=True)
    parser.add_argument("--max-states", type=int, default=10000)
    parser.add_argument("--timeout-seconds", type=float, default=5.0)
    parser.add_argument("--subject-digest", default=None)
    parser.add_argument("--oracle-sha256", default=None)
    parser.add_argument("--out", default=None)
    args = parser.parse_args(rest)

    from .common import canon, write_exclusive
    from .planner.formal import verify_formal_plan

    plan = loads_strict(read_regular(args.plan, limit=CAP))
    res = verify_formal_plan(
        plan,
        max_states=args.max_states,
        timeout_seconds=args.timeout_seconds,
        subject_digest=args.subject_digest,
        oracle_sha256=args.oracle_sha256,
    )
    if args.out:
        write_exclusive(args.out, canon(res))
    emit(res)
    return 2 if res["gate_hold"] else 0


def _cmd_explain_failure(rest):
    parser = _V2Parser(prog="qa-sensei explain-failure")
    _add_planner_route_args(parser)
    parser.add_argument("--export", required=True)
    parser.add_argument("--subject", required=True)
    parser.add_argument("--request-id", default="req-failure-1")
    parser.add_argument("--operation-id", default="op-failure-1")
    parser.add_argument("--attempt-id", default="att-failure-1")
    parser.add_argument("--out", default=None)
    args = parser.parse_args(rest)

    from .common import canon, write_exclusive
    from .planner import resolve_stage_route
    from .planner.failure_analyst import run_failure_analyst

    config, route_kwargs = _planner_route_inputs(args)
    route = resolve_stage_route(config, "failure-analysis", **route_kwargs)
    export_obj = loads_strict(read_regular(args.export, limit=CAP))
    subject = loads_strict(read_regular(args.subject, limit=CAP))
    result = run_failure_analyst(
        request_id=args.request_id,
        operation_id=args.operation_id,
        attempt_id=args.attempt_id,
        subject=subject,
        export_obj=export_obj,
        route=route,
        mode="live",
    )
    if args.out and "artifact_digest" in result:
        from .planner import verify_stage_output

        # Preserve advisory-only diagnostics on stdout when no artifact exists.
        verify_stage_output(result, expected_stage="failure-analysis")
        raw = canon(result)
        screen_artifact("cli-file", raw)
        write_exclusive(args.out, raw)
    emit(result)
    return 0


def _cmd_workflow_explain(rest):
    parser = _V2Parser(prog="qa-sensei workflow-explain")
    parser.add_argument("--workflow", default=None, help="Optional trusted sensei.qa.workflow-overlay/1.0 JSON file")
    _add_planner_route_args(parser)
    parser.add_argument("--profiles", default="", help="Optional comma-separated qualified profile IDs")
    args = parser.parse_args(rest)

    from .planner.workflow import explain_workflow_recipe, load_workflow_overlay

    overlay = overlay_dir = overlay_sha = None
    if args.workflow:
        overlay, overlay_dir, overlay_sha = load_workflow_overlay(args.workflow)
    planner_cfg, route_kwargs = _planner_route_inputs(args)
    profiles = [p.strip() for p in args.profiles.split(",") if p.strip()]
    plan = explain_workflow_recipe(
        overlay=overlay,
        overlay_dir=overlay_dir,
        overlay_sha256=overlay_sha,
        planner_config=planner_cfg,
        **route_kwargs,
        qualified_profiles=profiles,
    )
    emit(plan)
    return 0


def _cmd_workflow_explain_from_plan_args(rest, activation):
    """Non-executing preview for `plan-workflow --core-mode preview`: 0 model calls, 0 writes."""
    parser = _V2Parser(prog="qa-sensei plan-workflow")
    _add_planner_route_args(parser)
    parser.add_argument("--story", default=None)
    parser.add_argument("--subject", default=None)
    parser.add_argument("--profiles", default="")
    parser.add_argument("--workflow", default=None)
    parser.add_argument("--contracts", default=None)
    parser.add_argument("--environments", default="")
    parser.add_argument("--methods", default=None)
    parser.add_argument("--policy-constraint", action="append", default=[])
    parser.add_argument("--require-boundary-obligations", action="store_true", default=False)
    parser.add_argument("--require-landed", action="store_true", default=False)
    parser.add_argument("--prior-manifest", default=None)
    parser.add_argument("--stage-dir", default=None)
    parser.add_argument("--resume", action="store_true", default=False)
    parser.add_argument("--sensei-dir", default=None)
    parser.add_argument("--workspace-run-namespace", default=None)
    parser.add_argument("--request-id", default="req-workflow-1")
    parser.add_argument("--operation-id", default="op-workflow-1")
    parser.add_argument("--out-dir", required=True)
    args = parser.parse_args(rest)

    from pathlib import Path
    from .planner.protected_host import current_protected_task
    from .planner.workflow import explain_workflow_recipe, load_workflow_overlay

    protected = current_protected_task()
    if protected is not None:
        protected.verify_out_dir(args.out_dir)
    else:
        out_candidate = Path(args.out_dir)
        if not str(args.out_dir).strip() or "\x00" in str(args.out_dir) or out_candidate.is_symlink():
            raise QAError("invalid workflow output directory", code="invalid_arguments")

    overlay = overlay_dir = overlay_sha = None
    if args.workflow:
        overlay, overlay_dir, overlay_sha = load_workflow_overlay(args.workflow)
    planner_cfg, route_kwargs = _planner_route_inputs(args)
    profiles = [p.strip() for p in args.profiles.split(",") if p.strip()]
    plan = explain_workflow_recipe(
        overlay=overlay,
        overlay_dir=overlay_dir,
        overlay_sha256=overlay_sha,
        planner_config=planner_cfg,
        **route_kwargs,
        qualified_profiles=profiles,
    )
    emit({
        **plan,
        "mode": "preview",
        "effects_occurred": False,
        "authorization_granted": False,
        "out_dir_verified": True,
        "out_dir_written": False,
        "core_activation": {
            "effective_mode": activation["effective_mode"],
            "status": activation["status"],
            "reason_code": activation["reason_code"],
            "capability_digest": activation.get("capability_digest"),
        },
    })
    return 0


def _cmd_plan_workflow(rest):
    parser = _V2Parser(prog="qa-sensei plan-workflow")
    _add_planner_route_args(parser)
    parser.add_argument("--story", required=True)
    parser.add_argument("--subject", required=True)
    parser.add_argument("--profiles", required=True, help="Comma-separated qualified profile IDs")
    parser.add_argument("--workflow", default=None, help="Optional trusted sensei.qa.workflow-overlay/1.0 JSON file")
    parser.add_argument("--contracts", default=None)
    parser.add_argument("--environments", default="", help="Comma-separated qualified environment/profile IDs")
    parser.add_argument("--methods", default=None)
    parser.add_argument("--policy-constraint", action="append", default=[])
    parser.add_argument("--require-boundary-obligations", action="store_true", default=False)
    parser.add_argument("--require-landed", action="store_true", default=False)
    parser.add_argument("--prior-manifest", default=None, help="Prior workflow-manifest.json for selective reuse/replay")
    parser.add_argument("--stage-dir", default=None, help="Directory containing independent stages/<id>/stage-manifest.json checkpoints")
    parser.add_argument("--resume", action="store_true", default=False, help="Recover committed stages in the original run; hold unresolved dispatches without retrying")
    parser.add_argument("--sensei-dir", default=None, help="Optional Sensei workspace root for binding stage manifests into checkpoints")
    parser.add_argument("--workspace-run-namespace", default=None, help="Optional workspace run namespace for binding stage manifests into checkpoints")
    parser.add_argument("--request-id", default="req-workflow-1")
    parser.add_argument("--operation-id", default="op-workflow-1")
    parser.add_argument("--out-dir", required=True)
    args = parser.parse_args(rest)

    from .planner.workflow import (
        load_prior_workflow_artifacts,
        load_workflow_overlay,
        run_planning_workflow,
    )
    from .planner.protected_host import current_protected_task

    protected = current_protected_task()
    if protected is not None:
        protected.verify_out_dir(args.out_dir)

    config, route_kwargs = _planner_route_inputs(args)
    story = loads_strict(read_regular(args.story, limit=CAP))
    subject = loads_strict(read_regular(args.subject, limit=CAP))
    profiles = [p.strip() for p in args.profiles.split(",") if p.strip()]
    envs = [e.strip() for e in args.environments.split(",") if e.strip()] or profiles
    contracts = loads_strict(read_regular(args.contracts, limit=CAP)) if args.contracts else None
    methods = loads_strict(read_regular(args.methods, limit=CAP)) if args.methods else None

    overlay = overlay_dir = overlay_sha = None
    if args.workflow:
        overlay, overlay_dir, overlay_sha = load_workflow_overlay(args.workflow)
    prior_manifest = prior_artifacts = None
    if args.prior_manifest:
        prior_manifest, prior_artifacts = load_prior_workflow_artifacts(args.prior_manifest)

    res = run_planning_workflow(
        request_id=args.request_id,
        operation_id=args.operation_id,
        subject=subject,
        story_input=story,
        qualified_profiles=profiles,
        planner_config=config,
        **route_kwargs,
        overlay=overlay,
        overlay_dir=overlay_dir,
        overlay_sha256=overlay_sha,
        interface_contracts=contracts,
        qualified_environments=envs,
        requested_methods=methods,
        policy_constraints=list(args.policy_constraint or []),
        require_boundary_obligations=bool(args.require_boundary_obligations),
        require_landed_scenario=bool(args.require_landed),
        prior_manifest=prior_manifest,
        prior_artifacts=prior_artifacts,
        out_dir=args.out_dir,
        stage_dir=args.stage_dir,
        resume=bool(args.resume),
        workspace_root=args.sensei_dir,
        workspace_run_namespace=args.workspace_run_namespace,
        mode="live",
    )
    emit(res["manifest"])
    return 0 if res["manifest"]["status"] in ("completed", "not_applicable") else 2


def _add_workspace_root_args(parser):
    parser.add_argument("--sensei-dir", action="append", default=None)
    parser.add_argument("--workspace-config", default=None)


def _resolve_required_sensei_root(args):
    from . import workspace

    res = workspace.resolve_sensei_root(
        explicit_roots=args.sensei_dir,
        config_path=args.workspace_config,
    )
    if not res["configured"] or not res["root"]:
        raise QAError(
            "Workspace root not configured; pass --sensei-dir, SENSEI_DIR, or --workspace-config.",
            code="workspace_root_unset",
        )
    return res["root"]


def _cmd_workspace(cmd, rest):
    from . import workspace

    parser = _V2Parser(prog=f"qa-sensei {cmd}")
    if cmd == "workspace-capabilities":
        parser.parse_args(rest)
        emit(workspace.qa_capability_matrix())
        return 0

    if cmd == "workspace-resolve":
        _add_workspace_root_args(parser)
        args = parser.parse_args(rest)
        res = workspace.resolve_sensei_root(
            explicit_roots=args.sensei_dir,
            config_path=args.workspace_config,
        )
        emit({"schema": "sensei.qa.workspace-resolve/1.0", **res})
        return 0

    if cmd == "workspace-init":
        _add_workspace_root_args(parser)
        parser.add_argument("--repository-id", required=True)
        parser.add_argument("--run-id", required=True)
        parser.add_argument("--workspace-id", default=None)
        parser.add_argument("--story-id", default=None)
        parser.add_argument("--initiative-id", default=None)
        parser.add_argument("--ticket-ref", action="append", default=[])
        parser.add_argument("--correlation-id", default=None)
        parser.add_argument("--oracle", default=None)
        parser.add_argument("--oracle-sha256", default=None)
        parser.add_argument("--plan", default=None)
        parser.add_argument("--plan-sha256", default=None)
        parser.add_argument("--candidate", default=None)
        parser.add_argument("--build-receipt", default=None)
        parser.add_argument("--subject", default=None)
        parser.add_argument("--expected-artifact-sha256", default=None)
        parser.add_argument("--storage-backend", default=None)
        parser.add_argument("--revision", type=int, default=1)
        parser.add_argument("--namespace", default=None)
        parser.add_argument("--authorization-ref", default=None)
        args = parser.parse_args(rest)
        root = _resolve_required_sensei_root(args)
        result = workspace.init_workspace_run(
            root,
            repository_id=args.repository_id,
            native_run_id=args.run_id,
            workspace_id=args.workspace_id,
            story_id=args.story_id,
            initiative_id=args.initiative_id,
            ticket_refs=args.ticket_ref,
            correlation_id=args.correlation_id,
            oracle_path=args.oracle,
            oracle_sha256=args.oracle_sha256,
            plan_path=args.plan,
            plan_sha256=args.plan_sha256,
            candidate_path=args.candidate,
            build_receipt_path=args.build_receipt,
            subject_path=args.subject,
            expected_artifact_sha256=args.expected_artifact_sha256,
            storage_backend=_load_optional_json(args.storage_backend),
            admitted_revision=args.revision,
            explicit_namespace=args.namespace,
            authorization_ref=args.authorization_ref,
        )
        emit(result)
        return 0

    if cmd == "workspace-adopt":
        _add_workspace_root_args(parser)
        parser.add_argument("--bundle", required=True)
        parser.add_argument("--repository-id", required=True)
        parser.add_argument("--run-id", required=True)
        parser.add_argument("--workspace-id", default=None)
        parser.add_argument("--export", default=None)
        parser.add_argument("--report", default=None)
        parser.add_argument("--oracle", default=None)
        parser.add_argument("--oracle-sha256", default=None)
        parser.add_argument("--candidate", default=None)
        parser.add_argument("--story-id", default=None)
        parser.add_argument("--initiative-id", default=None)
        parser.add_argument("--ticket-ref", action="append", default=[])
        parser.add_argument("--correlation-id", default=None)
        args = parser.parse_args(rest)
        root = _resolve_required_sensei_root(args)
        result = workspace.adopt_native_bundle(
            root,
            bundle_dir=args.bundle,
            repository_id=args.repository_id,
            native_run_id=args.run_id,
            workspace_id=args.workspace_id,
            export_path=args.export,
            report_path=args.report,
            oracle_path=args.oracle,
            oracle_sha256=args.oracle_sha256,
            candidate_path=args.candidate,
            story_id=args.story_id,
            initiative_id=args.initiative_id,
            ticket_refs=args.ticket_ref,
            correlation_id=args.correlation_id,
        )
        emit(result)
        return 0

    if cmd == "workspace-rollback":
        _add_workspace_root_args(parser)
        parser.add_argument("--run-namespace", required=True)
        args = parser.parse_args(rest)
        root = _resolve_required_sensei_root(args)
        emit(workspace.rollback_workspace_run(root, args.run_namespace))
        return 0

    if cmd == "workspace-run":
        _add_workspace_root_args(parser)
        parser.add_argument("--run-namespace", required=True)
        parser.add_argument("--plan", default=None)
        parser.add_argument("--plan-sha256", default=None)
        parser.add_argument("--oracle-sha256", default=None)
        parser.add_argument("--subject", default=None)
        parser.add_argument("--candidate", default=None)
        parser.add_argument("--expected-artifact-sha256", default=None)
        parser.add_argument("--captures-dir", "--captures", dest="captures", default=None)
        parser.add_argument("--build-receipt", default=None)
        parser.add_argument("--policy", default=None)
        parser.add_argument("--task-id", default=None)
        parser.add_argument("--suite", default=None)
        parser.add_argument("--no-export", action="store_true", default=False)
        parser.add_argument("--no-gate", action="store_true", default=False)
        parser.add_argument("--allow-unverified-lineage", action="store_true", default=False)
        parser.add_argument("--formal-result", action="append", default=None)
        args = parser.parse_args(rest)
        root = _resolve_required_sensei_root(args)
        formal_results = (
            [loads_strict(read_regular(p, limit=CAP)) for p in args.formal_result]
            if args.formal_result
            else None
        )
        result = workspace.run_workspace_attempt(
            root,
            args.run_namespace,
            plan_path=args.plan,
            plan_sha256=args.plan_sha256,
            oracle_sha256=args.oracle_sha256,
            subject_obj=_load_optional_json(args.subject),
            candidate_obj=_load_optional_json(args.candidate),
            expected_artifact_sha256=args.expected_artifact_sha256,
            captures_dir=args.captures,
            build_receipt=_load_optional_json(args.build_receipt),
            trusted_policy=_load_optional_json(args.policy),
            task_id=args.task_id,
            suite=args.suite,
            do_export=not args.no_export,
            do_gate=not args.no_gate,
            require_lineage=not args.allow_unverified_lineage,
            allow_unverified_lineage=args.allow_unverified_lineage,
            formal_results=formal_results,
        )
        emit(result)
        return 0

    if cmd == "workspace-reconcile":
        _add_workspace_root_args(parser)
        parser.add_argument("--run-namespace", required=True)
        parser.add_argument("--journal", default=None)
        args = parser.parse_args(rest)
        root = _resolve_required_sensei_root(args)
        result = workspace.reconcile_workspace_run(root, args.run_namespace, journal_path=args.journal)
        emit(result)
        return 0

    if cmd == "workspace-new-attempt":
        _add_workspace_root_args(parser)
        parser.add_argument("--run-namespace", required=True)
        parser.add_argument("--authorization-ref", required=True)
        parser.add_argument("--oracle", default=None)
        parser.add_argument("--oracle-sha256", default=None)
        parser.add_argument("--plan", default=None)
        parser.add_argument("--plan-sha256", default=None)
        parser.add_argument("--subject", default=None)
        parser.add_argument("--candidate", default=None)
        parser.add_argument("--build-receipt", default=None)
        parser.add_argument("--expected-artifact-sha256", default=None)
        args = parser.parse_args(rest)
        root = _resolve_required_sensei_root(args)
        result = workspace.authorize_new_attempt(
            root,
            args.run_namespace,
            authorization_ref=args.authorization_ref,
            oracle_path=args.oracle,
            oracle_sha256=args.oracle_sha256,
            plan_path=args.plan,
            plan_sha256=args.plan_sha256,
            subject_path=args.subject,
            candidate_path=args.candidate,
            build_receipt_path=args.build_receipt,
            expected_artifact_sha256=args.expected_artifact_sha256,
        )
        emit(result)
        return 0

    if cmd == "workspace-inspect":
        _add_workspace_root_args(parser)
        parser.add_argument("--run-namespace", required=True)
        parser.add_argument("--rebuild-status", action="store_true", default=False)
        args = parser.parse_args(rest)
        root = _resolve_required_sensei_root(args)
        emit(workspace.inspect_workspace_run(root, args.run_namespace, rebuild_status=args.rebuild_status))
        return 0

    if cmd == "workspace-verify-export":
        _add_workspace_root_args(parser)
        parser.add_argument("--run-namespace", default=None)
        parser.add_argument("--export", default=None)
        parser.add_argument("--bundle", default=None)
        parser.add_argument("--report", default=None)
        parser.add_argument("--export-sha256", default=None)
        parser.add_argument("--plan-sha256", default=None)
        parser.add_argument("--oracle-sha256", default=None)
        parser.add_argument("--subject-digest", default=None)
        parser.add_argument("--expected-artifact-sha256", default=None)
        parser.add_argument("--subject", default=None)
        parser.add_argument("--build-receipt", default=None)
        parser.add_argument("--policy", default=None)
        parser.add_argument("--candidate", default=None)
        parser.add_argument("--task-id", default=None)
        parser.add_argument("--suite", default=None)
        parser.add_argument("--stage", default=None)
        parser.add_argument("--scope", default=None)
        parser.add_argument("--obligation-id", default=None)
        parser.add_argument("--operation-id", default=None)
        args = parser.parse_args(rest)
        root = None
        if args.sensei_dir or args.workspace_config:
            root = _resolve_required_sensei_root(args)
        else:
            res = workspace.resolve_sensei_root()
            if res["configured"]:
                root = res["root"]
        result = workspace.verify_workspace_export(
            export_path=args.export,
            bundle_dir=args.bundle,
            report_path=args.report,
            sensei_root=root,
            run_namespace=args.run_namespace,
            expected_export_sha256=args.export_sha256,
            expected_plan_sha256=args.plan_sha256,
            expected_oracle_sha256=args.oracle_sha256,
            expected_subject_digest=args.subject_digest,
            expected_artifact_sha256=args.expected_artifact_sha256,
            expected_subject=_load_optional_json(args.subject),
            build_receipt=_load_optional_json(args.build_receipt),
            trusted_policy=_load_optional_json(args.policy),
            candidate_obj=_load_optional_json(args.candidate),
            task_id=args.task_id,
            suite=args.suite,
            stage=args.stage,
            scope=args.scope,
            obligation_id=args.obligation_id,
            operation_id=args.operation_id,
        )
        emit(result)
        return 0

    if cmd == "workspace-backup":
        _add_workspace_root_args(parser)
        parser.add_argument("--run-namespace", required=True)
        parser.add_argument("--out", required=True)
        args = parser.parse_args(rest)
        root = _resolve_required_sensei_root(args)
        emit(workspace.backup_workspace_run(root, args.run_namespace, args.out))
        return 0

    return _blocked(f"unsupported workspace command: {cmd}", code="unsupported_command")


def dispatch_v2(argv):
    """Dispatch a QA-Sensei v2 CLI invocation and return its exit code."""
    with privacy_task():
        return _dispatch_v2(argv)


def _dispatch_v2(argv):
    try:
        if not argv:
            raise QAError("missing command", code="invalid_arguments")
        from .core_activation import (
            extract_core_flags,
            format_qa_explanation_human,
            has_core_flags,
            is_standalone_noop,
            resolve_qa_activation,
        )

        core_inv = None
        if has_core_flags(argv):
            core_inv, argv = extract_core_flags(argv)
            if core_inv.core_explain:
                doc = resolve_qa_activation(core_inv)
                record_runtime_event(
                    "planning",
                    boundary="qasensei_v2.cli._dispatch_v2",
                    details={"command": "core-explain", "effective_mode": doc.get("effective_mode"),
                             "status": doc.get("status")},
                )
                if core_inv.as_json:
                    emit(doc)
                else:
                    human = format_qa_explanation_human(doc).encode("utf-8")
                    if current_privacy() is not None:
                        screen_artifact("cli-stdout", human, text=True)
                    write_all(sys.stdout.fileno(), human)
                return int(doc["exit_code"])
            if not argv:
                raise QAError("missing command", code="invalid_arguments")
        cmd = argv[0]
        rest = argv[1:]
        if current_privacy() is not None and cmd not in _PRIVACY_COMMANDS:
            raise PrivacyRefusal("QA command has no verified shared-output boundary")
        # Offline architecture commands are intentionally excluded from _ROUTE_BOUNDARY_COMMANDS
        # so route resolution can never be treated as test or R6 probe authority.
        if current_route_boundary() is not None and cmd not in _ROUTE_BOUNDARY_COMMANDS:
            raise QAError(
                f"QA command '{cmd}' is not a supported routed planning workflow",
                code="route_boundary_hold",
            )
        if cmd in ("planner-validate-config",):
            record_runtime_event("planning", boundary="qasensei_v2.cli._dispatch_v2", details={"command": cmd})
        elif cmd in ("planner-replay", "report", "verify-export"):
            record_runtime_event("file_inspection", boundary="qasensei_v2.cli._dispatch_v2", details={"command": cmd})
        if cmd == "architecture":
            from .architecture.cmd import dispatch
            return dispatch(rest, _V2Parser, core_invocation=core_inv)
        if core_inv is not None and not is_standalone_noop(core_inv):
            activation = resolve_qa_activation(core_inv)
            if activation["status"] != "ready":
                emit(activation)
                return int(activation["exit_code"])
            if activation["effective_mode"] == "preview":
                if cmd == "plan-workflow":
                    return _cmd_workflow_explain_from_plan_args(rest, activation)
                emit(activation)
                return 0
        if cmd == "capabilities":
            return _cmd_capabilities(rest)
        if cmd == "schema":
            return _cmd_schema(rest)
        if cmd in ("oracle-preview", "oracle-freeze", "bind"):
            return _cmd_oracle(cmd, rest)
        if cmd == "planner-validate-config":
            return _cmd_planner_validate_config(rest)
        if cmd == "planner-replay":
            return _cmd_planner_replay(rest)
        if cmd == "workflow-explain":
            return _cmd_workflow_explain(rest)
        if cmd == "plan-workflow":
            return _cmd_plan_workflow(rest)
        if cmd == "plan-acceptance":
            return _cmd_plan_acceptance(rest)
        if cmd == "plan-verification":
            return _cmd_plan_verification(rest)
        if cmd == "plan-prioritize":
            return _cmd_plan_prioritize(rest)
        if cmd == "plan-integration":
            return _cmd_plan_integration(rest)
        if cmd == "compile-oracle":
            return _cmd_compile_oracle(rest)
        if cmd == "plan-formal":
            return _cmd_plan_formal(rest)
        if cmd == "formal-freeze":
            return _cmd_formal_freeze(rest)
        if cmd == "formal-check":
            return _cmd_formal_check(rest)
        if cmd == "explain-failure":
            return _cmd_explain_failure(rest)
        if cmd == "run":
            return _cmd_run(rest)
        if cmd == "report":
            return _cmd_report(rest)
        if cmd == "export":
            return _cmd_export(rest)
        if cmd == "verify-export":
            return _cmd_verify_export(rest)
        if cmd == "gate":
            return _cmd_gate(rest)
        if cmd == "reconcile":
            return _cmd_reconcile(rest)
        if cmd.startswith("workspace-"):
            return _cmd_workspace(cmd, rest)
        return _blocked(f"unsupported v2 command: {cmd}", code="unsupported_command")
    except QAError as exc:
        if current_privacy() is not None and not isinstance(exc, PrivacyRefusal):
            return _blocked("QA command refused under outbound privacy", code="privacy_command_refused")
        return _blocked(str(exc), code=exc.code, details=exc.details)
    except BrokenPipeError:
        return 2
    except Exception as exc:
        message = "QA command failed under outbound privacy" if current_privacy() is not None else str(exc)
        return _blocked(message, code="internal_error")
