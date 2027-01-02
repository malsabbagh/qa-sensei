"""Optional Sensei Core activation, explain diagnostics, and managed-index adapter for QA (EN-Q1/Q2/Q5).

Strict standalone invariant:
- Importing this module NEVER imports `sensei_core`.
- Parsing `--core-profile`, `--core-mode`, and `--core-explain` NEVER imports `sensei_core`.
- Unchanged standalone invocations and explicit `--core-mode standalone` (without a
  non-standalone profile or `--core-explain`) NEVER import `sensei_core`.
- `sensei_core.activation` and `sensei_core.knowledge.managed` are imported lazily
  only when `preview`, `enabled`, or non-standalone `--core-explain` is requested.
"""
from __future__ import annotations

from dataclasses import dataclass
import importlib
from pathlib import Path
import sys
from typing import Any

from .common import CAP, QAError, S64, canon, loads_strict, normalized_sha, read_regular, sha256_bytes
from .core_snapshot import SnapshotAdmission

PRODUCT_ID = "qa-sensei"
ACTIVATION_PROFILE_SCHEMA = "sensei.activation/1"
DIAGNOSTIC_SCHEMA = "sensei.activation-explain/1"
CORE_CAPABILITY_DIGEST = "8d783c90149708d53d0361c928f722eed2485f7d68db1752426f2ef3bd4a09d3"
CORE_MODES = ("standalone", "preview", "enabled")
R6_APPROVAL_STATUS = "held_independent_review_required"

QA_WORKFLOW_SPECS: dict[str, dict[str, Any]] = {
    "retry-impact": {
        "route_class": "offline",
        "capabilities": ("activation.v1", "knowledge.v1", "knowledge.managed_index.v1"),
    },
    "architecture-preview": {
        "route_class": "offline",
        "capabilities": ("activation.v1", "knowledge.v1"),
    },
    "plan-workflow": {
        "route_class": "api",
        "capabilities": ("activation.v1", "privacy.boundary.v1", "privacy.session.v1", "providers.route.v1"),
    },
    "smoke": {
        "route_class": "offline",
        "capabilities": (),
    },
}

_CORE_FLAG_NAMES = ("--core-profile", "--core-mode", "--core-explain")
_REQUIRED_ACTIVATION_HOOKS = (
    "ActivationRequest",
    "describe_core_build",
    "explain_activation",
    "format_explanation_human",
    "resolve_activation",
)


@dataclass(frozen=True)
class CoreInvocation:
    """Typed Core activation selector mirroring CLI `--core-*` flags."""

    core_profile: str | None = None
    core_mode: str | None = None
    core_explain: bool = False
    as_json: bool = False
    workflow: str = "retry-impact"
    route_class: str | None = None
    required_capabilities: tuple[str, ...] | None = None
    admitted_mode: str | None = None
    grant_state: str = "unspecified"
    source_state: str = "unspecified"
    destination_state: str = "unspecified"
    coverage: str = "unknown"
    expected_capability_digest: str | None = CORE_CAPABILITY_DIGEST


def has_core_flags(argv: list[str] | tuple[str, ...]) -> bool:
    for arg in argv:
        for flag in _CORE_FLAG_NAMES:
            if arg == flag or arg.startswith(flag + "="):
                return True
    return False


def infer_workflow_from_argv(argv: list[str] | tuple[str, ...]) -> str:
    if not argv:
        return "retry-impact"
    cmd = argv[0]
    if cmd == "architecture":
        sub = argv[1] if len(argv) > 1 else ""
        if sub == "retry-impact":
            return "retry-impact"
        if sub in ("preview", "snapshot-preview"):
            return "architecture-preview"
        return "retry-impact"
    if cmd in ("plan-workflow", "workflow-explain", "planner-validate-config", "planner-replay"):
        return "plan-workflow"
    return "smoke"


def extract_core_flags(argv: list[str] | tuple[str, ...]) -> tuple[CoreInvocation, list[str]]:
    """Strip `--core-profile`, `--core-mode`, `--core-explain` (and `--workflow`/`--json` when explaining).

    Never imports `sensei_core`. Rejects duplicate flags, missing values, and invalid modes.
    """
    tokens = list(argv)
    rest: list[str] = []
    profile: str | None = None
    mode: str | None = None
    explain = False
    as_json = False
    explicit_workflow: str | None = None
    seen_profile = False
    seen_mode = False
    seen_explain = False

    i = 0
    while i < len(tokens):
        tok = tokens[i]
        if tok == "--core-profile" or tok.startswith("--core-profile="):
            if seen_profile:
                raise QAError("duplicate --core-profile flag", code="invalid_arguments")
            seen_profile = True
            if tok == "--core-profile":
                if i + 1 >= len(tokens) or tokens[i + 1].startswith("--"):
                    raise QAError("--core-profile requires a file path", code="invalid_arguments")
                profile = tokens[i + 1]
                i += 2
            else:
                profile = tok.split("=", 1)[1]
                if not profile:
                    raise QAError("--core-profile requires a file path", code="invalid_arguments")
                i += 1
            continue
        if tok == "--core-mode" or tok.startswith("--core-mode="):
            if seen_mode:
                raise QAError("duplicate --core-mode flag", code="invalid_arguments")
            seen_mode = True
            if tok == "--core-mode":
                if i + 1 >= len(tokens) or tokens[i + 1].startswith("--"):
                    raise QAError("--core-mode requires standalone|preview|enabled", code="invalid_arguments")
                mode = tokens[i + 1]
                i += 2
            else:
                mode = tok.split("=", 1)[1]
                i += 1
            if mode not in CORE_MODES:
                raise QAError(
                    f"invalid --core-mode {mode!r}; expected one of {', '.join(CORE_MODES)}",
                    code="invalid_arguments",
                )
            continue
        if tok == "--core-explain":
            if seen_explain:
                raise QAError("duplicate --core-explain flag", code="invalid_arguments")
            seen_explain = True
            explain = True
            i += 1
            continue
        rest.append(tok)
        i += 1

    # When `--core-explain` is requested, also peel `--json` and optional `--core-workflow`
    # so `qa-sensei --core-explain --json` and `qa-sensei architecture retry-impact --core-explain --json`
    # both work cleanly without disturbing existing subcommand flags when not explaining.
    if explain:
        cleaned: list[str] = []
        j = 0
        while j < len(rest):
            tok = rest[j]
            if tok == "--json":
                as_json = True
                j += 1
                continue
            if tok == "--core-workflow" or tok.startswith("--core-workflow="):
                if tok == "--core-workflow":
                    if j + 1 >= len(rest):
                        raise QAError("--core-workflow requires a workflow name", code="invalid_arguments")
                    explicit_workflow = rest[j + 1]
                    j += 2
                else:
                    explicit_workflow = tok.split("=", 1)[1]
                    j += 1
                continue
            cleaned.append(tok)
            j += 1
        rest = cleaned

    workflow = explicit_workflow or infer_workflow_from_argv(rest)
    inv = CoreInvocation(
        core_profile=profile,
        core_mode=mode,
        core_explain=explain,
        as_json=as_json,
        workflow=workflow,
    )
    return inv, rest


def is_standalone_noop(invocation: CoreInvocation) -> bool:
    """Return True when the invocation stays purely standalone with zero Core import."""
    return (
        invocation.core_profile is None
        and invocation.core_mode in (None, "standalone")
        and not invocation.core_explain
        and invocation.admitted_mode is None
    )


def _offline_profile_effective_mode(profile_path: str, workflow: str) -> tuple[str | None, dict[str, Any] | None]:
    """Validate minimal `sensei.activation/1` profile offline when Core is absent."""
    try:
        raw = read_regular(profile_path, limit=CAP)
    except (QAError, OSError):
        return None, {
            "status": "refused",
            "reason_code": "unreadable_profile",
            "exit_code": 1,
            "affected_field": "core_profile",
            "remediation": "Supply a readable regular local JSON profile.",
        }
    try:
        doc = loads_strict(raw)
    except QAError as exc:
        code = "duplicate_key" if "duplicate" in str(exc).lower() else "invalid_profile"
        return None, {
            "status": "refused",
            "reason_code": code,
            "exit_code": 2,
            "affected_field": "core_profile",
            "remediation": "Fix malformed JSON or duplicate keys in the activation profile.",
        }
    if not isinstance(doc, dict):
        return None, {
            "status": "refused",
            "reason_code": "invalid_profile",
            "exit_code": 2,
            "affected_field": "core_profile",
            "remediation": "Activation profile must be a JSON object.",
        }
    if doc.get("schema") != ACTIVATION_PROFILE_SCHEMA:
        return None, {
            "status": "refused",
            "reason_code": "unsupported_schema",
            "exit_code": 2,
            "affected_field": "schema",
            "remediation": f"Use schema {ACTIVATION_PROFILE_SCHEMA!r}.",
        }
    allowed_top = {"schema", "defaults", "products"}
    unknown = sorted(set(doc) - allowed_top)
    if unknown:
        return None, {
            "status": "refused",
            "reason_code": "unknown_field",
            "exit_code": 2,
            "affected_field": unknown[0],
            "remediation": "Remove unknown fields from the activation profile.",
        }
    mode = "standalone"
    defaults = doc.get("defaults")
    if isinstance(defaults, dict) and "mode" in defaults:
        if defaults["mode"] not in CORE_MODES:
            return None, {
                "status": "refused",
                "reason_code": "invalid_mode",
                "exit_code": 2,
                "affected_field": "defaults.mode",
                "remediation": "Use standalone, preview, or enabled.",
            }
        mode = defaults["mode"]
    products = doc.get("products")
    if isinstance(products, dict) and PRODUCT_ID in products:
        prod = products[PRODUCT_ID]
        if isinstance(prod, dict):
            if "mode" in prod:
                if prod["mode"] not in CORE_MODES:
                    return None, {
                        "status": "refused",
                        "reason_code": "invalid_mode",
                        "exit_code": 2,
                        "affected_field": f"products.{PRODUCT_ID}.mode",
                        "remediation": "Use standalone, preview, or enabled.",
                    }
                mode = prod["mode"]
            wfs = prod.get("workflows")
            if isinstance(wfs, dict) and workflow in wfs and isinstance(wfs[workflow], dict):
                wf_cfg = wfs[workflow]
                if "mode" in wf_cfg:
                    if wf_cfg["mode"] not in CORE_MODES:
                        return None, {
                            "status": "refused",
                            "reason_code": "invalid_mode",
                            "exit_code": 2,
                            "affected_field": f"products.{PRODUCT_ID}.workflows.{workflow}.mode",
                            "remediation": "Use standalone, preview, or enabled.",
                        }
                    mode = wf_cfg["mode"]
    return mode, None


def _base_explain_doc(
    *,
    workflow: str,
    route_class: str,
    requested_mode: str,
    effective_mode: str,
    status: str,
    reason_code: str,
    exit_code: int,
    remediation: str,
    adapter_status: str = "not_required",
    adapter_kind: str = "absent",
    hooks_verified: bool = False,
    adapter_reason: str = "ok",
    core_version: str | None = None,
    capability_digest: str | None = None,
    affected_field: str | None = None,
    coverage: str = "unknown",
    config_origins: dict[str, list[str]] | None = None,
    input_fingerprints: dict[str, str] | None = None,
) -> dict[str, Any]:
    return {
        "schema": DIAGNOSTIC_SCHEMA,
        "product": PRODUCT_ID,
        "workflow": workflow,
        "route_class": route_class,
        "requested_mode": requested_mode,
        "effective_mode": effective_mode,
        "core_version": core_version,
        "capability_digest": capability_digest,
        "adapter_compatibility": {
            "status": adapter_status,
            "reason_code": adapter_reason,
            "adapter_kind": adapter_kind,
            "hooks_verified": hooks_verified,
            "core_version": core_version,
            "capability_digest": capability_digest,
        },
        "capabilities": {},
        "qualification_scope": "offline_only" if route_class == "offline" else "local_synthetic_only",
        "config_origins": config_origins or {},
        "effective_limits": {
            "allow_network": False,
            "budget_units": 0,
            "privacy": "standard",
            "read_roots_count": 0,
            "allowed_routes": [],
            "cache_enabled": False,
        },
        "allowed_effects": {
            "import_core": False,
            "network": False,
            "model_dispatch": False,
            "tool_execution": False,
            "workspace_write": False,
            "journal_mutation": False,
            "cache_publication": False,
            "budget_reservation": False,
            "approval_or_publish": False,
        },
        "input_fingerprints": input_fingerprints or {},
        "coverage": coverage,
        "cache_decision": "none",
        "budget_state": "zero",
        "status": status,
        "reason_code": reason_code,
        "affected_field": affected_field,
        "next_action": remediation,
        "remediation": remediation,
        "exit_code": exit_code,
        "authorization_granted": False,
        "effects_occurred": False,
        "r6_approval_independent": True,
        "r6_approval_status": R6_APPROVAL_STATUS,
    }


def _try_import_core_activation():
    """Lazily import `sensei_core.activation`.

    Returns `(module, state, core_version)` where `state` is:
      - `"available"` when all required activation hooks are present
      - `"absent"` when `sensei_core` itself is not installed
      - `"incompatible"` when `sensei_core` is installed but lacks required activation hooks
    """
    try:
        core_pkg = importlib.import_module("sensei_core")
    except ImportError:
        return None, "absent", None
    core_version = getattr(core_pkg, "__version__", None)
    try:
        act_mod = importlib.import_module("sensei_core.activation")
    except ImportError:
        return None, "incompatible", core_version
    if not all(hasattr(act_mod, hook) for hook in _REQUIRED_ACTIVATION_HOOKS):
        return None, "incompatible", core_version
    return act_mod, "available", core_version


def resolve_qa_activation(invocation: CoreInvocation) -> dict[str, Any]:
    """Resolve effective Core mode and redacted diagnostics for a QA workflow.

    Guarantees:
    - Never imports `sensei_core` when `is_standalone_noop(invocation)` is True.
    - Never opens credentials, executes probes/models, or mutates durable state.
    - Always returns `authorization_granted: False`, `effects_occurred: False`,
      and `r6_approval_independent: True`.
    """
    wf = invocation.workflow or "retry-impact"
    spec = QA_WORKFLOW_SPECS.get(wf, {"route_class": "offline", "capabilities": ()})
    route_class = invocation.route_class or (
        "offline" if wf == "plan-workflow" and invocation.core_mode == "preview" else spec["route_class"]
    )
    req_caps = (
        tuple(invocation.required_capabilities)
        if invocation.required_capabilities is not None
        else tuple(spec["capabilities"])
    )

    if is_standalone_noop(invocation):
        return _base_explain_doc(
            workflow=wf,
            route_class=route_class,
            requested_mode="standalone",
            effective_mode="standalone",
            status="ready",
            reason_code="standalone_default",
            exit_code=0,
            remediation="Standalone QA active; no Sensei Core import or activation requested.",
            coverage=invocation.coverage,
            config_origins={"mode": ["default"]},
        )

    if invocation.core_mode is not None and invocation.core_mode not in CORE_MODES:
        return _base_explain_doc(
            workflow=wf,
            route_class=route_class,
            requested_mode="invalid",
            effective_mode="standalone",
            status="refused",
            reason_code="invalid_mode",
            exit_code=1,
            affected_field="requested_mode",
            remediation="Use --core-mode standalone, preview, or enabled.",
        )

    # Check admitted downgrade before anything else so standalone cannot silently downgrade an admitted job.
    if invocation.admitted_mode in ("preview", "enabled") and (
        invocation.core_mode == "standalone"
        or (invocation.core_mode is None and invocation.core_profile is None)
    ):
        return _base_explain_doc(
            workflow=wf,
            route_class=route_class,
            requested_mode="standalone",
            effective_mode="standalone",
            status="refused",
            reason_code="admitted_downgrade_forbidden",
            exit_code=1,
            remediation="Resume the admitted operation under its original mode or start a new standalone operation.",
        )

    act_mod, state, core_version = _try_import_core_activation()

    if state == "absent":
        profile_mode = None
        fps: dict[str, str] = {}
        if invocation.core_profile is not None:
            profile_mode, err = _offline_profile_effective_mode(invocation.core_profile, wf)
            if err is not None:
                return _base_explain_doc(
                    workflow=wf,
                    route_class=route_class,
                    requested_mode=invocation.core_mode or "standalone",
                    effective_mode="standalone",
                    status=err["status"],
                    reason_code=err["reason_code"],
                    exit_code=err["exit_code"],
                    affected_field=err.get("affected_field"),
                    remediation=err["remediation"],
                )
            fps["profile_sha256"] = sha256_bytes(read_regular(invocation.core_profile, limit=CAP))
        eff_mode = invocation.core_mode or profile_mode or "standalone"
        origins: dict[str, list[str]] = {"mode": []}
        if profile_mode is not None:
            origins["mode"].append("profile")
        if invocation.core_mode is not None:
            origins["mode"].append("invocation")
        if not origins["mode"]:
            origins["mode"].append("default")
        if eff_mode == "standalone":
            return _base_explain_doc(
                workflow=wf,
                route_class=route_class,
                requested_mode="standalone",
                effective_mode="standalone",
                status="ready",
                reason_code="standalone_default",
                exit_code=0,
                remediation="Standalone QA active; Sensei Core is not installed and not required.",
                coverage=invocation.coverage,
                config_origins=origins,
                input_fingerprints=fps,
            )
        return _base_explain_doc(
            workflow=wf,
            route_class=route_class,
            requested_mode=eff_mode,
            effective_mode=eff_mode,
            status="hold",
            reason_code="core_absent",
            exit_code=1,
            adapter_status="incompatible",
            adapter_kind="absent",
            hooks_verified=False,
            adapter_reason="core_absent",
            remediation="Install the compatible sensei-core wheel or run in --core-mode standalone.",
            coverage=invocation.coverage,
            config_origins=origins,
            input_fingerprints=fps,
        )

    if state == "incompatible":
        eff_mode = invocation.core_mode or "enabled"
        if eff_mode == "standalone" and invocation.core_profile is None:
            return _base_explain_doc(
                workflow=wf,
                route_class=route_class,
                requested_mode="standalone",
                effective_mode="standalone",
                status="ready",
                reason_code="standalone_default",
                exit_code=0,
                core_version=core_version,
                remediation="Standalone QA active; installed sensei-core build is unused.",
            )
        return _base_explain_doc(
            workflow=wf,
            route_class=route_class,
            requested_mode=eff_mode,
            effective_mode=eff_mode,
            status="hold",
            reason_code="incompatible_build",
            exit_code=1,
            adapter_status="incompatible",
            adapter_kind="in_process",
            hooks_verified=False,
            adapter_reason="incompatible_build",
            core_version=core_version,
            remediation="Install a compatible sensei-core build exposing sensei_core.activation hooks.",
            coverage=invocation.coverage,
        )

    # Compatible `sensei_core.activation` is present: delegate to Core's canonical contract.
    req = act_mod.ActivationRequest(
        product=PRODUCT_ID,
        workflow=wf,
        route_class=route_class,
        requested_mode=invocation.core_mode,
        profile_path=Path(invocation.core_profile) if invocation.core_profile is not None else None,
        required_capabilities=req_caps,
        admitted_mode=invocation.admitted_mode,
        grant_state=invocation.grant_state,
        source_state=invocation.source_state,
        destination_state=invocation.destination_state,
        coverage=invocation.coverage,
        expected_capability_digest=invocation.expected_capability_digest,
    )
    doc = dict(act_mod.explain_activation(req))
    doc["r6_approval_independent"] = True
    doc["r6_approval_status"] = R6_APPROVAL_STATUS
    return doc


def format_qa_explanation_human(doc: dict[str, Any]) -> str:
    """Render deterministic redacted human output matching `explain_activation` JSON."""
    if "sensei_core.activation" in sys.modules:
        mod = sys.modules["sensei_core.activation"]
        formatter = getattr(mod, "format_explanation_human", None)
        if callable(formatter):
            return (
                formatter(doc)
                + f"r6_approval_independent: {str(doc.get('r6_approval_independent', True)).lower()}\n"
                + f"r6_approval_status: {doc.get('r6_approval_status', R6_APPROVAL_STATUS)}\n"
            )

    compat = doc.get("adapter_compatibility") or {}
    limits = doc.get("effective_limits") or {}
    lines = [
        f"schema: {doc.get('schema', DIAGNOSTIC_SCHEMA)}",
        f"product: {doc.get('product', PRODUCT_ID)}",
        f"workflow: {doc.get('workflow', 'unknown')}",
        f"route_class: {doc.get('route_class', 'offline')}",
        f"mode: requested={doc.get('requested_mode', 'standalone')} effective={doc.get('effective_mode', 'standalone')}",
        f"core_version: {doc.get('core_version') or 'none'}",
        f"capability_digest: {doc.get('capability_digest') or 'none'}",
        (
            "adapter_compatibility: "
            f"status={compat.get('status', 'unknown')} adapter={compat.get('adapter_kind', 'absent')} "
            f"hooks_verified={str(bool(compat.get('hooks_verified', False))).lower()} reason={compat.get('reason_code', 'ok')}"
        ),
        f"qualification_scope: {doc.get('qualification_scope', 'offline_only')}",
        f"status: {doc.get('status', 'hold')}",
        f"reason_code: {doc.get('reason_code', 'unknown')}",
        f"exit_code: {doc.get('exit_code', 1)}",
        f"coverage: {doc.get('coverage', 'unknown')}",
        f"cache_decision: {doc.get('cache_decision', 'none')}",
        f"budget_state: {doc.get('budget_state', 'zero')}",
        (
            "limits: "
            f"allow_network={str(bool(limits.get('allow_network', False))).lower()} "
            f"budget_units={limits.get('budget_units', 0)} "
            f"privacy={limits.get('privacy', 'standard')} "
            f"read_roots={limits.get('read_roots_count', 0)} "
            f"routes={','.join(limits.get('allowed_routes') or []) or 'none'} "
            f"cache_enabled={str(bool(limits.get('cache_enabled', False))).lower()}"
        ),
    ]
    if doc.get("affected_field"):
        lines.append(f"affected_field: {doc['affected_field']}")
    caps = doc.get("capabilities") or {}
    lines.append(
        "capabilities: " + (", ".join(f"{k}={v}" for k, v in sorted(caps.items())) if caps else "none")
    )
    origins = doc.get("config_origins") or {}
    lines.append(
        "config_origins: "
        + (", ".join(f"{k}={'->'.join(v)}" for k, v in sorted(origins.items())) if origins else "none")
    )
    fps = doc.get("input_fingerprints") or {}
    lines.append(
        "input_fingerprints: "
        + (", ".join(f"{k}={v[:12]}" for k, v in sorted(fps.items())) if fps else "none")
    )
    lines.extend([
        f"next_action: {doc.get('next_action', '')}",
        f"authorization_granted: {str(bool(doc.get('authorization_granted', False))).lower()}",
        f"effects_occurred: {str(bool(doc.get('effects_occurred', False))).lower()}",
        f"r6_approval_independent: {str(bool(doc.get('r6_approval_independent', True))).lower()}",
        f"r6_approval_status: {doc.get('r6_approval_status', R6_APPROVAL_STATUS)}",
    ])
    return "\n".join(lines) + "\n"


def resolve_managed_retry_knowledge(
    subject: dict[str, Any],
    subject_sha: str,
    *,
    cache_parent: str | Path | None = None,
    workspace_root: str | Path | None = None,
    trust_domain: str = "qa-local-retry",
    role: str = "qa-retry-impact",
    preview: bool = False,
    no_cache: bool = False,
    allow_refresh: bool = False,
    revoked: bool = False,
    require_complete: bool = False,
    base_commits: dict[str, str] | None = None,
    base_trees: dict[str, str] | None = None,
    allowed_paths_by_role: dict[str, tuple[str, ...]] | None = None,
) -> tuple[SnapshotAdmission, dict[str, Any]]:
    """Resolve managed Core index projections for `retry-impact` prioritization (EN-Q2).

    Strictly read-only with respect to the frozen QA oracle and mandatory test IDs:
    returns a verified `SnapshotAdmission` carrying only observed `call`/`import` facts
    and a redacted managed-index report recording `cold`/`warm`/`incremental`/`no_cache`/
    `revoked`/`stale`/`partial`/`unsupported` outcomes.
    """
    from .architecture.retry import CLIENT_RETRY_MODULES, CLIENT_RETRY_POLICY

    policy_digest = normalized_sha(CLIENT_RETRY_POLICY)
    if sha256_bytes(canon(subject)) != subject_sha:
        return SnapshotAdmission("invalid", "subject_sha_mismatch"), {
            "status": "hold",
            "reason_code": "stale_source",
            "outcomes": {},
        }
    runtime = subject.get("runtime")
    if not isinstance(runtime, dict) or set(runtime) != set(CLIENT_RETRY_MODULES):
        return SnapshotAdmission("incomplete", "missing_runtime_peer"), {
            "status": "hold",
            "reason_code": "incomplete_coverage",
            "outcomes": {},
        }
    try:
        idx_mod = importlib.import_module("sensei_core.knowledge.index")
        mgr_mod = importlib.import_module("sensei_core.knowledge.managed")
        Grant = idx_mod.Grant
        ManagedIndex = mgr_mod.ManagedIndex
        ManagedScope = mgr_mod.ManagedScope
    except (ImportError, AttributeError):
        return SnapshotAdmission("incompatible", "managed_index_unavailable"), {
            "status": "hold",
            "reason_code": "adapter_missing",
            "outcomes": {},
        }

    mgr = ManagedIndex(cache_parent=cache_parent, workspace_root=workspace_root)
    observed_facts: list[dict[str, Any]] = []
    repo_pins: list[tuple[str, str, str]] = []
    outcomes: dict[str, str] = {}
    cache_decisions: dict[str, str] = {}
    graph_digests: dict[str, str | None] = {}
    grant_digests: dict[str, str] = {}
    omissions_total = 0

    for comp_role, module_name in sorted(CLIENT_RETRY_MODULES.items()):
        row = runtime[comp_role]
        repo_id = row["repo"]
        commit = row["commit"]
        tree = row["tree"]
        repo_root = Path(row["root"])
        default_paths = (f"{module_name}.py",)
        allowed_paths = (
            tuple(allowed_paths_by_role[comp_role])
            if allowed_paths_by_role is not None and comp_role in allowed_paths_by_role
            else default_paths
        )
        grant = Grant(trust_domain, repo_id, policy_digest, allowed_paths)
        scope = ManagedScope(
            repository=repo_root,
            commit=commit,
            tree=tree,
            grant=grant,
            role=role,
            revoked=revoked,
        )
        res = mgr.resolve(
            scope,
            preview=preview,
            no_cache=no_cache,
            allow_refresh=allow_refresh,
            base_commit=(base_commits or {}).get(comp_role),
            base_tree=(base_trees or {}).get(comp_role),
            require_complete=require_complete,
        )
        outcomes[comp_role] = res.outcome
        cache_decisions[comp_role] = res.cache_decision
        graph_digests[comp_role] = res.graph_digest
        grant_digests[comp_role] = normalized_sha({
            "trust_domain": trust_domain,
            "repository_id": repo_id,
            "policy_digest": policy_digest,
            "paths": list(allowed_paths),
        })
        if res.status != "ok" or res.graph is None:
            status_map = {
                "revoked": "denied",
                "stale": "stale",
                "partial": "incomplete",
                "unsupported": "incompatible",
            }
            return (
                SnapshotAdmission(status_map.get(res.outcome, "incomplete"), res.reason_code),
                {
                    "status": "hold",
                    "reason_code": res.reason_code,
                    "outcomes": outcomes,
                    "cache_decisions": cache_decisions,
                    "graph_digests": graph_digests,
                },
            )
        repo_pins.append((repo_id, commit, tree))
        omissions_total += len(getattr(res.graph, "gaps", ()))
        fact_paths: dict[str, str] = {}
        default_file = f"{module_name}.py"
        for file_rec in res.graph.files:
            for fact in file_rec.facts:
                fact_paths[fact.id] = file_rec.path
        for edge in getattr(res.graph, "edges", ()):
            if edge.kind in ("call", "import") and isinstance(edge.target, str) and edge.target:
                observed_facts.append({
                    "repo": repo_id,
                    "path": fact_paths.get(edge.source_fact, default_file),
                    "kind": edge.kind,
                    "subject": edge.source,
                    "target": edge.target,
                    "origin": "observed",
                    "confidence": "exact",
                })

    repo_pins.sort()
    snap_digest = normalized_sha({
        "policy_digest": policy_digest,
        "repositories": repo_pins,
        "graph_digests": graph_digests,
    })
    scope_digest = normalized_sha({"role": role, "trust_domain": trust_domain, "repositories": repo_pins})
    combined_grant = normalized_sha(grant_digests)
    admission = SnapshotAdmission(
        status="verified",
        reason="ok",
        digest=snap_digest,
        policy_digest=policy_digest,
        repositories=tuple(repo_pins),
        observed=tuple(observed_facts),
        omissions=omissions_total,
        scope_digest=scope_digest,
        grant_digest=combined_grant,
    )
    return admission, {
        "status": "ok",
        "reason_code": "ok",
        "outcomes": outcomes,
        "cache_decisions": cache_decisions,
        "graph_digests": graph_digests,
        "snapshot_digest": snap_digest,
        "grant_digest": combined_grant,
        "scope_digest": scope_digest,
        "observed_fact_count": len(observed_facts),
        "omissions": omissions_total,
    }


def run_qa_retry_impact_with_core(
    *,
    subject: dict[str, Any] | None = None,
    subject_sha: str | None = None,
    max_checks: int = 5,
    knowledge: SnapshotAdmission | None = None,
    checkpoint_dir: str | Path | None = None,
    resume: bool = False,
    invocation: CoreInvocation | None = None,
) -> tuple[int, dict[str, Any]]:
    """Typed library entry point matching `qa-sensei architecture retry-impact --core-*`."""
    from .architecture.retry_checkpoint import checkpoint_retry_impact
    from .architecture.retry_impact import preview_retry_impact, run_retry_impact
    from .planner.route_boundary import current_route_boundary

    if current_route_boundary() is not None:
        return 2, {
            "schema": "sensei.qa.client-retry-observations/1.0",
            "status": "incomplete",
            "reason": "route_boundary_not_test_authority",
            "observations": [],
        }

    inv = invocation or CoreInvocation(workflow="retry-impact")
    if inv.core_explain:
        doc = resolve_qa_activation(inv)
        return int(doc["exit_code"]), doc

    # Independently validate and canonicalize the subject BEFORE determining source_state or running.
    subject_canonical: dict[str, Any] | None = None
    if isinstance(subject, dict) and isinstance(subject_sha, str) and S64.fullmatch(subject_sha):
        try:
            raw_subject = canon(subject)
            if sha256_bytes(raw_subject) == subject_sha:
                parsed_subject = loads_strict(raw_subject)
                if isinstance(parsed_subject, dict):
                    subject_canonical = parsed_subject
        except (QAError, TypeError, ValueError):
            subject_canonical = None

    # Determine effective mode without importing Core when standalone noop.
    if is_standalone_noop(inv):
        effective_mode = "standalone"
        activation = None
    else:
        grant_state = inv.grant_state
        source_state = inv.source_state
        coverage = inv.coverage
        if knowledge is not None and grant_state == "unspecified":
            grant_state = "valid" if knowledge.status == "verified" else ("revoked" if knowledge.status == "denied" else "stale")
        if subject is not None or subject_sha is not None:
            if source_state == "unspecified":
                source_state = "verified" if subject_canonical is not None else "stale"
        if knowledge is not None and coverage == "unknown":
            coverage = "complete" if knowledge.status == "verified" and knowledge.omissions == 0 else "incomplete"
        enriched = CoreInvocation(
            core_profile=inv.core_profile,
            core_mode=inv.core_mode,
            core_explain=False,
            as_json=inv.as_json,
            workflow=inv.workflow,
            route_class=inv.route_class,
            required_capabilities=inv.required_capabilities,
            admitted_mode=inv.admitted_mode,
            grant_state=grant_state,
            source_state=source_state,
            destination_state=inv.destination_state,
            coverage=coverage,
            expected_capability_digest=inv.expected_capability_digest,
        )
        activation = resolve_qa_activation(enriched)
        effective_mode = activation["effective_mode"]
        if activation["status"] != "ready":
            return int(activation["exit_code"]), activation

    if effective_mode == "preview":
        if subject_canonical is None:
            return 2, {
                "schema": "sensei.qa.client-retry-preview/1.0",
                "mode": "preview",
                "status": "hold",
                "reason": "missing_or_stale_subject",
                "effects_occurred": False,
                "authorization_granted": False,
                "r6_approval": {"independent": True, "status": R6_APPROVAL_STATUS, "granted_by_preview": False},
                "core_activation": activation,
            }
        preview_doc = preview_retry_impact(
            subject_canonical,
            subject_sha,
            max_checks=max_checks,
            knowledge=knowledge,
            core_activation=activation,
        )
        return (0 if preview_doc["status"] == "ready" else 2), preview_doc

    if effective_mode == "enabled":
        if subject_canonical is None:
            return 2, {
                "schema": "sensei.qa.client-retry-observations/1.0",
                "status": "incomplete",
                "reason": "missing_or_stale_subject",
                "observations": [],
            }
        if knowledge is None or knowledge.status != "verified":
            reason = "missing_verified_knowledge_scope" if knowledge is None else ("knowledge_" + knowledge.status)
            return 2, {
                "schema": "sensei.qa.client-retry-observations/1.0",
                "status": "incomplete",
                "reason": reason,
                "observations": [],
            }

    if subject_canonical is None:
        return 2, {
            "schema": "sensei.qa.client-retry-observations/1.0",
            "status": "incomplete",
            "reason": "missing_or_stale_subject",
            "observations": [],
        }

    if checkpoint_dir is None:
        result = run_retry_impact(subject_canonical, subject_sha, max_checks=max_checks, knowledge=knowledge)
    else:
        result = checkpoint_retry_impact(
            checkpoint_dir, subject_canonical, subject_sha, max_checks=max_checks, knowledge=knowledge, resume=resume,
            admitted_mode="enabled" if effective_mode == "enabled" else None,
        )
    return {"passed": 0, "failed": 1, "incomplete": 2}[result["status"]], result
