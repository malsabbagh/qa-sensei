"""Product-host protected QA planning boundary and planning-vs-offline support matrix (EN-Q3).

Combines QA's native `outbound_privacy` and `route_boundary` adapters for one fresh,
isolated planning task with a durable native workflow output directory, approved
destination(s), one-use dispatch intent, budget ceiling, and reconciled usage receipts.
Architecture retry observations remain strictly offline with independent R6 approval.
"""
from __future__ import annotations

from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass
from pathlib import Path
import threading
from typing import Any, Callable
from urllib.parse import urlsplit

from ..common import QAError, S64, is_int, loads_strict, normalized_sha, read_regular
from ..outbound_privacy import CleanVerifier, PrivacyRefusal, PrivacySession, outbound_privacy
from .attempts import latest_attempt
from .route_boundary import RouteResolver, route_boundary
from .usage_receipts import reconcile_usage

PLANNING_VS_OFFLINE_SUPPORT: dict[str, dict[str, Any]] = {
    "plan-workflow": {
        "class": "protected_planning",
        "supports_outbound_privacy": True,
        "supports_route_boundary": True,
        "requires_durable_out_dir": True,
        "network_mode": "approved_http_or_loopback_only",
        "native_cli_allowed_under_privacy": False,
        "grants_test_authority": False,
        "grants_r6_approval": False,
    },
    "workflow-explain": {
        "class": "planning_read_only",
        "supports_outbound_privacy": True,
        "supports_route_boundary": True,
        "requires_durable_out_dir": False,
        "network_mode": "offline_zero_call",
        "native_cli_allowed_under_privacy": False,
        "grants_test_authority": False,
        "grants_r6_approval": False,
    },
    "planner-validate-config": {
        "class": "planning_read_only",
        "supports_outbound_privacy": True,
        "supports_route_boundary": True,
        "requires_durable_out_dir": False,
        "network_mode": "offline_zero_call",
        "native_cli_allowed_under_privacy": False,
        "grants_test_authority": False,
        "grants_r6_approval": False,
    },
    "planner-replay": {
        "class": "planning_read_only",
        "supports_outbound_privacy": True,
        "supports_route_boundary": True,
        "requires_durable_out_dir": False,
        "network_mode": "offline_zero_call",
        "native_cli_allowed_under_privacy": False,
        "grants_test_authority": False,
        "grants_r6_approval": False,
    },
    "plan-acceptance": {
        "class": "ephemeral_single_stage",
        "supports_outbound_privacy": True,
        "supports_route_boundary": False,
        "requires_durable_out_dir": False,
        "network_mode": "privacy_only_or_standalone",
        "refusal_under_route_boundary": "route_boundary_hold",
        "grants_test_authority": False,
        "grants_r6_approval": False,
    },
    "architecture retry-impact": {
        "class": "offline_architecture_oracle",
        "supports_outbound_privacy": False,
        "supports_route_boundary": False,
        "requires_durable_out_dir": False,
        "network_mode": "offline_only",
        "model_calls_allowed": False,
        "grants_test_authority": False,
        "grants_r6_approval": False,
    },
    "architecture retry-run": {
        "class": "offline_r6_probe",
        "supports_outbound_privacy": False,
        "supports_route_boundary": False,
        "requires_durable_out_dir": False,
        "network_mode": "offline_only",
        "model_calls_allowed": False,
        "requires_independent_r6_approval": True,
        "grants_r6_approval": False,
    },
    "native_cli": {
        "class": "refused_opaque_cli",
        "providers": ["codex", "gemini-cli", "muse"],
        "supports_outbound_privacy": False,
        "supports_route_boundary": True,
        "refusal_under_privacy": "outbound_privacy_refused",
        "grants_test_authority": False,
        "grants_r6_approval": False,
    },
}


@dataclass(frozen=True)
class ProtectedTaskScope:
    task_id: str
    out_dir: Path
    grant_sha256: str
    privacy_binding_sha256: str
    allowed_destinations: frozenset[str] | None
    max_calls: int | None
    _calls_used_lock: threading.Lock
    _calls_used: list[int]

    def reserve_call_slot(self) -> None:
        if self.max_calls is None:
            return
        with self._calls_used_lock:
            if self._calls_used[0] >= self.max_calls:
                raise QAError(
                    f"protected planning task '{self.task_id}' exceeded call budget ({self.max_calls})",
                    code="insufficient_call_budget",
                )
            self._calls_used[0] += 1

    @property
    def calls_used(self) -> int:
        with self._calls_used_lock:
            return self._calls_used[0]

    def verify_out_dir(self, candidate: str | Path | None) -> Path:
        if candidate is None:
            raise QAError("protected planning task requires its bound durable output directory",
                          code="route_boundary_hold")
        p = Path(candidate)
        if not p.is_absolute() or p.is_symlink():
            raise QAError("protected planning output directory must be an absolute non-symlink path",
                          code="route_boundary_hold")
        resolved = p.parent.resolve() / p.name
        if resolved != self.out_dir:
            raise QAError("protected planning output directory does not match the bound task scope",
                          code="route_boundary_hold")
        return resolved


_active_task: ContextVar[ProtectedTaskScope | None] = ContextVar("qa_protected_planning_task", default=None)
_active_dirs_lock = threading.Lock()
_active_dirs: set[Path] = set()


def current_protected_task() -> ProtectedTaskScope | None:
    return _active_task.get()


def _normalize_destination(url_or_origin: str) -> str:
    parsed = urlsplit(url_or_origin)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise QAError("approved destination must be an HTTP(S) URL or origin", code="route_boundary_hold")
    if parsed.username is not None or parsed.password is not None or parsed.query or parsed.fragment:
        raise QAError("approved destination cannot include credentials, query or fragment",
                      code="route_boundary_hold")
    return f"{parsed.scheme}://{parsed.netloc}{parsed.path}".rstrip("/")


@contextmanager
def protected_planning_task(
    *,
    task_id: str,
    session: PrivacySession,
    require_clean: CleanVerifier,
    authorize: Callable[[str, str], bool],
    privacy_binding_sha256: str,
    resolve_route: RouteResolver,
    grant_sha256: str,
    out_dir: str | Path,
    policy: object = None,
    allowed_destinations: tuple[str, ...] | list[str] | set[str] | None = None,
    max_calls: int | None = None,
):
    """Bind one fresh, isolated protected QA planning task.

    Enforces:
      - no nested protected tasks or shared active durable output directories across concurrent tasks
      - exact destination allowlist (when provided) + dynamic per-request grant authorization
      - `route_boundary` compatibility verification before credential lookup or dispatch
      - `outbound_privacy` local projection + final serialized packet verification
      - optional task-level call budget ceiling checked before each send
    """
    if _active_task.get() is not None:
        raise PrivacyRefusal("nested protected QA planning tasks are unsupported")
    if not isinstance(task_id, str) or not task_id.strip():
        raise QAError("protected planning task requires a nonempty task_id", code="route_boundary_hold")
    if not isinstance(grant_sha256, str) or not S64.fullmatch(grant_sha256):
        raise QAError("protected planning task requires a 64-hex grant_sha256", code="route_boundary_hold")
    if not isinstance(privacy_binding_sha256, str) or not S64.fullmatch(privacy_binding_sha256):
        raise PrivacyRefusal("protected planning task requires a 64-hex privacy_binding_sha256")
    if max_calls is not None and (not is_int(max_calls) or max_calls < 0):
        raise QAError("protected planning max_calls must be a nonnegative integer", code="invalid_routing_config")

    raw_out = Path(out_dir)
    if not raw_out.is_absolute() or raw_out.name in ("", ".", "..") or raw_out.is_symlink():
        raise QAError("protected planning task requires an absolute non-symlink durable out_dir",
                      code="route_boundary_hold")
    bound_out = raw_out.parent.resolve() / raw_out.name

    allowed_norm: frozenset[str] | None = None
    allowed_origin_only: frozenset[str] | None = None
    allowed_origins_for_route: frozenset[str] | None = None
    if allowed_destinations is not None:
        norm = {_normalize_destination(item) for item in allowed_destinations}
        if not norm:
            raise QAError("allowed_destinations cannot be empty when specified", code="route_boundary_hold")
        allowed_norm = frozenset(norm)
        # Origin-only entries (no path) permit any path on that origin; path-scoped
        # entries (e.g. http://127.0.0.1:11434/api/chat) permit only that exact path
        # at HTTP send while permitting their origin during route-compatibility checks.
        allowed_origin_only = frozenset(
            item for item in norm if not urlsplit(item).path
        )
        allowed_origins_for_route = frozenset(
            f"{urlsplit(item).scheme}://{urlsplit(item).netloc}" for item in norm
        )

    def _dest_allowed(url_or_origin: str, *, origin_only: bool = False) -> bool:
        if allowed_norm is None:
            return True
        norm = _normalize_destination(url_or_origin)
        parsed = urlsplit(norm)
        origin = f"{parsed.scheme}://{parsed.netloc}"
        if origin_only:
            return origin in (allowed_origins_for_route or frozenset())
        return norm in allowed_norm or origin in (allowed_origin_only or frozenset())

    def scoped_authorize(kind: str, destination: str) -> bool:
        if destination != "qa-shared-artifact" and not _dest_allowed(destination):
            return False
        return authorize(kind, destination) is True

    def scoped_resolve(request: dict) -> dict:
        origin = request.get("origin")
        if request.get("transport") == "api" and isinstance(origin, str) and not _dest_allowed(origin, origin_only=True):
            return {"schema": "sensei.qa.route-compatibility/1", "status": "refused",
                    "reason": "destination_not_allowed"}
        return resolve_route(request)

    with _active_dirs_lock:
        if bound_out in _active_dirs:
            raise QAError("durable output directory is already bound to another active QA planning task",
                          code="route_boundary_hold")
        _active_dirs.add(bound_out)

    scope = ProtectedTaskScope(
        task_id=task_id.strip(),
        out_dir=bound_out,
        grant_sha256=grant_sha256,
        privacy_binding_sha256=privacy_binding_sha256,
        allowed_destinations=allowed_norm,
        max_calls=max_calls,
        _calls_used_lock=threading.Lock(),
        _calls_used=[0],
    )
    token = _active_task.set(scope)
    try:
        with route_boundary(scoped_resolve, grant_sha256=grant_sha256):
            with outbound_privacy(
                session,
                require_clean,
                authorize=scoped_authorize,
                binding_sha256=privacy_binding_sha256,
                policy=policy,
            ):
                yield scope
    finally:
        _active_task.reset(token)
        with _active_dirs_lock:
            _active_dirs.discard(bound_out)


def collect_task_usage(
    out_dir: str | Path,
    *,
    operation_id: str | None = None,
    rates: dict | None = None,
) -> dict[str, Any]:
    """Read durable native attempt receipts from one task directory and reconcile usage once."""
    root = Path(out_dir).resolve()
    stages_dir = root / "stages"
    records: list[dict[str, Any]] = []
    trace: list[dict[str, Any]] = []
    if stages_dir.is_dir():
        for stage_path in sorted(stages_dir.iterdir()):
            if not stage_path.is_dir() or stage_path.is_symlink():
                continue
            stage_id = stage_path.name
            _, latest = latest_attempt(root, stage_id)
            if latest is None:
                continue
            binding_op = (latest.get("binding") or {}).get("operation_id")
            if operation_id is not None and binding_op != operation_id:
                raise QAError(
                    f"stage '{stage_id}' attempt belongs to a different operation",
                    code="cross_task_usage_mismatch",
                )
            usage = latest.get("usage_record")
            if usage is not None:
                records.append(usage)
            dispatch = latest.get("dispatch") or {}
            trace.append({
                "stage": stage_id,
                "attempt_id": latest["attempt_id"],
                "operation_id": binding_op,
                "status": latest["status"],
                "grant_sha256": dispatch.get("grant_sha256"),
                "route_sha256": dispatch.get("route_sha256"),
                "request_sha256": dispatch.get("request_sha256"),
                "usage_outcome": usage.get("outcome") if isinstance(usage, dict) else None,
                "unit_basis": usage.get("unit_basis") if isinstance(usage, dict) else None,
            })
    reconciled = reconcile_usage(records, rates=rates)
    return {
        "schema": "sensei.qa.task-usage-trace/1",
        "operation_id": operation_id,
        "out_dir_sha256": normalized_sha(str(root)),
        "receipt_count": len(records),
        "trace": trace,
        "reconciled": reconciled,
    }
