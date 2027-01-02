"""Opt-in, in-process privacy at QA's model and shared evidence boundaries."""
from __future__ import annotations

from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass
from typing import TYPE_CHECKING, Callable, Protocol

from .common import CAP, S64, QAError, canon_no_lf, loads_strict
from .local_sanitizer import privacy_task

if TYPE_CHECKING:
    from .planner.sanitizer import LocalPseudonymVault


class PrivacySession(Protocol):
    def sanitize(self, packet: dict, *, native_action: str = "continue") -> object: ...


class CleanVerifier(Protocol):
    def __call__(self, packet: dict, *, policy=None, native_action: str = "continue") -> None: ...


class PrivacyRefusal(QAError):
    """Only product-authored messages may cross a failed privacy boundary."""

    def __init__(self, message):
        super().__init__(message, code="outbound_privacy_refused")


def _validate_json(value):
    if type(value) is dict:
        for key, item in value.items():
            if type(key) is not str:
                raise TypeError
            _validate_json(item)
    elif type(value) is list:
        for item in value:
            _validate_json(item)
    elif value is not None and type(value) not in (str, bool, int, float):
        raise TypeError


def _snapshot(value):
    try:
        _validate_json(value)
        return canon_no_lf(value)
    except (ValueError, TypeError, RecursionError, OverflowError):
        raise PrivacyRefusal("privacy boundary requires bounded, UTF-8 JSON") from None


# These channels need their own reader and grant. QA only sends inline JSON.
_OPAQUE_CHANNELS = frozenset({
    "attachment", "attachments", "file_attachment", "file_attachments",
    "file_id", "file_url", "image_url", "inline_data", "workspace_mount",
})

# QA's HTTP planner offers no executable tool loop. Tool declarations or calls
# cannot cross a protected or route-bounded planner send boundary.
_UNSUPPORTED_TOOLS = frozenset({
    "tools", "tool_choice", "tool_definitions", "tool_calls",
    "functions", "function_call", "mcp_servers", "executable_tools",
})


def _check_inline(value):
    if isinstance(value, dict):
        for k, v in value.items():
            norm = k.lower().replace("-", "_")
            if norm in _OPAQUE_CHANNELS and v is not None:
                raise PrivacyRefusal("planner attachments need a separately verified reader")
            if norm in _UNSUPPORTED_TOOLS and v is not None:
                raise PrivacyRefusal("unsupported tool channel is refused on protected QA planner boundary")
            _check_inline(v)
    elif isinstance(value, list):
        for item in value:
            _check_inline(item)


@dataclass(repr=False)
class _Boundary:
    session: PrivacySession
    require_clean: CleanVerifier
    authorize: Callable[[str, str], bool]
    binding_sha256: str
    policy: object
    planner_vault: LocalPseudonymVault
    closed: bool = False

    def authorize_destination(self, kind, destination):
        if self.closed or current_privacy() is not self:
            raise PrivacyRefusal("privacy task binding is no longer active")
        try:
            approved = self.authorize(kind, destination)
        except Exception:
            raise PrivacyRefusal("privacy destination authorization failed") from None
        if approved is not True:
            raise PrivacyRefusal("privacy destination is no longer authorized")

    def project(self, packet):
        if self.closed or current_privacy() is not self:
            raise PrivacyRefusal("privacy task binding is no longer active")
        # Snapshot both sides of the callback. The backend may mutate the
        # detached input or retain its output, neither aliases QA's send.
        raw = _snapshot(packet)
        _check_inline(packet)
        try:
            projection = self.session.sanitize(loads_strict(raw), native_action="continue")
        except Exception:
            raise PrivacyRefusal("local privacy projection failed") from None
        frozen = _snapshot(projection)
        if len(frozen) > CAP:
            raise PrivacyRefusal("local privacy projection exceeds the byte limit")
        result = loads_strict(frozen)
        if (type(result) is not dict or result.keys() != packet.keys()
                or type(result.get("system_prompt")) is not str
                or type(result.get("projected_input")) is not dict
                or type(result.get("qualified_skills")) is not list
                or any(type(skill) is not str for skill in result["qualified_skills"])
                or ("repair_diagnostic" in packet and type(result["repair_diagnostic"]) is not dict)):
            raise PrivacyRefusal("privacy projection changed the planner packet contract")
        _check_inline(result)
        return result

    def verify(self, kind, destination, payload) -> bytes:
        if current_privacy() is not self:
            raise PrivacyRefusal("privacy task binding changed")
        artifact = {"surface": kind, "destination": destination, "payload": payload}
        frozen = _snapshot(artifact)
        self.authorize_destination(kind, destination)
        # The decoded copy retains the exact logical structure, including
        # nested strings and keys. The caller keeps the immutable wire bytes.
        detached = loads_strict(frozen)
        try:
            approved = self.require_clean(detached, policy=self.policy, native_action="continue")
        except Exception:
            raise PrivacyRefusal("final local privacy verification failed") from None
        if approved is not None:
            raise PrivacyRefusal("final local privacy verification returned an invalid decision")
        self.authorize_destination(kind, destination)
        if _snapshot(detached) != frozen or _snapshot(artifact) != frozen:
            raise PrivacyRefusal("payload changed during final privacy verification")
        return _snapshot(detached["payload"])


_active: ContextVar[_Boundary | None] = ContextVar("qa_outbound_privacy", default=None)
_SHARED_ARTIFACT = "qa-shared-artifact"


def current_privacy():
    return _active.get()


@contextmanager
def outbound_privacy(session: PrivacySession, require_clean: CleanVerifier, *,
                     authorize: Callable[[str, str], bool], binding_sha256: str, policy=None):
    """Bind an already-entered local session for one task.

    The host supplies immutable policy and an opaque binding digest it changes
    whenever the privacy contract, verifier or admitted grant changes.
    """
    if _active.get() is not None:
        raise PrivacyRefusal("nested outbound privacy bindings are unsupported")
    if (not callable(getattr(session, "sanitize", None)) or not callable(require_clean)
            or not callable(authorize) or not isinstance(binding_sha256, str)
            or not S64.fullmatch(binding_sha256)):
        raise PrivacyRefusal("invalid outbound privacy binding")
    from .planner.sanitizer import LocalPseudonymVault

    vault = LocalPseudonymVault(unlinkable=True)
    boundary = _Boundary(session, require_clean, authorize, binding_sha256, policy, vault)
    token = _active.set(boundary)
    try:
        with privacy_task():
            yield
    finally:
        boundary.closed = True
        vault.clear()
        _active.reset(token)


def check_unsupported_tools(value):
    """Refuse unsupported tool loop declarations across all QA planner sends."""
    if isinstance(value, dict):
        for k, v in value.items():
            if isinstance(k, str) and k.lower().replace("-", "_") in _UNSUPPORTED_TOOLS and v is not None:
                if current_privacy() is not None:
                    raise PrivacyRefusal("unsupported tool channel is refused on protected QA planner boundary")
                raise QAError(
                    "unsupported tool channel is refused on QA planner boundary",
                    code="route_boundary_hold",
                )
            check_unsupported_tools(v)
    elif isinstance(value, list):
        for item in value:
            check_unsupported_tools(item)


def check_model_input(packet):
    """Refuse opaque inputs before native casting, hashing or request assembly."""
    _snapshot(packet)
    _check_inline(packet)


def check_route_input(packet):
    """Refuse opaque inputs and unsupported tools on a route-bounded send.

    Preserves `PrivacyRefusal` whenever outbound privacy is active so privacy
    signals are never downgraded to a generic route-boundary error.
    """
    if current_privacy() is not None:
        check_model_input(packet)
        return
    try:
        check_model_input(packet)
    except PrivacyRefusal as exc:
        raise QAError(str(exc), code="route_boundary_hold") from None


def authorize_artifact(kind, *, destination=_SHARED_ARTIFACT):
    """Recheck the grant when an intervening artifact operation precedes a write."""
    privacy = current_privacy()
    if privacy is not None:
        privacy.authorize_destination(kind, destination)


def screen_artifact(kind, data: bytes, *, text=False, destination=_SHARED_ARTIFACT):
    """Check rendered evidence. The verifier sees a string for text, JSON for other surfaces."""
    privacy = current_privacy()
    if privacy is None:
        return
    if type(data) is not bytes:
        raise PrivacyRefusal("privacy verification requires immutable artifact bytes")
    if len(data) > CAP:
        raise PrivacyRefusal("outward QA artifact exceeds the byte limit")
    try:
        value = data.decode("utf-8") if text else loads_strict(data)
    except (QAError, UnicodeError):
        raise PrivacyRefusal("outward QA artifact is not verifiable UTF-8") from None
    # Compare the strict interpretation of the exact bytes with the value
    # approved by the verifier. Original JSON formatting and text are retained.
    rendered = _snapshot(value)
    if privacy.verify(kind, destination, value) != rendered:
        raise PrivacyRefusal("rendered artifact differs from the privacy-verified payload")
