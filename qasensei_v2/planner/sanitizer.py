"""Local/offline per-call sanitization and task-scoped pseudonymization (#63).

Enforces:
- 100% offline stdlib processing; never sends raw text to an external service.
- Task-scoped opaque placeholders preserving relationships within a task while
  keeping the reverse mapping strictly in local memory (never serialized,
  logged, or included in model packets, diagnostics, or exported receipts).
- Whole-field replacement when a field name denotes sensitive material or a
  value cannot be safely isolated.
- Continue-with-sanitized-remainder by default: detection alone does NOT hold.
- Fail-closed on sanitizer error or unavailable backend: NEVER fall back to
  transmitting unsanitized text.
- Pluggable backend registry compatible with Daybreak or other external local
  security modules without duplicating or bypassing independent restrictions.
"""
from __future__ import annotations

from copy import deepcopy
import importlib
import importlib.util
import re
import secrets
from typing import Any, Callable, Protocol

from ..common import QAError

SANITIZER_POLICY_ID = "qa-local-sanitize/1.0"
BUILTIN_SANITIZER_ID = "builtin-local/1"
BUILTIN_SANITIZER_VERSION = "1.0.0"

SANITIZATION_CATEGORIES = (
    "api_keys_and_tokens",
    "private_keys",
    "connection_strings",
    "pii_email",
    "pii_phone",
    "pii_ssn_gov_id",
    "pii_credit_card",
    "sensitive_field_names",
)

_SENSITIVE_FIELD_NAMES = frozenset({
    "password",
    "passwd",
    "passphrase",
    "secret",
    "client_secret",
    "api_key",
    "apikey",
    "token",
    "access_token",
    "refresh_token",
    "auth_token",
    "private_key",
    "cookie",
    "set_cookie",
    "authorization",
    "raw_credentials",
    "credentials",
    "ssn",
    "social_security_number",
    "credit_card",
    "card_number",
    "cvv",
    "bearer",
})

_PRIVATE_KEY_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----"
)
_CONN_STR_RE = re.compile(
    r"\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|amqp|mssql)://[^\s'\"<>]+",
    re.IGNORECASE,
)
_BEARER_RE = re.compile(r"\bBearer\s+[A-Za-z0-9._\-]{12,}\b", re.IGNORECASE)
_JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_\-]{8,}\.eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\b")
_API_KEY_RE = re.compile(
    r"\b(?:"
    r"gh[pousr]_[A-Za-z0-9]{20,}|"
    r"github_pat_[A-Za-z0-9_]{22,}|"
    r"sk-(?:proj-|ant-)?[A-Za-z0-9_\-]{16,}|"
    r"AKIA[0-9A-Z]{16}|"
    r"xox[baprs]-[A-Za-z0-9\-]{16,}|"
    r"AIza[0-9A-Za-z_\-]{30,}"
    r")\b"
)
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b")
_SSN_RE = re.compile(r"\b(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b")
_PHONE_RE = re.compile(
    r"(?<!\w)(?:\+1[\s\-.]?)?\(?[2-9]\d{2}\)?[\s\-.][2-9]\d{2}[\s\-.]\d{4}(?!\w)"
)
_CC_CANDIDATE_RE = re.compile(r"(?<![A-Za-z0-9])\d(?:[ \-]?\d){12,18}(?![A-Za-z0-9])")


def _luhn_valid(digits: str) -> bool:
    if not digits.isdigit() or len(digits) < 13 or len(digits) > 19:
        return False
    total = 0
    reverse = digits[::-1]
    for idx, ch in enumerate(reverse):
        num = ord(ch) - 48
        if idx % 2 == 1:
            num *= 2
            if num > 9:
                num -= 9
        total += num
    return total % 10 == 0


class LocalPseudonymVault:
    """In-memory task-scoped mapping from sensitive literals to opaque placeholders.

    The original-value dictionary is intentionally kept private and never
    exposed through `__repr__`, serialization, or summary helpers.
    """

    def __init__(self, task_id: str = "default", *, unlinkable: bool = False) -> None:
        self._task_id = task_id
        # A letter-only scope cannot be read as a phone or card number
        # when the final request is independently screened.
        self._scope = ""
        if unlinkable:
            self._scope = "_" + secrets.token_hex(8).translate(str.maketrans("0123456789", "ghijklmnop"))
        self._map: dict[tuple[str, str], str] = {}
        self._counters: dict[str, int] = {}

    def placeholder(self, category: str, original: str) -> str:
        key = (category, original)
        existing = self._map.get(key)
        if existing is not None:
            return existing
        count = self._counters.get(category, 0) + 1
        self._counters[category] = count
        token = f"[{category.upper()}_{count}{self._scope}]"
        self._map[key] = token
        return token

    def field_placeholder(self, category: str = "SENSITIVE") -> str:
        key_cat = f"FIELD_{category.upper()}"
        count = self._counters.get(key_cat, 0) + 1
        self._counters[key_cat] = count
        return f"[REDACTED_FIELD:{category.upper()}_{count}{self._scope}]"

    def mapping_count(self) -> int:
        """Return only the count of distinct pseudonymized entries."""
        return len(self._map)

    def clear(self) -> None:
        """Drop all retained in-memory mappings at end of task."""
        self._map.clear()
        self._counters.clear()

    def __repr__(self) -> str:
        return f"<LocalPseudonymVault task={self._task_id!r} entries={len(self._map)}>"


class SanitizerBackend(Protocol):
    """Protocol for local/offline sanitizer implementations (incl. Daybreak seam)."""

    sanitizer_id: str
    sanitizer_version: str

    def sanitize_packet(self, packet: dict, *, vault: LocalPseudonymVault | None = None) -> tuple[dict, dict]:
        ...


class BuiltinLocalSanitizer:
    """Offline stdlib pattern + whole-field sanitizer (`builtin-local/1`)."""

    sanitizer_id = BUILTIN_SANITIZER_ID
    sanitizer_version = BUILTIN_SANITIZER_VERSION

    def __init__(
        self,
        *,
        policy_id: str = SANITIZER_POLICY_ID,
        vault: LocalPseudonymVault | None = None,
        compose_external_local: bool = False,
    ) -> None:
        self.policy_id = policy_id
        self._default_vault = vault
        self.compose_external_local = bool(compose_external_local)

    def _sanitize_text(
        self,
        text: str,
        vault: LocalPseudonymVault,
        counts: dict[str, int],
    ) -> str:
        def replace_match(category: str):
            def _sub(match: re.Match[str]) -> str:
                counts["replacements"] += 1
                return vault.placeholder(category, match.group(0))
            return _sub

        def replace_cc(match: re.Match[str]) -> str:
            raw = match.group(0)
            digits = "".join(ch for ch in raw if ch.isdigit())
            if _luhn_valid(digits):
                counts["replacements"] += 1
                return vault.placeholder("CREDIT_CARD", digits)
            return raw

        out = _PRIVATE_KEY_RE.sub(replace_match("PRIVATE_KEY"), text)
        out = _CONN_STR_RE.sub(replace_match("CONNECTION_STRING"), out)
        out = _JWT_RE.sub(replace_match("TOKEN"), out)
        out = _BEARER_RE.sub(replace_match("TOKEN"), out)
        out = _API_KEY_RE.sub(replace_match("SECRET"), out)
        out = _SSN_RE.sub(replace_match("GOV_ID"), out)
        out = _CC_CANDIDATE_RE.sub(replace_cc, out)
        out = _EMAIL_RE.sub(replace_match("EMAIL"), out)
        out = _PHONE_RE.sub(replace_match("PHONE"), out)
        return out

    def _sanitize_value(
        self,
        value: Any,
        vault: LocalPseudonymVault,
        counts: dict[str, int],
    ) -> Any:
        if isinstance(value, str):
            return self._sanitize_text(value, vault, counts)
        if isinstance(value, (list, tuple)):
            return [self._sanitize_value(item, vault, counts) for item in value]
        if isinstance(value, dict):
            result: dict[str, Any] = {}
            for key, val in value.items():
                if isinstance(key, str) and key.lower() in _SENSITIVE_FIELD_NAMES:
                    if val is None or val == "":
                        result[key] = val
                    elif isinstance(val, str) and val.startswith("[REDACTED_FIELD:"):
                        result[key] = val
                    else:
                        counts["fields_replaced"] += 1
                        result[key] = vault.field_placeholder(key)
                    continue
                result[key] = self._sanitize_value(val, vault, counts)
            return result
        if value is None or isinstance(value, (bool, int, float)):
            return value
        if isinstance(value, (bytes, bytearray)):
            return vault.field_placeholder("BINARY")
        return str(value)

    def sanitize_packet(
        self,
        packet: dict,
        *,
        vault: LocalPseudonymVault | None = None,
    ) -> tuple[dict, dict]:
        if not isinstance(packet, dict):
            raise QAError("outbound packet must be an object", code="sanitization_failed")
        active_vault = vault or self._default_vault or LocalPseudonymVault()
        counts = {"replacements": 0, "fields_replaced": 0}
        sanitized = self._sanitize_value(packet, active_vault, counts)
        categories = list(SANITIZATION_CATEGORIES)
        # Explicit opt-in composition with cross-repo sensei-local-sanitizer/1 (PR #66);
        # never alters default behavior based on ambient installation state.
        if self.compose_external_local and importlib.util.find_spec("qasensei_v2.local_sanitizer") is not None:
            try:
                ext_mod = importlib.import_module("qasensei_v2.local_sanitizer")
                ext_sanitizer = ext_mod.active_sanitizer()
                sanitized, ext_rep, ext_rem = ext_sanitizer.project(sanitized)
                counts["replacements"] += int(ext_rep)
                counts["fields_replaced"] += int(ext_rem)
                categories.append("external_local_sanitizer")
            except Exception as exc:
                raise QAError(
                    f"composed qasensei_v2.local_sanitizer failed: {exc}",
                    code="sanitization_failed",
                ) from exc
        changed = counts["replacements"] > 0 or counts["fields_replaced"] > 0
        summary = {
            "policy_id": self.policy_id,
            "sanitizer_id": self.sanitizer_id,
            "sanitizer_version": self.sanitizer_version,
            "categories_checked": categories,
            "replacements_count": counts["replacements"],
            "fields_replaced_count": counts["fields_replaced"],
            "status": "applied" if changed else "clean",
        }
        return sanitized, summary


_REGISTRY: dict[str, Callable[[], SanitizerBackend]] = {
    BUILTIN_SANITIZER_ID: BuiltinLocalSanitizer,
}


def register_sanitizer_backend(
    backend_id: str,
    factory: Callable[[], SanitizerBackend],
) -> None:
    """Register an external local sanitizer backend (e.g. Daybreak adapter)."""
    if not isinstance(backend_id, str) or not backend_id:
        raise QAError("sanitizer backend_id must be a nonempty string", code="invalid_input")
    if not callable(factory):
        raise QAError("sanitizer factory must be callable", code="invalid_input")
    _REGISTRY[backend_id] = factory


def resolve_sanitizer(
    backend_id: str = BUILTIN_SANITIZER_ID,
    *,
    vault: LocalPseudonymVault | None = None,
) -> Callable[[dict], tuple[dict, dict]]:
    """Resolve a local sanitizer callable by ID, failing closed if unavailable."""
    factory = _REGISTRY.get(backend_id)
    if factory is None:
        raise QAError(
            f"requested local sanitizer backend is unavailable: {backend_id!r}; "
            "refusing to transmit unsanitized text",
            code="sanitization_unavailable",
            details={"backend_id": backend_id},
        )
    try:
        backend = factory()
    except QAError:
        raise
    except Exception as exc:
        raise QAError(
            f"failed to initialize local sanitizer backend {backend_id!r}: {exc}",
            code="sanitization_unavailable",
            details={"backend_id": backend_id},
        ) from exc

    def _run(packet: dict) -> tuple[dict, dict]:
        return backend.sanitize_packet(packet, vault=vault)

    return _run


# Authorized external outbound evaluator registry (e.g. Daybreak exact-request
# evaluation seam, #63). Never sends traffic anywhere by itself; callers or
# hosts register an authorized local evaluator callable and opt in via
# `evaluator_id` or environment/policy. Fails closed when a requested evaluator
# is unavailable or rejects an outgoing request.
_EVALUATORS: dict[str, Callable[[dict], dict]] = {}


def register_outbound_evaluator(
    evaluator_id: str,
    evaluator_fn: Callable[[dict], dict],
) -> None:
    """Register an authorized outbound request evaluator (e.g. Daybreak)."""
    if not isinstance(evaluator_id, str) or not evaluator_id:
        raise QAError("evaluator_id must be a nonempty string", code="invalid_input")
    if not callable(evaluator_fn):
        raise QAError("evaluator_fn must be callable", code="invalid_input")
    _EVALUATORS[evaluator_id] = evaluator_fn


def unregister_outbound_evaluator(evaluator_id: str) -> None:
    """Remove a previously registered outbound request evaluator."""
    _EVALUATORS.pop(evaluator_id, None)


def list_outbound_evaluators() -> list[str]:
    """Return sorted IDs of registered outbound request evaluators."""
    return sorted(_EVALUATORS.keys())


def evaluate_outbound_request(
    request_context: dict,
    *,
    evaluator_id: str | None = None,
    required: bool = False,
) -> dict:
    """Evaluate an exact serialized outgoing request via an authorized evaluator.

    `request_context` includes `context_kind` (`"initial"`, `"repair"`, or
    `"retained_evidence"`), `stage`, `route`, `messages` (or sanitized bytes),
    and `sanitization` metadata. Returns `{"status": "not_configured"}` when no
    evaluator is registered and `required=False`; fails closed otherwise.
    """
    if not isinstance(request_context, dict):
        raise QAError("request_context must be an object", code="outbound_evaluation_failed")
    target_id = evaluator_id
    if target_id is None:
        if not _EVALUATORS:
            if required:
                raise QAError(
                    "required outbound evaluator is not configured",
                    code="outbound_evaluator_unavailable",
                )
            return {"status": "not_configured", "evaluator_id": None, "allowed": True}
        if len(_EVALUATORS) > 1:
            raise QAError(
                "multiple outbound evaluators registered; specify evaluator_id explicitly",
                code="outbound_evaluator_ambiguous",
                details={"registered": sorted(_EVALUATORS.keys())},
            )
        target_id = next(iter(_EVALUATORS))
    fn = _EVALUATORS.get(target_id)
    if fn is None:
        raise QAError(
            f"requested outbound evaluator is unavailable: {target_id!r}",
            code="outbound_evaluator_unavailable",
            details={"evaluator_id": target_id},
        )
    try:
        decision = fn(deepcopy(request_context))
    except QAError:
        raise
    except Exception as exc:
        raise QAError(
            f"outbound evaluator {target_id!r} failed: {exc}",
            code="outbound_evaluation_failed",
            details={"evaluator_id": target_id},
        ) from exc
    if not isinstance(decision, dict) or type(decision.get("allowed")) is not bool:
        raise QAError(
            f"outbound evaluator {target_id!r} returned invalid decision object",
            code="outbound_evaluation_failed",
            details={"evaluator_id": target_id},
        )
    if not decision["allowed"]:
        raise QAError(
            f"outbound request rejected by evaluator {target_id!r}: {decision.get('reason', 'blocked')}",
            code="outbound_request_rejected",
            details={"evaluator_id": target_id, "reason": decision.get("reason")},
        )
    return {
        "status": "approved",
        "evaluator_id": target_id,
        "allowed": True,
        "findings": list(decision.get("findings") or []),
    }


def evaluate_retained_evidence_bytes(
    raw_bytes: bytes,
    *,
    evaluator_id: str | None = None,
    required: bool = False,
) -> tuple[bytes, dict]:
    """Sanitize retained evidence bytes locally and route through the outbound evaluator seam."""
    from ..common import sanitize_bytes

    sanitized = sanitize_bytes(raw_bytes)
    text = sanitized.decode("utf-8", errors="replace")
    result = evaluate_outbound_request(
        {
            "context_kind": "retained_evidence",
            "stage": "evidence_retention",
            "payload_text": text,
            "byte_length": len(sanitized),
        },
        evaluator_id=evaluator_id,
        required=required,
    )
    return sanitized, result
