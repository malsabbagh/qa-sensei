"""Local, task-scoped projection of model-bound text. No network or retained map.

This is a best-effort recognizer, not proof that arbitrary text has no private data.
Callers must project every provider-visible surface and keep original identity and
source evidence separate from the projected request.
"""

from __future__ import annotations

import hashlib
import hmac
import ipaddress
import re
import secrets
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass
from typing import Any, Iterator

VERSION = "sensei-local-sanitizer/1"
_REMOVED = "[SENSEI_FIELD_REMOVED]"
_ALREADY_REDACTED = re.compile(
    r"^\[(?:REDACTED|SENSEI_PRIVATE_[0-9a-f]{16}|SENSEI_FIELD_REMOVED)\]$"
)
_SENTINEL_PREFIX = re.compile(
    r"^\[(?:REDACTED|SENSEI_PRIVATE_[0-9a-f]{16}|SENSEI_FIELD_REMOVED)\](?=$|[\s,'\";}\)\]])"
)
_EMAIL = re.compile(r"(?i)\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b")
_PHONE = re.compile(r"(?<!\w)(?:\+\d{1,3}[ .-]?)?\(?\d{3}\)?[ .-]?\d{3}[ .-]?\d{4}\b")
_IPV4 = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_CARD = re.compile(r"(?<!\d)(?:\d[ -]?){12,18}\d(?!\d)")
_AWS = re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b")
_GITHUB = re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b")
_JWT = re.compile(r"\beyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\b")
_PEM = re.compile(
    r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----.*?-----END (?:RSA |EC |OPENSSH )?PRIVATE KEY-----",
    re.DOTALL,
)
_ASSIGNMENT = re.compile(
    r"(?i)\b(?:api[_ -]?key|access[_ -]?token|auth[_ -]?token|token|password|passwd|secret|client[_ -]?secret|cookie)\b"
    r"['\"]?\s*[:=]\s*['\"]?(?P<value>[^\s,'\";}]+)"
)
_BEARER = re.compile(r"(?i)\b(?:bearer|basic)\s+(?P<value>[A-Za-z0-9._~+/=-]{8,})")
_ADDRESS = re.compile(
    r"\b\d{1,5}\s+[A-Z][A-Za-z0-9. ]{4,90}(?:,\s*[A-Z][A-Za-z. ]{1,60}){1,3}\b"
)
_PERSON = re.compile(r"\b[A-Z][a-z]{2,}\s+[A-Z][a-z]{2,}\b")
_AMBIGUOUS = re.compile(
    r"(?i)\b(?:api[_ -]?key|access[_ -]?token|token|password|passwd|secret|ssn|social security|private key|date of birth|home address|customer id)\b['\"]?\s*[:=]"
)
_SENSITIVE_KEYS = re.compile(
    r"(?i)(?:^|[_ -])(?:password|passwd|token|secret|credential|ssn|birth|address|customer[_ -]?id|private[_ -]?key)(?:$|[_ -])"
)


def _has_unredacted_ambiguous(value: str, spans: list[tuple[int, int]]) -> bool:
    for match in _AMBIGUOUS.finditer(value):
        pos = match.end()
        while pos < len(value) and value[pos] in " \t'\"":
            pos += 1
        if _SENTINEL_PREFIX.match(value[pos:]):
            continue
        if any(start <= pos < end for start, end in spans):
            continue
        return True
    return False


def _luhn(value: str) -> bool:
    digits = [int(c) for c in value if c.isdigit()]
    if not 13 <= len(digits) <= 19:
        return False
    total = 0
    for i, digit in enumerate(reversed(digits)):
        if i % 2:
            digit *= 2
            if digit > 9:
                digit -= 9
        total += digit
    return total % 10 == 0


@dataclass(frozen=True)
class Projection:
    text: str
    replacements: int
    removed_fields: int


class LocalSanitizer:
    """One instance per task; mapping and HMAC key never leave this process."""

    def __init__(self) -> None:
        self._key = secrets.token_bytes(32)
        self._labels: dict[str, str] = {}

    def _label(self, original: str) -> str:
        label = self._labels.get(original)
        if label is None:
            digest = hmac.new(
                self._key, original.encode("utf-8"), hashlib.sha256
            ).hexdigest()[:16]
            label = f"[SENSEI_PRIVATE_{digest}]"
            self._labels[original] = label
        return label

    @staticmethod
    def _spans(value: str) -> list[tuple[int, int]]:
        spans: list[tuple[int, int]] = []
        for pattern in (_EMAIL, _PHONE, _AWS, _GITHUB, _JWT, _PEM, _ADDRESS, _PERSON):
            spans.extend((m.start(), m.end()) for m in pattern.finditer(value))
        for match in _IPV4.finditer(value):
            try:
                ipaddress.IPv4Address(match.group())
            except ipaddress.AddressValueError:
                continue
            spans.append(match.span())
        spans.extend(m.span() for m in _CARD.finditer(value) if _luhn(m.group()))
        for pattern in (_ASSIGNMENT, _BEARER):
            for match in pattern.finditer(value):
                if _ALREADY_REDACTED.fullmatch(match.group("value")):
                    continue
                spans.append(match.span("value"))
        # Prefer the longest containing span so a full address or key replaces
        # nested name-like words. Keep adjacent independent values separate.
        accepted: list[tuple[int, int]] = []
        for start, end in sorted(
            spans, key=lambda span: (span[0], -(span[1] - span[0]))
        ):
            if not accepted or start >= accepted[-1][1]:
                accepted.append((start, end))
            elif end > accepted[-1][1]:
                accepted[-1] = (accepted[-1][0], end)
        return accepted

    def text(self, value: str, *, field_name: str = "") -> Projection:
        if not isinstance(value, str):
            raise TypeError("model-bound field must be text")
        try:
            value.encode("utf-8")
        except UnicodeError:
            return Projection(_REMOVED + "\n" * value.count("\n"), 0, 1)
        if _SENSITIVE_KEYS.search(field_name):
            return Projection(_REMOVED + "\n" * value.count("\n"), 0, 1)
        for match in _ASSIGNMENT.finditer(value):
            if _ALREADY_REDACTED.fullmatch(match.group("value")):
                continue
            # An unquoted value followed by another bare word cannot be
            # isolated reliably. Remove its containing field.
            tail = value[match.end("value") :].split("\n", 1)[0]
            if tail.startswith(" ") and re.match(r"\s+[A-Za-z0-9_]+", tail):
                return Projection(_REMOVED + "\n" * value.count("\n"), 0, 1)
        spans = self._spans(value)
        if _has_unredacted_ambiguous(value, spans):
            return Projection(_REMOVED + "\n" * value.count("\n"), 0, 1)
        result: list[str] = []
        cursor = 0
        for start, end in spans:
            result.append(value[cursor:start])
            original = value[start:end]
            result.append(self._label(original) + "\n" * original.count("\n"))
            cursor = end
        result.append(value[cursor:])
        return Projection("".join(result), len(spans), 0)

    def project(self, value: Any, *, field_name: str = "") -> tuple[Any, int, int]:
        """Project model data while preserving object/list shape and field names."""
        if isinstance(value, str):
            result = self.text(value, field_name=field_name)
            return result.text, result.replacements, result.removed_fields
        if isinstance(value, list):
            list_rows = [self.project(item, field_name=field_name) for item in value]
            return (
                [row[0] for row in list_rows],
                sum(row[1] for row in list_rows),
                sum(row[2] for row in list_rows),
            )
        if isinstance(value, dict):
            projected: dict[str, Any] = {}
            replacements = removed = 0
            for key, item in value.items():
                if not isinstance(key, str):
                    raise TypeError("model-bound object keys must be text")
                projected_key = self.text(key)
                projected_value, value_replacements, value_removed = self.project(
                    item, field_name=key
                )
                projected[projected_key.text] = projected_value
                replacements += projected_key.replacements + value_replacements
                removed += projected_key.removed_fields + value_removed
            return projected, replacements, removed
        return value, 0, 0


_active: ContextVar[LocalSanitizer | None] = ContextVar(
    "sensei_local_sanitizer", default=None
)


def active_sanitizer() -> LocalSanitizer:
    """Return the current task session, creating one for direct library callers."""
    current = _active.get()
    if current is None:
        current = LocalSanitizer()
        _active.set(current)
    return current


@contextmanager
def privacy_task() -> Iterator[LocalSanitizer]:
    """Isolate opaque labels when a CLI or host starts a new logical task."""
    current = LocalSanitizer()
    token = _active.set(current)
    try:
        yield current
    finally:
        _active.reset(token)
