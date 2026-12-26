"""Isolated browser journey profile runner (`browser-journey/1`) for QA-Sensei v2.

Pure stdlib at import time; Playwright is imported lazily only inside
`PlaywrightChromiumDriver` so offline verification, planning, and tests run
without browser binaries installed.
"""
from copy import deepcopy
import importlib.util
import json
from pathlib import Path
import platform as _platform
import re
import shutil
import socketserver
import struct
import tempfile
import threading
import time
from typing import Protocol, runtime_checkable
import urllib.error
import urllib.parse
import urllib.request
import zlib

from ..common import (
    MAX_CAPTURES, MAX_CAPTURE_BYTES, MAX_CAPTURE_TOTAL_BYTES, MAX_CHECKS,
    QAError, S64, canon_no_lf, counts_of, normalized_sha, now_iso,
    safe_rel, sanitize_bytes, sha256_bytes, valid_loopback_origin, write_atomic,
)
from ..contracts import validate_v2
from ..lifecycle import LifecycleError, verify_handle_contract, verify_replacement_transition

PROFILE_ID = "browser-journey/1"
PROFILE_VERSION = "1.0.0"
QUALIFICATION_TARGET = "linux/amd64"
ACTION_TIMEOUT_MS = 5000
NAV_TIMEOUT_MS = 15000
PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"

ALLOWLISTED_ACTIONS = (
    "navigate", "fill", "submit_once", "assert_visible_text", "capture_id",
    "reload", "reopen_route", "replace_service", "close_context", "open_clean_context",
)
_ALLOWLISTED_ACTION_SET = frozenset(ALLOWLISTED_ACTIONS)
_FORBIDDEN_ACTION_KEYS = frozenset({
    "js", "javascript", "script", "eval", "evaluate", "expression", "function",
    "command", "cmd", "shell", "exec", "subprocess", "origin", "base_url",
    "host", "extension", "extensions", "user_data_dir", "persistent_profile", "profile_dir",
})
_FORBIDDEN_URL_SCHEMES = ("http://", "https://", "file://", "ws://", "wss://", "data:", "javascript:", "blob:", "//")
_SAFE_NOTE_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
_ABS_LOCAL_PATH = re.compile(r"(?:/Users/|/home/|/private/var/|/tmp/|/var/folders/)[^\s\"',;)]+")
_HEADER_SECRET = re.compile(r"(?i)((?:cookie|set-cookie|authorization|x-api-key|x-auth-token)\s*[:=]\s*)[^\r\n,;\"']+")

DEFAULT_ROUTES = {"health": "/health", "save": "/notes", "reopen": "/notes/{id}"}
DEFAULT_METHODS = ("GET", "HEAD", "POST")


class DriverError(QAError):
    """Typed error raised by browser or HTTP journey drivers."""


def probe_playwright():
    """Non-destructive probe for optional Playwright installation."""
    return importlib.util.find_spec("playwright") is not None


def detect_host_platform():
    sys_name = _platform.system().lower()
    machine = _platform.machine().lower()
    arch_map = {"x86_64": "amd64", "amd64": "amd64", "arm64": "arm64", "aarch64": "arm64"}
    return f"{sys_name}/{arch_map.get(machine, machine)}"


def build_profile_descriptor():
    """Build a schema-valid `profile-descriptor` for `browser-journey/1`."""
    has_pw = probe_playwright()
    host_plat = detect_host_platform()
    missing = []
    if not has_pw:
        missing.append("playwright_not_installed")
    if host_plat != QUALIFICATION_TARGET:
        missing.append(f"unqualified_platform:{host_plat}")
    return validate_v2("profile-descriptor", {
        "id": PROFILE_ID,
        "version": PROFILE_VERSION,
        "installed": has_pw,
        "qualified": bool(has_pw and host_plat == QUALIFICATION_TARGET),
        "available": has_pw,
        "supported_operations": ["plan", "run", "replay", "export", "verify"],
        "missing_prerequisites": missing,
        "effects": ["browser_automation", "loopback_http", "screenshot_capture", "bundle_write"],
        "limits": {
            "timeout_seconds_per_check": 120,
            "action_timeout_ms": ACTION_TIMEOUT_MS,
            "navigation_timeout_ms": NAV_TIMEOUT_MS,
            "max_checks": MAX_CHECKS,
            "max_captures": MAX_CAPTURES,
            "max_capture_bytes": MAX_CAPTURE_BYTES,
            "max_capture_total_bytes": MAX_CAPTURE_TOTAL_BYTES,
        },
        "platforms": [QUALIFICATION_TARGET],
    })


PROFILE_DESCRIPTOR = build_profile_descriptor()

PROFILE_SCHEMA_DEF = {
    "$schema": "https://json-schema.org/draft/2020-12/schema",
    "title": "QA-Sensei browser-journey/1 action and assertion record",
    "type": "object",
    "properties": {
        "profile_id": {"const": PROFILE_ID},
        "include_replace": {"type": "boolean"},
        "note_text": {"type": "string", "minLength": 1},
        "confirmation_text": {"type": "string", "minLength": 1},
        "routes": {
            "type": "object",
            "properties": {k: {"type": "string", "pattern": r"^/[^\\]*$"} for k in ("health", "save", "reopen")},
            "required": ["health", "save", "reopen"],
            "additionalProperties": False,
        },
        "actions": {
            "type": "array",
            "minItems": 1,
            "items": {
                "type": "object",
                "properties": {
                    "action": {"enum": list(ALLOWLISTED_ACTIONS)},
                    "route": {"type": "string", "pattern": r"^/[^\\]*$"},
                    "target": {"type": "string", "minLength": 1},
                    "value": {"type": "string"},
                },
                "required": ["action"],
                "additionalProperties": False,
            },
        },
        "reopen_assertion": {
            "type": "object",
            "properties": {
                "found": {"type": "boolean"},
                "same_id": {"type": "boolean"},
                "text": {"type": ["string", "null"]},
            },
            "required": ["found", "same_id", "text"],
            "additionalProperties": False,
        },
    },
    "required": ["profile_id", "include_replace", "note_text", "confirmation_text", "routes"],
    "additionalProperties": False,
}


def _sanitize_text(value, extra_secrets=()):
    if value is None:
        return ""
    text = value.decode("utf-8", errors="replace") if isinstance(value, (bytes, bytearray)) else str(value)
    scrubbed = sanitize_bytes(text.encode("utf-8")).decode("utf-8", errors="replace")
    scrubbed = _HEADER_SECRET.sub(r"\1[REDACTED]", scrubbed)
    scrubbed = _ABS_LOCAL_PATH.sub("[PATH_REDACTED]", scrubbed)
    for secret in extra_secrets:
        if isinstance(secret, str) and secret:
            scrubbed = scrubbed.replace(secret, "[REDACTED]")
    return scrubbed


def _validate_relative_route(route):
    if not isinstance(route, str) or not route.startswith("/"):
        raise QAError("route must be a relative path starting with '/'", code="invalid_route")
    low = route.lower()
    if any(tok in low for tok in ("://", "\\", "\x00", "\r", "\n")) or route.startswith("//"):
        raise QAError("route must not contain schemes, backslashes, or protocol-relative prefix", code="invalid_route")
    if any(seg == ".." for seg in route.split("?", 1)[0].split("#", 1)[0].split("/")):
        raise QAError("route must not contain '..' traversal segments", code="invalid_route")
    return route


def _is_valid_note_id(note_id):
    return isinstance(note_id, str) and bool(_SAFE_NOTE_ID.fullmatch(note_id))


def validate_journey_actions(actions):
    """Validate an action list against the strict browser-journey/1 allowlist."""
    if not isinstance(actions, list):
        raise QAError("actions must be a list", code="invalid_action")
    validated = []
    for idx, entry in enumerate(actions):
        spec = {"action": entry} if isinstance(entry, str) else entry
        if not isinstance(spec, dict):
            raise QAError(f"action entry {idx} must be string or object", code="invalid_action")
        bad_keys = sorted(set(spec.keys()) & _FORBIDDEN_ACTION_KEYS)
        if bad_keys:
            raise QAError(f"forbidden action field(s): {bad_keys}", code="forbidden_action_field", details={"index": idx, "fields": bad_keys})
        if spec.get("action") not in _ALLOWLISTED_ACTION_SET:
            raise QAError(f"disallowed action: {spec.get('action')!r}", code="disallowed_action", details={"index": idx})
        for key, val in spec.items():
            if key == "route":
                _validate_relative_route(val)
            elif key == "url":
                raise QAError("product-supplied url field is forbidden", code="forbidden_action_field")
            elif key in ("value", "target") and isinstance(val, str):
                if any(val.strip().lower().startswith(p) for p in _FORBIDDEN_URL_SCHEMES):
                    raise QAError(f"absolute or forbidden URL rejected in {key}", code="forbidden_action_value", details={"field": key})
        validated.append(deepcopy(spec))
    return validated


class OriginGuard:
    """Strict origin, route, method, and subresource containment guard."""

    def __init__(self, origin, *, allowed_routes=None, allowed_methods=DEFAULT_METHODS):
        if not valid_loopback_origin(origin):
            raise QAError("origin must be http://127.0.0.1:<port>", code="invalid_origin")
        self.origin = origin
        self.port = urllib.parse.urlsplit(origin).port
        self.allowed_methods = frozenset(m.upper() for m in allowed_methods)
        raw_routes = allowed_routes if allowed_routes is not None else tuple(DEFAULT_ROUTES.values())
        self._route_patterns = [self._compile_route(r) for r in raw_routes]
        self._violations = {}

    @staticmethod
    def _compile_route(route):
        _validate_relative_route(route)
        escaped = re.escape(route).replace(r"\{id\}", r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}")
        return re.compile(f"^{escaped}$")

    def _deny(self, reason):
        self._violations[reason] = self._violations.get(reason, 0) + 1
        return False, reason

    def violation_summary(self):
        return {"count": sum(self._violations.values()), "reasons": sorted(self._violations), "by_reason": dict(sorted(self._violations.items()))}

    def resolve_relative_url(self, route):
        return f"{self.origin}{_validate_relative_route(route)}"

    def check_request(self, url, method="GET", resource_type="document"):
        """Return `(allowed, reason)` without ever storing raw URLs or queries."""
        if not isinstance(url, str) or not url:
            return self._deny("empty_url")
        parsed = urllib.parse.urlsplit(url)
        scheme = (parsed.scheme or "").lower()
        if scheme in ("ws", "wss"):
            return self._deny("websocket_blocked")
        if scheme == "file":
            return self._deny("file_scheme_blocked")
        if scheme != "http":
            return self._deny("scheme_blocked")
        if parsed.hostname != "127.0.0.1":
            return self._deny("off_origin_host")
        try:
            port = parsed.port
        except ValueError:
            return self._deny("invalid_port")
        if port != self.port:
            return self._deny("alternate_port")
        if resource_type not in ("document", "fetch", "xhr"):
            return self._deny(f"subresource_blocked:{resource_type}")
        if (method or "").upper() not in self.allowed_methods:
            return self._deny("method_blocked")
        if not any(pat.fullmatch(parsed.path or "/") for pat in self._route_patterns):
            return self._deny("route_blocked")
        return True, None

    def check_redirect(self, location):
        if not isinstance(location, str) or not location:
            return self._deny("empty_redirect")
        target = urllib.parse.urljoin(f"{self.origin}/", location)
        allowed, reason = self.check_request(target, method="GET", resource_type="document")
        if not allowed:
            self._violations["redirect_blocked"] = self._violations.get("redirect_blocked", 0) + 1
            return False, f"redirect_blocked:{reason}"
        return True, None


def make_minimal_png(rgb=(30, 120, 90)):
    """Build a valid tiny 1x1 RGB PNG using pure stdlib."""
    def chunk(kind, data):
        crc = zlib.crc32(kind + data) & 0xFFFFFFFF
        return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", crc)

    ihdr = struct.pack(">IIBBBBB", 1, 1, 8, 2, 0, 0, 0)
    idat = zlib.compress(bytes([0, *rgb]))
    return PNG_SIGNATURE + chunk(b"IHDR", ihdr) + chunk(b"IDAT", idat) + chunk(b"IEND", b"")


def validate_capture_bytes(data, *, total_so_far=0, count_so_far=0):
    """Validate PNG header, IHDR sanity, and v2 capture size/count bounds."""
    if count_so_far >= MAX_CAPTURES:
        raise QAError("capture count limit exceeded", code="capture_count_limit")
    if not isinstance(data, (bytes, bytearray)) or not data:
        raise QAError("capture data must be nonempty bytes", code="invalid_capture")
    raw = bytes(data)
    if len(raw) > MAX_CAPTURE_BYTES or total_so_far + len(raw) > MAX_CAPTURE_TOTAL_BYTES:
        raise QAError("capture exceeds byte limit", code="oversized_capture")
    if len(raw) < 24 or not raw.startswith(PNG_SIGNATURE) or raw[12:16] != b"IHDR":
        raise QAError("capture is not a valid PNG image", code="invalid_png_capture")
    return sha256_bytes(raw), len(raw)


def _write_capture_png(captures_dir, capture_id, role, rel_path, png_bytes, *, optional=True, total_bytes=0, count=0):
    if not safe_rel(rel_path):
        raise QAError(f"unsafe capture rel_path: {rel_path!r}", code="unsafe_path")
    digest, size = validate_capture_bytes(png_bytes, total_so_far=total_bytes, count_so_far=count)
    root = Path(captures_dir).resolve()
    target = root / rel_path
    if target.parent.resolve() != root and root not in target.parent.resolve().parents:
        raise QAError("capture path escapes captures_dir", code="path_escape")
    target.parent.mkdir(parents=True, exist_ok=True)
    if target.is_symlink():
        raise QAError("capture target is a symlink", code="symlink_rejected")
    write_atomic(str(target), bytes(png_bytes), mode=0o600)
    return validate_v2("capture", {
        "capture_id": capture_id, "role": role, "rel_path": rel_path,
        "media_type": "image/png", "size": size, "sha256": digest, "optional": bool(optional),
    })


def _write_evidence_log(evidence_dir, raw_bytes, suffix):
    digest = sha256_bytes(raw_bytes)
    target = Path(evidence_dir) / f"{digest}.{suffix}"
    if not target.exists():
        write_atomic(str(target), raw_bytes, mode=0o600)
    return {"path": f"evidence/{digest}.{suffix}", "sha256": digest, "size": len(raw_bytes)}


@runtime_checkable
class BrowserDriver(Protocol):
    """Minimal browser automation seam for `browser-journey/1`."""
    def open_clean_context(self, origin, origin_guard, *, action_timeout_ms=ACTION_TIMEOUT_MS, nav_timeout_ms=NAV_TIMEOUT_MS): ...
    def close_context(self, context): ...
    def check_absent_state(self, context, route): ...
    def navigate(self, context, route): ...
    def fill(self, context, target, value): ...
    def submit_once(self, context, route): ...
    def reload_and_read(self, context, route, note_id): ...
    def reopen_and_lookup(self, context, route, note_id): ...
    def screenshot(self, context, role): ...
    def get_save_requests(self): ...
    def close(self): ...


class _RefusingWebSocketProxy(socketserver.TCPServer):
    """Close every accepted proxy connection immediately."""

    def __init__(self):
        thread = threading.Thread(target=self.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        super().__init__(("127.0.0.1", 0), socketserver.BaseRequestHandler)
        try:
            thread.start()
        except Exception:
            self.server_close()
            raise

    def close(self):
        try:
            self.shutdown()
        finally:
            self.server_close()


class PlaywrightChromiumDriver:
    """Real headless Chromium driver with lazy Playwright import and strict containment."""

    def __init__(self, *, trace=False):
        self._trace = bool(trace)
        self._pw = self._browser = None
        self._websocket_blocker = None
        self._startup_cleanup_error = None
        self._profile_dirs, self._contexts = [], []
        self._save_requests = 0

    def _ensure_started(self):
        if self._browser is not None:
            return
        if not probe_playwright():
            raise DriverError("playwright is not installed", code="playwright_not_installed")
        try:
            from playwright.sync_api import BrowserContext, sync_playwright
        except Exception as exc:
            raise DriverError("playwright failed to import", code="playwright_not_installed") from exc
        if not callable(getattr(BrowserContext, "route_web_socket", None)):
            raise DriverError("Playwright 1.48 or later is required for WebSocket routing", code="playwright_websocket_routing_unavailable")
        try:
            # Chromium uses its "other" proxy list for WebSockets, including
            # loopback destinations when the implicit bypass is disabled.
            self._websocket_blocker = _RefusingWebSocketProxy()
            port = self._websocket_blocker.server_address[1]
            self._pw = sync_playwright().start()
            self._browser = self._pw.chromium.launch(
                headless=True, chromium_sandbox=True,
                args=[
                    f"--proxy-server=http=direct://;https=direct://;socks=socks5://127.0.0.1:{port}",
                    "--proxy-bypass-list=<-loopback>",
                ],
            )
        except Exception as exc:
            self._startup_cleanup_error = self.close()["error"]
            raise DriverError("Chromium could not start with WebSocket blocking", code="browser_start_failed") from exc

    def open_clean_context(self, origin, origin_guard, *, action_timeout_ms=ACTION_TIMEOUT_MS, nav_timeout_ms=NAV_TIMEOUT_MS):
        self._ensure_started()
        profile_dir = tempfile.mkdtemp(prefix="qa-bj-profile-")
        self._profile_dirs.append(profile_dir)
        context = self._browser.new_context(
            service_workers="block", accept_downloads=False, bypass_csp=False, ignore_https_errors=False,
        )
        handle = {"context": context, "origin_guard": origin_guard, "profile_dir": profile_dir}
        self._contexts.append(handle)
        context.set_default_timeout(action_timeout_ms)
        context.set_default_navigation_timeout(nav_timeout_ms)

        def _route_handler(route):
            req = route.request
            if not origin_guard.check_request(req.url, req.method, req.resource_type)[0]:
                route.abort("blockedbyclient")
                return
            resp = route.fetch(max_redirects=0)
            if 300 <= resp.status < 400 and not origin_guard.check_redirect(resp.headers.get("location", ""))[0]:
                route.abort("blockedbyclient")
                return
            route.fulfill(response=resp)

        def _websocket_route_handler(route):
            if origin_guard.check_request(route.url, "GET", "websocket")[0]:
                route.connect_to_server()
            else:
                route.close(code=1008, reason="blocked by origin policy")

        try:
            context.route("**/*", _route_handler)
            context.route_web_socket("**/*", _websocket_route_handler)
        except Exception as exc:
            raise DriverError("browser origin routing could not be installed", code="browser_routing_unavailable") from exc
        page = context.new_page()
        page.on("popup", lambda popup: popup.close())
        handle["page"] = page
        return handle

    def close_context(self, context):
        if isinstance(context, dict):
            if context.get("context") is not None:
                context["context"].close()
            if context.get("profile_dir"):
                shutil.rmtree(context["profile_dir"], ignore_errors=True)
        return {"closed": True, "profile_removed": True}

    def check_absent_state(self, context, route):
        resp = context["page"].goto(context["origin_guard"].resolve_relative_url(route), wait_until="domcontentloaded")
        ok = bool(resp is not None and 200 <= resp.status < 400)
        return {"healthy": ok, "found": False, "error": None if ok else "unhealthy_start"}

    def navigate(self, context, route):
        context["page"].goto(context["origin_guard"].resolve_relative_url(route), wait_until="domcontentloaded")

    def fill(self, context, target, value):
        context["page"].locator(target).fill(value)

    def submit_once(self, context, route):
        page = context["page"]
        self._save_requests += 1
        page.locator('button[type="submit"], [data-testid="save-button"]').first.click()
        confirm = page.locator('[data-testid="confirmation"]').first.inner_text().strip()
        note_id = page.locator('[data-testid="note-id"]').first.inner_text().strip()
        return {"confirmation": confirm, "note_id": note_id, "save_requests": self._save_requests, "ack_lost": False, "error": None}

    @staticmethod
    def _read_note_dom(page, note_id):
        if page.locator('[data-testid="note-not-found"]').count() > 0:
            return {"found": False, "same_id": False, "id": None, "text": None, "error": None}
        got_id = page.locator('[data-testid="note-id"]').first.inner_text().strip()
        got_text = page.locator('[data-testid="note-text"]').first.inner_text().strip()
        return {"found": True, "same_id": got_id == note_id, "id": got_id, "text": got_text, "error": None}

    def reload_and_read(self, context, route, note_id):
        page = context["page"]
        page.goto(context["origin_guard"].resolve_relative_url(route.replace("{id}", note_id)), wait_until="domcontentloaded")
        page.reload(wait_until="domcontentloaded")
        return self._read_note_dom(page, note_id)

    def reopen_and_lookup(self, context, route, note_id):
        page = context["page"]
        page.goto(context["origin_guard"].resolve_relative_url(route.replace("{id}", note_id)), wait_until="domcontentloaded")
        return self._read_note_dom(page, note_id)

    def screenshot(self, context, role):
        return bytes(context["page"].screenshot(type="png", full_page=False))

    def get_save_requests(self):
        return self._save_requests

    def close(self):
        error = self._startup_cleanup_error
        self._startup_cleanup_error = None
        for ctx in list(self._contexts):
            try:
                self.close_context(ctx)
            except Exception as exc:
                error = _sanitize_text(exc)
        self._contexts.clear()
        for pdir in list(self._profile_dirs):
            shutil.rmtree(pdir, ignore_errors=True)
        self._profile_dirs.clear()
        for obj, meth in ((self._browser, "close"), (self._pw, "stop"), (self._websocket_blocker, "close")):
            if obj is not None:
                try:
                    getattr(obj, meth)()
                except Exception as exc:
                    error = error or _sanitize_text(exc)
        self._browser = self._pw = None
        self._websocket_blocker = None
        return {"closed": error is None, "profile_removed": error is None, "error": error}


class FakeBrowserDriver:
    """Deterministic BrowserDriver double with comprehensive fault injection."""

    def __init__(self, *, behavior="normal", note_id="note-001", confirmation="Saved", stored_text=None,
                 persist_across_replace=True, redirect_url=None, secret_marker=None, png_bytes=None, on_after_save=None):
        self.behavior = behavior
        self.note_id = note_id
        self.confirmation = confirmation
        self.stored_text = stored_text
        self.persist_across_replace = persist_across_replace
        self.redirect_url = redirect_url
        self.secret_marker = secret_marker
        self._png = png_bytes if png_bytes is not None else make_minimal_png()
        self.on_after_save = on_after_save
        self._ctx_seq = self.save_requests = 0
        self.contexts_opened, self.contexts_closed = [], []
        self._filled_text = self._saved_note = None
        self.closed = self.profile_removed = False

    def _guard_url(self, context, route, method, resource_type):
        guard = context["origin_guard"]
        allowed, reason = guard.check_request(guard.resolve_relative_url(route), method, resource_type)
        if not allowed:
            raise DriverError(f"origin violation: {reason}", code="origin_violation")
        return guard

    def open_clean_context(self, origin, origin_guard, *, action_timeout_ms=ACTION_TIMEOUT_MS, nav_timeout_ms=NAV_TIMEOUT_MS):
        if self.behavior == "browser_absent":
            raise DriverError("playwright is not installed", code="playwright_not_installed")
        self._ctx_seq += 1
        self.contexts_opened.append({"id": self._ctx_seq, "origin": origin})
        return {"id": self._ctx_seq, "origin": origin, "origin_guard": origin_guard, "cache": {}, "closed": False}

    def close_context(self, context):
        if self.behavior == "cleanup_refusal":
            return {"closed": False, "profile_removed": False, "error": "context_close_refused"}
        context["closed"] = True
        self.contexts_closed.append(context["id"])
        return {"closed": True, "profile_removed": True}

    def check_absent_state(self, context, route):
        if self.behavior == "browser_crash_arrange":
            raise DriverError("browser target crashed", code="browser_crashed")
        guard = self._guard_url(context, route, "GET", "document")
        if self.behavior == "off_origin_subresource" and self.redirect_url:
            guard.check_request(self.redirect_url, "GET", "image")
        return {"healthy": True, "found": False, "error": None}

    def navigate(self, context, route):
        guard = self._guard_url(context, route, "GET", "document")
        if self.behavior == "off_origin_redirect" and self.redirect_url:
            ok, reason = guard.check_redirect(self.redirect_url)
            if not ok:
                raise DriverError(f"redirect blocked: {reason}", code="origin_violation")

    def fill(self, context, target, value):
        if self.behavior == "missing_locator":
            raise DriverError("locator not found", code="missing_locator")
        self._filled_text = value

    def submit_once(self, context, route):
        self.save_requests += 1
        if self.behavior == "browser_crash_save":
            raise DriverError("browser crashed during submit", code="browser_crashed")
        self._guard_url(context, route, "POST", "fetch")
        if self.behavior == "ack_loss":
            return {"confirmation": None, "note_id": None, "save_requests": self.save_requests, "ack_lost": True, "error": "acknowledgement_lost"}
        text = self._filled_text if self.stored_text is None else self.stored_text
        self._saved_note = {"id": self.note_id, "text": text}
        context["cache"][self.note_id] = dict(self._saved_note)
        err = f"Authorization: Bearer {self.secret_marker}" if self.behavior == "secret_leak" and self.secret_marker else None
        if self.on_after_save is not None:
            self.on_after_save(self.note_id, text)
        return {
            "confirmation": "Error" if self.behavior == "wrong_confirmation" else self.confirmation,
            "note_id": self.note_id, "save_requests": self.save_requests, "ack_lost": False, "error": err,
        }

    def reload_and_read(self, context, route, note_id):
        if self.behavior == "browser_crash_reload":
            raise DriverError("browser crashed during reload", code="browser_crashed")
        if self.behavior == "stale_cached_success" and note_id in context["cache"]:
            c = context["cache"][note_id]
            return {"found": True, "same_id": True, "id": c["id"], "text": c["text"], "error": None}
        if self.behavior == "wrong_text":
            return {"found": True, "same_id": True, "id": note_id, "text": "CORRUPTED NOTE", "error": None}
        if self._saved_note is None:
            return {"found": False, "same_id": False, "id": None, "text": None, "error": None}
        return {"found": True, "same_id": self._saved_note["id"] == note_id, "id": self._saved_note["id"], "text": self._saved_note["text"], "error": None}

    def reopen_and_lookup(self, context, route, note_id):
        if self.behavior == "browser_crash_reopen":
            raise DriverError("browser crashed during reopen", code="browser_crashed")
        if self.behavior == "transport_error_reopen":
            return {"found": False, "same_id": False, "id": None, "text": None, "error": "connection_reset"}
        if self.behavior in ("not_found_reopen", "stale_cached_success") or not self.persist_across_replace:
            return {"found": False, "same_id": False, "id": None, "text": None, "error": None}
        if self.behavior == "wrong_text":
            return {"found": True, "same_id": True, "id": note_id, "text": "CORRUPTED NOTE", "error": None}
        self._guard_url(context, route.replace("{id}", note_id), "GET", "document")
        if self._saved_note is None:
            return {"found": False, "same_id": False, "id": None, "text": None, "error": None}
        return {"found": True, "same_id": self._saved_note["id"] == note_id, "id": self._saved_note["id"], "text": self._saved_note["text"], "error": None}

    def screenshot(self, context, role):
        return self._png

    def get_save_requests(self):
        return self.save_requests

    def close(self):
        if self.behavior == "cleanup_refusal":
            return {"closed": False, "profile_removed": False, "error": "driver_cleanup_refused"}
        self.closed = self.profile_removed = True
        return {"closed": True, "profile_removed": True, "error": None}


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class HttpJourneyDriver:
    """Optional pure-stdlib HTTP driver for real loopback notes services (no Playwright)."""

    def __init__(self, *, confirmation="Saved"):
        self._confirmation = confirmation
        self._opener = urllib.request.build_opener(_NoRedirectHandler())
        self._save_requests = 0
        self._filled_text = ""

    def open_clean_context(self, origin, origin_guard, *, action_timeout_ms=ACTION_TIMEOUT_MS, nav_timeout_ms=NAV_TIMEOUT_MS):
        return {"origin": origin, "origin_guard": origin_guard, "timeout_s": max(0.5, action_timeout_ms / 1000.0)}

    def close_context(self, context):
        return {"closed": True, "profile_removed": True}

    def _request(self, context, route, *, method="GET", payload=None):
        guard = context["origin_guard"]
        url = guard.resolve_relative_url(route)
        allowed, reason = guard.check_request(url, method, "fetch" if method == "POST" else "document")
        if not allowed:
            raise DriverError(f"origin violation: {reason}", code="origin_violation")
        data = canon_no_lf(payload) if payload is not None else None
        req = urllib.request.Request(url, data=data, headers={"Content-Type": "application/json"} if data else {}, method=method)
        try:
            with self._opener.open(req, timeout=context["timeout_s"]) as resp:
                return resp.status, resp.read(65536), dict(resp.headers)
        except urllib.error.HTTPError as exc:
            try:
                if 300 <= exc.code < 400:
                    guard.check_redirect(exc.headers.get("Location", ""))
                    raise DriverError("redirect_blocked", code="origin_violation") from exc
                return exc.code, exc.read(65536), dict(exc.headers)
            finally:
                exc.close()
        except Exception as exc:
            raise DriverError("transport_error", code="transport_error") from exc

    def check_absent_state(self, context, route):
        try:
            status, _, _ = self._request(context, route)
            return {"healthy": 200 <= status < 300, "found": False, "error": None if 200 <= status < 300 else "unhealthy"}
        except DriverError as exc:
            return {"healthy": False, "found": False, "error": exc.code}

    def navigate(self, context, route):
        self._request(context, route)

    def fill(self, context, target, value):
        self._filled_text = value

    def submit_once(self, context, route):
        self._save_requests += 1
        try:
            status, body, _ = self._request(context, route, method="POST", payload={"text": self._filled_text})
        except DriverError as exc:
            return {"confirmation": None, "note_id": None, "save_requests": self._save_requests, "ack_lost": True, "error": exc.code}
        if status not in (200, 201):
            return {"confirmation": None, "note_id": None, "save_requests": self._save_requests, "ack_lost": False, "error": f"http_{status}"}
        try:
            parsed = json.loads(body.decode("utf-8"))
        except Exception:
            return {"confirmation": None, "note_id": None, "save_requests": self._save_requests, "ack_lost": True, "error": "invalid_json"}
        return {"confirmation": parsed.get("confirmation", self._confirmation), "note_id": parsed.get("id"), "save_requests": self._save_requests, "ack_lost": False, "error": None}

    def _read_note(self, context, route, note_id):
        try:
            status, body, _ = self._request(context, route.replace("{id}", note_id))
        except DriverError as exc:
            return {"found": False, "same_id": False, "id": None, "text": None, "error": exc.code}
        if status == 404:
            return {"found": False, "same_id": False, "id": None, "text": None, "error": None}
        if status != 200:
            return {"found": False, "same_id": False, "id": None, "text": None, "error": f"http_{status}"}
        try:
            parsed = json.loads(body.decode("utf-8"))
        except Exception:
            return {"found": False, "same_id": False, "id": None, "text": None, "error": "invalid_json"}
        return {"found": True, "same_id": parsed.get("id") == note_id, "id": parsed.get("id"), "text": parsed.get("text"), "error": None}

    reload_and_read = _read_note
    reopen_and_lookup = _read_note

    def screenshot(self, context, role):
        return make_minimal_png((25, 95, 140))

    def get_save_requests(self):
        return self._save_requests

    def close(self):
        return {"closed": True, "profile_removed": True, "error": None}


def _compute_verdict(check_receipts, cleanup_status):
    if not check_receipts:
        return "incomplete"
    required = [c for c in check_receipts if c["required"]]
    if any(c["status"] == "failed" for c in required):
        return "failed"
    if any(c["status"] != "passed" for c in required) or cleanup_status == "unresolved":
        return "incomplete"
    return "incomplete" if any(c["status"] == "not_run" for c in check_receipts) else "passed"


def _build_observed_artifact(plan, handle=None):
    artifact = ((plan.get("subject") or {}).get("artifact") or {}) if isinstance(plan.get("subject"), dict) else {}
    obs_sha = next(
        (v for v in (handle.get("image_digest") if isinstance(handle, dict) else None, artifact.get("expected_sha256"))
         if isinstance(v, str) and S64.fullmatch(v)),
        None,
    )
    return validate_v2("observed-artifact", {
        "kind": artifact.get("kind") or "container_image",
        "os_arch": (handle.get("platform") if isinstance(handle, dict) else None) or artifact.get("platform") or QUALIFICATION_TARGET,
        "algorithm": artifact.get("algorithm") or "sha256",
        "digest_scope": artifact.get("digest_scope") or "image_config",
        "observed_artifact_sha256": obs_sha,
        "reason": None if obs_sha else "no_observed_artifact_digest",
        "image_details": None,
    })


def _blocked_result(expected, reason, *, extra_secrets=(), payload_extra=None):
    clean = _sanitize_text(reason, extra_secrets)
    body = {"status": "blocked", "reason": clean, **(payload_extra or {})}
    return {
        "expected": expected, "observed": {}, "effects": [], "reported_status": "blocked",
        "status": "blocked", "reason": clean, "exit_code": None,
        "stdout_bytes": (canon_no_lf(body).decode("utf-8") + "\n").encode("utf-8") if payload_extra else b"",
        "stderr_bytes": (clean + "\n").encode("utf-8"),
        "captures": [], "unresolved_obligations": [], "handle": None,
    }


def _reopen_obs(res):
    if res.get("found"):
        return {"found": True, "same_id": bool(res.get("same_id")), "text": res.get("text")}
    return {"found": False, "same_id": False, "text": None}


def _settle_resources(check_id, driver, active_ctx, lifecycle, handle, browser_ok):
    service_ok = True
    if active_ctx is not None:
        try:
            browser_ok = browser_ok and bool(driver.close_context(active_ctx).get("closed"))
        except Exception:
            browser_ok = False
    try:
        drv_close = driver.close()
        if not drv_close.get("closed", True) or not drv_close.get("profile_removed", True):
            browser_ok = False
    except Exception:
        browser_ok = False
    if handle is not None:
        try:
            td = lifecycle.teardown(handle, deadline_monotonic=time.monotonic() + 30.0)
            if isinstance(td, dict) and (td.get("cleanup_status") == "unresolved" or td.get("ok") is False):
                service_ok = False
        except Exception:
            service_ok = False
    effects, obligations = [], []
    for kind, ok in (("browser_cleanup", browser_ok), ("service_cleanup", service_ok)):
        if ok:
            effects.append({"kind": kind, "count": 1})
        else:
            obl = {"kind": kind, "count": 1, "status": "unresolved", "recovery_ref": f"{kind.replace('_', '-')}:{check_id}"}
            validate_v2("unresolved-obligation", obl)
            effects.append(obl)
            obligations.append(obl)
    return effects, obligations, browser_ok, service_ok


def _execute_single_journey(check, plan, *, lifecycle, driver, captures_dir, capture_state):
    setup = check.get("setup") if isinstance(check.get("setup"), dict) else {}
    expected = deepcopy(check.get("expected")) if isinstance(check.get("expected"), dict) else {}
    include_replace = bool(setup.get("include_replace", True))
    note_text = str(setup.get("note_text") or expected.get("text") or "QA note")
    target_expected = expected or {"found": True, "same_id": True, "text": note_text}
    expected_confirmation = str(setup.get("confirmation_text") or "Saved")
    routes = {**DEFAULT_ROUTES, **(setup.get("routes") if isinstance(setup.get("routes"), dict) else {})}
    for r in routes.values():
        _validate_relative_route(r)
    if isinstance(check.get("actions"), list) and check["actions"]:
        validate_journey_actions(check["actions"])
    extra_secrets = tuple(s for s in (setup.get("secret_marker"), getattr(driver, "secret_marker", None)) if isinstance(s, str) and s)
    capture_enabled = bool(setup.get("capture", captures_dir is not None))
    deadline = time.monotonic() + float(check.get("timeout_seconds") or 120.0)
    artifact = ((plan.get("subject") or {}).get("artifact") or {})
    subject_digest = plan.get("subject_digest") if isinstance(plan.get("subject_digest"), str) and S64.fullmatch(plan["subject_digest"]) else "0" * 64
    image_digest = artifact.get("expected_sha256") if isinstance(artifact.get("expected_sha256"), str) and S64.fullmatch(artifact["expected_sha256"]) else "0" * 64
    run_id, op_id = str(plan.get("run_key") or plan.get("operation_id") or "run-1"), str(plan.get("operation_id") or "op-1")
    platform, scope = str(artifact.get("platform") or QUALIFICATION_TARGET), str(plan.get("scope") or "story")
    ident = {
        "expected_run_id": run_id, "expected_operation_id": op_id, "expected_subject_digest": subject_digest,
        "expected_image_digest": image_digest, "expected_platform": platform, "expected_scope": scope,
    }

    status, reported_status, exit_code, reason, observed = "blocked", "blocked", None, None, {}
    steps_log, captures, violations = [], [], {"count": 0, "reasons": []}
    handle = active_ctx = guard = None
    browser_ok = True

    def merge_v(g):
        if g is not None:
            s = g.violation_summary()
            violations["count"] += s["count"]
            violations["reasons"] = sorted(set(violations["reasons"]) | set(s["reasons"]))

    def capture(role, suffix):
        if capture_enabled and captures_dir is not None:
            rec = _write_capture_png(
                captures_dir, f"{check['id']}-{role}", role, f"captures/{check['id']}-{suffix}.png",
                driver.screenshot(active_ctx, role), optional=bool(setup.get("optional_captures", True)),
                total_bytes=capture_state["total_bytes"], count=capture_state["count"],
            )
            capture_state["total_bytes"] += rec["size"]
            capture_state["count"] += 1
            captures.append(rec)

    def _run_steps():
        nonlocal handle, active_ctx, guard, status, reported_status, exit_code, reason, observed, browser_ok
        # 1. Arrange
        handle = lifecycle.start_service(
            run_id=run_id, operation_id=op_id, subject_digest=subject_digest, scope=scope,
            image_digest=image_digest, platform=platform, deadline_monotonic=deadline,
            fixture_config=setup.get("fixture_config"),
        )
        verify_handle_contract(handle, require_active=True, min_generation=1, **ident)
        guard = OriginGuard(handle["origin"], allowed_routes=tuple(routes.values()), allowed_methods=DEFAULT_METHODS)
        active_ctx = driver.open_clean_context(handle["origin"], guard)
        absent = driver.check_absent_state(active_ctx, routes["health"])
        if not absent.get("healthy") or absent.get("found"):
            reason = absent.get("error") or "unhealthy_start"
            steps_log.append({"step": "arrange", "ok": False, "reason": reason})
            return
        steps_log.append({"step": "arrange", "ok": True})

        # 2. Save (EXACTLY ONCE; zero mutating retries)
        verify_handle_contract(handle, require_active=True, min_generation=handle["generation"], **ident)
        driver.navigate(active_ctx, routes["save"])
        driver.fill(active_ctx, '[data-testid="note-input"]', note_text)
        save_res = driver.submit_once(active_ctx, routes["save"])
        if save_res.get("error"):
            steps_log.append({"step": "save_notice", "detail": _sanitize_text(save_res["error"], extra_secrets)})
        save_reqs = driver.get_save_requests()
        if save_reqs != 1:
            reason = "duplicate_save_attempt"
        elif save_res.get("ack_lost"):
            reason = "uncertain_submit"
        elif save_res.get("confirmation") != expected_confirmation:
            observed = {"found": False, "same_id": False, "text": None}
            status, reported_status, exit_code, reason = "failed", "passed", 0, "confirmation_mismatch"
        elif not _is_valid_note_id(save_res.get("note_id")):
            reason = "invalid_note_id"
        if reason is not None:
            steps_log.append({"step": "save", "ok": False, "save_requests": save_reqs, "reason": reason})
            return
        note_id = save_res["note_id"]
        steps_log.append({"step": "save", "ok": True, "save_requests": 1})
        capture("save_confirmation", "save")

        # 3. Reload
        verify_handle_contract(handle, require_active=True, min_generation=handle["generation"], **ident)
        reload_res = driver.reload_and_read(active_ctx, routes["reopen"], note_id)
        if reload_res.get("error"):
            reason = _sanitize_text(reload_res["error"], extra_secrets)
            steps_log.append({"step": "reload", "ok": False, "reason": reason})
            return
        if not reload_res.get("found") or not reload_res.get("same_id") or reload_res.get("text") != note_text:
            observed = _reopen_obs(reload_res)
            status, reported_status, exit_code, reason = "failed", "passed", 0, "expected_mismatch"
            steps_log.append({"step": "reload", "ok": False, "reason": reason})
            return
        steps_log.append({"step": "reload", "ok": True})
        if not include_replace:
            from . import validate_required_observations

            observed = {"found": True, "same_id": True, "text": reload_res.get("text")}
            obs_ok, obs_status, obs_reason = validate_required_observations(check, target_expected, observed)
            if not obs_ok:
                status, reported_status, exit_code, reason = obs_status, ("passed" if obs_status == "failed" else reported_status), (0 if obs_status == "failed" else exit_code), obs_reason
            else:
                status, reported_status, exit_code, reason = "passed", "passed", 0, None
            return
        if getattr(driver, "behavior", None) == "interrupt_before_replace":
            raise DriverError("interrupted before service replacement", code="interrupted")

        # 4. Replace
        verify_handle_contract(handle, require_active=True, min_generation=handle["generation"], **ident)
        browser_ok = bool(driver.close_context(active_ctx).get("closed"))
        active_ctx = None
        old_handle = handle
        merge_v(guard)
        guard = None
        new_handle = lifecycle.replace_service(old_handle, deadline_monotonic=deadline)
        if getattr(driver, "behavior", None) == "interrupt_after_replace":
            handle = new_handle
            raise DriverError("interrupted after service replacement", code="interrupted")
        try:
            verify_replacement_transition(old_handle, new_handle)
            verify_handle_contract(new_handle, require_active=True, min_generation=old_handle["generation"] + 1, **ident)
        except LifecycleError as exc:
            handle = new_handle if isinstance(new_handle, dict) else old_handle
            reason = f"missing_replacement_proof:{exc.code}"
            steps_log.append({"step": "replace", "ok": False, "reason": reason})
            return
        handle = new_handle
        steps_log.append({"step": "replace", "ok": True, "generation": handle["generation"]})

        # 5. Reopen in clean context 2 bound solely to replacement origin
        guard = OriginGuard(handle["origin"], allowed_routes=tuple(routes.values()), allowed_methods=DEFAULT_METHODS)
        active_ctx = driver.open_clean_context(handle["origin"], guard)
        reopen_res = driver.reopen_and_lookup(active_ctx, routes["reopen"], note_id)
        if reopen_res.get("error"):
            observed = {}
            reason = _sanitize_text(reopen_res["error"], extra_secrets)
            steps_log.append({"step": "reopen", "ok": False, "reason": reason})
            return
        if "found" not in reopen_res or "same_id" not in reopen_res or (reopen_res.get("found") is True and "text" not in reopen_res):
            observed = {}
            status, reported_status, exit_code, reason = "failed", "passed", 0, "missing_required_observation"
            steps_log.append({"step": "reopen", "ok": False, "reason": reason})
            return
        observed = _reopen_obs(reopen_res)
        capture("reopen_lookup", "reopen")
        from . import validate_required_observations

        obs_ok, obs_status, obs_reason = validate_required_observations(check, target_expected, observed)
        if obs_ok:
            status, reported_status, exit_code, reason = "passed", "passed", 0, None
            steps_log.append({"step": "reopen", "ok": True})
        else:
            status, reported_status, exit_code, reason = obs_status, ("passed" if obs_status == "failed" else reported_status), (0 if obs_status == "failed" else exit_code), obs_reason
            steps_log.append({"step": "reopen", "ok": False, "reason": reason})

    try:
        _run_steps()
    except (LifecycleError, DriverError, QAError) as exc:
        status, reported_status, exit_code, reason = "blocked", "blocked", None, exc.code
        steps_log.append({"step": "error", "ok": False, "reason": exc.code})
    finally:
        # 6. Settle (independent browser & service cleanup; preserve witnessed failure)
        merge_v(guard)
        effects, obligations, browser_ok, service_ok = _settle_resources(
            check["id"], driver, active_ctx, lifecycle, handle, browser_ok,
        )

    clean_reason = _sanitize_text(reason, extra_secrets) if reason else None
    payload = {
        "check_id": check["id"], "status": status, "reason": clean_reason,
        "save_requests": driver.get_save_requests(), "observed": observed, "steps": steps_log,
        "origin_violations": violations,
        "browser_cleanup": "clean" if browser_ok else "unresolved",
        "service_cleanup": "clean" if service_ok else "unresolved",
    }
    return {
        "expected": target_expected, "observed": observed, "effects": effects,
        "reported_status": reported_status, "status": status, "reason": clean_reason, "exit_code": exit_code,
        "stdout_bytes": (_sanitize_text(canon_no_lf(payload), extra_secrets) + "\n").encode("utf-8"),
        "stderr_bytes": ((clean_reason + "\n") if clean_reason else "").encode("utf-8"),
        "captures": captures, "unresolved_obligations": obligations, "handle": handle,
    }


def run_browser_journey_plan(plan, bundle_dir, captures_dir=None, *, lifecycle=None, driver=None):
    """Execute a `browser-journey/1` plan returning the standard QA-Sensei v2 runner dict."""
    if not isinstance(plan, dict):
        raise QAError("plan must be an object", code="invalid_plan")
    checks = plan.get("checks")
    if not isinstance(checks, list) or not (1 <= len(checks) <= MAX_CHECKS):
        raise QAError(f"plan must contain 1..{MAX_CHECKS} checks", code="invalid_plan")
    evidence_dir = Path(bundle_dir) / "evidence"
    evidence_dir.mkdir(parents=True, exist_ok=True)

    run_t0, run_started_at = time.monotonic(), now_iso()
    check_receipts, evidence_by_path, captures, unresolved = [], {}, [], []
    capture_state, last_handle = {"total_bytes": 0, "count": 0}, None

    for check in checks:
        check_t0, started_at = time.monotonic(), now_iso()
        expected = deepcopy(check.get("expected")) if isinstance(check.get("expected"), dict) else {}
        if lifecycle is None:
            res = _blocked_result(expected, "missing_lifecycle_controller")
        elif driver is None and not probe_playwright():
            res = _blocked_result(expected, "playwright_not_installed")
        else:
            res = _execute_single_journey(
                check, plan, lifecycle=lifecycle,
                driver=driver if driver is not None else PlaywrightChromiumDriver(),
                captures_dir=captures_dir, capture_state=capture_state,
            )
        if isinstance(res.get("handle"), dict):
            last_handle = res["handle"]
        captures.extend(res["captures"])
        unresolved.extend(res["unresolved_obligations"])
        stdout_file = _write_evidence_log(evidence_dir, res["stdout_bytes"], "stdout.log")
        stderr_file = _write_evidence_log(evidence_dir, res["stderr_bytes"], "stderr.log")
        evidence_by_path[stdout_file["path"]] = stdout_file
        evidence_by_path[stderr_file["path"]] = stderr_file
        receipt = validate_v2("check-receipt-v2", {
            "id": check["id"], "check_spec_sha256": normalized_sha(check),
            "criterion_ids": list(check.get("criterion_ids", [])), "required": bool(check.get("required", True)),
            "started_at": started_at, "ended_at": now_iso(), "exit_code": res["exit_code"],
            "timeout": False, "output_capped": False, "expected": res["expected"],
            "observed": res["observed"], "effects": res["effects"],
            "reported_status": res["reported_status"], "status": res["status"],
            "reason": res["reason"], "stdout": stdout_file, "stderr": stderr_file,
        })
        check_receipts.append({**receipt, "profile_id": PROFILE_ID, "elapsed_seconds": max(0.0, time.monotonic() - check_t0), "evidence_refs": [stdout_file["sha256"]]})

    cleanup_status = "unresolved" if unresolved else "clean"
    subject = plan.get("subject") if isinstance(plan.get("subject"), dict) else {}
    return {
        "checks": check_receipts,
        "observed_artifact": _build_observed_artifact(plan, last_handle),
        "cleanup_status": cleanup_status,
        "unresolved_obligations": unresolved,
        "captures": captures,
        "counts": validate_v2("counts", counts_of(check_receipts)),
        "verdict": _compute_verdict(check_receipts, cleanup_status),
        "execution_status": "completed",
        "runner_sha256": sha256_bytes(Path(__file__).read_bytes()),
        "started_at": run_started_at,
        "ended_at": now_iso(),
        "elapsed_seconds": max(0.0, time.monotonic() - run_t0),
        "candidate_unchanged": True if subject.get("source_qualified") else None,
        "evidence_files": [evidence_by_path[p] for p in sorted(evidence_by_path)],
    }
