"""Tests for #23 `browser-journey/1` isolated browser journey profile."""
from copy import deepcopy
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import tempfile
import threading
from types import SimpleNamespace
import unittest
from unittest import mock

from qasensei_v2.common import (
    MAX_CAPTURE_BYTES,
    QAError,
    canon,
    is_witnessed_mismatch,
    sha256_bytes,
)
from qasensei_v2.contracts import validate_v2
from qasensei_v2.evidence import (
    build_report_v2,
    export_v2,
    inspect_captures,
    run_v2_plan,
    verify_export_v2,
)
from qasensei_v2.lifecycle import HANDLE_SCHEMA
from qasensei_v2.profiles.browser_journey import (
    ALLOWLISTED_ACTIONS,
    DriverError,
    FakeBrowserDriver,
    HttpJourneyDriver,
    OriginGuard,
    PROFILE_DESCRIPTOR,
    PROFILE_ID,
    PROFILE_SCHEMA_DEF,
    PlaywrightChromiumDriver,
    _RefusingWebSocketProxy,
    build_profile_descriptor,
    make_minimal_png,
    run_browser_journey_plan,
    validate_capture_bytes,
    validate_journey_actions,
)


def _make_handle(
    *,
    run_id="run-1",
    operation_id="op-1",
    subject_digest="1" * 64,
    image_digest="a" * 64,
    platform="linux/amd64",
    scope="story",
    generation=1,
    origin="http://127.0.0.1:18081",
    app_instance_id="app-1",
    datastore_instance_id="ds-1",
    datastore_start_identity="ds-boot-1",
    volume_id="vol-1",
    status="active",
):
    return {
        "schema": HANDLE_SCHEMA,
        "run_id": run_id,
        "operation_id": operation_id,
        "subject_digest": subject_digest,
        "generation": generation,
        "origin": origin,
        "app_instance_id": app_instance_id,
        "datastore_instance_id": datastore_instance_id,
        "datastore_start_identity": datastore_start_identity,
        "volume_id": volume_id,
        "image_digest": image_digest,
        "platform": platform,
        "scope": scope,
        "readiness_proof_sha256": "b" * 64,
        "created_at": "2026-12-20T00:00:00Z",
        "deadline_monotonic": 999999.0,
        "status": status,
    }


class FakeLifecycleController:
    """Deterministic #20 LifecycleController double for #23 tests."""

    def __init__(
        self,
        *,
        initial_port=18081,
        replace_port=18082,
        replace_mode="valid",
        teardown_ok=True,
        on_replace=None,
    ):
        self.initial_port = initial_port
        self.replace_port = replace_port
        self.replace_mode = replace_mode
        self.teardown_ok = teardown_ok
        self.on_replace = on_replace
        self.starts = 0
        self.replaces = 0
        self.teardowns = 0
        self.handles = []

    def start_service(
        self,
        *,
        run_id,
        operation_id,
        subject_digest,
        scope,
        image_digest,
        platform,
        deadline_monotonic,
        fixture_config=None,
    ):
        self.starts += 1
        handle = _make_handle(
            run_id=run_id,
            operation_id=operation_id,
            subject_digest=subject_digest,
            image_digest=image_digest,
            platform=platform,
            scope=scope,
            generation=1,
            origin=f"http://127.0.0.1:{self.initial_port}",
            app_instance_id="app-1",
            datastore_instance_id="ds-1",
            datastore_start_identity="ds-boot-1",
            volume_id="vol-1",
            status="active",
        )
        self.handles.append(handle)
        return deepcopy(handle)

    def replace_service(self, handle, *, deadline_monotonic):
        self.replaces += 1
        if self.on_replace is not None:
            self.on_replace()
        if self.replace_mode == "previous_still_active":
            handle["status"] = "active"
            nxt = _make_handle(
                run_id=handle["run_id"],
                operation_id=handle["operation_id"],
                subject_digest=handle["subject_digest"],
                image_digest=handle["image_digest"],
                platform=handle["platform"],
                scope=handle["scope"],
                generation=handle["generation"] + 1,
                origin=f"http://127.0.0.1:{self.replace_port}",
                app_instance_id="app-2",
                status="active",
            )
            return nxt

        handle["status"] = "invalidated"
        app_id = "app-1" if self.replace_mode == "same_port_same_app" else f"app-{self.replaces + 1}"
        port = self.initial_port if self.replace_mode == "same_port_same_app" else self.replace_port
        ds_id = "ds-MUTATED" if self.replace_mode == "datastore_changed" else handle["datastore_instance_id"]
        vol_id = "vol-MUTATED" if self.replace_mode == "volume_changed" else handle["volume_id"]
        gen = handle["generation"] if self.replace_mode == "bad_generation" else handle["generation"] + 1
        nxt = _make_handle(
            run_id=handle["run_id"],
            operation_id=handle["operation_id"],
            subject_digest=handle["subject_digest"],
            image_digest=handle["image_digest"],
            platform=handle["platform"],
            scope=handle["scope"],
            generation=gen,
            origin=f"http://127.0.0.1:{port}",
            app_instance_id=app_id,
            datastore_instance_id=ds_id,
            datastore_start_identity=handle["datastore_start_identity"],
            volume_id=vol_id,
            status="active",
        )
        self.handles.append(nxt)
        return deepcopy(nxt)

    def teardown(self, handle, *, deadline_monotonic):
        self.teardowns += 1
        if not self.teardown_ok:
            return {"ok": False, "cleanup_status": "unresolved"}
        if isinstance(handle, dict):
            handle["status"] = "released"
        return {"ok": True, "cleanup_status": "clean"}

    def reconcile(self, journal_path):
        return {"ok": True}


def _make_plan(
    *,
    label="B",
    include_replace=True,
    expected=None,
    setup_extra=None,
    actions=None,
    subject_digest="1" * 64,
    image_digest="a" * 64,
    platform="linux/amd64",
    scope="story",
    stage="pre_merge",
):
    setup = {
        "include_replace": include_replace,
        "note_text": "QA note",
        "confirmation_text": "Saved",
        "capture": True,
    }
    if setup_extra:
        setup.update(setup_extra)
    if expected is None:
        expected = {"found": True, "same_id": True, "text": "QA note"}
    check = {
        "id": "CHK-browser-note",
        "check_id": "CHK-browser-note",
        "profile": PROFILE_ID,
        "profile_id": PROFILE_ID,
        "profile_digest": "f" * 64,
        "criterion_ids": ["CRIT-save-reopen"],
        "required": True,
        "purpose": "Save, reload, replace, and reopen note in clean browser context.",
        "actions": actions
        if actions is not None
        else [
            {"action": "navigate", "route": "/notes"},
            {"action": "fill", "target": '[data-testid="note-input"]', "value": "QA note"},
            {"action": "submit_once", "route": "/notes"},
            {"action": "capture_id"},
            {"action": "reload", "route": "/notes/{id}"},
            {"action": "replace_service"},
            {"action": "open_clean_context"},
            {"action": "reopen_route", "route": "/notes/{id}"},
            {"action": "assert_visible_text", "value": "QA note"},
        ],
        "setup": setup,
        "depends_on": [],
        "fixture_hashes": {},
        "inputs": [],
        "outputs": [],
        "expected": expected,
        "comparator": "exact_json",
        "required_evidence": ["check_receipt"],
        "effects": ["browser_automation", "loopback_http"],
        "allowed_effects": ["browser_automation", "loopback_http"],
        "timeout_seconds": 60,
        "timeouts": {"action_ms": 5000, "nav_ms": 15000},
        "resource_limits": {"max_captures": 8},
        "teardown": {"required": True},
    }
    return {
        "schema": "sensei.qa.plan/2.0",
        "oracle_sha256": "2" * 64,
        "design_sha256": "3" * 64,
        "initiative_id": "notes-v2",
        "obligation_id": "OBL-browser-1",
        "operation_id": "op-1",
        "scope": scope,
        "stage": stage,
        "run_key": "run-1",
        "task_id": "task-23",
        "suite": "browser-journey",
        "phase": "verify",
        "profile_id": PROFILE_ID,
        "profile_digest": "f" * 64,
        "expected_verdict": "passed",
        "expected_witness": None,
        "subject": {
            "kind": "service",
            "label": label,
            "source_qualified": False,
            "candidate_ref": None,
            "artifact": {
                "kind": "container_image",
                "platform": platform,
                "algorithm": "sha256",
                "digest_scope": "image_config",
                "expected_sha256": image_digest,
            },
        },
        "subject_digest": subject_digest,
        "candidate": None,
        "baseline_permission": None,
        "build_evidence_refs": [],
        "fixture_digests": {},
        "runtime_profile": {},
        "environment": {},
        "environment_sha256": "4" * 64,
        "check_ids": ["CHK-browser-note"],
        "checks": [check],
        "criterion_ids": ["CRIT-save-reopen"],
        "deferred_work": [],
        "limits": {},
    }


def _start_sentinel():
    hits = []

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            hits.append(self.path)
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"sentinel")

        def log_message(self, format, *args):
            return

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, hits


def _start_notes_server(store, *, redirect_to=None):
    seq = {"n": 0}

    class Handler(BaseHTTPRequestHandler):
        def _send_json(self, code, obj):
            raw = json.dumps(obj).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def do_GET(self):
            if redirect_to and self.path == "/notes":
                self.send_response(302)
                self.send_header("Location", redirect_to)
                self.end_headers()
                return
            if self.path == "/health":
                self._send_json(200, {"ok": True})
                return
            if self.path == "/notes":
                self._send_json(200, {"items": list(store.values())})
                return
            if self.path.startswith("/notes/"):
                nid = self.path.split("/", 2)[2]
                if nid in store:
                    self._send_json(200, {"id": nid, "text": store[nid]})
                else:
                    self._send_json(404, {"error": "not_found"})
                return
            self._send_json(404, {"error": "not_found"})

        def do_POST(self):
            if self.path != "/notes":
                self._send_json(404, {"error": "not_found"})
                return
            length = int(self.headers.get("Content-Length", "0"))
            body = json.loads(self.rfile.read(length).decode("utf-8"))
            seq["n"] += 1
            nid = f"note-{seq['n']}"
            store[nid] = body["text"]
            self._send_json(201, {"id": nid, "confirmation": "Saved", "text": body["text"]})

        def log_message(self, format, *args):
            return

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server


class BrowserJourneyProfileTests(unittest.TestCase):
    def test_descriptor_and_schema_probe(self):
        validate_v2("profile-descriptor", PROFILE_DESCRIPTOR)
        self.assertEqual(PROFILE_DESCRIPTOR["id"], PROFILE_ID)
        self.assertEqual(PROFILE_SCHEMA_DEF["additionalProperties"], False)
        self.assertEqual(PROFILE_SCHEMA_DEF["properties"]["profile_id"]["const"], PROFILE_ID)
        with (
            mock.patch("qasensei_v2.profiles.browser_journey.probe_playwright", return_value=False),
            mock.patch("qasensei_v2.profiles.browser_journey.detect_host_platform", return_value="linux/amd64"),
        ):
            desc = build_profile_descriptor()
            self.assertFalse(desc["installed"])
            self.assertFalse(desc["available"])
            self.assertFalse(desc["qualified"])
            self.assertEqual(desc["missing_prerequisites"], ["playwright_not_installed"])
        with (
            mock.patch("qasensei_v2.profiles.browser_journey.probe_playwright", return_value=True),
            mock.patch("qasensei_v2.profiles.browser_journey.detect_host_platform", return_value="linux/amd64"),
        ):
            desc = build_profile_descriptor()
            self.assertTrue(desc["installed"])
            self.assertTrue(desc["available"])
            self.assertTrue(desc["qualified"])
            self.assertEqual(desc["missing_prerequisites"], [])
        with (
            mock.patch("qasensei_v2.profiles.browser_journey.probe_playwright", return_value=True),
            mock.patch("qasensei_v2.profiles.browser_journey.detect_host_platform", return_value="darwin/arm64"),
        ):
            desc = build_profile_descriptor()
            self.assertTrue(desc["installed"])
            self.assertTrue(desc["available"])
            self.assertFalse(desc["qualified"])
            self.assertEqual(desc["missing_prerequisites"], ["unqualified_platform:darwin/arm64"])

    def test_action_allowlist_and_forbidden_inputs(self):
        valid = [{"action": name} for name in ALLOWLISTED_ACTIONS]
        self.assertEqual(len(validate_journey_actions(valid)), len(ALLOWLISTED_ACTIONS))

        for bad in (
            [{"action": "eval"}],
            [{"action": "navigate", "route": "https://evil.example/x"}],
            [{"action": "navigate", "route": "file:///etc/passwd"}],
            [{"action": "navigate", "route": "/../secret"}],
            [{"action": "fill", "js": "alert(1)"}],
            [{"action": "fill", "origin": "http://127.0.0.1:9999"}],
            [{"action": "fill", "extension": "/tmp/ext"}],
            [{"action": "fill", "user_data_dir": "/tmp/profile"}],
            [{"action": "fill", "command": "ls"}],
            [{"action": "fill", "value": "javascript:alert(1)"}],
            [{"action": "navigate", "url": "http://127.0.0.1:8000/notes"}],
        ):
            with self.assertRaises(QAError):
                validate_journey_actions(bad)

    def test_websocket_route_is_required_before_page_creation(self):
        driver = PlaywrightChromiumDriver()
        driver._browser = mock.Mock()
        self.addCleanup(driver.close)
        context = driver._browser.new_context.return_value
        context.route_web_socket.side_effect = RuntimeError("route unavailable")
        origin = "http://127.0.0.1:18081"
        with self.assertRaises(DriverError) as refused:
            driver.open_clean_context(origin, OriginGuard(origin))
        self.assertEqual(refused.exception.code, "browser_routing_unavailable")
        context.new_page.assert_not_called()
        profile_dir = Path(driver._profile_dirs[0])
        self.assertEqual(driver.close(), {"closed": True, "profile_removed": True, "error": None})
        context.close.assert_called_once()
        self.assertFalse(profile_dir.exists())

    def test_startup_failure_releases_websocket_proxy_and_preserves_cleanup_error(self):
        for phase in ("playwright", "chromium"):
            with self.subTest(phase=phase):
                driver = PlaywrightChromiumDriver()
                proxy = mock.Mock(server_address=("127.0.0.1", 18082))
                api = SimpleNamespace(BrowserContext=mock.Mock(), sync_playwright=mock.Mock())
                start = api.sync_playwright.return_value.start
                pw = start.return_value
                if phase == "playwright":
                    start.side_effect = RuntimeError("Playwright start failed")
                else:
                    pw.chromium.launch.side_effect = RuntimeError("Chromium launch failed")
                    pw.stop.side_effect = RuntimeError("Playwright cleanup failed")
                with (
                    mock.patch.dict("sys.modules", {"playwright.sync_api": api}),
                    mock.patch("qasensei_v2.profiles.browser_journey.probe_playwright", return_value=True),
                    mock.patch("qasensei_v2.profiles.browser_journey._RefusingWebSocketProxy", return_value=proxy),
                ):
                    origin = "http://127.0.0.1:18081"
                    with self.assertRaises(DriverError) as failed:
                        driver.open_clean_context(origin, OriginGuard(origin))
                self.assertEqual(failed.exception.code, "browser_start_failed")
                self.assertIsNone(driver._websocket_blocker)
                self.assertEqual(driver.close()["closed"], phase == "playwright")
                proxy.close.assert_called_once()
                if phase == "chromium":
                    pw.stop.assert_called_once()

    def test_refusal_proxy_cleans_up_partial_thread_startup(self):
        with (
            mock.patch("qasensei_v2.profiles.browser_journey.socketserver.TCPServer.__init__", return_value=None) as bind,
            mock.patch("qasensei_v2.profiles.browser_journey.socketserver.TCPServer.server_close") as close,
            mock.patch("qasensei_v2.profiles.browser_journey.threading.Thread") as thread,
        ):
            thread.side_effect = RuntimeError("thread allocation failed")
            with self.assertRaises(RuntimeError):
                _RefusingWebSocketProxy()
            bind.assert_not_called()

            thread.side_effect = None
            thread.return_value.start.side_effect = OSError("thread start failed")
            with self.assertRaises(OSError):
                _RefusingWebSocketProxy()
            bind.assert_called_once()
            close.assert_called_once()

    def test_journey_matrix_O_A_B_faulty_memory(self):
        # B: full 6-step save + reload + replace (changed port allowed!) + reopen
        with tempfile.TemporaryDirectory() as tmp:
            bundle = Path(tmp) / "bundle"
            caps = Path(tmp) / "captures"
            lc = FakeLifecycleController(initial_port=18101, replace_port=18102)
            drv = FakeBrowserDriver(persist_across_replace=True)
            res = run_browser_journey_plan(_make_plan(label="B"), bundle, caps, lifecycle=lc, driver=drv)
            chk = res["checks"][0]
            self.assertEqual(chk["status"], "passed")
            self.assertEqual(res["verdict"], "passed")
            self.assertEqual(chk["observed"], {"found": True, "same_id": True, "text": "QA note"})
            self.assertEqual(drv.save_requests, 1)
            self.assertEqual(lc.replaces, 1)
            self.assertEqual(lc.teardowns, 1)
            self.assertTrue(drv.closed and drv.profile_removed)
            self.assertEqual(
                [c["origin"] for c in drv.contexts_opened],
                ["http://127.0.0.1:18101", "http://127.0.0.1:18102"],
            )
            self.assertEqual(len(res["captures"]), 2)
            cap_status, notices = inspect_captures(caps, res["captures"])
            self.assertEqual(cap_status, "complete", notices)

        # A: C-save story ends after reload without replace
        with tempfile.TemporaryDirectory() as tmp:
            lc = FakeLifecycleController()
            drv = FakeBrowserDriver(persist_across_replace=False)
            res = run_browser_journey_plan(_make_plan(label="A", include_replace=False), Path(tmp) / "b", lifecycle=lc, driver=drv)
            self.assertEqual(res["checks"][0]["status"], "passed")
            self.assertEqual(lc.replaces, 0)
            self.assertEqual(drv.save_requests, 1)

        # O: missing note on reopen yields witnessed failure
        with tempfile.TemporaryDirectory() as tmp:
            lc = FakeLifecycleController()
            drv = FakeBrowserDriver(behavior="not_found_reopen")
            res = run_browser_journey_plan(_make_plan(label="O"), Path(tmp) / "b", lifecycle=lc, driver=drv)
            chk = res["checks"][0]
            self.assertEqual(chk["status"], "failed")
            self.assertEqual(chk["observed"], {"found": False, "same_id": False, "text": None})
            self.assertTrue(is_witnessed_mismatch(chk))

        # faulty-memory: stale cache passes reload, clean context 2 loses note
        with tempfile.TemporaryDirectory() as tmp:
            lc = FakeLifecycleController()
            drv = FakeBrowserDriver(behavior="stale_cached_success", persist_across_replace=False)
            res = run_browser_journey_plan(_make_plan(label="faulty-memory"), Path(tmp) / "b", lifecycle=lc, driver=drv)
            chk = res["checks"][0]
            self.assertEqual(chk["status"], "failed")
            self.assertEqual(chk["observed"], {"found": False, "same_id": False, "text": None})
            self.assertTrue(is_witnessed_mismatch(chk))

    def test_fault_injection_matrix(self):
        cases = [
            ("wrong_confirmation", "failed", "confirmation_mismatch", 1),
            ("wrong_text", "failed", "expected_mismatch", 1),
            ("missing_locator", "blocked", "missing_locator", 0),
            ("browser_crash_arrange", "blocked", "browser_crashed", 0),
            ("browser_crash_save", "blocked", "browser_crashed", 1),
            ("browser_crash_reload", "blocked", "browser_crashed", 1),
            ("browser_crash_reopen", "blocked", "browser_crashed", 1),
            ("ack_loss", "blocked", "uncertain_submit", 1),
            ("transport_error_reopen", "blocked", "connection_reset", 1),
            ("browser_absent", "blocked", "playwright_not_installed", 0),
        ]
        for behavior, exp_status, exp_reason, exp_saves in cases:
            with self.subTest(behavior=behavior), tempfile.TemporaryDirectory() as tmp:
                lc = FakeLifecycleController()
                drv = FakeBrowserDriver(behavior=behavior)
                res = run_browser_journey_plan(_make_plan(), Path(tmp) / "b", lifecycle=lc, driver=drv)
                chk = res["checks"][0]
                self.assertEqual(chk["status"], exp_status)
                self.assertEqual(chk["reason"], exp_reason)
                self.assertEqual(drv.save_requests, exp_saves)
                if behavior == "transport_error_reopen":
                    self.assertEqual(chk["observed"], {})
                if behavior != "browser_absent":
                    self.assertEqual(lc.teardowns, 1)

    def test_missing_playwright_without_driver(self):
        with tempfile.TemporaryDirectory() as tmp, mock.patch(
            "qasensei_v2.profiles.browser_journey.probe_playwright", return_value=False
        ):
            lc = FakeLifecycleController()
            res = run_browser_journey_plan(_make_plan(), Path(tmp) / "b", lifecycle=lc, driver=None)
            self.assertEqual(res["checks"][0]["status"], "blocked")
            self.assertEqual(res["checks"][0]["reason"], "playwright_not_installed")
            self.assertEqual(lc.starts, 0)

    def test_replacement_proof_and_same_port_vs_changed_port(self):
        for mode, expected_reason in (
            ("same_port_same_app", "missing_replacement_proof:same_app_instance"),
            ("previous_still_active", "missing_replacement_proof:previous_handle_still_active"),
            ("datastore_changed", "missing_replacement_proof:datastore_changed"),
            ("volume_changed", "missing_replacement_proof:datastore_changed"),
            ("bad_generation", "missing_replacement_proof:generation_mismatch"),
        ):
            with self.subTest(mode=mode), tempfile.TemporaryDirectory() as tmp:
                lc = FakeLifecycleController(replace_mode=mode)
                drv = FakeBrowserDriver()
                res = run_browser_journey_plan(_make_plan(), Path(tmp) / "b", lifecycle=lc, driver=drv)
                chk = res["checks"][0]
                self.assertEqual(chk["status"], "blocked")
                self.assertEqual(chk["reason"], expected_reason)
                self.assertEqual(lc.teardowns, 1)

        # Changed endpoint generation refused at start
        class BadGenLifecycle(FakeLifecycleController):
            def start_service(self, **kwargs):
                h = super().start_service(**kwargs)
                h["generation"] = 0
                return h

        with tempfile.TemporaryDirectory() as tmp:
            res = run_browser_journey_plan(_make_plan(), Path(tmp) / "b", lifecycle=BadGenLifecycle(), driver=FakeBrowserDriver())
            self.assertEqual(res["checks"][0]["status"], "blocked")
            self.assertEqual(res["checks"][0]["reason"], "generation_mismatch")

    def test_redirect_and_off_origin_blocked_against_sentinel(self):
        sentinel, hits = _start_sentinel()
        try:
            sentinel_url = f"http://127.0.0.1:{sentinel.server_port}/leak?token=abc"
            guard = OriginGuard("http://127.0.0.1:18081")
            allowed_ok, allowed_reason = guard.check_request("http://127.0.0.1:18081/notes/note-1", "GET", "document")
            self.assertTrue(allowed_ok, allowed_reason)
            for url, rtype, method in (
                (sentinel_url, "document", "GET"),
                ("https://127.0.0.1:18081/notes", "document", "GET"),
                ("http://example.com/notes", "document", "GET"),
                ("ws://127.0.0.1:18081/ws", "websocket", "GET"),
                ("file:///etc/passwd", "document", "GET"),
                ("http://127.0.0.1:18081/notes", "image", "GET"),
                ("http://127.0.0.1:18081/notes", "document", "DELETE"),
                ("http://127.0.0.1:99999/notes", "document", "GET"),
            ):
                ok, reason = guard.check_request(url, method, rtype)
                self.assertFalse(ok)
                self.assertIsNotNone(reason)
            summary = guard.violation_summary()
            self.assertEqual(summary["count"], 8)
            self.assertNotIn("token=abc", json.dumps(summary))

            # FakeBrowserDriver redirect attempt to sentinel
            with tempfile.TemporaryDirectory() as tmp:
                lc = FakeLifecycleController()
                drv = FakeBrowserDriver(behavior="off_origin_redirect", redirect_url=sentinel_url)
                res = run_browser_journey_plan(_make_plan(), Path(tmp) / "b", lifecycle=lc, driver=drv)
                chk = res["checks"][0]
                self.assertEqual(chk["status"], "blocked")
                self.assertEqual(chk["reason"], "origin_violation")
                stdout_bytes = (Path(tmp) / "b" / chk["stdout"]["path"]).read_bytes()
                self.assertNotIn(b"token=abc", stdout_bytes)

            # Real HTTP redirect from loopback notes server to sentinel blocked by HttpJourneyDriver
            notes_srv = _start_notes_server({}, redirect_to=sentinel_url)
            try:
                lc_http = FakeLifecycleController(initial_port=notes_srv.server_port, replace_port=notes_srv.server_port)
                with tempfile.TemporaryDirectory() as tmp:
                    res = run_browser_journey_plan(_make_plan(), Path(tmp) / "b", lifecycle=lc_http, driver=HttpJourneyDriver())
                    self.assertEqual(res["checks"][0]["status"], "blocked")
                    self.assertEqual(res["checks"][0]["reason"], "origin_violation")
            finally:
                notes_srv.shutdown()
                notes_srv.server_close()

            self.assertEqual(hits, [])
        finally:
            sentinel.shutdown()
            sentinel.server_close()

    def test_secret_marker_scrubbed_from_logs_captures_and_receipt(self):
        secret = "SUPER_SECRET_MARKER_XYZ_987"
        with tempfile.TemporaryDirectory() as tmp:
            bundle = Path(tmp) / "bundle"
            caps = Path(tmp) / "captures"
            lc = FakeLifecycleController()
            drv = FakeBrowserDriver(behavior="secret_leak", secret_marker=secret)
            plan = _make_plan(setup_extra={"secret_marker": secret})
            res = run_browser_journey_plan(plan, bundle, caps, lifecycle=lc, driver=drv)
            self.assertEqual(res["checks"][0]["status"], "passed")
            serialized = json.dumps(res)
            self.assertNotIn(secret, serialized)
            for ef in res["evidence_files"]:
                raw = (bundle / ef["path"]).read_text("utf-8")
                self.assertNotIn(secret, raw)
            for cap in res["captures"]:
                self.assertNotIn(secret, json.dumps(cap))
                self.assertNotIn("/Users/", json.dumps(cap))
                self.assertNotIn("/tmp/", json.dumps(cap))

    def test_captures_missing_tampered_and_oversized(self):
        png = make_minimal_png()
        sha, size = validate_capture_bytes(png)
        self.assertEqual(sha, sha256_bytes(png))
        self.assertEqual(size, len(png))

        with self.assertRaises(QAError) as ctx_png:
            validate_capture_bytes(b"not-a-png-file-payload-123456")
        self.assertEqual(ctx_png.exception.code, "invalid_png_capture")

        with self.assertRaises(QAError) as ctx_big:
            validate_capture_bytes(png + b"\x00" * (MAX_CAPTURE_BYTES + 1))
        self.assertEqual(ctx_big.exception.code, "oversized_capture")

        with tempfile.TemporaryDirectory() as tmp:
            caps = Path(tmp) / "captures"
            caps.mkdir()
            lc = FakeLifecycleController()
            res = run_browser_journey_plan(_make_plan(), Path(tmp) / "b", caps, lifecycle=lc, driver=FakeBrowserDriver())
            declared = res["captures"]
            self.assertEqual(inspect_captures(caps, declared)[0], "complete")

            # Missing optional capture -> absent
            target = caps / declared[0]["rel_path"]
            target.unlink()
            self.assertEqual(inspect_captures(caps, declared)[0], "absent")

            # Missing required capture -> tampered
            req_decl = deepcopy(declared)
            req_decl[0]["optional"] = False
            self.assertEqual(inspect_captures(caps, req_decl)[0], "tampered")

            # Tampered bytes -> tampered
            target.write_bytes(png + b"TAMPER")
            self.assertEqual(inspect_captures(caps, declared)[0], "tampered")

        # Oversized capture returned by driver handled cleanly
        with tempfile.TemporaryDirectory() as tmp:
            lc = FakeLifecycleController()
            drv = FakeBrowserDriver(png_bytes=png + b"\x00" * (MAX_CAPTURE_BYTES + 1))
            res = run_browser_journey_plan(_make_plan(), Path(tmp) / "b", Path(tmp) / "c", lifecycle=lc, driver=drv)
            self.assertEqual(res["checks"][0]["status"], "blocked")
            self.assertEqual(res["checks"][0]["reason"], "oversized_capture")
            self.assertEqual(lc.teardowns, 1)

    def test_interrupts_and_cleanup_refusal_preserve_witnessed_failure(self):
        for behavior in ("interrupt_before_replace", "interrupt_after_replace"):
            with self.subTest(behavior=behavior), tempfile.TemporaryDirectory() as tmp:
                lc = FakeLifecycleController()
                drv = FakeBrowserDriver(behavior=behavior)
                res = run_browser_journey_plan(_make_plan(), Path(tmp) / "b", lifecycle=lc, driver=drv)
                self.assertEqual(res["checks"][0]["status"], "blocked")
                self.assertEqual(res["checks"][0]["reason"], "interrupted")
                self.assertEqual(lc.teardowns, 1)

        # Witnessed failure MUST be preserved alongside unresolved browser + service cleanup!
        with tempfile.TemporaryDirectory() as tmp:
            lc = FakeLifecycleController(teardown_ok=False)
            drv = FakeBrowserDriver(behavior="wrong_text")
            res = run_browser_journey_plan(_make_plan(), Path(tmp) / "b", lifecycle=lc, driver=drv)
            self.assertEqual(res["checks"][0]["status"], "failed")
            self.assertEqual(res["cleanup_status"], "unresolved")
            self.assertEqual(res["verdict"], "failed")
            self.assertEqual([o["kind"] for o in res["unresolved_obligations"]], ["service_cleanup"])

        with tempfile.TemporaryDirectory() as tmp:
            lc = FakeLifecycleController(teardown_ok=False)
            drv = FakeBrowserDriver(behavior="cleanup_refusal")
            res = run_browser_journey_plan(_make_plan(), Path(tmp) / "b", lifecycle=lc, driver=drv)
            self.assertEqual(res["cleanup_status"], "unresolved")
            kinds = {o["kind"] for o in res["unresolved_obligations"]}
            self.assertEqual(kinds, {"browser_cleanup", "service_cleanup"})

    def test_http_journey_driver_real_loopback_with_port_change(self):
        shared_store = {}
        srv1 = _start_notes_server(shared_store)
        srv2 = _start_notes_server(shared_store)
        try:
            lc = FakeLifecycleController(initial_port=srv1.server_port, replace_port=srv2.server_port)
            drv = HttpJourneyDriver()
            with tempfile.TemporaryDirectory() as tmp:
                res = run_browser_journey_plan(_make_plan(), Path(tmp) / "b", Path(tmp) / "c", lifecycle=lc, driver=drv)
                self.assertEqual(res["checks"][0]["status"], "passed")
                self.assertEqual(res["checks"][0]["observed"], {"found": True, "same_id": True, "text": "QA note"})
                self.assertEqual(drv.get_save_requests(), 1)
        finally:
            srv1.shutdown()
            srv1.server_close()
            srv2.shutdown()
            srv2.server_close()

    def test_offline_double_readback_with_browser_absent(self):
        with tempfile.TemporaryDirectory() as tmp:
            plan = _make_plan()
            plan_path = Path(tmp) / "plan.json"
            plan_bytes = canon(plan)
            plan_path.write_bytes(plan_bytes)
            plan_sha = sha256_bytes(plan_bytes)
            bundle = Path(tmp) / "bundle"
            caps = Path(tmp) / "captures"
            caps.mkdir()
            lc = FakeLifecycleController()
            drv = FakeBrowserDriver()

            receipt, code = run_v2_plan(
                str(plan_path),
                plan_sha,
                str(bundle),
                captures_dir=str(caps),
                runner_override=lambda p, b, c: run_browser_journey_plan(p, b, c, lifecycle=lc, driver=drv),
            )
            self.assertEqual(code, 0)
            self.assertEqual(receipt["verdict"], "passed")

            with mock.patch("qasensei_v2.profiles.browser_journey.probe_playwright", return_value=False):
                report = build_report_v2(str(bundle), captures_dir=str(caps))
                self.assertEqual(report["verdict"], "passed")
                self.assertEqual(report["optional_captures_status"], "complete")
                export_dir = Path(tmp) / "export"
                export_dir.mkdir()
                exp_bytes, exp_obj, _rep_bytes, _rep_obj = export_v2(
                    str(bundle),
                    str(export_dir),
                    captures_dir=str(caps),
                )
                exp_sha = sha256_bytes(exp_bytes)
                self.assertEqual(exp_obj["verdict"], "passed")
                _raw_exp, verified_exp, verified_rep = verify_export_v2(
                    str(export_dir / "export.json"),
                    exp_sha,
                    str(bundle),
                    report_path=str(export_dir / "report.json"),
                    captures_dir=str(caps),
                )
                self.assertEqual(verified_exp["verdict"], "passed")
                self.assertEqual(verified_rep["optional_captures_status"], "complete")

    @unittest.skipUnless(
        os.environ.get("QA_SENSEI_REAL_BROWSER") == "1",
        "Opt-in real Playwright test (set QA_SENSEI_REAL_BROWSER=1)",
    )
    def test_opt_in_real_playwright_driver_smoke(self):
        import importlib.metadata
        from qasensei_v2.profiles.container_service import (
            ContainerLifecycleController,
            LocalSocketEngine,
        )

        fixture_dir = Path(__file__).resolve().parent.parent / "fixtures" / "notes-service-v2"
        try:
            pw_ver = importlib.metadata.version("playwright")
        except importlib.metadata.PackageNotFoundError:
            pw_ver = "unknown"
        with tempfile.TemporaryDirectory(prefix="qa-real-browser-") as tmp:
            root = Path(tmp)
            sentinel, hits = _start_sentinel()
            try:
                # 1. Real Chromium + OriginGuard sentinel test + full O/A/B/faulty-memory/B_landed matrix
                cases = [
                    ("O", "failed"),
                    ("A", "passed"),
                    ("B", "passed"),
                    ("faulty-memory", "failed"),
                    ("B_landed", "passed"),
                ]
                for label, expected_verdict in cases:
                    with self.subTest(mode=label):
                        mode = "B" if label == "B_landed" else label
                        jpath = str(root / f"bj-real-{label}.json")
                        bundle = root / f"bundle-{label}"
                        caps = root / f"caps-{label}"
                        caps.mkdir()
                        eng = LocalSocketEngine(mode=mode, fixture_dir=str(fixture_dir))
                        ctrl = ContainerLifecycleController(eng, journal_path=jpath)
                        drv = PlaywrightChromiumDriver()
                        plan = {
                            "schema": "sensei.qa.plan/2.0",
                            "oracle_sha256": "1" * 64,
                            "design_sha256": "2" * 64,
                            "initiative_id": "init-notes-v2",
                            "obligation_id": f"obl-{label}",
                            "operation_id": f"op-{label}",
                            "run_key": f"run-{label}",
                            "scope": "story",
                            "stage": "post_merge" if label == "B_landed" else "pre_merge",
                            "task_id": "task-real-browser",
                            "suite": "notes-v2",
                            "phase": "qualify",
                            "subject_digest": "b" * 64,
                            "subject": {
                                "kind": "service",
                                "label": label,
                                "source_qualified": False,
                                "candidate_ref": None,
                                "artifact": {
                                    "kind": "container_image",
                                    "platform": "linux/amd64",
                                    "algorithm": "sha256",
                                    "digest_scope": "image_config",
                                    "expected_sha256": "a" * 64,
                                },
                            },
                            "candidate": None,
                            "baseline_permission": None,
                            "build_evidence_refs": [],
                            "fixture_digests": {},
                            "runtime_profile": {},
                            "environment": {},
                            "environment_sha256": "5" * 64,
                            "check_ids": [f"CHK-{label}"],
                            "criterion_ids": ["AC-persist"],
                            "deferred_work": [],
                            "limits": {},
                            "checks": [
                                {
                                    "id": f"CHK-{label}",
                                    "criterion_ids": ["AC-persist"],
                                    "required": True,
                                    "timeout_seconds": 60,
                                    "setup": {
                                        "include_replace": True,
                                        "note_text": f"real browser {label}",
                                        "confirmation_text": "Saved",
                                        "capture": True,
                                        "fixture_config": {"mode": mode},
                                    },
                                    "expected": {
                                        "found": True,
                                        "same_id": True,
                                        "text": f"real browser {label}",
                                    },
                                }
                            ],
                        }
                        if label == "B":
                            res = run_browser_journey_plan(plan, bundle, captures_dir=caps, lifecycle=ctrl, driver=drv)
                            pngs = list((caps / "captures").glob("*.png"))
                            self.assertGreaterEqual(len(pngs), 2, pngs)
                        else:
                            res = run_browser_journey_plan(plan, bundle, captures_dir=caps, lifecycle=ctrl, driver=drv)
                        self.assertEqual(res["verdict"], expected_verdict, res["checks"])
                        self.assertEqual(res["cleanup_status"], "clean")

                # 2. Verify Chromium admits the documented HTTP traffic and refuses WebSockets.
                notes = _start_notes_server({}, redirect_to="/health")
                drv_guard = PlaywrightChromiumDriver()
                try:
                    origin = f"http://127.0.0.1:{notes.server_port}"
                    guard = OriginGuard(origin)
                    ctx = drv_guard.open_clean_context(origin, guard)
                    self.assertTrue(drv_guard.check_absent_state(ctx, "/health")["healthy"])
                    drv_guard.navigate(ctx, "/notes")
                    self.assertEqual(ctx["page"].url, f"{origin}/health")
                    for port in (notes.server_port, sentinel.server_port):
                        with self.subTest(websocket_port=port):
                            close_code = ctx["page"].evaluate(
                                """url => new Promise((resolve, reject) => {
                                    const timer = setTimeout(() => reject(new Error("WebSocket did not close")), 3000);
                                    const socket = new WebSocket(url);
                                    socket.addEventListener("close", event => {
                                        clearTimeout(timer);
                                        resolve(event.code);
                                    });
                                })""",
                                f"ws://127.0.0.1:{port}/health",
                            )
                            self.assertEqual(close_code, 1008)
                    self.assertEqual(guard.violation_summary()["by_reason"], {"websocket_blocked": 2})
                    with self.assertRaises(Exception):
                        ctx["page"].goto(f"http://127.0.0.1:{sentinel.server_port}/leak", timeout=3000)
                    drv_guard.close_context(ctx)
                    self.assertFalse(Path(ctx["profile_dir"]).exists())

                    # Exercise the native transport separately from the frame route.
                    transport_context = drv_guard._browser.new_context()
                    try:
                        page = transport_context.new_page()
                        self.assertEqual(page.goto(f"{origin}/health").status, 200)
                        worker_probe = """url => new Promise((resolve, reject) => {
                                const script = `self.onmessage = ({data}) => {
                                    const socket = new WebSocket(data);
                                    socket.onopen = () => self.postMessage("open");
                                    socket.onerror = () => self.postMessage("refused");
                                };`;
                                const scriptUrl = URL.createObjectURL(new Blob([script], {type: "text/javascript"}));
                                const worker = new Worker(scriptUrl);
                                const cleanup = () => {
                                    clearTimeout(timer);
                                    worker.terminate();
                                    URL.revokeObjectURL(scriptUrl);
                                };
                                const timer = setTimeout(() => {
                                    cleanup();
                                    reject(new Error("Worker WebSocket did not settle"));
                                }, 5000);
                                worker.onmessage = event => {
                                    cleanup();
                                    resolve(event.data);
                                };
                                worker.onerror = event => {
                                    cleanup();
                                    reject(new Error(event.message || "Worker did not start"));
                                };
                                worker.postMessage(url);
                            })"""
                        proxy = drv_guard._websocket_blocker
                        with mock.patch.object(proxy, "process_request", wraps=proxy.process_request) as proxy_request:
                            outcome = page.evaluate(worker_probe, f"ws://127.0.0.1:{sentinel.server_port}/health")
                        proxy_request.assert_called()
                        self.assertEqual(outcome, "refused")
                    finally:
                        transport_context.close()
                finally:
                    drv_guard.close()
                    notes.shutdown()
                    notes.server_close()
                self.assertEqual(hits, [], f"Sentinel received off-origin hits: {hits}")
                print(f"REAL_BROWSER_MATRIX_OK: playwright={pw_ver}")
            finally:
                sentinel.shutdown()
                sentinel.server_close()


if __name__ == "__main__":
    unittest.main()
