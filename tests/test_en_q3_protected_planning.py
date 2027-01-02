"""EN-Q3 (#134): Protected QA planning boundary without expanding offline retry authority."""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from contextlib import chdir
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
from tempfile import TemporaryDirectory
import threading
import unittest
from unittest.mock import patch

from qasensei_v2 import evidence
from qasensei_v2.architecture import retry, retry_checkpoint, retry_impact
from qasensei_v2.cli import dispatch_v2
from qasensei_v2.common import QAError, canon, normalized_sha, sha256_bytes
from qasensei_v2.outbound_privacy import PrivacyRefusal
from qasensei_v2.planner import (
    PLANNING_VS_OFFLINE_SUPPORT,
    collect_task_usage,
    native_cli,
    protected_planning_task,
    resolve_stage_route,
    transport,
)
from qasensei_v2.planner.route_boundary import route_boundary
from test_planner_attempt_recovery import _run as run_workflow
from test_planner_stage_manifests_profiles import _contracts, _fake_transport, _planner_config, _story
from test_sensei_core_2 import candidate
from test_sensei_core_3 import (
    BINDING,
    CANARIES,
    EMAIL,
    IDENTIFIER,
    POLICY,
    OfflineSession,
    http_sink,
    ollama,
    verify_clean,
)
from test_sensei_core_4 import GRANT, agree, plan_response, receipts

REPO_ROOT = Path(__file__).resolve().parents[1]
R6_DIR = REPO_ROOT / "fixtures" / "architecture" / "retry-amplification"
R6_HISTORICAL_PROBE_SHA = "b93c2d10bb305a2c222d902371c7f9ec7b9fece942850b555451eff8d8e938d0"
R6_MAPPING_SHA256 = "8aca7357a56f00003463866f1b5218ec26f95ad155d120c1e09aadd17a7d61c2"
R6_APPROVAL_SHA256 = "427beb9f1551fa5183679b832e83900b0c90c315f2917d39493c173dba1d1f34"


def _loopback_ollama_server(response_fn):
    """Run a real local loopback HTTP server on 127.0.0.1 for allowed local planning transport."""
    seen: list[tuple[str, bytes]] = []
    lock = threading.Lock()

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):  # noqa: N802
            length = int(self.headers.get("Content-Length", "0"))
            body = self.rfile.read(length)
            with lock:
                seen.append((self.path, body))
            payload = response_fn(self.path, body)
            raw = canon(payload)
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def log_message(self, format, *args):  # noqa: A002
            return

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, thread, seen


class ProtectedPlanningENQ3Tests(unittest.TestCase):
    def test_ac1_bind_protected_planning_task_and_verify_serialized_request(self):
        # Verify planning-vs-offline support table invariants.
        self.assertTrue(PLANNING_VS_OFFLINE_SUPPORT["plan-workflow"]["supports_outbound_privacy"])
        self.assertTrue(PLANNING_VS_OFFLINE_SUPPORT["plan-workflow"]["supports_route_boundary"])
        self.assertTrue(PLANNING_VS_OFFLINE_SUPPORT["plan-workflow"]["requires_durable_out_dir"])
        self.assertFalse(PLANNING_VS_OFFLINE_SUPPORT["plan-workflow"]["grants_r6_approval"])
        self.assertEqual(PLANNING_VS_OFFLINE_SUPPORT["architecture retry-impact"]["network_mode"], "offline_only")
        self.assertFalse(PLANNING_VS_OFFLINE_SUPPORT["architecture retry-impact"]["model_calls_allowed"])
        self.assertFalse(PLANNING_VS_OFFLINE_SUPPORT["plan-acceptance"]["supports_route_boundary"])

        verified_bodies: list[bytes] = []
        authorized_dests: list[tuple[str, str]] = []

        def verifier(packet, *, policy, native_action):
            verify_clean(packet, policy=policy, native_action=native_action)
            if packet["surface"] == "model-request":
                verified_bodies.append(canon(packet["payload"]["body"]).rstrip(b"\n"))

        def authorizer(kind, dest):
            authorized_dests.append((kind, dest))
            return True

        with TemporaryDirectory() as td:
            out_dir = Path(td) / "protected-run"
            with http_sink(plan_response()) as sent:
                with protected_planning_task(
                    task_id="en-q3-ac1",
                    session=OfflineSession("[TASK_ONE]"),
                    require_clean=verifier,
                    authorize=authorizer,
                    privacy_binding_sha256=BINDING,
                    resolve_route=agree,
                    grant_sha256=GRANT,
                    out_dir=out_dir,
                    policy=POLICY,
                    allowed_destinations=("http://127.0.0.1:11434/api/chat",),
                    max_calls=5,
                ) as scope:
                    result = run_workflow(out_dir, None, operation_id="op-en-q3-ac1")
                    self.assertEqual(result["manifest"]["status"], "completed")
                    self.assertEqual(scope.calls_used, len(sent))

            self.assertGreater(len(sent), 0)
            # Every wire body sent matches the exact final verified serialized request.
            sent_bodies = [body for _, _, body in sent]
            for sent_body in sent_bodies:
                self.assertIn(sent_body, verified_bodies)
            # Every attempt receipt binds the exact grant, route, and request digest.
            usage_trace = collect_task_usage(out_dir, operation_id="op-en-q3-ac1")
            self.assertEqual(usage_trace["receipt_count"], len(sent))
            self.assertEqual(usage_trace["reconciled"]["confirmed"], len(sent))
            for entry in usage_trace["trace"]:
                self.assertEqual(entry["grant_sha256"], GRANT)
                self.assertIsNotNone(entry["request_sha256"])
                self.assertIsNotNone(entry["route_sha256"])

            # Zero budget ceiling holds before send with zero files written.
            zero_dir = Path(td) / "zero-budget"
            with http_sink(plan_response()) as zero_sent:
                with protected_planning_task(
                    task_id="en-q3-zero",
                    session=OfflineSession("[TASK_ZERO]"),
                    require_clean=verify_clean,
                    authorize=lambda *_: True,
                    privacy_binding_sha256=BINDING,
                    resolve_route=agree,
                    grant_sha256=GRANT,
                    out_dir=zero_dir,
                    policy=POLICY,
                    max_calls=0,
                ):
                    with self.assertRaises(QAError) as held:
                        run_workflow(zero_dir, None)
            self.assertEqual(held.exception.code, "insufficient_call_budget")
            self.assertEqual(zero_sent, [])

    def test_ac2_allowed_local_transport_receipt_screening_and_independent_injections(self):
        make = _fake_transport([])

        def handle_post(path, body):
            data = json.loads(body)
            content, model, _ = make({"model": data["model"]}, data["messages"])
            return {**ollama(content), "model": model}

        server, thread, seen = _loopback_ollama_server(handle_post)
        try:
            port = server.server_address[1]
            base_url = f"http://127.0.0.1:{port}/api"
            endpoint = f"{base_url}/chat"
            with TemporaryDirectory() as td:
                root = Path(td)
                story = _story(title=f"Check participant {IDENTIFIER} with contact {EMAIL}")
                story_path = root / "story.json"
                subj_path = root / "subject.json"
                contracts_path = root / "contracts.json"
                cfg_path = root / "planner.json"
                out_dir = root / "loopback-wf"
                story_path.write_bytes(canon(story))
                subj_path.write_bytes(canon({
                    "repo": "example/qa", "base": "a" * 40, "head": None,
                    "source_id": "story-loopback-1", "content_sha256": "b" * 64,
                }))
                contracts_path.write_bytes(canon(_contracts()))
                cfg_path.write_bytes(canon({
                    "schema": _planner_config()["schema"],
                    "default_route": {
                        "provider": "local-ollama",
                        "model": "fixture-loopback",
                        "base_url": base_url,
                        "max_retries": 0,
                    },
                }))
                surfaces: list[str] = []

                def record_verify(packet, **kwargs):
                    verify_clean(packet, **kwargs)
                    surfaces.append(packet["surface"])

                with chdir(root), protected_planning_task(
                    task_id="en-q3-loopback",
                    session=OfflineSession("[LOOPBACK_PARTICIPANT]"),
                    require_clean=record_verify,
                    authorize=lambda *_: True,
                    privacy_binding_sha256=BINDING,
                    resolve_route=agree,
                    grant_sha256=GRANT,
                    out_dir=out_dir,
                    policy=POLICY,
                    allowed_destinations=(endpoint,),
                ), patch("qasensei_v2.cli.write_all") as stdout_mock:
                    code = dispatch_v2([
                        "plan-workflow",
                        "--config", str(cfg_path),
                        "--story", str(story_path),
                        "--subject", str(subj_path),
                        "--profiles", "installed-package/1",
                        "--contracts", str(contracts_path),
                        "--operation-id", "op-loopback-1",
                        "--out-dir", str(out_dir),
                    ])
                self.assertEqual(code, 0, stdout_mock.call_args)
                self.assertGreater(len(seen), 0)
                # Screen request, provider envelope, provider content, planner receipt, and CLI stdout.
                for expected_surface in ("model-request", "provider-envelope", "provider-content",
                                         "planner-receipt", "cli-stdout"):
                    self.assertIn(expected_surface, surfaces)
                # No canary leaked onto the wire or into any durable JSON file.
                for _, wire_body in seen:
                    for canary in CANARIES:
                        self.assertNotIn(canary.encode(), wire_body)
                for art in out_dir.rglob("*.json"):
                    raw = art.read_bytes()
                    for canary in CANARIES:
                        self.assertNotIn(canary.encode(), raw)
                self.assertEqual(stdout_mock.call_count, 1)
                usage_trace = collect_task_usage(out_dir, operation_id="op-loopback-1")
                self.assertEqual(usage_trace["receipt_count"], len(seen))

                # Injection 1: Late field change after privacy filtering -> refused with 0 sends.
                seen_before = len(seen)
                orig_payload = transport._http_payload
                call_n = 0

                def late_mutate(route, messages):
                    nonlocal call_n
                    call_n += 1
                    url, body = orig_payload(route, messages)
                    if call_n == 2:
                        body["late_field"] = "mutated-after-filter"
                    return url, body

                late_dir = root / "late-change"
                with protected_planning_task(
                    task_id="en-q3-late",
                    session=OfflineSession("[LATE]"),
                    require_clean=verify_clean,
                    authorize=lambda *_: True,
                    privacy_binding_sha256=BINDING,
                    resolve_route=agree,
                    grant_sha256=GRANT,
                    out_dir=late_dir,
                    policy=POLICY,
                    allowed_destinations=(endpoint,),
                ), patch.object(transport, "_http_payload", side_effect=late_mutate):
                    with self.assertRaises(PrivacyRefusal):
                        run_workflow(late_dir, None, planner_config=json.loads(cfg_path.read_bytes()))
                self.assertEqual(len(seen), seen_before)
                self.assertEqual(receipts(late_dir), [])

                # Injection 2: Synthetic canary survives session -> refused before send.
                class LeakySession(OfflineSession):
                    def sanitize(self, packet, *, native_action):
                        return packet

                canary_dir = root / "canary-blocked"
                canary_story = _story(title=f"Canary {IDENTIFIER}")
                with protected_planning_task(
                    task_id="en-q3-canary",
                    session=LeakySession("[NOOP]"),
                    require_clean=verify_clean,
                    authorize=lambda *_: True,
                    privacy_binding_sha256=BINDING,
                    resolve_route=agree,
                    grant_sha256=GRANT,
                    out_dir=canary_dir,
                    policy=POLICY,
                    allowed_destinations=(endpoint,),
                ):
                    with self.assertRaises(PrivacyRefusal):
                        run_workflow(
                            canary_dir, None,
                            story_input=canary_story,
                            planner_config=json.loads(cfg_path.read_bytes()),
                        )
                self.assertEqual(len(seen), seen_before)
                self.assertEqual(receipts(canary_dir), [])

                # Injection 3: Grant revoked/changed before send -> refused before send.
                grant_dir = root / "grant-revoked"
                with protected_planning_task(
                    task_id="en-q3-grant-change",
                    session=OfflineSession("[REVOKED]"),
                    require_clean=verify_clean,
                    authorize=lambda *_: False,
                    privacy_binding_sha256=BINDING,
                    resolve_route=agree,
                    grant_sha256=GRANT,
                    out_dir=grant_dir,
                    policy=POLICY,
                    allowed_destinations=(endpoint,),
                ):
                    with self.assertRaises(PrivacyRefusal):
                        run_workflow(grant_dir, None, planner_config=json.loads(cfg_path.read_bytes()))
                self.assertEqual(len(seen), seen_before)
                self.assertEqual(receipts(grant_dir), [])
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=5)

    def test_ac3_refuse_opaque_native_cli_unsupported_tool_unverified_sink_route_change_and_concurrent_isolation(self):
        with TemporaryDirectory() as td:
            root = Path(td)

            # 1. Opaque native CLI routes refuse BEFORE process launch (no provider substitution).
            with patch.object(native_cli, "run_bounded") as launch:
                for provider in ("codex", "gemini-cli", "muse"):
                    cli_dir = root / f"cli-{provider}"
                    cfg = {
                        "schema": _planner_config()["schema"],
                        "default_route": {"provider": provider, "model": "fixture", "max_retries": 0},
                    }
                    with protected_planning_task(
                        task_id=f"en-q3-cli-{provider}",
                        session=OfflineSession("[CLI]"),
                        require_clean=verify_clean,
                        authorize=lambda *_: True,
                        privacy_binding_sha256=BINDING,
                        resolve_route=agree,
                        grant_sha256=GRANT,
                        out_dir=cli_dir,
                        policy=POLICY,
                    ):
                        with self.assertRaises((PrivacyRefusal, QAError)):
                            run_workflow(cli_dir, None, planner_config=cfg)
                launch.assert_not_called()

            # 2. Unsupported tool channel in planner packet or route options refuses BEFORE send.
            from qasensei_v2.planner.route_boundary import resolution_request
            from test_sensei_core_3 import route as make_route, stage as call_stage

            for tool_key in ("tools", "tool_choice", "functions", "mcp_servers"):
                with http_sink(plan_response()) as sent:
                    # RS-EDCF17: Standalone call_stage_model ALSO refuses unsupported tool keys before send.
                    with self.assertRaises(QAError) as standalone_tool_refused:
                        call_stage(input={tool_key: [{"name": "shell_exec"}]})
                    self.assertEqual(standalone_tool_refused.exception.code, "route_boundary_hold")

                    # RS-FF96BA: Inside protected_planning_task (outbound_privacy active), PrivacyRefusal is preserved!
                    with protected_planning_task(
                        task_id=f"en-q3-tool-{tool_key}",
                        session=OfflineSession("[TOOL]"),
                        require_clean=verify_clean,
                        authorize=lambda *_: True,
                        privacy_binding_sha256=BINDING,
                        resolve_route=agree,
                        grant_sha256=GRANT,
                        out_dir=root / f"tool-{tool_key}",
                        policy=POLICY,
                    ):
                        with self.assertRaises(PrivacyRefusal):
                            call_stage(input={tool_key: [{"name": "shell_exec"}]})
                        with self.assertRaises(PrivacyRefusal):
                            resolution_request({
                                **make_route(),
                                "request_options": {tool_key: [{"name": "shell_exec"}]},
                            })

                    # Route-boundary only (no outbound_privacy) raises QAError(code="route_boundary_hold").
                    with route_boundary(agree, grant_sha256=GRANT):
                        with self.assertRaises(QAError) as opt_refused:
                            resolution_request({
                                **make_route(),
                                "request_options": {tool_key: [{"name": "shell_exec"}]},
                            })
                        self.assertEqual(opt_refused.exception.code, "route_boundary_hold")
                self.assertEqual(sent, [])

            # Ollama tool_calls response is treated as incomplete (never executes a tool loop).
            _, _, ollama_usage = transport._extract_ollama_response(
                {"model": "fixture", "done": True, "message": {"content": "", "tool_calls": [{"name": "exec"}]}},
                "fixture",
            )
            self.assertEqual(ollama_usage["finish_reason"], "incomplete")

            # 3. Unverified sink / custom transport / disallowed destination refuses BEFORE send.
            sink_dir = root / "unverified-sink"
            with http_sink(plan_response()) as sent:
                with protected_planning_task(
                    task_id="en-q3-sink",
                    session=OfflineSession("[SINK]"),
                    require_clean=verify_clean,
                    authorize=lambda *_: True,
                    privacy_binding_sha256=BINDING,
                    resolve_route=agree,
                    grant_sha256=GRANT,
                    out_dir=sink_dir,
                    policy=POLICY,
                    allowed_destinations=("http://127.0.0.1:19999/api/chat",),
                ):
                    with self.assertRaises(QAError) as refused:
                        run_workflow(sink_dir, None)
            self.assertEqual(refused.exception.code, "route_boundary_hold")
            self.assertEqual(sent, [])

            # Path-scoped allowed_destinations rejects sibling paths on the exact same origin.
            sibling_dir = root / "sibling-path-sink"
            with http_sink(plan_response()) as sib_sent:
                with protected_planning_task(
                    task_id="en-q3-sibling-path",
                    session=OfflineSession("[SIB]"),
                    require_clean=verify_clean,
                    authorize=lambda *_: True,
                    privacy_binding_sha256=BINDING,
                    resolve_route=agree,
                    grant_sha256=GRANT,
                    out_dir=sibling_dir,
                    policy=POLICY,
                    allowed_destinations=("http://127.0.0.1:11434/api/other",),
                ):
                    with self.assertRaises(PrivacyRefusal):
                        run_workflow(sibling_dir, None)
            self.assertEqual(sib_sent, [])

            # Custom transport refused under protected task.
            custom_dir = root / "custom-transport"
            with protected_planning_task(
                task_id="en-q3-custom",
                session=OfflineSession("[CUSTOM]"),
                require_clean=verify_clean,
                authorize=lambda *_: True,
                privacy_binding_sha256=BINDING,
                resolve_route=agree,
                grant_sha256=GRANT,
                out_dir=custom_dir,
                policy=POLICY,
            ):
                with self.assertRaises(QAError) as refused_custom:
                    run_workflow(custom_dir, None, transport_fn=lambda *_: self.fail("custom transport ran"))
            self.assertEqual(refused_custom.exception.code, "route_boundary_hold")

            # Ephemeral single-stage CLI refused under route_boundary before send.
            with route_boundary(agree, grant_sha256=GRANT), patch("qasensei_v2.cli.emit") as out_mock:
                code = dispatch_v2(["plan-acceptance", "--story", "missing.json", "--subject", "missing.json"])
            self.assertEqual(code, 2)
            self.assertEqual(out_mock.call_args.args[0]["code"], "route_boundary_hold")

            # 4. Two simultaneous QA tasks cannot exchange scopes, pseudonyms, or usage records.
            grant_a = normalized_sha("concurrent-grant-a")
            grant_b = normalized_sha("concurrent-grant-b")
            bind_a = sha256_bytes(b"concurrent-privacy-a")
            bind_b = sha256_bytes(b"concurrent-privacy-b")
            dir_a = root / "concurrent-a"
            dir_b = root / "concurrent-b"
            barrier = threading.Barrier(2)

            def make_agree(grant_pin):
                return lambda req: {
                    "schema": "sensei.qa.route-compatibility/1",
                    "status": "verified",
                    "request_sha256": normalized_sha(req),
                    "grant_sha256": grant_pin,
                }

            def worker(label, op_id, out_dir, grant_pin, bind_pin):
                with protected_planning_task(
                    task_id=f"task-{label}",
                    session=OfflineSession(f"[SCOPE_{label}]"),
                    require_clean=verify_clean,
                    authorize=lambda *_: True,
                    privacy_binding_sha256=bind_pin,
                    resolve_route=make_agree(grant_pin),
                    grant_sha256=grant_pin,
                    out_dir=out_dir,
                    policy=POLICY,
                ):
                    barrier.wait(timeout=5)
                    story = _story(title=f"Concurrent {label} {IDENTIFIER}")
                    res = run_workflow(out_dir, None, story_input=story, operation_id=op_id)
                    return res, collect_task_usage(out_dir, operation_id=op_id)

            with http_sink(plan_response()):
                with ThreadPoolExecutor(max_workers=2) as pool:
                    fut_a = pool.submit(worker, "A", "op-conc-a", dir_a, grant_a, bind_a)
                    fut_b = pool.submit(worker, "B", "op-conc-b", dir_b, grant_b, bind_b)
                    res_a, usage_a = fut_a.result(timeout=30)
                    res_b, usage_b = fut_b.result(timeout=30)

            self.assertEqual(res_a["manifest"]["status"], "completed")
            self.assertEqual(res_b["manifest"]["status"], "completed")
            self.assertTrue(all(row["grant_sha256"] == grant_a for row in usage_a["trace"]))
            self.assertTrue(all(row["grant_sha256"] == grant_b for row in usage_b["trace"]))
            self.assertTrue(all(row["operation_id"] == "op-conc-a" for row in usage_a["trace"]))
            self.assertTrue(all(row["operation_id"] == "op-conc-b" for row in usage_b["trace"]))
            # Cross-task usage collection detects operation mismatch.
            with self.assertRaises(QAError) as cross:
                collect_task_usage(dir_a, operation_id="op-conc-b")
            self.assertEqual(cross.exception.code, "cross_task_usage_mismatch")
            # Active durable directory cannot be bound simultaneously by two tasks.
            with protected_planning_task(
                task_id="holder",
                session=OfflineSession("[H]"),
                require_clean=verify_clean,
                authorize=lambda *_: True,
                privacy_binding_sha256=bind_a,
                resolve_route=make_agree(grant_a),
                grant_sha256=grant_a,
                out_dir=root / "shared-dir-conflict",
                policy=POLICY,
            ):
                def second_binder():
                    with protected_planning_task(
                        task_id="contender",
                        session=OfflineSession("[C]"),
                        require_clean=verify_clean,
                        authorize=lambda *_: True,
                        privacy_binding_sha256=bind_b,
                        resolve_route=make_agree(grant_b),
                        grant_sha256=grant_b,
                        out_dir=root / "shared-dir-conflict",
                        policy=POLICY,
                    ):
                        pass

                with ThreadPoolExecutor(max_workers=1) as pool:
                    with self.assertRaises(QAError) as dup:
                        pool.submit(second_binder).result(timeout=5)
                self.assertEqual(dup.exception.code, "route_boundary_hold")

    def test_ac4_retry_impact_offline_no_network_no_model_no_route_authority_no_plan_as_test(self):
        with TemporaryDirectory() as td:
            root = Path(td)
            subject = candidate(root / "offline-retry", (3, 1, 3), service_before=3)
            pin = sha256_bytes(canon(subject))

            def deny_network(*args, **kwargs):
                raise AssertionError("network access is forbidden on offline retry-impact path")

            with (
                patch.object(socket.socket, "connect", side_effect=deny_network),
                patch.object(transport, "call_stage_model", side_effect=AssertionError("model call forbidden")),
                patch.object(retry, "freeze_retry", side_effect=AssertionError("probe approval forbidden")),
            ):
                result = retry_impact.run_retry_impact(subject, pin, max_checks=3)

            self.assertEqual(result["status"], "failed")
            self.assertEqual(result["observations"][0]["attempts"], 9)
            self.assertTrue(result["observations"][1]["error_preserved"])
            self.assertTrue(result["observations"][2]["success_preserved"])

            # Route boundary CANNOT turn route resolution into retry-impact test authority or R6 approval.
            with route_boundary(agree, grant_sha256=GRANT):
                held = retry_impact.run_retry_impact(subject, pin, max_checks=3)
                self.assertEqual(held["status"], "incomplete")
                self.assertEqual(held["reason"], "route_boundary_not_test_authority")
                self.assertEqual(held["observations"], [])

                with patch("qasensei_v2.cli.emit") as out_mock:
                    code = dispatch_v2(["architecture", "retry-impact", "--subject", "s.json", "--subject-sha256", pin])
                self.assertEqual(code, 2)
                self.assertEqual(out_mock.call_args.args[0]["code"], "route_boundary_hold")

                with self.assertRaises(QAError) as r6_held:
                    retry.freeze_retry({}, "0" * 64, {}, {})
                self.assertEqual(r6_held.exception.code, "route_boundary_hold")

                with self.assertRaises(QAError) as r6_run_held:
                    retry.run_retry(root / "no-r6", {}, "0" * 64, {}, "0" * 64, {})
                self.assertEqual(r6_run_held.exception.code, "route_boundary_hold")

            # A planning output can NEVER be accepted or counted as a retry test result.
            planner_output = {
                "schema": "sensei.qa.stage-output/1.0",
                "stage": "acceptance",
                "status": "completed",
                "payload": {"verdict": "passed", "attempts": 3},
            }
            plan_pin = sha256_bytes(canon(planner_output))
            rejected = retry_impact.run_retry_impact(planner_output, plan_pin, max_checks=3)
            self.assertEqual(rejected["status"], "incomplete")
            self.assertEqual(rejected["observations"], [])

    def test_ac5_r6_unchanged_mismatched_byte_refusal_and_standalone_qa_control(self):
        # 1. R6 mapping.json and approval.json retain exact pinned bytes with historical probe pin intact.
        mapping_raw = (R6_DIR / "mapping.json").read_bytes()
        approval_raw = (R6_DIR / "approval.json").read_bytes()
        self.assertEqual(sha256_bytes(mapping_raw), R6_MAPPING_SHA256)
        self.assertEqual(sha256_bytes(approval_raw), R6_APPROVAL_SHA256)
        mapping = json.loads(mapping_raw)
        approval = json.loads(approval_raw)
        self.assertEqual(mapping["mappings"][0]["probe_wheel_sha256"], R6_HISTORICAL_PROBE_SHA)
        self.assertEqual(approval["decision"], "approved")

        # 2. Mismatched probe wheel bytes refuse BEFORE launching any probe subprocess.
        with TemporaryDirectory() as td:
            root = Path(td)
            subject = candidate(root / "mismatch", (1, 1, 3), service_before=3)
            probe_path = Path(subject["probe"]["path"])
            probe_path.write_bytes(probe_path.read_bytes() + b"\x00tampered")
            pin = sha256_bytes(canon(subject))
            with patch.object(evidence, "run_v2_plan") as run_mock:
                res = retry_impact.run_retry_impact(subject, pin, max_checks=3)
            self.assertEqual(res["status"], "incomplete")
            self.assertEqual(res["reason"], "stale_probe_wheel")
            self.assertEqual(res["observations"], [])
            run_mock.assert_not_called()

        # 3. Standalone QA control works completely without sensei_core installed/importable.
        with TemporaryDirectory() as td:
            root = Path(td)
            subject = candidate(root / "standalone", (1, 1, 3), service_before=3)
            raw = canon(subject)
            subj_path = root / "subject.json"
            subj_path.write_bytes(raw)
            cp_dir = root / "cp"
            env = {k: v for k, v in os.environ.items() if not k.startswith("SENSEI_")}
            env["PYTHONPATH"] = str(REPO_ROOT)
            code = (
                "import sys\n"
                "sys.meta_path.insert(0, type('NoCore', (), {'find_spec': staticmethod(lambda n, *a: (_ for _ in ()).throw(ImportError('no core')) if n.startswith('sensei_core') else None)})())\n"
                "import qasensei\n"
                f"raise SystemExit(qasensei.main(['architecture', 'retry-impact', '--subject', {str(subj_path)!r}, '--subject-sha256', {sha256_bytes(raw)!r}, '--max-checks', '3', '--checkpoint-dir', {str(cp_dir)!r}]))\n"
            )
            proc = subprocess.run([sys.executable, "-B", "-c", code], capture_output=True, text=True, env=env, timeout=60)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            out = json.loads(proc.stdout)
            self.assertEqual(out["status"], "passed")
            self.assertEqual(out["observations"][0]["attempts"], 3)


if __name__ == "__main__":
    unittest.main()
