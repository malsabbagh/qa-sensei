"""Tests for #20 `container-service/1` lifecycle, fault matrix, reconcile, and real-HTTP fixtures."""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import subprocess
import tempfile
import threading
import time
import unittest
from unittest import mock

from qasensei_v2.common import is_witnessed_mismatch, loads_strict, normalized_sha, read_regular
from qasensei_v2.contracts import validate_v2
from qasensei_v2.lifecycle import (
    LifecycleController,
    LifecycleError,
    verify_handle_contract,
    verify_replacement_transition,
)
from qasensei_v2.profiles.container_service import (
    ContainerLifecycleController,
    DockerEngine,
    FIRST_QUALIFICATION_PLATFORM,
    FakeContainerEngine,
    JOURNAL_SCHEMA,
    LocalSocketEngine,
    OWNER_LABEL_NONCE,
    OWNER_LABEL_RUN_ID,
    PROFILE_DESCRIPTOR,
    PROFILE_ID,
    PROFILE_SCHEMA_DEF,
    _http_call,
    build_profile_descriptor,
    detect_host_platform,
    run_container_service_plan,
)

IMG_DIGEST = "a" * 64
SUBJ_DIGEST = "b" * 64


def _make_plan(mode="B", checks=None, runtime_extra=None):
    default_checks = [
        {
            "id": "C-store",
            "criterion_ids": ["CRIT-1"],
            "required": True,
            "setup": {"container_check": "C-store"},
            "expected": {"found": True, "same_id": True, "text": "durable-note-body"},
        },
        {
            "id": "C-save",
            "criterion_ids": ["CRIT-2"],
            "required": True,
            "setup": {"container_check": "C-save"},
            "expected": {"found": True, "same_id": True, "text": "saved-note-body"},
        },
        {
            "id": "C-restart",
            "criterion_ids": ["CRIT-3"],
            "required": True,
            "setup": {"container_check": "C-restart"},
            "expected": {"found": True, "same_id": True, "text": "persistent-note-body"},
        },
    ]
    return {
        "schema": "sensei.qa.plan/2.0",
        "run_key": f"run-{mode}-{time.monotonic_ns()}",
        "operation_id": "op-container-test",
        "scope": "story",
        "stage": "pre_merge",
        "profile_id": PROFILE_ID,
        "subject_digest": SUBJ_DIGEST,
        "subject": {
            "kind": "container",
            "label": mode,
            "source_qualified": False,
            "artifact": {
                "kind": "container_image",
                "platform": FIRST_QUALIFICATION_PLATFORM,
                "algorithm": "sha256",
                "digest_scope": "oci_image",
                "expected_sha256": IMG_DIGEST,
            },
        },
        "runtime_profile": {"mode": mode, **(runtime_extra or {})},
        "checks": checks if checks is not None else default_checks,
    }


def _start_kwargs(run_id="run-1", **extra):
    return {
        "run_id": run_id,
        "operation_id": "op-1",
        "subject_digest": SUBJ_DIGEST,
        "scope": "story",
        "image_digest": IMG_DIGEST,
        "platform": FIRST_QUALIFICATION_PLATFORM,
        "deadline_monotonic": time.monotonic() + 120.0,
        **extra,
    }


class TestContainerServiceContract(unittest.TestCase):
    def test_descriptor_and_schema_def(self):
        self.assertEqual(PROFILE_DESCRIPTOR["id"], PROFILE_ID)
        validate_v2("profile-descriptor", PROFILE_DESCRIPTOR)
        self.assertEqual(PROFILE_DESCRIPTOR["platforms"], [FIRST_QUALIFICATION_PLATFORM])
        self.assertEqual(PROFILE_SCHEMA_DEF["type"], "object")
        self.assertFalse(PROFILE_SCHEMA_DEF["additionalProperties"])
        self.assertIn("container_hardening", PROFILE_SCHEMA_DEF["required"])

        local_context = subprocess.CompletedProcess(
            [], 0, stdout='["default","unix:///var/run/docker.sock"]', stderr="",
        )
        with (
            mock.patch.dict(os.environ, {}, clear=True),
            mock.patch("qasensei_v2.profiles.container_service.shutil.which", return_value="/usr/bin/docker"),
            mock.patch("qasensei_v2.profiles.container_service.detect_host_platform", return_value="linux/amd64"),
            mock.patch("qasensei_v2.profiles.container_service.subprocess.run", return_value=local_context),
        ):
            desc = build_profile_descriptor()
            self.assertTrue(desc["qualified"])
            self.assertTrue(desc["available"])
            self.assertEqual(desc["missing_prerequisites"], [])

        with (
            mock.patch.dict(os.environ, {}, clear=True),
            mock.patch("qasensei_v2.profiles.container_service.shutil.which", return_value="/usr/bin/docker"),
            mock.patch("qasensei_v2.profiles.container_service.detect_host_platform", return_value="darwin/arm64"),
            mock.patch("qasensei_v2.profiles.container_service.subprocess.run", return_value=local_context),
        ):
            desc = build_profile_descriptor()
            self.assertFalse(desc["qualified"])
            self.assertTrue(desc["available"])
            self.assertIn("unqualified_platform:darwin/arm64", desc["missing_prerequisites"])

        with (
            mock.patch.dict(os.environ, {"DOCKER_HOST": ""}, clear=False),
            mock.patch("qasensei_v2.profiles.container_service.shutil.which", return_value=None),
            mock.patch("qasensei_v2.profiles.container_service.detect_host_platform", return_value="linux/amd64"),
        ):
            desc = build_profile_descriptor()
            self.assertFalse(desc["qualified"])
            self.assertFalse(desc["available"])
            self.assertIn("docker_cli_missing", desc["missing_prerequisites"])

        with (
            mock.patch.dict(os.environ, {"DOCKER_HOST": "tcp://remote:2376"}, clear=False),
            mock.patch("qasensei_v2.profiles.container_service.shutil.which", return_value="/usr/bin/docker"),
            mock.patch("qasensei_v2.profiles.container_service.detect_host_platform", return_value="linux/amd64"),
        ):
            desc = build_profile_descriptor()
            self.assertFalse(desc["qualified"])
            self.assertFalse(desc["available"])
            self.assertIn("remote_docker_host_disallowed", desc["missing_prerequisites"])

        expected_local = (
            not PROFILE_DESCRIPTOR["missing_prerequisites"]
            and detect_host_platform() == FIRST_QUALIFICATION_PLATFORM
        )
        self.assertEqual(PROFILE_DESCRIPTOR["qualified"], expected_local)

    def test_protocol_conformance(self):
        ctrl = ContainerLifecycleController(FakeContainerEngine())
        self.assertIsInstance(ctrl, LifecycleController)

    def test_docker_engine_refuses_remote_daemon_and_non_loopback(self):
        engine = DockerEngine()
        old = os.environ.get("DOCKER_HOST")
        try:
            os.environ["DOCKER_HOST"] = "tcp://remote-host:2376"
            with self.assertRaises(LifecycleError) as ctx:
                engine.preflight(platform=FIRST_QUALIFICATION_PLATFORM, budget_seconds=5)
            self.assertEqual(ctx.exception.code, "remote_daemon_refused")
        finally:
            if old is None:
                os.environ.pop("DOCKER_HOST", None)
            else:
                os.environ["DOCKER_HOST"] = old

        with self.assertRaises(LifecycleError) as ctx:
            engine.probe_http("http://192.0.2.10:8080/health")
        self.assertEqual(ctx.exception.code, "non_loopback_exposure")

        with self.assertRaises(LifecycleError) as ctx:
            engine.create_container(
                "bad",
                "app",
                "notes-app:latest",
                network="net-1",
                env={},
                labels={},
                mounts=[],
                publish_loopback_port=8080,
                hardening={"user": "65534:65534", "cap_drop": "ALL", "cpus": "1", "memory": "512m", "pids_limit": "128"},
                budget_seconds=5,
            )
        self.assertEqual(ctx.exception.code, "tag_only_rejected")


class TestDockerDaemonBinding(unittest.TestCase):
    def test_remote_default_and_override_contexts_refused_before_image_load(self):
        with tempfile.TemporaryDirectory() as tmp:
            archive = Path(tmp) / "fixture.tar"
            archive.write_bytes(b"test fixture")
            for env in ({}, {"DOCKER_CONTEXT": "selected"}):
                with self.subTest(env=env), mock.patch.dict(os.environ, env, clear=True):
                    context = json.dumps([env.get("DOCKER_CONTEXT", "default"), "tcp://docker.example.invalid:2375"])
                    with mock.patch(
                        "qasensei_v2.profiles.container_service.subprocess.run",
                        return_value=subprocess.CompletedProcess([], 0, stdout=context, stderr=""),
                    ) as run:
                        with self.assertRaises(LifecycleError) as refused:
                            DockerEngine().load_image(
                                archive, None, platform=FIRST_QUALIFICATION_PLATFORM, budget_seconds=5,
                            )
                        self.assertEqual(refused.exception.code, "remote_daemon_refused")
                        run.assert_called_once()
                        self.assertEqual(run.call_args.args[0][:3], ["docker", "context", "inspect"])
                        self.assertEqual(run.call_args.kwargs["env"], env)

    def test_local_socket_pinned_and_context_changes_refused(self):
        host = "unix:///var/run/docker.sock"
        binding = ["selected", host]
        info = json.dumps({"OSType": "linux", "Architecture": "x86_64"})

        def run_docker(cmd, **kwargs):
            if cmd[1:3] == ["context", "inspect"]:
                return subprocess.CompletedProcess(cmd, 0, json.dumps(binding), "")
            self.assertEqual(cmd[1:3], ["--host", host])
            self.assertNotIn("DOCKER_CONTEXT", kwargs["env"])
            self.assertNotIn("DOCKER_HOST", kwargs["env"])
            return subprocess.CompletedProcess(cmd, 0, info if cmd[3] == "info" else "", "")

        with (
            mock.patch.dict(os.environ, {"DOCKER_CONTEXT": "selected", "DOCKER_HOST": host}, clear=True),
            mock.patch("qasensei_v2.profiles.container_service.subprocess.run", side_effect=run_docker) as run,
        ):
            engine = DockerEngine()
            preflight = engine.preflight(platform=FIRST_QUALIFICATION_PLATFORM, budget_seconds=5)
            self.assertTrue(preflight["available"])
            self.assertEqual(preflight["platform"], FIRST_QUALIFICATION_PLATFORM)
            self.assertEqual(preflight["docker_context_sha256"], normalized_sha(binding))
            engine.start_container("test-container", budget_seconds=5)
            engine.remove_network("test-network", budget_seconds=5)
            self.assertEqual(
                [call.args[0][3:] for call in run.call_args_list if call.args[0][1] == "--host"],
                [["info", "--format", "{{json .}}"], ["start", "test-container"], ["network", "rm", "test-network"]],
            )
            for new_binding in (
                ["selected", "unix:///tmp/other.sock"],
                ["other-context", host],
            ):
                with self.subTest(binding=new_binding):
                    binding[:] = new_binding
                    run.reset_mock()
                    with self.assertRaises(LifecycleError) as refused:
                        engine.remove_network("test-network", budget_seconds=5)
                    self.assertEqual(refused.exception.code, "docker_context_changed")
                    run.assert_called_once()
                    self.assertEqual(run.call_args.args[0][1:3], ["context", "inspect"])

    def _write_journal(self, host=None):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        path = Path(tmp.name) / "journal.json"
        data = {"schema": JOURNAL_SCHEMA, "run_id": "test-run", "owner_nonce": "test-nonce"}
        if host is not None:
            data["docker_context_sha256"] = normalized_sha(["default", host])
        path.write_text(json.dumps(data), encoding="utf-8")
        return path

    def test_reconcile_compares_live_context_with_journal_binding(self):
        default_host = "unix:///var/run/docker.sock"
        other_host = "unix:///tmp/other.sock"
        for saved_host, live_host, status in (
            (default_host, default_host, "clean"),
            (default_host, other_host, "unresolved"),
            (None, other_host, "clean"),
        ):
            def run_docker(cmd, **kwargs):
                output = json.dumps(["default", live_host]) if cmd[1:3] == ["context", "inspect"] else ""
                return subprocess.CompletedProcess(cmd, 0, stdout=output, stderr="")

            with (
                self.subTest(saved_host=saved_host, live_host=live_host),
                mock.patch.dict(os.environ, {}, clear=True),
                mock.patch("qasensei_v2.profiles.container_service.subprocess.run", side_effect=run_docker) as run,
            ):
                journal = self._write_journal(saved_host)
                result = ContainerLifecycleController(DockerEngine()).reconcile(journal)
                self.assertEqual(result["cleanup_status"], status)
                calls = [call.args[0][1:3] for call in run.call_args_list]
                if status == "clean":
                    self.assertIn(["context", "inspect"], calls)
                    self.assertIn(["--host", live_host], calls)
                    self.assertTrue(all(call in (["context", "inspect"], ["--host", live_host]) for call in calls))
                else:
                    self.assertEqual(calls, [["context", "inspect"], ["context", "inspect"]])
                    effects = json.loads(journal.read_text(encoding="utf-8"))["unresolved_effects"]
                    self.assertEqual({effect["code"] for effect in effects}, {"docker_context_changed"})

    def test_reconcile_refuses_engine_already_bound_to_other_context(self):
        journal = self._write_journal("unix:///var/run/docker.sock")
        engine = DockerEngine()
        original_binding = normalized_sha(["default", "unix:///tmp/other.sock"])
        engine._bind_daemon(original_binding)
        with mock.patch("qasensei_v2.profiles.container_service.subprocess.run") as run:
            result = ContainerLifecycleController(engine).reconcile(journal)
            run.assert_not_called()
        self.assertEqual(result["cleanup_status"], "unresolved")
        self.assertEqual(result["removed"], [])
        self.assertEqual(engine._daemon_binding, original_binding)
        data = json.loads(journal.read_text(encoding="utf-8"))
        self.assertEqual(data["state"], "reconcile_unresolved")
        self.assertEqual({effect["code"] for effect in data["unresolved_effects"]}, {"docker_context_changed"})


class TestFakeEngineLifecycleAndModes(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.journal_path = str(Path(self.tmpdir.name) / "journal.json")
        self.bundle_dir = Path(self.tmpdir.name) / "bundle"

    def tearDown(self):
        self.tmpdir.cleanup()

    def test_pass_mode_B_and_A_full_plan(self):
        for mode in ("A", "B"):
            with self.subTest(mode=mode):
                engine = FakeContainerEngine(mode=mode)
                bdir = Path(self.tmpdir.name) / f"bundle-{mode}"
                jpath = str(Path(self.tmpdir.name) / f"journal-{mode}.json")
                result = run_container_service_plan(
                    _make_plan(mode=mode), bdir, engine=engine, journal_path=jpath
                )
                self.assertEqual(result["verdict"], "passed")
                self.assertEqual(result["cleanup_status"], "clean")
                self.assertEqual(result["unresolved_obligations"], [])
                self.assertEqual(result["observed_artifact"]["observed_artifact_sha256"], IMG_DIGEST)
                self.assertTrue(all(c["status"] == "passed" for c in result["checks"]))
                self.assertFalse(engine.prune_called)
                # Journal must be outside bundle_dir.
                self.assertFalse(Path(jpath).resolve().is_relative_to(bdir.resolve()))

    def test_mode_O_fails_c_store_with_witnessed_missing(self):
        engine = FakeContainerEngine(mode="O")
        checks = [
            {
                "id": "C-store",
                "criterion_ids": ["CRIT-1"],
                "required": True,
                "setup": {"container_check": "C-store"},
                "expected": {"found": True, "same_id": True, "text": "durable-note-body"},
            }
        ]
        result = run_container_service_plan(
            _make_plan(mode="O", checks=checks),
            self.bundle_dir,
            engine=engine,
            journal_path=self.journal_path,
        )
        self.assertEqual(result["verdict"], "failed")
        self.assertEqual(result["cleanup_status"], "clean")
        chk = result["checks"][0]
        self.assertEqual(chk["observed"], {"found": False, "same_id": False, "text": None})
        self.assertTrue(is_witnessed_mismatch(chk))

    def test_faulty_memory_passes_reload_fails_restart(self):
        engine = FakeContainerEngine(mode="faulty-memory")
        checks = [
            {
                "id": "C-save",
                "criterion_ids": ["CRIT-2"],
                "required": True,
                "setup": {"container_check": "C-save"},
                "expected": {"found": True, "same_id": True, "text": "saved-note-body"},
            },
            {
                "id": "C-restart",
                "criterion_ids": ["CRIT-3"],
                "required": True,
                "setup": {"container_check": "C-restart"},
                "expected": {"found": True, "same_id": True, "text": "persistent-note-body"},
            },
        ]
        result = run_container_service_plan(
            _make_plan(mode="faulty-memory", checks=checks),
            self.bundle_dir,
            engine=engine,
            journal_path=self.journal_path,
        )
        self.assertEqual(result["verdict"], "failed")
        by_id = {c["id"]: c for c in result["checks"]}
        self.assertEqual(by_id["C-save"]["status"], "passed")
        self.assertEqual(by_id["C-restart"]["status"], "failed")
        self.assertEqual(by_id["C-restart"]["observed"], {"found": False, "same_id": False, "text": None})
        self.assertTrue(is_witnessed_mismatch(by_id["C-restart"]))

    def test_witnessed_failure_with_deliberate_cleanup_refusal(self):
        engine = FakeContainerEngine(mode="O", faults={"cleanup_refusal"})
        checks = [
            {
                "id": "C-store",
                "criterion_ids": ["CRIT-1"],
                "required": True,
                "setup": {"container_check": "C-store"},
                "expected": {"found": True, "same_id": True, "text": "durable-note-body"},
            }
        ]
        result = run_container_service_plan(
            _make_plan(mode="O", checks=checks),
            self.bundle_dir,
            engine=engine,
            journal_path=self.journal_path,
        )
        # Witnessed failure MUST stay verdict=failed while cleanup_status=unresolved preserves handles.
        self.assertEqual(result["verdict"], "failed")
        self.assertEqual(result["cleanup_status"], "unresolved")
        self.assertTrue(result["unresolved_obligations"])
        for ob in result["unresolved_obligations"]:
            validate_v2("unresolved-obligation", ob)
            self.assertIn("journal:", ob["recovery_ref"])
        self.assertEqual(result["checks"][0]["observed"], {"found": False, "same_id": False, "text": None})
        self.assertTrue(is_witnessed_mismatch(result["checks"][0]))

    def test_fault_matrix_start_refusals(self):
        cases = [
            ("missing_engine", "missing_engine"),
            ("unsupported_isolation", "unsupported_isolation"),
            ("tag_substitution", "tag_only_rejected"),
            ("platform_mismatch", "platform_mismatch"),
            ("wrong_running_image", "wrong_running_image"),
            ("unreachable_datastore", "readiness_timeout"),
            ("startup_crash", "startup_crash"),
            ("readiness_timeout", "readiness_timeout"),
            ("outbound_traffic_leak", "outbound_traffic_leak"),
            ("non_loopback_exposure", "non_loopback_exposure"),
        ]
        for fault, expected_code in cases:
            with self.subTest(fault=fault):
                engine = FakeContainerEngine(faults={fault})
                jpath = str(Path(self.tmpdir.name) / f"j-{fault}.json")
                ctrl = ContainerLifecycleController(engine, journal_path=jpath, budgets={"readiness_seconds": 0.2})
                with self.assertRaises(LifecycleError) as ctx:
                    ctrl.start_service(**_start_kwargs(run_id=f"run-{fault}"))
                self.assertEqual(ctx.exception.code, expected_code)

    def test_tag_only_image_ref_rejected(self):
        ctrl = ContainerLifecycleController(FakeContainerEngine(), journal_path=self.journal_path)
        with self.assertRaises(LifecycleError) as ctx:
            ctrl.start_service(**_start_kwargs(fixture_config={"image_ref": "notes-app:v1"}))
        self.assertEqual(ctx.exception.code, "tag_only_rejected")

    def test_exhausted_budget_refused(self):
        ctrl = ContainerLifecycleController(FakeContainerEngine(), journal_path=self.journal_path)
        with self.assertRaises(LifecycleError) as ctx:
            ctrl.start_service(**_start_kwargs(deadline_monotonic=time.monotonic() - 1.0))
        self.assertEqual(ctx.exception.code, "budget_exhausted")

    def test_replacement_refusals(self):
        for fault, expected_code in (
            ("same_app_replacement", "same_app_instance"),
            ("changed_datastore_replacement", "datastore_changed"),
            ("changed_volume_replacement", "datastore_changed"),
        ):
            with self.subTest(fault=fault):
                engine = FakeContainerEngine(faults={fault})
                jpath = str(Path(self.tmpdir.name) / f"j-rep-{fault}.json")
                ctrl = ContainerLifecycleController(engine, journal_path=jpath)
                handle = ctrl.start_service(**_start_kwargs(run_id=f"rep-{fault}"))
                with self.assertRaises(LifecycleError) as ctx:
                    ctrl.replace_service(handle, deadline_monotonic=time.monotonic() + 30.0)
                self.assertEqual(ctx.exception.code, expected_code)
                self.assertEqual(handle["status"], "invalidated")

    def test_ambiguous_create_reply_adopts_without_duplicate(self):
        engine = FakeContainerEngine(faults={"ambiguous_create_reply"})
        ctrl = ContainerLifecycleController(engine, journal_path=self.journal_path)
        handle = ctrl.start_service(**_start_kwargs(run_id="run-ambig"))
        verify_handle_contract(handle)
        net_creates = [c for c in engine.create_calls if c[0] == "network"]
        app_creates = [c for c in engine.create_calls if c[0] == "container" and c[1] == "app"]
        self.assertEqual(len(net_creates), 1)
        self.assertEqual(len(app_creates), 1)
        journal = loads_strict(read_regular(self.journal_path))
        self.assertEqual(len(journal["ambiguous_creates"]), 2)
        td = ctrl.teardown(handle, deadline_monotonic=time.monotonic() + 30.0)
        self.assertEqual(td["cleanup_status"], "clean")

    def test_interrupts_and_new_process_reconcile_preserve_sentinel(self):
        for point in ("before_create_ack", "after_start", "during_replace", "during_teardown"):
            with self.subTest(interrupt_at=point):
                engine = FakeContainerEngine(interrupt_at=point)
                sentinel = engine.seed_sentinel()
                jpath = str(Path(self.tmpdir.name) / f"j-int-{point}.json")
                ctrl = ContainerLifecycleController(engine, journal_path=jpath)

                with self.assertRaises(LifecycleError) as ctx:
                    handle = ctrl.start_service(**_start_kwargs(run_id=f"int-{point}"))
                    if point == "during_replace":
                        ctrl.replace_service(handle, deadline_monotonic=time.monotonic() + 30.0)
                    elif point == "during_teardown":
                        ctrl.teardown(handle, deadline_monotonic=time.monotonic() + 30.0)
                self.assertEqual(ctx.exception.code, "interrupted")

                # Simulate brand-new process controller reconciling solely from journal_path.
                fresh_ctrl = ContainerLifecycleController(engine)
                rec = fresh_ctrl.reconcile(jpath)
                self.assertEqual(rec["cleanup_status"], "clean")
                self.assertEqual(rec["remaining"]["containers"], [])
                self.assertEqual(rec["remaining"]["volumes"], [])
                self.assertEqual(rec["remaining"]["networks"], [])

                # Unrelated sentinel MUST remain untouched.
                sentinel_found = engine.discover_by_labels(
                    {OWNER_LABEL_RUN_ID: "unrelated-run", OWNER_LABEL_NONCE: "unrelated-nonce"},
                    budget_seconds=5,
                )
                self.assertEqual([c["id"] for c in sentinel_found["containers"]], [sentinel["container_id"]])
                self.assertEqual([v["id"] for v in sentinel_found["volumes"]], [sentinel["volume_id"]])
                self.assertEqual([n["id"] for n in sentinel_found["networks"]], [sentinel["network_id"]])

                journal = loads_strict(read_regular(jpath))
                self.assertEqual(len(journal["reconciliations"]), 1)
                self.assertEqual(journal["reconciliations"][0]["cleanup_status"], "clean")


class TestLocalSocketRealHTTP(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()

    def tearDown(self):
        self.tmpdir.cleanup()

    def test_real_http_c_store_and_replace_across_modes(self):
        for mode, expect_c_store, expect_c_save, expect_c_restart in (
            ("O", False, True, False),
            ("A", True, True, True),
            ("B", True, True, True),
            ("faulty-memory", False, True, False),
        ):
            with self.subTest(mode=mode):
                engine = LocalSocketEngine(
                    mode=mode,
                    fixture_dir=str(Path(__file__).resolve().parent.parent / "fixtures" / "notes-service-v2"),
                )
                jpath = str(Path(self.tmpdir.name) / f"ls-j-{mode}.json")
                ctrl = ContainerLifecycleController(engine, journal_path=jpath)
                deadline = time.monotonic() + 60.0
                handle = ctrl.start_service(**_start_kwargs(run_id=f"ls-{mode}", deadline_monotonic=deadline, fixture_config={"mode": mode}))
                try:
                    # Verify C-store over real HTTP + independent datastore reconnect.
                    cs = ctrl.run_c_store(handle, note_text=f"note-{mode}", deadline_monotonic=deadline)
                    self.assertEqual(cs["reconnect_verified"], expect_c_store)
                    if not expect_c_store:
                        self.assertFalse(cs["found_after_reconnect"])
                        self.assertIsNone(cs["text"])

                    # Save note via real HTTP app endpoint and verify same-instance reload.
                    nid = f"save-{mode}"
                    w = engine.probe_http(f"{handle['origin']}/api/notes", method="POST", payload={"id": nid, "title": "T", "text": f"body-{mode}"})
                    self.assertEqual(w["status"], 201)
                    self.assertEqual(w["json"]["status"], "Saved")
                    r1 = engine.probe_http(f"{handle['origin']}/api/notes/{nid}")
                    self.assertEqual(r1["status"] == 200 and r1["json"]["found"], expect_c_save)

                    # Replace app server (real HTTP shutdown & restart on new ephemeral port) keeping datastore & volume intact.
                    after = ctrl.replace_service(handle, deadline_monotonic=deadline)
                    verify_replacement_transition(handle, after)
                    handle = after

                    r2 = engine.probe_http(f"{handle['origin']}/api/notes/{nid}")
                    if expect_c_restart:
                        self.assertEqual(r2["status"], 200)
                        self.assertEqual(r2["json"]["text"], f"body-{mode}")
                        self.assertTrue(r2["json"]["same_id"])
                    else:
                        self.assertEqual(r2["status"], 404)
                        self.assertEqual(r2["json"], {"found": False, "same_id": False, "text": None})

                    # HTML endpoint smoke check.
                    idx = engine.probe_http(f"{handle['origin']}/")
                    self.assertEqual(idx["status"], 200)
                    self.assertIn(b"<form", idx["body"])
                finally:
                    td = ctrl.teardown(handle, deadline_monotonic=time.monotonic() + 30.0)
                    self.assertEqual(td["cleanup_status"], "clean")

    def test_run_container_service_plan_with_local_socket(self):
        bdir = Path(self.tmpdir.name) / "ls-bundle"
        jpath = str(Path(self.tmpdir.name) / "ls-plan-journal.json")
        res = run_container_service_plan(
            _make_plan(
                mode="B",
                runtime_extra={
                    "engine": "local_socket",
                    "fixture_dir": str(Path(__file__).resolve().parent.parent / "fixtures" / "notes-service-v2"),
                },
            ),
            bdir,
            journal_path=jpath,
        )
        self.assertEqual(res["verdict"], "passed")
        self.assertEqual(res["cleanup_status"], "clean")
        self.assertTrue(all(c["status"] == "passed" for c in res["checks"]))


class TestReviewRegressionGuards(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()

    def tearDown(self):
        self.tmpdir.cleanup()

    def test_missing_expected_sha256_refused(self):
        plan = _make_plan(mode="B")
        del plan["subject"]["artifact"]["expected_sha256"]
        with self.assertRaises(LifecycleError) as ctx:
            run_container_service_plan(plan, Path(self.tmpdir.name) / "b", engine=FakeContainerEngine(mode="B"))
        self.assertEqual(ctx.exception.code, "missing_image_digest")

    def test_c_store_refuses_app_origin_fallback_without_direct_probe(self):
        class NoDirectProbeEngine(FakeContainerEngine):
            probe_datastore_note = None

        eng = NoDirectProbeEngine(mode="B")
        jpath = str(Path(self.tmpdir.name) / "nodirect.json")
        ctrl = ContainerLifecycleController(eng, journal_path=jpath)
        deadline = time.monotonic() + 30.0
        handle = ctrl.start_service(**_start_kwargs(run_id="nodirect", deadline_monotonic=deadline))
        try:
            ctrl._journal["resources"]["datastore"]["internal_url"] = "http://qa-ds-fake:8081"
            with self.assertRaises(LifecycleError) as ctx:
                ctrl.run_c_store(handle, deadline_monotonic=deadline)
            self.assertEqual(ctx.exception.code, "datastore_probe_unavailable")
        finally:
            ctrl.teardown(handle, deadline_monotonic=time.monotonic() + 30.0)

    def test_teardown_and_reconcile_return_unresolved_on_expired_budget(self):
        eng = FakeContainerEngine(mode="B")
        jpath = str(Path(self.tmpdir.name) / "budget.json")
        ctrl = ContainerLifecycleController(eng, journal_path=jpath)
        handle = ctrl.start_service(**_start_kwargs(run_id="expb", deadline_monotonic=time.monotonic() + 30.0))
        td = ctrl.teardown(handle, deadline_monotonic=time.monotonic() - 1.0)
        self.assertEqual(td["cleanup_status"], "unresolved")
        self.assertTrue(td["unresolved_obligations"])
        self.assertEqual(td["unresolved_obligations"][0]["kind"], "container")

        # Reconcile with discovery failure also returns unresolved instead of raising.
        def _boom(*args, **kwargs):
            raise RuntimeError("daemon unavailable")

        with mock.patch.object(eng, "discover_by_labels", side_effect=_boom):
            rec = ctrl.reconcile(jpath)
        self.assertEqual(rec["cleanup_status"], "unresolved")
        self.assertTrue(rec["unresolved_obligations"])

    def test_docker_engine_load_outbound_and_network_internal(self):
        eng = DockerEngine(docker_bin="docker")
        # 1. load_image accepts both "Loaded image ID:" and "Loaded image:"
        archive = Path(self.tmpdir.name) / "img.tar"
        archive.write_bytes(b"tar")
        img_id = "sha256:" + ("c" * 64)
        for load_stdout, expected_ref in (
            (f"Loaded image ID: {img_id}\n", img_id),
            ("Loaded image: app:1.0\n", "app:1.0"),
        ):
            def _fake_run(args, timeout, allow_fail=False, _stdout=load_stdout, _exp=expected_ref):
                if args[0] == "load":
                    return subprocess.CompletedProcess(args, 0, stdout=_stdout, stderr="")
                self.assertEqual(args, ["image", "inspect", _exp])
                return subprocess.CompletedProcess(
                    args,
                    0,
                    stdout=json.dumps([{"Id": img_id, "RepoDigests": [], "Os": "linux", "Architecture": "amd64"}]),
                    stderr="",
                )

            with mock.patch.object(eng, "_run", side_effect=_fake_run):
                loaded = eng.load_image(str(archive), None, platform="linux/amd64", budget_seconds=5)
                self.assertEqual(loaded["runtime_image_id"], img_id)

        # 2. probe_outbound requires explicit marker
        with mock.patch.object(eng, "_run", return_value=subprocess.CompletedProcess(["exec"], 0, stdout="QA_OUTBOUND_BLOCKED\n", stderr="")):
            self.assertEqual(eng.probe_outbound("cid", budget_seconds=5), {"blocked": True, "detail": "outbound_blocked"})
        with mock.patch.object(eng, "_run", return_value=subprocess.CompletedProcess(["exec"], 0, stdout="", stderr="")):
            self.assertEqual(eng.probe_outbound("cid", budget_seconds=5), {"blocked": False, "detail": "outbound_probe_failed"})
        with mock.patch.object(eng, "_run", return_value=subprocess.CompletedProcess(["exec"], 42, stdout="QA_OUTBOUND_REACHABLE\n", stderr="")):
            self.assertEqual(eng.probe_outbound("cid", budget_seconds=5), {"blocked": False, "detail": "outbound_reachable"})

        # 3. inspect_container derives network_internal from actual network inspect
        for is_internal in (True, False):
            def _fake_inspect(args, timeout, allow_fail=False, _internal=is_internal):
                if args[0] == "inspect":
                    return subprocess.CompletedProcess(
                        args,
                        0,
                        stdout=json.dumps([{
                            "Id": "cid1",
                            "Name": "/app",
                            "Image": img_id,
                            "State": {"Status": "running", "Running": True, "ExitCode": 0, "StartedAt": "2026-01-01T00:00:00Z"},
                            "Config": {"Labels": {}, "User": "65532:65532"},
                            "HostConfig": {"ReadonlyRootfs": True, "CapDrop": ["ALL"], "SecurityOpt": ["no-new-privileges"]},
                            "NetworkSettings": {"Ports": {}, "Networks": {"qa-net": {"NetworkID": "nid1"}}},
                            "Mounts": [],
                        }]),
                        stderr="",
                    )
                if args[0] == "image":
                    return subprocess.CompletedProcess(args, 0, stdout=json.dumps([{"Os": "linux", "Architecture": "amd64"}]), stderr="")
                if args[0] == "network":
                    return subprocess.CompletedProcess(args, 0, stdout=json.dumps([{"Internal": _internal}]), stderr="")
                raise AssertionError(args)

            with mock.patch.object(eng, "_run", side_effect=_fake_inspect):
                insp = eng.inspect_container("cid1", budget_seconds=5)
                self.assertEqual(insp["network_internal"], is_internal)

    def test_replace_failure_records_state_and_teardown_recovers(self):
        eng = FakeContainerEngine(mode="B")
        jpath = str(Path(self.tmpdir.name) / "repfail.json")
        ctrl = ContainerLifecycleController(eng, journal_path=jpath)
        deadline = time.monotonic() + 30.0
        handle = ctrl.start_service(**_start_kwargs(run_id="repfail", deadline_monotonic=deadline))
        with mock.patch.object(eng, "create_container", side_effect=RuntimeError("boom")):
            with self.assertRaises(RuntimeError):
                ctrl.replace_service(handle, deadline_monotonic=deadline)
        jdata = loads_strict(read_regular(jpath))
        self.assertEqual(jdata["state"], "replace_failed_reconcile_required")
        self.assertIsNone(jdata["resources"]["app"])
        self.assertEqual(jdata["pending_intent"]["status"], "failed_reconcile_required")
        td = ctrl.teardown(handle, deadline_monotonic=time.monotonic() + 30.0)
        self.assertEqual(td["cleanup_status"], "clean")

    def test_docker_engine_exec_probe_scripts_compile(self):
        eng = DockerEngine(docker_bin="docker")
        seen_scripts = []

        def _fake_exec(args, timeout, allow_fail=False):
            self.assertEqual(args[0], "exec")
            self.assertEqual(args[2:4], ["python3", "-c"])
            compile(args[4], "<docker-exec>", "exec")
            seen_scripts.append(args[4])
            return subprocess.CompletedProcess(
                args,
                0,
                stdout=json.dumps({"status": 200, "json": {"ok": True, "found": True}}),
                stderr="",
            )

        with mock.patch.object(eng, "_run", side_effect=_fake_exec):
            h = eng.probe_datastore_health("ds1", budget_seconds=5)
            n = eng.probe_datastore_note("ds1", "note-1", budget_seconds=5)
        self.assertEqual(h["status"], 200)
        self.assertEqual(n["status"], 200)
        self.assertEqual(len(seen_scripts), 2)

    def test_loopback_tcp_proxy_forwards_and_closes(self):
        import socket
        from qasensei_v2.profiles.container_service import _LoopbackTcpProxy

        upstream = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        upstream.bind(("127.0.0.1", 0))
        upstream.listen(1)
        up_port = upstream.getsockname()[1]

        def _echo_once():
            conn, _ = upstream.accept()
            try:
                data = conn.recv(1024)
                conn.sendall(b"ECHO:" + data)
            finally:
                conn.close()
                upstream.close()

        import threading
        t = threading.Thread(target=_echo_once, daemon=True)
        t.start()
        proxy = _LoopbackTcpProxy("127.0.0.1", up_port)
        try:
            with socket.create_connection(("127.0.0.1", proxy.local_port), timeout=5.0) as client:
                client.sendall(b"ping")
                client.shutdown(socket.SHUT_WR)
                resp = client.recv(1024)
            self.assertEqual(resp, b"ECHO:ping")
        finally:
            proxy.close()
            t.join(timeout=2.0)

    def test_http_call_handles_remote_disconnected_as_503(self):
        import http.client

        with mock.patch("qasensei_v2.profiles.container_service._NO_PROXY_OPENER.open", side_effect=http.client.RemoteDisconnected("booting")):
            resp = _http_call("http://127.0.0.1:18080/health", timeout=1.0)
        self.assertEqual(resp["status"], 503)
        self.assertIs(resp["json"]["ok"], False)

    def test_http_probe_returns_first_redirect_without_following(self):
        hits = []
        reply = {"status": 302, "location": "/next"}

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                hits.append((self.server.server_port, self.path))
                if self.path == "/redirect":
                    self.send_response(reply["status"])
                    self.send_header("Location", reply["location"])
                    body = b"redirect"
                else:
                    self.send_response(200)
                    body = b'{"ok":true}'
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args):
                pass

        servers = [ThreadingHTTPServer(("127.0.0.1", 0), Handler) for _ in range(2)]
        for server in servers:
            threading.Thread(target=server.serve_forever, daemon=True).start()
            self.addCleanup(server.server_close)
            self.addCleanup(server.shutdown)
        origin_port, other_port = [server.server_port for server in servers]
        origin = f"http://127.0.0.1:{origin_port}"
        with mock.patch.dict(os.environ, {"http_proxy": f"http://127.0.0.1:{other_port}", "no_proxy": ""}):
            self.assertEqual(_http_call(f"{origin}/health")["json"], {"ok": True})
            for status, location in (
                (301, f"http://localhost:{origin_port}/next"),
                (302, f"http://127.0.0.1:{other_port}/next"),
                (303, f"//127.0.0.1:{other_port}/next"),
                (307, "/next"),
                (308, "/next"),
            ):
                with self.subTest(status=status, location=location):
                    hits.clear()
                    reply.update(status=status, location=location)
                    self.assertEqual(
                        _http_call(f"{origin}/redirect"),
                        {"status": status, "body": b"redirect", "json": None},
                    )
                    self.assertEqual(hits, [(origin_port, "/redirect")])


@unittest.skipUnless(
    os.environ.get("QA_SENSEI_REAL_DOCKER") == "1",
    "Opt-in real Docker Engine qualification requires QA_SENSEI_REAL_DOCKER=1",
)
class TestRealDockerEngineOptIn(unittest.TestCase):
    def test_docker_preflight(self):
        engine = DockerEngine()
        info = engine.preflight(platform=FIRST_QUALIFICATION_PLATFORM, budget_seconds=15)
        self.assertTrue(info["available"], info)
        self.assertTrue(info["isolation_supported"], info)
        ver = subprocess.run(
            ["docker", "version", "--format", "{{json .}}"],
            capture_output=True,
            text=True,
            check=True,
        )
        dinfo = subprocess.run(
            ["docker", "info", "--format", "{{.ServerVersion}}|{{.KernelVersion}}|{{.OSType}}/{{.Architecture}}"],
            capture_output=True,
            text=True,
            check=True,
        )
        print("REAL_DOCKER_INFO:", dinfo.stdout.strip())
        print("REAL_DOCKER_VERSION:", ver.stdout.strip()[:400])

    def test_real_docker_full_matrix_and_reconcile(self):
        import hashlib

        fixture_dir = Path(__file__).resolve().parent.parent / "fixtures" / "notes-service-v2"
        engine = DockerEngine()
        info = engine.preflight(platform=FIRST_QUALIFICATION_PLATFORM, budget_seconds=15)
        self.assertTrue(info["available"], info)
        self.assertTrue(info["isolation_supported"], info)
        platform = info["platform"]
        self.assertEqual(platform, FIRST_QUALIFICATION_PLATFORM, f"Expected {FIRST_QUALIFICATION_PLATFORM}, got {platform}")

        app_tag = "qasensei-qual-app:temp"
        ds_tag = "qasensei-qual-ds:temp"
        sentinel_name = "qasensei-qual-sentinel-keep"
        with tempfile.TemporaryDirectory(prefix="qa-real-docker-") as tmp:
            tmp_path = Path(tmp)
            app_tar = tmp_path / "app.tar"
            ds_tar = tmp_path / "ds.tar"
            try:
                subprocess.run(
                    ["docker", "build", "-f", str(fixture_dir / "Dockerfile.app"), "-t", app_tag, str(fixture_dir)],
                    check=True,
                )
                subprocess.run(
                    ["docker", "build", "-f", str(fixture_dir / "Dockerfile.datastore"), "-t", ds_tag, str(fixture_dir)],
                    check=True,
                )
                subprocess.run(["docker", "save", "-o", str(app_tar), app_tag], check=True)
                subprocess.run(["docker", "save", "-o", str(ds_tar), ds_tag], check=True)
                app_sha = hashlib.sha256(app_tar.read_bytes()).hexdigest()
                ds_sha = hashlib.sha256(ds_tar.read_bytes()).hexdigest()
                print(f"REAL_DOCKER_ARCHIVES: app_sha256={app_sha} ds_sha256={ds_sha}")
                subprocess.run(["docker", "rmi", "-f", app_tag, ds_tag], check=False)

                matrix = [
                    ("O", False, True, False),
                    ("A", True, True, True),
                    ("B", True, True, True),
                    ("faulty-memory", False, True, False),
                    ("B_landed", True, True, True),
                ]
                for label, expect_c_store, expect_c_save, expect_c_restart in matrix:
                    with self.subTest(mode=label):
                        mode = "B" if label == "B_landed" else label
                        jpath = str(tmp_path / f"real-j-{label}.json")
                        ctrl = ContainerLifecycleController(engine, journal_path=jpath)
                        deadline = time.monotonic() + 180.0
                        handle = ctrl.start_service(
                            run_id=f"real-{label}",
                            operation_id=f"op-real-{label}",
                            subject_digest=SUBJ_DIGEST,
                            scope="story",
                            image_digest=app_sha,
                            platform=platform,
                            deadline_monotonic=deadline,
                            fixture_config={
                                "mode": mode,
                                "archive_path": str(app_tar),
                                "datastore_archive_path": str(ds_tar),
                                "datastore_image_digest": ds_sha,
                            },
                        )
                        try:
                            # Confirm containment directly via DockerEngine.inspect_container
                            app_insp = engine.inspect_container(handle["app_instance_id"], budget_seconds=15)
                            ds_insp = engine.inspect_container(handle["datastore_instance_id"], budget_seconds=15)
                            self.assertTrue(app_insp["network_internal"])
                            self.assertEqual(ds_insp["ports"], {})
                            self.assertTrue(app_insp["ports"])

                            cs = ctrl.run_c_store(handle, note_text=f"real-{label}", deadline_monotonic=deadline)
                            self.assertEqual(cs["reconnect_verified"], expect_c_store, cs)

                            nid = f"rsave-{label}"
                            w = engine.probe_http(
                                f"{handle['origin']}/api/notes",
                                method="POST",
                                payload={"id": nid, "title": "Real", "text": f"body-{label}"},
                            )
                            self.assertEqual(w["status"], 201)
                            r1 = engine.probe_http(f"{handle['origin']}/api/notes/{nid}")
                            self.assertEqual(r1["status"] == 200 and r1["json"]["found"], expect_c_save)

                            after = ctrl.replace_service(handle, deadline_monotonic=deadline)
                            verify_replacement_transition(handle, after)
                            handle = after

                            r2 = engine.probe_http(f"{handle['origin']}/api/notes/{nid}")
                            if expect_c_restart:
                                self.assertEqual(r2["status"], 200)
                                self.assertEqual(r2["json"]["text"], f"body-{label}")
                            else:
                                self.assertEqual(r2["status"], 404)
                        finally:
                            td = ctrl.teardown(handle, deadline_monotonic=time.monotonic() + 60.0)
                            self.assertEqual(td["cleanup_status"], "clean", td)

                # Reconcile cleans exact-owned resources while preserving an unrelated sentinel container.
                rec_jpath = str(tmp_path / "real-j-reconcile.json")
                rec_ctrl = ContainerLifecycleController(engine, journal_path=rec_jpath)
                rec_ctrl.start_service(
                    run_id="real-reconcile",
                    operation_id="op-real-reconcile",
                    subject_digest=SUBJ_DIGEST,
                    scope="story",
                    image_digest=app_sha,
                    platform=platform,
                    deadline_monotonic=time.monotonic() + 180.0,
                    fixture_config={
                        "mode": "B",
                        "archive_path": str(app_tar),
                        "datastore_archive_path": str(ds_tar),
                        "datastore_image_digest": ds_sha,
                    },
                )
                img_id = rec_ctrl._last_image_info["runtime_image_id"]
                subprocess.run(
                    ["docker", "create", "--name", sentinel_name, "--label", "sensei.qa.run_id=unrelated-run", img_id],
                    check=True,
                )
                rec = ContainerLifecycleController(engine).reconcile(rec_jpath)
                self.assertEqual(rec["cleanup_status"], "clean", rec)
                insp_s = subprocess.run(["docker", "inspect", sentinel_name], capture_output=True, text=True, check=False)
                self.assertEqual(insp_s.returncode, 0, "unrelated sentinel container must remain untouched")
                print(f"REAL_DOCKER_MATRIX_OK: platform={platform} runtime_image_id={img_id}")
            finally:
                subprocess.run(["docker", "rm", "-f", sentinel_name], capture_output=True, check=False)
                subprocess.run(["docker", "rmi", "-f", app_tag, ds_tag], capture_output=True, check=False)


if __name__ == "__main__":
    unittest.main()
