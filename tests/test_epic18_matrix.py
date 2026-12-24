"""Epic #18 Stage-2 composition matrix: #21 oracle + #20 + #23 + #22 + #19 provenance + reconcile CLI."""
import importlib.util
import io
import json
import os
from pathlib import Path
import subprocess
import tempfile
import time
import unittest
from unittest import mock

from contextlib import redirect_stdout

from qasensei_v2.cli import dispatch_v2, is_v2_invocation
from qasensei_v2.common import QAError, canon, loads_strict, read_regular, sha256_bytes, write_atomic
from qasensei_v2.contracts import validate_v2
from qasensei_v2.evidence import _derive_verdict, build_report_v2, gate_v2, run_v2_plan
from qasensei_v2.lifecycle import LifecycleError
from qasensei_v2.profiles.browser_journey import HttpJourneyDriver, run_browser_journey_plan
from qasensei_v2.profiles.container_service import (
    AmbiguousCreateError,
    ContainerLifecycleController,
    DockerEngine,
    FIRST_QUALIFICATION_PLATFORM,
    FakeContainerEngine,
    LocalSocketEngine,
)
from qasensei_v2.profiles.installed_package import run_installed_package_plan
from qasensei_v2.provenance import evaluate_provenance

REPO_ROOT = Path(__file__).resolve().parent.parent
NOTES_V2_DIR = REPO_ROOT / "fixtures" / "notes-v2"
NOTES_SERVICE_DIR = REPO_ROOT / "fixtures" / "notes-service-v2"
NOTES_CLI_BUILDER = REPO_ROOT / "fixtures" / "notes-cli-v2" / "builder.py"


def _load_cli_builder():
    spec = importlib.util.spec_from_file_location("qasensei_notes_cli_builder_m", NOTES_CLI_BUILDER)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _make_build_receipt(
    *,
    output_sha256,
    stage="pre_merge",
    operation_id="op-epic18",
    receipt_id="rcpt-1",
    commit="1" * 40,
    tree="2" * 40,
    platform=FIRST_QUALIFICATION_PLATFORM,
    output_kind="oci_image",
    digest_scope="oci_image",
    builder_id="builder-1",
    builder_profile="reproducible/1",
    authenticated=True,
):
    return validate_v2(
        "build-receipt",
        {
            "schema": "sensei.code.build-receipt/1.0",
            "producer": "code-sensei/1.0",
            "operation_id": operation_id,
            "receipt_id": receipt_id,
            "plan_sha256": "3" * 64,
            "revision": "rev-1",
            "scope": "story",
            "stage": stage,
            "repository": "/repo/notes",
            "base_commit": "0" * 40,
            "commit": commit,
            "tree": tree,
            "diff_sha256": "4" * 64,
            "recipe_sha256": "5" * 64,
            "materials_sha256": "6" * 64,
            "builder_id": builder_id,
            "builder_profile": builder_profile,
            "platform": platform,
            "output_kind": output_kind,
            "digest_algorithm": "sha256",
            "digest_scope": digest_scope,
            "output_sha256": output_sha256,
            "authenticated": authenticated,
            "attestation_ref": "attestation:sig-1",
            "created_at": "2026-12-20T00:00:00Z",
        },
    )


def _trusted_policy():
    return {
        "policy_id": "pol-notes-v2",
        "trusted_producers": ["code-sensei/1.0"],
        "trusted_builders": ["builder-1"],
        "allowed_attestation_prefixes": ["attestation:"],
        "require_authenticated": True,
    }


def _expected_subject(stage="pre_merge", op="op-epic18"):
    return {
        "repository": "/repo/notes",
        "base_commit": "0" * 40,
        "commit": "1" * 40,
        "tree": "2" * 40,
        "diff_sha256": "4" * 64,
        "platform": FIRST_QUALIFICATION_PLATFORM,
        "stage": stage,
        "operation_id": op,
    }


def _make_journey_plan(*, run_key, op_id, image_digest, mode="B", note_text="Epic18 durable note"):
    return {
        "run_key": run_key,
        "operation_id": op_id,
        "scope": "story",
        "subject_digest": image_digest,
        "subject": {
            "kind": "service",
            "label": "notes-service",
            "source_qualified": False,
            "candidate_ref": None,
            "artifact": {
                "kind": "oci_image",
                "platform": FIRST_QUALIFICATION_PLATFORM,
                "digest_scope": "oci_image",
                "expected_sha256": image_digest,
            },
        },
        "checks": [
            {
                "id": "CHK-epic18-journey",
                "criterion_ids": ["AC-persist"],
                "required": True,
                "timeout_seconds": 60,
                "setup": {
                    "include_replace": True,
                    "note_text": note_text,
                    "confirmation_text": "Saved",
                    "capture": False,
                    "fixture_config": {"mode": mode},
                    "routes": {
                        "health": "/health",
                        "save": "/api/notes",
                        "reopen": "/api/notes/{id}",
                    },
                },
                "expected": {"found": True, "same_id": True, "text": note_text},
            }
        ],
    }


def _make_cli_plan(*, wheel_path, lock_path, run_key="run-cli", journal_path=None):
    wheel_sha = sha256_bytes(Path(wheel_path).read_bytes())
    runtime = {
        "wheel_path": str(wheel_path),
        "lock_path": str(lock_path),
        "dist_name": "notes-cli",
        "version": "1.0.0",
        "module_name": "notes_cli",
        "entry_point": "notes",
        "expected_wheel_sha256": wheel_sha,
    }
    if journal_path is not None:
        runtime["journal_path"] = str(journal_path)
    return {
        "run_key": run_key,
        "operation_id": f"op-{run_key}",
        "scope": "story",
        "subject_digest": wheel_sha,
        "subject": {
            "kind": "package",
            "label": "notes-cli",
            "source_qualified": False,
            "candidate_ref": None,
            "artifact": {
                "kind": "python_wheel",
                "platform": "py3-none-any",
                "digest_scope": "wheel_bytes",
                "expected_sha256": wheel_sha,
            },
        },
        "runtime_profile": runtime,
        "checks": [
            {
                "id": "version",
                "criterion_ids": ["AC-persist"],
                "required": True,
                "actions": [{"op": "version"}],
                "expected": {"stdout": "notes-cli 1.0.0"},
            },
            {
                "id": "add-note",
                "criterion_ids": ["AC-persist"],
                "required": True,
                "actions": [{"op": "add", "text": "cli durable note"}],
                "expected": {"id": "$last_id", "text": "cli durable note"},
            },
            {
                "id": "show-note",
                "criterion_ids": ["AC-persist"],
                "required": True,
                "actions": [{"op": "show", "note_id": "$last_id"}],
                "expected": {"id": "$last_id", "text": "cli durable note"},
            },
        ],
    }


class Epic18MatrixTests(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.root = Path(self.tmpdir.name)

    def tearDown(self):
        self.tmpdir.cleanup()

    def test_oracle_digests_pinned(self):
        digests = loads_strict(read_regular(str(NOTES_V2_DIR / "digests.json")))
        self.assertEqual(digests["core"]["oracle_sha256"], "1245f1c6231546b2f1c01be68f9ba972cfef684f0fa91fbc4fba6859befdd5be")
        self.assertEqual(digests["with_deferral"]["oracle_sha256"], "4d37f715b764ce89e73b9bfb166ebef6bc7f8a1cbae86d5276e45974a8135d24")

    def test_service_and_browser_journey_matrix_O_A_B_faulty_memory_B_landed(self):
        cases = [
            ("O", False, "failed"),
            ("A", False, "passed"),
            ("B", False, "passed"),
            ("faulty-memory", False, "failed"),
            ("B_landed", False, "passed"),
        ]
        for label, volatile_ds, expected_verdict in cases:
            with self.subTest(mode=label):
                engine_mode = "B" if label == "B_landed" else label
                digest = sha256_bytes(f"epic18-img:{label}".encode("utf-8"))
                jpath = str(self.root / f"journal-{label}.json")
                eng = LocalSocketEngine(
                    mode=engine_mode,
                    volatile_datastore=volatile_ds,
                    fixture_dir=str(NOTES_SERVICE_DIR),
                )
                ctrl = ContainerLifecycleController(eng, journal_path=jpath)
                drv = HttpJourneyDriver(confirmation="Saved")
                plan = _make_journey_plan(
                    run_key=f"run-{label}",
                    op_id=f"op-{label}",
                    image_digest=digest,
                    mode=engine_mode,
                )
                res = run_browser_journey_plan(
                    plan,
                    self.root / f"bundle-{label}",
                    lifecycle=ctrl,
                    driver=drv,
                )
                self.assertEqual(res["verdict"], expected_verdict, res["checks"])
                self.assertEqual(res["cleanup_status"], "clean")

    def test_copied_pre_merge_receipt_rejected_for_post_merge_and_pre_merge_intact(self):
        img_sha = "a" * 64
        observed = {
            "kind": "oci_image",
            "os_arch": FIRST_QUALIFICATION_PLATFORM,
            "algorithm": "sha256",
            "digest_scope": "oci_image",
            "observed_artifact_sha256": img_sha,
            "reason": None,
            "image_details": None,
        }
        pre_receipt = _make_build_receipt(
            output_sha256=img_sha,
            stage="pre_merge",
            operation_id="op-pre",
            receipt_id="rcpt-pre",
        )
        # 1. Valid pre_merge verification succeeds.
        pre_eval = evaluate_provenance(
            observed,
            pre_receipt,
            _trusted_policy(),
            expected_subject=_expected_subject(stage="pre_merge", op="op-pre"),
            expected_stage="pre_merge",
            expected_operation="op-pre",
        )
        self.assertEqual(pre_eval["lineage_status"], "verified")
        self.assertTrue(pre_eval["artifact_match"])
        self.assertTrue(pre_eval["lineage_verified"])

        # 2. Same identical bytes reused for post_merge / release MUST be rejected.
        post_eval = evaluate_provenance(
            observed,
            pre_receipt,
            _trusted_policy(),
            expected_subject=_expected_subject(stage="post_merge", op="op-post"),
            expected_stage="post_merge",
            expected_operation="op-post",
        )
        self.assertEqual(post_eval["lineage_status"], "mismatch")
        self.assertFalse(post_eval["lineage_verified"])
        self.assertTrue(post_eval["conflicts"])

        # 3. Prior pre_merge decision stays intact (gate exit 0 on pre_merge, exit 2 on release mismatch).
        pre_report = {
            "verdict": "passed",
            "cleanup_status": "clean",
            "optional_captures_status": "none",
            "evidence_integrity": "passed",
            "unresolved_obligations": [],
            "artifact": observed,
            "source_qualified": pre_eval["lineage_verified"],
            **pre_eval,
        }
        post_report = {
            "verdict": "passed",
            "cleanup_status": "clean",
            "optional_captures_status": "none",
            "evidence_integrity": "passed",
            "unresolved_obligations": [],
            "artifact": observed,
            "source_qualified": post_eval["lineage_verified"],
            **post_eval,
        }
        self.assertEqual(gate_v2(pre_report, require_lineage=True)["exit_code"], 0)
        post_gate = gate_v2(post_report, require_lineage=True)
        self.assertEqual(post_gate["exit_code"], 2)
        self.assertIn("lineage_mismatch", post_gate["reasons"])

    def test_installed_package_wheel_matrix_good_vs_bad(self):
        builder = _load_cli_builder()
        for variant, expect_ok in (("good", True), ("wrong_output", False)):
            with self.subTest(variant=variant):
                wdir = self.root / f"w-{variant}"
                wpath = builder.build_notes_wheel(wdir, variant=variant)
                lpath = wdir / "lock.json"
                builder.write_wheel_lock(wpath, lpath)
                plan = _make_cli_plan(
                    wheel_path=wpath,
                    lock_path=lpath,
                    run_key=f"cli-{variant}",
                    journal_path=self.root / f"cli-{variant}-journal.json",
                )
                res = run_installed_package_plan(plan, self.root / f"b-cli-{variant}")
                self.assertEqual(res["cleanup_status"], "clean")
                if expect_ok:
                    self.assertEqual(res["verdict"], "passed", res["checks"])
                else:
                    self.assertEqual(res["verdict"], "failed", res["checks"])

    def test_retained_readback_without_duplicate_execution(self):
        # Run a fixture-runner v2 bundle once, then verify repeated readbacks never redispatch.
        inv = loads_strict(read_regular(str(NOTES_V2_DIR / "inventory.json")))
        draft = loads_strict(read_regular(str(NOTES_V2_DIR / "draft.json")))
        policy = loads_strict(read_regular(str(NOTES_V2_DIR / "policy.json")))
        catalog = loads_strict(read_regular(str(NOTES_V2_DIR / "catalog.json")))
        approval = loads_strict(read_regular(str(NOTES_V2_DIR / "approval.json")))
        from qasensei_v2.oracle import bind_plan, oracle_freeze

        ora_bytes, _ = oracle_freeze(inv, draft, approval, policy, catalog)
        ora_sha = sha256_bytes(ora_bytes)
        plan_bytes, _, plan_sha = bind_plan(
            ora_bytes,
            ora_sha,
            "OBL-INT-B",
            "integrated_feature",
            "pre_merge",
            "run-retained-1",
            {
                "kind": "service",
                "label": "B",
                "source_qualified": False,
                "candidate_ref": "cand-B",
                "artifact": {
                    "kind": "container_image",
                    "platform": "linux/amd64",
                    "algorithm": "sha256",
                    "digest_scope": "image_config",
                    "expected_sha256": "a" * 64,
                },
            },
            "fixture-double/1",
            task_id="task-qa",
            suite="notes-v2",
        )
        plan_path = self.root / "retained-plan.json"
        plan_path.write_bytes(plan_bytes)
        bundle = self.root / "retained-bundle"
        rc1, code1 = run_v2_plan(str(plan_path), plan_sha, str(bundle))
        self.assertEqual(code1, 0)
        # Second run into same bundle refuses duplicate execution and preserves retained receipt.
        with self.assertRaises(QAError) as ctx:
            run_v2_plan(str(plan_path), plan_sha, str(bundle))
        self.assertEqual(ctx.exception.code, "output_exists")
        self.assertEqual(rc1["verdict"], build_report_v2(str(bundle))["verdict"])

    def test_manager_80_vectors_and_derive_verdict_unresolved_cleanup(self):
        vec_doc = loads_strict(read_regular(str(NOTES_V2_DIR / "manager_vectors.json")))
        from qasensei_v2.common import is_witnessed_mismatch

        for vec in vec_doc["vectors"]:
            with self.subTest(vector=vec["id"]):
                chk = vec["check"]
                cs = vec.get("cleanup_status", "clean")
                exp = vec["expected"]
                self.assertEqual(is_witnessed_mismatch(chk), exp["is_witnessed_mismatch"])
                verdict = _derive_verdict([chk], candidate_unchanged=True, cleanup_status=cs)
                self.assertEqual(verdict, exp["verdict"])
                rep = {
                    "verdict": verdict,
                    "cleanup_status": cs,
                    "optional_captures_status": "none",
                    "lineage_status": "unverified",
                    "artifact_match": None,
                    "conflicts": [],
                    "unresolved_obligations": (
                        [{"kind": "container", "count": 1, "status": "unresolved", "recovery_ref": "j:1"}]
                        if cs == "unresolved"
                        else []
                    ),
                    "evidence_integrity": "passed",
                    "source_qualified": False,
                    "artifact": {"observed_artifact_sha256": "a" * 64},
                }
                if "gate_exit_code_allow_unverified" in exp:
                    dec = gate_v2(rep, require_lineage=False, allow_unverified_lineage=True)
                    self.assertEqual(dec["exit_code"], exp["gate_exit_code_allow_unverified"])
                else:
                    dec = gate_v2(rep, require_lineage=True)
                    self.assertEqual(dec["exit_code"], exp["gate_exit_code_require_lineage"])
                for r in exp["gate_reasons_include"]:
                    self.assertIn(r, dec["reasons"])

    def test_reconcile_cli_subcommand(self):
        self.assertTrue(is_v2_invocation(["reconcile", "--format", "2", "--profile", "container-service/1", "--journal", "j.json"]))
        self.assertFalse(is_v2_invocation(["reconcile"]))
        eng = FakeContainerEngine(mode="B")
        jpath = str(self.root / "cli-rec.json")
        ctrl = ContainerLifecycleController(eng, journal_path=jpath)
        ctrl.start_service(
            run_id="rec-cli",
            operation_id="op-rec",
            subject_digest="b" * 64,
            scope="story",
            image_digest="a" * 64,
            platform=FIRST_QUALIFICATION_PLATFORM,
            deadline_monotonic=time.monotonic() + 30.0,
            fixture_config={"mode": "B"},
        )
        out_file = self.root / "cli_out.json"
        with mock.patch("qasensei_v2.profiles.container_service.DockerEngine", return_value=eng):
            with out_file.open("w+") as fh:
                with redirect_stdout(fh):
                    code = dispatch_v2(["reconcile", "--format", "2", "--profile", "container-service/1", "--journal", jpath])
        self.assertEqual(code, 0)
        payload = json.loads(out_file.read_text(encoding="utf-8"))
        self.assertEqual(payload["schema"], "sensei.qa.reconcile/2.0")
        self.assertEqual(payload["cleanup_status"], "clean")

        # Cover installed-package/1 branch: clean (exit 0), unresolved (exit 2), unreadable (exit 2).
        for rec_status, expected_code in (("clean", 0), ("unresolved", 2)):
            pkg_out = self.root / f"cli_pkg_{rec_status}.json"
            with mock.patch(
                "qasensei_v2.profiles.installed_package.reconcile_installed_package",
                return_value={"cleanup_status": rec_status, "removed": []},
            ):
                with pkg_out.open("w+") as fh:
                    with redirect_stdout(fh):
                        pkg_code = dispatch_v2(
                            ["reconcile", "--format", "2", "--profile", "installed-package/1", "--journal", jpath]
                        )
            self.assertEqual(pkg_code, expected_code)
            pkg_payload = json.loads(pkg_out.read_text(encoding="utf-8"))
            self.assertEqual(pkg_payload["schema"], "sensei.qa.reconcile/2.0")
            self.assertEqual(pkg_payload["cleanup_status"], rec_status)

        err_out = self.root / "cli_pkg_err.json"
        with mock.patch(
            "qasensei_v2.profiles.installed_package.reconcile_installed_package",
            side_effect=OSError("missing journal"),
        ):
            with err_out.open("w+") as fh:
                with redirect_stdout(fh):
                    err_code = dispatch_v2(
                        ["reconcile", "--format", "2", "--profile", "installed-package/1", "--journal", jpath]
                    )
        self.assertEqual(err_code, 2)
        err_payload = json.loads(err_out.read_text(encoding="utf-8"))
        self.assertEqual(err_payload["code"], "journal_unreadable")

    def test_docker_engine_timeout_ambiguity_restricted_to_create(self):
        eng = DockerEngine(docker_bin="docker")
        hardening = {
            "user": "65532:65532",
            "cap_drop": "ALL",
            "cpus": "1",
            "memory": "256m",
            "pids_limit": "64",
            "no_new_privileges": True,
            "read_only": True,
            "tmpfs": "/tmp:rw,noexec,nosuid,size=16m",
        }
        def time_out_daemon_command(cmd, *, timeout, **kwargs):
            if cmd[1:3] == ["context", "inspect"]:
                return subprocess.CompletedProcess(cmd, 0, '["default","unix:///var/run/docker.sock"]', "")
            self.assertEqual(cmd[1:3], ["--host", "unix:///var/run/docker.sock"])
            raise subprocess.TimeoutExpired(cmd, timeout)

        with (
            mock.patch.dict(os.environ, {}, clear=True),
            mock.patch("qasensei_v2.profiles.container_service.subprocess.run", side_effect=time_out_daemon_command),
        ):
            with self.assertRaises(AmbiguousCreateError):
                eng.create_network("n1", {"a": "b"}, budget_seconds=1)
            with self.assertRaises(AmbiguousCreateError):
                eng.create_volume("v1", {"a": "b"}, budget_seconds=1)
            with self.assertRaises(AmbiguousCreateError):
                eng.create_container(
                    "c1",
                    "app",
                    "sha256:" + ("a" * 64),
                    network="n1",
                    env={},
                    labels={"a": "b"},
                    mounts=[],
                    publish_loopback_port=8080,
                    hardening=hardening,
                    budget_seconds=1,
                )
            with self.assertRaises(LifecycleError) as ctx:
                eng.inspect_container("cid", budget_seconds=1)
            self.assertNotIsInstance(ctx.exception, AmbiguousCreateError)
            self.assertEqual(ctx.exception.code, "docker_timeout")

        with (
            mock.patch.dict(os.environ, {}, clear=True),
            mock.patch(
                "qasensei_v2.profiles.container_service.subprocess.run",
                side_effect=subprocess.TimeoutExpired(["docker", "context", "inspect"], 1),
            ),
        ):
            with self.assertRaises(LifecycleError) as ctx:
                eng.create_network("n1", {"a": "b"}, budget_seconds=1)
            self.assertNotIsInstance(ctx.exception, AmbiguousCreateError)
            self.assertEqual(ctx.exception.code, "docker_timeout")


if __name__ == "__main__":
    unittest.main()
