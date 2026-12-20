"""Real offline venv tests for QA-Sensei v2 `installed-package/1` profile (#22)."""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

from qasensei_v2.common import QAError, canon, sha256_bytes, write_atomic
from qasensei_v2.contracts import validate_v2
from qasensei_v2.evidence import build_report_v2, export_v2, run_v2_plan, verify_export_v2
from qasensei_v2.profiles.installed_package import (
    PROFILE_DESCRIPTOR,
    PROFILE_ID,
    PROFILE_SCHEMA_DEF,
    reconcile_installed_package,
    run_installed_package_plan,
)

ROOT = Path(__file__).resolve().parent.parent
BUILDER_PATH = ROOT / "fixtures" / "notes-cli-v2" / "builder.py"


def _load_builder():
    spec = importlib.util.spec_from_file_location("notes_cli_v2_builder", BUILDER_PATH)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


BUILDER = _load_builder()


def _make_plan(
    *,
    wheel_path,
    lock_path,
    checks,
    expected_sha=None,
    expected_size=None,
    extra_runtime=None,
    candidate_repo=None,
    subject_expected_sha=None,
):
    wheel_sha = None
    if isinstance(wheel_path, (str, Path)) and Path(wheel_path).is_file():
        wheel_sha = hashlib.sha256(Path(wheel_path).read_bytes()).hexdigest()
    runtime = {
        "wheel_path": str(wheel_path),
        "lock_path": str(lock_path),
        "dist_name": "notes-cli",
        "version": "1.0.0",
        "module_name": "notes_cli",
        "entry_point": "notes",
        "expected_wheel_sha256": expected_sha if expected_sha is not None else (wheel_sha or "0" * 64),
    }
    if expected_size is not None:
        runtime["expected_wheel_size"] = expected_size
    if extra_runtime:
        runtime.update(extra_runtime)

    plan = {
        "schema": "sensei.qa.plan/2.0",
        "oracle_sha256": "1" * 64,
        "design_sha256": "2" * 64,
        "initiative_id": "init-notes-pkg",
        "obligation_id": "obl-pkg-1",
        "operation_id": "op-pkg-1",
        "scope": "story",
        "stage": "pre_merge",
        "run_key": "run-pkg-1",
        "task_id": "task-pkg-1",
        "suite": "installed-package",
        "phase": "smoke",
        "profile_id": PROFILE_ID,
        "profile_digest": "3" * 64,
        "expected_verdict": "passed",
        "expected_witness": None,
        "subject": {
            "kind": "wheel",
            "label": "notes-cli",
            "source_qualified": False,
            "candidate_ref": None,
            "artifact": {
                "kind": "wheel",
                "platform": f"{sys.platform}/test",
                "algorithm": "sha256",
                "digest_scope": "wheel_archive",
                "expected_sha256": subject_expected_sha if subject_expected_sha is not None else wheel_sha,
            },
        },
        "subject_digest": "4" * 64,
        "candidate": None,
        "baseline_permission": None,
        "build_evidence_refs": [],
        "fixture_digests": {},
        "runtime_profile": runtime,
        "environment": {},
        "environment_sha256": "5" * 64,
        "check_ids": [c["id"] for c in checks],
        "checks": checks,
        "criterion_ids": ["C1"],
        "deferred_work": [],
        "limits": {},
    }
    if candidate_repo is not None:
        plan["candidate"] = {
            "schema": "sensei.candidate/1.0",
            "repository": str(candidate_repo),
            "base_commit": "a" * 40,
            "commit": "b" * 40,
            "tree": "c" * 40,
            "diff_sha256": "d" * 64,
            "dirty": False,
            "untracked_sha256": "e" * 64,
            "fixture_sha256": "f" * 64,
            "environment_sha256": "0" * 64,
        }
    return plan


def _smoke_checks(text="QA note", show_expected=None):
    return [
        {
            "id": "version",
            "required": True,
            "criterion_ids": ["C1"],
            "actions": [{"op": "version"}],
            "expected": {"stdout": "notes-cli 1.0.0"},
        },
        {
            "id": "add-note",
            "required": True,
            "criterion_ids": ["C1"],
            "actions": [{"op": "add", "text": text}],
            "expected": {"id": "$last_id", "text": text},
        },
        {
            "id": "show-note",
            "required": True,
            "criterion_ids": ["C1"],
            "actions": [{"op": "show", "note_id": "$last_id"}],
            "expected": show_expected if show_expected is not None else {"id": "$last_id", "text": text},
        },
    ]


class InstalledPackageProfileTest(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory(prefix="qasensei-test-pkg-")
        self.tmp = Path(self._tmp.name)

    def tearDown(self):
        self._tmp.cleanup()

    def _build_fixture(self, variant):
        wheel_dir = self.tmp / f"wheels-{variant}"
        wheel = BUILDER.build_notes_wheel(wheel_dir, variant=variant)
        lock = wheel_dir / "requirements.lock"
        BUILDER.write_wheel_lock(wheel, lock)
        return wheel, lock

    def _run_via_evidence(self, plan, name="bundle"):
        plan_path = self.tmp / f"{name}-plan.json"
        plan_bytes = canon(plan)
        plan_sha = sha256_bytes(plan_bytes)
        write_atomic(str(plan_path), plan_bytes, mode=0o600)
        bundle_dir = self.tmp / name
        receipt, rc = run_v2_plan(
            str(plan_path),
            plan_sha,
            str(bundle_dir),
            runner_override=run_installed_package_plan,
        )
        return receipt, rc, bundle_dir, plan_sha

    def test_descriptor_and_schema_def_valid(self):
        validate_v2("profile-descriptor", PROFILE_DESCRIPTOR)
        self.assertEqual(PROFILE_DESCRIPTOR["id"], PROFILE_ID)
        self.assertEqual(PROFILE_DESCRIPTOR["limits"]["install_timeout_seconds"], 60)
        self.assertEqual(PROFILE_DESCRIPTOR["limits"]["boot_timeout_seconds"], 10)
        self.assertEqual(PROFILE_DESCRIPTOR["limits"]["op_timeout_seconds"], 15)
        self.assertEqual(PROFILE_DESCRIPTOR["limits"]["teardown_timeout_seconds"], 15)
        self.assertEqual(PROFILE_DESCRIPTOR["limits"]["wall_timeout_seconds"], 120)
        self.assertFalse(PROFILE_SCHEMA_DEF["additionalProperties"])
        self.assertEqual(PROFILE_SCHEMA_DEF["properties"]["allow_shell"], {"const": False})

    def test_wheel_builder_is_deterministic(self):
        w1 = BUILDER.build_notes_wheel(self.tmp / "det1", variant="good")
        w2 = BUILDER.build_notes_wheel(self.tmp / "det2", variant="good")
        self.assertEqual(w1.read_bytes(), w2.read_bytes())

    def test_good_wheel_passes_with_decoy_path_and_pythonpath_and_double_readback(self):
        wheel, lock = self._build_fixture("good")
        wheel_sha = hashlib.sha256(wheel.read_bytes()).hexdigest()

        # Plant decoy global `notes` CLI on PATH and decoy `notes_cli` in cwd & PYTHONPATH.
        decoy_bin = self.tmp / "decoy-bin"
        decoy_bin.mkdir()
        decoy_cli = decoy_bin / "notes"
        decoy_cli.write_text("#!/bin/sh\necho DECOY_GLOBAL_CLI\nexit 0\n", encoding="utf-8")
        decoy_cli.chmod(0o755)
        decoy_pkg_dir = self.tmp / "decoy-py" / "notes_cli"
        decoy_pkg_dir.mkdir(parents=True)
        (decoy_pkg_dir / "__init__.py").write_text('raise RuntimeError("DECOY_PYTHONPATH_IMPORTED")\n', encoding="utf-8")

        journal_path = self.tmp / "good-journal.json"
        root_parent = self.tmp / "priv-parent"
        root_parent.mkdir()
        plan = _make_plan(
            wheel_path=wheel,
            lock_path=lock,
            checks=_smoke_checks("QA note"),
            extra_runtime={"journal_path": str(journal_path), "private_root_parent": str(root_parent)},
        )

        old_env = {k: os.environ.get(k) for k in ("PATH", "PYTHONPATH", "PYTHONUSERBASE", "API_KEY", "SECRET_TOKEN")}
        old_cwd = os.getcwd()
        secret_marker = "SYNTH_SECRET_VALUE_99999"
        try:
            os.environ["PATH"] = f"{decoy_bin}:{old_env['PATH'] or ''}"
            os.environ["PYTHONPATH"] = str(self.tmp / "decoy-py")
            os.environ["PYTHONUSERBASE"] = str(self.tmp / "decoy-py")
            os.environ["API_KEY"] = secret_marker
            os.environ["SECRET_TOKEN"] = secret_marker
            os.chdir(str(self.tmp / "decoy-py"))
            receipt, rc, bundle_dir, _ = self._run_via_evidence(plan, "good-bundle")
        finally:
            os.chdir(old_cwd)
            for k, v in old_env.items():
                if v is None:
                    os.environ.pop(k, None)
                else:
                    os.environ[k] = v

        self.assertEqual(rc, 0)
        self.assertEqual(receipt["verdict"], "passed")
        self.assertEqual(receipt["cleanup_status"], "clean")
        self.assertEqual(receipt["unresolved_obligations"], [])
        self.assertEqual(receipt["artifact"]["digest_scope"], "wheel_archive")
        self.assertEqual(receipt["artifact"]["observed_artifact_sha256"], wheel_sha)
        details = receipt["artifact"]["image_details"]
        self.assertIn("interpreter_sha256", details)
        self.assertIn("installer_sha256", details)
        self.assertIn("launcher_sha256", details)
        self.assertIn("dist_metadata_sha256", details)
        self.assertTrue(details["module_file_digests"])
        self.assertNotEqual(details["launcher_sha256"], wheel_sha)

        # Ensure install root was deleted and journal is clean.
        journal = json.loads(journal_path.read_text(encoding="utf-8"))
        self.assertEqual(journal["status"], "clean")
        self.assertFalse(Path(journal["private_root"]).exists())

        # Ensure no decoy output and no secret markers leaked into bundle or journal.
        for f in bundle_dir.rglob("*"):
            if f.is_file():
                content = f.read_text(encoding="utf-8", errors="replace")
                self.assertNotIn("DECOY_GLOBAL_CLI", content)
                self.assertNotIn("DECOY_PYTHONPATH_IMPORTED", content)
                self.assertNotIn(secret_marker, content)
        self.assertNotIn(secret_marker, journal_path.read_text(encoding="utf-8"))

        # Offline double-readback after install root is already deleted (0 additional installs).
        report_1 = build_report_v2(str(bundle_dir))
        self.assertEqual(report_1["verdict"], "passed")
        export_dir = self.tmp / "good-export"
        export_bytes, export_obj, _, _ = export_v2(str(bundle_dir), str(export_dir))
        _, verified_export, verified_report = verify_export_v2(
            str(export_dir / "export.json"),
            sha256_bytes(export_bytes),
            str(bundle_dir),
            report_path=str(export_dir / "report.json"),
        )
        self.assertEqual(verified_report["verdict"], "passed")
        self.assertEqual(verified_export["observed_artifact_sha256"], wheel_sha)
        self.assertEqual(export_obj["observed_artifact_sha256"], wheel_sha)

    def test_wrong_output_fails_expected_mismatch_exit_zero(self):
        wheel, lock = self._build_fixture("wrong_output")
        plan = _make_plan(wheel_path=wheel, lock_path=lock, checks=_smoke_checks("QA note"))
        receipt, rc, _, _ = self._run_via_evidence(plan, "wrong-output-bundle")
        self.assertEqual(rc, 0)
        self.assertEqual(receipt["verdict"], "failed")
        self.assertEqual(receipt["cleanup_status"], "clean")
        show_chk = receipt["checks"][2]
        self.assertEqual(show_chk["status"], "failed")
        self.assertEqual(show_chk["exit_code"], 0)
        self.assertEqual(show_chk["reason"], "expected_mismatch")
        self.assertEqual(show_chk["observed"]["text"], "WRONG:QA note")

    def test_broken_entry_fails(self):
        wheel, lock = self._build_fixture("broken_entry")
        plan = _make_plan(wheel_path=wheel, lock_path=lock, checks=_smoke_checks("QA note"))
        receipt, rc, _, _ = self._run_via_evidence(plan, "broken-entry-bundle")
        self.assertEqual(rc, 0)
        self.assertEqual(receipt["verdict"], "failed")
        self.assertEqual(receipt["cleanup_status"], "clean")
        self.assertEqual(receipt["checks"][0]["status"], "failed")
        self.assertNotEqual(receipt["checks"][0]["exit_code"], 0)

    def test_missing_dep_fails(self):
        wheel, lock = self._build_fixture("missing_dep")
        plan = _make_plan(wheel_path=wheel, lock_path=lock, checks=_smoke_checks("QA note"))
        receipt, rc, bundle_dir, _ = self._run_via_evidence(plan, "missing-dep-bundle")
        self.assertEqual(rc, 0)
        self.assertEqual(receipt["verdict"], "failed")
        self.assertEqual(receipt["cleanup_status"], "clean")
        stderr_path = bundle_dir / receipt["checks"][0]["stderr"]["path"]
        self.assertIn("nonexistent_ambient_dep_xyz", stderr_path.read_text(encoding="utf-8"))

    def test_timeout_reports_blocked_timeout(self):
        wheel, lock = self._build_fixture("timeout")
        plan = _make_plan(
            wheel_path=wheel,
            lock_path=lock,
            checks=_smoke_checks("QA note"),
            extra_runtime={"op_timeout_seconds": 0.5, "wall_timeout_seconds": 20.0},
        )
        receipt, rc, _, _ = self._run_via_evidence(plan, "timeout-bundle")
        self.assertEqual(rc, 0)
        self.assertEqual(receipt["verdict"], "incomplete")
        self.assertEqual(receipt["cleanup_status"], "clean")
        add_chk = receipt["checks"][1]
        self.assertEqual(add_chk["status"], "blocked")
        self.assertTrue(add_chk["timeout"])
        self.assertEqual(add_chk["reason"], "timeout")

    def test_volatile_memory_fails_on_reopen(self):
        wheel, lock = self._build_fixture("volatile_memory")
        plan = _make_plan(wheel_path=wheel, lock_path=lock, checks=_smoke_checks("QA note"))
        receipt, rc, _, _ = self._run_via_evidence(plan, "volatile-bundle")
        self.assertEqual(rc, 0)
        self.assertEqual(receipt["verdict"], "failed")
        self.assertEqual(receipt["cleanup_status"], "clean")
        self.assertEqual(receipt["checks"][1]["status"], "passed")
        show_chk = receipt["checks"][2]
        self.assertEqual(show_chk["status"], "failed")
        self.assertEqual(show_chk["exit_code"], 0)
        self.assertEqual(show_chk["reason"], "expected_mismatch")
        self.assertEqual(show_chk["observed"], {"found": False, "id": None, "text": None})

    def test_lingering_child_reports_unresolved_and_reconcile_cleans_owned_only(self):
        wheel, lock = self._build_fixture("lingering_child")
        journal_path = self.tmp / "lingering-journal.json"
        plan = _make_plan(
            wheel_path=wheel,
            lock_path=lock,
            checks=_smoke_checks("QA note"),
            extra_runtime={"journal_path": str(journal_path), "teardown_timeout_seconds": 1.0},
        )
        # Start an unrelated bystander sleep process that reconcile must NOT kill.
        bystander = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"])
        try:
            # Verify runner directly reports verdict=incomplete + cleanup_status=unresolved.
            raw_bundle = self.tmp / "lingering-raw-bundle"
            raw_res = run_installed_package_plan(plan, str(raw_bundle))
            self.assertEqual(raw_res["cleanup_status"], "unresolved")
            self.assertEqual(raw_res["verdict"], "incomplete")
            self.assertTrue(raw_res["unresolved_obligations"])
            self.assertEqual(raw_res["unresolved_obligations"][0]["kind"], "owned_process")
            self.assertEqual(raw_res["unresolved_obligations"][0]["status"], "unresolved")
            self.assertTrue(journal_path.exists())

            journal = json.loads(journal_path.read_text(encoding="utf-8"))
            self.assertEqual(journal["status"], "unresolved")
            self.assertTrue(Path(journal["private_root"]).exists())

            rec = reconcile_installed_package(str(journal_path))
            self.assertEqual(rec["status"], "reconciled")
            self.assertTrue(rec["terminated_pids"])
            self.assertEqual(rec["remaining_pids"], [])
            self.assertTrue(rec["prefix_removed"])
            self.assertFalse(Path(journal["private_root"]).exists())
            self.assertIsNone(bystander.poll())

            # Also verify a verified check failure is preserved when cleanup is unresolved.
            fail_journal = self.tmp / "lingering-fail-journal.json"
            fail_plan = _make_plan(
                wheel_path=wheel,
                lock_path=lock,
                checks=_smoke_checks("QA note", show_expected={"id": "$last_id", "text": "DIFFERENT"}),
                extra_runtime={"journal_path": str(fail_journal), "teardown_timeout_seconds": 1.0},
            )
            receipt, rc, _, _ = self._run_via_evidence(fail_plan, "lingering-fail-bundle")
            self.assertEqual(rc, 0)
            self.assertEqual(receipt["verdict"], "failed")
            self.assertEqual(receipt["cleanup_status"], "unresolved")
            self.assertEqual(receipt["unresolved_obligations"][0]["kind"], "owned_process")
            fail_rec = reconcile_installed_package(str(fail_journal))
            self.assertEqual(fail_rec["status"], "reconciled")
            self.assertEqual(fail_rec["remaining_pids"], [])
            self.assertIsNone(bystander.poll())
        finally:
            if bystander.poll() is None:
                bystander.terminate()
                bystander.wait(timeout=5)

    def test_secret_marker_redacted_from_stdout_stderr(self):
        wheel, lock = self._build_fixture("good")
        secret_text = "token=SUPER_SECRET_TOKEN_XYZ"
        plan = _make_plan(
            wheel_path=wheel,
            lock_path=lock,
            checks=[
                {
                    "id": "add-secret",
                    "required": True,
                    "criterion_ids": ["C1"],
                    "actions": [{"op": "add", "text": secret_text}],
                    "expected": {"id": "$last_id", "text": secret_text},
                }
            ],
        )
        receipt, rc, bundle_dir, _ = self._run_via_evidence(plan, "redact-bundle")
        self.assertEqual(rc, 0)
        stdout_path = bundle_dir / receipt["checks"][0]["stdout"]["path"]
        self.assertNotIn("SUPER_SECRET_TOKEN_XYZ", stdout_path.read_text(encoding="utf-8"))
        self.assertIn("[REDACTED]", stdout_path.read_text(encoding="utf-8"))

    def test_preflight_refuses_editable_vcs_url_sdist_missing_hash_and_swapped_wheel(self):
        wheel, lock = self._build_fixture("good")
        other_wheel = BUILDER.build_notes_wheel(self.tmp / "other", variant="wrong_output")

        # Missing hash in lock
        no_hash_lock = self.tmp / "no-hash.lock"
        no_hash_lock.write_text("notes-cli==1.0.0\n", encoding="utf-8")

        # Editable lock
        editable_lock = self.tmp / "editable.lock"
        editable_lock.write_text("-e .\n", encoding="utf-8")

        # VCS/URL lock
        vcs_lock = self.tmp / "vcs.lock"
        vcs_lock.write_text("git+https://example.invalid/notes.git#egg=notes-cli\n", encoding="utf-8")

        # Source archive
        sdist = self.tmp / "notes-cli-1.0.0.tar.gz"
        sdist.write_bytes(b"not-a-wheel")

        bad_cases = [
            ("editable_flag", _make_plan(wheel_path="-e", lock_path=lock, checks=_smoke_checks())),
            ("vcs_wheel", _make_plan(wheel_path="git+https://example.invalid/notes.git", lock_path=lock, checks=_smoke_checks())),
            ("url_wheel", _make_plan(wheel_path="https://example.invalid/notes_cli-1.0.0-py3-none-any.whl", lock_path=lock, checks=_smoke_checks())),
            ("sdist_wheel", _make_plan(wheel_path=sdist, lock_path=lock, checks=_smoke_checks())),
            ("dir_wheel", _make_plan(wheel_path=self.tmp, lock_path=lock, checks=_smoke_checks())),
            ("missing_hash", _make_plan(wheel_path=wheel, lock_path=no_hash_lock, checks=_smoke_checks())),
            ("editable_lock", _make_plan(wheel_path=wheel, lock_path=editable_lock, checks=_smoke_checks())),
            ("vcs_lock", _make_plan(wheel_path=wheel, lock_path=vcs_lock, checks=_smoke_checks())),
            ("swapped_wheel", _make_plan(wheel_path=other_wheel, lock_path=lock, checks=_smoke_checks())),
            ("wrong_size", _make_plan(wheel_path=wheel, lock_path=lock, checks=_smoke_checks(), expected_size=1)),
            (
                "allow_shell_true",
                _make_plan(wheel_path=wheel, lock_path=lock, checks=_smoke_checks(), extra_runtime={"allow_shell": True}),
            ),
            (
                "undeclared_key",
                _make_plan(wheel_path=wheel, lock_path=lock, checks=_smoke_checks(), extra_runtime={"sneaky": 1}),
            ),
            (
                "shell_action",
                _make_plan(
                    wheel_path=wheel,
                    lock_path=lock,
                    checks=[{"id": "c1", "required": True, "criterion_ids": ["C1"], "actions": ["notes --version && id"], "expected": {}}],
                ),
            ),
        ]
        for label, plan in bad_cases:
            with self.subTest(case=label):
                receipt, rc, _, _ = self._run_via_evidence(plan, f"refuse-{label}")
                self.assertEqual(rc, 3)
                self.assertEqual(receipt["execution_phase"], "pre_dispatch_refused")
                self.assertEqual(receipt["counts"]["not_run"], len(plan["checks"]))
                self.assertEqual(receipt["cleanup_status"], "clean")

        # Direct call raises QAError with pre_dispatch_refusal.
        with self.assertRaises(QAError) as ctx:
            run_installed_package_plan(
                _make_plan(wheel_path=other_wheel, lock_path=lock, checks=_smoke_checks()),
                str(self.tmp / "direct-refuse"),
            )
        self.assertEqual(ctx.exception.code, "pre_dispatch_refusal")


if __name__ == "__main__":
    unittest.main()
