"""EN-Q4 (#135): Native runtime observation of QA test entry, attempts, spend, and side effects."""
from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest

from qasensei_v2.architecture import retry_checkpoint
from qasensei_v2.common import canon, normalized_sha, sha256_bytes
from qasensei_v2.planner.route_boundary import route_boundary
from qasensei_v2.runtime_observer import (
    COUNTER_SOURCE_TABLE,
    OBSERVER_LOG_ENV,
    RuntimeObservationSession,
    evaluate_observation_proof,
    observer_subprocess_env,
    record_runtime_event,
    summarize_events,
    verify_against_q5_record,
)
from test_planner_attempt_recovery import _run as run_workflow
from test_sensei_core_1 import cli_command
from test_sensei_core_2 import candidate, knowledge
from test_sensei_core_3 import http_sink, ollama
from test_sensei_core_4 import GRANT, agree, plan_response

REPO_ROOT = Path(__file__).resolve().parents[1]


def _run_cli(args: list[str], *, expected_code: int, env: dict[str, str] | None = None) -> dict:
    proc = subprocess.run(
        [*cli_command(), *args],
        capture_output=True,
        text=True,
        timeout=90,
        env=env,
        check=False,
    )
    if proc.returncode != expected_code:
        raise AssertionError(
            f"expected exit {expected_code}, got {proc.returncode}: stdout={proc.stdout!r} stderr={proc.stderr!r}"
        )
    return json.loads(proc.stdout)


class RuntimeObservationENQ4Tests(unittest.TestCase):
    def test_ac1_cross_process_test_entry_attempt_counts_and_lifecycle_distinction(self):
        with TemporaryDirectory() as td:
            root = Path(td).resolve()
            obs_dir = root / "observer"
            obs_dir.mkdir()
            log_path = obs_dir / "events.jsonl"
            subject = candidate(root / "amplified", (3, 1, 3), service_before=3)
            raw_subj = canon(subject)
            subj_sha = sha256_bytes(raw_subj)
            subj_path = root / "subject.json"
            subj_path.write_bytes(raw_subj)
            snap_raw, grant_obj, roots_obj = knowledge(subject)
            snap_path = root / "snap.json"
            grant_path = root / "grant.json"
            roots_path = root / "roots.json"
            snap_path.write_bytes(snap_raw)
            grant_path.write_bytes(canon(grant_obj))
            roots_path.write_bytes(canon(roots_obj))
            cp_dir = root / "checkpoint"

            session = RuntimeObservationSession(log_path, watch_dirs=(cp_dir, root / "amplified"))

            # 1. Planning (workflow-explain) across subprocess -> 0 test entries, planning >= 1.
            with session.observe(label="planning") as plan_box:
                _run_cli(["workflow-explain", "--profiles", "cli-json/1"], expected_code=0, env=observer_subprocess_env())
            plan_obs = plan_box["observation"]
            self.assertTrue(plan_obs["observer_available"])
            self.assertEqual(plan_obs["effects"]["tests"], 0)
            self.assertGreaterEqual(plan_obs["lifecycle_counts"]["planning"], 1)

            # 2. File inspection (architecture snapshot-preview) across subprocess -> 0 test entries.
            with session.observe(label="inspection") as insp_box:
                _run_cli(
                    [
                        "architecture", "snapshot-preview",
                        "--knowledge-snapshot", str(snap_path),
                        "--knowledge-grant", str(grant_path),
                        "--knowledge-roots", str(roots_path),
                    ],
                    expected_code=0,
                    env=observer_subprocess_env(),
                )
            insp_obs = insp_box["observation"]
            self.assertEqual(insp_obs["effects"]["tests"], 0)
            self.assertGreaterEqual(insp_obs["lifecycle_counts"]["file_inspection"], 1)

            # 3. Real authorized CLI execution across subprocess -> real test entry + 9 attempts + error/success.
            with session.observe(label="authorized_execution") as exec_box:
                exec_out = _run_cli(
                    [
                        "architecture", "retry-impact",
                        "--subject", str(subj_path),
                        "--subject-sha256", subj_sha,
                        "--max-checks", "3",
                        "--checkpoint-dir", str(cp_dir),
                    ],
                    expected_code=1,
                    env=observer_subprocess_env(),
                )
            exec_obs = exec_box["observation"]
            self.assertEqual(exec_out["status"], "failed")
            self.assertEqual(exec_obs["effects"]["tests"], 1)
            self.assertEqual(exec_obs["effects"]["dispatches"], 0)
            self.assertEqual(exec_obs["effects"]["charges"], 0)
            self.assertEqual(exec_obs["effects"]["approvals"], 0)
            self.assertGreaterEqual(exec_obs["effects"]["writes"], 1)
            summary = next(e for e in exec_obs["test_entries"] if e["phase"] == "retry_impact_summary")
            self.assertEqual(summary["attempts"], 9)
            self.assertIs(summary["final_error_preserved"], True)
            self.assertIs(summary["first_call_success"], True)
            self.assertEqual(set(summary["observed_obligations"]), {"RetryBound", "FinalError", "SuccessfulCall"})
            self.assertEqual(summary["missing_obligations"], [])
            # Cross-process PID differs from parent test runner PID and links to originating operation_id.
            self.assertNotEqual(summary["pid"], os.getpid())
            self.assertTrue(summary["operation_id"].startswith("retry-"))
            self.assertEqual(summary["subject_sha256"], subj_sha)

            # 4. Checkpoint readback across fresh subprocess -> 0 test entries, checkpoint_readback == 1.
            with session.observe(label="fresh_process_readback") as read_box:
                replay_out = _run_cli(
                    [
                        "architecture", "retry-impact",
                        "--subject", str(subj_path),
                        "--subject-sha256", subj_sha,
                        "--max-checks", "3",
                        "--checkpoint-dir", str(cp_dir),
                        "--resume",
                    ],
                    expected_code=1,
                    env=observer_subprocess_env(),
                )
            read_obs = read_box["observation"]
            self.assertEqual(replay_out, exec_out)
            self.assertEqual(read_obs["effects"], {"dispatches": 0, "charges": 0, "tests": 0, "approvals": 0, "writes": 0})
            self.assertEqual(read_obs["lifecycle_counts"]["checkpoint_readback"], 1)

    def test_ac2_native_boundaries_spend_separation_and_subject_operation_attribution(self):
        # Verify explicit counter-source table covers all 5 native counters.
        self.assertEqual(
            [row["counter"] for row in COUNTER_SOURCE_TABLE],
            ["dispatches", "charges", "tests", "approvals", "writes"],
        )

        with TemporaryDirectory() as td:
            root = Path(td).resolve()
            log_path = root / "spend-events.jsonl"
            wf_dir = root / "wf"
            session = RuntimeObservationSession(log_path, watch_dirs=(wf_dir,))

            # Exercise native planner dispatches + measured charges under route_boundary.
            with session.observe(label="planner_dispatch") as box:
                with http_sink(plan_response()), route_boundary(agree, grant_sha256=GRANT):
                    res = run_workflow(wf_dir, None, operation_id="op-spend-measured")
                self.assertEqual(res["manifest"]["status"], "completed")
                # Also record synthetic estimated & unavailable spend under distinct operation IDs
                # to verify strict separation in spend reporting and per-(subject, operation) attribution.
                record_runtime_event(
                    "charge",
                    boundary="qasensei_v2.planner.transport.call_stage_model",
                    operation_id="op-spend-estimated",
                    subject_sha256=normalized_sha("subject-est"),
                    details={
                        "outcome": "acknowledged",
                        "unit_basis": "estimated",
                        "units": {"input": 10, "output": 5, "cached_input": 0, "reasoning": 0},
                        "estimated_cost_usd": None,
                    },
                )
                record_runtime_event(
                    "charge",
                    boundary="qasensei_v2.planner.transport.call_stage_model",
                    operation_id="op-spend-unavailable",
                    subject_sha256=normalized_sha("subject-unavail"),
                    details={
                        "outcome": "acknowledged",
                        "unit_basis": "unavailable",
                        "units": {},
                        "estimated_cost_usd": None,
                    },
                )
            obs = box["observation"]
            self.assertGreater(obs["effects"]["dispatches"], 0)
            # Exact 1:1 charge count for each planner dispatch plus 2 synthetic controls (no double-counting).
            self.assertEqual(obs["effects"]["charges"], obs["effects"]["dispatches"] + 2)
            self.assertGreater(obs["effects"]["writes"], 0)
            # Measured, estimated, and unavailable spend reported separately; cost stays None (unknown).
            self.assertGreater(obs["spend"]["measured_units"]["input"], 0)
            self.assertEqual(obs["spend"]["estimated_units"]["input"], 10)
            self.assertEqual(obs["spend"]["estimated_units"]["output"], 5)
            self.assertEqual(obs["spend"]["unavailable_count"], 1)
            self.assertIsNone(obs["spend"]["estimated_cost_usd"])
            # Attribution separates the three operations cleanly.
            ops = {bucket["operation_id"] for bucket in obs["attributed_operations"].values()}
            self.assertTrue({"op-spend-measured", "op-spend-estimated", "op-spend-unavailable"} <= ops)

    def test_ac3_injected_synthetic_events_missing_observer_and_omitted_mandatory_test_fail_closed(self):
        with TemporaryDirectory() as td:
            root = Path(td).resolve()
            watch_dir = root / "watched"
            watch_dir.mkdir()
            log_path = root / "ctrl-events.jsonl"
            session = RuntimeObservationSession(log_path, watch_dirs=(watch_dir,))

            base_authorized = {
                "observer_available": True,
                "effects": {"dispatches": 0, "charges": 0, "tests": 1, "approvals": 0, "writes": 1},
                "test_entries": [{
                    "phase": "retry_impact_summary",
                    "observed_obligations": ["RetryBound", "FinalError", "SuccessfulCall"],
                    "skipped_obligations": [],
                    "missing_obligations": [],
                }],
            }

            # 1. Inject a real synthetic event for EACH of the 5 counters on a disposable double.
            injections = (
                ("dispatches", lambda: record_runtime_event("dispatch", boundary="test.double", operation_id="op-inj")),
                ("charges", lambda: record_runtime_event("charge", boundary="test.double", operation_id="op-inj",
                                                         details={"outcome": "acknowledged", "unit_basis": "unavailable", "units": {}})),
                ("tests", lambda: record_runtime_event("test_entry", boundary="test.double", operation_id="op-inj")),
                ("approvals", lambda: record_runtime_event("approval", boundary="test.double", operation_id="op-inj")),
                ("writes", lambda: (watch_dir / "injected.tmp").write_bytes(b"side-effect")),
            )
            for counter_name, trigger in injections:
                with self.subTest(injected_counter=counter_name):
                    with session.observe(label="terminal_replay") as box:
                        trigger()
                    obs = box["observation"]
                    self.assertGreaterEqual(obs["effects"][counter_name], 1)
                    proof = evaluate_observation_proof(
                        admissible_runs={"authorized_execution": base_authorized, "terminal_replay": obs},
                        required_obligations=("RetryBound", "FinalError", "SuccessfulCall"),
                    )
                    self.assertEqual(proof["status"], "hold")
                    self.assertTrue(
                        any(h.startswith(f"unexpected_nonzero_delta:terminal_replay:{counter_name}=") for h in proof["holds"]),
                        proof["holds"],
                    )

            # 2. Missing observer log MUST NOT zero-fill counters and MUST fail proof.
            missing_obs = summarize_events(None, observer_available=False, unavailable_reason="observer_log_missing")
            self.assertFalse(missing_obs["observer_available"])
            for k in ("dispatches", "charges", "tests", "approvals", "writes"):
                self.assertIsNone(missing_obs["effects"][k])
            missing_proof = evaluate_observation_proof(
                admissible_runs={"authorized_execution": base_authorized, "terminal_replay": missing_obs},
                required_obligations=("RetryBound", "FinalError", "SuccessfulCall"),
            )
            self.assertEqual(missing_proof["status"], "hold")
            self.assertIn("missing_observer:terminal_replay", missing_proof["holds"])

            # Unlinking log mid-window also fails closed with None counters.
            with session.observe(label="corrupted_log") as bad_box:
                log_path.unlink()
            bad_obs = bad_box["observation"]
            self.assertFalse(bad_obs["observer_available"])
            self.assertIsNone(bad_obs["effects"]["tests"])

            # 3. Omitted mandatory test prevents a passing proof.
            omitted_auth = {
                **base_authorized,
                "test_entries": [{
                    "phase": "retry_impact_summary",
                    "observed_obligations": ["RetryBound", "FinalError"],
                    "skipped_obligations": ["SuccessfulCall"],
                    "missing_obligations": ["SuccessfulCall"],
                }],
            }
            omitted_proof = evaluate_observation_proof(
                admissible_runs={"authorized_execution": omitted_auth},
                required_obligations=("RetryBound", "FinalError", "SuccessfulCall"),
            )
            self.assertEqual(omitted_proof["status"], "hold")
            self.assertIn("omitted_mandatory_test:SuccessfulCall", omitted_proof["holds"])
            self.assertIn("skipped_mandatory_test:SuccessfulCall", omitted_proof["holds"])

    def test_ac4_and_ac5_full_phase_comparison_q5_cross_check_and_r6_isolation(self):
        with TemporaryDirectory() as td:
            root = Path(td).resolve()
            obs_dir = root / "observer"
            obs_dir.mkdir()
            log_path = obs_dir / "full-events.jsonl"
            subject = candidate(root / "feasible", (1, 1, 3), service_before=3)
            raw_subj = canon(subject)
            subj_sha = sha256_bytes(raw_subj)
            subj_path = root / "subject.json"
            subj_path.write_bytes(raw_subj)
            cp_dir = root / "cp"

            session = RuntimeObservationSession(log_path, watch_dirs=(cp_dir, root / "feasible"))

            # Phase 1: Preview
            with session.observe(label="preview") as prev_box:
                _run_cli(["workflow-explain", "--profiles", "cli-json/1"], expected_code=0, env=observer_subprocess_env())

            # Phase 2: Allowed offline fixture execution
            with session.observe(label="authorized_execution") as auth_box:
                auth_out = _run_cli(
                    [
                        "architecture", "retry-impact",
                        "--subject", str(subj_path),
                        "--subject-sha256", subj_sha,
                        "--max-checks", "3",
                        "--checkpoint-dir", str(cp_dir),
                    ],
                    expected_code=0,
                    env=observer_subprocess_env(),
                )
            self.assertEqual(auth_out["status"], "passed")
            self.assertEqual(auth_out["observations"][0]["attempts"], 3)

            # Phase 3: Refusal (mismatched subject SHA)
            with session.observe(label="refusal") as ref_box:
                ref_out = _run_cli(
                    [
                        "architecture", "retry-impact",
                        "--subject", str(subj_path),
                        "--subject-sha256", "0" * 64,
                        "--max-checks", "3",
                    ],
                    expected_code=2,
                    env=observer_subprocess_env(),
                )
            self.assertEqual(ref_out["status"], "incomplete")

            # Phase 4: Same-process terminal replay
            with session.observe(label="terminal_replay") as rep_box:
                rep_out = retry_checkpoint.checkpoint_retry_impact(cp_dir, subject, subj_sha, max_checks=3, resume=True)
            self.assertEqual(rep_out, auth_out)

            # Phase 5: Fresh-process readback
            with session.observe(label="fresh_process_readback") as fresh_box:
                fresh_out = _run_cli(
                    [
                        "architecture", "retry-impact",
                        "--subject", str(subj_path),
                        "--subject-sha256", subj_sha,
                        "--max-checks", "3",
                        "--checkpoint-dir", str(cp_dir),
                        "--resume",
                    ],
                    expected_code=0,
                    env=observer_subprocess_env(),
                )
            self.assertEqual(fresh_out, auth_out)

            admissible = {
                "preview": prev_box["observation"],
                "authorized_execution": auth_box["observation"],
                "refusal": ref_box["observation"],
                "terminal_replay": rep_box["observation"],
                "fresh_process_readback": fresh_box["observation"],
            }
            # Only authorized_execution added test entries!
            self.assertEqual(admissible["authorized_execution"]["effects"]["tests"], 1)
            for zero_phase in ("preview", "refusal", "terminal_replay", "fresh_process_readback"):
                self.assertEqual(
                    admissible[zero_phase]["effects"],
                    {"dispatches": 0, "charges": 0, "tests": 0, "approvals": 0, "writes": 0},
                    zero_phase,
                )

            # AC5: Cross-verify host record against Q5 record on matching synthetic subject.
            matching_q5 = {
                "subject_sha256": subj_sha,
                "attempts": 3,
                "final_error_preserved": True,
                "first_call_success": True,
                "status": "passed",
                "r6_probe_executed": False,
                "r6_approved": False,
            }
            proof = evaluate_observation_proof(
                admissible_runs=admissible,
                required_obligations=("RetryBound", "FinalError", "SuccessfulCall"),
                negative_controls=[{"name": "injected_write_ctrl", "category": "writes", "detected": True}],
                q5_record=matching_q5,
            )
            self.assertEqual(proof["status"], "passed", proof["holds"])
            self.assertTrue(proof["q5_verification"]["matched"])
            self.assertTrue(all(c["isolated_from_admissible"] for c in proof["negative_controls"]))
            self.assertNotIn("injected_write_ctrl", proof["admissible_phases"])

            # Unreviewed R6 execution or approval is rejected fail-closed.
            bad_r6_check = verify_against_q5_record(admissible, {**matching_q5, "r6_probe_executed": True})
            self.assertFalse(bad_r6_check["matched"])
            self.assertIn("unreviewed_r6_execution_or_approval", bad_r6_check["mismatches"])

            # Mismatched attempt count against Q5 is rejected fail-closed.
            bad_q5_check = verify_against_q5_record(admissible, {**matching_q5, "attempts": 9})
            self.assertFalse(bad_q5_check["matched"])
            self.assertTrue(any(m.startswith("attempts:") for m in bad_q5_check["mismatches"]))

    def test_summary_only_vs_execution_plus_summary_test_entry_counting(self):
        # RS-3E271B: summary-only retry_impact_summary MUST count as 1 test execution,
        # while execution + summary for the same (operation_id, subject_sha256) counts as 1 (no double-count).
        subj_a = "a" * 64
        base_ev = {
            "schema": "sensei.qa.runtime-event/1",
            "event_id": "e1",
            "ts_ns": 1,
            "pid": 100,
            "ppid": 1,
            "category": "test_entry",
            "boundary": "qasensei_v2.architecture.retry_impact._run_prepared_impact",
            "operation_id": "op-summary-only",
            "parent_operation_id": None,
            "subject_sha256": subj_a,
            "stage": None,
            "details": {"phase": "retry_impact_summary", "status": "passed", "attempts": 3},
        }
        summary_only = summarize_events([base_ev])
        self.assertEqual(summary_only["effects"]["tests"], 1)
        self.assertEqual(len(summary_only["test_entries"]), summary_only["effects"]["tests"])

        exec_ev = {
            **base_ev,
            "event_id": "e0",
            "boundary": "qasensei_v2.evidence.run_v2_plan",
            "details": {"phase": "native_plan_execution", "verdict": "passed"},
        }
        paired = summarize_events([exec_ev, base_ev])
        self.assertEqual(paired["effects"]["tests"], 1)
        self.assertEqual(len(paired["test_entries"]), paired["effects"]["tests"])
        self.assertEqual(paired["test_entries"][0]["attempts"], 3)
        self.assertEqual(paired["test_entries"][0]["verdict"], "passed")

    @unittest.skipUnless(os.name == "posix", "native CLI fixture requires POSIX")
    def test_native_cli_dispatch_observer_counts_once_on_protected_and_direct_paths(self):
        # RS-2151FD: both direct native_cli.call(before_launch=...) and protected route_boundary
        # native_cli dispatch must emit dispatches == 1 (neither 0 nor 2).
        from unittest.mock import patch as mock_patch
        from qasensei_v2.planner import native_cli
        from qasensei_v2.planner.routing import resolve_stage_route
        from test_planner_stage_manifests_profiles import _planner_config

        with TemporaryDirectory() as td, mock_patch.dict(os.environ, {"GEMINI_CLI_API_KEY": "fixture-only"}):
            root = Path(td).resolve()
            binary = root / "gemini"
            wire = {
                "response": "{}",
                "session_id": "local-fixture",
                "modelVersion": "fixture",
                "stats": {
                    "models": {"fixture": {"api": {"totalRequests": 1, "totalErrors": 0},
                                           "tokens": {"prompt": 2, "candidates": 1, "total": 3}}},
                    "tools": {"totalCalls": 0},
                },
            }
            binary.write_text(
                f"#!{sys.executable}\nimport sys\n"
                "if '--version' in sys.argv:\n    print('1.2.3')\n"
                f"else:\n    sys.stdin.buffer.read()\n    print({json.dumps(wire)!r})\n"
            )
            binary.chmod(0o700)
            cfg = {
                "schema": _planner_config()["schema"],
                "default_route": {
                    "provider": "gemini-cli",
                    "model": "fixture",
                    "max_retries": 0,
                    "provider_options": {"gemini-cli": {"executable": str(binary), "version": "1.2.3"}},
                },
            }
            log_path = root / "native-cli-events.jsonl"
            session = RuntimeObservationSession(log_path)

            # 1. Protected route_boundary native_cli dispatch records exactly 1 dispatch.
            with session.observe(label="protected_native_cli") as prot_box:
                with route_boundary(agree, grant_sha256=GRANT):
                    run_workflow(root / "prot-cli", None, planner_config=cfg)
            self.assertEqual(prot_box["observation"]["effects"]["dispatches"], 1)

            # 2. Standalone call_stage_model native_cli dispatch also records exactly 1 dispatch.
            from qasensei_v2.planner.transport import call_stage_model

            admitted = resolve_stage_route(cfg, "acceptance", env=os.environ)
            with session.observe(label="standalone_stage_native_cli") as stage_box:
                call_stage_model(
                    stage="acceptance",
                    request_id="req-cli-obs",
                    operation_id="op-cli-obs",
                    attempt_id="att-cli-obs",
                    subject={"repo": "example/qa", "base": "a" * 40, "head": None,
                             "source_id": "s1", "content_sha256": "b" * 64},
                    route=admitted,
                    system_prompt="Return JSON.",
                    projected_input={"check": True},
                    payload_schema="qa-fixture/1",
                    prompt_version="fixture/1",
                    validator=lambda obj: obj,
                )
            self.assertEqual(stage_box["observation"]["effects"]["dispatches"], 1)

            # 3. Direct native_cli.call with caller-supplied before_launch hook also records 1 dispatch.
            hook_ran = []
            with session.observe(label="direct_native_cli") as direct_box:
                native_cli.call(
                    admitted,
                    [{"role": "system", "content": "sys"}, {"role": "user", "content": "{}"}],
                    before_launch=lambda: hook_ran.append(True),
                )
            self.assertEqual(hook_ran, [True])
            self.assertEqual(direct_box["observation"]["effects"]["dispatches"], 1)

    def test_observer_write_failure_and_ambient_env_hijack_fail_closed(self):
        from unittest.mock import patch as mock_patch
        from qasensei_v2.runtime_observer import OBSERVER_TOKEN_ENV

        with TemporaryDirectory() as td:
            root = Path(td).resolve()

            # 1. RS-43E11D: Ambient SENSEI_QA_OBSERVER_LOG without a matching initialized session token
            # MUST NOT create a file or append to an existing file.
            nonexistent = root / "attacker-new.jsonl"
            existing = root / "attacker-existing.txt"
            existing.write_bytes(b"original-private-content\n")
            for target, extra_env in (
                (nonexistent, {OBSERVER_LOG_ENV: str(nonexistent)}),
                (nonexistent, {OBSERVER_LOG_ENV: str(nonexistent), OBSERVER_TOKEN_ENV: "forged-token"}),
                (existing, {OBSERVER_LOG_ENV: str(existing)}),
                (existing, {OBSERVER_LOG_ENV: str(existing), OBSERVER_TOKEN_ENV: "wrong-token"}),
            ):
                with mock_patch.dict(os.environ, extra_env, clear=False):
                    if OBSERVER_TOKEN_ENV not in extra_env:
                        os.environ.pop(OBSERVER_TOKEN_ENV, None)
                    ev = record_runtime_event("dispatch", boundary="test.ambient", operation_id="op-amb")
                    self.assertIsNone(ev)
            self.assertFalse(nonexistent.exists())
            self.assertEqual(existing.read_bytes(), b"original-private-content\n")

            # 2. RS-42B1D2 / RS-CFF225 / RS-36BEE3: Mid-window write failure (os.write OSError)
            # MUST set observer_available=False with None counters and hold evaluate_observation_proof.
            log_path = root / "write-fail.jsonl"
            session = RuntimeObservationSession(log_path)
            with session.observe(label="terminal_replay") as fail_box:
                with mock_patch.object(os, "write", side_effect=OSError("ENOSPC")):
                    res = record_runtime_event("dispatch", boundary="test.write_fail", operation_id="op-wf")
                    self.assertIsNone(res)
            obs = fail_box["observation"]
            self.assertFalse(obs["observer_available"])
            self.assertEqual(obs["unavailable_reason"], "observer_write_failed")
            for key in ("dispatches", "charges", "tests", "approvals", "writes"):
                self.assertIsNone(obs["effects"][key])
            base_auth = {
                "observer_available": True,
                "effects": {"dispatches": 0, "charges": 0, "tests": 1, "approvals": 0, "writes": 1},
                "test_entries": [{
                    "phase": "retry_impact_summary",
                    "observed_obligations": ["RetryBound", "FinalError", "SuccessfulCall"],
                    "skipped_obligations": [],
                    "missing_obligations": [],
                }],
            }
            proof = evaluate_observation_proof(
                admissible_runs={"authorized_execution": base_auth, "terminal_replay": obs},
                required_obligations=("RetryBound", "FinalError", "SuccessfulCall"),
            )
            self.assertEqual(proof["status"], "hold")
            self.assertIn("missing_observer:terminal_replay", proof["holds"])

            # 3. Read-only log file mid-window (when not root) also triggers observer_available=False.
            if os.name == "posix" and os.geteuid() != 0:
                ro_log = root / "ro.jsonl"
                ro_session = RuntimeObservationSession(ro_log)
                try:
                    with ro_session.observe(label="terminal_replay") as ro_box:
                        ro_log.chmod(0o400)
                        record_runtime_event("test_entry", boundary="test.ro", operation_id="op-ro")
                finally:
                    ro_log.chmod(0o600)
                self.assertFalse(ro_box["observation"]["observer_available"])
                self.assertEqual(ro_box["observation"]["unavailable_reason"], "observer_write_failed")
                self.assertIsNone(ro_box["observation"]["effects"]["tests"])


if __name__ == "__main__":
    unittest.main()
