"""Comprehensive tests for QA-Sensei durable checkpoint workspace binding (#65).

The shared vector is pinned to the merged Manager #124 contract.
"""
from __future__ import annotations

import fcntl
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from contextlib import closing
from unittest import mock

from qasensei_v2 import evidence, oracle, workspace as ws
from qasensei_v2.common import QAError, canon, normalized_sha, sha256_bytes

REPO_ROOT = Path(__file__).resolve().parent.parent
LEDGER_CLI_DIR = REPO_ROOT / "fixtures" / "ledger-cli-v2"


def _load_ledger_builder():
    spec = importlib.util.spec_from_file_location("ledger_cli_v2_builder_ws", LEDGER_CLI_DIR / "builder.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _make_fixture_oracle_and_plan(
    out_dir: Path,
    *,
    initiative_id: str = "INIT-ws-001",
    criterion_id: str = "C-persist",
    check_id: str = "CHK-persist",
    fixture_mode: str = "pass",
    stage: str = "pre_merge",
    scope: str = "story",
    run_key: str = "rk-ws-001",
    expected_obs: dict | None = None,
    operation_id: str | None = None,
    profile_id: str = "fixture-double/1",
    subject_extra: dict | None = None,
    runtime_profile: dict | None = None,
    allowed_effects: list[str] | None = None,
    second_entry: str | None = None,
) -> dict:
    out_dir.mkdir(parents=True, exist_ok=True)
    exp = expected_obs if expected_obs is not None else {"persisted": True, "text": "hello"}
    effects = allowed_effects if allowed_effects is not None else ["fixture_write"]
    inventory = {
        "schema": "sensei.qa.inventory/1.0",
        "initiative_id": initiative_id,
        "criteria": [
            {
                "criterion_id": criterion_id,
                "feature_or_story": "story-ws-1",
                "owner": "qa-lead",
                "requirement_digest": normalized_sha({"criterion_id": criterion_id, "text": "Verify workspace checkpoint behavior."}),
                "requirement_ref": "ticket:ws-1",
                "scope": scope,
                "summary": "Verify workspace checkpoint behavior.",
                "text_ref": "docs/checkpoint-workspace.md#criterion",
                "waivable": False,
            }
        ],
    }
    catalog = {
        "schema": "sensei.qa.profile-catalog/1.0",
        "profiles": {
            profile_id: {
                "profile_digest": normalized_sha({"profile": profile_id, "version": "1.0.0"}),
                "requires_teardown": True,
                "max_timeout_seconds": 60,
                "qualified": True,
            }
        },
    }
    policy = {
        "schema": "sensei.qa.policy/1.0",
        "limits": {
            "max_criteria": 64,
            "max_obligations": 64,
            "max_checks": 32,
            "design_bytes": 262144,
            "plan_bytes": 262144,
        },
        "allowed_effects": effects,
    }
    if profile_id == "fixture-double/1":
        actions = [{"action": "arrange"}, {"action": "assert_json"}]
        setup = {"subject_label": "B", "fixture_mode": fixture_mode}
    else:
        actions = [
            {"action": "cli_boot", "op": "version"},
            {"action": "cli_add", "op": "add", "text": exp.get("text", "hello")},
            {"action": "cli_show", "op": "show", "note_id": "$last_id"},
        ]
        setup = {}
    draft = {
        "schema": "sensei.qa.oracle-draft/1.0",
        "initiative_id": initiative_id,
        "selected_scope": scope,
        "selected_criteria": [criterion_id],
        "mappings": [{"criterion_id": criterion_id, "check_ids": [check_id]}],
        "deferrals": [],
        "decisions": [],
        "checks": [
            {
                "check_id": check_id,
                "profile": profile_id,
                "profile_digest": catalog["profiles"][profile_id]["profile_digest"],
                "purpose": "Verify criterion behavior",
                "actions": actions,
                "setup": setup,
                "depends_on": [],
                "fixture_hashes": {},
                "inputs": [],
                "outputs": [],
                "expected": exp,
                "comparator": "exact_json",
                "required_evidence": ["receipt", "stdout"],
                "effects": effects,
                "timeout_seconds": 30,
                "resource_limits": {},
                "teardown": {"required": True},
            }
        ],
        "obligations": [
            {
                "obligation_id": f"OBL-{stage}",
                "purpose": f"Verify {stage} obligation",
                "scope": scope,
                "stage": stage,
                "subject_rule": "exact_subject",
                "check_ids": [check_id],
                "expected_verdict": "passed",
                "expected_witness": None,
                "target_values": {},
            }
        ],
        "questions": [],
    }
    if second_entry is not None:
        other = json.loads(json.dumps(draft["checks"][0]))
        other["check_id"] = "CHK-second"
        other["actions"][1]["text"] = second_entry
        other["expected"]["text"] = second_entry
        draft["checks"].append(other)
        draft["mappings"][0]["check_ids"].append(other["check_id"])
        draft["obligations"][0]["check_ids"].append(other["check_id"])
    preview = oracle.oracle_preview(inventory, draft, policy=policy, catalog=catalog)
    if not preview["valid_for_freeze"]:
        raise AssertionError(f"oracle preview invalid: {preview['refusals']}")
    approval = {
        "schema": "sensei.qa.oracle-approval/1.0",
        "approval_ref": f"APP-{initiative_id}",
        "approver": "qa-lead",
        "decision": "approved",
        "design_sha256": preview["design_sha256"],
    }
    oracle_path = out_dir / "oracle.json"
    oracle_bytes, ack = oracle.oracle_freeze(
        inventory, draft, approval, policy=policy, catalog=catalog, out_path=str(oracle_path)
    )
    subject = {
        "kind": "package",
        "label": "B",
        "source_qualified": False,
        "operation_id": operation_id or f"op-{run_key}",
    }
    if subject_extra:
        subject.update(subject_extra)
    plan_bytes, plan_dict, plan_sha = oracle.bind_plan(
        oracle_bytes,
        ack["oracle_sha256"],
        f"OBL-{stage}",
        scope,
        stage,
        run_key,
        subject,
        profile_id,
        runtime_profile=runtime_profile,
        task_id="qa",
        suite="ws-suite",
    )
    plan_path = out_dir / "plan.json"
    plan_path.write_bytes(plan_bytes)
    subject_path = out_dir / "subject.json"
    subject_path.write_bytes(canon(subject))
    return {
        "oracle_path": oracle_path,
        "oracle_bytes": oracle_bytes,
        "oracle_sha256": ack["oracle_sha256"],
        "plan_path": plan_path,
        "plan_bytes": plan_bytes,
        "plan_dict": plan_dict,
        "plan_sha256": plan_sha,
        "subject": subject,
        "subject_path": subject_path,
        "subject_digest": normalized_sha(subject),
    }


def _make_v1_repo_and_plan(base_dir: Path, *, value: int = 725) -> dict:
    repo = base_dir / "v1-repo"
    repo.mkdir()
    checker = repo / "check_ok.py"
    checker.write_text(
        f"""import json, sys
print(json.dumps({{"version": 1, "status": "passed", "observed": {{"total": {value}}}, "effects": [{{"kind": "read", "count": 1}}]}}))
""",
        encoding="utf-8",
    )
    git_env = {k: os.environ[k] for k in ("HOME", "PATH") if k in os.environ}
    git_env.update({
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": os.devnull,
        "LC_ALL": "C",
        "GIT_AUTHOR_NAME": "QA",
        "GIT_COMMITTER_NAME": "QA",
        "GIT_AUTHOR_EMAIL": "qa@example.invalid",
        "GIT_COMMITTER_EMAIL": "qa@example.invalid",
        "GIT_AUTHOR_DATE": "2026-01-01T00:00:00Z",
        "GIT_COMMITTER_DATE": "2026-01-01T00:00:00Z",
    })

    def git(*args):
        res = subprocess.run(
            ["git", "-c", "core.hooksPath=/dev/null", "-C", str(repo), *args],
            env=git_env,
            capture_output=True,
            text=True,
            check=True,
        )
        return res.stdout.strip()

    git("init", "--object-format=sha1", "-q")
    git("add", ".")
    git("commit", "-qm", "init")
    commit = git("rev-parse", "HEAD")

    import qasensei
    spec = {
        "version": 1,
        "workflow_id": "v1-ws-wf",
        "repository": str(repo.resolve()),
        "candidate_commit": commit,
        "checks": [
            {
                "id": "total-check",
                "required": True,
                "argv": [sys.executable, "check_ok.py"],
                "expected": {"total": value},
                "fixtures": ["check_ok.py"],
                "timeout_seconds": 10,
            }
        ],
    }
    plan = qasensei.validate("plan", qasensei.build_plan(spec))
    plan_bytes = qasensei.canon(plan)
    plan_path = base_dir / "v1_plan.json"
    plan_path.write_bytes(plan_bytes)
    cand = qasensei.common_candidate(plan, commit)
    cand_path = base_dir / "v1_candidate.json"
    cand_path.write_bytes(qasensei.canon(cand))
    return {
        "repo": repo,
        "commit": commit,
        "plan_path": plan_path,
        "plan_sha256": sha256_bytes(plan_bytes),
        "candidate": cand,
        "candidate_path": cand_path,
    }


def _find_installed_cli() -> str | None:
    from importlib import metadata
    try:
        dist = metadata.distribution("qa-sensei")
        for entry in dist.files or ():
            if entry.name == "qa-sensei":
                p = Path(dist.locate_file(entry))
                if p.is_file() and os.access(p, os.X_OK):
                    return str(p)
    except metadata.PackageNotFoundError:
        pass
    return None


class WorkspaceContractAlignmentTests(unittest.TestCase):
    def test_manager_golden_namespace_collision(self):
        self.assertEqual((ws.CONTRACT_VERSION, ws.WORKSPACE_LAYOUT_VERSION), ("1.0.0", 1))
        self.assertEqual(ws.PINNED_CONTRACT_COMMIT, "1ce904f3471917408730f88abbf3dc196a73770b")
        self.assertEqual(ws.PINNED_FIXTURE_MANIFEST_SHA256,
                         "5af54ac7cc1795439a9379892eb1add813ba78fc6784bcf37a017dd4b5ebb3dd")
        raw = (REPO_ROOT / "fixtures/workspace-v1/invalid/checkpoint-namespace-collision.json").read_bytes()
        self.assertEqual(sha256_bytes(raw), "08e91e6ecfd5583b022a5103751c61fb5f56ffc7b66b350cfdcb82d57a08881c")
        collision = json.loads(raw)
        with self.assertRaises(QAError) as caught:
            ws.validate_checkpoint(collision)
        self.assertEqual(caught.exception.code, "run_namespace_collision")

        # Only this field differs from the Manager row in valid/checkpoints-four-products.json.
        valid = dict(collision, run_namespace=ws.derive_run_namespace(
            collision["run_id"], collision["repository_id"]))
        self.assertEqual(normalized_sha(valid), "0bab66b2bbcea3630e6ec07793bc86513331c13378ed288b98777b74a2aa2e0a")
        self.assertEqual(ws.validate_checkpoint(valid), valid)

    def test_root_resolution_precedence_and_fail_closed(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp).resolve()
            cfg_dir = base / "configs"
            cfg_dir.mkdir()
            cfg_file = cfg_dir / "sensei.json"
            ws_rel = base / "rel-ws"
            ws_rel.mkdir()
            cfg_file.write_bytes(canon({"workspace": {"root": "../rel-ws"}}))

            other = base / "other-cwd"
            other.mkdir()
            with mock.patch("pathlib.Path.cwd", return_value=other):
                r_cfg = ws.resolve_sensei_root(env={}, config_path=cfg_file)
                self.assertTrue(r_cfg["configured"])
                self.assertEqual(r_cfg["source"], "config")
                self.assertEqual(Path(r_cfg["root"]).resolve(), ws_rel.resolve())

                ws_env = base / "env-ws"
                ws_env.mkdir()
                r_env = ws.resolve_sensei_root(env={"SENSEI_DIR": str(ws_env)}, config_path=cfg_file)
                self.assertEqual(r_env["source"], "env")
                self.assertEqual(Path(r_env["root"]).resolve(), ws_env.resolve())

                ws_cli = base / "cli-ws"
                ws_cli.mkdir()
                r_cli = ws.resolve_sensei_root(
                    cli_sensei_dir=str(ws_cli),
                    env={"SENSEI_DIR": str(ws_env)},
                    config_path=cfg_file,
                )
                self.assertEqual(r_cli["source"], "cli")
                self.assertEqual(Path(r_cli["root"]).resolve(), ws_cli.resolve())

                r_unset = ws.resolve_sensei_root(env={}, config_data={})
                self.assertFalse(r_unset["configured"])
                self.assertEqual(r_unset["source"], "unset")
                self.assertIsNone(r_unset["root"])

            # Empty / whitespace / NUL / conflicting / relative-without-anchor / symlink / file
            for kwargs, code in (
                ({"cli_sensei_dir": "   ", "env": {}}, "invalid_workspace_root"),
                ({"env": {"SENSEI_DIR": ""}}, "invalid_workspace_root"),
                ({"cli_sensei_dir": "/tmp/a\x00b", "env": {}}, "invalid_workspace_root"),
                ({"explicit_roots": [str(base / "a"), str(base / "b")], "env": {}}, "conflicting_workspace_root"),
                ({"config_data": {"workspace": {"root": "./rel"}}, "env": {}}, "invalid_workspace_root"),
            ):
                with self.assertRaises(QAError) as ctx:
                    ws.resolve_sensei_root(**kwargs)
                self.assertEqual(ctx.exception.code, code)

            sym = base / "sym-ws"
            sym.symlink_to(ws_rel)
            with self.assertRaises(QAError) as ctx:
                ws.resolve_sensei_root(cli_sensei_dir=str(sym), env={})
            self.assertEqual(ctx.exception.code, "unsafe_workspace_path")

            reg = base / "reg-file"
            reg.write_text("x", encoding="utf-8")
            with self.assertRaises(QAError) as ctx:
                ws.resolve_sensei_root(cli_sensei_dir=str(reg), env={})
            self.assertEqual(ctx.exception.code, "unsafe_workspace_path")

    def test_run_namespace_collision_and_traversal_refusals(self):
        ns_a = ws.derive_run_namespace("run-001", "github:org/repo-a")
        ns_b = ws.derive_run_namespace("run-001", "github:org/repo-b")
        self.assertNotEqual(ns_a, ns_b)
        self.assertEqual(ns_a, ws.derive_run_namespace("run-001", "github:org/repo-a"))

        for bad in ("../escape--0123456789ab", ".hidden--0123456789ab", "a/b--0123456789ab", "no-hash"):
            with self.assertRaises(QAError) as ctx:
                ws.validate_run_namespace(bad)
            self.assertEqual(ctx.exception.code, "invalid_run_namespace")

        with self.assertRaises(QAError) as ctx:
            ws.derive_run_namespace("run-001", "github:org/repo-a", explicit_namespace=ns_b)
        self.assertEqual(ctx.exception.code, "run_namespace_collision")

    def test_capability_matrix_and_schema_version_guards(self):
        mat = ws.qa_capability_matrix()
        self.assertEqual(mat["schema"], ws.SCHEMA_CAPABILITIES)
        self.assertEqual(mat["product"], "qa-sensei")
        self.assertTrue(mat["supports_standalone_without_peers"])
        self.assertIn("mid_process_check_resume", mat["unsupported_lanes"])
        self.assertIn("mid_container_check_resume", mat["unsupported_lanes"])
        self.assertIn("mid_browser_journey_resume", mat["unsupported_lanes"])
        self.assertIn("read_only_copy_writer_resume", mat["unsupported_lanes"])
        for st in mat["stages"]:
            self.assertEqual(st["hold"], "supported")
            self.assertIs(st["read_only_copy_resumable"], False)

        # Forbidden storage backends and unavailable hosted backend
        with tempfile.TemporaryDirectory() as tmp:
            for kind in ("actions_cache", "shared_network_sqlite", "ephemeral_tmp"):
                with self.assertRaises(QAError) as ctx:
                    ws.init_workspace_run(
                        Path(tmp) / f"ws-{kind}",
                        repository_id="repo/a",
                        native_run_id="r1",
                        storage_backend={
                            "kind": kind,
                            "durable_across_job_loss": False,
                            "single_writer_fenced": False,
                            "authoritative_eligible": True,
                        },
                    )
                self.assertEqual(ctx.exception.code, "unsupported_storage_backend")

            # Unavailable durable backend -> initialized as held, cannot run
            fix = _make_fixture_oracle_and_plan(Path(tmp) / "fix")
            u_root = Path(tmp) / "ws-unavail"
            init_res = ws.init_workspace_run(
                u_root,
                repository_id="repo/a",
                native_run_id="r-unavail",
                oracle_path=str(fix["oracle_path"]),
                oracle_sha256=fix["oracle_sha256"],
                plan_path=str(fix["plan_path"]),
                plan_sha256=fix["plan_sha256"],
                storage_backend={
                    "kind": "unavailable",
                    "durable_across_job_loss": False,
                    "single_writer_fenced": False,
                    "authoritative_eligible": False,
                },
            )
            self.assertEqual(init_res["writer_eligibility"], "held_requires_reconcile")
            with self.assertRaises(QAError) as ctx:
                ws.run_workspace_attempt(u_root, init_res["run_namespace"])
            self.assertEqual(ctx.exception.code, "storage_backend_unavailable")

            # Unsupported layout/schema version
            bad_root = Path(tmp) / "ws-bad-ver"
            bad_root.mkdir()
            (bad_root / ws.WORKSPACE_ROOT_FILENAME).write_bytes(
                canon({"schema": "sensei.workspace.root/9.0", "layout_version": 9})
            )
            with self.assertRaises(QAError) as ctx:
                ws.build_derived_status(bad_root)
            self.assertEqual(ctx.exception.code, "unsupported_schema_version")

        # Secret leak refusal
        with self.assertRaises(QAError) as ctx:
            ws.validate_event({
                "schema": ws.SCHEMA_EVENT,
                "contract_version": "1.0.0",
                "workspace_id": "ws-1",
                "product": "qa-sensei",
                "run_id": "r1",
                "run_namespace": ws.derive_run_namespace("r1", "repo/a"),
                "event_id": "ev-1",
                "native_sequence": 0,
                "event_kind": "qa.test",
                "stage_id": "qa:run",
                "revision": 1,
                "subject_ref": "0" * 64,
                "correlation_id": "CORR-1",
                "causal_parent_event_ids": [],
                "native_operation_id": None,
                "artifact_refs": [],
                "acknowledgment_state": "acknowledged",
                "next_safe_action": "inspect",
                "summary": "leaked sk-1234567890abcdefghij123456",
                "emitted_at": "2026-12-25T00:00:00Z",
                "record_authority": "immutable_export",
                "contains_secrets": False,
                "contains_raw_prompt": False,
            })
        self.assertEqual(ctx.exception.code, "secret_leak_detected")


class WorkspaceLifecycleAndRecoveryTests(unittest.TestCase):
    def test_v2_happy_path_replay_twice_zero_duplicates_and_derived_rebuild(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp).resolve()
            fix = _make_fixture_oracle_and_plan(base / "fix")
            root = base / "ws"
            init = ws.init_workspace_run(
                root,
                repository_id="github:org/demo",
                native_run_id="run-v2-happy",
                oracle_path=str(fix["oracle_path"]),
                oracle_sha256=fix["oracle_sha256"],
                plan_path=str(fix["plan_path"]),
                plan_sha256=fix["plan_sha256"],
                subject_path=str(fix["subject_path"]),
            )
            ns = init["run_namespace"]
            rdir = ws.run_directory(root, ns)

            # First execution runs once.
            r1 = ws.run_workspace_attempt(root, ns, allow_unverified_lineage=True)
            self.assertEqual(r1["action"], "executed")
            self.assertEqual(r1["checks_dispatched"], 1)
            self.assertEqual(r1["execution_count"], 1)
            self.assertEqual(r1["acknowledgment_state"], "acknowledged")
            self.assertEqual(r1["gate_verdict"], "passed")
            # Unverified lineage without build receipt holds gate (exit 2) by default, never upgrades!
            r1_strict = ws.run_workspace_attempt(root, ns)
            self.assertEqual(r1_strict["action"], "replayed")
            self.assertEqual(r1_strict["checks_dispatched"], 0)
            self.assertEqual(r1_strict["execution_count"], 1)

            # Replay twice more -> zero duplicate test dispatches, identical export sha.
            r2 = ws.run_workspace_attempt(root, ns)
            r3 = ws.run_workspace_attempt(root, ns)
            self.assertEqual(r2["checks_dispatched"], 0)
            self.assertEqual(r3["checks_dispatched"], 0)
            self.assertEqual(r2["execution_count"], 1)
            self.assertEqual(r3["execution_count"], 1)
            self.assertEqual(r2["export_sha256"], r1["export_sha256"])
            self.assertEqual(r3["export_sha256"], r1["export_sha256"])

            # Destroy disposable status/ and rebuild deterministically from immutable exports.
            status_json = (rdir / "status" / ws.DERIVED_STATUS_FILENAME).read_bytes()
            shutil.rmtree(rdir / "status")
            insp = ws.inspect_workspace_run(root, ns, rebuild_status=True)
            self.assertEqual(insp["checks_dispatched"], 0)
            self.assertEqual(insp["issues"], [])
            self.assertTrue(insp["native_bundle_verified"])
            rebuilt_json = (rdir / "status" / ws.DERIVED_STATUS_FILENAME).read_bytes()
            self.assertEqual(rebuilt_json, status_json)
            derived = insp["derived_status"]
            self.assertEqual(derived["workspace_id"], init["workspace_id"])
            self.assertEqual(derived["causal_order_status"], "total_causal_order")
            self.assertEqual(derived["products"]["qa-sensei"]["presence"], "present")
            self.assertEqual(derived["products"]["manager-sensei"]["presence"], "absent")
            self.assertFalse(derived["products"]["manager-sensei"]["failed_gate"])

    @unittest.skipUnless(importlib.util.find_spec("qasensei") is not None, "qasensei v1 module unavailable")
    def test_v1_manual_plan_standalone_and_replay(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp).resolve()
            v1 = _make_v1_repo_and_plan(base)
            root = base / "ws-v1"
            init = ws.init_workspace_run(
                root,
                repository_id="github:org/v1-demo",
                native_run_id="run-v1-1",
                plan_path=str(v1["plan_path"]),
                plan_sha256=v1["plan_sha256"],
                candidate_path=str(v1["candidate_path"]),
            )
            ns = init["run_namespace"]
            res = ws.run_workspace_attempt(root, ns, task_id="qa", suite="total")
            self.assertEqual(res["checks_dispatched"], 1)
            self.assertEqual(res["gate_verdict"], "passed")
            self.assertEqual(res["gate_exit_code"], 0)

            rep = ws.run_workspace_attempt(root, ns, task_id="qa", suite="total")
            self.assertEqual(rep["checks_dispatched"], 0)
            self.assertEqual(rep["export_sha256"], res["export_sha256"])

            # A manual v1 export also retains its own gate across lost acknowledgment.
            retry = ws.authorize_new_attempt(root, ns, authorization_ref="AUTH-v1-lost-ack")
            with self.assertRaises(QAError) as err:
                ws.run_workspace_attempt(root, ns, task_id="qa", suite="total", fault_inject="after_export_lost_ack")
            self.assertEqual(err.exception.code, "simulated_interrupt")
            with mock.patch.object(ws, "_verify_v1_export_local", wraps=ws._verify_v1_export_local) as verify:
                ack = ws.reconcile_workspace_run(root, ns)
            verify.assert_called_once()
            self.assertEqual(verify.call_args.kwargs["candidate_obj"], v1["candidate"])
            self.assertEqual(verify.call_args.kwargs["plan_sha256"], v1["plan_sha256"])
            self.assertEqual(ack["attempt_id"], retry["attempt_id"])
            self.assertEqual((ack["gate_exit_code"], ack["checks_dispatched"]), (0, 0))

            # Cold read-only verify of v1 export
            ver = ws.verify_workspace_export(
                export_path=res["export_path"],
                bundle_dir=res["bundle_path"],
                expected_export_sha256=res["export_sha256"],
                expected_plan_sha256=v1["plan_sha256"],
                candidate_obj=v1["candidate"],
                task_id="qa",
                suite="total",
            )
            self.assertTrue(ver["read_only_verified"])
            self.assertEqual(ver["checks_dispatched"], 0)
            self.assertEqual(ver["verdict"], "passed")

    def test_v1_lost_ack_rejects_changed_admitted_candidate(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            v1 = _make_v1_repo_and_plan(root)
            ns = ws.init_workspace_run(
                root, repository_id="org/v1", native_run_id="changed",
                plan_path=str(v1["plan_path"]), plan_sha256=v1["plan_sha256"],
                candidate_path=str(v1["candidate_path"]),
            )["run_namespace"]
            with self.assertRaises(QAError) as err:
                ws.run_workspace_attempt(root, ns, fault_inject="after_export_lost_ack")
            self.assertEqual(err.exception.code, "simulated_interrupt")
            other = {**v1["candidate"], "commit": "a" * 40}
            with mock.patch.object(ws, "_run_v1_plan_bytes", side_effect=AssertionError("redispatched")):
                with self.assertRaises(QAError) as err:
                    ws.run_workspace_attempt(root, ns, candidate_obj=other)
                self.assertEqual(err.exception.code, "candidate_mismatch")
                v1["candidate_path"].write_bytes(canon(other))
                rec = ws.reconcile_workspace_run(root, ns)
                self.assertEqual((rec["action"], rec["checks_dispatched"]), ("held", 0))
                self.assertIsNone(ws.inspect_workspace_run(root, ns)["attempts"][0]["gate_exit_code"])

    def test_all_interruption_points_and_lost_ack_recovery(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp).resolve()

            # 1) After intent, before launch -> reconcile proves not_sent, executes once, replay twice = 0 extra
            f1 = _make_fixture_oracle_and_plan(base / "f1", run_key="rk-1")
            r1 = base / "ws1"
            i1 = ws.init_workspace_run(
                r1, repository_id="repo/1", native_run_id="r-intent",
                oracle_path=str(f1["oracle_path"]), oracle_sha256=f1["oracle_sha256"],
                plan_path=str(f1["plan_path"]), plan_sha256=f1["plan_sha256"],
            )
            with self.assertRaises(QAError) as ctx:
                ws.run_workspace_attempt(r1, i1["run_namespace"], fault_inject="after_intent_before_launch")
            self.assertEqual(ctx.exception.code, "simulated_interrupt")
            rec1 = ws.reconcile_workspace_run(r1, i1["run_namespace"])
            self.assertEqual(rec1["action"], "reconciled_not_sent")
            self.assertEqual(rec1["effect_certainty"], "not_sent")
            self.assertEqual(rec1["checks_dispatched"], 0)
            ok1 = ws.run_workspace_attempt(r1, i1["run_namespace"], allow_unverified_lineage=True)
            self.assertEqual(ok1["execution_count"], 1)
            self.assertEqual(ws.run_workspace_attempt(r1, i1["run_namespace"])["checks_dispatched"], 0)
            self.assertEqual(ws.run_workspace_attempt(r1, i1["run_namespace"])["checks_dispatched"], 0)

            # 2) During check (IN_PROGRESS, no COMPLETE) -> reconcile HOLDS, refuses rerun!
            f2 = _make_fixture_oracle_and_plan(base / "f2", run_key="rk-2")
            r2 = base / "ws2"
            i2 = ws.init_workspace_run(
                r2, repository_id="repo/2", native_run_id="r-mid",
                oracle_path=str(f2["oracle_path"]), oracle_sha256=f2["oracle_sha256"],
                plan_path=str(f2["plan_path"]), plan_sha256=f2["plan_sha256"],
            )
            with self.assertRaises(QAError):
                ws.run_workspace_attempt(r2, i2["run_namespace"], fault_inject="during_check")
            rec2 = ws.reconcile_workspace_run(r2, i2["run_namespace"])
            self.assertEqual(rec2["action"], "held")
            self.assertEqual(rec2["execution_state"], "unknown")
            self.assertEqual(rec2["next_safe_action"], "hold")
            self.assertEqual(rec2["checks_dispatched"], 0)
            with self.assertRaises(QAError) as ctx:
                ws.run_workspace_attempt(r2, i2["run_namespace"])
            self.assertEqual(ctx.exception.code, "attempt_held")

            # Authorize new attempt -> gets new IDs, preserves old held attempt as superseded
            new_att = ws.authorize_new_attempt(r2, i2["run_namespace"], authorization_ref="AUTH-retry-after-hold")
            self.assertNotEqual(new_att["attempt_id"], i2["attempt_id"])
            self.assertNotEqual(new_att["native_operation_id"], i2["native_operation_id"])
            ok2 = ws.run_workspace_attempt(r2, i2["run_namespace"], allow_unverified_lineage=True)
            self.assertEqual(ok2["attempt_id"], new_att["attempt_id"])
            self.assertEqual(ok2["execution_count"], 1)
            insp2 = ws.inspect_workspace_run(r2, i2["run_namespace"])
            self.assertEqual(len(insp2["attempts"]), 2)
            self.assertEqual(insp2["attempts"][0]["acknowledgment_state"], "superseded")
            self.assertEqual(insp2["attempts"][0]["superseded_by"], new_att["attempt_id"])

            # 3) After COMPLETE bundle, before finalize -> reconcile recovers bundle with 0 reruns
            f3 = _make_fixture_oracle_and_plan(base / "f3", run_key="rk-3")
            r3 = base / "ws3"
            i3 = ws.init_workspace_run(
                r3, repository_id="repo/3", native_run_id="r-pre-fin",
                oracle_path=str(f3["oracle_path"]), oracle_sha256=f3["oracle_sha256"],
                plan_path=str(f3["plan_path"]), plan_sha256=f3["plan_sha256"],
            )
            with self.assertRaises(QAError):
                ws.run_workspace_attempt(r3, i3["run_namespace"], fault_inject="after_bundle_before_finalize")
            rec3 = ws.reconcile_workspace_run(r3, i3["run_namespace"])
            self.assertEqual(rec3["action"], "recovered_completed_bundle")
            self.assertEqual(rec3["acknowledgment_state"], "receipt_staged")
            self.assertEqual(rec3["checks_dispatched"], 0)
            ok3 = ws.run_workspace_attempt(r3, i3["run_namespace"], allow_unverified_lineage=True)
            self.assertEqual(ok3["checks_dispatched"], 0)
            self.assertEqual(ok3["execution_count"], 1)
            self.assertEqual(ok3["acknowledgment_state"], "acknowledged")

            # 4) After finalize, before export -> exports with 0 reruns
            f4 = _make_fixture_oracle_and_plan(base / "f4", run_key="rk-4")
            r4 = base / "ws4"
            i4 = ws.init_workspace_run(
                r4, repository_id="repo/4", native_run_id="r-pre-exp",
                oracle_path=str(f4["oracle_path"]), oracle_sha256=f4["oracle_sha256"],
                plan_path=str(f4["plan_path"]), plan_sha256=f4["plan_sha256"],
            )
            with self.assertRaises(QAError):
                ws.run_workspace_attempt(r4, i4["run_namespace"], fault_inject="after_finalize_before_export")
            with mock.patch.object(ws, "_recover_transfer", side_effect=AssertionError("no transfer yet")):
                ready = ws.reconcile_workspace_run(r4, i4["run_namespace"])
                self.assertEqual((ready["action"], ready["checks_dispatched"]), ("ready_for_export", 0))
                ok4 = ws.run_workspace_attempt(r4, i4["run_namespace"], allow_unverified_lineage=True)
            self.assertEqual(ok4["checks_dispatched"], 0)
            self.assertEqual(ok4["execution_count"], 1)
            self.assertEqual(ok4["acknowledgment_state"], "acknowledged")

            # 5) Lost ack after export write -> reconcile recovers exact export bytes with 0 reruns
            f5 = _make_fixture_oracle_and_plan(base / "f5", run_key="rk-5")
            r5 = base / "ws5"
            i5 = ws.init_workspace_run(
                r5, repository_id="repo/5", native_run_id="r-lost-ack",
                oracle_path=str(f5["oracle_path"]), oracle_sha256=f5["oracle_sha256"],
                plan_path=str(f5["plan_path"]), plan_sha256=f5["plan_sha256"],
            )
            with self.assertRaises(QAError):
                ws.run_workspace_attempt(r5, i5["run_namespace"], fault_inject="after_export_lost_ack")
            rec5 = ws.reconcile_workspace_run(r5, i5["run_namespace"])
            self.assertEqual(rec5["action"], "recovered_export_ack")
            self.assertEqual(rec5["checks_dispatched"], 0)
            ok5 = ws.run_workspace_attempt(r5, i5["run_namespace"])
            self.assertEqual(ok5["checks_dispatched"], 0)
            self.assertEqual(ok5["execution_count"], 1)
            self.assertEqual(ok5["export_sha256"], rec5["export_sha256"])

    def test_lost_ack_retains_original_gate_and_never_redispatches(self):
        for mode, relaxed, expected, verdict in (
            ("pass", True, 0, "passed"), ("expected_mismatch", True, 1, "failed"),
            ("pass", False, 2, "passed"), ("skipped", True, 2, "incomplete"),
        ):
            for reconcile in (True, False):
                with self.subTest(mode=mode, relaxed=relaxed, reconcile=reconcile), tempfile.TemporaryDirectory() as tmp:
                    root = Path(tmp).resolve()
                    fix = _make_fixture_oracle_and_plan(
                        root / "input", fixture_mode=mode,
                        runtime_profile={"observed_artifact_sha256": "a" * 64},
                    )
                    ns = ws.init_workspace_run(
                        root, repository_id="sample", native_run_id="lost",
                        oracle_path=str(fix["oracle_path"]), oracle_sha256=fix["oracle_sha256"],
                        plan_path=str(fix["plan_path"]), plan_sha256=fix["plan_sha256"],
                    )["run_namespace"]
                    with self.assertRaises(QAError) as err:
                        ws.run_workspace_attempt(
                            root, ns, allow_unverified_lineage=relaxed, fault_inject="after_export_lost_ack",
                        )
                    self.assertEqual(err.exception.code, "simulated_interrupt")
                    staged = ws.inspect_workspace_run(root, ns)
                    before = staged["attempts"][0]
                    export = Path(before["export_path"]).read_bytes()
                    with mock.patch.object(evidence, "run_v2_plan", side_effect=AssertionError("redispatched")):
                        if reconcile:
                            rec = ws.reconcile_workspace_run(root, ns)
                            self.assertEqual(rec["action"], "recovered_export_ack")
                            self.assertEqual(rec["gate_exit_code"], expected)
                            self.assertEqual(rec["gate_verdict"], verdict)
                        for _ in range(2):
                            # A different caller default must not reinterpret the original decision.
                            result = ws.run_workspace_attempt(root, ns, allow_unverified_lineage=not relaxed)
                            self.assertEqual(result["gate_exit_code"], expected)
                            self.assertEqual(result["gate_verdict"], verdict)
                            self.assertEqual(result["gate_verdict"], json.loads(export)["verdict"])
                            self.assertEqual(result["export_sha256"], sha256_bytes(export))
                            self.assertEqual(result["execution_count"], 1)
                            self.assertEqual(result["checks_dispatched"], 0)
                            self.assertEqual(result["attempt_id"], before["attempt_id"])
                        self.assertEqual(ws.inspect_workspace_run(root, ns)["pin_count"], staged["pin_count"])

    def test_real_observations_before_complete_are_held_without_repeating_either_check(self):
        from qasensei_v2.profiles import installed_package

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            wheel, lock = _load_ledger_builder().build_ledger_wheel(root / "dist", variant="good")
            digest = sha256_bytes(wheel.read_bytes())
            fix = _make_fixture_oracle_and_plan(
                root / "input", profile_id="installed-package/1",
                allowed_effects=["offline_venv_install", "local_process_exec"],
                expected_obs={"id": "$last_id", "text": "first entry"}, second_entry="second entry",
                runtime_profile={
                    "wheel_path": str(wheel), "lock_path": str(lock), "dist_name": "ledger-cli",
                    "version": "1.0.0", "module_name": "ledger_cli", "entry_point": "ledger-cli",
                    "expected_wheel_sha256": digest, "expected_wheel_size": wheel.stat().st_size,
                },
                subject_extra={"artifact": {"kind": "wheel", "platform": "any", "algorithm": "sha256",
                                            "digest_scope": "wheel", "expected_sha256": digest}},
            )
            ns = ws.init_workspace_run(
                root, repository_id="sample", native_run_id="interrupted",
                oracle_path=str(fix["oracle_path"]), oracle_sha256=fix["oracle_sha256"],
                plan_path=str(fix["plan_path"]), plan_sha256=fix["plan_sha256"],
            )["run_namespace"]
            with mock.patch.object(installed_package, "_run_subprocess", wraps=installed_package._run_subprocess) as calls:
                with mock.patch.object(evidence, "_finalize_bundle", side_effect=SystemExit(71)) as finalize:
                    with self.assertRaises(SystemExit):
                        ws.run_workspace_attempt(root, ns)
                completed = finalize.call_args.kwargs
                self.assertEqual(completed["execution_phase"], "completed")
                self.assertEqual([(c["id"], c["status"], c["observed"]["text"]) for c in completed["checks"]], [
                    ("CHK-persist", "passed", "first entry"), ("CHK-second", "passed", "second entry"),
                ])
                bundle = Path(completed["out_bundle"])
                self.assertFalse((bundle / "COMPLETE").exists())
                self.assertTrue((bundle / "IN_PROGRESS").is_file())
                before = calls.call_count
                self.assertEqual([c.kwargs["role"] for c in calls.call_args_list if c.kwargs["role"].endswith(":show")],
                                 ["check:CHK-persist:show", "check:CHK-second:show"])
                for _ in range(2):
                    rec = ws.reconcile_workspace_run(root, ns)
                    self.assertEqual((rec["action"], rec["checks_dispatched"]), ("held", 0))
                    with self.assertRaises(QAError) as err:
                        ws.run_workspace_attempt(root, ns)
                    self.assertEqual(err.exception.code, "attempt_held")
                self.assertEqual(calls.call_count, before)
                attempt = ws.inspect_workspace_run(root, ns)["attempts"][0]
                self.assertEqual(attempt["execution_count"], 1)
                self.assertIsNone(attempt["gate_exit_code"])
                self.assertFalse(Path(attempt["export_path"]).exists())

    def _stage_interrupted_v2_export(self, root, *, do_gate=True):
        fix = _make_fixture_oracle_and_plan(root / "input")
        ns = ws.init_workspace_run(
            root, repository_id="sample", native_run_id="lost",
            oracle_path=str(fix["oracle_path"]), oracle_sha256=fix["oracle_sha256"],
            plan_path=str(fix["plan_path"]), plan_sha256=fix["plan_sha256"],
        )["run_namespace"]
        with self.assertRaises(QAError) as err:
            ws.run_workspace_attempt(root, ns, do_gate=do_gate, fault_inject="after_export_lost_ack")
        self.assertEqual(err.exception.code, "simulated_interrupt")
        return ns, ws.run_directory(root, ns)

    def _replace_fixture_pin(self, rdir, kind, raw):
        digest = sha256_bytes(raw)
        locator = f"artifacts/sha256/{digest}"
        (rdir / locator).write_bytes(raw)
        with closing(sqlite3.connect(rdir / ws.INDEX_DB_REL)) as conn, conn:
            changed = conn.execute("UPDATE pins SET sha256=?, locator=? WHERE kind=?", (digest, locator, kind))
            self.assertEqual(changed.rowcount, 1)

    def test_recovery_binds_verified_report_bytes_to_the_independent_pin(self):
        for matching in (False, True):
            with self.subTest(matching=matching), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp).resolve()
                ns, rdir = self._stage_interrupted_v2_export(root)
                attempt = ws.inspect_workspace_run(root, ns)["attempts"][0]
                report_path = Path(attempt["report_path"])
                export_path = Path(attempt["export_path"])
                # Both forms parse to the same object. The export names the exact
                # published bytes, while the separate report pin may still disagree.
                raw = report_path.read_bytes() + b"\n"
                report_path.write_bytes(raw)
                exported = json.loads(export_path.read_bytes())
                exported["report_ref"].update(sha256=sha256_bytes(raw), bytes=len(raw))
                export_path.write_bytes(canon(exported))
                self._replace_fixture_pin(rdir, "export_sha256", export_path.read_bytes())
                if matching:
                    self._replace_fixture_pin(rdir, "report_sha256", raw)
                with mock.patch.object(evidence, "run_v2_plan", side_effect=AssertionError("redispatched")):
                    result = ws.reconcile_workspace_run(root, ns)
                self.assertEqual(result["checks_dispatched"], 0)
                stored = ws.inspect_workspace_run(root, ns)["attempts"][0]
                if matching:
                    self.assertEqual(result["action"], "recovered_export_ack")
                    self.assertEqual(stored["report_sha256"], sha256_bytes(raw))
                else:
                    self.assertEqual(result["action"], "held")
                    self.assertIsNone(stored["report_sha256"])

    def test_gate_schema_must_match_the_plan_on_recovery_and_replay(self):
        for schema, replay in ((None, False), ("sensei.qa.gate/1.0", False), ("unknown", True)):
            with self.subTest(schema=schema, replay=replay), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp).resolve()
                ns, rdir = self._stage_interrupted_v2_export(root)
                if replay:
                    self.assertEqual(ws.reconcile_workspace_run(root, ns)["action"], "recovered_export_ack")
                with closing(sqlite3.connect(rdir / ws.INDEX_DB_REL)) as conn:
                    locator, = conn.execute("SELECT locator FROM pins WHERE kind='gate_sha256'").fetchone()
                gate = json.loads((rdir / locator).read_bytes())
                if schema is None:
                    del gate["schema"]
                else:
                    gate["schema"] = schema
                self._replace_fixture_pin(rdir, "gate_sha256", canon(gate))
                with mock.patch.object(evidence, "run_v2_plan", side_effect=AssertionError("redispatched")):
                    result = ws.reconcile_workspace_run(root, ns)
                    self.assertEqual((result["action"], result["checks_dispatched"]), ("held", 0))
                    with self.assertRaises(QAError) as err:
                        ws.run_workspace_attempt(root, ns)
                    self.assertEqual(err.exception.code, "attempt_held")

    def test_lost_ack_missing_gate_or_replaced_files_hold_but_explicit_skip_survives(self):
        for case in ("missing_gate", "missing_pin", "missing_report_pin", "partial", "legacy_partial",
                     "report", "export", "skip", "after_ack", "legacy_gate", "ambiguous_ack"):
            with self.subTest(case=case), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp).resolve()
                ns, rdir = self._stage_interrupted_v2_export(root, do_gate=case != "skip")
                view = ws.inspect_workspace_run(root, ns)
                if case in ("after_ack", "legacy_gate", "ambiguous_ack"):
                    self.assertEqual(ws.reconcile_workspace_run(root, ns)["action"], "recovered_export_ack")
                if case in ("legacy_gate", "ambiguous_ack", "legacy_partial"):
                    conn = sqlite3.connect(rdir / ws.INDEX_DB_REL)
                    try:
                        conn.execute("DELETE FROM pins WHERE kind='gate_sha256'")
                        if case != "legacy_gate":
                            conn.execute("DELETE FROM pins WHERE kind IN ('export_sha256','report_sha256')")
                        if case == "legacy_partial":
                            Path(view["attempts"][0]["export_path"]).unlink()
                        elif case == "ambiguous_ack":
                            conn.execute("UPDATE attempts SET gate_exit_code=NULL, gate_verdict=NULL")
                        conn.commit()
                    finally:
                        conn.close()
                elif case in ("missing_gate", "missing_pin", "missing_report_pin", "after_ack"):
                    conn = sqlite3.connect(rdir / ws.INDEX_DB_REL)
                    try:
                        if case in ("missing_gate", "after_ack"):
                            locator, = conn.execute("SELECT locator FROM pins WHERE kind='gate_sha256'").fetchone()
                            (rdir / locator).unlink()
                        elif case == "missing_report_pin":
                            conn.execute("DELETE FROM pins WHERE kind='report_sha256'")
                            conn.commit()
                        else:
                            conn.execute("DELETE FROM pins WHERE kind IN ('gate_sha256','gate_skipped')")
                            conn.commit()
                            self.assertEqual(conn.execute(
                                "SELECT COUNT(*) FROM pins WHERE kind IN ('gate_sha256','gate_skipped')"
                            ).fetchone()[0], 0)
                    finally:
                        conn.close()
                elif case == "partial":
                    Path(view["attempts"][0]["export_path"]).unlink()
                elif case in ("report", "export"):
                    path = Path(view["attempts"][0][case + "_path"])
                    path.write_bytes(path.read_bytes() + b" ")  # Semantically identical, different bytes.
                with mock.patch.object(evidence, "run_v2_plan", side_effect=AssertionError("redispatched")):
                    rec = ws.reconcile_workspace_run(root, ns)
                    self.assertEqual(rec["checks_dispatched"], 0)
                    if case == "legacy_gate":
                        self.assertEqual(rec["action"], "verified_replayable")
                        for _ in range(2):
                            self.assertEqual(ws.reconcile_workspace_run(root, ns)["action"], "verified_replayable")
                            self.assertEqual(ws.run_workspace_attempt(root, ns)["gate_exit_code"], 2)
                    elif case == "skip":
                        self.assertEqual(rec["action"], "recovered_export_ack")
                        self.assertIsNone(ws.run_workspace_attempt(root, ns)["gate_exit_code"])
                    else:
                        self.assertEqual(rec["action"], "held")
                        with self.assertRaises(QAError) as err:
                            ws.run_workspace_attempt(root, ns)
                        self.assertEqual(err.exception.code, "attempt_held")

    def test_workspace_rejects_replaced_inputs_before_dispatch(self):
        with self.assertRaises(QAError):
            ws._extract_expected_artifact_sha({"subject": {"artifact": {"expected_sha256": "bad"}}})
        with self.assertRaises(QAError) as err:
            ws._extract_expected_artifact_sha({"subject": {"artifact": {"expected_sha256": "a" * 64},
                                                           "artifact_sha256": "b" * 64}})
        self.assertEqual(err.exception.code, "artifact_pin_mismatch")
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            fix = _make_fixture_oracle_and_plan(
                root / "input", subject_extra={"artifact": {"expected_sha256": "a" * 64}},
            )
            build = root / "build.json"
            build.write_bytes(canon({"id": "approved"}))
            ns = ws.init_workspace_run(
                root, repository_id="sample", native_run_id="pins", build_receipt_path=str(build),
                oracle_path=str(fix["oracle_path"]), oracle_sha256=fix["oracle_sha256"],
                plan_path=str(fix["plan_path"]), plan_sha256=fix["plan_sha256"],
            )["run_namespace"]
            with mock.patch.object(evidence, "run_v2_plan", side_effect=AssertionError("dispatched")):
                for kwargs, reason in (
                    ({"expected_artifact_sha256": "b" * 64}, "artifact_pin_mismatch"),
                    ({"build_receipt": {"id": "replacement"}}, "build_receipt_mismatch"),
                ):
                    with self.assertRaises(QAError) as err:
                        ws.run_workspace_attempt(root, ns, **kwargs)
                    self.assertEqual(err.exception.code, reason)
                build.write_bytes(canon({"id": "replacement"}))
                with self.assertRaises(QAError) as err:
                    ws.run_workspace_attempt(root, ns)
                self.assertEqual(err.exception.code, "build_receipt_mismatch")
                build.unlink()
                with self.assertRaises(QAError) as err:
                    ws.run_workspace_attempt(root, ns)
                self.assertEqual(err.exception.code, "missing_native_state")
                build.write_bytes(canon({"id": "approved"}))
                fix["oracle_path"].write_bytes(fix["oracle_bytes"] + b" ")
                with self.assertRaises(QAError) as err:
                    ws.run_workspace_attempt(root, ns)
                self.assertEqual(err.exception.code, "oracle_digest_mismatch")
                fix["oracle_path"].unlink()
                with self.assertRaises(QAError) as err:
                    ws.run_workspace_attempt(root, ns)
                self.assertEqual(err.exception.code, "missing_native_state")
                self.assertEqual(ws.inspect_workspace_run(root, ns)["attempts"][0]["execution_count"], 0)

    def test_adopt_non_destructive_and_rollback_preserves_original(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp).resolve()
            fix = _make_fixture_oracle_and_plan(base / "fix")
            bundle = base / "legacy-bundle"
            evidence.run_v2_plan(str(fix["plan_path"]), fix["plan_sha256"], str(bundle))
            exp_p = base / "legacy_export.json"
            rep_p = base / "legacy_report.json"
            evidence.export_v2(str(bundle), str(exp_p), report_out=str(rep_p))
            orig_receipt_sha = _sha256_file(bundle / "receipt.json")

            root = base / "ws-adopt"
            # Interrupted migration holds writer access
            with self.assertRaises(QAError) as ctx:
                ws.adopt_native_bundle(
                    root, bundle_dir=bundle, repository_id="repo/leg", native_run_id="r-mig-fail",
                    interrupt_during_migration=True,
                )
            self.assertEqual(ctx.exception.code, "interrupted_migration")
            mig_ns = ws.derive_run_namespace("r-mig-fail", "repo/leg")
            with self.assertRaises(QAError) as ctx:
                ws.reconcile_workspace_run(root, mig_ns)
            self.assertEqual(ctx.exception.code, "interrupted_migration")

            # Clean adoption with pretty-printed candidate + replay confirms canonical candidate_sha256
            plan_doc = json.loads((bundle / "plan.json").read_text(encoding="utf-8"))
            cand_obj = plan_doc.get("candidate") if isinstance(plan_doc.get("candidate"), dict) else {"artifact": "adopted-demo", "version": 1}
            pretty_cand = base / "adopted_pretty_candidate.json"
            pretty_cand.write_text(json.dumps(cand_obj, indent=2, sort_keys=False) + "\n", encoding="utf-8")
            ad = ws.adopt_native_bundle(
                root, bundle_dir=bundle, repository_id="repo/leg", native_run_id="r-adopted",
                export_path=str(exp_p), report_path=str(rep_p),
                oracle_path=str(fix["oracle_path"]), oracle_sha256=fix["oracle_sha256"],
                candidate_path=str(pretty_cand),
            )
            self.assertFalse(ad["original_bundle_modified"])
            self.assertEqual(_sha256_file(bundle / "receipt.json"), orig_receipt_sha)
            # Delete pretty-printed file so replay must rely on canonical candidate_sha256.
            pretty_cand.unlink()
            replayed = ws.run_workspace_attempt(
                root, ad["run_namespace"], candidate_obj=dict(cand_obj), allow_unverified_lineage=True
            )
            self.assertTrue(replayed["replayed"])
            self.assertEqual(replayed["checks_dispatched"], 0)

            rb = ws.rollback_workspace_run(root, ad["run_namespace"])
            self.assertTrue(rb["original_store_intact"])
            self.assertTrue(rb["rollback_removes_only_projection"])
            self.assertEqual(_sha256_file(bundle / "receipt.json"), orig_receipt_sha)

    def test_negative_controls_writer_fence_copy_corruption_and_cold_host_verify(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp).resolve()
            fix = _make_fixture_oracle_and_plan(base / "fix")
            root = base / "ws-neg"
            init = ws.init_workspace_run(
                root, repository_id="repo/neg", native_run_id="r-neg",
                oracle_path=str(fix["oracle_path"]), oracle_sha256=fix["oracle_sha256"],
                plan_path=str(fix["plan_path"]), plan_sha256=fix["plan_sha256"],
                subject_path=str(fix["subject_path"]),
            )
            ns = init["run_namespace"]
            rdir = ws.run_directory(root, ns)

            # Changed oracle / subject / plan refused without new authorized attempt
            with self.assertRaises(QAError) as ctx:
                ws.run_workspace_attempt(root, ns, oracle_sha256="f" * 64)
            self.assertEqual(ctx.exception.code, "oracle_mismatch")
            with self.assertRaises(QAError) as ctx:
                ws.run_workspace_attempt(root, ns, subject_obj={"kind": "different"})
            self.assertEqual(ctx.exception.code, "subject_mismatch")
            with self.assertRaises(QAError) as ctx:
                ws.run_workspace_attempt(root, ns, plan_sha256="e" * 64)
            self.assertEqual(ctx.exception.code, "plan_sha256_mismatch")

            # Concurrent writer lock refused
            lock_fd = os.open(str(rdir / ws.WRITER_LOCK_REL), os.O_CREAT | os.O_RDWR, 0o600)
            try:
                fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                with self.assertRaises(QAError) as ctx:
                    ws.run_workspace_attempt(root, ns)
                self.assertEqual(ctx.exception.code, "concurrent_writer_conflict")
            finally:
                fcntl.flock(lock_fd, fcntl.LOCK_UN)
                os.close(lock_fd)

            # Run cleanly, then test quiescent backup + read_only_replica writer refusal + cold host verify
            res = ws.run_workspace_attempt(root, ns, allow_unverified_lineage=True)
            backup_root = base / "cold-backup"
            bak = ws.backup_workspace_run(root, ns, backup_root)
            self.assertEqual(bak["sidecars"], [])
            self.assertEqual(bak["authority_mode"], "read_only_replica")
            self.assertEqual(bak["writer_eligibility"], "inspect_only")
            self.assertFalse(bak["writer_resume_eligible"])
            with self.assertRaises(QAError) as ctx:
                ws.run_workspace_attempt(backup_root, ns)
            self.assertEqual(ctx.exception.code, "readonly_copy_cannot_write")

            # Copied SQLite DB with different inode into a fresh root refuses writer resume
            copy_root = base / "copied-inode"
            shutil.copytree(root, copy_root)
            with self.assertRaises(QAError) as ctx:
                ws.run_workspace_attempt(copy_root, ns)
            self.assertEqual(ctx.exception.code, "readonly_copy_cannot_write")

            # Transfer ONLY export + report + bundle to cold second host dir; delete original workspace!
            cold_dir = base / "cold-host"
            cold_dir.mkdir()
            shutil.copy2(res["export_path"], cold_dir / "export.json")
            shutil.copy2(res["report_path"], cold_dir / "report.json")
            shutil.copytree(res["bundle_path"], cold_dir / "bundle")
            shutil.rmtree(root)

            ver = ws.verify_workspace_export(
                export_path=str(cold_dir / "export.json"),
                report_path=str(cold_dir / "report.json"),
                bundle_dir=str(cold_dir / "bundle"),
                expected_export_sha256=res["export_sha256"],
                expected_plan_sha256=fix["plan_sha256"],
                expected_oracle_sha256=fix["oracle_sha256"],
                expected_subject_digest=fix["subject_digest"],
            )
            self.assertTrue(ver["read_only_verified"])
            self.assertEqual(ver["checks_dispatched"], 0)
            self.assertFalse(ver["writer_resume_proven"])
            self.assertEqual(ver["verdict"], "passed")

            # Corrupt export refused
            (cold_dir / "export.json").write_bytes(b"{}")
            with self.assertRaises(QAError) as ctx:
                ws.verify_workspace_export(
                    export_path=str(cold_dir / "export.json"),
                    report_path=str(cold_dir / "report.json"),
                    bundle_dir=str(cold_dir / "bundle"),
                    expected_export_sha256=res["export_sha256"],
                )
            self.assertEqual(ctx.exception.code, "export_sha256_mismatch")

            # Missing native bundle with intact index MUST hold (never silently pass!)
            r_miss = base / "ws-miss"
            f_miss = _make_fixture_oracle_and_plan(base / "f-miss")
            i_miss = ws.init_workspace_run(
                r_miss, repository_id="repo/miss", native_run_id="r-miss",
                oracle_path=str(f_miss["oracle_path"]), oracle_sha256=f_miss["oracle_sha256"],
                plan_path=str(f_miss["plan_path"]), plan_sha256=f_miss["plan_sha256"],
            )
            res_miss = ws.run_workspace_attempt(r_miss, i_miss["run_namespace"], allow_unverified_lineage=True)
            shutil.rmtree(res_miss["bundle_path"])
            with self.assertRaises(QAError) as ctx:
                ws.run_workspace_attempt(r_miss, i_miss["run_namespace"])
            self.assertEqual(ctx.exception.code, "missing_native_state")
            insp_miss = ws.inspect_workspace_run(r_miss, i_miss["run_namespace"])
            self.assertEqual(insp_miss["attempts"][0]["next_safe_action"], "hold")

    def test_fail_vs_incomplete_hold_and_pre_merge_for_landed_refusal(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp).resolve()
            # Mandatory timeout -> incomplete / hold (gate exit 2)
            ft = _make_fixture_oracle_and_plan(base / "ft", fixture_mode="timeout", run_key="rk-timeout")
            rt = base / "ws-timeout"
            it = ws.init_workspace_run(
                rt, repository_id="repo/t", native_run_id="r-t",
                oracle_path=str(ft["oracle_path"]), oracle_sha256=ft["oracle_sha256"],
                plan_path=str(ft["plan_path"]), plan_sha256=ft["plan_sha256"],
            )
            res_t = ws.run_workspace_attempt(rt, it["run_namespace"], allow_unverified_lineage=True)
            self.assertEqual(res_t["gate_verdict"], "incomplete")
            self.assertEqual(res_t["gate_exit_code"], 2)

            # Behavioral mismatch -> verdict failed (hold precedence when fixture has no observed artifact digest)
            ff = _make_fixture_oracle_and_plan(base / "ff", fixture_mode="expected_mismatch", run_key="rk-fail")
            rf = base / "ws-fail"
            ifail = ws.init_workspace_run(
                rf, repository_id="repo/f", native_run_id="r-f",
                oracle_path=str(ff["oracle_path"]), oracle_sha256=ff["oracle_sha256"],
                plan_path=str(ff["plan_path"]), plan_sha256=ff["plan_sha256"],
            )
            res_f = ws.run_workspace_attempt(rf, ifail["run_namespace"], allow_unverified_lineage=True)
            self.assertEqual(res_f["gate_verdict"], "failed")
            self.assertIn("required_check_failed", res_f["gate_decision"]["reasons"])
            self.assertEqual(res_f["gate_exit_code"], 2)

            # pre_merge proof reused for landed obligation -> refused by native oracle.bind_plan
            fl = _make_fixture_oracle_and_plan(base / "fl", stage="landed", run_key="rk-landed")
            with self.assertRaises(QAError) as ctx:
                oracle.bind_plan(
                    fl["oracle_bytes"], fl["oracle_sha256"], "OBL-landed",
                    "story", "landed", "rk-bad-landed",
                    {"kind": "package", "source_qualified": False, "copied_from_stage": "pre_merge"},
                    "fixture-double/1",
                )
            self.assertEqual(ctx.exception.code, "copied_candidate_proof_refused")

    @unittest.skipUnless((LEDGER_CLI_DIR / "builder.py").is_file(), "ledger-cli-v2 fixture unavailable")
    def test_real_installed_package_pass_fail_and_cli_smoke(self):
        builder = _load_ledger_builder()
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp).resolve()
            good_whl, good_lock = builder.build_ledger_wheel(base / "good_dist", variant="good")
            bad_whl, bad_lock = builder.build_ledger_wheel(base / "bad_dist", variant="faulty_zero_exit")

            def run_whl(label: str, whl: Path, lock: Path, stage: str):
                wsha = sha256_bytes(whl.read_bytes())
                rt = {
                    "wheel_path": str(whl),
                    "lock_path": str(lock),
                    "dist_name": "ledger-cli",
                    "version": "1.0.0",
                    "module_name": "ledger_cli",
                    "entry_point": "ledger-cli",
                    "expected_wheel_sha256": wsha,
                    "expected_wheel_size": whl.stat().st_size,
                }
                fix = _make_fixture_oracle_and_plan(
                    base / f"fix-{label}",
                    profile_id="installed-package/1",
                    allowed_effects=["offline_venv_install", "local_process_exec"],
                    stage=stage,
                    run_key=f"rk-{label}",
                    expected_obs={"id": "$last_id", "text": "entry survived"},
                    runtime_profile=rt,
                    subject_extra={
                        "artifact": {
                            "kind": "wheel",
                            "platform": "any",
                            "algorithm": "sha256",
                            "digest_scope": "wheel",
                            "expected_sha256": wsha,
                        }
                    },
                )
                wroot = base / f"ws-{label}"
                init = ws.init_workspace_run(
                    wroot,
                    repository_id="github:org/ledger-cli-v2",
                    native_run_id=f"run-{label}",
                    oracle_path=str(fix["oracle_path"]),
                    oracle_sha256=fix["oracle_sha256"],
                    plan_path=str(fix["plan_path"]),
                    plan_sha256=fix["plan_sha256"],
                )
                res = ws.run_workspace_attempt(wroot, init["run_namespace"], allow_unverified_lineage=True)
                rep = ws.run_workspace_attempt(wroot, init["run_namespace"], allow_unverified_lineage=True)
                self.assertEqual(rep["checks_dispatched"], 0)
                return res, wroot, init["run_namespace"]

            r_bad, _, _ = run_whl("bad", bad_whl, bad_lock, "pre_merge")
            self.assertEqual(r_bad["gate_verdict"], "failed")
            self.assertEqual(r_bad["gate_exit_code"], 1)

            r_good, w_good, ns_good = run_whl("good-pre", good_whl, good_lock, "pre_merge")
            self.assertEqual(r_good["gate_verdict"], "passed")
            self.assertEqual(r_good["gate_exit_code"], 0)

            r_land, _, _ = run_whl("good-landed", good_whl, good_lock, "landed")
            self.assertEqual(r_land["gate_verdict"], "passed")
            self.assertEqual(r_land["gate_exit_code"], 0)

            # CLI smoke check when wheel console script is installed
            cli = _find_installed_cli()
            if cli is not None:
                cap = subprocess.run([cli, "workspace-capabilities"], capture_output=True, text=True, check=True)
                self.assertEqual(json.loads(cap.stdout)["schema"], ws.SCHEMA_CAPABILITIES)
                insp = subprocess.run(
                    [cli, "workspace-inspect", "--sensei-dir", str(w_good), "--run-namespace", ns_good],
                    capture_output=True,
                    text=True,
                    check=True,
                )
                self.assertEqual(json.loads(insp.stdout)["checks_dispatched"], 0)

    def test_reconcile_delegates_installed_package_cleanup_journal_and_holds(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp).resolve()
            fix = _make_fixture_oracle_and_plan(base / "fix-cleanup", run_key="rk-cleanup")
            root = base / "ws-cleanup"
            init = ws.init_workspace_run(
                root,
                repository_id="repo/cleanup",
                native_run_id="r-cleanup",
                oracle_path=str(fix["oracle_path"]),
                oracle_sha256=fix["oracle_sha256"],
                plan_path=str(fix["plan_path"]),
                plan_sha256=fix["plan_sha256"],
            )
            ns = init["run_namespace"]
            with self.assertRaises(QAError) as ctx:
                ws.run_workspace_attempt(root, ns, fault_inject="during_check")
            self.assertEqual(ctx.exception.code, "simulated_interrupt")

            private_root = base / "qasensei-pkg-ws-test"
            venv_dir = private_root / "venv"
            venv_dir.mkdir(parents=True)
            journal_file = base / "installed-package-journal.json"
            journal_file.write_bytes(
                canon({
                    "schema": "sensei.qa.installed-package-journal/1.0",
                    "run_owner_token": "tok-ws-cleanup-001",
                    "private_root": str(private_root),
                    "venv_dir": str(venv_dir),
                    "owned_processes": [],
                    "status": "active",
                    "unresolved_reason": None,
                })
            )

            rec = ws.reconcile_workspace_run(root, ns, journal_path=str(journal_file))
            self.assertEqual(rec["action"], "held")
            self.assertEqual(rec["execution_state"], "unknown")
            self.assertEqual(rec["next_safe_action"], "hold")
            self.assertEqual(rec["checks_dispatched"], 0)
            self.assertIsInstance(rec["cleanup_result"], dict)
            self.assertEqual(rec["cleanup_result"]["status"], "reconciled")
            self.assertTrue(rec["cleanup_result"]["prefix_removed"])
            self.assertFalse(private_root.exists())

            with self.assertRaises(QAError) as ctx:
                ws.run_workspace_attempt(root, ns)
            self.assertEqual(ctx.exception.code, "attempt_held")

    @unittest.skipUnless(importlib.util.find_spec("qasensei") is not None, "qasensei v1 module unavailable")
    def test_pretty_candidate_canonical_match_and_caller_error_does_not_hold(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp).resolve()
            v1 = _make_v1_repo_and_plan(base)
            pretty_cand = base / "pretty_candidate.json"
            pretty_cand.write_text(json.dumps(v1["candidate"], indent=2, sort_keys=False) + "\n", encoding="utf-8")
            root = base / "ws-cand"
            init = ws.init_workspace_run(
                root,
                repository_id="github:org/v1-pretty",
                native_run_id="run-pretty-1",
                plan_path=str(v1["plan_path"]),
                plan_sha256=v1["plan_sha256"],
                candidate_path=str(pretty_cand),
            )
            ns = init["run_namespace"]
            # Delete original pretty-printed file so replay/run must rely on canonical candidate_sha256.
            pretty_cand.unlink()
            res = ws.run_workspace_attempt(
                root, ns, candidate_obj=dict(v1["candidate"]), task_id="qa", suite="total"
            )
            self.assertEqual(res["gate_verdict"], "passed")
            self.assertEqual(res["checks_dispatched"], 1)

            # Caller-input error on replay (missing candidate) MUST NOT poison acknowledged run to hold.
            with self.assertRaises(QAError) as ctx:
                ws.run_workspace_attempt(root, ns, task_id="qa", suite="total")
            self.assertEqual(ctx.exception.code, "candidate_required")
            insp = ws.inspect_workspace_run(root, ns)
            self.assertEqual(insp["attempts"][0]["acknowledgment_state"], "acknowledged")
            self.assertEqual(insp["attempts"][0]["next_safe_action"], "replay")

            # Valid replay still succeeds with 0 check dispatches.
            rep = ws.run_workspace_attempt(
                root, ns, candidate_obj=dict(v1["candidate"]), task_id="qa", suite="total"
            )
            self.assertEqual(rep["checks_dispatched"], 0)
            self.assertEqual(rep["export_sha256"], res["export_sha256"])

            # Missing export_sha256 on acknowledged attempt must hold explicitly on both reconcile and replay.
            db_path = ws.run_directory(root, ns) / ws.INDEX_DB_REL
            conn = sqlite3.connect(str(db_path))
            try:
                conn.execute("UPDATE attempts SET export_sha256=NULL WHERE attempt_id=?", (res["attempt_id"],))
                conn.commit()
            finally:
                conn.close()
            rec_missing = ws.reconcile_workspace_run(root, ns)
            self.assertEqual(rec_missing["action"], "held")
            self.assertEqual(rec_missing["next_safe_action"], "hold")
            # Restore acknowledged state and verify run_workspace_attempt replay also holds explicitly.
            conn = sqlite3.connect(str(db_path))
            try:
                conn.execute("UPDATE attempts SET acknowledgment_state='acknowledged', next_safe_action='replay' WHERE attempt_id=?", (res["attempt_id"],))
                conn.commit()
            finally:
                conn.close()
            with self.assertRaises(QAError) as ctx:
                ws.run_workspace_attempt(
                    root, ns, candidate_obj=dict(v1["candidate"]), task_id="qa", suite="total"
                )
            self.assertEqual(ctx.exception.code, "missing_native_state")
            insp_held = ws.inspect_workspace_run(root, ns)
            self.assertEqual(insp_held["attempts"][0]["next_safe_action"], "hold")

    def test_gate_verdict_tamper_and_conflicting_gate_event_hold(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp).resolve()
            # (a) Mutated gate_verdict on a gate_skipped acknowledged attempt -> integrity_failure.
            skip_root = base / "ws-skip"
            fx_s = _make_fixture_oracle_and_plan(base / "fx-skip", run_key="rk-skip-verdict")
            init_s = ws.init_workspace_run(
                skip_root,
                repository_id="github:org/repo-skip-verdict",
                native_run_id="run-skip-verdict-1",
                oracle_path=str(fx_s["oracle_path"]),
                oracle_sha256=fx_s["oracle_sha256"],
                plan_path=str(fx_s["plan_path"]),
                plan_sha256=fx_s["plan_sha256"],
            )
            ns_s = init_s["run_namespace"]
            res_s = ws.run_workspace_attempt(skip_root, ns_s, do_gate=False)
            self.assertIsNone(res_s["gate_verdict"])
            db_s = ws.run_directory(skip_root, ns_s) / ws.INDEX_DB_REL
            conn = sqlite3.connect(str(db_s))
            try:
                conn.execute("UPDATE attempts SET gate_verdict='passed' WHERE attempt_id=?", (res_s["attempt_id"],))
                conn.commit()
            finally:
                conn.close()
            with self.assertRaises(QAError) as ctx_s:
                ws.run_workspace_attempt(skip_root, ns_s, do_gate=False)
            self.assertEqual(ctx_s.exception.code, "integrity_failure")

            # (b) Conflicting qa.gate.evaluated.v1 event ref when gate_sha256 pin exists -> integrity_failure.
            ev_root = base / "ws-ev"
            fx_e = _make_fixture_oracle_and_plan(base / "fx-ev", run_key="rk-ev-conflict")
            init_e = ws.init_workspace_run(
                ev_root,
                repository_id="github:org/repo-ev-conflict",
                native_run_id="run-ev-conflict-1",
                oracle_path=str(fx_e["oracle_path"]),
                oracle_sha256=fx_e["oracle_sha256"],
                plan_path=str(fx_e["plan_path"]),
                plan_sha256=fx_e["plan_sha256"],
            )
            ns_e = init_e["run_namespace"]
            ws.run_workspace_attempt(ev_root, ns_e, allow_unverified_lineage=True)
            db_e = ws.run_directory(ev_root, ns_e) / ws.INDEX_DB_REL
            conn = sqlite3.connect(str(db_e))
            try:
                row = conn.execute("SELECT native_sequence, event_json FROM events WHERE event_kind='qa.gate.evaluated.v1'").fetchone()
                ev = json.loads(row[1])
                ev["artifact_refs"] = ["0" * 64]
                conn.execute("UPDATE events SET event_json=? WHERE native_sequence=?", (json.dumps(ev, sort_keys=True), row[0]))
                conn.commit()
            finally:
                conn.close()
            with self.assertRaises(QAError) as ctx_e:
                ws.run_workspace_attempt(ev_root, ns_e, allow_unverified_lineage=True)
            self.assertEqual(ctx_e.exception.code, "integrity_failure")

            # (c) Tampered report_path bytes during _recover_transfer -> integrity_failure hold.
            rp_root = base / "ws-rp"
            fx_r = _make_fixture_oracle_and_plan(base / "fx-rp", run_key="rk-rp-tamper")
            init_r = ws.init_workspace_run(
                rp_root,
                repository_id="github:org/repo-rp-tamper",
                native_run_id="run-rp-tamper-1",
                oracle_path=str(fx_r["oracle_path"]),
                oracle_sha256=fx_r["oracle_sha256"],
                plan_path=str(fx_r["plan_path"]),
                plan_sha256=fx_r["plan_sha256"],
            )
            ns_r = init_r["run_namespace"]
            with self.assertRaises(QAError) as ctx_i:
                ws.run_workspace_attempt(rp_root, ns_r, allow_unverified_lineage=True, fault_inject="after_export_lost_ack")
            self.assertEqual(ctx_i.exception.code, "simulated_interrupt")
            insp_r = ws.inspect_workspace_run(rp_root, ns_r)
            rep_file = Path(insp_r["attempts"][0]["report_path"])
            rep_file.write_bytes(rep_file.read_bytes() + b"\n")
            rec_r = ws.reconcile_workspace_run(rp_root, ns_r)
            self.assertEqual(rec_r["action"], "held")
            self.assertEqual(rec_r["next_safe_action"], "hold")


if __name__ == "__main__":
    unittest.main()
