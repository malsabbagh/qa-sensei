"""EN-Q1 (#137), EN-Q2 (#136), and EN-Q5 (#138): Core modes, preview, prioritization, recovery & S0..R0."""
from __future__ import annotations

import importlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory
import types
import unittest
from unittest.mock import patch

from qasensei_v2 import evidence
from qasensei_v2.architecture import intake as arch_intake, retry, retry_checkpoint, retry_impact
from qasensei_v2.common import canon, normalized_sha, sha256_bytes
from qasensei_v2.core_activation import (
    ACTIVATION_PROFILE_SCHEMA,
    CORE_CAPABILITY_DIGEST,
    CoreInvocation,
    R6_APPROVAL_STATUS,
    extract_core_flags,
    format_qa_explanation_human,
    resolve_managed_retry_knowledge,
    resolve_qa_activation,
    run_qa_retry_impact_with_core,
)
from qasensei_v2.core_snapshot import SnapshotAdmission
from qasensei_v2.runtime_observer import RuntimeObservationSession, observer_subprocess_env
from test_sensei_core_2 import candidate, knowledge

REPO_ROOT = Path(__file__).resolve().parents[1]
R6_DIR = REPO_ROOT / "fixtures" / "architecture" / "retry-amplification"
R6_MAPPING_SHA256 = "3d764b7845372e896bd261ea1a1dce665220332d0bd09fd42b14ee6ef7f3eac3"
R6_APPROVAL_SHA256 = "98b7a17cd74d528e0966b1302d9cb4e1275c2df98bfbbaf7ffa836662154d221"


def _core_available() -> bool:
    try:
        mod = importlib.import_module("sensei_core.activation")
        return hasattr(mod, "explain_activation")
    except ImportError:
        return False


def _core_pythonpath_entries() -> list[str]:
    entries = [str(REPO_ROOT)]
    try:
        core_mod = importlib.import_module("sensei_core")
        core_file = getattr(core_mod, "__file__", None)
        if core_file:
            entries.insert(0, str(Path(core_file).resolve().parents[1]))
    except ImportError:
        pass
    return entries


def _run_qa_subprocess(
    args: list[str],
    *,
    block_core: bool = False,
    fake_wrong_build: bool = False,
    fake_compatible_core: bool = False,
    extra_env: dict[str, str] | None = None,
) -> subprocess.CompletedProcess[str]:
    env = {k: v for k, v in os.environ.items() if not k.startswith("SENSEI_") or k.startswith("SENSEI_QA_")}
    if extra_env:
        env.update(extra_env)
    py_entries = _core_pythonpath_entries() if not block_core else [str(REPO_ROOT)]
    env["PYTHONPATH"] = os.pathsep.join(py_entries)

    prelude = ["import sys"]
    if block_core:
        prelude.append(
            "class _BlockCore:\n"
            "    def find_spec(self, name, path=None, target=None):\n"
            "        if name == 'sensei_core' or name.startswith('sensei_core.'):\n"
            "            raise ImportError('sensei_core absent')\n"
            "        return None\n"
            "sys.meta_path.insert(0, _BlockCore())"
        )
    elif fake_wrong_build:
        prelude.append(
            "import types\n"
            "m = types.ModuleType('sensei_core')\n"
            "m.__version__ = '0.1.0'\n"
            "sys.modules['sensei_core'] = m"
        )
    elif fake_compatible_core and not _core_available():
        # Minimal compatible Core activation shim when running in standalone CI without Core installed.
        prelude.append(
            "import types\n"
            "from dataclasses import dataclass\n"
            "core = types.ModuleType('sensei_core')\n"
            "core.__version__ = '0.1.0'\n"
            "act = types.ModuleType('sensei_core.activation')\n"
            "@dataclass\n"
            "class ActivationRequest:\n"
            "    product: str; workflow: str; route_class: str = 'offline'; requested_mode: object = None;\n"
            "    profile_path: object = None; required_capabilities: tuple = (); admitted_mode: object = None;\n"
            "    grant_state: str = 'unspecified'; source_state: str = 'unspecified';\n"
            "    destination_state: str = 'unspecified'; coverage: str = 'unknown';\n"
            "    expected_capability_digest: object = None\n"
            "def describe_core_build(): return {'version': '0.1.0', 'capability_digest': "
            + repr(CORE_CAPABILITY_DIGEST)
            + "}\n"
            "def resolve_activation(req): return explain_activation(req)\n"
            "def explain_activation(req):\n"
            "    import json\n"
            "    mode = req.requested_mode\n"
            "    if mode is None and req.profile_path is not None:\n"
            "        prof = json.loads(req.profile_path.read_bytes())\n"
            "        mode = prof.get('defaults', {}).get('mode', 'standalone')\n"
            "        p = prof.get('products', {}).get(req.product, {})\n"
            "        if 'mode' in p: mode = p['mode']\n"
            "        w = p.get('workflows', {}).get(req.workflow, {})\n"
            "        if 'mode' in w: mode = w['mode']\n"
            "    mode = mode or 'standalone'\n"
            "    status, reason, code = 'ready', f'{mode}_ready' if mode != 'standalone' else 'standalone_default', 0\n"
            "    if req.admitted_mode in ('preview', 'enabled') and mode == 'standalone':\n"
            "        status, reason, code = 'refused', 'admitted_downgrade_forbidden', 1\n"
            "    elif req.grant_state in ('stale', 'revoked', 'narrowed') and mode != 'standalone':\n"
            "        status, reason, code = 'hold', f'{req.grant_state}_grant', 1\n"
            "    elif req.source_state == 'stale' and mode != 'standalone':\n"
            "        status, reason, code = 'hold', 'stale_source', 1\n"
            "    return {'schema': 'sensei.activation-explain/1', 'product': req.product, 'workflow': req.workflow,\n"
            "            'route_class': req.route_class, 'requested_mode': mode, 'effective_mode': mode,\n"
            "            'core_version': '0.1.0', 'capability_digest': "
            + repr(CORE_CAPABILITY_DIGEST)
            + ", 'adapter_compatibility': {'status': 'compatible', 'reason_code': 'ok', 'adapter_kind': 'in_process',\n"
            "            'hooks_verified': True, 'core_version': '0.1.0', 'capability_digest': "
            + repr(CORE_CAPABILITY_DIGEST)
            + "}, 'capabilities': {c: 'supported' for c in req.required_capabilities},\n"
            "            'qualification_scope': 'offline_only', 'config_origins': {'mode': ['invocation']},\n"
            "            'effective_limits': {'allow_network': False, 'budget_units': 0, 'privacy': 'standard',\n"
            "            'read_roots_count': 0, 'allowed_routes': [], 'cache_enabled': False},\n"
            "            'allowed_effects': {'import_core': mode != 'standalone', 'network': False, 'model_dispatch': False,\n"
            "            'tool_execution': False, 'workspace_write': False, 'journal_mutation': False,\n"
            "            'cache_publication': False, 'budget_reservation': False, 'approval_or_publish': False},\n"
            "            'input_fingerprints': {}, 'coverage': req.coverage, 'cache_decision': 'none',\n"
            "            'budget_state': 'zero', 'status': status, 'reason_code': reason, 'affected_field': None,\n"
            "            'next_action': 'ok', 'remediation': 'ok', 'exit_code': code,\n"
            "            'authorization_granted': False, 'effects_occurred': False}\n"
            "def format_explanation_human(doc):\n"
            "    return '\\n'.join([f'schema: {doc[\"schema\"]}', f'product: {doc[\"product\"]}',\n"
            "        f'workflow: {doc[\"workflow\"]}', f'mode: requested={doc[\"requested_mode\"]} effective={doc[\"effective_mode\"]}',\n"
            "        f'status: {doc[\"status\"]}', f'reason_code: {doc[\"reason_code\"]}',\n"
            "        f'authorization_granted: {str(doc[\"authorization_granted\"]).lower()}',\n"
            "        f'effects_occurred: {str(doc[\"effects_occurred\"]).lower()}']) + '\\n'\n"
            "act.ActivationRequest = ActivationRequest; act.describe_core_build = describe_core_build\n"
            "act.resolve_activation = resolve_activation; act.explain_activation = explain_activation\n"
            "act.format_explanation_human = format_explanation_human\n"
            "core.activation = act; sys.modules['sensei_core'] = core; sys.modules['sensei_core.activation'] = act"
        )
    prelude.append(f"import qasensei; raise SystemExit(qasensei.main({args!r}))")
    return subprocess.run(
        [sys.executable, "-B", "-c", "\n".join(prelude)],
        capture_output=True,
        text=True,
        env=env,
        timeout=90,
        check=False,
    )


def _write_inputs(root: Path, subject: dict, snap_tuple=None) -> tuple[Path, str, list[str]]:
    raw = canon(subject)
    sha = sha256_bytes(raw)
    subj_path = root / "subject.json"
    subj_path.write_bytes(raw)
    opts = ["--subject", str(subj_path), "--subject-sha256", sha, "--max-checks", "5"]
    if snap_tuple is not None:
        snap_raw, grant_obj, roots_obj = snap_tuple
        sp = root / "snapshot.json"
        gp = root / "grant.json"
        rp = root / "roots.json"
        sp.write_bytes(snap_raw)
        gp.write_bytes(canon(grant_obj))
        rp.write_bytes(canon(roots_obj))
        opts.extend(["--knowledge-snapshot", str(sp), "--knowledge-grant", str(gp), "--knowledge-roots", str(rp)])
    return subj_path, sha, opts


class CoreEnablementENQ1Q2Q5Tests(unittest.TestCase):
    def test_en_q1_cli_and_library_explain_parity_precedence_and_refusals(self):
        with TemporaryDirectory() as td:
            root = Path(td).resolve()
            profile = {
                "schema": ACTIVATION_PROFILE_SCHEMA,
                "defaults": {"mode": "standalone"},
                "products": {
                    "qa-sensei": {
                        "workflows": {
                            "retry-impact": {"mode": "preview"},
                            "smoke": {"mode": "standalone"},
                        }
                    }
                },
            }
            prof_path = root / "profile.json"
            prof_path.write_bytes(canon(profile))

            # 1. Packaged --help mentions Core controls without importing sensei_core.
            help_proc = _run_qa_subprocess(["--help"], block_core=True)
            self.assertEqual(help_proc.returncode, 0)
            self.assertIn("--core-profile", help_proc.stdout)
            self.assertIn("--core-mode", help_proc.stdout)
            self.assertIn("--core-explain", help_proc.stdout)

            # 2. Explain JSON & human output parity (with Core present or compatible shim), 0 effects, no auth.
            json_proc = _run_qa_subprocess(
                ["--core-explain", "--json", "--core-profile", str(prof_path), "--core-workflow", "retry-impact"],
                fake_compatible_core=True,
            )
            human_proc = _run_qa_subprocess(
                ["--core-explain", "--core-profile", str(prof_path), "--core-workflow", "retry-impact"],
                fake_compatible_core=True,
            )
            self.assertEqual(json_proc.returncode, 0, json_proc.stdout + json_proc.stderr)
            self.assertEqual(human_proc.returncode, 0, human_proc.stdout + human_proc.stderr)
            explained = json.loads(json_proc.stdout)
            self.assertEqual(explained["schema"], "sensei.activation-explain/1")
            self.assertEqual(explained["product"], "qa-sensei")
            self.assertEqual(explained["workflow"], "retry-impact")
            self.assertEqual(explained["effective_mode"], "preview")
            self.assertFalse(explained["authorization_granted"])
            self.assertFalse(explained["effects_occurred"])
            self.assertTrue(explained["r6_approval_independent"])
            self.assertEqual(explained["r6_approval_status"], R6_APPROVAL_STATUS)
            self.assertIn("effective=preview", human_proc.stdout)
            self.assertIn("authorization_granted: false", human_proc.stdout)
            self.assertIn("effects_occurred: false", human_proc.stdout)
            self.assertIn("r6_approval_independent: true", human_proc.stdout)

            # 3. Precedence: explicit --core-mode overrides profile workflow default.
            override_proc = _run_qa_subprocess(
                [
                    "--core-explain", "--json",
                    "--core-profile", str(prof_path),
                    "--core-mode", "enabled",
                    "--core-workflow", "retry-impact",
                ],
                fake_compatible_core=True,
            )
            override_doc = json.loads(override_proc.stdout)
            self.assertEqual(override_doc["effective_mode"], "enabled")

            # Sibling workflow stays standalone even when Core is absent!
            sibling_proc = _run_qa_subprocess(
                ["--core-explain", "--json", "--core-profile", str(prof_path), "--core-workflow", "smoke"],
                block_core=True,
            )
            self.assertEqual(sibling_proc.returncode, 0, sibling_proc.stdout)
            sib_doc = json.loads(sibling_proc.stdout)
            self.assertEqual(sib_doc["effective_mode"], "standalone")
            self.assertEqual(sib_doc["reason_code"], "standalone_default")

            # 4. Conflicts and malformed inputs fail before effects.
            bad_mode = _run_qa_subprocess(["--core-mode", "turbo", "--core-explain", "--json"], block_core=True)
            self.assertEqual(bad_mode.returncode, 2)
            dup_flag = _run_qa_subprocess(
                ["--core-mode", "preview", "--core-mode", "enabled", "--core-explain", "--json"],
                block_core=True,
            )
            self.assertEqual(dup_flag.returncode, 2)
            dup_key_profile = root / "dup.json"
            dup_key_profile.write_text('{"schema":"sensei.activation/1","schema":"sensei.activation/1"}')
            dup_prof_proc = _run_qa_subprocess(
                ["--core-explain", "--json", "--core-profile", str(dup_key_profile)],
                block_core=True,
            )
            self.assertEqual(dup_prof_proc.returncode, 2)
            self.assertEqual(json.loads(dup_prof_proc.stdout)["reason_code"], "duplicate_key")

            bad_field_profile = root / "unknown-field.json"
            bad_field_profile.write_bytes(canon({"schema": ACTIVATION_PROFILE_SCHEMA, "extra_privilege": True}))
            bad_field_proc = _run_qa_subprocess(
                ["--core-explain", "--json", "--core-profile", str(bad_field_profile)],
                block_core=True,
            )
            self.assertEqual(bad_field_proc.returncode, 2)
            self.assertEqual(json.loads(bad_field_proc.stdout)["reason_code"], "unknown_field")

    def test_en_q1_non_executing_retry_impact_preview_and_zero_effects(self):
        with TemporaryDirectory() as td:
            root = Path(td).resolve()
            obs_dir = root / "obs"
            obs_dir.mkdir()
            log_path = obs_dir / "preview.jsonl"
            subject = candidate(root / "cand", (3, 1, 3), service_before=3)
            snap_tuple = knowledge(subject)
            subj_path, subj_sha, opts = _write_inputs(root, subject, snap_tuple)
            cp_dir = root / "must-not-exist-checkpoint"

            session = RuntimeObservationSession(log_path, watch_dirs=(cp_dir, root / "cand"))
            with session.observe(label="preview_cli") as box:
                proc = _run_qa_subprocess(
                    ["architecture", "retry-impact", "--core-mode", "preview", *opts, "--checkpoint-dir", str(cp_dir)],
                    fake_compatible_core=True,
                    extra_env=observer_subprocess_env(),
                )
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            preview = json.loads(proc.stdout)
            self.assertEqual(preview["schema"], "sensei.qa.client-retry-preview/1.0")
            self.assertEqual(preview["status"], "ready")
            self.assertEqual(preview["mandatory_test_ids"], ["RetryBound", "FinalError", "SuccessfulCall"])
            self.assertEqual(preview["expected_cost"]["provider_calls"], 0)
            self.assertEqual(preview["expected_cost"]["probe_launches"], 0)
            self.assertFalse(preview["effects_occurred"])
            self.assertFalse(preview["authorization_granted"])
            self.assertFalse(preview["r6_approval"]["granted_by_preview"])
            self.assertFalse(cp_dir.exists())
            obs = box["observation"]
            self.assertEqual(obs["effects"], {"dispatches": 0, "charges": 0, "tests": 0, "approvals": 0, "writes": 0})
            self.assertGreaterEqual(obs["lifecycle_counts"]["planning"], 1)

            # Typed library parity for preview (0 probe runs).
            admission = arch_intake.admit_knowledge(root / "snapshot.json", root / "grant.json", root / "roots.json")
            with patch.object(evidence, "run_v2_plan") as run_mock:
                if _core_available():
                    lib_code, lib_doc = run_qa_retry_impact_with_core(
                        subject=subject,
                        subject_sha=subj_sha,
                        max_checks=5,
                        knowledge=admission,
                        invocation=CoreInvocation(core_mode="preview", workflow="retry-impact"),
                    )
                    self.assertEqual(lib_code, 0)
                    self.assertEqual(lib_doc["frozen_oracle_sha256"], preview["frozen_oracle_sha256"])
                    self.assertEqual(lib_doc["mandatory_test_ids"], preview["mandatory_test_ids"])
                else:
                    # Without Core installed, library preview cleanly holds with core_absent.
                    lib_code, lib_doc = run_qa_retry_impact_with_core(
                        subject=subject,
                        subject_sha=subj_sha,
                        max_checks=5,
                        knowledge=admission,
                        invocation=CoreInvocation(core_mode="preview", workflow="retry-impact"),
                    )
                    self.assertEqual(lib_code, 1)
                    self.assertEqual(lib_doc["reason_code"], "core_absent")
            run_mock.assert_not_called()

            # Missing/mismatched subject SHA holds before execution with 0 tests.
            with session.observe(label="bad_subject") as bad_box:
                bad_proc = _run_qa_subprocess(
                    [
                        "architecture", "retry-impact", "--core-mode", "preview",
                        "--subject", str(subj_path), "--subject-sha256", "0" * 64,
                        "--max-checks", "5",
                    ],
                    fake_compatible_core=True,
                    extra_env=observer_subprocess_env(),
                )
            self.assertIn(bad_proc.returncode, (1, 2))
            self.assertEqual(bad_box["observation"]["effects"]["tests"], 0)

    def test_en_q2_projection_prioritization_preserves_frozen_oracle_and_independent_counts(self):
        with TemporaryDirectory() as td:
            root = Path(td).resolve()
            # 1. Independently observe 27->9 (amplified=9), 9->3 (feasible=3), and 3->3 (already_fixed=3).
            cases = (
                ("amplified", (3, 1, 3), 3, "failed", 9),
                ("feasible", (1, 1, 3), 3, "passed", 3),
                ("already_fixed", (1, 1, 3), 1, "passed", 3),
            )
            for label, retries, svc_before, expected_status, expected_attempts in cases:
                with self.subTest(case=label):
                    subj = candidate(root / label, retries, service_before=svc_before)
                    snap_raw, grant_obj, roots_obj = knowledge(subj)
                    s_dir = root / f"io-{label}"
                    s_dir.mkdir()
                    (s_dir / "s.json").write_bytes(snap_raw)
                    (s_dir / "g.json").write_bytes(canon(grant_obj))
                    (s_dir / "r.json").write_bytes(canon(roots_obj))
                    adm = arch_intake.admit_knowledge(s_dir / "s.json", s_dir / "g.json", s_dir / "r.json")
                    self.assertEqual(adm.status, "verified")
                    pin = sha256_bytes(canon(subj))
                    res = retry_impact.run_retry_impact(subj, pin, max_checks=5, knowledge=adm)
                    self.assertEqual(res["status"], expected_status)
                    by_id = {row["check_id"]: row for row in res["observations"]}
                    self.assertEqual(by_id["RetryBound"]["attempts"], expected_attempts)
                    self.assertIs(by_id["FinalError"]["error_preserved"], True)
                    self.assertIs(by_id["SuccessfulCall"]["success_preserved"], True)
                    # Mandatory test IDs are ALWAYS preserved intact regardless of projection.
                    self.assertEqual(res["selection"]["required"], ["RetryBound", "FinalError", "SuccessfulCall"])
                    self.assertEqual(res["selection"]["selected"][:3], ["RetryBound", "FinalError", "SuccessfulCall"])

            # 2. Insufficient check budget (<3), missing peer, and stale tree refuse before execution.
            amp = candidate(root / "controls", (3, 1, 3), service_before=3)
            amp_pin = sha256_bytes(canon(amp))
            with patch.object(evidence, "run_v2_plan") as run_mock:
                low_budget = retry_impact.run_retry_impact(amp, amp_pin, max_checks=2)
                self.assertEqual(low_budget["status"], "incomplete")
                self.assertEqual(low_budget["reason"], "mandatory_check_budget_exhausted")

                missing_peer = json.loads(canon(amp))
                missing_peer["runtime"].pop("gateway")
                mp_res = retry_impact.run_retry_impact(missing_peer, sha256_bytes(canon(missing_peer)), max_checks=5)
                self.assertEqual(mp_res["status"], "incomplete")
                self.assertEqual(mp_res["reason"], "missing_runtime_peer")

                # A projection with zero observed edges STILL keeps all 3 mandatory checks!
                empty_proj = SnapshotAdmission(
                    status="verified",
                    reason="ok",
                    digest=normalized_sha("empty"),
                    policy_digest=normalized_sha(retry.CLIENT_RETRY_POLICY),
                    repositories=tuple(sorted((r["repo"], r["commit"], r["tree"]) for r in amp["runtime"].values())),
                    observed=(),
                    omissions=0,
                    scope_digest=normalized_sha("scope"),
                    grant_digest=normalized_sha("grant"),
                )
                prev_empty = retry_impact.preview_retry_impact(amp, amp_pin, max_checks=5, knowledge=empty_proj)
                self.assertEqual(prev_empty["status"], "ready")
                self.assertEqual(prev_empty["mandatory_test_ids"], ["RetryBound", "FinalError", "SuccessfulCall"])
                self.assertEqual(prev_empty["selected_test_ids"][:3], ["RetryBound", "FinalError", "SuccessfulCall"])
                self.assertGreater(prev_empty["missing_coverage"]["missing_required_knowledge_edges"], 0)
            run_mock.assert_not_called()

            # 3. Exercise real ManagedIndex cold / warm / evicted / revoked when Core is importable.
            if _core_available():
                cache_parent = root / "managed-cache"
                cache_parent.mkdir()
                adm_cold, rep_cold = resolve_managed_retry_knowledge(amp, amp_pin, cache_parent=cache_parent)
                self.assertEqual(adm_cold.status, "verified", rep_cold)
                self.assertTrue(all(v == "cold" for v in rep_cold["cache_decisions"].values()), rep_cold)

                adm_warm, rep_warm = resolve_managed_retry_knowledge(amp, amp_pin, cache_parent=cache_parent)
                self.assertEqual(adm_warm.status, "verified", rep_warm)
                self.assertTrue(all(v == "warm" for v in rep_warm["cache_decisions"].values()), rep_warm)
                self.assertEqual(adm_warm.digest, adm_cold.digest)

                # Evict disposable cache -> rebuilds cleanly (cold) under valid grant with identical digest.
                shutil.rmtree(cache_parent)
                cache_parent.mkdir()
                adm_rebuilt, rep_rebuilt = resolve_managed_retry_knowledge(amp, amp_pin, cache_parent=cache_parent)
                self.assertEqual(adm_rebuilt.status, "verified")
                self.assertTrue(all(v == "cold" for v in rep_rebuilt["cache_decisions"].values()), rep_rebuilt)
                self.assertEqual(adm_rebuilt.digest, adm_cold.digest)

                # Revoked grant refuses cleanly before any test execution.
                adm_revoked, rep_revoked = resolve_managed_retry_knowledge(
                    amp, amp_pin, cache_parent=cache_parent, revoked=True
                )
                self.assertEqual(adm_revoked.status, "denied")
                self.assertEqual(rep_revoked["reason_code"], "revoked_grant")

    def test_en_q5_all_eight_activation_cases_cli_and_library_and_recovery(self):
        with TemporaryDirectory() as td:
            root = Path(td).resolve()
            obs_dir = root / "obs"
            obs_dir.mkdir()
            log_path = obs_dir / "activation.jsonl"
            subject = candidate(root / "subj", (3, 1, 3), service_before=3)
            snap_tuple = knowledge(subject)
            subj_path, subj_sha, opts = _write_inputs(root, subject, snap_tuple)
            profile_path = root / "activation-profile.json"
            profile_path.write_bytes(canon({
                "schema": ACTIVATION_PROFILE_SCHEMA,
                "defaults": {"mode": "standalone"},
                "products": {"qa-sensei": {"workflows": {"retry-impact": {"mode": "preview"}}}},
            }))
            cp_s0 = root / "cp-s0"
            cp_s1 = root / "cp-s1"
            cp_e0 = root / "cp-e0"
            cp_r0 = root / "cp-r0"

            session = RuntimeObservationSession(log_path, watch_dirs=(cp_s0, cp_s1, cp_e0, cp_r0))

            # S0: standalone, Core absent -> native behavior, 0 Core import.
            s0 = _run_qa_subprocess(
                ["architecture", "retry-impact", "--subject", str(subj_path), "--subject-sha256", subj_sha,
                 "--max-checks", "3", "--checkpoint-dir", str(cp_s0)],
                block_core=True,
                extra_env=observer_subprocess_env(),
            )
            self.assertEqual(s0.returncode, 1, s0.stdout + s0.stderr)
            s0_doc = json.loads(s0.stdout)
            self.assertEqual(s0_doc["observations"][0]["attempts"], 9)

            # S1: standalone, Core installed/available but unselected -> identical result to S0.
            s1 = _run_qa_subprocess(
                ["architecture", "retry-impact", "--subject", str(subj_path), "--subject-sha256", subj_sha,
                 "--max-checks", "3", "--checkpoint-dir", str(cp_s1)],
                fake_compatible_core=True,
                extra_env=observer_subprocess_env(),
            )
            self.assertEqual(s1.returncode, 1)
            self.assertEqual(json.loads(s1.stdout)["observations"][0]["attempts"], 9)

            # P0: preview with full authorized scope -> ready, 0 effects.
            with session.observe(label="P0") as p0_box:
                p0 = _run_qa_subprocess(
                    ["architecture", "retry-impact", "--core-profile", str(profile_path), *opts],
                    fake_compatible_core=True,
                    extra_env=observer_subprocess_env(),
                )
            self.assertEqual(p0.returncode, 0, p0.stdout + p0.stderr)
            self.assertEqual(json.loads(p0.stdout)["status"], "ready")
            self.assertEqual(p0_box["observation"]["effects"],
                             {"dispatches": 0, "charges": 0, "tests": 0, "approvals": 0, "writes": 0})

            # P1: preview with stale subject -> holds, 0 effects.
            with session.observe(label="P1") as p1_box:
                p1 = _run_qa_subprocess(
                    ["architecture", "retry-impact", "--core-profile", str(profile_path),
                     "--subject", str(subj_path), "--subject-sha256", "1" * 64, "--max-checks", "5"],
                    fake_compatible_core=True,
                    extra_env=observer_subprocess_env(),
                )
            self.assertIn(p1.returncode, (1, 2))
            self.assertEqual(p1_box["observation"]["effects"],
                             {"dispatches": 0, "charges": 0, "tests": 0, "approvals": 0, "writes": 0})

            # E0: enabled with verified scope -> real execution (tests == 1, attempts == 9).
            with session.observe(label="E0") as e0_box:
                e0 = _run_qa_subprocess(
                    ["architecture", "retry-impact", "--core-profile", str(profile_path),
                     "--core-mode", "enabled", *opts, "--checkpoint-dir", str(cp_e0)],
                    fake_compatible_core=True,
                    extra_env=observer_subprocess_env(),
                )
            self.assertEqual(e0.returncode, 1, e0.stdout + e0.stderr)
            e0_doc = json.loads(e0.stdout)
            self.assertEqual(e0_doc["observations"][0]["attempts"], 9)
            self.assertEqual(e0_box["observation"]["effects"]["tests"], 1)

            # E1: enabled with absent Core AND same-version wrong build -> both hold (exit 1) with 0 effects!
            for label, kwargs, expected_reason in (
                ("absent", {"block_core": True}, "core_absent"),
                ("wrong_build", {"fake_wrong_build": True}, "incompatible_build"),
            ):
                with self.subTest(e1_case=label), session.observe(label=f"E1_{label}") as e1_box:
                    e1 = _run_qa_subprocess(
                        ["architecture", "retry-impact", "--core-mode", "enabled", *opts],
                        extra_env=observer_subprocess_env(),
                        **kwargs,
                    )
                self.assertEqual(e1.returncode, 1, e1.stdout + e1.stderr)
                self.assertEqual(json.loads(e1.stdout)["reason_code"], expected_reason)
                self.assertEqual(e1_box["observation"]["effects"],
                                 {"dispatches": 0, "charges": 0, "tests": 0, "approvals": 0, "writes": 0})

            # E2: Cache/disposable artifact eviction -> fresh-process --resume restores exact evidence with 0 effects!
            disposable_wheel = Path(subject["runtime"]["service"]["wheel"])
            saved_wheel_bytes = disposable_wheel.read_bytes()
            disposable_wheel.unlink()
            with session.observe(label="E2_fresh_resume") as e2_box:
                e2 = _run_qa_subprocess(
                    ["architecture", "retry-impact", "--core-mode", "enabled", *opts,
                     "--checkpoint-dir", str(cp_e0), "--resume"],
                    fake_compatible_core=True,
                    extra_env=observer_subprocess_env(),
                )
            self.assertEqual(e2.returncode, 1, e2.stdout + e2.stderr)
            self.assertEqual(json.loads(e2.stdout), e0_doc)
            self.assertEqual(e2_box["observation"]["effects"],
                             {"dispatches": 0, "charges": 0, "tests": 0, "approvals": 0, "writes": 0})
            self.assertEqual(e2_box["observation"]["lifecycle_counts"]["checkpoint_readback"], 1)

            # E2 negative controls: lost ack, corrupt receipt, and read-only export cannot authorize execution.
            comp_file = cp_e0 / "retry-completion.json"
            comp_backup = comp_file.read_bytes()
            comp_file.unlink()
            with session.observe(label="E2_lost_ack") as lost_box:
                lost = _run_qa_subprocess(
                    ["architecture", "retry-impact", "--core-mode", "enabled", *opts,
                     "--checkpoint-dir", str(cp_e0), "--resume"],
                    fake_compatible_core=True,
                    extra_env=observer_subprocess_env(),
                )
            self.assertEqual(lost.returncode, 2)
            self.assertEqual(json.loads(lost.stdout)["reason"], "retry_reconciliation_required")
            self.assertEqual(lost_box["observation"]["effects"]["tests"], 0)

            comp_file.write_bytes(comp_backup + b" ")
            comp_file.chmod(0o600)
            with session.observe(label="E2_corrupt") as cor_box:
                cor = _run_qa_subprocess(
                    ["architecture", "retry-impact", "--core-mode", "enabled", *opts,
                     "--checkpoint-dir", str(cp_e0), "--resume"],
                    fake_compatible_core=True,
                    extra_env=observer_subprocess_env(),
                )
            self.assertEqual(cor.returncode, 2)
            self.assertEqual(json.loads(cor.stdout)["reason"], "retry_checkpoint_unavailable")
            self.assertEqual(cor_box["observation"]["effects"]["tests"], 0)
            comp_file.write_bytes(comp_backup)
            disposable_wheel.write_bytes(saved_wheel_bytes)

            # Read-only export cannot grant permission as a subject.
            export_file = root / "readonly-export.json"
            export_raw = canon(e0_doc)
            export_file.write_bytes(export_raw)
            export_try = _run_qa_subprocess(
                ["architecture", "retry-impact", "--subject", str(export_file),
                 "--subject-sha256", sha256_bytes(export_raw), "--max-checks", "3"],
                block_core=True,
            )
            self.assertEqual(export_try.returncode, 2)
            self.assertEqual(json.loads(export_try.stdout)["observations"], [])

            # R0: Return NEW work to standalone; previously admitted enabled checkpoint refuses downgrade!
            r0_new = _run_qa_subprocess(
                ["architecture", "retry-impact", "--subject", str(subj_path), "--subject-sha256", subj_sha,
                 "--max-checks", "3", "--checkpoint-dir", str(cp_r0)],
                block_core=True,
            )
            self.assertEqual(r0_new.returncode, 1)
            self.assertEqual(json.loads(r0_new.stdout)["observations"][0]["attempts"], 9)

            with session.observe(label="R0_downgrade_refused") as dg_box:
                dg = _run_qa_subprocess(
                    ["architecture", "retry-impact", "--core-mode", "standalone",
                     "--subject", str(subj_path), "--subject-sha256", subj_sha,
                     "--max-checks", "3", "--checkpoint-dir", str(cp_e0), "--resume"],
                    fake_compatible_core=True,
                    extra_env=observer_subprocess_env(),
                )
            self.assertIn(dg.returncode, (1, 2))
            self.assertEqual(dg_box["observation"]["effects"]["tests"], 0)

            # Matching max_checks=5: both bare --resume and --core-mode standalone --resume refuse downgrade
            # with exit 1, reason_code=admitted_downgrade_forbidden, zero test execution, zero sensei_core import.
            for dg_label, dg_flags in (
                ("bare", []),
                ("standalone", ["--core-mode", "standalone"]),
            ):
                with self.subTest(downgrade_resume=dg_label), session.observe(
                    label=f"R0_downgrade_{dg_label}"
                ) as dg_match_box:
                    dg_match = _run_qa_subprocess(
                        ["architecture", "retry-impact", *dg_flags,
                         "--subject", str(subj_path), "--subject-sha256", subj_sha,
                         "--max-checks", "5", "--checkpoint-dir", str(cp_e0), "--resume"],
                        block_core=True,
                        extra_env=observer_subprocess_env(),
                    )
                self.assertEqual(dg_match.returncode, 1, dg_match.stdout + dg_match.stderr)
                dg_doc = json.loads(dg_match.stdout)
                self.assertEqual(dg_doc["status"], "refused")
                self.assertEqual(dg_doc["reason_code"], "admitted_downgrade_forbidden")
                self.assertEqual(dg_doc["requested_mode"], "standalone")
                self.assertEqual(dg_doc["effective_mode"], "standalone")
                self.assertFalse(dg_doc["effects_occurred"])
                self.assertFalse(dg_doc["authorization_granted"])
                self.assertEqual(dg_match_box["observation"]["effects"]["tests"], 0)

            # R6 mapping and approval retain exact pinned bytes throughout all 8 activation cases.
            self.assertEqual(sha256_bytes((R6_DIR / "mapping.json").read_bytes()), R6_MAPPING_SHA256)
            self.assertEqual(sha256_bytes((R6_DIR / "approval.json").read_bytes()), R6_APPROVAL_SHA256)

            # Public checkpoint_admitted_mode requires explicit admitted_mode == 'enabled' + matching binding.
            self.assertEqual(retry_checkpoint.checkpoint_admitted_mode(cp_e0, subj_sha, 5), "enabled")
            self.assertIsNone(retry_checkpoint.checkpoint_admitted_mode(cp_e0, "f" * 64, 5))
            self.assertIsNone(retry_checkpoint.checkpoint_admitted_mode(cp_e0, subj_sha, 3))
            self.assertIsNone(retry_checkpoint.checkpoint_admitted_mode(cp_s0, subj_sha, 3))
            # A standalone checkpoint WITH snapshot_sha256 (not admitted via --core-mode enabled) returns None.
            cp_snap_only = root / "cp-snap-standalone"
            adm_snap = arch_intake.admit_knowledge(root / "snapshot.json", root / "grant.json", root / "roots.json")
            retry_checkpoint.checkpoint_retry_impact(
                cp_snap_only, subject, subj_sha, max_checks=5, knowledge=adm_snap, resume=False
            )
            snap_intent = json.loads((cp_snap_only / "retry-dispatch.json").read_bytes())
            self.assertIsNotNone(snap_intent["binding"]["snapshot_sha256"])
            self.assertNotIn("admitted_mode", snap_intent["binding"])
            self.assertIsNone(retry_checkpoint.checkpoint_admitted_mode(cp_snap_only, subj_sha, 5))
            # Tampered intent checksum is ignored (never mis-admits a different subject).
            tampered_cp = root / "cp-tampered-intent"
            tampered_cp.mkdir()
            raw_intent = json.loads((cp_e0 / "retry-dispatch.json").read_bytes())
            raw_intent["binding"]["subject_sha256"] = "e" * 64
            (tampered_cp / "retry-dispatch.json").write_bytes(canon(raw_intent))
            self.assertIsNone(retry_checkpoint.checkpoint_admitted_mode(tampered_cp, "e" * 64, 5))

            # RS-90F895: Forged intent with valid self-checksum but missing/mismatched native run.json returns None.
            forged_cp = root / "cp-forged-no-run"
            forged_cp.mkdir()
            forged_body = {k: v for k, v in json.loads((cp_e0 / "retry-dispatch.json").read_bytes()).items()
                           if k != "record_sha256"}
            (forged_cp / "retry-dispatch.json").write_bytes(
                canon({**forged_body, "record_sha256": normalized_sha(forged_body)})
            )
            self.assertIsNone(retry_checkpoint.checkpoint_admitted_mode(forged_cp, subj_sha, 5))

            # RS-5E4C0C: Library run_qa_retry_impact_with_core refuses active route_boundary & mismatched subject!
            from qasensei_v2.planner.route_boundary import route_boundary
            from test_sensei_core_4 import GRANT, agree

            with patch.object(evidence, "run_v2_plan") as run_mock:
                with route_boundary(agree, grant_sha256=GRANT):
                    rb_code, rb_doc = run_qa_retry_impact_with_core(
                        subject=subject,
                        subject_sha=subj_sha,
                        max_checks=5,
                        invocation=CoreInvocation(core_mode="standalone", workflow="retry-impact"),
                    )
                self.assertEqual(rb_code, 2)
                self.assertEqual(rb_doc["reason"], "route_boundary_not_test_authority")

                mis_code, mis_doc = run_qa_retry_impact_with_core(
                    subject=subject,
                    subject_sha="0" * 64,
                    max_checks=5,
                    invocation=CoreInvocation(core_mode="standalone", workflow="retry-impact"),
                )
                self.assertEqual(mis_code, 2)
                self.assertEqual(mis_doc["reason"], "missing_or_stale_subject")
            run_mock.assert_not_called()

    def test_en_q1_plan_workflow_preview_out_dir_verification_and_parity(self):
        from qasensei_v2.planner import protected_planning_task
        from test_sensei_core_3 import BINDING, POLICY, OfflineSession, verify_clean
        from test_sensei_core_4 import GRANT, agree

        with TemporaryDirectory() as td:
            root = Path(td).resolve()
            bound_dir = root / "bound-out"
            other_dir = root / "other-out"

            # 1. CLI parity between `plan-workflow --core-mode preview` and `workflow-explain` (0 writes).
            prev_proc = _run_qa_subprocess(
                [
                    "plan-workflow", "--core-mode", "preview",
                    "--profiles", "installed-package/1",
                    "--out-dir", str(bound_dir),
                ],
                fake_compatible_core=True,
            )
            expl_proc = _run_qa_subprocess(
                ["workflow-explain", "--profiles", "installed-package/1"],
                block_core=True,
            )
            self.assertEqual(prev_proc.returncode, 0, prev_proc.stdout + prev_proc.stderr)
            self.assertEqual(expl_proc.returncode, 0, expl_proc.stdout + expl_proc.stderr)
            prev_doc = json.loads(prev_proc.stdout)
            expl_doc = json.loads(expl_proc.stdout)
            self.assertEqual(prev_doc["mode"], "preview")
            self.assertEqual(prev_doc["model_calls_dispatched"], 0)
            self.assertFalse(prev_doc["effects_occurred"])
            self.assertFalse(prev_doc["authorization_granted"])
            self.assertTrue(prev_doc["out_dir_verified"])
            self.assertFalse(prev_doc["out_dir_written"])
            self.assertEqual(prev_doc["effective_recipe_sha256"], expl_doc["effective_recipe_sha256"])
            self.assertEqual(prev_doc["stages"], expl_doc["stages"])
            self.assertFalse(bound_dir.exists())

            # RS-A37EAE: `plan-workflow --core-mode preview` requires --out-dir (parity with enabled path).
            missing_out = _run_qa_subprocess(
                ["plan-workflow", "--core-mode", "preview", "--profiles", "installed-package/1"],
                fake_compatible_core=True,
            )
            self.assertEqual(missing_out.returncode, 2)

            # 2. Under protected_planning_task, mismatched --out-dir is refused even in preview mode!
            from qasensei_v2.cli import dispatch_v2

            ready_activation = {
                "schema": "sensei.activation-explain/1",
                "product": "qa-sensei",
                "workflow": "plan-workflow",
                "route_class": "api",
                "requested_mode": "preview",
                "effective_mode": "preview",
                "status": "ready",
                "reason_code": "preview_ready",
                "exit_code": 0,
                "capability_digest": CORE_CAPABILITY_DIGEST,
                "authorization_granted": False,
                "effects_occurred": False,
            }
            with (
                protected_planning_task(
                    task_id="preview-out-dir-check",
                    session=OfflineSession("[P]"),
                    require_clean=verify_clean,
                    authorize=lambda *_: True,
                    privacy_binding_sha256=BINDING,
                    resolve_route=agree,
                    grant_sha256=GRANT,
                    out_dir=bound_dir,
                    policy=POLICY,
                ),
                patch("qasensei_v2.core_activation.resolve_qa_activation", return_value=ready_activation),
                patch("qasensei_v2.cli.write_all") as out_mock,
            ):
                bad_code = dispatch_v2([
                    "plan-workflow", "--core-mode", "preview",
                    "--profiles", "installed-package/1",
                    "--out-dir", str(other_dir),
                ])
                self.assertEqual(bad_code, 2)
                self.assertFalse(other_dir.exists())

                out_mock.reset_mock()
                ok_code = dispatch_v2([
                    "plan-workflow", "--core-mode", "preview",
                    "--profiles", "installed-package/1",
                    "--out-dir", str(bound_dir),
                ])
                self.assertEqual(ok_code, 0)
                self.assertFalse(bound_dir.exists())
                emitted = json.loads(out_mock.call_args.args[1])
                self.assertEqual(emitted["mode"], "preview")
                self.assertEqual(emitted["model_calls_dispatched"], 0)

    def test_offline_profile_exit_codes_and_admitted_resume_downgrade_no_core_import(self):
        with TemporaryDirectory() as td:
            root = Path(td).resolve()
            cases = [
                ("unsupported_schema", json.dumps({"schema": "sensei.activation/999"}), 2, "unsupported_schema"),
                ("invalid_json", "{not-json", 2, "invalid_profile"),
                ("non_object", "[]", 2, "invalid_profile"),
                ("unknown_field", json.dumps({"schema": ACTIVATION_PROFILE_SCHEMA, "extra": 1}), 2, "unknown_field"),
                (
                    "duplicate_key",
                    '{"schema":"sensei.activation/1","schema":"sensei.activation/1"}',
                    2,
                    "duplicate_key",
                ),
                (
                    "invalid_defaults_mode",
                    json.dumps({"schema": ACTIVATION_PROFILE_SCHEMA, "defaults": {"mode": "turbo"}}),
                    2,
                    "invalid_mode",
                ),
                (
                    "invalid_product_mode",
                    json.dumps({
                        "schema": ACTIVATION_PROFILE_SCHEMA,
                        "products": {"qa-sensei": {"mode": "turbo"}},
                    }),
                    2,
                    "invalid_mode",
                ),
                (
                    "invalid_workflow_mode",
                    json.dumps({
                        "schema": ACTIVATION_PROFILE_SCHEMA,
                        "products": {"qa-sensei": {"workflows": {"retry-impact": {"mode": "turbo"}}}},
                    }),
                    2,
                    "invalid_mode",
                ),
            ]
            for label, payload, expected_code, expected_reason in cases:
                with self.subTest(profile_case=label):
                    p = root / f"{label}.json"
                    p.write_text(payload, encoding="utf-8")
                    proc = _run_qa_subprocess(
                        ["--core-explain", "--json", "--core-profile", str(p)],
                        block_core=True,
                    )
                    self.assertEqual(proc.returncode, expected_code, proc.stdout + proc.stderr)
                    doc = json.loads(proc.stdout)
                    self.assertEqual(doc["status"], "refused")
                    self.assertEqual(doc["reason_code"], expected_reason)
                    self.assertEqual(doc["exit_code"], expected_code)

            # Unreadable/missing profile stays exit 1.
            missing_proc = _run_qa_subprocess(
                ["--core-explain", "--json", "--core-profile", str(root / "does-not-exist.json")],
                block_core=True,
            )
            self.assertEqual(missing_proc.returncode, 1, missing_proc.stdout + missing_proc.stderr)
            missing_doc = json.loads(missing_proc.stdout)
            self.assertEqual(missing_doc["status"], "refused")
            self.assertEqual(missing_doc["reason_code"], "unreadable_profile")
            self.assertEqual(missing_doc["exit_code"], 1)

            # Direct resolve_qa_activation guard: zero sensei_core import attempt on admitted downgrade.
            class _ForbidCoreImport:
                def find_spec(self, name, path=None, target=None):
                    if name == "sensei_core" or name.startswith("sensei_core."):
                        raise AssertionError(f"unexpected sensei_core import attempt: {name}")
                    return None

            saved_modules = {
                k: sys.modules.pop(k)
                for k in list(sys.modules)
                if k == "sensei_core" or k.startswith("sensei_core.")
            }
            finder = _ForbidCoreImport()
            sys.meta_path.insert(0, finder)
            try:
                for admitted in ("preview", "enabled"):
                    for core_mode in (None, "standalone"):
                        with self.subTest(admitted=admitted, core_mode=core_mode):
                            doc = resolve_qa_activation(
                                CoreInvocation(
                                    core_mode=core_mode,
                                    workflow="retry-impact",
                                    admitted_mode=admitted,
                                )
                            )
                            self.assertEqual(doc["status"], "refused")
                            self.assertEqual(doc["reason_code"], "admitted_downgrade_forbidden")
                            self.assertEqual(doc["exit_code"], 1)
                            self.assertEqual(doc["requested_mode"], "standalone")
                            self.assertEqual(doc["effective_mode"], "standalone")
                            self.assertFalse(doc["effects_occurred"])
                            self.assertFalse(doc["authorization_granted"])
            finally:
                sys.meta_path.remove(finder)
                sys.modules.update(saved_modules)

            # Ordinary standalone --resume (admitted_mode None) still replays unchanged with zero sensei_core import,
            # and bare/standalone --resume against an enabled checkpoint refuses with zero sensei_core import.
            subject = candidate(root / "resume-subj", (3, 1, 3), service_before=3)
            snap_tuple = knowledge(subject)
            subj_path, subj_sha, opts = _write_inputs(root, subject, snap_tuple)
            cp_standalone = root / "cp-standalone"
            cp_enabled = root / "cp-enabled"
            obs_dir = root / "obs"
            obs_dir.mkdir()
            session = RuntimeObservationSession(obs_dir / "resume.jsonl", watch_dirs=(cp_standalone, cp_enabled))

            s_init = _run_qa_subprocess(
                ["architecture", "retry-impact", "--subject", str(subj_path), "--subject-sha256", subj_sha,
                 "--max-checks", "5", "--checkpoint-dir", str(cp_standalone)],
                block_core=True,
                extra_env=observer_subprocess_env(),
            )
            self.assertEqual(s_init.returncode, 1, s_init.stdout + s_init.stderr)
            s_init_doc = json.loads(s_init.stdout)

            for label, flags in (("bare", []), ("standalone", ["--core-mode", "standalone"])):
                with self.subTest(standalone_resume=label), session.observe(
                    label=f"standalone_resume_{label}"
                ) as s_box:
                    s_res = _run_qa_subprocess(
                        ["architecture", "retry-impact", *flags,
                         "--subject", str(subj_path), "--subject-sha256", subj_sha,
                         "--max-checks", "5", "--checkpoint-dir", str(cp_standalone), "--resume"],
                        block_core=True,
                        extra_env=observer_subprocess_env(),
                    )
                self.assertEqual(s_res.returncode, 1, s_res.stdout + s_res.stderr)
                self.assertEqual(json.loads(s_res.stdout), s_init_doc)
                self.assertEqual(s_box["observation"]["effects"]["tests"], 0)
                self.assertEqual(s_box["observation"]["lifecycle_counts"]["checkpoint_readback"], 1)

            e_init = _run_qa_subprocess(
                ["architecture", "retry-impact", "--core-mode", "enabled", *opts,
                 "--checkpoint-dir", str(cp_enabled)],
                fake_compatible_core=True,
                extra_env=observer_subprocess_env(),
            )
            self.assertEqual(e_init.returncode, 1, e_init.stdout + e_init.stderr)

            # Verify cmd._retry_impact reads checkpoint_admitted_mode at most once and never imports sensei_core.
            from argparse import Namespace
            from qasensei_v2.architecture import cmd as arch_cmd

            args = Namespace(
                subject=str(subj_path),
                subject_sha256=subj_sha,
                max_checks=5,
                checkpoint_dir=cp_enabled,
                resume=True,
                out=None,
            )
            real_check = retry_checkpoint.checkpoint_admitted_mode
            with (
                patch.object(retry_checkpoint, "checkpoint_admitted_mode", wraps=real_check) as check_mock,
                patch("qasensei_v2.architecture.cmd.emit") as emit_mock,
                patch("qasensei_v2.architecture.retry_impact.run_retry_impact") as run_mock,
            ):
                saved_modules = {
                    k: sys.modules.pop(k)
                    for k in list(sys.modules)
                    if k == "sensei_core" or k.startswith("sensei_core.")
                }
                finder = _ForbidCoreImport()
                sys.meta_path.insert(0, finder)
                try:
                    rc = arch_cmd._retry_impact(args, core_invocation=None)
                finally:
                    sys.meta_path.remove(finder)
                    sys.modules.update(saved_modules)
            self.assertEqual(rc, 1)
            self.assertEqual(check_mock.call_count, 1)
            run_mock.assert_not_called()
            emitted = emit_mock.call_args.args[0]
            self.assertEqual(emitted["status"], "refused")
            self.assertEqual(emitted["reason_code"], "admitted_downgrade_forbidden")
            self.assertFalse(emitted["effects_occurred"])
            self.assertFalse(emitted["authorization_granted"])

            # Same single-read check when core_invocation is already non-None (e.g. --core-mode enabled --resume).
            with (
                patch.object(retry_checkpoint, "checkpoint_admitted_mode", wraps=real_check) as check_mock,
                patch("qasensei_v2.architecture.cmd.emit") as emit_mock,
                patch("qasensei_v2.core_activation.resolve_qa_activation", return_value={
                    "status": "refused",
                    "reason_code": "admitted_downgrade_forbidden",
                    "exit_code": 1,
                    "requested_mode": "standalone",
                    "effective_mode": "standalone",
                    "effects_occurred": False,
                    "authorization_granted": False,
                }) as act_mock,
            ):
                rc2 = arch_cmd._retry_impact(
                    args,
                    core_invocation=CoreInvocation(core_mode="enabled", workflow="retry-impact"),
                )
            self.assertEqual(rc2, 1)
            self.assertEqual(check_mock.call_count, 1)
            self.assertEqual(act_mock.call_args.args[0].admitted_mode, "enabled")
            emitted2 = emit_mock.call_args.args[0]
            self.assertEqual(emitted2["reason_code"], "admitted_downgrade_forbidden")


if __name__ == "__main__":
    unittest.main()
