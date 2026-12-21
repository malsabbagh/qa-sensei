"""Tests for additive portable sensei.candidate/2.0, offline verification, and bounded refusal."""
import ast
import copy
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

from jsonschema import Draft202012Validator

import qasensei_contracts
from qasensei_v2 import evidence, portable
from qasensei_v2.common import QAError, canon, normalized_sha, sha256_bytes
from qasensei_v2.contracts import (
    InvalidV2,
    PUBLIC_V2,
    schema_digests_v2,
    standalone_v2,
    validate_v2,
)
from qasensei_v2.oracle import bind_plan, oracle_freeze
from qasensei_v2.profiles import capabilities_v2

ROOT = Path(__file__).resolve().parent.parent
CLI = [sys.executable, str(ROOT / "qasensei.py")]
NOTES_V2 = ROOT / "fixtures" / "notes-v2"


def _canon_ref(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _sha_ref(obj):
    return hashlib.sha256(_canon_ref(obj)).hexdigest()


def _git(repo, *args):
    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": os.environ.get("HOME", "/tmp"),
        "GIT_AUTHOR_NAME": "QA Test",
        "GIT_AUTHOR_EMAIL": "qa@example.invalid",
        "GIT_COMMITTER_NAME": "QA Test",
        "GIT_COMMITTER_EMAIL": "qa@example.invalid",
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": "/dev/null",
        "LC_ALL": "C",
    }
    proc = subprocess.run(
        ["git", "-C", str(repo), *args],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=env,
        check=True,
    )
    return proc.stdout.decode("utf-8").strip()


def _run_cli(*args):
    return subprocess.run(
        [*CLI, *map(str, args)],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )


def _init_sample_repo(path):
    path.mkdir(parents=True, exist_ok=True)
    _git(path, "init", "--object-format=sha1", "-q")
    checker = (
        "import json, sys\n"
        "print(json.dumps({'version': 1, 'status': 'passed', "
        "'observed': {'ok': True}, 'effects': []}))\n"
    )
    (path / "check.py").write_text(checker, encoding="utf-8")
    (path / "app.txt").write_text("base\n", encoding="utf-8")
    _git(path, "add", ".")
    _git(path, "commit", "-qm", "base commit")
    base_commit = _git(path, "rev-parse", "HEAD")

    (path / "app.txt").write_text("candidate\n", encoding="utf-8")
    _git(path, "add", "app.txt")
    _git(path, "commit", "-qm", "candidate commit")
    head_commit = _git(path, "rev-parse", "HEAD")
    return base_commit, head_commit


def _make_v1_candidate(root, repo, base_commit, head_commit, tag):
    spec_path = root / f"spec-{tag}.json"
    plan_path = root / f"plan-{tag}.json"
    cand_path = root / f"cand-{tag}.json"
    spec = {
        "version": 1,
        "workflow_id": "portable-v2-test",
        "repository": str(repo),
        "candidate_commit": head_commit,
        "checks": [
            {
                "id": "ok-check",
                "required": True,
                "fixtures": ["check.py"],
                "argv": [sys.executable, "check.py"],
                "expected": {"ok": True},
                "timeout_seconds": 10,
            }
        ],
    }
    spec_path.write_text(json.dumps(spec), encoding="utf-8")
    res = _run_cli("plan", "--spec", spec_path, "--out", plan_path)
    assert res.returncode == 0, res.stdout
    res = _run_cli("candidate", "--plan", plan_path, "--base-commit", base_commit, "--out", cand_path)
    assert res.returncode == 0, res.stdout
    return plan_path, cand_path, json.loads(cand_path.read_bytes())


class PortableCandidateV2Tests(unittest.TestCase):
    def _sample_parts(self):
        src = portable.build_source_subject(
            repository_id="malsabbagh/qa-sensei",
            base_commit="1" * 40,
            merge_base_commit="1" * 40,
            commit="2" * 40,
            tree="3" * 40,
            diff_sha256="4" * 64,
            dirty=False,
            untracked_sha256=normalized_sha([]),
        )
        ver = portable.build_verification_contract(
            policy_sha256="5" * 64,
            suite_id="qa-portable-suite",
            oracle_sha256="6" * 64,
            fixture_sha256="7" * 64,
            required_roles=["qa", "code", "review"],  # builder sorts canonically
        )
        exe = portable.build_execution_binding(
            component="qa",
            execution_id="exec-qa-001",
            workspace_digest="8" * 64,
            environment_sha256="9" * 64,
            tool_version="2.0.0a1",
            generation_profile="python-json-check/1",
        )
        return src, ver, exe

    def test_canonical_json_and_schema_conformance(self):
        src, ver, exe = self._sample_parts()
        env = portable.build_candidate_v2(
            source_subject=src,
            verification_contract=ver,
            execution_binding=exe,
            v1_projection_sha256="a" * 64,
        )
        # Verify exact required sorted roles and verbatim canonical SHA-256 contract.
        self.assertEqual(ver["required_roles"], ["code", "qa", "review"])
        self.assertEqual(env["source_subject_sha256"], _sha_ref(src))
        self.assertEqual(env["verification_contract_sha256"], _sha_ref(ver))
        self.assertEqual(
            env["portable_identity_sha256"],
            _sha_ref(
                {
                    "source_subject_sha256": env["source_subject_sha256"],
                    "verification_contract_sha256": env["verification_contract_sha256"],
                }
            ),
        )
        self.assertEqual(env["execution_binding_sha256"], _sha_ref(exe))
        self.assertEqual(env["v1_projection_sha256"], "a" * 64)

        # Dual validation: stdlib validator + Draft 2020-12 jsonschema.
        for schema_name, payload in (
            ("source-subject-v2", src),
            ("verification-contract-v2", ver),
            ("execution-binding-v2", exe),
            ("candidate-v2", env),
        ):
            with self.subTest(schema=schema_name):
                self.assertIn(schema_name, PUBLIC_V2)
                validate_v2(schema_name, payload)
                Draft202012Validator(standalone_v2(schema_name)).validate(payload)

        # Packaged capabilities advertise all 4 schemas with matching digests.
        caps = capabilities_v2()
        digests = schema_digests_v2()
        for name in (
            "source-subject-v2",
            "verification-contract-v2",
            "execution-binding-v2",
            "candidate-v2",
        ):
            self.assertIn(name, caps["schema_digests"])
            self.assertEqual(caps["schema_digests"][name], digests[name])

        # Verify zero peer package imports in qasensei_v2/portable.py.
        tree = ast.parse((ROOT / "qasensei_v2" / "portable.py").read_text(encoding="utf-8"))
        forbidden = {"manager_sensei", "code_sensei", "review_sensei", "taskalong"}
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    self.assertNotIn(alias.name.split(".")[0], forbidden)
            elif isinstance(node, ast.ImportFrom) and node.module:
                self.assertNotIn(node.module.split(".")[0], forbidden)

    def test_same_source_two_workspaces_share_portable_identity_distinct_binding(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            origin = root / "origin"
            base_commit, head_commit = _init_sample_repo(origin)

            ws_a = root / "workspace-alpha"
            ws_b = root / "workspace-beta"
            shutil.copytree(origin, ws_a)
            shutil.copytree(origin, ws_b)

            src_a = portable.build_source_subject_from_git(
                str(ws_a),
                repository_id="malsabbagh/notes-example",
                base_commit=base_commit,
            )
            src_b = portable.build_source_subject_from_git(
                str(ws_b),
                repository_id="malsabbagh/notes-example",
                base_commit=base_commit,
            )
            self.assertEqual(_canon_ref(src_a), _canon_ref(src_b))
            self.assertEqual(src_a["merge_base_commit"], base_commit)
            self.assertEqual(src_a["commit"], head_commit)

            # Produce two real v1 sensei.candidate/1.0 objects (distinct repository paths).
            _, _, v1_a = _make_v1_candidate(root, ws_a, base_commit, head_commit, "a")
            _, _, v1_b = _make_v1_candidate(root, ws_b, base_commit, head_commit, "b")
            v1_a_before = _canon_ref(v1_a)
            v1_b_before = _canon_ref(v1_b)
            self.assertNotEqual(v1_a["repository"], v1_b["repository"])
            self.assertEqual(v1_a["schema"], "sensei.candidate/1.0")
            self.assertEqual(v1_b["schema"], "sensei.candidate/1.0")

            policy_sha = "c" * 64
            oracle_sha = "d" * 64
            env_v2_a = portable.map_v1_candidate_to_v2(
                v1_a,
                repository_id="malsabbagh/notes-example",
                merge_base_commit=base_commit,
                policy_sha256=policy_sha,
                suite_id="notes-core",
                oracle_sha256=oracle_sha,
                execution_id="qa-exec-alpha",
                tool_version="2.0.0a1",
                generation_profile="python-json-check/1",
                required_roles=("qa",),
                environment_sha256="1" * 64,
            )
            env_v2_b = portable.map_v1_candidate_to_v2(
                v1_b,
                repository_id="malsabbagh/notes-example",
                merge_base_commit=base_commit,
                policy_sha256=policy_sha,
                suite_id="notes-core",
                oracle_sha256=oracle_sha,
                execution_id="qa-exec-beta",
                tool_version="2.0.0a1",
                generation_profile="fixture-double/1",
                required_roles=("qa",),
                environment_sha256="2" * 64,
            )

            # Original v1 objects remain 100% untouched.
            self.assertEqual(_canon_ref(v1_a), v1_a_before)
            self.assertEqual(_canon_ref(v1_b), v1_b_before)
            self.assertEqual(env_v2_a["v1_projection_sha256"], _sha_ref(v1_a))
            self.assertEqual(env_v2_b["v1_projection_sha256"], _sha_ref(v1_b))
            self.assertNotEqual(env_v2_a["v1_projection_sha256"], env_v2_b["v1_projection_sha256"])

            # Portable identity is byte-identical across workspaces.
            self.assertEqual(env_v2_a["source_subject_sha256"], env_v2_b["source_subject_sha256"])
            self.assertEqual(
                env_v2_a["verification_contract_sha256"],
                env_v2_b["verification_contract_sha256"],
            )
            self.assertEqual(env_v2_a["portable_identity_sha256"], env_v2_b["portable_identity_sha256"])

            # QA ExecutionBindings are distinct.
            self.assertNotEqual(env_v2_a["execution_binding_sha256"], env_v2_b["execution_binding_sha256"])
            self.assertNotEqual(
                env_v2_a["execution_binding"]["workspace_digest"],
                env_v2_b["execution_binding"]["workspace_digest"],
            )
            # Local workspace paths never leak into either v2 envelope.
            for text_path in (str(ws_a), str(ws_b), str(root)):
                self.assertNotIn(text_path, json.dumps(env_v2_a))
                self.assertNotIn(text_path, json.dumps(env_v2_b))

    def test_rejects_non_portable_repository_ids(self):
        accepted = (
            "malsabbagh/qa-sensei",
            "github.com/malsabbagh/qa-sensei",
            "https://github.com/malsabbagh/qa-sensei.git",
            "ssh://git@github.com/malsabbagh/qa-sensei.git",
            "git@github.com:malsabbagh/qa-sensei.git",
        )
        for repo_id in accepted:
            with self.subTest(accepted=repo_id):
                self.assertEqual(portable.validate_repository_id(repo_id), repo_id)

        rejected = (
            "",
            "   ",
            "bare-repo",
            ".",
            "..",
            "./repo",
            "../repo",
            "~/repo",
            "/tmp/repo",
            "/home/dev/repo",
            "/" + "Users/example/repo",
            "C:\\work\\repo",
            "C:/work/repo",
            "file:///tmp/repo",
            "file://localhost/tmp/repo",
            "http://127.0.0.1:8080/org/repo",
            "https://localhost/org/repo",
            "git@localhost:org/repo.git",
            "https://user:secret@github.com/org/repo.git",
            "https://github.com/org/%2e%2e/repo",
            "org/../other",
            "org/repo\n",
            "org/repo with spaces",
            "org\\repo",
        )
        for repo_id in rejected:
            with self.subTest(rejected=repo_id):
                with self.assertRaises(QAError) as ctx:
                    portable.validate_repository_id(repo_id)
                self.assertIn(ctx.exception.code, ("non_portable_repository_id", "missing_context"))

    def test_rejects_changed_source_mismatched_oracle_missing_context_and_tampering(self):
        src, ver, exe = self._sample_parts()
        env = portable.build_candidate_v2(
            source_subject=src,
            verification_contract=ver,
            execution_binding=exe,
            v1_projection_sha256=None,
        )

        # Dirty SourceSubject refused.
        src_kwargs = {k: v for k, v in src.items() if k != "schema"}
        with self.assertRaises(QAError) as ctx:
            portable.build_source_subject(**{**src_kwargs, "dirty": True})
        self.assertEqual(ctx.exception.code, "dirty_source_subject")

        # Changed source fields fail pin check or digest check.
        for field, new_val in (
            ("base_commit", "a" * 40),
            ("merge_base_commit", "b" * 40),
            ("commit", "c" * 40),
            ("tree", "d" * 40),
            ("diff_sha256", "e" * 64),
            ("untracked_sha256", "f" * 64),
        ):
            with self.subTest(changed_source_field=field):
                mutated = copy.deepcopy(env)
                mutated["source_subject"][field] = new_val
                with self.assertRaises(QAError) as ctx:
                    portable.validate_candidate_v2(mutated)
                self.assertEqual(ctx.exception.code, "source_subject_mismatch")

                rebuilt = portable.build_candidate_v2(
                    source_subject=mutated["source_subject"],
                    verification_contract=ver,
                    execution_binding=exe,
                )
                with self.assertRaises(QAError) as ctx:
                    portable.validate_candidate_v2(
                        rebuilt,
                        expected_portable_identity_sha256=env["portable_identity_sha256"],
                    )
                self.assertEqual(ctx.exception.code, "portable_identity_mismatch")

        # Mismatched oracle, suite, policy, fixture, component, v1_projection pins.
        for pin_kwargs, expected_code in (
            ({"expected_oracle_sha256": "0" * 64}, "oracle_mismatch"),
            ({"expected_suite_id": "other-suite"}, "verification_contract_mismatch"),
            ({"expected_policy_sha256": "0" * 64}, "verification_contract_mismatch"),
            ({"expected_fixture_sha256": "0" * 64}, "verification_contract_mismatch"),
            ({"expected_component": "review"}, "execution_binding_mismatch"),
            ({"expected_v1_projection_sha256": "0" * 64}, "v1_projection_mismatch"),
        ):
            with self.subTest(pin=pin_kwargs):
                with self.assertRaises(QAError) as ctx:
                    portable.validate_candidate_v2(env, **pin_kwargs)
                self.assertEqual(ctx.exception.code, expected_code)

        # Missing context (dropping any required key in envelope or sub-objects).
        for sub_key in (None, "source_subject", "verification_contract", "execution_binding"):
            target = env if sub_key is None else env[sub_key]
            for field in list(target.keys()):
                with self.subTest(missing=(sub_key, field)):
                    mutated = copy.deepcopy(env)
                    if sub_key is None:
                        del mutated[field]
                    else:
                        del mutated[sub_key][field]
                    with self.assertRaises(QAError) as ctx:
                        portable.validate_candidate_v2(mutated)
                    self.assertEqual(ctx.exception.code, "missing_context")

        # Extra unexpected keys refused (closed schema).
        for sub_key in (None, "source_subject", "verification_contract", "execution_binding"):
            with self.subTest(extra=sub_key):
                mutated = copy.deepcopy(env)
                if sub_key is None:
                    mutated["extra"] = 1
                else:
                    mutated[sub_key]["extra"] = 1
                with self.assertRaises(QAError):
                    portable.validate_candidate_v2(mutated)

        # Unsorted, duplicate, empty, or invalid required_roles refused.
        for bad_roles in ([], ["qa", "code"], ["qa", "qa"], ["admin"]):
            with self.subTest(bad_roles=bad_roles):
                bad_ver = {**ver, "required_roles": bad_roles}
                with self.assertRaises(QAError):
                    portable.validate_verification_contract(bad_ver)
        with self.assertRaises(InvalidV2):
            validate_v2("verification-contract-v2", {**ver, "required_roles": ["qa", "qa"]})

        # Tampered derived digests refused.
        for digest_field, expected_code in (
            ("source_subject_sha256", "source_subject_mismatch"),
            ("verification_contract_sha256", "verification_contract_mismatch"),
            ("portable_identity_sha256", "portable_identity_mismatch"),
            ("execution_binding_sha256", "execution_binding_mismatch"),
        ):
            with self.subTest(tampered_digest=digest_field):
                mutated = copy.deepcopy(env)
                mutated[digest_field] = "0" * 64
                with self.assertRaises(QAError) as ctx:
                    portable.validate_candidate_v2(mutated)
                self.assertEqual(ctx.exception.code, expected_code)

        # Repository path leak in map_v1_candidate_to_v2 refused.
        with self.assertRaises(QAError) as ctx:
            portable.map_v1_candidate_to_v2(
                {
                    "schema": "sensei.candidate/1.0",
                    "repository": "/tmp/local-checkout",
                    "base_commit": "1" * 40,
                    "commit": "2" * 40,
                    "tree": "3" * 40,
                    "diff_sha256": "4" * 64,
                    "dirty": False,
                    "untracked_sha256": normalized_sha([]),
                    "fixture_sha256": "7" * 64,
                    "environment_sha256": "9" * 64,
                },
                repository_id="/tmp/local-checkout",
                merge_base_commit="1" * 40,
                policy_sha256="5" * 64,
                suite_id="qa-suite",
                oracle_sha256="6" * 64,
                execution_id="exec-1",
                tool_version="2.0.0a1",
                generation_profile="python-json-check/1",
            )
        self.assertEqual(ctx.exception.code, "non_portable_repository_id")

    def test_v1_and_v2_reject_dirty_symlink_gitlink_and_offline_v1_replay(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()

            # 1. Dirty tracked file rejected on v1 and v2.
            dirty_repo = root / "dirty"
            base_c, head_c = _init_sample_repo(dirty_repo)
            (dirty_repo / "app.txt").write_text("modified\n", encoding="utf-8")
            with self.assertRaises(QAError) as ctx:
                portable.build_source_subject_from_git(
                    str(dirty_repo), repository_id="malsabbagh/dirty", base_commit=base_c
                )
            self.assertEqual(ctx.exception.code, "dirty_source_subject")
            spec_dirty = root / "spec-dirty.json"
            spec_dirty.write_text(
                json.dumps(
                    {
                        "version": 1,
                        "workflow_id": "dirty-check",
                        "repository": str(dirty_repo),
                        "candidate_commit": head_c,
                        "checks": [
                            {
                                "id": "c1",
                                "required": True,
                                "fixtures": ["check.py"],
                                "argv": [sys.executable, "check.py"],
                                "expected": {"ok": True},
                                "timeout_seconds": 10,
                            }
                        ],
                    }
                ),
                encoding="utf-8",
            )
            res = _run_cli("plan", "--spec", spec_dirty, "--out", root / "dirty-plan.json")
            self.assertEqual(res.returncode, 2)
            self.assertIn("candidate bytes differ", json.loads(res.stdout)["error"])

            # 2. Untracked file rejected on v1 and v2.
            (dirty_repo / "app.txt").write_text("candidate\n", encoding="utf-8")
            (dirty_repo / "untracked.txt").write_text("stray\n", encoding="utf-8")
            with self.assertRaises(QAError) as ctx:
                portable.build_source_subject_from_git(
                    str(dirty_repo), repository_id="malsabbagh/dirty", base_commit=base_c
                )
            self.assertEqual(ctx.exception.code, "dirty_source_subject")
            res = _run_cli("plan", "--spec", spec_dirty, "--out", root / "untracked-plan.json")
            self.assertEqual(res.returncode, 2)
            self.assertIn("untracked", json.loads(res.stdout)["error"])

            # 3. Symlink checkout rejected on v1 and v2.
            sym_repo = root / "symlink-repo"
            sym_base, sym_head = _init_sample_repo(sym_repo)
            os.symlink("app.txt", sym_repo / "link.txt")
            _git(sym_repo, "add", "link.txt")
            _git(sym_repo, "commit", "-qm", "add symlink")
            sym_head = _git(sym_repo, "rev-parse", "HEAD")
            with self.assertRaises(QAError) as ctx:
                portable.build_source_subject_from_git(
                    str(sym_repo), repository_id="malsabbagh/sym", base_commit=sym_base
                )
            self.assertEqual(ctx.exception.code, "unsafe_checkout_entry")
            spec_sym = root / "spec-sym.json"
            spec_sym.write_text(
                json.dumps(
                    {
                        "version": 1,
                        "workflow_id": "sym-check",
                        "repository": str(sym_repo),
                        "candidate_commit": sym_head,
                        "checks": [
                            {
                                "id": "c1",
                                "required": True,
                                "fixtures": ["check.py"],
                                "argv": [sys.executable, "check.py"],
                                "expected": {"ok": True},
                                "timeout_seconds": 10,
                            }
                        ],
                    }
                ),
                encoding="utf-8",
            )
            res = _run_cli("plan", "--spec", spec_sym, "--out", root / "sym-plan.json")
            self.assertEqual(res.returncode, 2)
            self.assertIn("symlink or gitlink", json.loads(res.stdout)["error"])

            # 3b. Tracked regular file swapped with a symlink on disk rejected via fp() lstat check.
            swap_repo = root / "swap-symlink-repo"
            swap_base, _ = _init_sample_repo(swap_repo)
            (swap_repo / "app.txt").unlink()
            os.symlink("check.py", swap_repo / "app.txt")
            with self.assertRaises(QAError) as ctx:
                portable.build_source_subject_from_git(
                    str(swap_repo), repository_id="malsabbagh/swap", base_commit=swap_base
                )
            self.assertEqual(ctx.exception.code, "unsafe_path")

            # 3c. Non-directory repo_path and non-commit base OID rejected.
            not_a_dir = root / "not-a-dir"
            not_a_dir.write_text("file", encoding="utf-8")
            with self.assertRaises(QAError) as ctx:
                portable.build_source_subject_from_git(
                    str(not_a_dir), repository_id="malsabbagh/nad", base_commit=swap_base
                )
            self.assertEqual(ctx.exception.code, "invalid_repository")
            tree_oid = _git(swap_repo, "rev-parse", "HEAD^{tree}")
            with self.assertRaises(QAError) as ctx:
                portable.build_source_subject_from_git(
                    str(swap_repo), repository_id="malsabbagh/swap", base_commit=tree_oid
                )
            self.assertEqual(ctx.exception.code, "invalid_oid")

            # 4. Gitlink checkout rejected on v1 and v2.
            gl_repo = root / "gitlink-repo"
            gl_base, _ = _init_sample_repo(gl_repo)
            _git(gl_repo, "update-index", "--add", "--cacheinfo", f"160000,{gl_base},sub")
            _git(gl_repo, "commit", "-qm", "add gitlink")
            gl_head = _git(gl_repo, "rev-parse", "HEAD")
            with self.assertRaises(QAError) as ctx:
                portable.build_source_subject_from_git(
                    str(gl_repo), repository_id="malsabbagh/gl", base_commit=gl_base
                )
            self.assertEqual(ctx.exception.code, "unsafe_checkout_entry")
            spec_gl = root / "spec-gl.json"
            spec_gl.write_text(
                json.dumps(
                    {
                        "version": 1,
                        "workflow_id": "gl-check",
                        "repository": str(gl_repo),
                        "candidate_commit": gl_head,
                        "checks": [
                            {
                                "id": "c1",
                                "required": True,
                                "fixtures": ["check.py"],
                                "argv": [sys.executable, "check.py"],
                                "expected": {"ok": True},
                                "timeout_seconds": 10,
                            }
                        ],
                    }
                ),
                encoding="utf-8",
            )
            res = _run_cli("plan", "--spec", spec_gl, "--out", root / "gl-plan.json")
            self.assertEqual(res.returncode, 2)
            self.assertIn("symlink or gitlink", json.loads(res.stdout)["error"])

            # 5. Clean v1 bundle verified offline after removing historical checkout & bundle paths.
            clean_repo = root / "v1-clean"
            c_base, c_head = _init_sample_repo(clean_repo)
            plan_path, cand_path, v1_cand = _make_v1_candidate(root, clean_repo, c_base, c_head, "clean")
            plan_sha = sha256_bytes(plan_path.read_bytes())
            bundle_dir = root / "v1-bundle"
            res = _run_cli("run", "--plan", plan_path, "--plan-sha256", plan_sha, "--out", bundle_dir)
            self.assertEqual(res.returncode, 0, res.stdout)
            export_path = root / "v1-export.json"
            res = _run_cli(
                "export",
                "--bundle", bundle_dir,
                "--candidate", cand_path,
                "--task-id", "qa-v1",
                "--suite", "legacy-suite",
            )
            self.assertEqual(res.returncode, 0, res.stdout)
            export_bytes = res.stdout
            export_path.write_bytes(export_bytes)
            export_sha = sha256_bytes(export_bytes)

            # Relocate bundle and retire BOTH original checkout and original bundle path.
            relocated = root / "v1-relocated-bundle"
            shutil.copytree(bundle_dir, relocated)
            shutil.rmtree(clean_repo)
            shutil.rmtree(bundle_dir)
            self.assertFalse(Path(v1_cand["repository"]).exists())

            verify_res = _run_cli(
                "verify-export",
                "--bundle", relocated,
                "--candidate", cand_path,
                "--task-id", "qa-v1",
                "--suite", "legacy-suite",
                "--export", export_path,
                "--export-sha256", export_sha,
                "--plan-sha256", plan_sha,
            )
            self.assertEqual(verify_res.returncode, 0, verify_res.stdout)
            self.assertEqual(verify_res.stdout, export_bytes)
            self.assertEqual(json.loads(export_bytes)["schema"], "sensei.qa/1.0")
            self.assertEqual(qasensei_contracts.validate("candidate", v1_cand)["schema"], "sensei.candidate/1.0")

    def test_full_v2_verified_transport_offline_and_bounded_refusal(self):
        inv = json.loads((NOTES_V2 / "inventory.json").read_bytes())
        draft = json.loads((NOTES_V2 / "draft.json").read_bytes())
        pol = json.loads((NOTES_V2 / "policy.json").read_bytes())
        cat = json.loads((NOTES_V2 / "catalog.json").read_bytes())
        app = json.loads((NOTES_V2 / "approval.json").read_bytes())
        oracle_bytes, _ = oracle_freeze(inv, draft, app, pol, cat)
        oracle_sha = sha256_bytes(oracle_bytes)

        artifact_sha = "a" * 64
        subject = {
            "kind": "service",
            "label": "A",
            "source_qualified": True,
            "candidate_ref": "cand-a",
            "artifact": {
                "kind": "container_image",
                "platform": "linux/amd64",
                "algorithm": "sha256",
                "digest_scope": "image_config",
                "expected_sha256": artifact_sha,
            },
        }
        expected_subject = {
            "repository": "malsabbagh/notes-example",
            "base_commit": "1" * 40,
            "commit": "2" * 40,
            "tree": "3" * 40,
            "diff_sha256": "4" * 64,
            "recipe_sha256": "5" * 64,
            "materials_sha256": "6" * 64,
            "builder_id": "builder-ci",
            "builder_profile": "release-v1",
            "platform": "linux/amd64",
            "stage": "pre_merge",
        }
        trusted_policy = {
            "policy_id": "notes-trust-v1",
            "require_authenticated": True,
            "trusted_producers": ["code-sensei"],
            "trusted_builders": ["builder-ci"],
            "allowed_attestation_prefixes": ["attest://"],
        }
        build_receipt = {
            "schema": "sensei.code.build-receipt/1.0",
            "producer": "code-sensei",
            "operation_id": "op-portable-1",
            "receipt_id": "br-001",
            "plan_sha256": "7" * 64,
            "revision": "2" * 40,
            "scope": "story",
            "stage": "pre_merge",
            "repository": "malsabbagh/notes-example",
            "base_commit": "1" * 40,
            "commit": "2" * 40,
            "tree": "3" * 40,
            "diff_sha256": "4" * 64,
            "recipe_sha256": "5" * 64,
            "materials_sha256": "6" * 64,
            "builder_id": "builder-ci",
            "builder_profile": "release-v1",
            "platform": "linux/amd64",
            "output_kind": "container_image",
            "digest_algorithm": "sha256",
            "digest_scope": "image_config",
            "output_sha256": artifact_sha,
            "authenticated": True,
            "attestation_ref": "attest://ci/run/1",
            "created_at": "2026-12-21T00:00:00Z",
        }

        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            plan_path = root / "plan.json"
            v1_candidate = {
                "schema": "sensei.candidate/1.0",
                "repository": str(root / "virtual-ws-a"),
                "base_commit": "1" * 40,
                "commit": "2" * 40,
                "tree": "3" * 40,
                "diff_sha256": "4" * 64,
                "dirty": False,
                "untracked_sha256": normalized_sha([]),
                "fixture_sha256": normalized_sha({}),
                "environment_sha256": "9" * 64,
            }
            _, plan_dict, plan_sha = bind_plan(
                oracle_bytes,
                oracle_sha,
                obligation_id="OBL-S1-A",
                scope="story",
                stage="pre_merge",
                run_key="portable-run-1",
                subject=subject,
                profile_id="fixture-double/1",
                candidate_obj=v1_candidate,
                task_id="task-8",
                suite="notes-core",
                out_path=str(plan_path),
            )
            plan_obj = json.loads(plan_path.read_bytes())
            plan_obj["operation_id"] = "op-portable-1"
            plan_obj["artifact"] = {
                "kind": "container_image",
                "os_arch": "linux/amd64",
                "algorithm": "sha256",
                "digest_scope": "image_config",
                "observed_artifact_sha256": artifact_sha,
                "reason": None,
                "image_details": None,
            }
            plan_obj["checks"][0]["setup"]["fixture_mode"] = "pass"
            plan_bytes = canon(plan_obj)
            plan_path.write_bytes(plan_bytes)
            plan_sha = sha256_bytes(plan_bytes)

            bundle_dir = root / "bundle"
            receipt, exit_code = evidence.run_v2_plan(str(plan_path), plan_sha, str(bundle_dir))
            self.assertEqual(exit_code, 0)
            self.assertEqual(receipt["verdict"], "passed")

            fixture_sha = (
                normalized_sha(plan_obj["fixture_digests"])
                if plan_obj.get("fixture_digests")
                else normalized_sha({})
            )
            cand_v2 = portable.build_candidate_v2(
                source_subject=portable.build_source_subject(
                    repository_id="malsabbagh/notes-example",
                    base_commit="1" * 40,
                    merge_base_commit="1" * 40,
                    commit="2" * 40,
                    tree="3" * 40,
                    diff_sha256="4" * 64,
                ),
                verification_contract=portable.build_verification_contract(
                    policy_sha256=normalized_sha(trusted_policy),
                    suite_id="notes-core",
                    oracle_sha256=oracle_sha,
                    fixture_sha256=fixture_sha,
                    required_roles=("code", "qa"),
                ),
                execution_binding=portable.build_execution_binding(
                    component="qa",
                    execution_id="exec-portable-1",
                    workspace_digest=portable.compute_workspace_digest("/virtual/ws-a"),
                    environment_sha256=plan_obj["environment_sha256"],
                    tool_version="2.0.0a1",
                    generation_profile="fixture-double/1",
                ),
            )

            # Full verified export + verify-export + gate.
            export_dir = root / "export-ok"
            export_bytes, export_obj, _, report_obj = evidence.export_v2(
                str(bundle_dir),
                str(export_dir),
                build_receipt=build_receipt,
                trusted_policy=trusted_policy,
                expected_subject=expected_subject,
                expected_stage="pre_merge",
                expected_operation="op-portable-1",
            )
            export_sha = sha256_bytes(export_bytes)
            evidence.verify_export_v2(
                str(export_dir / "export.json"),
                export_sha,
                str(bundle_dir),
                build_receipt=build_receipt,
                trusted_policy=trusted_policy,
                expected_subject=expected_subject,
            )
            gate = evidence.gate_v2(report_obj, require_lineage=True)
            self.assertEqual(gate["exit_code"], 0)
            self.assertEqual(export_obj["lineage_status"], "verified")

            # Bounded refusal on 17 top-level refs (16 accepted / 17 refused).
            def _dep(i):
                return {
                    "role": f"dep-{i}",
                    "producer": "qasensei",
                    "media_type": "application/json",
                    "locator": f"deps/d{i}.json",
                    "bytes": 1,
                    "sha256": "b" * 64,
                }

            ok_16_dir = root / "export-16"
            evidence.export_v2(
                str(bundle_dir),
                str(ok_16_dir),
                extra_dependencies=[_dep(i) for i in range(12)],
            )
            with self.assertRaises(QAError) as ctx:
                evidence.export_v2(
                    str(bundle_dir),
                    str(root / "export-17"),
                    extra_dependencies=[_dep(i) for i in range(13)],
                )
            self.assertEqual(ctx.exception.code, "top_level_ref_limit_exceeded")

            # Relocate bundle and delete original path; offline verification still succeeds.
            relocated = root / "relocated-v2"
            shutil.copytree(bundle_dir, relocated)
            shutil.rmtree(bundle_dir)

            summary = portable.verify_portable_qa_bundle(
                str(relocated),
                cand_v2,
                expected_portable_identity_sha256=cand_v2["portable_identity_sha256"],
                expected_oracle_sha256=oracle_sha,
                expected_workspace_digest=cand_v2["execution_binding"]["workspace_digest"],
                expected_execution_id="exec-portable-1",
                build_receipt=build_receipt,
                trusted_policy=trusted_policy,
                expected_subject=expected_subject,
                require_verified_lineage=True,
            )
            self.assertTrue(summary["binding_pinned"])
            self.assertFalse(summary["delivery_authorized"])
            self.assertIsNone(summary["publication"])
            self.assertEqual(summary["fabricated_passes"], 0)
            self.assertEqual(summary["lineage_status"], "verified")
            self.assertTrue(summary["lineage_verified"])
            self.assertEqual(summary["verdict"], "passed")

            # Without caller workspace/execution pins, binding_pinned is explicitly False.
            summary_unpinned = portable.verify_portable_qa_bundle(
                str(relocated),
                cand_v2,
                expected_portable_identity_sha256=cand_v2["portable_identity_sha256"],
                expected_oracle_sha256=oracle_sha,
            )
            self.assertFalse(summary_unpinned["binding_pinned"])

            # Refuse mismatched workspace_digest / execution_id pins.
            for bad_pin in (
                {"expected_workspace_digest": "0" * 64},
                {"expected_execution_id": "exec-other"},
            ):
                with self.subTest(bad_binding_pin=bad_pin):
                    with self.assertRaises(QAError) as ctx:
                        portable.verify_portable_qa_bundle(str(relocated), cand_v2, **bad_pin)
                    self.assertEqual(ctx.exception.code, "execution_binding_mismatch")

            # Refuse mismatched oracle against bundle.
            bad_oracle_cand = portable.build_candidate_v2(
                source_subject=cand_v2["source_subject"],
                verification_contract=portable.build_verification_contract(
                    policy_sha256=cand_v2["verification_contract"]["policy_sha256"],
                    suite_id="notes-core",
                    oracle_sha256="0" * 64,
                    fixture_sha256=fixture_sha,
                    required_roles=("code", "qa"),
                ),
                execution_binding=cand_v2["execution_binding"],
            )
            with self.assertRaises(QAError) as ctx:
                portable.verify_portable_qa_bundle(str(relocated), bad_oracle_cand)
            self.assertEqual(ctx.exception.code, "oracle_mismatch")

            # Refuse execution_binding.environment_sha256 drift against bundle plan.
            bad_env_cand = portable.build_candidate_v2(
                source_subject=cand_v2["source_subject"],
                verification_contract=cand_v2["verification_contract"],
                execution_binding=portable.build_execution_binding(
                    component="qa",
                    execution_id="exec-portable-1",
                    workspace_digest=cand_v2["execution_binding"]["workspace_digest"],
                    environment_sha256="f" * 64,
                    tool_version="2.0.0a1",
                    generation_profile="fixture-double/1",
                ),
            )
            with self.assertRaises(QAError) as ctx:
                portable.verify_portable_qa_bundle(
                    str(relocated),
                    bad_env_cand,
                    build_receipt=build_receipt,
                    trusted_policy=trusted_policy,
                    expected_subject=expected_subject,
                    require_verified_lineage=True,
                )
            self.assertEqual(ctx.exception.code, "execution_binding_mismatch")

            # Refuse unverified evidence (missing receipt, untrusted producer, wrong output digest, wrong stage).
            with self.assertRaises(QAError) as ctx:
                portable.verify_portable_qa_bundle(
                    str(relocated),
                    cand_v2,
                    build_receipt=None,
                    trusted_policy=trusted_policy,
                    expected_subject=expected_subject,
                    require_verified_lineage=True,
                )
            self.assertEqual(ctx.exception.code, "unverified_evidence")

            for bad_receipt in (
                {**build_receipt, "producer": "untrusted"},
                {**build_receipt, "output_sha256": "f" * 64},
                {**build_receipt, "stage": "landed"},
            ):
                with self.subTest(bad_receipt=bad_receipt["producer"] + bad_receipt["stage"]):
                    with self.assertRaises(QAError) as ctx:
                        portable.verify_portable_qa_bundle(
                            str(relocated),
                            cand_v2,
                            build_receipt=bad_receipt,
                            trusted_policy=trusted_policy,
                            expected_subject=expected_subject,
                            require_verified_lineage=True,
                        )
                    self.assertEqual(ctx.exception.code, "unverified_evidence")

            # Refuse tampered export digest.
            with self.assertRaises(QAError) as ctx:
                evidence.verify_export_v2(
                    str(export_dir / "export.json"),
                    "0" * 64,
                    str(relocated),
                )
            self.assertEqual(ctx.exception.code, "export_sha256_mismatch")

            # Refuse unfinished bundle (missing COMPLETE).
            unfinished = root / "unfinished-v2"
            shutil.copytree(relocated, unfinished)
            (unfinished / "COMPLETE").unlink()
            with self.assertRaises(QAError) as ctx:
                portable.verify_portable_qa_bundle(str(unfinished), cand_v2)
            self.assertEqual(ctx.exception.code, "unfinished_bundle")

            # Refuse tampered evidence stream inside bundle.
            tampered = root / "tampered-v2"
            shutil.copytree(relocated, tampered)
            first_log = next((tampered / "evidence").iterdir())
            first_log.write_bytes(b"tampered\n")
            with self.assertRaises(QAError) as ctx:
                portable.verify_portable_qa_bundle(str(tampered), cand_v2)
            self.assertEqual(ctx.exception.code, "artifact_mismatch")

            # Refuse absent required capture when require_verified_lineage=True.
            cap_plan_path = root / "cap-plan.json"
            cap_plan = copy.deepcopy(plan_obj)
            cap_plan["declared_captures"] = [
                {
                    "capture_id": "req-cap",
                    "role": "screenshot",
                    "rel_path": "req.png",
                    "media_type": "image/png",
                    "size": 10,
                    "sha256": "c" * 64,
                    "optional": False,
                }
            ]
            cap_plan_bytes = canon(cap_plan)
            cap_plan_path.write_bytes(cap_plan_bytes)
            cap_bundle = root / "cap-bundle"
            _, cap_exit = evidence.run_v2_plan(
                str(cap_plan_path),
                sha256_bytes(cap_plan_bytes),
                str(cap_bundle),
            )
            self.assertEqual(cap_exit, 0)
            with self.assertRaises(QAError) as ctx:
                portable.verify_portable_qa_bundle(
                    str(cap_bundle),
                    cand_v2,
                    build_receipt=build_receipt,
                    trusted_policy=trusted_policy,
                    expected_subject=expected_subject,
                    require_verified_lineage=True,
                )
            self.assertEqual(ctx.exception.code, "unverified_evidence")


if __name__ == "__main__":
    unittest.main()
