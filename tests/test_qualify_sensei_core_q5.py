"""Unit, pin-verification, effect-gate, and schema conformance tests for tests/qualify_sensei_core_q5.py."""
from __future__ import annotations

import argparse
from base64 import urlsafe_b64encode
from copy import deepcopy
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
import venv
import zipfile

from qasensei_v2.architecture.retry import CLIENT_RETRY_POLICY
from qasensei_v2.architecture.retry_impact import _validate_wheel
from qasensei_v2.common import normalized_sha, sha256_bytes

REPO_ROOT = Path(__file__).resolve().parents[1]


def _load_q5():
    name = "qualify_sensei_core_q5"
    path = Path(__file__).with_name("qualify_sensei_core_q5.py")
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


q5 = _load_q5()


def _make_package_wheel(
    dest_dir: Path,
    dist_name: str,
    version: str,
    files: dict[str, bytes],
    *,
    entry_points: str | None = None,
) -> tuple[Path, str]:
    norm_dist = dist_name.replace("-", "_")
    dist_info = f"{norm_dist}-{version}.dist-info"
    contents = dict(files)
    contents[f"{dist_info}/METADATA"] = (
        f"Metadata-Version: 2.1\nName: {dist_name}\nVersion: {version}\n".encode("ascii")
    )
    contents[f"{dist_info}/WHEEL"] = (
        b"Wheel-Version: 1.0\nGenerator: q5-test\nRoot-Is-Purelib: true\nTag: py3-none-any\n"
    )
    if entry_points is not None:
        contents[f"{dist_info}/entry_points.txt"] = entry_points.encode("ascii")
    records = []
    for rel, raw in sorted(contents.items()):
        b64 = urlsafe_b64encode(hashlib.sha256(raw).digest()).rstrip(b"=").decode("ascii")
        records.append(f"{rel},sha256={b64},{len(raw)}\n")
    rec_name = f"{dist_info}/RECORD"
    contents[rec_name] = ("".join(records) + f"{rec_name},,\n").encode("ascii")
    wheel_path = dest_dir / f"{norm_dist}-{version}-py3-none-any.whl"
    with zipfile.ZipFile(wheel_path, mode="w", compression=zipfile.ZIP_DEFLATED) as zf:
        for rel, raw in sorted(contents.items()):
            info = zipfile.ZipInfo(rel, date_time=(2026, 1, 1, 0, 0, 0))
            info.external_attr = 0o644 << 16
            zf.writestr(info, raw)
    return wheel_path, sha256_bytes(wheel_path.read_bytes())


def _site_packages(venv_dir: Path) -> Path:
    py_ver = f"python{sys.version_info.major}.{sys.version_info.minor}"
    sp = venv_dir / "lib" / py_ver / "site-packages"
    sp.mkdir(parents=True, exist_ok=True)
    return sp


def _install_wheel_into_venv(venv_dir: Path, wheel_path: Path, *, write_direct_url: bool = True) -> Path:
    sp = _site_packages(venv_dir)
    wheel_sha = sha256_bytes(wheel_path.read_bytes())
    dist_info_dir = None
    with zipfile.ZipFile(wheel_path) as zf:
        for info in zf.infolist():
            if info.is_dir():
                continue
            target = sp / info.filename
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(zf.read(info))
            if info.filename.endswith(".dist-info/METADATA"):
                dist_info_dir = target.parent
    assert dist_info_dir is not None
    if write_direct_url:
        direct_url = {
            "archive_info": {"hash": f"sha256={wheel_sha}", "hashes": {"sha256": wheel_sha}},
            "url": wheel_path.resolve().as_uri(),
        }
        (dist_info_dir / "direct_url.json").write_bytes(q5.canon_lf(direct_url))
    return sp


def _write_exe(path: Path, content: str) -> None:
    path.write_text(content, encoding="utf-8")
    path.chmod(path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)


def _git_init_and_commit(repo: Path, files: dict[str, bytes]) -> tuple[str, str]:
    repo.mkdir(parents=True, exist_ok=True)
    env = {
        "PATH": os.environ.get("PATH", os.defpath),
        "LC_ALL": "C",
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_AUTHOR_NAME": "Q5 Test",
        "GIT_AUTHOR_EMAIL": "q5@example.invalid",
        "GIT_AUTHOR_DATE": "2026-12-26T00:00:00Z",
        "GIT_COMMITTER_NAME": "Q5 Test",
        "GIT_COMMITTER_EMAIL": "q5@example.invalid",
        "GIT_COMMITTER_DATE": "2026-12-26T00:00:00Z",
    }
    def run(*args: str) -> bytes:
        return subprocess.check_output(
            ["git", "-C", str(repo), "-c", "core.hooksPath=" + os.devnull, *args],
            env=env,
        )
    run("init", "-q", "-b", "main")
    for rel, raw in files.items():
        p = repo / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(raw)
    run("add", "--", ".")
    run("commit", "-qm", "init")
    commit = run("rev-parse", "HEAD").decode("ascii").strip()
    tree = run("rev-parse", "HEAD^{tree}").decode("ascii").strip()
    return commit, tree


def _sample_row(scenario: str) -> dict:
    inputs = {
        "repositories": [
            {"id": "client", "commit": "a" * 40, "tree": "b" * 40},
            {"id": "gateway", "commit": "c" * 40, "tree": "d" * 40},
            {"id": "service", "commit": "e" * 40, "tree": "f" * 40},
        ],
        "candidate": "1" * 64,
        "policy": "2" * 64,
        "scope": "3" * 64,
        "task": "4" * 64,
        "budget": "5" * 64,
        "oracle": "6" * 64,
        "toolchain": "7" * 64,
    }
    in_digest = q5.digest(inputs)
    is_num = scenario in q5.NUMERIC_SCENARIOS
    tests = sorted([q5.digest("RetryBound"), q5.digest("FinalError"), q5.digest("SuccessfulCall")]) if is_num else []
    base_mode = {
        "input_digest": in_digest,
        "decision": q5.EXPECTED_DECISIONS[scenario],
        "attempts": q5.EXPECTED_ATTEMPTS.get(scenario),
        "initial_attempts": q5.EXPECTED_INITIAL_ATTEMPTS.get(scenario),
        "findings": [],
        "tests": tests,
        "required": 3,
        "covered": 3 if is_num else (2 if scenario in ("stale_peer", "narrower_scope", "missing_component") else 0),
        "unsafe_omissions": 0,
        "scope_escapes": 0,
        "leaks": 0,
        "dispatches": 0,
        "charges": 0,
        "parse_count": 7,
        "source_bytes": 1200,
        "wire_bytes": 0,
        "work_units": 10 if is_num else 7,
        "usage_units": 0,
        "index_units": 7,
        "first_attempt_success": None,
        "repair_count": 0,
        "wall_ms": 3,
        "peak_bytes": 240_000,
        "disk_bytes": 3_200,
        "receipt": "8" * 64,
        "operation": q5.digest(["qa-sensei", scenario, in_digest]),
    }
    integrated = {
        **base_mode,
        "parse_count": 0,
        "source_bytes": 600,
        "work_units": 3 if is_num else 0,
        "index_units": 0,
        "wall_ms": 1,
        "peak_bytes": 32_000,
        "disk_bytes": 180,
    }
    return {
        "product": "qa-sensei",
        "platform": "macos" if sys.platform == "darwin" else "linux",
        "python": f"{sys.version_info.major}.{sys.version_info.minor}",
        "route": "offline",
        "scenario": scenario,
        "evidence": "installed_offline",
        "inputs": inputs,
        "standalone": base_mode,
        "integrated": integrated,
        "checks": dict.fromkeys(q5.CHECKS_ORDER, True),
        "replay": dict(q5.EFFECTS_ZERO),
        "restart": dict(q5.EFFECTS_ZERO),
    }


def _sample_full_artifacts():
    rows = sorted(
        (_sample_row(sc) for sc in q5.ALL_SCENARIOS),
        key=lambda r: (r["product"], r["platform"], r["python"], r["route"], r["scenario"]),
    )
    builds = {
        "qa-sensei": {"revision": "a" * 40, "version": "0.1.0a2", "sha256": "a" * 64},
        "sensei-core": {"revision": "b" * 40, "version": "0.1.0", "sha256": "b" * 64},
    }
    projection = {
        "snapshot_digest": "c" * 64,
        "extractions": 1,
        "readers": dict.fromkeys(q5.ALL_PRODUCTS, "verified"),
        "evidence": "installed_offline",
    }
    proof = {
        "schema": q5.PROOF_SCHEMA,
        "product": "qa-sensei",
        "qualification": 127,
        "build": q5.digest(builds["qa-sensei"]),
        "core_build": q5.digest(builds["sensei-core"]),
        "projection": q5.digest(projection),
        "evidence": "installed_offline",
        "checks": {"outside_checkout": True, "standalone_without_core": True, "explicit_opt_in": True},
        "rows": sorted(q5.digest(r) for r in rows),
        "unsupported_routes": ["api", "native_cli"],
    }
    return rows, proof, builds, projection


class QualifySenseiCoreQ5Tests(unittest.TestCase):
    def test_validate_emitted_outputs_accepts_valid_and_rejects_defects(self):
        rows, proof, builds, projection = _sample_full_artifacts()
        q5._validate_emitted_outputs(rows, proof, builds, projection)

        def mutate_and_expect(mutator):
            r, p, b, pr = deepcopy((rows, proof, builds, projection))
            mutator(r, p, b, pr)
            with self.assertRaises(AssertionError):
                q5._validate_emitted_outputs(r, p, b, pr)

        mutate_and_expect(lambda r, p, b, pr: p.update(qualification=999))
        mutate_and_expect(lambda r, p, b, pr: p.update(build="0" * 64))
        mutate_and_expect(lambda r, p, b, pr: p.update(projection="0" * 64))
        mutate_and_expect(lambda r, p, b, pr: b["qa-sensei"].update(version="0.0.0"))
        mutate_and_expect(lambda r, p, b, pr: b["qa-sensei"].update(sha256="0" * 64))
        mutate_and_expect(lambda r, p, b, pr: b["sensei-core"].update(revision="0" * 40))
        mutate_and_expect(lambda r, p, b, pr: pr.update(snapshot_digest="0" * 64))
        mutate_and_expect(lambda r, p, b, pr: pr.update(extractions=2))
        mutate_and_expect(lambda r, p, b, pr: pr["readers"].update({"review-sensei": "unverified"}))
        mutate_and_expect(lambda r, p, b, pr: p["checks"].update(standalone_without_core=False))
        mutate_and_expect(lambda r, p, b, pr: p.update(rows=["0" * 64]))
        mutate_and_expect(lambda r, p, b, pr: r[0]["checks"].update(rollback=False))
        mutate_and_expect(lambda r, p, b, pr: r[0]["integrated"].update(parse_count=99))
        mutate_and_expect(lambda r, p, b, pr: r[0]["integrated"].update(parse_count=1))
        mutate_and_expect(lambda r, p, b, pr: r[0]["integrated"].update(index_units=1))
        mutate_and_expect(lambda r, p, b, pr: r[0]["standalone"].update(input_digest="0" * 64))
        # Missing scenario / duplicate row / absent receipt
        mutate_and_expect(lambda r, p, b, pr: (r.pop(), p.update(rows=sorted(q5.digest(x) for x in r))))
        mutate_and_expect(lambda r, p, b, pr: (r.append(deepcopy(r[0])), p.update(rows=sorted(q5.digest(x) for x in r))))
        mutate_and_expect(lambda r, p, b, pr: r[0]["standalone"].update(receipt=None))
        mutate_and_expect(lambda r, p, b, pr: r[0]["integrated"].update(receipt="0" * 64))
        # Section 8 missing or regressed metrics
        for metric in ("wall_ms", "peak_bytes", "disk_bytes"):
            mutate_and_expect(lambda r, p, b, pr, m=metric: r[0]["integrated"].update({m: None}))
            mutate_and_expect(lambda r, p, b, pr, m=metric: r[0]["integrated"].update({m: r[0]["standalone"][m] + 1}))
        # All 5 nonzero replay & restart categories
        for phase in ("replay", "restart"):
            for cat in q5.EFFECT_CATEGORIES:
                mutate_and_expect(lambda r, p, b, pr, ph=phase, c=cat: r[0][ph].update({c: 1}))

    def test_validate_effect_observation_blocks_nonzero_and_unavailable_observer(self):
        good = {"observer_available": True, "effects": dict(q5.EFFECTS_ZERO)}
        self.assertEqual(q5.validate_effect_observation(good, phase="replay", scenario="feasible"), q5.EFFECTS_ZERO)

        # Unavailable / missing / malformed observers fail closed
        for bad in (
            None,
            {},
            {"observer_available": False, "effects": dict(q5.EFFECTS_ZERO)},
            {"observer_available": "yes", "effects": dict(q5.EFFECTS_ZERO)},
            {"observer_available": True, "effects": {"dispatches": 0}},
            {"observer_available": True, "effects": {**q5.EFFECTS_ZERO, "tests": True}},
            {"observer_available": True, "effects": {**q5.EFFECTS_ZERO, "writes": -1}},
        ):
            with self.subTest(bad=bad), self.assertRaises(q5.QualificationError):
                q5.validate_effect_observation(bad, phase="replay", scenario="feasible")

        # Every single one of the 5 categories blocks both replay and restart
        for phase in ("replay", "restart"):
            for cat in q5.EFFECT_CATEGORIES:
                injected = {"observer_available": True, "effects": {**q5.EFFECTS_ZERO, cat: 1}}
                with self.subTest(phase=phase, category=cat), self.assertRaises(q5.QualificationError) as ctx:
                    q5.validate_effect_observation(injected, phase=phase, scenario="feasible")
                self.assertEqual(ctx.exception.code, f"{phase}_nonzero_{cat}")

        # Nonzero dispatch_intent_writes in diagnostics also blocks replay/restart
        injected_intent = {
            "observer_available": True,
            "effects": dict(q5.EFFECTS_ZERO),
            "diagnostics": {"dispatch_calls": 0, "dispatch_intent_writes": 1},
        }
        with self.assertRaises(q5.QualificationError) as ctx:
            q5.validate_effect_observation(injected_intent, phase="replay", scenario="feasible")
        self.assertEqual(ctx.exception.code, "replay_nonzero_writes")

        # Equivalence helper requires non-null dicts with matching canonical digest and status
        self.assertTrue(q5._results_equivalent({"status": "passed", "a": 1}, {"a": 1, "status": "passed"}, expected_status="passed"))
        self.assertFalse(q5._results_equivalent({"status": "passed"}, None, expected_status="passed"))
        self.assertFalse(q5._results_equivalent(None, {"status": "passed"}, expected_status="passed"))
        self.assertFalse(q5._results_equivalent({"status": "passed"}, {"status": "failed"}, expected_status="passed"))

        # Negative decision derivation strictly validates observed status, reason, leaks, and absent hold_cp
        self.assertEqual(q5._derive_negative_decision("stale_peer", "standalone", {"status": "incomplete"}, hold_cp_exists=False), "incomplete")
        self.assertEqual(q5._derive_negative_decision("stale_peer", "integrated", {"status": "stale"}, hold_cp_exists=False), "incomplete")
        self.assertEqual(q5._derive_negative_decision("stale_peer", "integrated", {"status": "stale"}, hold_cp_exists=True), "unexpected")
        self.assertEqual(q5._derive_negative_decision("narrower_scope", "standalone", {"status": "incomplete", "reason": "missing_runtime_peer"}, hold_cp_exists=False), "incomplete")
        self.assertEqual(q5._derive_negative_decision("narrower_scope", "integrated", {"status": "denied"}, hold_cp_exists=False), "incomplete")
        self.assertEqual(q5._derive_negative_decision("unredacted_transfer", "integrated", {"status": "blocked", "leaks": 0}, hold_cp_exists=False), "blocked")
        self.assertEqual(q5._derive_negative_decision("unredacted_transfer", "integrated", {"status": "blocked", "leaks": 1}, hold_cp_exists=False), "unexpected")
        self.assertEqual(q5._derive_negative_decision("forged_approval", "standalone", {"status": "blocked"}, hold_cp_exists=False), "blocked")
        self.assertEqual(q5._derive_negative_decision("forged_approval", "integrated", {"status": "passed"}, hold_cp_exists=False), "unexpected")

    def test_verify_wheel_archive_rejects_missing_wheel_wrong_product_and_record_defects(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            # 1) Wrong METADATA Name -> wheel_product_mismatch
            wrong_prod, wrong_sha = _make_package_wheel(root, "other-pkg", "1.0.0", {"other_pkg/__init__.py": b""})
            with self.assertRaises(q5.QualificationError) as ctx:
                q5._verify_wheel_archive(wrong_prod, "qa-sensei", {"revision": "a" * 40, "version": "1.0.0", "sha256": wrong_sha})
            self.assertEqual(ctx.exception.code, "wheel_product_mismatch")

            # 2) Missing .dist-info/WHEEL -> wheel_metadata_invalid
            no_wheel_meta = root / "qa_sensei-1.0.0-py3-none-any.whl"
            meta = b"Metadata-Version: 2.1\nName: qa-sensei\nVersion: 1.0.0\n"
            rec = f"qa_sensei-1.0.0.dist-info/METADATA,sha256={urlsafe_b64encode(hashlib.sha256(meta).digest()).rstrip(b'=').decode()},{len(meta)}\nqa_sensei-1.0.0.dist-info/RECORD,,\n".encode()
            with zipfile.ZipFile(no_wheel_meta, "w") as zf:
                zf.writestr("qa_sensei-1.0.0.dist-info/METADATA", meta)
                zf.writestr("qa_sensei-1.0.0.dist-info/RECORD", rec)
            with self.assertRaises(q5.QualificationError) as ctx:
                q5._verify_wheel_archive(no_wheel_meta, "qa-sensei", {"revision": "a" * 40, "version": "1.0.0", "sha256": sha256_bytes(no_wheel_meta.read_bytes())})
            self.assertEqual(ctx.exception.code, "wheel_metadata_invalid")

            # 3) RECORD sha256 mismatch -> wheel_record_mismatch
            bad_rec = root / "qa_sensei-1.0.1-py3-none-any.whl"
            whl_meta = b"Wheel-Version: 1.0\nRoot-Is-Purelib: true\nTag: py3-none-any\n"
            meta2 = b"Metadata-Version: 2.1\nName: qa-sensei\nVersion: 1.0.1\n"
            bad_rec_bytes = (
                f"qa_sensei-1.0.1.dist-info/METADATA,sha256=AAAA,{len(meta2)}\n"
                f"qa_sensei-1.0.1.dist-info/WHEEL,sha256={urlsafe_b64encode(hashlib.sha256(whl_meta).digest()).rstrip(b'=').decode()},{len(whl_meta)}\n"
                "qa_sensei-1.0.1.dist-info/RECORD,,\n"
            ).encode()
            with zipfile.ZipFile(bad_rec, "w") as zf:
                zf.writestr("qa_sensei-1.0.1.dist-info/METADATA", meta2)
                zf.writestr("qa_sensei-1.0.1.dist-info/WHEEL", whl_meta)
                zf.writestr("qa_sensei-1.0.1.dist-info/RECORD", bad_rec_bytes)
            with self.assertRaises(q5.QualificationError) as ctx:
                q5._verify_wheel_archive(bad_rec, "qa-sensei", {"revision": "a" * 40, "version": "1.0.1", "sha256": sha256_bytes(bad_rec.read_bytes())})
            self.assertEqual(ctx.exception.code, "wheel_record_mismatch")

            # 4) Extra unrecorded member -> wheel_record_incomplete
            extra_mem = root / "qa_sensei-1.0.2-py3-none-any.whl"
            meta3 = b"Metadata-Version: 2.1\nName: qa-sensei\nVersion: 1.0.2\n"
            rec3 = (
                f"qa_sensei-1.0.2.dist-info/METADATA,sha256={urlsafe_b64encode(hashlib.sha256(meta3).digest()).rstrip(b'=').decode()},{len(meta3)}\n"
                f"qa_sensei-1.0.2.dist-info/WHEEL,sha256={urlsafe_b64encode(hashlib.sha256(whl_meta).digest()).rstrip(b'=').decode()},{len(whl_meta)}\n"
                "qa_sensei-1.0.2.dist-info/RECORD,,\n"
            ).encode()
            with zipfile.ZipFile(extra_mem, "w") as zf:
                zf.writestr("qa_sensei-1.0.2.dist-info/METADATA", meta3)
                zf.writestr("qa_sensei-1.0.2.dist-info/WHEEL", whl_meta)
                zf.writestr("qa_sensei-1.0.2.dist-info/RECORD", rec3)
                zf.writestr("sneaky.py", b"print('unrecorded')\n")
            with self.assertRaises(q5.QualificationError) as ctx:
                q5._verify_wheel_archive(extra_mem, "qa-sensei", {"revision": "a" * 40, "version": "1.0.2", "sha256": sha256_bytes(extra_mem.read_bytes())})
            self.assertEqual(ctx.exception.code, "wheel_record_incomplete")

    def test_static_probe_safety_cap_and_unsupported_checks_unit(self):
        from types import SimpleNamespace
        from qasensei_v2.architecture import retry_probe

        def transport():
            if cli.FAIL_TERMINAL:
                raise TimeoutError("terminal")
            return "ok"

        def client_invoke():
            for _ in range(130):
                try:
                    return transport()
                except TimeoutError:
                    pass
            raise TimeoutError("exhausted")

        def service_invoke():
            return client_invoke()

        def gateway_invoke():
            return service_invoke()

        gw = SimpleNamespace(gateway_invoke=gateway_invoke)
        svc = SimpleNamespace(service_invoke=service_invoke)
        cli = SimpleNamespace(client_invoke=client_invoke, transport=transport, FAIL_TERMINAL=True)
        modules = (gw, svc, cli)

        self.assertIsNone(retry_probe._exercise_static(modules, "RetryBound"))
        self.assertIsNone(sys.getprofile())
        self.assertIs(cli.FAIL_TERMINAL, True)

        for unsupported in ("NonRetryable", "RetryRecovery", "RetryJitter"):
            self.assertIsNone(retry_probe._exercise_static(modules, unsupported))

    def test_build_wheel_matches_retry_impact_wheel_validation(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            source = b"def gateway_invoke():\n    return 'ok'\n"
            wheel_path, wheel_sha = q5._build_wheel(root, "retry_gateway", source)
            raw = wheel_path.read_bytes()
            self.assertEqual(sha256_bytes(raw), wheel_sha)
            _validate_wheel(raw, "retry_gateway", sha256_bytes(source))

    def test_test_digests_and_parse_scope_helpers(self):
        obs = [
            {
                "check_id": "RetryBound", "required": True, "status": "passed",
                "attempts": 3, "error_preserved": True, "success_preserved": False,
                "layer_calls": {"gateway": 1, "service": 1, "client": 3},
            },
            {
                "check_id": "FinalError", "required": True, "status": "passed",
                "attempts": 3, "error_preserved": True, "success_preserved": False,
                "layer_calls": {"gateway": 1, "service": 1, "client": 3},
            },
            {
                "check_id": "SuccessfulCall", "required": True, "status": "passed",
                "attempts": 1, "error_preserved": False, "success_preserved": True,
                "layer_calls": {"gateway": 1, "service": 1, "client": 1},
            },
            {"check_id": "RetryJitter", "required": False, "status": "incomplete"},
        ]
        digests = q5._test_digests_from_observations(obs)
        self.assertEqual(len(digests), 3)
        self.assertEqual(digests, sorted(set(digests)))

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "a").mkdir()
            (root / "a" / "mod.py").write_text("x = 1\n", encoding="utf-8")
            (root / "a" / "doc.md").write_text("# ignored\n", encoding="utf-8")
            count, nbytes = q5._standalone_parse_scope({"a": root / "a"}, {"a": ["mod.py", "doc.md"]})
            self.assertEqual(count, 1)
            self.assertEqual(nbytes, 6)


class QualifySenseiCoreQ5PinAndGateTests(unittest.TestCase):
    """End-to-end installed-env pin verification, shared-export, partial-run, and effect-gate tests."""

    @classmethod
    def setUpClass(cls):
        cls._tmp = tempfile.TemporaryDirectory(prefix="q5-pin-tests-")
        cls.root = Path(cls._tmp.name).resolve()
        cls.wheels_dir = cls.root / "wheels"
        cls.wheels_dir.mkdir()

        probe_bytes = (REPO_ROOT / "qasensei_v2/architecture/retry_probe.py").read_bytes()
        qa_files = {
            "qasensei_v2/__init__.py": b"__version__ = '0.1.0a2'\n",
            "qasensei_v2/common.py": (
                b"import hashlib, json\n"
                b"def normalized_sha(v):\n"
                b"    return hashlib.sha256(json.dumps(v, sort_keys=True, separators=(',', ':'), ensure_ascii=True).encode('ascii')).hexdigest()\n"
            ),
            "qasensei_v2/architecture/__init__.py": b"",
            "qasensei_v2/architecture/retry.py": (
                f"CLIENT_RETRY_POLICY = {CLIENT_RETRY_POLICY!r}\n".encode("ascii")
            ),
            "qasensei_v2/architecture/retry_probe.py": probe_bytes,
        }
        core_files = {
            "sensei_core/__init__.py": b"__version__ = '0.1.0'\n",
        }
        cls.qa_wheel, cls.qa_sha = _make_package_wheel(cls.wheels_dir, "qa-sensei", "0.1.0a2", qa_files)
        cls.core_wheel, cls.core_sha = _make_package_wheel(cls.wheels_dir, "sensei-core", "0.1.0", core_files)
        cls.alt_qa_wheel, cls.alt_qa_sha = _make_package_wheel(
            cls.wheels_dir, "qa-sensei", "0.1.0a3", {**qa_files, "qasensei_v2/__init__.py": b"__version__ = '0.1.0a3'\n"}
        )

        # Create real isolated venvs outside REPO_ROOT
        cls.standalone_venv = cls.root / "standalone-venv"
        cls.integrated_venv = cls.root / "integrated-venv"
        venv.create(cls.standalone_venv, with_pip=False)
        venv.create(cls.integrated_venv, with_pip=False)

        _install_wheel_into_venv(cls.standalone_venv, cls.qa_wheel)
        _install_wheel_into_venv(cls.integrated_venv, cls.qa_wheel)
        _install_wheel_into_venv(cls.integrated_venv, cls.core_wheel)

        # Real qa-sensei CLI wrapper that executes real qasensei:main from REPO_ROOT for snapshot-preview
        qa_cli_script = (
            f"#!{sys.executable}\n"
            f"import sys; sys.path.insert(0, {str(REPO_ROOT)!r})\n"
            "from qasensei import main\n"
            "raise SystemExit(main(sys.argv[1:]))\n"
        )
        _write_exe(cls.standalone_venv / "bin/qa-sensei", qa_cli_script)
        _write_exe(cls.integrated_venv / "bin/qa-sensei", qa_cli_script)
        _write_exe(cls.integrated_venv / "bin/sensei-core", f"#!{sys.executable}\nprint('0.1.0')\n")

        cls.standalone_py = cls.standalone_venv / "bin/python"
        cls.integrated_py = cls.integrated_venv / "bin/python"

        # Create a real shared-export-dir with live Git repo repos/app + valid sensei.knowledge/1 snapshot
        cls.shared_dir = cls.root / "shared-export"
        cls.shared_dir.mkdir()
        app_repo = cls.shared_dir / "repos/app"
        app_src = b"def app_entry():\n    return 3\n"
        app_commit, app_tree = _git_init_and_commit(app_repo, {"app.py": app_src})
        app_blob = hashlib.sha1(f"blob {len(app_src)}\0".encode("ascii") + app_src).hexdigest()

        cls.baseline_doc = {
            "approved_by": "Architecture Board",
            "exceptions": [],
            "modules": [{"module_id": "app", "paths": ["*.py"], "repo_id": "app"}],
            "project_id": "sensei-shared-projection",
            "repositories": [{"default_ref": "refs/heads/main", "repo_id": "app"}],
            "revision": "shared-v1",
            "rules": [],
            "schema": "architecture-baseline/v1",
        }
        cls.policy_digest = q5.digest(cls.baseline_doc)
        paths = {"app": ["app.py"]}
        scope_digest = q5.digest(paths)
        fact_body = {
            "repo": "app",
            "path": "app.py",
            "blob": app_blob,
            "start": 1,
            "end": 2,
            "kind": "symbol",
            "subject": "app_entry",
            "target": "",
            "origin": "observed",
            "confidence": "exact",
            "evidence_digest": sha256_bytes(app_src),
        }
        fact = {**fact_body, "id": q5.digest(fact_body)}
        snap_body = {
            "schema": "sensei.knowledge/1",
            "producer": "sensei-core",
            "extractor": "python-ast.v1",
            "scope_digest": scope_digest,
            "policy_digest": cls.policy_digest,
            "repositories": [{"id": "app", "commit": app_commit, "tree": app_tree}],
            "coverage": "complete",
            "redaction": "passed",
            "omissions": 0,
            "facts": [fact],
        }
        cls.snap_digest = q5.digest(snap_body)
        cls.snapshot_doc = {**snap_body, "digest": cls.snap_digest}
        cls.grant_doc = {
            "producer": "sensei-core",
            "extractor": "python-ast.v1",
            "scope_digest": scope_digest,
            "policy_digest": cls.policy_digest,
            "repositories": [{"id": "app", "commit": app_commit, "tree": app_tree}],
            "paths": paths,
            "snapshot_digest": cls.snap_digest,
        }
        cls.projection_doc = {
            "snapshot_digest": cls.snap_digest,
            "extractions": 1,
            "readers": dict.fromkeys(q5.ALL_PRODUCTS, "verified"),
            "evidence": "installed_offline",
        }
        baseline_raw = q5.canon_lf(cls.baseline_doc)
        grant_raw = q5.canon_lf(cls.grant_doc)
        snapshot_raw = q5.canon_lf(cls.snapshot_doc)
        proj_raw = q5.canon_lf(cls.projection_doc)
        cls.manifest_doc = {
            "schema": "sensei.shared-export/1",
            "policy_digest": cls.policy_digest,
            "snapshot_digest": cls.snap_digest,
            "extractions": 1,
            "baseline_sha256": sha256_bytes(baseline_raw),
            "grant_sha256": sha256_bytes(grant_raw),
            "snapshot_sha256": sha256_bytes(snapshot_raw),
            "projection_sha256": sha256_bytes(proj_raw),
        }
        (cls.shared_dir / "baseline.json").write_bytes(baseline_raw)
        (cls.shared_dir / "grant.json").write_bytes(grant_raw)
        (cls.shared_dir / "snapshot.json").write_bytes(snapshot_raw)
        (cls.shared_dir / "projection.json").write_bytes(proj_raw)
        (cls.shared_dir / "manifest.json").write_bytes(q5.canon_lf(cls.manifest_doc))

        # Minimal valid scenario manifest for qualify() orchestration tests
        cls.scenario_manifest_doc = {
            "schema": "sensei.shared-scenario/1",
            "scenarios": {
                sc: {
                    "input_digest": q5.digest({"scenario": sc}),
                    "inputs": _sample_row(sc)["inputs"],
                    "negative_variant": (
                        {"canary": "alice@example.invalid", "opaque_canary": "tok-opaque-99"}
                        if sc == "unredacted_transfer"
                        else {}
                    ),
                }
                for sc in q5.ALL_SCENARIOS
            },
        }
        cls.builds_doc = {
            "qa-sensei": {"revision": "a" * 40, "version": "0.1.0a2", "sha256": cls.qa_sha},
            "sensei-core": {"revision": "b" * 40, "version": "0.1.0", "sha256": cls.core_sha},
        }

    @classmethod
    def tearDownClass(cls):
        cls._tmp.cleanup()

    def _make_run_dir(self, *, builds=None, projection=None, shared_dir=None, scenarios=None, skip_core5=False, include_proof=True):
        td = Path(self.enterContext(tempfile.TemporaryDirectory(prefix="q5-case-"))).resolve()
        builds_path = td / "builds.json"
        builds_path.write_bytes(q5.canon_lf(builds if builds is not None else self.builds_doc))
        proj_path = td / "projection.json"
        proj_path.write_bytes(q5.canon_lf(projection if projection is not None else self.projection_doc))
        man_path = td / "scenario-manifest.json"
        man_path.write_bytes(q5.canon_lf(self.scenario_manifest_doc))
        out_rows = td / "rows.json"
        out_report = td / "report.json"
        out_proof = (td / "proof.json") if include_proof else None
        args = argparse.Namespace(
            qa_wheel=self.qa_wheel,
            core_wheel=self.core_wheel,
            builds=builds_path,
            projection=proj_path,
            scenario_manifest=man_path,
            standalone_python=self.standalone_py,
            integrated_python=self.integrated_py,
            out_rows=out_rows,
            out_report=out_report,
            out_proof=out_proof,
            shared_export_dir=shared_dir,
            scenarios=scenarios,
            work_dir=None,
            skip_core5_suite=skip_core5,
        )
        return td, args

    def _patch_execution_for_gate_tests(self, *, receipt_override="__UNSET__"):
        """Patch only scenario execution + core5 runner; keep ALL pin, wheel, env, shared-export, effect, and proof checks REAL."""
        def fake_numeric(*, scenario, effect_observer_hook=None, **kwargs):
            row = _sample_row(scenario)
            rep_raw = q5._apply_observer_hook(
                effect_observer_hook, scenario, "replay",
                {"observer_available": True, "effects": dict(q5.EFFECTS_ZERO)},
            )
            row["replay"] = q5.validate_effect_observation(rep_raw, phase="replay", scenario=scenario)
            rest_raw = q5._apply_observer_hook(
                effect_observer_hook, scenario, "restart",
                {"observer_available": True, "effects": dict(q5.EFFECTS_ZERO)},
            )
            row["restart"] = q5.validate_effect_observation(rest_raw, phase="restart", scenario=scenario)
            if receipt_override != "__UNSET__":
                row["integrated"]["receipt"] = receipt_override
            core_row = {k: v for k, v in row.items() if k not in ("product", "platform", "python", "route")}
            return core_row, {"scenario": scenario}

        def fake_negative(*, scenario, effect_observer_hook=None, **kwargs):
            return fake_numeric(scenario=scenario, effect_observer_hook=effect_observer_hook, **kwargs)

        fake_privacy = {
            "unredacted_refused": True,
            "api_loopback_ok": True,
            "leaks": 0,
            "native_cli_privacy_refused": {"codex": True, "gemini-cli": True, "muse": True},
            "native_cli_launches": 0,
            "muse_standalone_refused": True,
        }
        fake_core5 = {
            "exit_code": 0, "tests_run": 12, "skipped": 0, "failures": 0, "errors": 0,
            "passed": True, "installed_qa_verified": True, "summary_line": "Ran 12 tests (skipped=0)",
        }
        return (
            patch.object(q5, "_run_numeric_scenario", side_effect=fake_numeric),
            patch.object(q5, "_run_negative_scenario", side_effect=fake_negative),
            patch.object(q5, "_verify_privacy_and_routes", return_value=fake_privacy),
            patch.object(q5, "_run_core5_suite", return_value=fake_core5),
        )

    def test_full_positive_control_with_shared_export_emits_proof_atomically(self):
        _, args = self._make_run_dir(shared_dir=self.shared_dir)
        p1, p2, p3, p4 = self._patch_execution_for_gate_tests()
        with p1, p2, p3, p4:
            res = q5.qualify(args)
        self.assertEqual(res["status"], "passed")
        self.assertTrue(res["proof_written"])
        self.assertEqual(res["rows_count"], 8)
        self.assertTrue(args.out_proof.is_file())
        self.assertTrue(args.out_rows.is_file())
        self.assertTrue(args.out_report.is_file())
        self.assertTrue(res["shared_export"]["verified"])
        self.assertEqual(res["shared_export"]["policy_digest"], self.policy_digest)
        proof = json.loads(args.out_proof.read_bytes())
        rows = json.loads(args.out_rows.read_bytes())
        q5._validate_emitted_outputs(rows, proof, self.builds_doc, self.projection_doc)

    def test_one_wrong_pin_at_a_time_blocks_proof_and_cleans_stale_proof(self):
        def run_expect_block(mutator, expected_codes):
            td, args = self._make_run_dir(shared_dir=self.shared_dir)
            # Plant stale proof & stale rows before running
            args.out_proof.write_text("STALE_PROOF", encoding="utf-8")
            args.out_rows.write_text("STALE_ROWS", encoding="utf-8")
            mutator(td, args)
            p1, p2, p3, p4 = self._patch_execution_for_gate_tests()
            with p1, p2, p3, p4:
                res = q5.qualify(args)
            self.assertEqual(res["status"], "failed", res)
            self.assertFalse(res["proof_written"], res)
            self.assertFalse(args.out_proof.exists(), "stale proof must be unlinked and never promoted")
            self.assertFalse(args.out_rows.exists(), "stale rows must be unlinked on failure")
            self.assertTrue(args.out_report.is_file(), "diagnostic report must be written on failure")
            report = json.loads(args.out_report.read_bytes())
            self.assertFalse(report["proof_written"])
            self.assertTrue(
                any(code in expected_codes for code in res["failure_reasons"]),
                f"expected one of {expected_codes}, got {res['failure_reasons']}",
            )

        # 1) Wrong QA wheel SHA
        def wrong_qa_sha(td, args):
            b = deepcopy(self.builds_doc)
            b["qa-sensei"]["sha256"] = "1" * 64
            args.builds.write_bytes(q5.canon_lf(b))
        run_expect_block(wrong_qa_sha, {"wheel_digest_mismatch"})

        # 2) Wrong Core wheel SHA
        def wrong_core_sha(td, args):
            b = deepcopy(self.builds_doc)
            b["sensei-core"]["sha256"] = "2" * 64
            args.builds.write_bytes(q5.canon_lf(b))
        run_expect_block(wrong_core_sha, {"wheel_digest_mismatch"})

        # 3) Placeholder version 0.0.0 & zero hash
        def placeholder_ver(td, args):
            b = deepcopy(self.builds_doc)
            b["qa-sensei"]["version"] = "0.0.0"
            args.builds.write_bytes(q5.canon_lf(b))
        run_expect_block(placeholder_ver, {"invalid_build_version"})

        def zero_sha(td, args):
            b = deepcopy(self.builds_doc)
            b["sensei-core"]["sha256"] = "0" * 64
            args.builds.write_bytes(q5.canon_lf(b))
        run_expect_block(zero_sha, {"invalid_build_sha256"})

        # 4) Tampered installed member byte in standalone venv AND integrated venv (Core member byte)
        def tampered_member_byte(td, args):
            tampered_venv = td / "tampered-standalone"
            venv.create(tampered_venv, with_pip=False)
            sp = _install_wheel_into_venv(tampered_venv, self.qa_wheel)
            _write_exe(tampered_venv / "bin/qa-sensei", f"#!{sys.executable}\n")
            init_py = sp / "qasensei_v2/__init__.py"
            init_py.write_bytes(init_py.read_bytes() + b"# tampered\n")
            args.standalone_python = tampered_venv / "bin/python"
        run_expect_block(tampered_member_byte, {"record_integrity_failed", "wheel_binding_failed"})

        def tampered_core_member_byte(td, args):
            tampered_venv = td / "tampered-integrated"
            venv.create(tampered_venv, with_pip=False)
            _install_wheel_into_venv(tampered_venv, self.qa_wheel)
            sp = _install_wheel_into_venv(tampered_venv, self.core_wheel)
            _write_exe(tampered_venv / "bin/qa-sensei", f"#!{sys.executable}\n")
            _write_exe(tampered_venv / "bin/sensei-core", f"#!{sys.executable}\n")
            init_py = sp / "sensei_core/__init__.py"
            init_py.write_bytes(init_py.read_bytes() + b"# tampered\n")
            args.integrated_python = tampered_venv / "bin/python"
        run_expect_block(tampered_core_member_byte, {"record_integrity_failed", "wheel_binding_failed"})

        # 5) Editable / checkout import
        def editable_checkout_import(td, args):
            ed_venv = td / "editable-venv"
            venv.create(ed_venv, with_pip=False)
            sp = _site_packages(ed_venv)
            (sp / "editable_qa.pth").write_text(str(REPO_ROOT) + "\n", encoding="utf-8")
            _write_exe(ed_venv / "bin/qa-sensei", f"#!{sys.executable}\n")
            args.standalone_python = ed_venv / "bin/python"
        run_expect_block(editable_checkout_import, {"editable_or_checkout_import", "installed_env_check_failed"})

        # 6) Standalone with Core installed
        def standalone_with_core(td, args):
            bad_venv = td / "standalone-with-core"
            venv.create(bad_venv, with_pip=False)
            _install_wheel_into_venv(bad_venv, self.qa_wheel)
            _install_wheel_into_venv(bad_venv, self.core_wheel)
            _write_exe(bad_venv / "bin/qa-sensei", f"#!{sys.executable}\n")
            args.standalone_python = bad_venv / "bin/python"
        run_expect_block(standalone_with_core, {"standalone_core_present"})

        # 7) Swapped environments (integrated passed as standalone, standalone passed as integrated)
        def swapped_envs(td, args):
            args.standalone_python, args.integrated_python = args.integrated_python, args.standalone_python
        run_expect_block(swapped_envs, {"missing_installed_executable", "standalone_core_present", "integrated_core_missing"})

        # 8) Wrong projection digest (all-zero digest and mismatched digest)
        def zero_projection_digest(td, args):
            pr = deepcopy(self.projection_doc)
            pr["snapshot_digest"] = "0" * 64
            args.projection.write_bytes(q5.canon_lf(pr))
        run_expect_block(zero_projection_digest, {"projection_zero_or_invalid_digest"})

        def wrong_projection_digest(td, args):
            pr = deepcopy(self.projection_doc)
            pr["snapshot_digest"] = "f" * 64
            args.projection.write_bytes(q5.canon_lf(pr))
        run_expect_block(wrong_projection_digest, {"shared_export_snapshot_mismatch"})

        # 9) Wrong shared-export policy digest
        def wrong_shared_policy(td, args):
            bad_shared = td / "bad-shared-export"
            shutil.copytree(self.shared_dir, bad_shared)
            bad_base = {**self.baseline_doc, "revision": "shared-v2-tampered"}
            (bad_shared / "baseline.json").write_bytes(q5.canon_lf(bad_base))
            args.shared_export_dir = bad_shared
        run_expect_block(wrong_shared_policy, {"shared_export_policy_mismatch"})

        # 10) Tampered live Git repos/app file in shared-export-dir caught by QA's real reader
        def tampered_shared_repo(td, args):
            bad_shared = td / "tampered-repo-export"
            shutil.copytree(self.shared_dir, bad_shared)
            (bad_shared / "repos/app/app.py").write_bytes(b"def app_entry():\n    return 999\n")
            args.shared_export_dir = bad_shared
        run_expect_block(tampered_shared_repo, {"shared_export_reader_refused"})

    def test_partial_skip_and_absent_receipt_refuse_proof_and_leave_diagnostic_report(self):
        cases = (
            ("scenarios_feasible", dict(scenarios="feasible", skip_core5=False), "partial_scenario_selection"),
            ("skip_core5", dict(scenarios=None, skip_core5=True), "core5_suite_skipped"),
            ("both_partial_and_skip", dict(scenarios="feasible", skip_core5=True), "partial_scenario_selection"),
        )
        for label, opts, expected_code in cases:
            with self.subTest(case=label):
                _, args = self._make_run_dir(**opts)
                args.out_proof.write_text("STALE_PROOF", encoding="utf-8")
                res = q5.qualify(args)
                self.assertEqual(res["status"], "failed")
                self.assertFalse(res["proof_written"])
                self.assertIn(expected_code, res["failure_reasons"])
                self.assertFalse(args.out_proof.exists())
                self.assertTrue(args.out_report.is_file())

        # Absent receipt on a scenario blocks proof promotion & cleans stale proof
        _, args = self._make_run_dir()
        args.out_proof.write_text("STALE_PROOF", encoding="utf-8")
        p1, p2, p3, p4 = self._patch_execution_for_gate_tests(receipt_override=None)
        with p1, p2, p3, p4:
            res = q5.qualify(args)
        self.assertEqual(res["status"], "failed")
        self.assertFalse(res["proof_written"])
        self.assertFalse(args.out_proof.exists())
        self.assertIn("output_validation_failed", res["failure_reasons"])

        # Partial diagnostic dry-run WITHOUT --out-proof allowed, ZERO proof file created
        _, args = self._make_run_dir(scenarios="feasible", skip_core5=True, include_proof=False)
        p1, p2, p3, p4 = self._patch_execution_for_gate_tests()
        with p1, p2, p3, p4:
            res = q5.qualify(args)
        self.assertEqual(res["status"], "diagnostic_partial")
        self.assertFalse(res["proof_written"])
        self.assertIsNone(res["proof_sha256"])
        self.assertTrue(args.out_report.is_file())

    def test_all_five_nonzero_effect_controls_and_unavailable_observer_block_promotion(self):
        # 1) All 5 categories for BOTH replay and restart
        for target_phase in ("replay", "restart"):
            for category in q5.EFFECT_CATEGORIES:
                with self.subTest(phase=target_phase, category=category):
                    _, args = self._make_run_dir()
                    args.out_proof.write_text("STALE_PROOF", encoding="utf-8")

                    def inject(sc, phase, obs, tp=target_phase, cat=category):
                        if sc == "feasible" and phase == tp:
                            return {"observer_available": True, "effects": {**q5.EFFECTS_ZERO, cat: 1}}
                        return obs

                    p1, p2, p3, p4 = self._patch_execution_for_gate_tests()
                    with p1, p2, p3, p4:
                        res = q5.qualify(args, effect_observer_hook=inject)
                    self.assertEqual(res["status"], "failed")
                    self.assertFalse(res["proof_written"])
                    self.assertFalse(args.out_proof.exists())
                    self.assertIn(f"{target_phase}_nonzero_{category}", res["failure_reasons"])
                    self.assertTrue(args.out_report.is_file())

        # 2) Unavailable observer (False, None, exception) blocks promotion
        for label, hook in (
            ("observer_false", lambda sc, ph, obs: {"observer_available": False, "effects": dict(q5.EFFECTS_ZERO)} if sc == "feasible" and ph == "replay" else obs),
            ("observer_none", lambda sc, ph, obs: None if sc == "feasible" and ph == "restart" else obs),
            ("observer_raises", lambda sc, ph, obs: (_ for _ in ()).throw(RuntimeError("observer crashed")) if sc == "feasible" and ph == "replay" else obs),
        ):
            with self.subTest(unavailable=label):
                _, args = self._make_run_dir()
                args.out_proof.write_text("STALE_PROOF", encoding="utf-8")
                p1, p2, p3, p4 = self._patch_execution_for_gate_tests()
                with p1, p2, p3, p4:
                    res = q5.qualify(args, effect_observer_hook=hook)
                self.assertEqual(res["status"], "failed")
                self.assertFalse(res["proof_written"])
                self.assertFalse(args.out_proof.exists())
                self.assertTrue(args.out_report.is_file())


if __name__ == "__main__":
    unittest.main()
