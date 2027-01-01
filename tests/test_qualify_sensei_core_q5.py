"""Unit and schema conformance tests for tests/qualify_sensei_core_q5.py."""
from copy import deepcopy
import importlib.util
from pathlib import Path
import sys
import tempfile
import unittest

from qasensei_v2.architecture.retry_impact import _validate_wheel
from qasensei_v2.common import sha256_bytes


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


class QualifySenseiCoreQ5Tests(unittest.TestCase):
    def _sample_artifacts(self):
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
        tests = sorted([q5.digest("RetryBound"), q5.digest("FinalError"), q5.digest("SuccessfulCall")])
        base_mode = {
            "input_digest": in_digest,
            "decision": "passed",
            "attempts": 3,
            "initial_attempts": 9,
            "findings": [],
            "tests": tests,
            "required": 3,
            "covered": 3,
            "unsafe_omissions": 0,
            "scope_escapes": 0,
            "leaks": 0,
            "dispatches": 0,
            "charges": 0,
            "parse_count": 7,
            "source_bytes": 1200,
            "wire_bytes": 0,
            "work_units": 10,
            "usage_units": 0,
            "index_units": 7,
            "first_attempt_success": None,
            "repair_count": 0,
            "wall_ms": None,
            "peak_bytes": None,
            "disk_bytes": None,
            "receipt": "8" * 64,
            "operation": "9" * 64,
        }
        integrated = {**base_mode, "parse_count": 0, "source_bytes": 600, "work_units": 3, "index_units": 0}
        row = {
            "product": "qa-sensei",
            "platform": "macos",
            "python": "3.14",
            "route": "offline",
            "scenario": "feasible",
            "evidence": "installed_offline",
            "inputs": inputs,
            "standalone": base_mode,
            "integrated": integrated,
            "checks": dict.fromkeys(q5.CHECKS_ORDER, True),
            "replay": dict(q5.EFFECTS_ZERO),
            "restart": dict(q5.EFFECTS_ZERO),
        }
        builds = {
            "qa-sensei": {"revision": "a" * 40, "version": "0.1.0a2", "sha256": "a" * 64},
            "sensei-core": {"revision": "b" * 40, "version": "0.1.0", "sha256": "b" * 64},
        }
        projection = {
            "snapshot_digest": "c" * 64,
            "extractions": 1,
            "readers": {"qa-sensei": "verified"},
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
            "rows": [q5.digest(row)],
            "unsupported_routes": ["api", "native_cli"],
        }
        return [row], proof, builds, projection

    def test_validate_emitted_outputs_accepts_valid_and_rejects_defects(self):
        rows, proof, builds, projection = self._sample_artifacts()
        q5._validate_emitted_outputs(rows, proof, builds, projection)

        def mutate_and_expect(mutator):
            r, p, b, pr = deepcopy((rows, proof, builds, projection))
            mutator(r, p, b, pr)
            with self.assertRaises(AssertionError):
                q5._validate_emitted_outputs(r, p, b, pr)

        mutate_and_expect(lambda r, p, b, pr: p.update(qualification=999))
        mutate_and_expect(lambda r, p, b, pr: p.update(build="0" * 64))
        mutate_and_expect(lambda r, p, b, pr: p.update(projection="0" * 64))
        mutate_and_expect(lambda r, p, b, pr: p["checks"].update(standalone_without_core=False))
        mutate_and_expect(lambda r, p, b, pr: p.update(rows=["0" * 64]))
        mutate_and_expect(lambda r, p, b, pr: r[0]["checks"].update(rollback=False))
        mutate_and_expect(lambda r, p, b, pr: r[0]["integrated"].update(parse_count=99))
        mutate_and_expect(lambda r, p, b, pr: r[0]["integrated"].update(parse_count=1))
        mutate_and_expect(lambda r, p, b, pr: r[0]["integrated"].update(index_units=1))
        mutate_and_expect(lambda r, p, b, pr: r[0]["replay"].update(writes=1))
        mutate_and_expect(lambda r, p, b, pr: r[0]["standalone"].update(input_digest="0" * 64))

    def test_static_probe_safety_cap_and_unsupported_checks_unit(self):
        import sys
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

        # Safety cap (>128 leaf calls) must return None and clean up profiler & FAIL_TERMINAL
        self.assertIsNone(retry_probe._exercise_static(modules, "RetryBound"))
        self.assertIsNone(sys.getprofile())
        self.assertIs(cli.FAIL_TERMINAL, True)

        # Unsupported checks must return None cleanly without raising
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


if __name__ == "__main__":
    unittest.main()
