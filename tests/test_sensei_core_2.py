"""Original prebuilt controls for independently observed client retry behavior."""

from base64 import urlsafe_b64encode
from copy import deepcopy
import hashlib
from importlib.resources import files
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch
import zipfile

from qasensei_v2.architecture import retry_checkpoint
from qasensei_v2.architecture.retry import CLIENT_RETRY_POLICY
from qasensei_v2.architecture.retry_impact import _check_receipt, run_retry_impact
from qasensei_v2.common import canon, normalized_sha, sha256_bytes
from qasensei_v2.core_snapshot import admit_snapshot
from qasensei_v2.oracle import verify_source_candidate
from test_sensei_core_1 import checkout, cli_command, encode, git, seal


def write_wheel(path, name, module, source, *, probe=False):
    folder = name.replace("-", "_") + "-1.0.dist-info"
    members = {
        module + ".py": source,
        folder + "/METADATA": f"Metadata-Version: 2.1\nName: {name}\nVersion: 1.0\n".encode(),
        folder + "/WHEEL": b"Wheel-Version: 1.0\nRoot-Is-Purelib: true\nTag: py3-none-any\n",
    }
    if probe:
        members[folder + "/entry_points.txt"] = (
            b"[console_scripts]\nqa-retry-impact-probe = qa_retry_impact_probe:main\n"
        )
    record = []
    for filename, data in members.items():
        digest = urlsafe_b64encode(hashlib.sha256(data).digest()).rstrip(b"=").decode()
        record.append(f"{filename},sha256={digest},{len(data)}\n")
    manifest = folder + "/RECORD"
    members[manifest] = ("".join(record) + f"{manifest},,\n").encode()
    with zipfile.ZipFile(path, "w") as wheel:
        for filename, data in members.items():
            wheel.writestr(zipfile.ZipInfo(filename), data)


def layer(attempts, *, jitter=None):
    signature = "call, sleep" if jitter is None else "call, sleep, *, randbelow=lambda bound: 0"
    delay = {"controlled": "10 + randbelow(5)", "invalid-bound": "10 + randbelow(0)"}.get(jitter, "10")
    return f"""def invoke({signature}):
    for attempt in range({attempts}):
        try:
            return call()
        except RuntimeError as error:
            if not getattr(error, "retryable", False) or attempt + 1 == {attempts}:
                raise
            sleep({delay})
""".encode()


def candidate(work, attempts, service_before=None, *, with_declarations=False, client_jitter=None):
    work.mkdir()
    runtime = {}
    all_wheels = {}
    for role, count in zip(("gateway", "service", "client"), attempts, strict=True):
        module = "retry_" + role
        name = "retry-" + role
        root = work / role
        initial = service_before if role == "service" and service_before is not None else count
        jitter = client_jitter if role == "client" else None
        sources = {module + ".py": layer(initial, jitter=jitter)}
        if with_declarations:
            sources["retry_contract.py"] = b"def checkout_read_contract():\n    return 'synthetic inventory read'\n"
        pin = checkout(root, sources)
        base_commit = pin["commit"]
        if initial != count:
            (root / (module + ".py")).write_bytes(layer(count, jitter=jitter))
            git(root, "add", ".")
            git(root, "-c", "user.name=Synthetic QA", "-c", "user.email=qa@example.invalid",
                "-c", "commit.gpgsign=false", "-c", "core.hooksPath=/dev/null", "commit", "-qm", "service only")
            pin.update(commit=git(root, "rev-parse", "HEAD"), tree=git(root, "rev-parse", "HEAD^{tree}"))
        wheel = work / (module + "-1.0-py3-none-any.whl")
        write_wheel(wheel, name, module, layer(count, jitter=jitter))
        wheel_sha = sha256_bytes(wheel.read_bytes())
        all_wheels[name] = wheel_sha
        candidate_pin = verify_source_candidate(str(root), pin["commit"], base_commit)
        receipt = {
            "schema": "sensei.code.build-receipt/1.0", "repository": role, "base_commit": base_commit,
            "commit": pin["commit"], "tree": pin["tree"], "diff_sha256": candidate_pin["diff_sha256"],
            "output_sha256": wheel_sha, "recipe_sha256": normalized_sha("synthetic-wheel-writer"),
            "materials_sha256": normalized_sha({"repo_id": role, "commit": pin["commit"], "tree": pin["tree"]}),
            "builder_id": "synthetic-builder", "builder_profile": "local-synthetic", "producer": "qa-fixture",
            "stage": "pre_merge", "operation_id": "synthetic-build-" + role, "output_kind": "wheel",
            "platform": "py3-none-any", "digest_scope": "wheel_archive", "digest_algorithm": "sha256",
        }
        runtime[role] = {"repo": role, "root": str(root), "wheel": str(wheel),
                         "commit": pin["commit"], "tree": pin["tree"], "receipt": receipt}
    probe_name = "qa-retry-impact-probe"
    probe = work / "qa_retry_impact_probe-1.0-py3-none-any.whl"
    probe_source = files("qasensei_v2.architecture").joinpath("retry_probe.py").read_bytes()
    write_wheel(probe, probe_name, "qa_retry_impact_probe", probe_source, probe=True)
    all_wheels[probe_name] = sha256_bytes(probe.read_bytes())
    lock = work / "requirements.lock"
    lock.write_text("".join(f"{name}==1.0 --hash=sha256:{digest}\n" for name, digest in sorted(all_wheels.items())))
    return {"schema": "sensei.qa.client-retry-subject/1.0", "policy_digest": normalized_sha(CLIENT_RETRY_POLICY),
            "runtime": runtime, "probe": {"path": str(probe), "sha256": all_wheels[probe_name]},
            "lock": {"path": str(lock), "sha256": sha256_bytes(lock.read_bytes())},
            "changed": ["service"] if service_before != attempts[1] else []}


def knowledge(subject):
    """The snapshot omits gateway entirely from the graph and claims a pass."""
    roots = {}
    paths = {}
    pins = []
    facts = []
    for role, row in sorted(subject["runtime"].items()):
        roots[role] = row["root"]
        pins.append({"id": role, "commit": row["commit"], "tree": row["tree"]})
        path = f"retry_{role}.py"
        paths[role] = [path]
        if role == "gateway":
            continue
        file = Path(row["root"]) / path
        fact = {"repo": role, "path": path, "blob": git(row["root"], "rev-parse", "HEAD:" + path),
                "start": 1, "end": 1, "kind": "call", "subject": "retry_service.invoke",
                "target": "retry_client.invoke", "origin": "observed", "confidence": "exact",
                "evidence_digest": sha256_bytes(file.read_bytes())}
        if role == "client":
            fact.update(kind="hint", subject="PassingAssertion", target="RetryBound",
                        origin="generated", confidence="advisory")
        facts.append(fact)
    grant = {"producer": "qa-fixture", "extractor": "python-ast.v1", "scope_digest": "e" * 64,
             "policy_digest": subject["policy_digest"], "repositories": pins, "paths": paths}
    doc = {k: deepcopy(v) for k, v in grant.items() if k != "paths"}
    doc.update(schema="sensei.knowledge/1", coverage="complete", omissions=0, redaction="passed", facts=facts)
    return seal(doc, grant), grant, roots


class RetryImpactTests(unittest.TestCase):
    def setUp(self):
        self.work = Path(self.enterContext(tempfile.TemporaryDirectory()))

    def run_pilot(self, subject, **options):
        return run_retry_impact(subject, sha256_bytes(canon(subject)), **options)

    def test_prebuilt_negative_feasible_and_unchanged_wheels(self):
        controls = [
            ("amplified-baseline", (3, 3, 3), 3, 27, "failed"),
            ("service-only-negative", (3, 1, 3), 3, 9, "failed"),
            ("feasible-baseline", (1, 3, 3), 3, 9, "failed"),
            ("feasible", (1, 1, 3), 3, 3, "passed"),
            ("unchanged", (1, 1, 3), 1, 3, "passed"),
        ]
        for name, attempts, initial, count, status in controls:
            with self.subTest(name=name):
                subject = candidate(self.work / name, attempts, service_before=initial)
                raw, grant, roots = knowledge(subject)
                supplied = admit_snapshot(raw, grant=grant, roots=roots)
                self.assertEqual(supplied.status, "verified", supplied.summary())
                if name == "unchanged":
                    handoff = self.work / "subject.json"
                    handoff.write_bytes(canon(subject))
                    output = self.work / "observations.json"
                    proc = subprocess.run(
                        [*cli_command(), "architecture", "retry-impact",
                         "--subject", str(handoff), "--subject-sha256", sha256_bytes(handoff.read_bytes()),
                         "--max-checks", "3", "--out", str(output)],
                        capture_output=True, timeout=90, check=False,
                    )
                    self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
                    result = json.loads(proc.stdout)
                    self.assertEqual(result, json.loads(output.read_bytes()))
                else:
                    result = self.run_pilot(subject, knowledge=supplied, max_checks=5 if name == "feasible" else 3)
                    self.assertEqual(result["selection"]["missing_required_knowledge_edges"], 1)
                self.assertEqual(result["status"], status, result)
                self.assertEqual(result["candidate_receipt_sha256"],
                                 normalized_sha(subject["runtime"]["service"]["receipt"]))
                self.assertNotIn(str(self.work), encode(result).decode())
                self.assertEqual(result["selection"]["required"], ["RetryBound", "FinalError", "SuccessfulCall"])
                self.assertEqual(result["observations"][0]["attempts"], count)
                self.assertTrue(result["observations"][1]["error_preserved"])
                self.assertTrue(result["observations"][2]["success_preserved"])
                if name == "feasible":
                    self.assertEqual([row["status"] for row in result["observations"]], ["passed"] * 5, result)
                self.assertEqual(result["limitations"], ["jitter_unverified"])
                self.assertEqual(result["runtime_owner"], "passed" if status == "passed" else "failed")

    def test_retry_request_id_survives_native_evidence_sanitization(self):
        subject = candidate(self.work / "service-only-negative", (3, 1, 3), service_before=3)

        def digest_with_digit_run(value):
            if isinstance(value, list) and len(value) == 2 and value[1] == "FinalError":
                # The native sanitizer recognizes this synthetic 13-digit run.
                return "0" * 13 + "a" * 51
            return normalized_sha(value)

        with patch("qasensei_v2.architecture.retry_impact.normalized_sha", side_effect=digest_with_digit_run):
            result = self.run_pilot(subject, max_checks=3)

        self.assertEqual(result["status"], "failed", result)
        self.assertEqual(
            [(row["check_id"], row["status"]) for row in result["observations"]],
            [("RetryBound", "failed"), ("FinalError", "passed"), ("SuccessfulCall", "passed")],
            result,
        )
        self.assertTrue(result["observations"][1]["error_preserved"], result)

    def test_equal_attempt_counts_discriminate_owner_and_controlled_jitter(self):
        cases = (
            ("client-jitter", (1, 1, 3), "controlled", 6, "passed", "passed", "passed"),
            ("wrong-owner", (3, 1, 1), None, 3, "failed", "failed", "unverified"),
            ("fixed-delay", (1, 1, 3), "fixed", 6, "failed", "passed", "failed"),
        )
        for name, attempts, fixture, max_checks, status, owner, jitter in cases:
            with self.subTest(name=name):
                subject = candidate(self.work / name, attempts, client_jitter=fixture)
                result = self.run_pilot(subject, max_checks=max_checks)
                self.assertEqual(result["status"], status, result)
                self.assertEqual(result["runtime_owner"], owner)
                self.assertEqual(result["runtime_jitter"], jitter)
                self.assertEqual(result["observations"][0]["attempts"], 3)
                self.assertEqual(result["observations"][0]["status"], "passed")
                self.assertEqual(len(result["observations"][0]["observation_sha256"]), 64)
                if jitter != "unverified":
                    delays = [[10, 10], [14, 14] if jitter == "passed" else [10, 10]]
                    self.assertEqual(result["observations"][-1]["client_virtual_delays_ms"], delays)

    def test_invalid_jitter_bound_exits_cleanly_with_no_observation(self):
        subject = candidate(self.work / "invalid-jitter-bound", (1, 1, 3), client_jitter="invalid-bound")
        failures = []

        def inspect(bundle, spec, receipt):
            if spec["id"] == "RetryJitter":
                failures.append((receipt["exit_code"],
                                 (bundle / receipt["stdout"]["path"]).stat().st_size,
                                 (bundle / receipt["stderr"]["path"]).stat().st_size))
            return _check_receipt(bundle, spec, receipt)

        with patch("qasensei_v2.architecture.retry_impact._check_receipt", side_effect=inspect):
            result = self.run_pilot(subject, max_checks=6)

        self.assertEqual(failures, [(2, 0, 0)])
        self.assertEqual(result["observations"][-1], {
            "check_id": "RetryJitter", "required": False, "status": "incomplete",
        })
        self.assertEqual(result["runtime_jitter"], "incomplete")
        self.assertIn("jitter_unverified", result["limitations"])

    def test_incomplete_preflight_has_no_dispatch(self):
        subject = candidate(self.work / "case", (1, 1, 3), service_before=3)
        raw, grant, roots = knowledge(subject)
        reduced = deepcopy(grant)
        reduced["paths"]["client"] = []
        denied = admit_snapshot(raw, grant=reduced, roots=roots)
        with patch("qasensei_v2.architecture.retry_impact.collect_redacted_checks") as run:
            self.assertEqual(self.run_pilot(subject, max_checks=2)["reason"], "mandatory_check_budget_exhausted")
            self.assertEqual(self.run_pilot(subject, knowledge=denied)["reason"], "knowledge_denied")
            missing = deepcopy(subject)
            missing["runtime"].pop("client")
            self.assertEqual(self.run_pilot(missing)["reason"], "missing_runtime_peer")
            service = subject["runtime"]["service"]
            wheel = Path(service["wheel"])
            wheel.write_bytes(wheel.read_bytes() + b"stale")
            self.assertEqual(self.run_pilot(subject)["reason"], "stale_runtime_wheel")
            (Path(service["root"]) / "retry_service.py").write_bytes(layer(4))
            self.assertEqual(self.run_pilot(subject)["reason"], "replaced_or_missing_source")
            run.assert_not_called()

    def test_checkpoint_execution_refuses_a_changed_canonical_subject(self):
        subject = candidate(self.work / "case", (1, 1, 3), service_before=3)
        pin = sha256_bytes(canon(subject))
        prepared = retry_checkpoint.prepare_retry_impact(subject, pin, 3, None)
        binding = retry_checkpoint._binding(pin, 3, None)
        subject["changed"] = []
        self.assertNotEqual(sha256_bytes(canon(subject)), pin)
        checkpoint = self.work / "checkpoint"

        with patch("qasensei_v2.architecture.retry_impact.collect_redacted_checks",
                   side_effect=AssertionError("stale subject reached native dispatch")) as dispatch:
            result = retry_checkpoint._execute(
                out_dir=checkpoint, operation_id="retry-" + normalized_sha(binding),
                subject=subject, binding=binding, knowledge=None, prepared=prepared,
            )
        self.assertEqual((result["status"], result["reason"], result["observations"]),
                         ("incomplete", "missing_or_stale_subject", []))
        dispatch.assert_not_called()
        self.assertFalse((checkpoint / "retry-dispatch.json").exists())
        self.assertFalse((checkpoint / "retry-completion.json").exists())

    def test_retry_subject_requires_a_json_object_before_creating_a_checkpoint(self):
        path = self.work / "array.json"
        raw = canon([])
        path.write_bytes(raw)
        checkpoint = self.work / "checkpoint"
        proc = subprocess.run(
            [*cli_command(), "architecture", "retry-impact", "--subject", str(path), "--subject-sha256",
             sha256_bytes(raw), "--checkpoint-dir", str(checkpoint)],
            capture_output=True, check=False, timeout=30,
        )
        self.assertEqual(proc.returncode, 2, proc.stderr)
        self.assertEqual(json.loads(proc.stdout), {"status": "incomplete", "reason": "missing_or_stale_subject"})
        self.assertFalse(checkpoint.exists())

    def test_invalid_wheel_record_holds_before_dispatch(self):
        subject = candidate(self.work / "stale-record", (1, 1, 3))
        client = subject["runtime"]["client"]
        path = Path(client["wheel"])
        with zipfile.ZipFile(path) as original:
            members = {name: original.read(name) for name in original.namelist()}
        record = next(name for name in members if name.endswith("/RECORD"))
        members[record] = b"retry_client.py,,\n"
        with zipfile.ZipFile(path, "w") as wheel:
            for name, data in members.items():
                wheel.writestr(name, data)
        client["receipt"]["output_sha256"] = sha256_bytes(path.read_bytes())
        with patch("qasensei_v2.architecture.retry_impact.collect_redacted_checks") as dispatch:
            self.assertEqual(self.run_pilot(subject)["reason"], "invalid_wheel_record")
            dispatch.assert_not_called()

    def test_advisory_rank_and_unknown_dependency_are_bounded(self):
        subject = candidate(self.work / "case", (1, 1, 3), service_before=3)
        raw, grant, roots = knowledge(subject)
        doc = json.loads(raw)
        fact = next(fact for fact in doc["facts"] if fact["kind"] == "call")
        fact["target"] = "unmapped.invoke"
        supplied = admit_snapshot(seal(doc, grant), grant=grant, roots=roots)
        partial = [
            {"check_id": "RetryBound", "status": "passed", "required": True, "retry_owner": "passed"},
            {"check_id": "FinalError", "status": "passed", "required": True},
        ]
        with patch("qasensei_v2.architecture.retry_impact.collect_redacted_checks", return_value=(partial, {})) as dispatch:
            result = self.run_pilot(subject, knowledge=supplied, max_checks=4)
        dispatch.assert_called_once()
        self.assertEqual(result["observations"], partial)
        self.assertEqual(result["reason"], "missing_required_observation")
        self.assertEqual(result["status"], "incomplete")
        self.assertEqual(result["selection"]["unmapped_dependencies"], 1)
        self.assertEqual(result["selection"]["selected"], ["RetryBound", "FinalError", "SuccessfulCall", "NonRetryable"])
        self.assertEqual(result["selection"]["omitted"], {"RetryRecovery": "check_budget"})

    def _static_layer_source(self, role, attempts):
        if role == "gateway":
            if attempts == 1:
                return b"from retry_service import service_invoke\n\n\ndef gateway_invoke():\n    return service_invoke()\n"
            return (
                "from retry_service import service_invoke\n\n"
                f"ATTEMPT_LIMIT = {attempts}\n\n\n"
                "def gateway_invoke():\n"
                "    for _ in range(ATTEMPT_LIMIT):\n"
                "        try:\n"
                "            return service_invoke()\n"
                "        except TimeoutError:\n"
                "            pass\n"
                '    raise TimeoutError("gateway attempts exhausted")\n'
            ).encode()
        if role == "service":
            if attempts == 1:
                return b"from retry_client import client_invoke\n\n\ndef service_invoke():\n    return client_invoke()\n"
            return (
                "from retry_client import client_invoke\n\n"
                f"ATTEMPT_LIMIT = {attempts}\n\n\n"
                "def service_invoke():\n"
                "    for _ in range(ATTEMPT_LIMIT):\n"
                "        try:\n"
                "            return client_invoke()\n"
                "        except TimeoutError:\n"
                "            pass\n"
                '    raise TimeoutError("service attempts exhausted")\n'
            ).encode()
        return (
            f"ATTEMPT_LIMIT = {attempts}\n"
            "FAIL_TERMINAL = True\n\n\n"
            "def client_invoke():\n"
            "    for _ in range(ATTEMPT_LIMIT):\n"
            "        try:\n"
            "            return transport()\n"
            "        except TimeoutError:\n"
            "            pass\n"
            '    raise TimeoutError("client attempts exhausted")\n\n\n'
            "def transport():\n"
            "    if FAIL_TERMINAL:\n"
            '        raise TimeoutError("terminal failure")\n'
            '    return "ok"\n'
        ).encode()

    def _static_candidate(self, work, attempts, *, mix_callback_client=False):
        work.mkdir()
        runtime = {}
        all_wheels = {}
        for role, count in zip(("gateway", "service", "client"), attempts, strict=True):
            module = "retry_" + role
            name = "retry-" + role
            root = work / role
            source = layer(count) if (mix_callback_client and role == "client") else self._static_layer_source(role, count)
            pin = checkout(root, {module + ".py": source})
            wheel = work / (module + "-1.0-py3-none-any.whl")
            write_wheel(wheel, name, module, source)
            wheel_sha = sha256_bytes(wheel.read_bytes())
            all_wheels[name] = wheel_sha
            candidate_pin = verify_source_candidate(str(root), pin["commit"], pin["commit"])
            receipt = {
                "schema": "sensei.code.build-receipt/1.0", "repository": role, "base_commit": pin["commit"],
                "commit": pin["commit"], "tree": pin["tree"], "diff_sha256": candidate_pin["diff_sha256"],
                "output_sha256": wheel_sha, "recipe_sha256": normalized_sha("synthetic-wheel-writer"),
                "materials_sha256": normalized_sha({"repo_id": role, "commit": pin["commit"], "tree": pin["tree"]}),
                "builder_id": "synthetic-builder", "builder_profile": "local-synthetic", "producer": "qa-fixture",
                "stage": "pre_merge", "operation_id": "synthetic-static-" + role, "output_kind": "wheel",
                "platform": "py3-none-any", "digest_scope": "wheel_archive", "digest_algorithm": "sha256",
            }
            runtime[role] = {"repo": role, "root": str(root), "wheel": str(wheel),
                             "commit": pin["commit"], "tree": pin["tree"], "receipt": receipt}
        probe_name = "qa-retry-impact-probe"
        probe = work / "qa_retry_impact_probe-1.0-py3-none-any.whl"
        probe_source = files("qasensei_v2.architecture").joinpath("retry_probe.py").read_bytes()
        write_wheel(probe, probe_name, "qa_retry_impact_probe", probe_source, probe=True)
        all_wheels[probe_name] = sha256_bytes(probe.read_bytes())
        lock = work / "requirements.lock"
        lock.write_text("".join(f"{name}==1.0 --hash=sha256:{digest}\n" for name, digest in sorted(all_wheels.items())))
        return {"schema": "sensei.qa.client-retry-subject/1.0", "policy_digest": normalized_sha(CLIENT_RETRY_POLICY),
                "runtime": runtime, "probe": {"path": str(probe), "sha256": all_wheels[probe_name]},
                "lock": {"path": str(lock), "sha256": sha256_bytes(lock.read_bytes())}, "changed": ["service"]}

    def test_static_chain_candidate_counts_leaf_calls_preserves_error_and_success(self):
        cases = (
            ("static-27", (3, 3, 3), 27, {"gateway": 3, "service": 9, "client": 27}, "failed", "failed"),
            ("static-9-gw", (3, 1, 3), 9, {"gateway": 3, "service": 3, "client": 9}, "failed", "failed"),
            ("static-9-svc", (1, 3, 3), 9, {"gateway": 1, "service": 3, "client": 9}, "failed", "failed"),
            ("static-3-client", (1, 1, 3), 3, {"gateway": 1, "service": 1, "client": 3}, "passed", "passed"),
            ("static-3-wrong-owner", (3, 1, 1), 3, {"gateway": 3, "service": 3, "client": 3}, "failed", "failed"),
        )
        for name, attempts, expected_count, expected_edges, expected_status, expected_owner in cases:
            with self.subTest(name=name):
                subject = self._static_candidate(self.work / name, attempts)
                result = self.run_pilot(subject, max_checks=3)
                self.assertEqual(result["status"], expected_status, result)
                self.assertEqual(result["runtime_owner"], expected_owner, result)
                self.assertEqual(result["runtime_jitter"], "unverified", result)
                self.assertEqual(result["limitations"], ["jitter_unverified"])
                bound, error, success = result["observations"]
                self.assertEqual(bound["check_id"], "RetryBound")
                self.assertEqual(bound["attempts"], expected_count)
                self.assertEqual(bound["layer_calls"], expected_edges)
                self.assertEqual(error["check_id"], "FinalError")
                self.assertEqual(error["status"], "passed")
                self.assertTrue(error["error_preserved"])
                self.assertEqual(success["check_id"], "SuccessfulCall")
                self.assertEqual(success["status"], "passed")
                self.assertTrue(success["success_preserved"])
                self.assertEqual(success["attempts"], 1)

    def test_static_chain_jitter_stays_unverified_and_mixed_contract_holds(self):
        subject = self._static_candidate(self.work / "static-jitter", (1, 1, 3))
        result = self.run_pilot(subject, max_checks=6)
        self.assertEqual(result["status"], "passed", result)
        self.assertEqual(result["runtime_jitter"], "incomplete")
        self.assertIn("jitter_unverified", result["limitations"])
        self.assertEqual(result["observations"][-1], {
            "check_id": "RetryJitter", "required": False, "status": "incomplete",
        })

        mixed = self._static_candidate(self.work / "mixed-contract", (1, 1, 3), mix_callback_client=True)
        held = self.run_pilot(mixed, max_checks=3)
        self.assertEqual(held["status"], "incomplete", held)
        self.assertEqual(held["reason"], "missing_required_observation")

    def test_static_chain_safety_cap_and_unsupported_checks_exit_cleanly(self):
        from qasensei_v2.architecture import retry_probe

        # Runaway static chain (>128 transport calls) must fail closed as incomplete with exit 2,
        # never emitting a misleading default trace.
        runaway = self._static_candidate(self.work / "static-runaway", (6, 6, 4))
        exits = []

        def record_receipt(bundle, spec, receipt):
            exits.append((spec["id"], receipt["exit_code"],
                          (bundle / receipt["stdout"]["path"]).stat().st_size,
                          (bundle / receipt["stderr"]["path"]).stat().st_size))
            return _check_receipt(bundle, spec, receipt)

        with patch("qasensei_v2.architecture.retry_impact._check_receipt", side_effect=record_receipt):
            held = self.run_pilot(runaway, max_checks=3)
        self.assertEqual(held["status"], "incomplete", held)
        self.assertEqual(held["reason"], "missing_required_observation")
        self.assertIn(("RetryBound", 2, 0, 0), exits)
        self.assertIn(("FinalError", 2, 0, 0), exits)

        # Unsupported static checks (NonRetryable, RetryRecovery) must return exit 2 cleanly,
        # never raising TypeError on None trace.
        subject = self._static_candidate(self.work / "static-unsupported", (1, 1, 3))
        unsupported_exits = []

        def record_unsupported(bundle, spec, receipt):
            if spec["id"] in ("NonRetryable", "RetryRecovery"):
                unsupported_exits.append((spec["id"], receipt["exit_code"],
                                          (bundle / receipt["stdout"]["path"]).stat().st_size,
                                          (bundle / receipt["stderr"]["path"]).stat().st_size))
            return _check_receipt(bundle, spec, receipt)

        with patch("qasensei_v2.architecture.retry_impact._check_receipt", side_effect=record_unsupported):
            result = self.run_pilot(subject, max_checks=5)
        self.assertEqual(result["status"], "passed", result)
        self.assertEqual(sorted(unsupported_exits), [("NonRetryable", 2, 0, 0), ("RetryRecovery", 2, 0, 0)])
        self.assertIsNone(retry_probe._exercise_static((None, None, None), "NonRetryable"))
        self.assertIsNone(retry_probe._exercise_static((None, None, None), "RetryRecovery"))

    def test_static_chain_safety_cap_and_run_probe_direct_in_process(self):
        import sys
        import types
        from qasensei_v2.architecture import retry_probe

        # Build an actual in-process (6, 6, 4) = 144-call static chain from _static_layer_source
        # and verify _exercise_static disables profiling via sys.setprofile(None) without raising
        # inside the profile callback, returns None cleanly, and restores sys.getprofile().
        prefix = Path(sys.prefix).resolve()
        fake_paths = {}
        raw_sources = {}
        loaded = {}
        for role, count in (("client", 4), ("service", 6), ("gateway", 6)):
            mod_name = f"retry_{role}"
            raw = self._static_layer_source(role, count)
            raw_sources[mod_name] = raw
            mod = types.ModuleType(mod_name)
            fake_path = prefix / f"synthetic_{mod_name}.py"
            mod.__file__ = str(fake_path)
            fake_paths[mod_name] = fake_path
            loaded[mod_name] = mod

        with patch.dict(sys.modules, loaded):
            for role in ("client", "service", "gateway"):
                mod_name = f"retry_{role}"
                exec(compile(raw_sources[mod_name], str(fake_paths[mod_name]), "exec"), loaded[mod_name].__dict__)
            modules = (loaded["retry_gateway"], loaded["retry_service"], loaded["retry_client"])

            real_setprofile = sys.setprofile
            for check_name in ("RetryBound", "FinalError"):
                callback_exceptions = []
                setprofile_calls = []

                def observing_setprofile(fn):
                    setprofile_calls.append(fn)
                    if fn is None:
                        real_setprofile(None)
                        return

                    def wrapped(frame, event, arg):
                        try:
                            return fn(frame, event, arg)
                        except BaseException as exc:
                            callback_exceptions.append(exc)
                            raise

                    real_setprofile(wrapped)

                with patch.object(retry_probe.sys, "setprofile", side_effect=observing_setprofile):
                    self.assertIsNone(retry_probe._exercise_static(modules, check_name))
                self.assertEqual(callback_exceptions, [])
                self.assertGreaterEqual(setprofile_calls.count(None), 2)
                self.assertIsNone(sys.getprofile())
                self.assertIs(loaded["retry_client"].FAIL_TERMINAL, True)

            # Verify _run_probe returns clean exit code 2 for runaway chain and unsupported checks.
            digests = [sha256_bytes(raw_sources[f"retry_{r}"]) for r in ("gateway", "service", "client")]
            by_file = {str(p): raw_sources[name] for name, p in fake_paths.items()}

            class _FakePath:
                def __init__(self, p):
                    self._p = Path(p)

                def resolve(self, strict=False):
                    return self

                def is_relative_to(self, other):
                    return self._p.is_relative_to(other)

                def read_bytes(self):
                    return by_file[str(self._p)]

            with patch.object(retry_probe, "Path", _FakePath):
                self.assertEqual(retry_probe._run_probe(["RetryBound", "3", "req-cap", *digests]), 2)
                self.assertEqual(retry_probe._run_probe(["FinalError", "3", "req-cap", *digests]), 2)
                self.assertEqual(retry_probe._run_probe(["NonRetryable", "3", "req-nr", *digests]), 2)
                self.assertEqual(retry_probe._run_probe(["RetryRecovery", "3", "req-rr", *digests]), 2)
                self.assertEqual(
                    retry_probe._run_probe(["RetryJitter", "3", "req-rj", *digests, '{"base_ms":10,"entropy_bound":5,"samples":[0,4]}']),
                    2,
                )
            self.assertIsNone(sys.getprofile())
