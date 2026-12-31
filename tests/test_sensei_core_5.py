"""Installed qualification of QA checkpoint authority and snapshot interoperability."""

from copy import deepcopy
import json
import os
from pathlib import Path
import shutil
import subprocess
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from qasensei_v2 import evidence
from qasensei_v2.architecture import retry_checkpoint, retry_impact
from qasensei_v2.common import canon, normalized_sha, sha256_bytes
from qasensei_v2.core_snapshot import admit_snapshot
from test_sensei_core_1 import cli_command
from test_sensei_core_2 import candidate, knowledge


def run_command(argv, code):
    proc = subprocess.run(argv, check=False, capture_output=True, timeout=90)
    if proc.returncode != code:
        raise AssertionError(f"expected exit {code}, got {proc.returncode}: {proc.stdout!r} {proc.stderr!r}")
    return json.loads(proc.stdout)


def interest(root):
    return {p.relative_to(root): (p.read_bytes(), p.stat().st_mtime_ns)
            for p in root.rglob("*") if p.is_file()}


class CheckpointTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory())).resolve()

    def inputs(self, subject, snapshot=None):
        path = self.root / "subject.json"
        raw = canon(subject)
        path.write_bytes(raw)
        options = ["--subject", str(path), "--subject-sha256", sha256_bytes(raw), "--max-checks", "3"]
        if snapshot is not None:
            data, grant, roots = snapshot
            for name, content in (("snapshot", data), ("grant", canon(grant)), ("roots", canon(roots))):
                path = self.root / f"{name}.json"
                path.write_bytes(content)
                options.extend(["--knowledge-" + name, str(path)])
        return options

    def cli_retry(self, options, checkpoint, code, *, resume=False):
        cmd = [*cli_command(), "architecture", "retry-impact", *options, "--checkpoint-dir", str(checkpoint)]
        if resume:
            cmd.append("--resume")
        return run_command(cmd, code)

    def test_retry_impact_cli_preflight_errors_use_the_standard_refusal(self):
        source = self.root / "source"
        source.mkdir()
        subject = {"runtime": {"service": {"root": str(source)}}}
        options = self.inputs(subject)
        existing = self.root / "existing.json"
        existing.write_bytes(b"untouched")
        cases = (
            (["--resume"], "retry resume requires checkpoint-dir"),
            (["--out", str(existing)], "new observation file"),
            (["--out", str(source / "observations.json")], "observation output must be outside runtime source"),
        )
        for flags, message in cases:
            with self.subTest(flags=flags):
                command = [*cli_command(), "architecture", "retry-impact", *options, *flags]
                proc = subprocess.run(command, capture_output=True, timeout=30, check=False)
                self.assertEqual(proc.returncode, 2, proc.stderr)
                self.assertFalse(proc.stderr)
                result = json.loads(proc.stdout)
                self.assertEqual(result["status"], "blocked")
                self.assertEqual(result["code"], "architecture_refused")
                self.assertIn(message, result["error"])
        self.assertEqual(existing.read_bytes(), b"untouched")
        self.assertEqual(list(source.iterdir()), [])

    def test_checkpoint_replays_verified_incomplete_evidence_and_holds_unobserved_intent(self):
        subject = {"runtime": {}}
        options = self.inputs(subject)
        pin = sha256_bytes(canon(subject))
        selection = {"selected": ["RetryBound", "FinalError", "SuccessfulCall"]}
        oracle = {"selection_sha256": normalized_sha(selection), "runtime_vector_sha256": "4" * 64}

        def observe(rows):
            def execute(*args, before_execute, **kwargs):
                before_execute(oracle, "1" * 64, "2" * 64, ["5" * 64])
                return {
                    "schema": retry_checkpoint._REPORT, "status": "incomplete", "reason": "missing_required_observation",
                    "subject_sha256": pin, "policy_digest": retry_checkpoint._POLICY_SHA, "selection": selection,
                    "native_plan_sha256": "1" * 64, "frozen_oracle_sha256": "2" * 64,
                    "native_receipt_sha256": "3" * 64, "observations": rows,
                }
            return execute

        cases = (
            ("partial", [{"check_id": "RetryBound", "status": "passed", "required": True}], True),
            ("unobserved", [], False),
        )
        for name, rows, terminal in cases:
            with self.subTest(name=name):
                checkpoint = self.root / name
                with patch.object(retry_checkpoint, "prepare_retry_impact"), patch.object(
                    retry_checkpoint, "_run_prepared_impact", side_effect=observe(rows),
                ) as run:
                    result = retry_checkpoint.checkpoint_retry_impact(checkpoint, subject, pin, max_checks=3)
                    run.assert_called_once()
                intent = json.loads((checkpoint / "retry-dispatch.json").read_bytes())
                self.assertEqual(intent["binding"]["subject_sha256"], pin)
                self.assertEqual(intent["binding"]["policy_digest"], retry_checkpoint._POLICY_SHA)
                for field in ("snapshot_sha256", "scope_digest", "grant_sha256"):
                    self.assertIsNone(intent["binding"][field])
                self.assertEqual((checkpoint / "retry-completion.json").is_file(), terminal)
                self.assertEqual(result["reason"], "missing_required_observation" if terminal
                                 else "retry_reconciliation_required")

                before = interest(checkpoint)
                self.assertEqual(self.cli_retry(options, checkpoint, 2, resume=True), result)
                self.assertEqual(interest(checkpoint), before)

    def test_checkpoint_io_error_after_intent_requires_reconciliation(self):
        subject = {"runtime": {}}
        pin = sha256_bytes(canon(subject))
        oracle = {"selection_sha256": "3" * 64, "runtime_vector_sha256": "4" * 64}

        def run_with_io_error(*args, before_execute, **kwargs):
            if after_intent:
                before_execute(oracle, "1" * 64, "2" * 64, ["5" * 64])
            raise OSError("fixture I/O failure")

        for after_intent, expected in (
            (False, "retry_checkpoint_unavailable"),
            (True, "retry_reconciliation_required"),
        ):
            with self.subTest(after_intent=after_intent):
                checkpoint = self.root / f"checkpoint-{after_intent}"
                with patch.object(retry_checkpoint, "prepare_retry_impact"), patch.object(
                    retry_checkpoint, "_run_prepared_impact", side_effect=run_with_io_error,
                ):
                    result = retry_checkpoint.checkpoint_retry_impact(checkpoint, subject, pin)
                self.assertEqual(result["reason"], expected)
                self.assertEqual((checkpoint / "retry-dispatch.json").exists(), after_intent)
                self.assertFalse((checkpoint / "retry-completion.json").exists())

    def test_failed_intent_publication_distinguishes_absence_from_uncertainty(self):
        subject = candidate(self.root / "intent-fixture", (1, 1, 3), service_before=3)
        pin = sha256_bytes(canon(subject))
        publish = retry_checkpoint.write_exclusive
        read = retry_checkpoint.read_planner_record

        for phase, expected in (
            ("before-publication", "retry_checkpoint_unavailable"),
            ("after-publication", "retry_reconciliation_required"),
            ("unreadable", "retry_reconciliation_required"),
        ):
            with self.subTest(phase=phase):
                checkpoint = self.root / phase
                intent_path = checkpoint / "retry-dispatch.json"

                def fail_write(path, data, *, root):
                    self.assertEqual(path, intent_path)
                    if phase == "after-publication":
                        publish(path, data, root=root)
                    raise OSError("synthetic intent write failure")

                def read_intent(path, *, root):
                    if phase == "unreadable" and path == intent_path:
                        raise OSError("synthetic intent read failure")
                    return read(path, root=root)

                with (
                    patch.object(retry_checkpoint, "write_exclusive", side_effect=fail_write) as write,
                    patch.object(retry_checkpoint, "read_planner_record", side_effect=read_intent),
                    patch.object(evidence, "run_v2_plan") as run,
                ):
                    result = retry_checkpoint.checkpoint_retry_impact(checkpoint, subject, pin, max_checks=3)
                write.assert_called_once()
                run.assert_not_called()
                self.assertEqual(result["reason"], expected)
                self.assertEqual(intent_path.exists(), phase == "after-publication")
                self.assertFalse((checkpoint / "retry-completion.json").exists())

    def test_post_run_stale_wheel_keeps_native_receipt_digest_without_observations(self):
        execute = evidence.run_v2_plan
        for checkpointed in (False, True):
            with self.subTest(checkpointed=checkpointed):
                subject = candidate(self.root / f"runtime-{checkpointed}", (1, 1, 3), service_before=3)
                pin = sha256_bytes(canon(subject))
                wheel = Path(subject["runtime"]["service"]["wheel"])
                receipts = []
                checkpoint = self.root / "stale-checkpoint"

                def remove_wheel_after_run(plan, plan_sha, bundle, **kwargs):
                    if checkpointed:
                        intent = json.loads((checkpoint / "retry-dispatch.json").read_bytes())
                        native_plan = json.loads(Path(plan).read_bytes())
                        self.assertEqual(intent["native_plan_sha256"], plan_sha)
                        self.assertEqual(intent["frozen_oracle_sha256"], native_plan["oracle_sha256"])
                        self.assertEqual(intent["request_sha256"],
                                         [normalized_sha(check["actions"]) for check in native_plan["checks"]])
                    receipt, status = execute(plan, plan_sha, bundle, **kwargs)
                    self.assertEqual(status, 0)
                    self.assertEqual(receipt["verdict"], "passed")
                    receipts.append(sha256_bytes((Path(bundle) / "receipt.json").read_bytes()))
                    wheel.unlink()
                    return receipt, status

                with patch.object(evidence, "run_v2_plan", side_effect=remove_wheel_after_run) as run:
                    if checkpointed:
                        result = retry_checkpoint.checkpoint_retry_impact(checkpoint, subject, pin, max_checks=3)
                    else:
                        result = retry_impact.run_retry_impact(subject, pin, max_checks=3)
                run.assert_called_once()
                self.assertFalse(wheel.exists())
                self.assertEqual(result["status"], "incomplete")
                self.assertEqual(result["observations"], [])
                self.assertEqual(result["native_receipt_sha256"], receipts[0])
                self.assertEqual(result["reason"], "retry_reconciliation_required" if checkpointed
                                 else "runtime_changed_during_execution")
                if checkpointed:
                    self.assertTrue((checkpoint / "retry-dispatch.json").is_file())
                    self.assertFalse((checkpoint / "retry-completion.json").exists())
                    before = interest(checkpoint)
                    with patch.object(retry_checkpoint, "_run_prepared_impact") as run:
                        for resume in (False, True):
                            held = retry_checkpoint.checkpoint_retry_impact(
                                checkpoint, subject, pin, max_checks=3, resume=resume,
                            )
                            self.assertEqual(held["reason"], "retry_reconciliation_required")
                        run.assert_not_called()
                    self.assertEqual(interest(checkpoint), before)

    def test_checkpoint_programming_errors_report_only_the_error_type(self):
        subject = {"runtime": {}}
        pin = sha256_bytes(canon(subject))
        oracle = {"selection_sha256": "3" * 64, "runtime_vector_sha256": "4" * 64}
        diagnostic = "private fixture implementation detail"

        def fail_after_intent(*args, before_execute, **kwargs):
            before_execute(oracle, "1" * 64, "2" * 64, ["5" * 64])
            raise TypeError(diagnostic)

        before = self.root / "before-intent"
        with patch.object(retry_checkpoint, "prepare_retry_impact", side_effect=KeyError(diagnostic)):
            result = retry_checkpoint.checkpoint_retry_impact(before, subject, pin)
        self.assertEqual(result["reason"], "retry_checkpoint_unavailable")
        self.assertEqual(result["error_type"], "KeyError")
        self.assertNotIn(diagnostic.encode(), canon(result))
        self.assertFalse(before.exists())

        after = self.root / "after-intent"
        with patch.object(retry_checkpoint, "prepare_retry_impact"), patch.object(
            retry_checkpoint, "_run_prepared_impact", side_effect=fail_after_intent,
        ):
            result = retry_checkpoint.checkpoint_retry_impact(after, subject, pin)
        self.assertEqual(result["reason"], "retry_reconciliation_required")
        self.assertEqual(result["error_type"], "TypeError")
        self.assertNotIn(diagnostic.encode(), canon(result))
        self.assertTrue((after / "retry-dispatch.json").is_file())
        self.assertFalse((after / "retry-completion.json").exists())

    def test_failed_candidate_terminal_replay_and_restored_evidence(self):
        subject = candidate(self.root / "negative", (3, 1, 3), service_before=3)
        raw, grant, roots = knowledge(subject)
        options = self.inputs(subject, (raw, grant, roots))
        checkpoint = self.root / "run"
        original = self.cli_retry(options, checkpoint, 1)
        self.assertEqual(original["observations"][0]["attempts"], 9)
        self.assertTrue(original["observations"][1]["error_preserved"])
        self.assertTrue(original["observations"][2]["success_preserved"])
        before = interest(checkpoint)

        # Even without the disposable wheel the terminal replay returns its
        # original evidence. New execution would hold on the missing wheel.
        wheel = Path(subject["runtime"]["service"]["wheel"])
        wheel.unlink()
        self.assertEqual(self.cli_retry(options, checkpoint, 1, resume=True), original)
        self.assertEqual(interest(checkpoint), before)

        record = checkpoint / "retry-completion.json"
        original_record = record.read_bytes()
        record.unlink()
        self.assertEqual(self.cli_retry(options, checkpoint, 2, resume=True)["reason"],
                         "retry_reconciliation_required")
        record.write_bytes(original_record + b" ")
        record.chmod(0o600)
        self.assertEqual(self.cli_retry(options, checkpoint, 2, resume=True)["reason"],
                         "retry_checkpoint_unavailable")
        record.write_bytes(original_record)
        self.assertEqual(self.cli_retry(options, checkpoint, 1, resume=True), original)

        intent_path = checkpoint / "retry-dispatch.json"
        for path in (intent_path, record):
            with self.subTest(changed_record=path.name):
                valid = path.read_bytes()
                changed = json.loads(valid)
                changed.pop("record_sha256")
                if path == intent_path:
                    changed["request_sha256"].reverse()
                else:
                    changed["observation"]["selection"]["selected"].reverse()
                updated = retry_checkpoint._record_bytes(changed)
                self.assertNotEqual(updated, valid)
                path.write_bytes(updated)
                try:
                    held = self.cli_retry(options, checkpoint, 2, resume=True)
                    self.assertEqual(held["reason"], "retry_checkpoint_binding_mismatch")
                finally:
                    path.write_bytes(valid)
        self.assertEqual(self.cli_retry(options, checkpoint, 1, resume=True), original)

        revoked = deepcopy(grant)
        revoked["paths"]["service"] = []
        options = self.inputs(subject, (raw, revoked, roots))
        self.assertEqual(self.cli_retry(options, checkpoint, 2, resume=True)["status"], "denied")
        options = self.inputs(subject)
        self.assertEqual(self.cli_retry(options, checkpoint, 2, resume=True)["reason"],
                         "retry_checkpoint_unavailable")
        copy = self.root / "copy"
        shutil.copytree(checkpoint, copy)
        original_options = self.inputs(subject, (raw, grant, roots))
        self.assertEqual(self.cli_retry(original_options, copy, 2, resume=True)["reason"],
                         "retry_checkpoint_unavailable")

    def test_lost_local_ack_keeps_original_intent_and_holds(self):
        subject = candidate(self.root / "feasible", (1, 1, 3), service_before=3)
        checkpoint = self.root / "run"
        pin = sha256_bytes(canon(subject))
        publish = retry_checkpoint._write_record

        def drop_terminal(root, name, record):
            if name == "retry-completion.json":
                self.assertEqual(record["observation"]["observations"][0]["attempts"], 3)
                self.assertEqual(record["observation"]["status"], "passed")
                raise RuntimeError("fixture lost the terminal acknowledgement")
            return publish(root, name, record)

        with patch.object(retry_checkpoint, "_write_record", side_effect=drop_terminal):
            with self.assertRaisesRegex(RuntimeError, "fixture lost"):
                retry_checkpoint.checkpoint_retry_impact(checkpoint, subject, pin, max_checks=3)
        self.assertTrue((checkpoint / "retry-dispatch.json").is_file())
        self.assertFalse((checkpoint / "retry-completion.json").exists())
        before = interest(checkpoint)
        with patch.object(retry_checkpoint, "_run_prepared_impact") as execution:
            for resume in (True, False, True):
                result = retry_checkpoint.checkpoint_retry_impact(checkpoint, subject, pin,
                                                                 max_checks=3, resume=resume)
                self.assertEqual(result["status"], "incomplete")
            execution.assert_not_called()
        self.assertEqual(interest(checkpoint), before)

    def test_missing_peer_and_budget_do_not_create_a_checkpoint(self):
        subject = candidate(self.root / "preflight", (1, 1, 3))
        checkpoint = self.root / "admission"
        pin = sha256_bytes(canon(subject))
        result = retry_checkpoint.checkpoint_retry_impact(checkpoint, subject, pin, max_checks=2)
        self.assertEqual(result["reason"], "mandatory_check_budget_exhausted")
        self.assertFalse(checkpoint.exists())
        subject["runtime"].pop("client")
        pin = sha256_bytes(canon(subject))
        result = retry_checkpoint.checkpoint_retry_impact(checkpoint, subject, pin, max_checks=3)
        self.assertEqual(result["reason"], "missing_runtime_peer")
        self.assertFalse(checkpoint.exists())

    def test_checkpoint_rejects_relative_and_invalid_path_names(self):
        subject = {"runtime": {}}
        pin = sha256_bytes(canon(subject))
        cases = (Path("relative/checkpoint"), Path(""), Path("."), Path(".."), Path("/"), self.root / "..")
        with patch.object(retry_checkpoint, "_run_prepared_impact",
                          side_effect=AssertionError("invalid path reached execution")) as execution:
            for invalid in cases:
                with self.subTest(path=str(invalid)):
                    result = retry_checkpoint.checkpoint_retry_impact(invalid, subject, pin, max_checks=3)
                    self.assertEqual((result["status"], result["reason"], result["observations"]),
                                     ("incomplete", "invalid_private_checkpoint_path", []))
            execution.assert_not_called()
        self.assertFalse((Path.cwd() / "relative").exists())

    @unittest.skipUnless(os.environ.get("QA_TEST_KNOWLEDGE_PRODUCER"), "explicit installed producer unavailable")
    def test_installed_producer_cold_warm_cache_purge_and_stale_tree(self):
        producer = str(Path(os.environ["QA_TEST_KNOWLEDGE_PRODUCER"]).resolve(strict=True))
        version = subprocess.run([producer, "--version"], check=True, capture_output=True, timeout=10)
        self.assertTrue(version.stdout.strip())

        subject = candidate(self.root / "feasible", (1, 1, 3), service_before=3, with_declarations=True)
        _, reader, roots = knowledge(subject)
        reader.update(producer="sensei-core", scope_digest=normalized_sha(reader["paths"]))
        del reader["snapshot_digest"]
        producer_grant = self.root / "producer.json"
        checkout_map = self.root / "checkout-map.json"
        producer_grant.write_bytes(canon(reader))
        checkout_map.write_bytes(canon(roots))
        cache, cold, warm = (self.root / name for name in ("cache", "cold", "warm"))
        for directory in (cache, cold, warm):
            directory.mkdir(mode=0o700)
        base = [producer, "knowledge", "export", "--json", "--grant", str(producer_grant), "--roots",
                str(checkout_map), "--cache-parent", str(cache), "--trust-domain", "qa-fixture"]
        # Real extraction reports unresolved dynamic dispatch in the fixture
        # implementations. Its partial result must never be accepted.
        broad = self.root / "broad"
        broad.mkdir(mode=0o700)
        partial = run_command([*base, "--directory", str(broad)], 1)
        self.assertEqual(partial["status"], "incomplete")
        self.assertEqual(admit_snapshot(
            (broad / partial["digest"]).read_bytes(), grant={**reader, "snapshot_digest": partial["digest"]},
            roots=roots,
        ).status, "incomplete")

        # Issue a separate, deliberately scoped declaration-only projection.
        # QA executes its independently pinned runtime wheels in both cases.
        reader["paths"] = {repo: ["retry_contract.py"] for repo in roots}
        reader["scope_digest"] = normalized_sha(reader["paths"])
        producer_grant.write_bytes(canon(reader))
        first = run_command([*base, "--directory", str(cold)], 0)
        second = run_command([*base, "--directory", str(warm)], 0)
        self.assertEqual(first["digest"], second["digest"])
        self.assertEqual(first["cached_graphs"], 0)
        self.assertEqual(second["cached_graphs"], len(roots))
        raw = (cold / first["digest"]).read_bytes()
        self.assertEqual(raw, (warm / second["digest"]).read_bytes())
        reader["snapshot_digest"] = first["digest"]
        options = self.inputs(subject, (raw, reader, roots))
        checkpoint = self.root / "run"
        original = self.cli_retry(options, checkpoint, 0)
        self.assertEqual(original["observations"][0]["attempts"], 3)
        shutil.rmtree(cache)
        self.assertEqual(self.cli_retry(options, checkpoint, 0, resume=True), original)
        self.assertFalse(cache.exists())
        snapshot = self.root / "snapshot.json"
        snapshot.unlink()
        self.assertEqual(self.cli_retry(options, checkpoint, 2, resume=True)["reason"], "missing_snapshot_input")
        snapshot.write_bytes((warm / second["digest"]).read_bytes())
        self.assertEqual(self.cli_retry(options, checkpoint, 0, resume=True), original)

        source = Path(roots["gateway"]) / "retry_contract.py"
        source.write_bytes(source.read_bytes() + b"# changed source\n")
        self.assertEqual(self.cli_retry(options, checkpoint, 2, resume=True)["status"], "stale")
        self.assertEqual(admit_snapshot(raw, grant=reader, roots=roots).status, "stale")

    @unittest.skipUnless(os.environ.get("QA_TEST_KNOWLEDGE_PRODUCER"), "explicit installed producer unavailable")
    def test_installed_workspace_reader_observes_native_checkpoint_without_writes(self):
        from qasensei_v2.workspace import init_workspace_run, run_directory
        from test_planner_attempt_recovery import _run
        from test_sensei_core_3 import http_sink
        from test_sensei_core_4 import GRANT, agree, plan_response, route_boundary

        executable = str(Path(os.environ["QA_TEST_KNOWLEDGE_PRODUCER"]).resolve(strict=True))
        root = self.root / "workspace"
        planner = self.root / "planner"
        run = init_workspace_run(root, repository_id="synthetic/qa", native_run_id="checkpoint-fixture",
                                 story_id="synthetic-story")
        namespace = run["run_namespace"]
        with route_boundary(agree, grant_sha256=GRANT), http_sink(plan_response()) as sends:
            result = _run(planner, None, root=root, namespace=namespace)
            self.assertEqual(result["manifest"]["status"], "completed")
            sent = len(sends)
        rdir = run_directory(root, namespace)
        checkpoint, = (rdir / "checkpoints").glob("*planner.acceptance.checkpoint.json")
        document = json.loads(checkpoint.read_bytes())
        before = interest(root)
        control = [str(root), "--product", "qa-sensei", "--run-namespace", namespace]
        inspect = run_command([executable, "workspace", "inspect", "--sensei-dir", *control], 0)
        self.assertEqual(inspect["status"], "verified")
        verified = run_command(
            [executable, "checkpoint", "verify", "--sensei-dir", *control, "--checkpoint", checkpoint.name,
             "--stage-id", document["stage_id"], "--subject-ref", document["subject_ref"],
             "--revision", str(document["revision"])], 0,
        )
        self.assertEqual(verified["status"], "verified")
        self.assertEqual(interest(root), before)
        with route_boundary(agree, grant_sha256=GRANT), http_sink(plan_response()) as resumed_sends:
            replay = _run(planner, None, resume=True, root=root, namespace=namespace)
            self.assertEqual(replay["manifest"]["total_model_calls"], 0)
            self.assertEqual(resumed_sends, [])
        self.assertEqual(sent, 3)
