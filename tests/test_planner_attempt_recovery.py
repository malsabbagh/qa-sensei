"""Planner recovery controls count provider sends independently of manifests."""
from __future__ import annotations

from contextlib import closing
from copy import deepcopy
import json
import os
from pathlib import Path
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from qasensei_v2.common import QAError
from qasensei_v2.planner import attempts, record_io, workflow
from qasensei_v2.planner.envelope import default_sanitization_summary
from qasensei_v2 import workspace
from test_planner_stage_manifests_profiles import (
    ADVICE_KIND, ADVICE_SCHEMA, WORKFLOW_OVERLAY_SCHEMA,
    _contracts, _fake_transport, _planner_config, _story, _subject,
)

ACCEPTANCE = "sensei.qa.acceptance-plan/1.0"
VERIFICATION = "sensei.qa.verification-plan/1.0"
INTEGRATION = "sensei.qa.integration-plan/1.0"


def _run(path, sender, *, resume=False, root=None, namespace=None, **changes):
    kwargs = {
        "request_id": "new-process" if resume else "first",
        "operation_id": "same-logical-op",
        "subject": _subject(),
        "story_input": _story(),
        "qualified_profiles": ["installed-package/1"],
        "planner_config": _planner_config(),
        "interface_contracts": _contracts(),
        "out_dir": path,
        "resume": resume,
        "transport_fn": sender,
        # This suite measures crash publication and delivery counts with an
        # in-process fake provider, never network traffic. Keep the packet
        # deterministic here; the separate installed HTTP and sanitization
        # suites still use the real outbound policy.
        "sanitizer": lambda packet: (packet, default_sanitization_summary()),
        "workspace_root": root,
        "workspace_run_namespace": namespace,
    }
    return workflow.run_planning_workflow(**{**kwargs, **changes})


def _child_run(path, boundary, *, resume=False):
    """A real process exits at native boundaries; accepted-call count survives."""
    calls = path.with_suffix(".calls")
    original_sender = _fake_transport([])
    lost_response = {
        "response_lost": ACCEPTANCE,
        "lost_verification": VERIFICATION,
        "lost_integration": INTEGRATION,
        "lost_advice": ADVICE_SCHEMA,
    }.get(boundary)

    def sender(route, messages):
        schema = json.loads(messages[1]["content"])["payload_schema"]
        with calls.open("a", encoding="utf-8") as file:
            file.write(f"{schema}\n")
            file.flush()
            os.fsync(file.fileno())
        if schema == lost_response:
            os._exit(73)
        if boundary == "pause":
            path.with_suffix(".accepted").touch()
            # Block until the independent competitor has inspected the same run.
            import time
            deadline = time.monotonic() + 20
            while not path.with_suffix(".continue").exists():
                if time.monotonic() > deadline:
                    raise RuntimeError("test competitor timed out")
                time.sleep(.01)
        return original_sender(route, messages)

    def instrument(writer, path_matches, phase):
        def wrapped(filename, *args, **kwargs):
            match = path_matches(Path(filename))
            if match and phase == "before":
                os._exit(73)
            value = writer(filename, *args, **kwargs)
            if match and phase == "after":
                os._exit(73)
            return value
        return wrapped

    if boundary in ("before_intent", "after_intent"):
        attempts.write_exclusive = instrument(
            attempts.write_exclusive, lambda p: p.parent.name == "attempts",
            boundary.split("_")[0],
        )
    elif boundary in ("before_outcome", "after_outcome"):
        attempts.write_atomic = instrument(
            attempts.write_atomic, lambda p: p.parent.name == "attempts",
            boundary.split("_")[0],
        )
    elif boundary.startswith(("before_", "after_")):
        phase, kind = boundary.split("_", 1)
        expected = {
            "artifact": path / "stages" / "acceptance" / "stage-acceptance.json",
            "flat": path / "stage-acceptance.json",
            "manifest": path / "stages" / "acceptance" / "stage-manifest.json",
            "aggregate": path / "workflow-manifest.json",
        }[kind]
        workflow.write_atomic = instrument(workflow.write_atomic, lambda p: p.resolve() == expected.resolve(), phase)

    kwargs = {}
    if boundary in ("lost_advice", "resume_advice"):
        kwargs = {
            "overlay": {
                "schema": WORKFLOW_OVERLAY_SCHEMA, "base": "qa-default/1",
                "add": [{"id": "edge-cases", "kind": ADVICE_KIND, "before": "verification",
                         "reads": ["acceptance.criteria"], "feeds": "verification.advice", "optional": True}],
            },
            "overlay_dir": path.parent,
        }
    try:
        value = _run(path, sender, resume=resume, **kwargs)
    except QAError as error:
        print(json.dumps({"code": error.code, "details": error.details}))
        return 2
    print(json.dumps(value["manifest"]))
    return 0


class PlannerAttemptRecoveryTests(unittest.TestCase):
    def test_writer_rechecks_the_admitted_directory_when_locking(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve() / "run"
            original_writer = attempts._writer

            def replace_before_lock(path, owner):
                path.rename(path.with_name("original"))
                path.mkdir()
                return original_writer(path, owner)

            calls = []
            with patch.object(attempts, "_writer", replace_before_lock), self.assertRaises(QAError) as held:
                _run(root, _fake_transport(calls))
            self.assertEqual(held.exception.code, "planner_reconciliation_required")
            self.assertEqual(held.exception.details["reason"], "original_run_directory_unavailable")
            self.assertFalse((root / attempts.RUN_FILE).exists())
            self.assertFalse((root / "planner-route-admission.json").exists())
            self.assertEqual(list(root.iterdir()), [])
            self.assertEqual(calls, [])

    @unittest.skipIf(os.name == "nt", "Windows uses write-through publication")
    def test_directory_sync_stops_at_the_run_parent(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve() / "run"
            path = root / "stages/acceptance/attempts"
            path.mkdir(parents=True)
            chain = [path, path.parent, root / "stages", root, root.parent]
            expected = [item.stat().st_ino for item in chain]
            synced = []

            def observe(fd):
                synced.append(os.fstat(fd).st_ino)

            with patch.object(os, "fsync", observe):
                attempts._sync_run_ancestry(root, root)
                self.assertEqual(synced, expected[-2:])
                synced.clear()
                attempts._sync_run_ancestry(path, root)
                self.assertEqual(synced, expected)
                synced.clear()
                with self.assertRaises(QAError):
                    attempts._sync_run_ancestry(root.with_name("unrelated"), root)
                self.assertEqual(synced, [])

    @unittest.skipIf(os.name == "nt", "Windows uses write-through publication")
    def test_directory_sync_never_flushes_a_replacement_run(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve() / "run"
            path = root / "stages/acceptance/attempts"
            path.mkdir(parents=True)
            original = {item.stat().st_ino for item in (path, path.parent, root / "stages", root, root.parent)}
            synced = []

            def replace_after_first_sync(fd):
                synced.append(os.fstat(fd).st_ino)
                if len(synced) == 1:
                    root.rename(root.with_name("original"))
                    path.mkdir(parents=True)

            with patch.object(os, "fsync", replace_after_first_sync), self.assertRaises(QAError) as held:
                attempts._sync_run_ancestry(path, root)
            self.assertEqual(held.exception.code, "unsafe_path")
            self.assertTrue(synced)
            self.assertLessEqual(set(synced), original)

    def test_retargeted_parent_cannot_receive_even_the_writer_lock(self):
        with tempfile.TemporaryDirectory() as td:
            source = Path(td).resolve() / "source"
            other = source.with_name("other")
            source.mkdir()
            (other / "run").mkdir(parents=True)
            resolve = Path.resolve

            def retarget(path, *args, **kwargs):
                return other if path == source else resolve(path, *args, **kwargs)

            calls = []
            with patch.object(Path, "resolve", retarget), self.assertRaises(QAError) as held:
                _run(source / "run", _fake_transport(calls))
            self.assertEqual(held.exception.details["reason"], "original_run_directory_unavailable")
            self.assertEqual(list((other / "run").iterdir()), [])
            self.assertEqual(calls, [])

    def test_interrupted_intent_publication_requires_reconciliation_on_reentry(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "run"
            calls = []
            before_send = attempts.StageAttempt.before_send

            def interrupted(attempt):
                # Simulate losing control after publication but before setting started.
                attempt._write(attempt.intent, replace=False)
                frozen = attempt.path.read_bytes()
                try:
                    before_send(attempt)
                finally:
                    self.assertEqual(attempt.path.read_bytes(), frozen)

            with patch.object(attempts.StageAttempt, "before_send", interrupted), self.assertRaises(QAError) as held:
                _run(root, _fake_transport(calls))
            self.assertEqual(held.exception.code, "planner_reconciliation_required")
            self.assertEqual(held.exception.details["reason"], "intent_write_conflict")
            with self.assertRaises(QAError) as resumed:
                _run(root, _fake_transport(calls), resume=True)
            self.assertEqual(resumed.exception.details["reason"], "dispatch_outcome_unknown")
            self.assertEqual(calls, [])

    def test_incomplete_exclusive_publication_never_authorizes_a_replay(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "run"
            _run(root, _fake_transport([]))
            record, previous = attempts.latest_attempt(root, "acceptance")
            temp = record.with_name(".tmp-" + "a" * 32)
            os.link(record, temp)
            calls = []
            with self.assertRaises(QAError) as held:
                _run(root, _fake_transport(calls), resume=True)
            self.assertEqual(held.exception.code, "planner_reconciliation_required")
            self.assertEqual(calls, [])
            self.assertTrue(temp.samefile(record))
            temp.unlink()  # Simulate the original writer completing its publication.
            self.assertEqual(attempts.latest_attempt(root, "acceptance"), (record, previous))

    def test_recovery_inputs_require_private_files_before_decoding(self):
        for target in ("planner-route-admission.json", "stages/acceptance/stage-manifest.json",
                       "stages/acceptance/stage-acceptance.json"):
            with self.subTest(target=target), tempfile.TemporaryDirectory() as td:
                root = Path(td) / "run"
                _run(root, _fake_transport([]))
                os.link(root / target, root.with_name("second-name"))
                calls = []
                with self.assertRaises(QAError) as held:
                    if target.startswith("stages/"):
                        workflow.load_stage_manifests(root)
                    else:
                        _run(root, _fake_transport(calls), resume=True)
                self.assertEqual(held.exception.code, "unsafe_path")
                self.assertEqual(calls, [])

    def test_private_records_remain_rooted_at_every_parent(self):
        for index in range(4):
            with self.subTest(index=index), tempfile.TemporaryDirectory() as td:
                root = Path(td).resolve() / "run"
                record = root / "stages/acceptance/attempts/00000001.json"
                record.parent.mkdir(parents=True)
                record.write_bytes(b"owned")
                parent = (root, root / "stages", record.parent.parent, record.parent)[index]
                original = parent.with_name("detached")
                parent.rename(original)
                parent.symlink_to(original, target_is_directory=True)
                with self.assertRaises(QAError):
                    attempts.read_planner_record(record, root=root)
                with self.assertRaises(QAError):
                    attempts.write_exclusive(record.with_name("00000002.json"), b"new", root=root)
                self.assertFalse(record.with_name("00000002.json").exists())

    @unittest.skipIf(os.name == "nt", "Windows pins the writer directory against rename")
    def test_aggregate_projection_cannot_move_to_a_replacement_root(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve() / "run"
            detached = root.with_name("detached")
            publish = workflow.write_atomic

            def replace_before_aggregate(path, data, **kwargs):
                if Path(path).name == "workflow-manifest.json":
                    root.rename(detached)
                    root.mkdir()
                return publish(path, data, **kwargs)

            with patch.object(workflow, "write_atomic", replace_before_aggregate), self.assertRaises(QAError):
                _run(root, _fake_transport([]))
            self.assertTrue((detached / attempts.RUN_FILE).is_file())
            self.assertEqual(list(root.iterdir()), [])

    @unittest.skipIf(os.name == "nt", "Windows pins the writer directory against rename")
    def test_aggregate_does_not_reopen_a_different_directory_to_flush_it(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve() / "run"
            publish, sync = workflow.write_atomic, os.fsync
            replacement = None
            redirected = []

            def swap_after_publication(path, data, **kwargs):
                nonlocal replacement
                publish(path, data, **kwargs)
                if Path(path).name == "workflow-manifest.json":
                    root.rename(root.with_name("published"))
                    root.mkdir()
                    replacement = root.stat()

            def record_sync(fd):
                if replacement is not None and os.path.samestat(os.fstat(fd), replacement):
                    redirected.append(fd)
                sync(fd)

            with patch.object(workflow, "write_atomic", swap_after_publication), patch.object(os, "fsync", record_sync):
                with self.assertRaises(QAError):
                    _run(root, _fake_transport([]))
            self.assertIsNotNone(replacement)
            self.assertEqual(redirected, [])
            self.assertEqual(list(root.iterdir()), [])

    def test_windows_move_leaves_a_reused_staging_name_untouched(self):
        from contextlib import nullcontext

        for replace in (False, True):
            with self.subTest(replace=replace), tempfile.TemporaryDirectory() as td:
                root = Path(td).resolve()
                path = root / "record.json"
                reused = []

                def move(temp, target, overwrite):
                    self.assertEqual(overwrite, replace)
                    os.replace(temp, target)
                    temp.write_bytes(b"next writer")
                    reused.append(temp)

                with patch.object(record_io, "_parent", return_value=nullcontext((None, None))), \
                        patch.object(record_io, "_publish_windows", move):
                    record_io._publish(path, b"published", mode=0o600, root=root, replace=replace)
                self.assertEqual(path.read_bytes(), b"published")
                self.assertEqual(reused[0].read_bytes(), b"next writer")

    def test_first_windows_attempt_keeps_each_parent_pinned_while_creating_children(self):
        from types import SimpleNamespace

        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            journal = root / "stages/acceptance/attempts/00000001.json"
            pins = []
            created = []

            def pin(path, stack):
                pins.append(path)
                stack.callback(pins.pop)

            def mkdir(path, mode, *, dir_fd):
                self.assertIsNone(dir_fd)
                self.assertEqual(pins[-1], path.parent)
                created.append(path)
                os.mkdir(path, mode)

            # Exercise the Windows descent on every OS without replacing
            # process-wide platform flags or requiring Windows privileges.
            windows = SimpleNamespace(name="nt", path=os.path, mkdir=mkdir)
            with patch.object(record_io, "os", windows), patch.object(record_io, "_pin_windows_directory", pin):
                with record_io._parent(root, journal, create=True):
                    self.assertEqual(pins, [root, root / "stages", journal.parent.parent, journal.parent])
                    self.assertEqual(created, pins[1:])
                self.assertEqual(pins, [])

    def test_flat_projection_link_stops_recovery_before_dispatch(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "run"
            _run(root, _fake_transport([]))
            flat = root / "stage-acceptance.json"
            original = flat.rename(root / "original.json")
            flat.symlink_to(original)
            calls = []
            with self.assertRaises(QAError):
                _run(root, _fake_transport(calls), resume=True)
            self.assertEqual(calls, [])

    def _cmd(self, path, boundary, *, resume=False):
        # Invoke a fresh interpreter. In installed CI the package imports from
        # site-packages, while only the test helper is loaded from this folder.
        return [
            sys.executable, str(Path(__file__).resolve()), str(path), boundary,
            "resume" if resume else "initial",
        ]

    def _child(self, path, boundary, *, resume=False, want=0):
        value = subprocess.run(self._cmd(path, boundary, resume=resume),
                               text=True, capture_output=True, timeout=30)
        self.assertEqual(value.returncode, want, value.stdout + value.stderr)
        return json.loads(value.stdout) if value.stdout else None

    def _calls(self, path):
        file = path.with_suffix(".calls")
        return file.read_text().splitlines() if file.exists() else []

    def test_process_loss_then_fresh_process_across_intent_and_publication(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            for boundary, expected_before, held in (
                ("before_intent", [], False),
                ("after_intent", [], True),
                ("response_lost", [ACCEPTANCE], True),
                ("before_outcome", [ACCEPTANCE], True),
                ("after_outcome", [ACCEPTANCE], False),
                ("before_artifact", [ACCEPTANCE], False),
                ("after_artifact", [ACCEPTANCE], False),
                ("before_flat", [ACCEPTANCE], False),
                ("after_flat", [ACCEPTANCE], False),
                ("before_manifest", [ACCEPTANCE], False),
                ("after_manifest", [ACCEPTANCE], False),
                ("before_aggregate", [ACCEPTANCE, VERIFICATION, INTEGRATION], False),
                ("after_aggregate", [ACCEPTANCE, VERIFICATION, INTEGRATION], False),
            ):
                with self.subTest(boundary=boundary):
                    path = root / boundary
                    self._child(path, boundary, want=73)
                    self.assertEqual(self._calls(path), expected_before)
                    output = self._child(path, "none", resume=True, want=2 if held else 0)
                    if held:
                        self.assertEqual(output["code"], "planner_reconciliation_required")
                        self.assertEqual(output["details"]["stage_id"], "acceptance")
                        self.assertEqual(self._calls(path), expected_before)
                    else:
                        self.assertEqual(output["status"], "completed")
                        self.assertEqual(self._calls(path), [ACCEPTANCE, VERIFICATION, INTEGRATION])
                        if expected_before:
                            self.assertIn("acceptance", output["reused_stages"])

    def test_fresh_operation_does_not_adopt_an_existing_output(self):
        for kind in ("empty", "unrelated", "link"):
            if kind == "link" and os.name == "nt":
                continue  # Creating a directory symlink may require Windows privileges.
            with self.subTest(kind=kind), tempfile.TemporaryDirectory() as td:
                root = Path(td).resolve() / "run"
                target = root.with_name("other") if kind == "link" else root
                target.mkdir()
                if kind == "link":
                    root.symlink_to(target, target_is_directory=True)
                if kind == "unrelated":
                    (root / "keep").write_bytes(b"unrelated")
                calls = []
                with self.assertRaises(QAError) as refused:
                    _run(root, _fake_transport(calls))
                self.assertEqual(refused.exception.code, "output_exists")
                self.assertEqual(calls, [])
                self.assertEqual(root.is_symlink(), kind == "link")
                self.assertEqual({p.name: p.read_bytes() for p in target.iterdir()},
                                 {"keep": b"unrelated"} if kind == "unrelated" else {})

    def test_run_directory_with_no_stages_is_a_safe_presend_resume(self):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "no-stage"
            with patch.object(attempts.StageAttempt, "before_send", side_effect=OSError("before any stage write")):
                with self.assertRaisesRegex(OSError, "before any stage write"):
                    _run(path, _fake_transport([]))
            self.assertTrue((path / attempts.RUN_FILE).is_file())
            self.assertFalse((path / "stages").exists())
            recovered = self._child(path, "none", resume=True)
            self.assertEqual(recovered["status"], "completed")
            self.assertEqual(self._calls(path), [ACCEPTANCE, VERIFICATION, INTEGRATION])

    def test_moved_writer_directory_is_never_recreated_or_dispatched(self):
        for boundary in ("inspection", "before_send"):
            with self.subTest(boundary=boundary), tempfile.TemporaryDirectory() as td:
                path = Path(td) / "original"
                moved = path.with_name("moved")
                calls = []
                if boundary == "inspection":
                    with patch.object(attempts.StageAttempt, "before_send", side_effect=OSError("stop before send")):
                        with self.assertRaisesRegex(OSError, "before send"):
                            _run(path, _fake_transport(calls))
                    def relocate(root, **kwargs):
                        path.rename(moved)
                        raise FileNotFoundError(root)

                    with patch.object(workflow, "load_stage_manifests", relocate), self.assertRaises(QAError) as exc:
                        _run(path, _fake_transport(calls), resume=True)
                    self.assertEqual(exc.exception.details["reason"], "resume_directory_disappeared")
                else:
                    original = attempts.StageAttempt.before_send

                    def relocate(attempt):
                        path.rename(moved)
                        return original(attempt)

                    with patch.object(attempts.StageAttempt, "before_send", relocate), self.assertRaises(QAError) as exc:
                        _run(path, _fake_transport(calls))
                    self.assertEqual(exc.exception.details["reason"], "original_run_directory_unavailable")
                self.assertEqual(calls, [])
                self.assertFalse(path.exists())
                self.assertTrue((moved / attempts.RUN_FILE).exists())

    def test_linked_attempt_history_is_refused_before_replay(self):
        for link in ("symlink", "hardlink"):
            with self.subTest(link=link), tempfile.TemporaryDirectory() as td:
                path = Path(td) / "original"
                _run(path, _fake_transport([]))
                record = path / "stages/acceptance/attempts/00000001.json"
                saved = path.with_name("saved-record")
                if link == "symlink":
                    record.rename(saved)
                    record.symlink_to(saved)
                else:
                    os.link(record, saved)
                frozen = saved.read_bytes()
                calls = []
                with self.assertRaises(QAError) as exc:
                    _run(path, _fake_transport(calls), resume=True)
                self.assertEqual(exc.exception.code, "planner_reconciliation_required")
                self.assertEqual(exc.exception.details["reason"], "invalid_attempt_history")
                self.assertEqual(saved.read_bytes(), frozen)
                self.assertEqual(calls, [])

    def test_replaced_writer_cannot_use_another_valid_marker(self):
        for boundary in ("construction", "before_send"):
            with self.subTest(boundary=boundary), tempfile.TemporaryDirectory() as td:
                path = Path(td) / "original"
                other = path.with_name("other")
                moved = path.with_name("moved")
                calls = []
                # Both directories have a real native marker for this operation.
                with patch.object(attempts.StageAttempt, "before_send", side_effect=OSError("stop")):
                    with self.assertRaisesRegex(OSError, "stop"):
                        _run(other, _fake_transport(calls))
                target, name = ((workflow, "_stage_dispatch") if boundary == "construction"
                                else (attempts.StageAttempt, "before_send"))
                original = getattr(target, name)

                def relocate(*args, **kwargs):
                    if not path.is_symlink():
                        path.rename(moved)
                        path.symlink_to(other, target_is_directory=True)
                    return original(*args, **kwargs)

                with patch.object(target, name, relocate), self.assertRaises(QAError) as exc:
                    _run(path, _fake_transport(calls))
                self.assertEqual(exc.exception.code, "planner_reconciliation_required")
                self.assertEqual(exc.exception.details["reason"], "original_run_directory_unavailable")
                self.assertEqual(calls, [])
                self.assertTrue(path.is_symlink())
                self.assertEqual(exc.exception.details["path_error"], "symlink_rejected")
                self.assertFalse((other / "stages").exists())
                self.assertFalse((moved / "stages").exists())

    def test_existing_stage_tree_disappearing_during_resume_holds_without_send(self):
        for boundary in ("inspection", "iteration"):
            with self.subTest(boundary=boundary), tempfile.TemporaryDirectory() as td:
                path = Path(td) / "original"
                self._child(path, "after_intent", want=73)
                stages = path / "stages"
                retained = path.with_name("retained")
                calls = []
                target, name = ((workflow, "_inspect_resumable_stages") if boundary == "inspection"
                                else (Path, "iterdir"))
                original = getattr(target, name)

                def relocate(directory, *args, **kwargs):
                    if directory.resolve() == (path if boundary == "inspection" else stages).resolve() and stages.exists():
                        stages.rename(retained)
                    return original(directory, *args, **kwargs)

                with patch.object(target, name, relocate), self.assertRaises(QAError) as exc:
                    _run(path, _fake_transport(calls), resume=True)
                self.assertEqual(exc.exception.code, "planner_reconciliation_required")
                self.assertEqual(exc.exception.details["reason"], "resume_directory_disappeared")
                self.assertEqual(calls, [])
                self.assertFalse(stages.exists())
                self.assertTrue((retained / "acceptance/attempts/00000001.json").is_file())

    def test_completed_copy_projects_into_fresh_destination_without_dispatch(self):
        with tempfile.TemporaryDirectory() as td:
            source = Path(td) / "original"
            original = _run(source, _fake_transport([]))
            copied = shutil.copytree(source, source.with_name("copy"))
            destination = source.with_name("projection")
            calls = []
            self.assertFalse(destination.exists())
            for _ in range(2):
                projected = _run(destination, _fake_transport(calls), resume=True, stage_dir=copied)
                self.assertEqual(projected["stage_outputs"], original["stage_outputs"])
                self.assertEqual(projected["manifest"]["total_model_calls"], 0)
                self.assertEqual(projected["manifest"]["executed_stages"], [])
                self.assertEqual(calls, [])
                for sid in original["stage_outputs"]:
                    manifest, artifact, _ = workflow.stage_manifest_paths(source, sid)
                    for path in (manifest, artifact, source / f"stage-{sid}.json"):
                        self.assertEqual((destination / path.relative_to(source)).read_bytes(), path.read_bytes())

    def test_separate_projection_cannot_populate_another_native_writer(self):
        with tempfile.TemporaryDirectory() as td:
            source = Path(td) / "original"
            destination = source.with_name("native-destination")
            self._child(source, "none")
            self._child(destination, "before_intent", want=73)
            calls = []
            with self.assertRaises(QAError) as exc:
                _run(destination, _fake_transport(calls), resume=True, stage_dir=source)
            self.assertEqual(exc.exception.details["reason"], "projection_destination_is_native_run")
            self.assertEqual(calls, [])
            self.assertFalse((destination / "stage-acceptance.json").exists())

    def test_lost_response_in_other_roles_holds_before_dependent_calls(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            for boundary, resume_boundary, stage_id, expected in (
                ("lost_advice", "resume_advice", "edge-cases", [ACCEPTANCE, ADVICE_SCHEMA]),
                ("lost_verification", "none", "verification", [ACCEPTANCE, VERIFICATION]),
                ("lost_integration", "none", "integration", [ACCEPTANCE, VERIFICATION, INTEGRATION]),
            ):
                with self.subTest(stage=stage_id):
                    path = root / boundary
                    self._child(path, boundary, want=73)
                    self.assertEqual(self._calls(path), expected)
                    held = self._child(path, resume_boundary, resume=True, want=2)
                    self.assertEqual(held["details"]["stage_id"], stage_id)
                    self.assertEqual(held["details"]["reason"], "dispatch_outcome_unknown")
                    self.assertEqual(self._calls(path), expected)

    def test_original_manifest_write_error_recovers_without_second_acceptance(self):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "workflow"
            mf, art, _ = workflow.stage_manifest_paths(path, "acceptance")
            original = workflow.write_atomic
            calls = []

            def interrupted(filename, *args, **kwargs):
                if Path(filename).resolve() == mf.resolve():
                    raise OSError("interrupted at acceptance manifest write")
                return original(filename, *args, **kwargs)

            with patch.object(workflow, "write_atomic", interrupted), self.assertRaises(QAError) as refusal:
                _run(path, _fake_transport(calls))
            self.assertEqual(refusal.exception.details["reason"], "projection_publication_incomplete")
            self.assertIsInstance(refusal.exception.__cause__, OSError)
            self.assertTrue(art.is_file())
            self.assertFalse(mf.exists())
            artifact = art.read_bytes()
            recovered = _run(path, _fake_transport(calls), resume=True)
            self.assertEqual(recovered["manifest"]["reused_stages"], ["acceptance"])
            self.assertEqual([c["schema"] for c in calls], [ACCEPTANCE, VERIFICATION, INTEGRATION])
            self.assertEqual(art.read_bytes(), artifact)

    def test_lost_ack_reconstructs_exact_envelope_and_manifest_twice(self):
        with tempfile.TemporaryDirectory() as td:
            output = Path(td) / "lost-ack"
            self._child(output, "before_manifest", want=73)
            self.assertFalse((output / "stages/acceptance/stage-manifest.json").exists())
            stored = output / "stages/acceptance/attempts/00000001.json"
            native = json.loads(stored.read_bytes())
            self.assertEqual(native["status"], "completed")
            self.assertEqual(json.loads((output / "stage-acceptance.json").read_bytes()), native["artifact"])
            # Interrupt reconstruction at a real projection write, not a mock of the entire stage.
            self._child(output, "before_manifest", resume=True, want=73)
            self.assertEqual(self._calls(output), [ACCEPTANCE])
            result = self._child(output, "none", resume=True)
            self.assertEqual(result["reused_stages"], ["acceptance"])
            mf, art, _ = workflow.stage_manifest_paths(output, "acceptance")
            self.assertEqual(json.loads(mf.read_bytes()), native["manifest"])
            self.assertEqual(json.loads(art.read_bytes()), native["artifact"])
            self.assertEqual(self._calls(output).count(ACCEPTANCE), 1)
            artifact_before = art.read_bytes()
            manifest_before = mf.read_bytes()
            # The manifest survived, but its stage projection needs reconstruction.
            art.unlink()
            result = self._child(output, "none", resume=True)
            self.assertEqual(result["total_model_calls"], 0)
            self.assertEqual(self._calls(output), [ACCEPTANCE, VERIFICATION, INTEGRATION])
            self.assertEqual(art.read_bytes(), artifact_before)
            self.assertEqual(mf.read_bytes(), manifest_before)

    def test_real_concurrent_resume_only_original_writer_sends(self):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "racing"
            self._child(path, "before_intent", want=73)
            owner = subprocess.Popen(self._cmd(path, "pause", resume=True),
                                     stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            try:
                import time
                deadline = time.monotonic() + 15
                while not path.with_suffix(".accepted").exists():
                    self.assertIsNone(owner.poll(), "first process exited before dispatch")
                    if time.monotonic() > deadline:
                        self.fail("first process did not reach provider")
                    time.sleep(.01)
                self.assertEqual(self._calls(path), [ACCEPTANCE])
                loser = self._child(path, "none", resume=True, want=2)
                self.assertEqual(loser["code"], "concurrent_writer_conflict")
                self.assertEqual(self._calls(path), [ACCEPTANCE])
            finally:
                path.with_suffix(".continue").touch()
                try:
                    output, error = owner.communicate(timeout=20)
                except subprocess.TimeoutExpired:
                    owner.kill()
                    owner.communicate()
                    raise
            self.assertEqual(owner.returncode, 0, output + error)
            self.assertEqual(self._calls(path), [ACCEPTANCE, VERIFICATION, INTEGRATION])

    def test_copy_and_changed_inputs_cannot_launder_uncertain_effect(self):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "uncertain"
            self._child(path, "response_lost", want=73)
            copy = path.with_name("copy")
            shutil.copytree(path, copy)
            result = self._child(copy, "none", resume=True, want=2)
            self.assertEqual(result["details"]["reason"], "planner_copy_is_not_original_writer")
            self.assertEqual(self._calls(copy), [])
            for changes in (
                {"subject": _subject("different-subject")},
                {"operation_id": "different-id"},
                {"stage_dir": path, "out_dir": path.with_name("projection")},
            ):
                with self.subTest(changes=changes), self.assertRaises(QAError) as exc:
                    _run(path, _fake_transport([]), resume=True, **changes)
                self.assertEqual(exc.exception.code, "planner_reconciliation_required")
            self.assertEqual(self._calls(path), [ACCEPTANCE])

    def test_legacy_orphan_holds_but_verified_complete_legacy_still_replays(self):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "legacy"
            initial = _run(path, _fake_transport([]))
            (path / attempts.RUN_FILE).unlink()
            for sid in ("acceptance", "verification", "integration"):
                shutil.rmtree(path / "stages" / sid / "attempts")
            replay_calls = []
            replay = _run(path, _fake_transport(replay_calls), resume=True)
            self.assertEqual(replay_calls, [])
            self.assertEqual(replay["stage_outputs"], initial["stage_outputs"])
            (path / "stages/acceptance/stage-manifest.json").unlink()
            with self.assertRaises(QAError) as exc:
                _run(path, _fake_transport(replay_calls), resume=True)
            self.assertEqual(exc.exception.details["reason"], "legacy_orphan_projection")
            self.assertEqual(replay_calls, [])

    def test_inconsistent_workspace_history_holds_before_dispatch(self):
        for fault in ("missing_tail", "partial_line", "changed_event", "extra_event", "rolled_back_index", "wrong_next"):
            with self.subTest(fault=fault), tempfile.TemporaryDirectory() as td:
                root, output = Path(td) / "sensei", Path(td) / "out"
                ns = workspace.init_workspace_run(
                    root, repository_id="malsabbagh/demo", native_run_id="wf-prefix", story_id="prefix",
                )["run_namespace"]
                run_dir = workspace.run_directory(root, ns)
                log = run_dir / workspace.EVENTS_JSONL_REL
                original = log.read_bytes()
                lines = original.splitlines(keepends=True)
                self.assertTrue(lines)
                if fault == "missing_tail":
                    log.write_bytes(b"".join(lines[:-1]))
                elif fault == "partial_line":
                    log.write_bytes(original[:-1])
                elif fault == "changed_event":
                    event = json.loads(lines[-1])
                    event["summary"] = "Different entry at the same sequence"
                    log.write_bytes(b"".join(lines[:-1]) + workspace.canon(event))
                elif fault == "extra_event":
                    log.write_bytes(original + lines[-1])
                elif fault == "rolled_back_index":
                    # The index rolls back coherently, leaving a longer, valid JSONL journal.
                    with closing(sqlite3.connect(run_dir / workspace.INDEX_DB_REL)) as db, db:
                        db.execute("DELETE FROM events WHERE native_sequence=?", (len(lines) - 1,))
                        db.execute("UPDATE run_meta SET next_sequence=?", (len(lines) - 1,))
                else:
                    with closing(sqlite3.connect(run_dir / workspace.INDEX_DB_REL)) as db, db:
                        db.execute("UPDATE run_meta SET next_sequence=next_sequence+1")
                before = log.read_bytes()
                calls = []
                with self.assertRaises(QAError) as held:
                    _run(output, _fake_transport(calls), root=root, namespace=ns)
                self.assertEqual(held.exception.code, "integrity_failure")
                self.assertEqual(calls, [])
                self.assertEqual(log.read_bytes(), before)
                self.assertFalse(list(output.glob("stages/*/attempts/*.json")))
                self.assertFalse(list(output.glob("stages/*/*manifest*")))

    def test_replaying_a_workspace_event_requires_the_exact_earlier_index_rows(self):
        for state in ("committed", "missing_tail", "append_before_insert"):
            with self.subTest(state=state), tempfile.TemporaryDirectory() as td:
                root, output = Path(td) / "sensei", Path(td) / "out"
                ns = workspace.init_workspace_run(
                    root, repository_id="malsabbagh/demo", native_run_id="wf-prefix", story_id="prefix",
                )["run_namespace"]
                directory = workspace.run_directory(root, ns)
                journal = directory / workspace.EVENTS_JSONL_REL
                index = directory / workspace.INDEX_DB_REL
                if state == "append_before_insert":
                    publish = workspace._ensure_planner_event_line

                    def interrupt(*args, **kwargs):
                        publish(*args, **kwargs)
                        raise OSError("interrupted insert")

                    with patch.object(workspace, "_ensure_planner_event_line", interrupt):
                        with self.assertRaisesRegex(OSError, "interrupted insert"):
                            _run(output, _fake_transport([]), root=root, namespace=ns)
                else:
                    _run(output, _fake_transport([]), root=root, namespace=ns)
                if state == "missing_tail":
                    journal.write_bytes(b"".join(journal.read_bytes().splitlines(keepends=True)[:-1]))
                before = journal.read_bytes()
                with closing(sqlite3.connect(index)) as db, db:
                    row = db.execute("SELECT event_json FROM events WHERE native_sequence=0").fetchone()
                    event = json.loads(row[0])
                    event["summary"] = "Different valid entry at the same index"
                    db.execute("UPDATE events SET event_json=? WHERE native_sequence=0",
                               (workspace.canon(event).decode("utf-8"),))
                    count = db.execute("SELECT COUNT(*) FROM events").fetchone()
                calls = []
                with self.assertRaises(QAError) as held:
                    _run(output, _fake_transport(calls), resume=True, root=root, namespace=ns)
                self.assertEqual(held.exception.code, "integrity_failure")
                self.assertEqual(calls, [])
                self.assertEqual(journal.read_bytes(), before)
                with closing(sqlite3.connect(index)) as db:
                    self.assertEqual(db.execute("SELECT COUNT(*) FROM events").fetchone(), count)

    def test_workspace_pin_event_and_aggregate_recovery_do_not_duplicate(self):
        for fault in ("before_event", "after_append_before_insert", "after_commit"):
            with self.subTest(fault=fault), tempfile.TemporaryDirectory() as td:
                base = Path(td)
                root = base / "sensei"
                run = workspace.init_workspace_run(
                    root, repository_id="malsabbagh/demo", native_run_id="wf-lost-ack", story_id="ledger-ckpt",
                )
                ns = run["run_namespace"]
                path = base / "out"
                calls = []
                field = {
                    "before_event": "_append_event_line",
                    "after_append_before_insert": "_ensure_planner_event_line",
                    "after_commit": "_write_manifest",
                }[fault]
                original = getattr(workspace, field)

                def interrupted(*args, **kwargs):
                    if fault == "after_append_before_insert":
                        original(*args, **kwargs)
                    raise OSError("injected workspace publication failure")

                with patch.object(workspace, field, interrupted), self.assertRaisesRegex(OSError, "publication failure"):
                    _run(path, _fake_transport(calls), root=root, namespace=ns)
                self.assertEqual([c["schema"] for c in calls], [ACCEPTANCE])
                run_dir = workspace.run_directory(root, ns)
                prefix = (run_dir / workspace.EVENTS_JSONL_REL).read_bytes()
                if fault == "after_append_before_insert":
                    # The journal has the acceptance event. The interrupted transaction
                    # must leave neither an event row nor a pin that skips recovery.
                    self.assertEqual(json.loads(prefix.splitlines()[-1])["stage_id"], "planner.acceptance")
                    with closing(sqlite3.connect(run_dir / workspace.INDEX_DB_REL)) as db:
                        self.assertIsNone(db.execute(
                            "SELECT 1 FROM stages WHERE stage_id='planner.acceptance' UNION ALL "
                            "SELECT 1 FROM events WHERE stage_id='planner.acceptance' UNION ALL "
                            "SELECT 1 FROM pins WHERE kind='planner_stage_manifest:acceptance'"
                        ).fetchone())
                second = _run(path, _fake_transport(calls), resume=True, root=root, namespace=ns)
                self.assertEqual(second["manifest"]["reused_stages"], ["acceptance"])
                logs_after = (run_dir / workspace.EVENTS_JSONL_REL).read_bytes()
                self.assertTrue(logs_after.startswith(prefix))
                third = _run(path, _fake_transport(calls), resume=True, root=root, namespace=ns)
                self.assertEqual(third["manifest"]["total_model_calls"], 0)
                self.assertEqual((run_dir / workspace.EVENTS_JSONL_REL).read_bytes(), logs_after)
                self.assertEqual([c["schema"] for c in calls], [ACCEPTANCE, VERIFICATION, INTEGRATION])
                with closing(sqlite3.connect(run_dir / workspace.INDEX_DB_REL)) as db, db:
                    self.assertEqual(db.execute(
                        "SELECT COUNT(*) FROM pins WHERE kind LIKE 'planner_stage_manifest:%'"
                    ).fetchone()[0], 3)
                    self.assertEqual(db.execute(
                        "SELECT COUNT(*) FROM events WHERE event_kind='qa.planner.stage.recorded.v1'"
                    ).fetchone()[0], 3)
                    self.assertEqual(logs_after, b"".join(
                        row[0].encode("utf-8") for row in db.execute(
                            "SELECT event_json FROM events ORDER BY native_sequence"
                        )
                    ))
                self.assertEqual(workspace.inspect_workspace_run(root, ns)["issues"], [])

    def test_read_only_workspace_copy_refuses_before_send(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "sensei"
            run = workspace.init_workspace_run(
                root, repository_id="malsabbagh/demo", native_run_id="wf-copy", story_id="ledger-ckpt",
            )
            copy = root.with_name("sensei-copy")
            shutil.copytree(root, copy)
            calls = []
            with self.assertRaises(QAError) as exc:
                _run(root.with_name("out"), _fake_transport(calls), root=copy, namespace=run["run_namespace"])
            self.assertEqual(exc.exception.code, "readonly_copy_cannot_write")
            self.assertEqual(calls, [])

    def test_explicit_prior_reuse_keeps_original_receipt_under_distinct_operation(self):
        with tempfile.TemporaryDirectory() as td:
            original = Path(td) / "original"
            fresh = original.with_name("later")
            calls = []
            initial = _run(original, _fake_transport(calls))
            manifest, artifacts = workflow.load_prior_workflow_artifacts(original / "workflow-manifest.json")
            seeded = _run(fresh, _fake_transport(calls), operation_id="later-op",
                          prior_manifest=manifest, prior_artifacts=artifacts)
            self.assertEqual(seeded["stage_outputs"], initial["stage_outputs"])
            resumed = _run(fresh, _fake_transport(calls), resume=True, operation_id="later-op")
            self.assertEqual(resumed["stage_outputs"], initial["stage_outputs"])
            self.assertEqual([row["schema"] for row in calls], [ACCEPTANCE, VERIFICATION, INTEGRATION])

    def test_prior_run_marker_disappearing_is_a_typed_hold(self):
        with tempfile.TemporaryDirectory() as td:
            previous = Path(td) / "previous"
            _run(previous, _fake_transport([]))
            manifest = previous / "workflow-manifest.json"
            marker = previous / attempts.RUN_FILE
            original_exists = os.path.lexists

            def lose_after_lookup(path):
                exists = original_exists(path)
                if exists and Path(path) == marker:
                    marker.unlink()
                return exists

            with patch.object(os.path, "lexists", lose_after_lookup):
                with self.assertRaises(QAError) as lost:
                    workflow.load_prior_workflow_artifacts(manifest)
            self.assertEqual(lost.exception.code, "planner_reconciliation_required")
            self.assertEqual(lost.exception.details["reason"], "prior_run_identity_missing")

    def test_shared_projection_cannot_be_republished(self):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "shared-projection"
            _run(path, _fake_transport([]))
            acceptance = path / "stage-acceptance.json"
            frozen = acceptance.read_bytes()
            retained = path.with_name("retained-copy")
            os.link(acceptance, retained)
            calls = []
            with self.assertRaises(QAError) as held:
                _run(path, _fake_transport(calls), resume=True)
            self.assertEqual(held.exception.code, "unsafe_path")
            self.assertEqual(calls, [])
            self.assertEqual(retained.read_bytes(), frozen)

    def test_prior_stage_identity_mismatch_is_refused_without_dispatch(self):
        with tempfile.TemporaryDirectory() as td:
            previous = Path(td) / "previous"
            _run(previous, _fake_transport([]))
            manifest, artifacts = workflow.load_prior_workflow_artifacts(previous / "workflow-manifest.json")
            artifacts["acceptance"] = artifacts["verification"]
            calls = []
            with self.assertRaises(QAError) as exc:
                _run(previous.with_name("new"), _fake_transport(calls), operation_id="fresh-op",
                     prior_manifest=manifest, prior_artifacts=artifacts)
            self.assertEqual(exc.exception.code, "stage_mismatch")
            self.assertEqual(calls, [])

    def test_completion_reentry_is_byte_idempotent_with_and_without_dispatch_intent(self):
        original = attempts.StageAttempt.complete
        calls = []
        touched = []

        def repeated(attempt, artifact, manifest):
            original(attempt, artifact, manifest)
            frozen = attempt.path.read_bytes()
            original(attempt, artifact, manifest)
            self.assertEqual(attempt.path.read_bytes(), frozen)
            touched.append(attempt.started)

        with tempfile.TemporaryDirectory() as td, patch.object(attempts.StageAttempt, "complete", repeated):
            original_out = Path(td) / "sent"
            _run(original_out, _fake_transport(calls))
            prior, artifacts = workflow.load_prior_workflow_artifacts(original_out / "workflow-manifest.json")
            _run(original_out.with_name("imported"), _fake_transport(calls), operation_id="import-op",
                 prior_manifest=prior, prior_artifacts=artifacts)
            self.assertEqual([call["schema"] for call in calls], [ACCEPTANCE, VERIFICATION, INTEGRATION])
            self.assertEqual(touched, [True, True, True, False, False, False])

    def test_profile_change_after_completed_generation_does_not_replace_history(self):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "profile-change"
            first = _run(path, _fake_transport([]))
            retained = path / "stages/verification/attempts/00000001.json"
            frozen = retained.read_bytes()
            cfg = deepcopy(_planner_config())
            cfg["stage_overrides"]["verification"] = {**cfg["default_route"], "model": "different:latest"}
            calls = []
            with self.assertRaises(QAError) as changed:
                _run(path, _fake_transport(calls), planner_config=cfg, resume=True)
            self.assertEqual(changed.exception.code, "llm_route_changed")
            self.assertEqual(calls, [])
            self.assertEqual(retained.read_bytes(), frozen)
            # A new prompt on the *same* admitted route can advance the
            # stage generation without rewriting the first attempt.
            prompt, version = workflow._BUILTIN_PROMPTS["verification"]
            with patch.dict(workflow._BUILTIN_PROMPTS, {"verification": (prompt, version + "-v2")}):
                second = _run(path, _fake_transport(calls), resume=True)
            self.assertEqual(second["invalidated_stages"], ["verification", "integration"])
            self.assertEqual(second["manifest"]["reused_stages"], ["acceptance"])
            self.assertEqual([c["schema"] for c in calls], [VERIFICATION, INTEGRATION])
            self.assertEqual(retained.read_bytes(), frozen)
            self.assertNotEqual(first["stage_outputs"]["verification"]["attempt_id"],
                                second["stage_outputs"]["verification"]["attempt_id"])

    def test_latest_attempt_pins_directory_against_swap_and_symlink(self):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "original"
            other = Path(td) / "other"
            _run(path, _fake_transport([]))
            _run(other, _fake_transport([]))
            att_dir = path / "stages/acceptance/attempts"
            saved = path / "stages/acceptance/attempts-saved"

            # Regular file at attempts path -> invalid_attempt_history hold.
            att_dir.rename(saved)
            att_dir.write_text("not a dir", encoding="utf-8")
            with self.assertRaises(QAError) as exc:
                attempts.latest_attempt(path, "acceptance")
            self.assertEqual(exc.exception.code, "planner_reconciliation_required")
            self.assertEqual(exc.exception.details["reason"], "invalid_attempt_history")
            att_dir.unlink()

            # Symlink at attempts path -> symlink_rejected.
            att_dir.symlink_to(other / "stages/acceptance/attempts", target_is_directory=True)
            with self.assertRaises(QAError) as exc:
                attempts.latest_attempt(path, "acceptance")
            self.assertEqual(exc.exception.code, "symlink_rejected")
            att_dir.unlink()
            saved.rename(att_dir)

            # Swapping attempts directory mid-read must fail the pinned identity check.
            seen_targets = []
            orig_scandir = os.scandir
            orig_read = attempts.read_record_in_dir

            def tracking_scandir(target):
                seen_targets.append(target)
                return orig_scandir(target)

            def swap_during_read(directory, dir_fd, name, *, limit=attempts.ATTEMPT_CAP):
                data = orig_read(directory, dir_fd, name, limit=limit)
                att_dir.rename(saved)
                (other / "stages/acceptance/attempts").rename(att_dir)
                return data

            with patch.object(os, "scandir", tracking_scandir), \
                    patch.object(attempts, "read_record_in_dir", swap_during_read), \
                    self.assertRaises(QAError) as exc:
                attempts.latest_attempt(path, "acceptance")
            self.assertEqual(exc.exception.code, "unsafe_path")
            if os.name != "nt":
                self.assertTrue(any(isinstance(t, int) for t in seen_targets))

    def test_replay_source_complete_guards_intent_mismatch_and_vanished_record(self):
        with tempfile.TemporaryDirectory() as td:
            source = Path(td) / "source"
            dest = (Path(td) / "dest").resolve()
            out = _run(source, _fake_transport([]))
            acc_art = out["stage_outputs"]["acceptance"]
            ver_art = out["stage_outputs"]["verification"]
            dest.mkdir(mode=0o700)
            owner = attempts._owner_digest(dest)
            run_doc = {"schema": attempts.RUN_SCHEMA, "operation_id": "replay-op",
                       "owner_sha256": owner, "mode": "native_writer"}
            attempts.write_exclusive(str(dest / attempts.RUN_FILE), attempts.canon(run_doc), root=dest)
            spec = next(s for s in workflow.resolve_workflow_recipe()["stages"] if s["id"] == "acceptance")
            binding = workflow._attempt_binding(spec, "replay-op", acc_art["subject"], "1" * 64, "2" * 64, [])
            _, _, art_rel = workflow.stage_manifest_paths(dest, "acceptance")
            mf = workflow.build_stage_manifest(
                stage_spec=spec,
                effective_recipe_sha256="1" * 64,
                parent_artifact_digests=[],
                input_sha256="2" * 64,
                output_bytes=attempts.canon(acc_art),
                output_artifact_path=art_rel,
                status="completed",
            )
            with attempts._writer(dest, owner):
                att = attempts.StageAttempt(dest, binding, replay_source=acc_art)
                with self.assertRaises(QAError) as mismatch:
                    att.complete(ver_art, mf)
                self.assertEqual(mismatch.exception.details["reason"], "returned_outcome_binding_mismatch")

                # A dispatch_intent file must not be accepted on a replay_source attempt.
                att._write(att.intent, replace=False)
                with self.assertRaises(QAError) as conflict:
                    att.complete(acc_art, mf)
                self.assertEqual(conflict.exception.details["reason"], "attempt_completion_conflict")
                att.path.unlink()

                # First commit succeeds, second is byte-idempotent, vanished record fails closed.
                att.complete(acc_art, mf)
                frozen = att.path.read_bytes()
                att.complete(acc_art, mf)
                self.assertEqual(att.path.read_bytes(), frozen)
                att.path.unlink()
                with self.assertRaises(QAError) as missing:
                    att.complete(acc_art, mf)
                self.assertEqual(missing.exception.details["reason"], "dispatch_intent_missing")

    def test_attempt_complete_before_aggregate_for_later_stage_recovers_without_duplicate_calls(self):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "crash-after-ver-complete"
            calls1 = []
            original_complete = attempts.StageAttempt.complete

            def crash_after_verification(attempt, artifact, manifest):
                original_complete(attempt, artifact, manifest)
                if artifact["stage"] == "verification":
                    raise RuntimeError("exit after verification attempt complete")

            with patch.object(attempts.StageAttempt, "complete", crash_after_verification):
                with self.assertRaisesRegex(RuntimeError, "verification attempt complete"):
                    _run(path, _fake_transport(calls1))
            self.assertEqual([c["schema"] for c in calls1], [ACCEPTANCE, VERIFICATION])
            self.assertFalse((path / "workflow-manifest.json").exists())
            self.assertTrue((path / "stages/verification/attempts/00000001.json").is_file())

            calls2 = []
            resumed = _run(path, _fake_transport(calls2), resume=True)
            self.assertEqual([c["schema"] for c in calls2], [INTEGRATION])
            self.assertEqual(resumed["manifest"]["reused_stages"], ["acceptance", "verification"])
            self.assertEqual(resumed["manifest"]["executed_stages"], ["integration"])
            self.assertTrue((path / "workflow-manifest.json").is_file())

    def test_directory_sync_rejects_replacement_before_any_fsync(self):
        if os.name == "nt":
            self.skipTest("POSIX dir_fd sync check")
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve() / "run"
            path = root / "stages/acceptance/attempts"
            path.mkdir(parents=True)
            orig_fstat = os.fstat
            synced = []
            swapped = False

            def swap_before_fsync(fd):
                nonlocal swapped
                info = orig_fstat(fd)
                if not swapped and info.st_ino == path.stat().st_ino:
                    swapped = True
                    root.rename(root.with_name("moved"))
                    path.mkdir(parents=True)
                return info

            with patch.object(os, "fstat", swap_before_fsync), \
                    patch.object(os, "fsync", lambda fd: synced.append(fd)), \
                    self.assertRaises(QAError) as held:
                attempts._sync_run_ancestry(path, root)
            self.assertEqual(held.exception.code, "unsafe_path")
            self.assertTrue(swapped)
            self.assertEqual(synced, [])

    def test_writer_rejects_mismatched_admitted_stat_even_with_matching_owner_digest(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve() / "run"
            other = root.with_name("other")
            root.mkdir()
            other.mkdir()
            admitted = other.lstat()
            owner = attempts._owner_digest(root, root.lstat())
            token = attempts._pending_admitted.set(admitted)
            try:
                with self.assertRaises(QAError) as held:
                    with attempts._writer(root, owner):
                        pass
            finally:
                attempts._pending_admitted.reset(token)
            self.assertEqual(held.exception.code, "planner_reconciliation_required")
            self.assertEqual(held.exception.details["reason"], "original_run_directory_unavailable")
            self.assertFalse((root / ".qa-planner-writer.lock").exists())

    def test_hardlinked_event_log_and_skipped_replay_sequence_fail_closed(self):
        with tempfile.TemporaryDirectory() as td:
            root, output = Path(td) / "sensei", Path(td) / "out"
            ns = workspace.init_workspace_run(
                root, repository_id="malsabbagh/demo", native_run_id="wf-hardlink", story_id="hl",
            )["run_namespace"]
            _run(output, _fake_transport([]), root=root, namespace=ns)
            rdir = workspace.run_directory(root, ns)
            journal = rdir / workspace.EVENTS_JSONL_REL
            alias = rdir / "events-alias.jsonl"
            os.link(journal, alias)
            with self.assertRaises(QAError) as read_exc:
                list(workspace._planner_event_lines(rdir))
            self.assertEqual(read_exc.exception.code, "integrity_failure")
            with self.assertRaises(QAError) as append_exc:
                workspace._append_event_line(rdir, {"dummy": True})
            self.assertEqual(append_exc.exception.code, "integrity_failure")
            alias.unlink()

            db_path = rdir / workspace.INDEX_DB_REL
            def _skipped_lines(_rdir):
                yield (1, b'{"dummy":true}\n')

            with closing(sqlite3.connect(db_path)) as db:
                db.row_factory = sqlite3.Row
                with patch.object(
                    workspace, "_planner_event_lines", _skipped_lines,
                ), self.assertRaises(QAError) as skip_exc:
                    workspace._check_planner_event_prefix(db, rdir, 0, replay_line=b'{"target":true}\n')
            self.assertEqual(skip_exc.exception.code, "integrity_failure")

    def test_reused_checkpoint_uses_flag_even_if_returned_artifact_differs_from_entry(self):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "reused-flag"
            _run(path, _fake_transport([]))
            orig_reuse = workflow._try_reuse_stage_checkpoint
            seen = []

            def mutated_reuse(*args, **kwargs):
                art, reason = orig_reuse(*args, **kwargs)
                if art is not None and art["stage"] == "acceptance":
                    # Simulate the checkpoint entry's artifact differing from the
                    # returned object after reuse; orig_mf must still come from
                    # the explicit reused_from_checkpoint flag, not dict equality.
                    kwargs["stage_checkpoints"]["acceptance"]["artifact"] = None
                return art, reason

            orig_project = workflow._project_stage

            def spy_project(out_path, spec, artifact, **kwargs):
                if spec["id"] == "acceptance":
                    seen.append(kwargs["checkpoint"])
                return orig_project(out_path, spec, artifact, **kwargs)

            with patch.object(workflow, "_try_reuse_stage_checkpoint", mutated_reuse), \
                    patch.object(workflow, "_project_stage", spy_project):
                resumed = _run(path, _fake_transport([]), resume=True)
            self.assertEqual(resumed["manifest"]["reused_stages"], ["acceptance", "verification", "integration"])
            self.assertEqual(len(seen), 1)
            self.assertIsNotNone(seen[0])


if __name__ == "__main__":
    if len(sys.argv) == 4 and sys.argv[3] in ("resume", "initial"):
        raise SystemExit(_child_run(Path(sys.argv[1]), sys.argv[2], resume=sys.argv[3] == "resume"))
    unittest.main()
