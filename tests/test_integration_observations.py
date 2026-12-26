"""Real installed-package checks for mandatory integration assertions (#57, #76, #77)."""
from copy import deepcopy
import json
from pathlib import Path
import tempfile
import unittest

from qasensei_v2 import evidence
from qasensei_v2.common import QAError, normalized_sha, sha256_bytes
from qasensei_v2.oracle import bind_plan, oracle_freeze, oracle_preview, verify_source_candidate
from qasensei_v2.planner.compiler import compile_plans_to_native
from qasensei_v2.planner.envelope import build_stage_output
from qasensei_v2.profiles.installed_package import _runner_sha256
from test_integration_stage import _upstream_chain, _valid_int_plan
from test_target_arch_e2e import _catalog_and_policy, _load_builder


PROFILE = "installed-package/1"


class IntegrationObservationsTest(unittest.TestCase):
    def setUp(self):
        self.catalog, self.policy = _catalog_and_policy()
        self.catalog["profiles"][PROFILE]["profile_digest"] = _runner_sha256()
        self.subject, self.acceptance, self.verification = _upstream_chain(
            "ledger-boundaries", ["persist_across_restart", "preserve_prior"], profile=PROFILE)
        self.payload = _valid_int_plan("ledger-boundaries", self.verification["artifact_digest"], profile=PROFILE)
        self.payload["stage_scope"] = "both"
        pre = self.payload["scenarios"][0]
        pre.update(scenario_id="pre", boundary_assertions=["persist_across_restart", "preserve_prior"],
                   evidence_types=["cli_json_stdout"])
        pre["steps"][0].update(action="write_note", expected_effect="new row")
        pre["steps"][1].update(action="restart_service")
        pre["steps"][2].update(action="assert_persisted")
        pre["steps"].insert(0, dict(pre["steps"][0], action="seed_data", step_id="seed",
                                    expected_effect="original row"))
        landed = deepcopy(pre)
        landed.update(scenario_id="land", stage="landed")
        self.payload["scenarios"].append(landed)

    def compile(self, **extra):
        integration = build_stage_output(
            stage="integration", request_id="req-int", operation_id="op-int", attempt_id="control",
            subject=self.subject, projected_input={"story_id": self.payload["story_id"]},
            sanitized_input_digest=normalized_sha(self.payload), prompt_version="integration-designer/1.1",
            route=self.verification["route"], status="completed", payload_schema=self.payload["schema"],
            payload=self.payload, parent_artifact_digest=self.verification["artifact_digest"],
        )
        return compile_plans_to_native(
            subject=self.subject, acceptance_output=self.acceptance, verification_output=self.verification,
            integration_output=integration, catalog=self.catalog,
            check_overrides={"CHK-restart": {
                "actions": [{"action": "cli_add", "op": "add", "text": "baseline"},
                            {"action": "cli_show", "op": "argv", "args": ["list", "--json"], "parse_json": True}],
                "expected": {"count": 1, "ids": ["entry-1"], "entries": {"entry-1": "baseline"}},
            }, **extra},
        )

    def test_compiler_cannot_substitute_the_last_read_for_a_required_assertion(self):
        for override in ({"actions": [{"action": "cli_boot", "op": "version"}]},
                         {"expected": {"text": "new row"}}, {"comparator": "subset_json"}):
            with self.subTest(override=override), self.assertRaises(QAError) as held:
                self.compile(**{"INT-pre": override})
            self.assertEqual(held.exception.code, "unresolved_integration_scenario")
        scenario = self.payload["scenarios"][1]
        scenario["steps"][-1]["action"] = "assert_persisted"
        with self.assertRaises(QAError) as held:
            self.compile()
        self.assertEqual(held.exception.code, "unresolved_integration_scenario")
        scenario["steps"][-1]["action"] = "assert_unrelated_preserved"
        scenario["steps"].pop(2)
        with self.assertRaises(QAError) as held:
            self.compile()
        self.assertEqual(held.exception.code, "missing_restart_control")

    def test_count_mismatches_are_structured_refusals_in_both_phases(self):
        for scenario in self.payload["scenarios"]:
            original = scenario["boundary_assertions"]
            for changed in (original[:-1], [*original, "extra"]):
                with self.subTest(stage=scenario["stage"], count=len(changed)):
                    scenario["boundary_assertions"] = changed
                    with self.assertRaises(QAError) as held:
                        self.compile()
                    self.assertEqual(held.exception.code, "unresolved_integration_scenario")
                    scenario["boundary_assertions"] = original

    def test_seed_aliases_and_later_writes_are_unrepresentable(self):
        for scenario in self.payload["scenarios"]:
            original = scenario["steps"]
            seed, append, *rest = original
            for steps in ([dict(seed, expected_effect=append["expected_effect"]), append, *rest],
                          [seed, append, dict(append, step_id="again", expected_effect=seed["expected_effect"]), *rest]):
                with self.subTest(stage=scenario["stage"], count=len(steps)):
                    scenario["steps"] = steps
                    with self.assertRaises(QAError) as held:
                        self.compile()
                    self.assertEqual(held.exception.code, "unresolved_integration_scenario")
                    scenario["steps"] = original

    def test_implicit_preservation_has_a_unique_frozen_binding(self):
        from qasensei_v2.profiles.installed_package import _validate_check_actions

        self.split_scenarios()
        latest = self.payload["scenarios"][0]
        latest["preserves_unrelated_data"] = True
        check = next(c for c in self.compile()["draft"]["checks"] if c["check_id"] == "INT-pre-new")
        bindings = check["setup"]["assertions_by_step"]
        self.assertEqual(bindings, {"ST-3": "persist_across_restart", "preserve_unrelated": "preserves_unrelated_data"})
        self.assertEqual(set(bindings), set(check["expected"]["observations"]))
        self.assertEqual(set(bindings), {a["observe_as"] for a in _validate_check_actions(check) if "observe_as" in a})
        latest["steps"][0]["step_id"] = "preserve_unrelated"
        with self.assertRaises(QAError) as held:
            self.compile()
        self.assertEqual(held.exception.code, "unresolved_integration_scenario")

    def test_faults_affect_only_the_selected_read_in_one_two_and_eleven_rows(self):
        import os
        import subprocess
        import sys

        for variant in ("good", "faulty_latest", "faulty_prior"):
            with self.subTest(variant=variant), tempfile.TemporaryDirectory() as tmp:
                cli = Path(tmp) / "ledger.py"
                cli.write_text(_load_builder()._render_cli_py(variant, "1.0.0"), encoding="utf-8")

                def call(*args):
                    return json.loads(subprocess.check_output(
                        [sys.executable, "-I", str(cli), *args, "--json"],
                        env={**os.environ, "NOTES_DATA_DIR": tmp}, timeout=10))

                for size in range(1, 12):
                    self.assertEqual(call("add", "--text", str(size))["id"], f"entry-{size}")
                    if size in (1, 2, 11):
                        # A single row has no predecessor. It must pass the prior-only control.
                        damaged = {"good": None, "faulty_latest": size, "faulty_prior": size - 1}[variant]
                        for number in range(1, size + 1):
                            with self.subTest(size=size, row=number):
                                row = call("show", f"entry-{number}")
                                self.assertEqual(row, {"id": f"entry-{number}",
                                                        "text": "changed" if number == damaged else str(number)})

    def test_ledger_list_uses_the_same_ordered_writes_as_the_frozen_journeys(self):
        from qualify_round2_cli import _build_distinct_overrides

        # Put the list after the integration journey. No landed writes may enter its expected state.
        verification = {"checks": [{"check_id": "Z-list", "independent_observable": "all entries"}]}
        self.payload["scenarios"][1]["steps"][1]["expected_effect"] = "landed only"
        for implicit in (False, True):
            if implicit:
                self.split_scenarios()
                self.payload["scenarios"][0]["preserves_unrelated_data"] = True
            overrides = _build_distinct_overrides(verification, self.payload)
            checks = sorted(self.compile()["draft"]["checks"], key=lambda c: c["check_id"])
            values = [a["text"] for c in checks if c["setup"].get("integration_stage") == "pre_merge"
                      for a in c["actions"] if a["op"] == "add"]
            self.assertNotIn("landed only", values)
            landed = [a["text"] for c in checks if c["setup"].get("integration_stage") == "landed"
                      for a in c["actions"] if a["op"] == "add"]
            self.assertIn("landed only", landed)
            for check in checks:
                if check["setup"].get("integration_stage") == "landed":
                    self.assertNotIn(check["check_id"], overrides)
                    if "ST-3" in check["setup"]["assertions_by_step"]:
                        self.assertEqual(check["expected"]["observations"]["ST-3"]["text"], "landed only")
            values.extend(["pre-Z-list-1", "pre-Z-list-2"])
            self.assertEqual(overrides["Z-list"]["expected"]["entries"],
                             {f"entry-{i}": v for i, v in enumerate(values, 1)})

    def test_frozen_steps_keep_their_observation_and_distinct_expectation(self):
        checks = {c["check_id"]: c for c in self.compile()["draft"]["checks"]}
        for name in ("INT-pre", "INT-land"):
            check = checks[name]
            setup = check["setup"]
            self.assertEqual(setup["assertions_by_step"],
                             {"ST-3": "persist_across_restart", "ST-4": "preserve_prior"})
            self.assertEqual(check["expected"]["observations"], {
                "ST-3": {"id": "$last_id", "text": "new row"},
                "ST-4": {"id": "$seed_id", "text": "original row"},
            })
            self.assertEqual([a.get("observe_as") for a in check["actions"] if a["op"] == "show"],
                             ["ST-3", "ST-4"])
        before = self.compile()["compile_manifest"]["design_sha256"]
        self.payload["scenarios"][0]["steps"][0]["expected_effect"] = "different original"
        changed = self.compile()
        self.assertNotEqual(before, changed["compile_manifest"]["design_sha256"])
        edited = {c["check_id"]: c for c in changed["draft"]["checks"]}
        self.assertEqual(edited["INT-land"], checks["INT-land"])
        self.assertEqual(edited["INT-pre"]["expected"]["observations"]["ST-4"]["text"], "different original")
        self.assertEqual(edited["INT-pre"]["expected"]["observations"]["ST-3"],
                         checks["INT-pre"]["expected"]["observations"]["ST-3"])

    def test_runner_rejects_unmatched_or_aliased_observations_before_dispatch(self):
        from qasensei_v2.profiles.installed_package import _validate_check_actions

        original = next(c for c in self.compile()["draft"]["checks"] if c["check_id"] == "INT-pre")
        _validate_check_actions(original)
        for defect in ("alias", "missing", "suppress", "duplicate", "orphan"):
            bad = deepcopy(original)
            actions, wants = bad["actions"], bad["expected"]["observations"]
            if defect == "alias":
                actions[-1]["note_id"] = wants["ST-4"]["id"] = "$last_id"
            elif defect == "missing":
                del wants["ST-4"]
            elif defect == "suppress":
                actions.pop()
            elif defect == "duplicate":
                actions[-1]["observe_as"] = "ST-3"
            else:
                actions[0].pop("capture_seed")
            with self.subTest(defect=defect), self.assertRaises(QAError) as held:
                _validate_check_actions(bad)
            self.assertEqual(held.exception.code, "pre_dispatch_refusal")

    def test_named_observations_cannot_move_before_writes_or_hide_later_actions(self):
        from qasensei_v2.profiles.installed_package import _validate_check_actions

        original = next(c for c in self.compile()["draft"]["checks"] if c["check_id"] == "INT-land")
        seed, write, boot, latest, prior = original["actions"]
        for actions in ([prior, seed, write, boot, latest],
                        [seed, prior, write, boot, latest],
                        [write, seed, boot, latest, prior],
                        [seed, write, write, boot, latest, prior],
                        [seed, write, boot, latest, prior, write],
                        [seed, write, boot, latest, prior, {"op": "argv", "args": ["--version"]}]):
            with self.subTest(actions=actions):
                with self.assertRaises(QAError) as held:
                    _validate_check_actions({**original, "actions": actions})
                self.assertEqual(held.exception.code, "pre_dispatch_refusal")

    def test_missing_profile_capability_or_cleanup_cannot_weaken_coverage(self):
        entry = self.catalog["profiles"][PROFILE]
        for changes in ({"qualified": False}, {"allowed_actions": ["cli_add", "cli_boot"]}):
            with self.subTest(changes=changes), self.assertRaises(QAError) as held:
                self.catalog["profiles"][PROFILE] = {**entry, **changes}
                self.compile()
            self.assertEqual(held.exception.code, "unresolved_integration_scenario")
        self.catalog["profiles"][PROFILE] = entry
        with self.assertRaises(QAError):
            self.compile(**{"INT-land": {"teardown": {}}})

    def test_persisted_scenarios_refuse_unknown_profiles_steps_and_phases(self):
        for scenario in self.payload["scenarios"]:
            for obj, field, value, reason in (
                (scenario, "profile", "container-service/1", "unresolved_integration_scenario"),
                (scenario, "stage", "future", "invalid_integration_plan"),
                (scenario["steps"][2], "criterion_ids", ["unknown"], "unknown_criterion_id"),
            ):
                with self.subTest(scenario=scenario["scenario_id"], field=field):
                    old = obj[field]
                    obj[field] = value
                    with self.assertRaises(QAError) as held:
                        self.compile()
                    self.assertEqual(held.exception.code, reason)
                    obj[field] = old

    def test_malformed_selected_profiles_are_structured_refusals(self):
        profiles = self.catalog["profiles"]
        valid = profiles[PROFILE]
        for selected, reason in ((PROFILE, "unsupported_required_profile"),
                                 ("container-service/1", "unresolved_integration_scenario")):
            self.payload["scenarios"][0]["profile"] = selected
            for invalid in (None, {}, {"profile_digest": "invalid"}, {**valid, "allowed_actions": [{}]},
                            {**valid, "max_timeout_seconds": None}, {**valid, "requires_teardown": "no"}):
                with self.subTest(profile=selected, entry=invalid):
                    profiles[selected] = invalid
                    try:
                        with self.assertRaises(QAError) as held:
                            self.compile()
                        self.assertEqual(held.exception.code, reason)
                    finally:
                        profiles[selected] = valid

    def test_native_journey_result_shapes_with_fake_drivers(self):
        import test_browser_journey as browser
        import test_container_service as container

        self.split_scenarios()
        for profile, write, read in (("container-service/1", "c_store_write", "c_store_reconnect_read"),
                                     ("browser-journey/1", "ui_save", "ui_reopen")):
            self.catalog["profiles"][profile] = {
                "profile_digest": normalized_sha({"test_double": profile}), "qualified": True, "requires_teardown": True}
            for scenario in self.payload["scenarios"]:
                if scenario["scenario_id"].endswith("-new"):
                    scenario["profile"] = profile
                    scenario["steps"][0]["action"] = write
                    scenario["steps"][-1]["action"] = read
            checks = [c for c in self.compile()["draft"]["checks"] if c["profile"] == profile]
            self.assertEqual({c["setup"]["integration_stage"] for c in checks}, {"pre_merge", "landed"})
            for check in checks:
                stage = check["setup"]["integration_stage"]
                for persists in (True, False):
                    with self.subTest(profile=profile, stage=stage, persists=persists), tempfile.TemporaryDirectory() as tmp:
                        bound = dict(check, id=check["check_id"], criterion_ids=["C-persist"], required=True)
                        bundle = Path(tmp) / "bundle"
                        if profile == "container-service/1":
                            mode = "B" if persists else "O"
                            plan = container._make_plan(mode=mode, checks=[bound])
                            plan["stage"] = stage
                            result = container.run_container_service_plan(
                                plan, bundle, engine=container.FakeContainerEngine(mode=mode),
                                journal_path=str(Path(tmp) / "journal.json"))
                        else:
                            plan = browser._make_plan(stage=stage)
                            plan.update(check_ids=[bound["id"]], checks=[bound])
                            result = browser.run_browser_journey_plan(
                                plan, bundle, lifecycle=browser.FakeLifecycleController(),
                                driver=browser.FakeBrowserDriver(persist_across_replace=persists))
                        row, = result["checks"]
                        self.assertEqual(result["cleanup_status"], "clean")
                        self.assertEqual(row["status"], "passed" if persists else "failed")
                        self.assertEqual(row["observed"], {"found": persists, "same_id": persists,
                                                           "text": "new row" if persists else None})

    def test_service_and_browser_admit_only_representable_native_observations(self):
        from qasensei_v2.planner.compiler import _compile_integration_actions
        from qasensei_v2.profiles.browser_journey import validate_journey_actions

        for profile, write, read in (("container-service/1", "c_store_write", "c_store_reconnect_read"),
                                     ("browser-journey/1", "ui_save", "ui_reopen")):
            with self.subTest(profile=profile):
                sc = deepcopy(self.payload["scenarios"][0])
                sc["profile"] = profile
                entry = {"requires_teardown": True, "qualified": True}
                with self.assertRaises(QAError):
                    _compile_integration_actions(sc, profile, entry, {})
                sc["steps"] = sc["steps"][1:-1]
                sc["steps"][0]["action"] = write
                sc["steps"][-1]["action"] = read
                sc["boundary_assertions"].pop()
                with self.assertRaises(QAError):
                    _compile_integration_actions(sc, profile, entry, {})
                sc["preserves_unrelated_data"] = False
                actions, expected = _compile_integration_actions(sc, profile, entry, {})
                self.assertIn({"action": "replace_service"}, actions)
                self.assertEqual(expected, {"same_id": True, "found": True, "text": "new row"})
                if profile == "browser-journey/1":
                    validate_journey_actions(actions)
                else:
                    self.assertIn({"action": "c_store_reconnect_read"}, actions)

    def split_scenarios(self):
        # Two mandatory sibling checks per phase. Neither may stand in for the other.
        scenarios = []
        for original in self.payload["scenarios"]:
            latest = deepcopy(original)
            latest["scenario_id"] += "-new"
            latest["steps"].pop()
            latest["steps"].pop(0)  # The landed phase starts with one append to an empty store.
            latest["preserves_unrelated_data"] = False
            latest["boundary_assertions"] = ["persist_across_restart"]
            prior = deepcopy(original)
            prior["scenario_id"] += "-prior"
            prior["steps"].pop(-2)
            prior["boundary_assertions"] = ["preserve_prior"]
            scenarios.extend((latest, prior))
        self.payload["scenarios"] = scenarios

    def test_missing_sibling_holds_even_when_the_other_phase_is_complete(self):
        self.split_scenarios()
        for index in range(4):
            with self.subTest(scenario=index):
                removed = self.payload["scenarios"].pop(index)
                with self.assertRaises(QAError) as held:
                    self.compile()
                self.assertEqual(held.exception.code, "unresolved_integration_obligations")
                self.payload["scenarios"].insert(index, removed)

    def test_each_row_can_fail_independently_in_both_phases(self):
        self.run_controls(split=False)

    def test_each_sibling_can_fail_while_the_other_passes(self):
        self.split_scenarios()
        self.run_controls(split=True)

    def build_case(self, work, variant, key, stage):
        info = _load_builder().build_ledger_git_repo_and_wheel(
            work / "source", work / "dist", variant=variant, operation_id=key, stage=stage)
        candidate = verify_source_candidate(str(info["repo_dir"]), info["commit"], info["base_commit"])
        rc = info["build_receipt"]
        # This is a local fixture build. Nothing was issued by CodeSensei.
        for field in ("authenticated", "attestation_ref", "plan_sha256"):
            rc.pop(field)
        rc["producer"] = "operator"
        for field in ("repository", "base_commit", "commit", "tree", "diff_sha256"):
            self.assertEqual(candidate[field], rc[field])
            self.assertEqual(candidate[field], info["expected_subject"][field])
        trust = {"trusted_producers": ["operator"], "trusted_builders": [rc["builder_id"]],
                 "require_authenticated": False, "allowed_attestation_prefixes": []}
        subject = dict(info["subject"], source_qualified=True, candidate_ref=normalized_sha(candidate))
        provenance = dict(build_receipt=rc, expected_subject=info["expected_subject"], trusted_policy=trust)
        return subject, candidate, info["runtime_profile"], provenance

    def run_controls(self, *, split):
        compiled = self.compile()
        draft, inventory = compiled["draft"], compiled["inventory"]
        preview = oracle_preview(inventory, draft, policy=self.policy, catalog=self.catalog)
        self.assertTrue(preview["valid_for_freeze"], preview["refusals"])
        approval = {"schema": "sensei.qa.oracle-approval/1.0", "approval_ref": "test-only",
                    "approver": "fixture", "decision": "approved", "design_sha256": preview["design_sha256"]}
        oracle, ack = oracle_freeze(inventory, draft, approval, policy=self.policy, catalog=self.catalog)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for variant, failed_step in (("good", None), ("faulty_latest", "ST-3"), ("faulty_prior", "ST-4")):
                for stage, check_id in (("pre_merge", "INT-pre"), ("landed", "INT-land")):
                    with self.subTest(variant=variant, stage=stage):
                        key = f"{variant}-{stage}"
                        work = root / key
                        work.mkdir()
                        subject, source, runtime, provenance = self.build_case(work, variant, key, stage)
                        plan, _, sha = bind_plan(
                            oracle, ack["oracle_sha256"], f"OBL-ledger-boundaries-{stage}", "story", stage,
                            key, subject, PROFILE, candidate_obj=source, runtime_profile=runtime,
                            task_id="boundary", suite="ledger",
                        )
                        plan_path, bundle = work / "plan.json", work / "bundle"
                        plan_path.write_bytes(plan)
                        evidence.run_v2_plan(str(plan_path), sha, str(bundle))
                        export, report = work / "export.json", work / "report.json"
                        evidence.export_v2(str(bundle), str(export), report_out=str(report), **provenance)
                        pins = {"oracle_sha256": ack["oracle_sha256"], "plan_sha256": sha,
                                "stage": stage, "operation_id": key,
                                "expected_artifact_sha256": runtime["expected_wheel_sha256"]}
                        _, verified, _ = evidence.verify_export_v2(
                            str(export), sha256_bytes(export.read_bytes()), str(bundle), report_path=str(report),
                            expected_pins=pins, **provenance)
                        self.assertEqual(verified["lineage_status"], "verified")
                        self.assertTrue(verified["source_qualified"])
                        gate = evidence.gate_v2(verified, oracle_bytes=oracle)
                        receipt = json.loads((bundle / "receipt.json").read_bytes())
                        self.assertEqual(receipt["source"], source)
                        checks = {c["id"]: c for c in receipt["checks"]}
                        self.assertEqual(receipt["cleanup_status"], "clean")
                        if stage == "pre_merge":
                            self.assertEqual(checks.pop("CHK-restart")["status"], "passed")
                        required = ({check_id + "-new": {"ST-3"}, check_id + "-prior": {"ST-4"}}
                                    if split else {check_id: {"ST-3", "ST-4"}})
                        self.assertEqual(set(checks), set(required))
                        for name, steps in required.items():
                            check = checks[name]
                            self.assertTrue(check["required"])
                            self.assertEqual(check["exit_code"], 0)
                            self.assertEqual(check["status"], "failed" if failed_step in steps else "passed")
                            want = check["expected"]["observations"]
                            actual = check["observed"]["observations"]
                            self.assertEqual(set(actual), steps)
                            self.assertEqual(set(want), steps)
                            if split and stage == "landed" and name.endswith("-new"):
                                self.assertEqual(actual["ST-3"]["id"], "entry-1")
                            self.assertEqual(len({row["id"] for row in actual.values()}), len(steps))
                            self.assertEqual({k for k in want if actual[k] != want[k]}, {failed_step} & steps)
                        self.assertEqual(gate["exit_code"], 1 if failed_step else 0)

    def test_absent_profile_nested_step_criterion_and_expected_isolation(self):
        from copy import deepcopy
        from qasensei_v2.planner.compiler import _selected_profile
        from qasensei_v2.profiles.installed_package import _resolve_expected

        with self.assertRaises(QAError) as ctx_p:
            _selected_profile({}, "installed-package/1", code="unresolved_integration_scenario")
        self.assertEqual(ctx_p.exception.code, "unresolved_integration_scenario")
        self.assertEqual(ctx_p.exception.details, {"profile_id": "installed-package/1"})

        # Verify nested step criterion outside scenario criteria is refused before compile.
        self.payload["scenarios"][0]["steps"][0]["criterion_ids"].append("C-unknown")
        with self.assertRaises(QAError) as ctx_c:
            self.compile()
        self.assertIn(ctx_c.exception.code, ("invalid_integration_plan", "unknown_criterion_id"))

        # Verify mutating resolved expected dict does not mutate the caller's spec["expected"].
        raw = {"observations": {"ST-3": {"id": "$last_id", "text": "hello"}}}
        resolved = deepcopy(_resolve_expected(raw, None))
        resolved["observations"]["ST-3"]["id"] = "entry-1"
        self.assertEqual(raw["observations"]["ST-3"]["id"], "$last_id")
