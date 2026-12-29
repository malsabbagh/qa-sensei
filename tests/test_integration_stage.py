"""Tests for Integration Designer stage (`IntegrationPlan/v1`, #57)."""
from copy import deepcopy
import json
import unittest

from jsonschema import Draft202012Validator

from qasensei_v2.common import QAError
from qasensei_v2.contracts import standalone_v2, validate_v2
from qasensei_v2.planner import resolve_stage_route
from qasensei_v2.planner.acceptance import ACCEPTANCE_PLAN_SCHEMA, run_acceptance_stage
from qasensei_v2.planner.integration import (
    INTEGRATION_PLAN_SCHEMA,
    run_integration_stage,
    validate_integration_plan,
)
from qasensei_v2.planner.routing import PLANNER_CONFIG_SCHEMA
from qasensei_v2.planner.verification import VERIFICATION_PLAN_SCHEMA, run_verification_stage


def _subject(story_id):
    return {
        "repo": "malsabbagh/notes",
        "base": "1" * 40,
        "head": None,
        "source_id": story_id,
        "content_sha256": "d" * 64,
    }


def _route(stage):
    return resolve_stage_route(
        {
            "schema": PLANNER_CONFIG_SCHEMA,
            "default_route": {"provider": "local-ollama", "model": "gemma4:latest", "max_repair_attempts": 0},
        },
        stage,
        env={},
    )


def _upstream_ver(story_id, boundary_obligations):
    subj, _, ver = _upstream_chain(story_id, boundary_obligations)
    return subj, ver


def _upstream_chain(story_id, boundary_obligations, *, profile="container-service/1"):
    subj = _subject(story_id)
    story = {
        "story_id": story_id,
        "title": "Persist notes across restart",
        "requirements": [
            {"id": "R-persist", "text": "Saved note persists across service restart.", "mandatory": True},
        ],
        "user_outcomes": ["Note survives restart."],
        "scope": "integrated_feature",
        "policy_constraints": [],
        "clarifications": [],
    }
    acc_plan = {
        "schema": ACCEPTANCE_PLAN_SCHEMA,
        "story_id": story_id,
        "revision": 1,
        "prior_revision_digest": None,
        "ambiguity_status": "clear",
        "independence_statement": {"isolated_from_candidate": True, "limitations": []},
        "criteria": [{
            "criterion_id": "C-persist",
            "requirement_ids": ["R-persist"],
            "origin": "owner_requirement",
            "mandatory": True,
            "summary": "Saved note persists across service restart.",
            "pass_condition": "Note is readable after service restart.",
            "fail_condition": "Note missing after service restart despite HTTP 200.",
            "waivable": False,
        }],
        "scope_exclusions": [],
        "unresolved_questions": [],
    }
    acc_out = run_acceptance_stage(
        request_id="req-a", operation_id="op-a", attempt_id="att-a",
        subject=subj, story_input=story, route=_route("acceptance"),
        transport_fn=lambda r, m: (json.dumps(acc_plan), "gemma4:latest", {"input_tokens": 1, "output_tokens": 1, "total_tokens": 2, "cost_usd": None, "known": True}),
        mode="mock",
    )
    vp = {
        "schema": VERIFICATION_PLAN_SCHEMA,
        "story_id": story_id,
        "acceptance_revision": 1,
        "parent_artifact_digest": acc_out["artifact_digest"],
        "checks": [{
            "check_id": "CHK-restart",
            "criterion_ids": ["C-persist"],
            "level": "integration" if boundary_obligations else "unit",
            "profile": profile if boundary_obligations else "python-json-check/1",
            "proof_tier": "required",
            "fixture_ref": "fixtures/notes-v2/inventory.json",
            "independent_observable": "note body read after container replace",
            "expected_observable": {"found_after_replace": True},
            "negative_control": {
                "description": "Memory-only wiring returns HTTP 200 on write but loses note after restart",
                "discriminating_observable": {"found_after_replace": False},
            },
            "evidence_type": "persisted_state",
            "inconclusive_disposition": "hold",
            "clarification_owner": "qa-lead",
        }],
        "boundary_obligations": boundary_obligations,
        "risk_selection": None,
    }
    return subj, acc_out, run_verification_stage(
        request_id="req-v", operation_id="op-v", attempt_id="att-v",
        subject=subj, acceptance_output=acc_out,
        qualified_profiles=[profile, "python-json-check/1"],
        route=_route("verification"),
        transport_fn=lambda r, m: (json.dumps(vp), "gemma4:latest", {"input_tokens": 1, "output_tokens": 1, "total_tokens": 2, "cost_usd": None, "known": True}),
        mode="mock",
    )


def _valid_int_plan(story_id, parent_digest, *, profile="container-service/1"):
    return {
        "schema": INTEGRATION_PLAN_SCHEMA,
        "story_id": story_id,
        "applicability": "applicable",
        "not_applicable_reason": None,
        "parent_artifact_digest": parent_digest,
        "stage_scope": "pre_merge",
        "components": ["app-service", "datastore"],
        "setup_steps": ["Seed unrelated existing note N-0"],
        "scenarios": [{
            "scenario_id": "SC-restart-durability",
            "criterion_ids": ["C-persist"],
            "profile": profile,
            "stage": "pre_merge",
            "steps": [
                {"step_id": "ST-1", "action": "c_store_write", "target": "app-service", "criterion_ids": ["C-persist"], "expected_effect": "Note stored"},
                {"step_id": "ST-2", "action": "replace_service", "target": "app-service", "criterion_ids": ["C-persist"], "expected_effect": "App container replaced"},
                {"step_id": "ST-3", "action": "c_store_reconnect_read", "target": "datastore", "criterion_ids": ["C-persist"], "expected_effect": "Note survives restart"},
                {"step_id": "ST-4", "action": "assert_unrelated_preserved", "target": "datastore", "criterion_ids": ["C-persist"], "expected_effect": "Unrelated note N-0 preserved"},
            ],
            "boundary_assertions": ["HTTP 200 alone does not prove durability; post-restart read must match", "Existing note N-0 survives"],
            "failure_restart_control": {
                "control_type": "memory_only_loss",
                "description": "In-memory app returns HTTP 200 on write but loses data after replace_service",
                "fails_when": "found_after_replace is false",
            },
            "preserves_unrelated_data": True,
            "evidence_types": ["persisted_state", "http_response"],
        }],
        "cleanup_steps": ["teardown owned containers and volumes"],
    }


class IntegrationStageTests(unittest.TestCase):
    def test_agent_projection_names_restart_reads_without_weakening_phase_validation(self):
        names = ["persist_current_after_restart", "prior_row_survives_restart", "preserve_other"]
        profile = "installed-package/1"
        subject, _, verification = _upstream_chain("restart-hints", names, profile=profile)
        plan = _valid_int_plan("restart-hints", verification["artifact_digest"], profile=profile)
        plan["stage_scope"] = "both"
        pre = plan["scenarios"][0]
        pre["steps"][0]["action"] = "write_note"
        pre["steps"][1]["action"] = "restart_service"
        pre["steps"][2]["action"] = "assert_persisted"
        pre["boundary_assertions"] = [names[0], names[2]]
        pre_other = deepcopy(pre)
        pre_other.update(scenario_id="pre-other", boundary_assertions=[names[1]], preserves_unrelated_data=False)
        pre_other["steps"].pop()
        landed = deepcopy(pre)
        landed.update(scenario_id="post", stage="landed")
        landed_other = deepcopy(pre_other)
        landed_other.update(scenario_id="post-other", stage="landed")
        plan["scenarios"].extend([pre_other, landed, landed_other])
        inspected = []

        packets = []

        def execute(*answers):
            pending = iter(answers)

            def fake(_route, messages):
                packet = json.loads(messages[1]["content"])
                packets.append(packet)
                inspected.append(packet["input"])
                return json.dumps(next(pending)), "fixture", {"input_tokens": 1, "output_tokens": 1,
                                                       "total_tokens": 2, "cost_usd": None, "known": True}

            return run_integration_stage(
                request_id="req", operation_id="op", attempt_id="att", subject=subject,
                verification_output=verification, interface_contracts=[{"name": "ledger-store"}],
                qualified_environments=[profile], route=resolve_stage_route(
                    None, "integration", env={}, invocation={"provider": "local-ollama", "model": "fixture",
                                                              "max_retries": len(answers) - 1},
                ), transport_fn=fake, mode="mock", require_landed_scenario=True,
            )

        result = execute(plan)
        self.assertEqual(result["status"], "completed")
        self.assertEqual(result["prompt_version"], "integration-designer/1.2")
        self.assertEqual(inspected[0]["restart_read_obligations"], names[:2])
        self.assertEqual(inspected[0]["required_stages"], ["pre_merge", "landed"])
        invalid = deepcopy(plan)
        # The other post-restart read cannot prove the prior row by itself.
        late = invalid["scenarios"][3]
        late["steps"].insert(0, late["steps"].pop(2))
        refused = execute(invalid)
        self.assertEqual(refused["status"], "hold")
        self.assertTrue(refused["hold_reasons"][0].startswith("missing_restart_control"))

        missing_restart = deepcopy(plan)
        missing_restart["scenarios"][0]["steps"].pop(1)
        rejected_restart = execute(missing_restart)
        self.assertEqual(rejected_restart["status"], "hold")
        self.assertIsNone(rejected_restart["payload"])
        self.assertEqual(rejected_restart["hold_reasons"], [
            "missing_restart_control: scenario 'SC-restart-durability' "
            "requires write -> restart/replace -> read after its last write",
        ])
        unsupported = deepcopy(plan)
        first = unsupported["scenarios"][0]
        first["steps"][-1].update(action="assert_json")
        held = execute(unsupported)
        self.assertEqual(held["status"], "hold")
        self.assertEqual(held["hold_reasons"], [
            "unresolved_integration_scenario: integration scenario 'SC-restart-durability': "
            "cannot execute 'assert_json' as an installed CLI read",
        ])

        # A repair answer can pass plan structure and still fail executable binding.
        self.assertEqual(validate_integration_plan(
            unsupported, verification["payload"], expected_parent_digest=verification["artifact_digest"],
            qualified_environments={profile}, require_persistence_restart=True, require_landed_scenario=True,
        ), unsupported)
        failed_repair = execute(invalid, unsupported)
        self.assertEqual(failed_repair["status"], "hold")
        self.assertIsNone(failed_repair["payload"])
        self.assertEqual(failed_repair["route"]["calls"], 2)
        self.assertEqual(failed_repair["route"]["repair_attempts"], 1)
        self.assertEqual(failed_repair["hold_reasons"], held["hold_reasons"])
        self.assertNotIn("repair_diagnostic", packets[-2])
        self.assertTrue(packets[-1]["repair_diagnostic"]["validation_error"].startswith("missing_restart_control:"))

        repaired = execute(unsupported, plan)
        self.assertEqual(repaired["status"], "completed")
        self.assertEqual(repaired["route"]["calls"], 2)
        self.assertEqual(repaired["route"]["repair_attempts"], 1)
        self.assertEqual(packets[-1]["repair_diagnostic"]["validation_error"], held["hold_reasons"][0])


    def test_installed_restart_binding_uses_the_same_native_action_contract(self):
        from qasensei_v2.planner.installed_journey import (
            bind_installed_observations, validate_installed_restart_journey,
        )
        steps = [
            {"action": "write_note", "expected_effect": "new", "step_id": "write"},
            {"action": "restart_service", "step_id": "restart"},
            {"action": "assert_persisted", "step_id": "read"},
        ]
        case = {"scenario_id": "fixture", "steps": steps, "preserves_unrelated_data": False}
        self.assertIsNone(validate_installed_restart_journey(case))
        actions, expected = bind_installed_observations(case, {})
        self.assertEqual([step["op"] for step in actions], ["add", "version", "show"])
        self.assertEqual(expected, {"observations": {"read": {"id": "$last_id", "text": "new"}}})
        probe = {"action": "assert_json", "step_id": "status", "target": "core-status/1"}
        probed, expectation = bind_installed_observations({**case, "steps": [probe]}, {"expected": {"ok": True}})
        self.assertEqual(probed, [{"action": "assert_json", "op": "argv",
                                  "args": ["status", "--json"], "parse_json": True}])
        self.assertEqual(expectation, {"ok": True})
        for bad in ([], [steps[0], steps[2], steps[1]], [*steps[:2], dict(steps[2], action="assert_json")],
                    [probe, *steps], [{"action": "seed_data", "expected_effect": "new"}, *steps]):
            with self.subTest(actions=[step["action"] for step in bad]), self.assertRaises(QAError) as failure:
                validate_installed_restart_journey({**case, "steps": bad})
            self.assertEqual(failure.exception.code, "unresolved_integration_scenario")

    def test_combined_primary_capacity_and_separate_landed_capacity(self):
        _, ver = _upstream_ver("restart", ["durable_store_after_restart"])
        plan = _valid_int_plan("restart", ver["artifact_digest"])
        payload = deepcopy(ver["payload"])
        payload["checks"] = [{**payload["checks"][0], "check_id": f"check-{i}"} for i in range(32)]
        options = dict(expected_parent_digest=ver["artifact_digest"],
                       qualified_environments={"container-service/1"})
        with self.assertRaises(QAError) as error:
            validate_integration_plan(plan, payload, **options)
        self.assertEqual(error.exception.code, "plan_capacity_exceeded")
        plan["stage_scope"] = "landed"
        plan["scenarios"][0]["stage"] = "landed"
        self.assertEqual(validate_integration_plan(plan, payload, **options), plan)

    def test_each_declared_phase_must_supply_its_own_observations(self):
        _, ver = _upstream_ver("restart", ["durable_store_after_restart"])
        plan = _valid_int_plan("restart", ver["artifact_digest"])
        plan["stage_scope"] = "both"
        landed = deepcopy(plan["scenarios"][0])
        landed.update(scenario_id="landed", stage="landed")
        plan["scenarios"].append(landed)

        def validate(candidate):
            return validate_integration_plan(
                candidate, ver["payload"], expected_parent_digest=ver["artifact_digest"],
                qualified_environments={"container-service/1"},
                require_persistence_restart=True, require_landed_scenario=True,
            )

        self.assertEqual(validate(plan), plan)
        for index in (0, 1):
            with self.subTest(phase=index, control="no restart"):
                bad = deepcopy(plan)
                scenario = bad["scenarios"][index]
                scenario["steps"] = [s for s in scenario["steps"] if s["action"] != "replace_service"]
                with self.assertRaises(QAError) as caught:
                    validate(bad)
                self.assertEqual(caught.exception.code, "missing_restart_control")
            with self.subTest(phase=index, control="missing phase"):
                bad = deepcopy(plan)
                bad["scenarios"].pop(index)
                with self.assertRaises(QAError):
                    validate(bad)
        only_landed = deepcopy(plan)
        only_landed["scenarios"].pop(0)
        only_landed["stage_scope"] = "landed"
        with self.assertRaises(QAError) as missing_pre:
            validate(only_landed)
        self.assertEqual(missing_pre.exception.code, "missing_landed_scenario")
        self.assertIn("pre_merge", str(missing_pre.exception))
        self.assertEqual(validate_integration_plan(
            only_landed, ver["payload"], expected_parent_digest=ver["artifact_digest"],
            qualified_environments={"container-service/1"}), only_landed)

        for name, mutate in (
            ("duplicate scenario", lambda s: s.update(scenario_id=plan["scenarios"][0]["scenario_id"])),
            ("duplicate step", lambda s: s["steps"][2].update(step_id="ST-1")),
            ("missing target", lambda s: s["steps"][2].update(target=" ")),
            ("blank effect", lambda s: s["steps"][2].update(expected_effect=" ")),
            ("orphan assertion", lambda s: s["boundary_assertions"].append("Event was delivered")),
            ("blank control", lambda s: s["failure_restart_control"].update(fails_when=" ")),
            ("missing observable", lambda s: s.update(
                steps=[step for step in s["steps"] if step["action"] != "assert_unrelated_preserved"])),
            ("duplicate assertion", lambda s: s["boundary_assertions"].__setitem__(1, s["boundary_assertions"][0])),
        ):
            with self.subTest(control=name):
                bad = deepcopy(plan)
                mutate(bad["scenarios"][1])
                with self.assertRaises(QAError):
                    validate(bad)

    def test_single_phase_with_and_without_selected_boundaries(self):
        for phase, other in (("pre_merge", "landed"), ("landed", "pre_merge")):
            for selected in ([], ["persist_across_restart"]):
                with self.subTest(phase=phase, selected=selected):
                    _, ver = _upstream_ver("single", selected)
                    plan = _valid_int_plan("single", ver["artifact_digest"])
                    plan["stage_scope"] = phase
                    sc = plan["scenarios"][0]
                    sc["stage"] = phase
                    self.assertTrue(sc["boundary_assertions"])
                    kwargs = dict(expected_parent_digest=ver["artifact_digest"],
                                  qualified_environments={"container-service/1"},
                                  require_landed_scenario=False)
                    self.assertEqual(validate_integration_plan(plan, ver["payload"], **kwargs), plan)
                    plan["scenarios"].append(dict(sc, scenario_id="extra", stage=other))
                    with self.assertRaises(QAError) as held:
                        validate_integration_plan(plan, ver["payload"], **kwargs)
                    self.assertEqual(held.exception.code, "unresolved_integration_scenario")

    def test_single_descriptive_boundary_still_needs_a_post_restart_read(self):
        for token in ("persist", "durab", "restart", "storage", "datastore"):
            with self.subTest(token=token):
                name = "check_" + token.upper()
                _, ver = _upstream_ver("single", [name])
                plan = _valid_int_plan("single", ver["artifact_digest"])
                sc = plan["scenarios"][0]
                last = next(s for s in sc["steps"] if s["action"] == "c_store_reconnect_read")
                sc["steps"].insert(0, dict(last, step_id="prior"))
                sc["boundary_assertions"].insert(0, "prior row is absent")
                kwargs = dict(expected_parent_digest=ver["artifact_digest"],
                              qualified_environments={"container-service/1"})
                self.assertEqual(validate_integration_plan(plan, ver["payload"], **kwargs), plan)
                bad = deepcopy(plan)
                bad["scenarios"][0]["boundary_assertions"][0] = name
                with self.assertRaises(QAError) as wrong:
                    validate_integration_plan(bad, ver["payload"], **kwargs)
                self.assertEqual(wrong.exception.code, "missing_restart_control")
                sc["steps"].remove(last)
                sc["boundary_assertions"].pop(1)
                with self.assertRaises(QAError) as early:
                    validate_integration_plan(plan, ver["payload"], **kwargs)
                self.assertEqual(early.exception.code, "missing_restart_control")

    def test_multiple_mandatory_boundaries_are_mapped_in_each_phase(self):
        obligations = ["persist_across_restart", "preserve_unrelated_entries"]
        _, ver = _upstream_ver("multi", obligations)
        plan = _valid_int_plan("multi", ver["artifact_digest"])
        plan["scenarios"][0]["boundary_assertions"] = obligations.copy()
        plan["stage_scope"] = "both"
        landed = deepcopy(plan["scenarios"][0])
        landed.update(scenario_id="landed", stage="landed")
        plan["scenarios"].append(landed)
        kwargs = dict(expected_parent_digest=ver["artifact_digest"],
                      qualified_environments={"container-service/1"}, require_landed_scenario=True)
        self.assertEqual(validate_integration_plan(plan, ver["payload"], **kwargs), plan)
        landed["boundary_assertions"].reverse()
        with self.assertRaises(QAError) as swapped:
            validate_integration_plan(plan, ver["payload"], **kwargs)
        self.assertEqual(swapped.exception.code, "missing_restart_control")
        landed["boundary_assertions"].reverse()
        landed["boundary_assertions"][1] = "some different boundary"
        with self.assertRaises(QAError) as caught:
            validate_integration_plan(plan, ver["payload"], **kwargs)
        self.assertEqual(caught.exception.code, "unresolved_integration_obligations")

    def test_every_observation_is_declared_including_preliminary_json(self):
        _, ver = _upstream_ver("cold", ["cold_lookup"])
        plan = _valid_int_plan("cold", ver["artifact_digest"])
        sc = plan["scenarios"][0]
        check = dict(sc["steps"][0], action="assert_json", step_id="inspect")
        sc.update(steps=[check], boundary_assertions=["lookup succeeded"], preserves_unrelated_data=False)
        kwargs = dict(expected_parent_digest=ver["artifact_digest"],
                      qualified_environments={"container-service/1"})
        self.assertEqual(validate_integration_plan(plan, ver["payload"], **kwargs), plan)
        with self.assertRaises(QAError) as forced:
            validate_integration_plan(plan, ver["payload"], require_persistence_restart=True, **kwargs)
        self.assertEqual(forced.exception.code, "missing_restart_control")
        sc["steps"].insert(0, dict(check, step_id="prior"))
        with self.assertRaises(QAError) as missing:
            validate_integration_plan(plan, ver["payload"], **kwargs)
        self.assertEqual(missing.exception.code, "unresolved_integration_scenario")
        sc["boundary_assertions"].insert(0, "prior state is empty")
        self.assertEqual(validate_integration_plan(plan, ver["payload"], **kwargs), plan)

    def test_mandatory_subset_may_be_split_but_no_undeclared_substitution(self):
        _, ver = _upstream_ver("subsets", ["durable_value", "prior"])
        plan = _valid_int_plan("subsets", ver["artifact_digest"])
        sc = plan["scenarios"][0]
        sc.update(boundary_assertions=["prior"], steps=[
            s for s in sc["steps"] if s["action"] == "assert_unrelated_preserved"])
        kwargs = dict(expected_parent_digest=ver["artifact_digest"],
                      qualified_environments={"container-service/1"})
        with self.assertRaises(QAError) as gap:
            validate_integration_plan(plan, ver["payload"], **kwargs)
        self.assertEqual(gap.exception.code, "unresolved_integration_obligations")
        self.assertIn("pre_merge", str(gap.exception))
        self.assertIn("durable_value", str(gap.exception))

        full = _valid_int_plan("subsets", ver["artifact_digest"])["scenarios"][0]
        full.update(scenario_id="other", boundary_assertions=["durable_value", "prior"])
        plan["scenarios"].append(full)
        self.assertEqual(validate_integration_plan(plan, ver["payload"], **kwargs), plan)
        full["boundary_assertions"][1] = "invented"
        with self.assertRaises(QAError) as unknown:
            validate_integration_plan(plan, ver["payload"], **kwargs)
        self.assertEqual(unknown.exception.code, "unresolved_integration_obligations")
        self.assertIn("other", str(unknown.exception))

    def test_reads_are_paired_with_their_own_restart_and_criterion(self):
        boundaries = ["prior_value", "persist_across_restart", "preserve_unrelated_entries"]
        _, ver = _upstream_ver("paired", boundaries)
        plan = _valid_int_plan("paired", ver["artifact_digest"])
        sc = plan["scenarios"][0]
        read = next(step for step in sc["steps"] if step["action"] == "c_store_reconnect_read")
        sc["steps"].insert(0, dict(read, step_id="before", expected_effect="Check prior value"))
        sc["boundary_assertions"] = boundaries.copy()

        def validate(value):
            return validate_integration_plan(value, ver["payload"], expected_parent_digest=ver["artifact_digest"],
                                             qualified_environments={"container-service/1"})

        orphan = deepcopy(plan)
        orphan["scenarios"][0]["boundary_assertions"].append("extra")
        with self.assertRaises(QAError) as count:
            validate(orphan)
        self.assertEqual(count.exception.code, "unresolved_integration_scenario")
        # A preliminary read does not discharge the later restart assertion.
        self.assertEqual(validate(plan), plan)
        for wrong in (0, 2):
            bad = deepcopy(plan)
            labels = bad["scenarios"][0]["boundary_assertions"]
            labels[1], labels[wrong] = labels[wrong], labels[1]
            with self.subTest(wrong_read=wrong), self.assertRaises(QAError) as failure:
                validate(bad)
            self.assertEqual(failure.exception.code, "missing_restart_control")
        bad = deepcopy(plan)
        sibling = deepcopy(sc)
        sibling["scenario_id"] = "broken-in-same-phase"
        sibling["steps"] = [s for s in sibling["steps"] if s["action"] != "replace_service"]
        bad["scenarios"].append(sibling)
        with self.assertRaisesRegex(QAError, "broken-in-same-phase"):
            validate(bad)
        bad = deepcopy(plan)
        bad["scenarios"][0]["steps"][-1]["criterion_ids"].append("extra")
        with self.assertRaises(QAError) as unknown:
            validate(bad)
        self.assertEqual(unknown.exception.code, "unknown_criterion_id")
        ver["payload"]["checks"][0]["criterion_ids"].append("other")
        sc["criterion_ids"].append("other")
        write = next(step for step in sc["steps"] if step["action"] == "c_store_write")
        write["criterion_ids"].append("other")
        with self.assertRaises(QAError) as missing:
            validate(plan)
        self.assertEqual(missing.exception.code, "unresolved_integration_scenario")
        read["criterion_ids"].append("other")
        self.assertEqual(validate(plan), plan)

    def test_same_phase_can_split_distinct_boundaries_but_cannot_borrow_proof(self):
        _, ver = _upstream_ver("split", ["durable_value", "unrelated"])
        plan = _valid_int_plan("split", ver["artifact_digest"])
        first = plan["scenarios"][0]
        second = deepcopy(first)
        second.update(scenario_id="unrelated", boundary_assertions=["unrelated"],
                      steps=[s for s in second["steps"] if s["action"] == "assert_unrelated_preserved"])
        first["steps"] = [s for s in first["steps"] if s["action"] != "assert_unrelated_preserved"]
        first["boundary_assertions"] = ["durable_value"]
        plan["scenarios"].append(second)
        kwargs = {"expected_parent_digest": ver["artifact_digest"], "qualified_environments": {"container-service/1"}}
        self.assertEqual(validate_integration_plan(plan, ver["payload"], **kwargs), plan)
        second["boundary_assertions"] = ["durable_value"]
        with self.assertRaises(QAError) as caught:
            validate_integration_plan(plan, ver["payload"], **kwargs)
        self.assertEqual(caught.exception.code, "missing_restart_control")

    def test_single_component_story_records_not_applicable_with_zero_model_calls(self):
        subj, ver = _upstream_ver("single-comp-1", [])
        called = False

        def never_call(route, messages):
            nonlocal called
            called = True
            raise AssertionError("must not call model")

        out = run_integration_stage(
            request_id="req-i", operation_id="op-i", attempt_id="att-i",
            subject=subj, verification_output=ver,
            interface_contracts=None, qualified_environments=[],
            route=_route("integration"), transport_fn=never_call, mode="mock",
        )
        self.assertFalse(called)
        self.assertEqual(out["status"], "not_applicable")
        self.assertEqual(out["route"]["calls"], 0)
        self.assertEqual(out["payload"]["applicability"], "not_applicable")
        validate_v2("integration-plan", out["payload"])
        Draft202012Validator(standalone_v2("integration-plan")).validate(out["payload"])

    def test_durable_restart_flow_and_unmet_env_or_contract_holds(self):
        subj, ver = _upstream_ver("notes-int-1", ["durable write -> restart -> read across app/datastore"])
        plan = _valid_int_plan("notes-int-1", ver["artifact_digest"])

        out = run_integration_stage(
            request_id="req-i2", operation_id="op-i2", attempt_id="att-i2",
            subject=subj, verification_output=ver,
            interface_contracts=[{"name": "notes-http-v1", "endpoints": ["POST /notes", "GET /notes/{id}"]}],
            qualified_environments=["container-service/1"],
            route=_route("integration"),
            transport_fn=lambda r, m: (json.dumps(plan), "gemma4:latest", {"input_tokens": 25, "output_tokens": 25, "total_tokens": 50, "cost_usd": None, "known": True}),
            mode="mock",
        )
        self.assertEqual(out["status"], "completed")
        validate_v2("integration-plan", out["payload"])
        Draft202012Validator(standalone_v2("integration-plan")).validate(out["payload"])

        # Missing interface contract holds
        with self.assertRaises(QAError) as ctx:
            run_integration_stage(
                request_id="req-i3", operation_id="op-i3", attempt_id="att-i3",
                subject=subj, verification_output=ver,
                interface_contracts=None, qualified_environments=["container-service/1"],
                route=_route("integration"), mode="mock",
            )
        self.assertEqual(ctx.exception.code, "missing_interface_contract")

        # Unavailable required environment holds (never silently simulates)
        with self.assertRaises(QAError) as ctx:
            validate_integration_plan(
                plan, ver["payload"],
                expected_parent_digest=ver["artifact_digest"],
                qualified_environments={"fixture-double/1"},
                require_persistence_restart=True,
            )
        self.assertEqual(ctx.exception.code, "unavailable_integration_environment")

        # Missing restart step on durability obligation holds
        no_restart = _valid_int_plan("notes-int-1", ver["artifact_digest"])
        no_restart["scenarios"][0]["steps"] = [no_restart["scenarios"][0]["steps"][0]]
        with self.assertRaises(QAError) as ctx:
            validate_integration_plan(
                no_restart, ver["payload"],
                expected_parent_digest=ver["artifact_digest"],
                qualified_environments={"container-service/1"},
                require_persistence_restart=True,
            )
        self.assertEqual(ctx.exception.code, "missing_restart_control")

    def test_require_landed_scenario_rejects_pre_merge_only_and_accepts_both(self):
        subj, ver = _upstream_ver("notes-landed-1", ["durable write -> restart -> read across app/datastore"])
        pre_only = _valid_int_plan("notes-landed-1", ver["artifact_digest"])
        with self.assertRaises(QAError) as ctx:
            validate_integration_plan(
                pre_only, ver["payload"],
                expected_parent_digest=ver["artifact_digest"],
                qualified_environments={"container-service/1"},
                require_persistence_restart=True,
                require_landed_scenario=True,
            )
        self.assertEqual(ctx.exception.code, "missing_landed_scenario")

        both_plan = _valid_int_plan("notes-landed-1", ver["artifact_digest"])
        both_plan["stage_scope"] = "both"
        landed_sc = json.loads(json.dumps(both_plan["scenarios"][0]))
        landed_sc["scenario_id"] = "SC-restart-durability-landed"
        landed_sc["stage"] = "landed"
        both_plan["scenarios"].append(landed_sc)
        captured = []

        def transport(route, messages):
            captured.append(messages)
            return json.dumps(both_plan), "gemma4:latest", {"input_tokens": 25, "output_tokens": 25, "total_tokens": 50, "cost_usd": None, "known": True}

        out = run_integration_stage(
            request_id="req-i-landed", operation_id="op-i-landed", attempt_id="att-i-landed",
            subject=subj, verification_output=ver,
            interface_contracts=[{"name": "notes-http-v1", "endpoints": ["POST /notes", "GET /notes/{id}"]}],
            qualified_environments=["container-service/1"],
            route=_route("integration"),
            require_landed_scenario=True,
            transport_fn=transport,
            mode="mock",
        )
        self.assertEqual(out["status"], "completed")
        self.assertIn("required_stages", captured[0][1]["content"])
        self.assertTrue(any(sc["stage"] == "landed" for sc in out["payload"]["scenarios"]))


if __name__ == "__main__":
    unittest.main()
