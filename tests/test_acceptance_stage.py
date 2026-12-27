"""Tests for Acceptance Analyst stage (`AcceptancePlan/v1`, #55)."""
import json
import unittest

from jsonschema import Draft202012Validator

from qasensei_v2.common import QAError
from qasensei_v2.contracts import standalone_v2, validate_v2
from qasensei_v2.planner import resolve_stage_route, verify_upstream_chain
from qasensei_v2.planner.acceptance import (
    ACCEPTANCE_PLAN_SCHEMA,
    is_descendant_valid,
    run_acceptance_stage,
    validate_acceptance_plan,
)
from qasensei_v2.planner.routing import PLANNER_CONFIG_SCHEMA


def _route():
    return resolve_stage_route(
        {
            "schema": PLANNER_CONFIG_SCHEMA,
            "default_route": {
                "provider": "local-ollama",
                "model": "gemma4:latest",
                "max_repair_attempts": 0,
            },
        },
        "acceptance",
        env={},
    )


def _subject(source_id):
    return {
        "repo": "malsabbagh/example",
        "base": "1" * 40,
        "head": None,
        "source_id": source_id,
        "content_sha256": "b" * 64,
    }


def _notes_story():
    return {
        "story_id": "notes-durable-1",
        "title": "Persist saved notes across restart",
        "requirements": [
            {"id": "R-save", "text": "Saving a note returns confirmation and retains its body.", "mandatory": True},
            {"id": "R-restart", "text": "Saved notes survive a service restart and remain readable.", "mandatory": True},
        ],
        "user_outcomes": ["Notes are not lost on restart."],
        "scope": "story",
        "policy_constraints": ["No arbitrary commands."],
        "clarifications": [],
        "candidate_diff": "SENTINEL_CANDIDATE_DIFF_5512",
        "candidate_test_results": {"passed": True, "sentinel": "SENTINEL_TEST_RESULT_8891"},
    }


def _ledger_story():
    return {
        "story_id": "expense-ledger-1",
        "title": "Compute expense ledger total in cents and reject negative entries",
        "requirements": [
            {"id": "R-total", "text": "Sum positive expense amounts in integer cents.", "mandatory": True},
            {"id": "R-neg", "text": "Reject negative expense entries without mutating ledger.", "mandatory": True},
        ],
        "user_outcomes": ["Accurate expense totals with negative entries rejected."],
        "scope": "story",
        "policy_constraints": [],
        "clarifications": [],
    }


def _plan_for_notes(*, rev=1, prior=None, ambig="clear", questions=None):
    return {
        "schema": ACCEPTANCE_PLAN_SCHEMA,
        "story_id": "notes-durable-1",
        "revision": rev,
        "prior_revision_digest": prior,
        "ambiguity_status": ambig,
        "independence_statement": {
            "isolated_from_candidate": True,
            "limitations": [],
        },
        "criteria": [
            {
                "criterion_id": "C-save",
                "requirement_ids": ["R-save"],
                "origin": "owner_requirement",
                "mandatory": True,
                "summary": "Saving a note returns confirmation and retains its body.",
                "pass_condition": "Response confirms saved note and body matches input.",
                "fail_condition": "Confirmation missing or note body altered.",
                "waivable": False,
            },
            {
                "criterion_id": "C-restart",
                "requirement_ids": ["R-restart"],
                "origin": "owner_requirement",
                "mandatory": True,
                "summary": "Saved notes survive a service restart and remain readable.",
                "pass_condition": "Note body is returned unchanged after restart.",
                "fail_condition": "Note missing or lost after restart.",
                "waivable": False,
            },
            {
                "criterion_id": "C-inf-id",
                "requirement_ids": [],
                "origin": "inferred_addition",
                "mandatory": False,
                "summary": "Note identifier stays stable across reload.",
                "pass_condition": "Returned note identifier equals created identifier.",
                "fail_condition": "Identifier changes on reload.",
                "waivable": True,
            },
        ],
        "scope_exclusions": ["Multi-user note sharing is excluded."],
        "unresolved_questions": questions or [],
    }


class AcceptanceStageTests(unittest.TestCase):
    def test_request_partition_requires_explicit_capacity_and_full_coverage(self):
        story = _notes_story()
        for requirement in story["requirements"]:
            requirement["text"] += " save notes" * 400
        sent = []

        def send(route, messages):
            projected = json.loads(messages[1]["content"])["input"]
            self.assertNotIn("candidate_diff", projected)
            requirement = projected["requirements"][0]
            sent.append(requirement)
            plan = _plan_for_notes()
            plan["criteria"] = [c for c in plan["criteria"] if requirement["id"] in c["requirement_ids"]]
            return json.dumps(plan), route["model"], {"known": False, "finish_reason": "stop"}

        def run(controls):
            route = resolve_stage_route(None, "acceptance", env={}, invocation={
                "provider": "local-ollama", "model": "fixture", "max_input_bytes": 8000, **controls,
            })
            return run_acceptance_stage(request_id="req", operation_id="op", attempt_id="att",
                                        subject=_subject(story["story_id"]), story_input=story,
                                        route=route, transport_fn=send, mode="mock")

        for controls in ({}, {"max_calls": 1}, {"max_calls": 2, "planning_headroom_bytes": 4000}):
            result = run(controls)
            self.assertEqual(result["status"], "hold")
            self.assertEqual(result["route"]["calls"], 0)
        self.assertEqual(sent, [])
        result = run({"max_calls": 2})
        self.assertEqual(result["status"], "completed", result["hold_reasons"])
        self.assertEqual(sent, story["requirements"])
        self.assertEqual(len(result["route"]["execution"]["batch_digests"]), 2)
        self.assertEqual(len(result["route"]["execution"]["result_digests"]), 2)
        self.assertEqual(len(result["payload"]["criteria"]), 2)
        validate_v2("stage-output", result)
        validate_acceptance_plan(result["payload"], story)

    def test_criterion_capacity_matches_executable_inventory(self):
        plan = _plan_for_notes()
        plan["criteria"].extend({**plan["criteria"][0], "criterion_id": f"C-extra-{i}"}
                                for i in range(64 - len(plan["criteria"])))
        validate_acceptance_plan(plan, _notes_story())
        validate_v2("acceptance-plan", plan)
        plan["criteria"].append({**plan["criteria"][0], "criterion_id": "C-overflow"})
        with self.assertRaises(QAError) as raised:
            validate_acceptance_plan(plan, _notes_story())
        self.assertEqual(raised.exception.code, "plan_capacity_exceeded")

    def test_notes_and_unrelated_story_isolated_from_candidate(self):
        captured_notes = []

        def notes_transport(route, messages):
            captured_notes.append(messages)
            return (
                json.dumps(_plan_for_notes()),
                "gemma4:latest",
                {"input_tokens": 50, "output_tokens": 40, "total_tokens": 90, "cost_usd": None, "known": True},
            )

        out_notes = run_acceptance_stage(
            request_id="req-n",
            operation_id="op-n",
            attempt_id="att-n",
            subject=_subject("notes-durable-1"),
            story_input=_notes_story(),
            route=_route(),
            transport_fn=notes_transport,
            mode="mock",
        )
        self.assertEqual(out_notes["status"], "completed")
        # Candidate diff and test results MUST be stripped and recorded as intake limitation
        blob = json.dumps(captured_notes)
        self.assertNotIn("SENTINEL_CANDIDATE_DIFF_5512", blob)
        self.assertNotIn("SENTINEL_TEST_RESULT_8891", blob)
        self.assertTrue(any("candidate_fields_excluded_at_intake" in x for x in out_notes["limitations"]))

        validate_v2("acceptance-plan", out_notes["payload"])
        Draft202012Validator(standalone_v2("acceptance-plan")).validate(out_notes["payload"])

        # Unrelated real requirement produces distinct criteria covering its own IDs
        ledger_plan = {
            "schema": ACCEPTANCE_PLAN_SCHEMA,
            "story_id": "expense-ledger-1",
            "revision": 1,
            "prior_revision_digest": None,
            "ambiguity_status": "clear",
            "independence_statement": {"isolated_from_candidate": True, "limitations": []},
            "criteria": [
                {
                    "criterion_id": "C-ledger-total",
                    "requirement_ids": ["R-total"],
                    "origin": "owner_requirement",
                    "mandatory": True,
                    "summary": "Expense ledger sums positive amounts in cents.",
                    "pass_condition": "Printed total matches integer cents sum.",
                    "fail_condition": "Printed total disagrees with expense sum.",
                    "waivable": False,
                },
                {
                    "criterion_id": "C-ledger-neg",
                    "requirement_ids": ["R-neg"],
                    "origin": "owner_requirement",
                    "mandatory": True,
                    "summary": "Negative expense entries are rejected without mutating ledger.",
                    "pass_condition": "Negative entry rejected and ledger unchanged.",
                    "fail_condition": "Negative entry accepted or ledger mutated.",
                    "waivable": False,
                },
            ],
            "scope_exclusions": ["Currency conversion excluded."],
            "unresolved_questions": [],
        }
        out_ledger = run_acceptance_stage(
            request_id="req-l",
            operation_id="op-l",
            attempt_id="att-l",
            subject=_subject("expense-ledger-1"),
            story_input=_ledger_story(),
            route=_route(),
            transport_fn=lambda r, m: (
                json.dumps(ledger_plan),
                "gemma4:latest",
                {"input_tokens": 30, "output_tokens": 25, "total_tokens": 55, "cost_usd": None, "known": True},
            ),
            mode="mock",
        )
        self.assertEqual(out_ledger["status"], "completed")
        self.assertNotEqual(out_notes["payload"]["criteria"], out_ledger["payload"]["criteria"])

    def test_off_domain_and_weakened_or_dropped_requirements_hold(self):
        # Off-domain response with VALID requirement IDs must hold
        off_domain = _plan_for_notes()
        off_domain["criteria"][0]["summary"] = "Render quantum spacecraft telemetry chart."
        off_domain["criteria"][0]["pass_condition"] = "Orbit vector plotted."
        off_domain["criteria"][0]["fail_condition"] = "Thrust curve missing."
        with self.assertRaises(QAError) as ctx:
            validate_acceptance_plan(off_domain, _notes_story())
        self.assertEqual(ctx.exception.code, "off_domain_criteria")

        # Dropped requirement holds
        dropped = _plan_for_notes()
        dropped["criteria"] = [dropped["criteria"][0]]
        with self.assertRaises(QAError) as ctx:
            validate_acceptance_plan(dropped, _notes_story())
        self.assertEqual(ctx.exception.code, "missing_requirement_coverage")

        # Weakened mandatory requirement holds
        weakened = _plan_for_notes()
        weakened["criteria"][0]["mandatory"] = False
        with self.assertRaises(QAError) as ctx:
            validate_acceptance_plan(weakened, _notes_story())
        self.assertEqual(ctx.exception.code, "weakened_owner_requirement")

    def test_clarification_blocks_downstream_and_revision_invalidates_descendant(self):
        subj = _subject("notes-durable-1")
        ambig_plan = _plan_for_notes(
            ambig="clarification_required",
            questions=[{
                "question_id": "Q-1",
                "requirement_id": "R-save",
                "question": "Should duplicate titles overwrite or create a second note?",
                "blocking": True,
                "owner": "product-owner",
            }],
        )
        rev1 = run_acceptance_stage(
            request_id="req-r1",
            operation_id="op-r1",
            attempt_id="att-r1",
            subject=subj,
            story_input=_notes_story(),
            route=_route(),
            transport_fn=lambda r, m: (
                json.dumps(ambig_plan),
                "gemma4:latest",
                {"input_tokens": 20, "output_tokens": 20, "total_tokens": 40, "cost_usd": None, "known": True},
            ),
            mode="mock",
        )
        self.assertEqual(rev1["status"], "clarification_required")
        self.assertFalse(is_descendant_valid(rev1["artifact_digest"], rev1))
        # Dependent stages MUST refuse clarification_required parent
        with self.assertRaises(QAError) as ctx:
            verify_upstream_chain(rev1, expected_stage="acceptance", expected_subject=subj)
        self.assertEqual(ctx.exception.code, "upstream_not_ready")

        # Owner answers clarification -> revision 2 pins prior_revision_digest
        clarified_story = _notes_story()
        clarified_story["clarifications"] = ["Q-1: Create a distinct note with a unique ID."]
        rev2_plan = _plan_for_notes(rev=2, prior=rev1["artifact_digest"])
        rev2 = run_acceptance_stage(
            request_id="req-r2",
            operation_id="op-r2",
            attempt_id="att-r2",
            subject=subj,
            story_input=clarified_story,
            route=_route(),
            prior_acceptance_output=rev1,
            transport_fn=lambda r, m: (
                json.dumps(rev2_plan),
                "gemma4:latest",
                {"input_tokens": 22, "output_tokens": 20, "total_tokens": 42, "cost_usd": None, "known": True},
            ),
            mode="mock",
        )
        self.assertEqual(rev2["status"], "completed")
        self.assertEqual(rev2["payload"]["revision"], 2)
        self.assertEqual(rev2["payload"]["prior_revision_digest"], rev1["artifact_digest"])
        # Descendant pinned to rev1 is invalidated against rev2
        self.assertFalse(is_descendant_valid(rev1["artifact_digest"], rev2))
        self.assertTrue(is_descendant_valid(rev2["artifact_digest"], rev2))


if __name__ == "__main__":
    unittest.main()
