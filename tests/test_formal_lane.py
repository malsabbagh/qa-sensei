"""Tests for optional formal-verification lane (`FormalPlan/v1`, #59)."""
import copy
import unittest

from jsonschema import Draft202012Validator

from qasensei_v2.common import QAError
from qasensei_v2.contracts import standalone_v2, validate_v2
from qasensei_v2.planner.formal import FORMAL_PLAN_SCHEMA, verify_formal_plan


def _transfer_plan(*, faulty=False, required=False, requested=True, reviewed=True, representation="abstract_model", corr=False):
    return {
        "schema": FORMAL_PLAN_SCHEMA,
        "plan_id": "FP-transfer-faulty" if faulty else "FP-transfer-valid",
        "criterion_id": "C-balance-conservation",
        "requested": requested,
        "required": required,
        "representation": representation,
        "correspondence_verified": corr,
        "variables": {
            "a": {"min": 0, "max": 10},
            "b": {"min": 0, "max": 10},
            "amt": {"min": 0, "max": 5},
        },
        "assumptions": ["amt >= 0", "amt <= a"],
        "transition": {
            "a": "a - amt",
            "b": "b + amt - 1" if faulty else "b + amt",
            "amt": "amt",
        },
        "claim": "a_next + b_next == a + b",
        "independent_review": {
            "reviewed": reviewed,
            "translation_checked": reviewed,
            "non_vacuity_checked": reviewed,
            "reviewer": "qa-lead",
        },
    }


class FormalLaneTests(unittest.TestCase):
    def test_accounting_fixture_pairs_each_native_plan_with_one_independent_query(self):
        from hashlib import sha256
        from qasensei_v2.common import normalized_sha
        from qasensei_v2.planner.formal import freeze_formal_plan
        from qualify_formal_accounting import FIXTURE_PINS, model, solver_query

        for name, fault in (("valid", False), ("missing-credit", True)):
            with self.subTest(name=name):
                plan = freeze_formal_plan(model(fault), reviewer="qualification-fixture-only")
                query = solver_query(fault).encode("ascii")
                self.assertEqual((normalized_sha(plan), sha256(query).hexdigest()), FIXTURE_PINS[name])
                other = solver_query(not fault).encode("ascii")
                self.assertNotEqual(sha256(other).hexdigest(), FIXTURE_PINS[name][1])
                result = verify_formal_plan(plan, max_states=1000, timeout_seconds=5)
                self.assertEqual(result["status"], "counterexample" if fault else "proved_under_assumptions")
                self.assertFalse(result["implementation_proof_claimed"])
                self.assertFalse(result["replaces_behavioral_qa"])
                if fault:
                    sample = result["counterexample"]
                    before, after = sample["pre_state"], sample["post_state"]
                    self.assertLessEqual(before["amt"], before["a"])
                    self.assertGreater(before["amt"], 0)
                    self.assertNotEqual(after["a"] + after["b"], before["a"] + before["b"])
                    self.assertEqual(after["a"], before["a"] - before["amt"])
                    self.assertEqual(after["b"], before["b"])

    def test_accounting_control_refuses_a_different_query_or_inconclusive_solver(self):
        from pathlib import Path
        import subprocess
        import tempfile
        from unittest.mock import patch
        import qualify_formal_accounting as pilot

        with tempfile.TemporaryDirectory() as tmp, patch.object(pilot.subprocess, "run") as run:
            with patch.object(pilot, "solver_query", return_value=pilot.solver_query(True)):
                with self.assertRaisesRegex(RuntimeError, "different accounting query"):
                    pilot.solver_check(Path(tmp), "unused", False)
                run.assert_not_called()

        for output in ("unsat\nunsat\n", "sat\nunknown\n", "sat\n", "sat\nsat\n"):
            with self.subTest(output=output), tempfile.TemporaryDirectory() as tmp:
                response = subprocess.CompletedProcess([], 0, stdout=output)
                with patch.object(pilot.subprocess, "run", return_value=response):
                    with self.assertRaisesRegex(RuntimeError, "solver disagreement"):
                        pilot.solver_check(Path(tmp), "unused", False)

    def test_valid_conservation_proved_and_faulty_returns_counterexample(self):
        valid = _transfer_plan(faulty=False)
        validate_v2("formal-plan", valid)
        Draft202012Validator(standalone_v2("formal-plan")).validate(valid)

        res_ok = verify_formal_plan(valid)
        self.assertEqual(res_ok["status"], "proved_under_assumptions")
        self.assertFalse(res_ok["implementation_proof_claimed"])  # abstract model cannot claim impl proof
        self.assertFalse(res_ok["replaces_behavioral_qa"])
        self.assertFalse(res_ok["gate_hold"])
        validate_v2("formal-result", res_ok)
        Draft202012Validator(standalone_v2("formal-result")).validate(res_ok)

        faulty = _transfer_plan(faulty=True, required=True)
        res_bad = verify_formal_plan(faulty)
        self.assertEqual(res_bad["status"], "counterexample")
        self.assertTrue(res_bad["gate_hold"])
        self.assertIsNotNone(res_bad["counterexample"])
        pre = res_bad["counterexample"]["pre_state"]
        post = res_bad["counterexample"]["post_state"]
        self.assertNotEqual(pre["a"] + pre["b"], post["a"] + post["b"])

    def test_all_status_distinctions_and_review_gate(self):
        # Unreviewed formal plan refused
        with self.assertRaises(QAError) as ctx:
            verify_formal_plan(_transfer_plan(reviewed=False))
        self.assertEqual(ctx.exception.code, "formal_review_required")

        # Not requested
        res_nr = verify_formal_plan(_transfer_plan(requested=False))
        self.assertEqual(res_nr["status"], "not_requested")

        # Unknown/timeout when state cap exceeded without affine proof
        nl = _transfer_plan()
        nl["claim"] = "a_next * b_next >= 0"
        res_to = verify_formal_plan(nl, max_states=5)
        self.assertEqual(res_to["status"], "unknown_timeout")

        # Bounded no counterexample (nonlinear, exhausted small domain)
        nl_small = copy.deepcopy(nl)
        nl_small["variables"] = {"a": {"min": 0, "max": 2}, "b": {"min": 0, "max": 2}, "amt": {"min": 0, "max": 1}}
        res_bnd = verify_formal_plan(nl_small, max_states=1000)
        self.assertEqual(res_bnd["status"], "no_counterexample_within_bounds")
        self.assertFalse(res_bnd["implementation_proof_claimed"])

        # Unsupported expression
        unsup = _transfer_plan()
        unsup["claim"] = "__import__('os').system('echo hi')"
        res_un = verify_formal_plan(unsup)
        self.assertEqual(res_un["status"], "unsupported")

        # Required inconclusive holds
        req_to = _transfer_plan(required=True)
        req_to["claim"] = "a_next * b_next >= 0"
        res_hold = verify_formal_plan(req_to, max_states=2)
        self.assertTrue(res_hold["gate_hold"])

    def test_formal_stage_self_review_refusal_oracle_binding_and_gate_precedence(self):
        import json
        from qasensei_v2.evidence import gate_v2
        from qasensei_v2.planner.compiler import compile_plans_to_native
        from qasensei_v2.planner.formal import freeze_formal_plan, run_formal_stage
        try:
            from test_oracle_compiler import _build_stage_chain, _load, _route, NOTES_V2
        except ImportError:
            from tests.test_oracle_compiler import _build_stage_chain, _load, _route, NOTES_V2

        subj, acc, ver, integ = _build_stage_chain(rev=1, total_expected=875)
        route = _route("formal")

        # 0-call not_applicable short-circuit
        na_out = run_formal_stage(
            request_id="req-f-na", operation_id="op-f", attempt_id="att-f-na",
            subject=subj, verification_output=ver,
            formalizable_criterion_ids=[], property_specs={}, route=route, mode="mock",
        )
        self.assertEqual(na_out["status"], "not_applicable")
        self.assertEqual(na_out["route"]["calls"], 0)

        # Draft claiming self-approval is refused by run_formal_stage
        draft = _transfer_plan(faulty=False, required=True, reviewed=False)
        draft["criterion_id"] = "C-ledger-total"
        bad_self = copy.deepcopy(draft)
        bad_self["independent_review"]["reviewed"] = True
        held = run_formal_stage(
            request_id="req-f-bad", operation_id="op-f", attempt_id="att-f-bad",
            subject=subj, verification_output=ver,
            formalizable_criterion_ids=["C-ledger-total"],
            property_specs={"invariant": "a_next + b_next == a + b"},
            route={**route, "max_repair_attempts": 0},
            transport_fn=lambda r, m: (json.dumps(bad_self), "gemma4:latest", {"input_tokens": 5, "output_tokens": 5, "total_tokens": 10, "cost_usd": None, "known": True}),
            mode="mock",
        )
        self.assertEqual(held["status"], "hold")
        self.assertIn("formal_self_review_refused", " ".join(held["hold_reasons"]))

        # Valid unreviewed draft -> explicit freeze -> bind to compiled oracle
        ok_out = run_formal_stage(
            request_id="req-f-ok", operation_id="op-f", attempt_id="att-f-ok",
            subject=subj, verification_output=ver,
            formalizable_criterion_ids=["C-ledger-total"],
            property_specs={"invariant": "a_next + b_next == a + b"},
            route=route,
            transport_fn=lambda r, m: (json.dumps(draft), "gemma4:latest", {"input_tokens": 5, "output_tokens": 5, "total_tokens": 10, "cost_usd": None, "known": True}),
            mode="mock",
        )
        self.assertEqual(ok_out["status"], "completed")
        frozen = freeze_formal_plan(ok_out["payload"], reviewer="qa-lead")
        catalog = _load(NOTES_V2 / "catalog.json")

        # Required unreviewed draft cannot be compiled into oracle
        with self.assertRaises(QAError) as ctx_rev:
            compile_plans_to_native(
                subject=subj, acceptance_output=acc, verification_output=ver,
                integration_output=integ, formal_plans=[draft], catalog=catalog,
            )
        self.assertEqual(ctx_rev.exception.code, "formal_review_required")

        c_a = compile_plans_to_native(
            subject=subj, acceptance_output=acc, verification_output=ver,
            integration_output=integ, formal_plans=[frozen], catalog=catalog,
        )
        validate_v2("compile-manifest", c_a["compile_manifest"])
        self.assertEqual(len(c_a["compile_manifest"]["formal_obligations"]), 1)

        # Changing formal claim invalidates design_sha256
        frozen_b = copy.deepcopy(frozen)
        frozen_b["assumptions"] = ["amt >= 1", "amt <= a"]
        c_b = compile_plans_to_native(
            subject=subj, acceptance_output=acc, verification_output=ver,
            integration_output=integ, formal_plans=[frozen_b], catalog=catalog,
        )
        self.assertNotEqual(c_a["compile_manifest"]["design_sha256"], c_b["compile_manifest"]["design_sha256"])

        # gate_v2 integration & precedence
        base_pass = {
            "verdict": "passed",
            "cleanup_status": "clean",
            "optional_captures_status": "not_declared",
            "lineage_status": "verified",
            "artifact_match": True,
            "evidence_integrity": "passed",
            "source_qualified": True,
            "conflicts": [],
            "unresolved_obligations": [],
        }
        base_fail = {**base_pass, "verdict": "failed"}

        f_proved = verify_formal_plan(frozen)
        f_cex = verify_formal_plan(freeze_formal_plan(_transfer_plan(faulty=True, required=True, reviewed=False), reviewer="qa-lead"))
        nl_req = freeze_formal_plan(
            {**_transfer_plan(required=True, reviewed=False), "claim": "a_next * b_next >= 0"},
            reviewer="qa-lead",
        )
        f_to = verify_formal_plan(nl_req, max_states=2)

        # Proved formal result passes when behavioral passed, NEVER upgrades behavioral failure
        self.assertEqual(gate_v2(base_pass, formal_results=[f_proved])["exit_code"], 0)
        self.assertEqual(gate_v2(base_fail, formal_results=[f_proved])["exit_code"], 1)
        # Required counterexample fails gate (exit 1); required timeout holds gate (exit 2)
        g_cex = gate_v2(base_pass, formal_results=[f_cex])
        self.assertEqual(g_cex["exit_code"], 1)
        self.assertTrue(any(r.startswith("formal_counterexample:") for r in g_cex["reasons"]))
        g_to = gate_v2(base_pass, formal_results=[f_to])
        self.assertEqual(g_to["exit_code"], 2)
        self.assertTrue(any(r.startswith("formal_required_unknown_timeout:") for r in g_to["reasons"]))

    def test_required_binding_checks_both_sides_and_preserves_optional_history(self):
        from qasensei_v2.evidence import gate_v2

        report = dict(verdict="passed", evidence_integrity="passed", source_qualified=True,
                      artifact_match=True, cleanup_status="clean", lineage_status="verified",
                      conflicts=[], unresolved_obligations=[], optional_captures_status="not_declared",
                      subject_digest="1" * 64, oracle_sha256="2" * 64)
        result = verify_formal_plan(_transfer_plan(required=True),
                                    subject_digest=report["subject_digest"], oracle_sha256=report["oracle_sha256"])
        expected = {k: result[k] for k in (
            "plan_id", "criterion_id", "plan_digest", "checker_id", "representation", "required")}

        def check(source, proof):
            return gate_v2(source, formal_results=[proof], expected_formal_obligations=[expected])

        self.assertEqual(check(report, result)["exit_code"], 0)
        for key in ("subject_digest", "oracle_sha256"):
            for value in (None, "", 1, [], "not-a-digest", "f" * 63):
                with self.subTest(field=key, value=value):
                    self.assertEqual(check(report, dict(result, **{key: value}))["exit_code"], 2)
                    self.assertEqual(check(dict(report, **{key: value}), result)["exit_code"], 2)
                    self.assertEqual(check(dict(report, **{key: value}), dict(result, **{key: value}))["exit_code"], 2)
            self.assertEqual(check({k: v for k, v in report.items() if k != key}, result)["exit_code"], 2)

        # Old optional standalone results are readable without contributing required coverage.
        optional = verify_formal_plan(_transfer_plan(required=False))
        expected.update(required=False, plan_digest=optional["plan_digest"])
        self.assertEqual(check(report, optional)["exit_code"], 0)
        self.assertEqual(check(report, dict(optional, oracle_sha256="3" * 64))["exit_code"], 2)
        for key, label in (("subject_digest", "subject"), ("oracle_sha256", "oracle")):
            historical = {k: v for k, v in report.items() if k != key}
            supplied = dict(optional, **{key: report[key]})
            self.assertEqual(check(historical, optional)["exit_code"], 0)
            self.assertEqual(check(historical, supplied)["exit_code"], 0)
            self.assertEqual(check(report, supplied)["exit_code"], 0)
            for value in (None, "", 0, 0.0, False, 1, [], {}, "bad", "4" * 63):
                with self.subTest(optional_pin=key, value=value):
                    malformed_report = dict(report, **{key: value})
                    malformed_result = dict(optional, **{key: value})
                    for source, proof in (
                        (malformed_report, optional), (malformed_report, supplied),
                        (historical, malformed_result), (report, malformed_result),
                        (malformed_report, malformed_result),
                    ):
                        held = check(source, proof)
                        self.assertEqual(held["exit_code"], 2)
                        self.assertIn(f"formal_{label}_mismatch:{optional['plan_id']}", held["reasons"])

    def test_public_cli_reconciles_two_frozen_required_formal_obligations_strictly(self):
        """Round-2 P0-2: freeze 2 required formal obligations via public CLI & test all negative controls."""
        import json
        import os
        import subprocess
        import sys
        import tempfile
        from pathlib import Path
        from qasensei_v2.common import canon, normalized_sha, sha256_bytes
        from qasensei_v2.evidence import gate_v2
        from qasensei_v2.planner.compiler import compile_plans_to_native
        from qasensei_v2.planner.formal import freeze_formal_plan, verify_formal_plan
        try:
            from test_oracle_compiler import _build_stage_chain, _load, NOTES_V2
        except ImportError:
            from tests.test_oracle_compiler import _build_stage_chain, _load, NOTES_V2

        repo_root = Path(__file__).resolve().parent.parent
        installed = os.environ.get("QA_SENSEI_CLI")
        cli = [installed] if installed else [sys.executable, str(repo_root / "qasensei.py")]

        def _run(args):
            return subprocess.run(cli + args, capture_output=True, text=True)

        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            subj, acc, ver, integ = _build_stage_chain(rev=1, total_expected=875)
            catalog = _load(NOTES_V2 / "catalog.json")
            policy = _load(NOTES_V2 / "policy.json")
            (t / "subject.json").write_bytes(canon(subj))
            (t / "acc.json").write_bytes(canon(acc))
            (t / "ver.json").write_bytes(canon(ver))
            (t / "int.json").write_bytes(canon(integ))
            (t / "catalog.json").write_bytes(canon(catalog))
            (t / "policy.json").write_bytes(canon(policy))

            # Draft two formal plans targeting the compiled criterion; freeze both via public CLI `formal-freeze`
            target_cid = acc["payload"]["criteria"][0]["criterion_id"]
            fp1_draft = _transfer_plan(faulty=False, required=True, reviewed=False)
            fp1_draft["plan_id"] = "FP-transfer-1"
            fp1_draft["criterion_id"] = target_cid
            fp2_draft = _transfer_plan(faulty=False, required=True, reviewed=False)
            fp2_draft["plan_id"] = "FP-monotone-2"
            fp2_draft["criterion_id"] = target_cid
            fp2_draft["variables"] = {"n": {"min": 0, "max": 6}, "inc": {"min": 0, "max": 2}}
            fp2_draft["assumptions"] = ["inc >= 0"]
            fp2_draft["transition"] = {"n": "n + inc", "inc": "inc"}
            fp2_draft["claim"] = "n_next - inc_next == n"
            (t / "fp1_draft.json").write_bytes(canon(fp1_draft))
            (t / "fp2_draft.json").write_bytes(canon(fp2_draft))

            r_fr1 = _run(["formal-freeze", "--plan", str(t / "fp1_draft.json"), "--reviewer", "qa-lead", "--out", str(t / "fp1.json")])
            r_fr2 = _run(["formal-freeze", "--plan", str(t / "fp2_draft.json"), "--reviewer", "qa-lead", "--out", str(t / "fp2.json")])
            self.assertEqual(r_fr1.returncode, 0, r_fr1.stderr + r_fr1.stdout)
            self.assertEqual(r_fr2.returncode, 0, r_fr2.stderr + r_fr2.stdout)

            # Compile oracle via public CLI with repeatable --formal-plan
            comp_dir = t / "compiled"
            r_comp = _run([
                "compile-oracle",
                "--subject", str(t / "subject.json"),
                "--acceptance", str(t / "acc.json"),
                "--verification", str(t / "ver.json"),
                "--integration", str(t / "int.json"),
                "--formal-plan", str(t / "fp1.json"),
                "--formal-plan", str(t / "fp2.json"),
                "--catalog", str(t / "catalog.json"),
                "--out-dir", str(comp_dir),
            ])
            self.assertEqual(r_comp.returncode, 0, r_comp.stderr + r_comp.stdout)
            manifest = json.loads((comp_dir / "compile-manifest.json").read_bytes())
            self.assertEqual(len(manifest["formal_obligations"]), 2)

            # Preview & freeze oracle via public CLI
            r_prev = _run([
                "oracle-preview",
                "--inventory", str(comp_dir / "inventory.json"),
                "--draft", str(comp_dir / "draft.json"),
                "--policy", str(t / "policy.json"),
                "--catalog", str(t / "catalog.json"),
            ])
            self.assertEqual(r_prev.returncode, 0, r_prev.stderr + r_prev.stdout)
            preview = json.loads(r_prev.stdout)
            self.assertTrue(preview["valid_for_freeze"])
            approval = {
                "schema": "sensei.qa.oracle-approval/1.0",
                "approval_ref": "APP-r2-formal",
                "approver": "qa-lead",
                "decision": "approved",
                "design_sha256": preview["design_sha256"],
            }
            (t / "approval.json").write_bytes(canon(approval))
            r_of = _run([
                "oracle-freeze",
                "--inventory", str(comp_dir / "inventory.json"),
                "--draft", str(comp_dir / "draft.json"),
                "--approval", str(t / "approval.json"),
                "--policy", str(t / "policy.json"),
                "--catalog", str(t / "catalog.json"),
                "--out", str(t / "oracle.json"),
                "--ack-out", str(t / "oracle-ack.json"),
            ])
            self.assertEqual(r_of.returncode, 0, r_of.stderr + r_of.stdout)
            oracle_sha = json.loads((t / "oracle-ack.json").read_bytes())["oracle_sha256"]
            subj_digest = normalized_sha(subj)

            # Run formal-check on both frozen plans bound to exact subject_digest & oracle_sha256
            r_fc1 = _run(["formal-check", "--plan", str(t / "fp1.json"), "--subject-digest", subj_digest, "--oracle-sha256", oracle_sha, "--out", str(t / "fr1.json")])
            r_fc2 = _run(["formal-check", "--plan", str(t / "fp2.json"), "--subject-digest", subj_digest, "--oracle-sha256", oracle_sha, "--out", str(t / "fr2.json")])
            self.assertEqual(r_fc1.returncode, 0, r_fc1.stdout)
            self.assertEqual(r_fc2.returncode, 0, r_fc2.stdout)

            # Synthetic passing/failing exports carrying exact oracle_sha256 & subject_digest
            pass_exp = {
                "schema": "sensei.qa/2.0",
                "execution_status": "completed",
                "evidence_integrity": "passed",
                "verdict": "passed",
                "cleanup_status": "clean",
                "optional_captures_status": "absent",
                "lineage_status": "verified",
                "artifact_match": True,
                "source_qualified": True,
                "observed_artifact_sha256": "a" * 64,
                "oracle_sha256": oracle_sha,
                "subject_digest": subj_digest,
                "unresolved_obligations": [],
                "conflicts": [],
            }
            fail_exp = {**pass_exp, "verdict": "failed"}
            (t / "pass_exp.json").write_bytes(canon(pass_exp))
            (t / "fail_exp.json").write_bytes(canon(fail_exp))

            def _gate(exp_file, extra):
                return _run(["gate", "--format", "2", "--export", str(exp_file), "--oracle", str(t / "oracle.json")] + extra)

            # 1. Missing entire --formal-result list -> exit 2
            g = _gate(t / "pass_exp.json", [])
            self.assertEqual(g.returncode, 2)
            self.assertIn("formal_missing_required:FP-transfer-1", json.loads(g.stdout)["reasons"])
            self.assertIn("formal_missing_required:FP-monotone-2", json.loads(g.stdout)["reasons"])

            # 2. Missing 1 of 2 -> exit 2
            g = _gate(t / "pass_exp.json", ["--formal-result", str(t / "fr1.json")])
            self.assertEqual(g.returncode, 2)
            self.assertIn("formal_missing_required:FP-monotone-2", json.loads(g.stdout)["reasons"])

            # 3. Duplicate/borrowed result -> exit 2
            g = _gate(t / "pass_exp.json", ["--formal-result", str(t / "fr1.json"), "--formal-result", str(t / "fr1.json")])
            self.assertEqual(g.returncode, 2)
            self.assertTrue(any(r.startswith("formal_duplicate_result:") for r in json.loads(g.stdout)["reasons"]))

            # 4. Caller flips required True -> False -> exit 2
            fr2_obj = json.loads((t / "fr2.json").read_bytes())
            (t / "fr2_flip.json").write_bytes(canon({**fr2_obj, "required": False}))
            g = _gate(t / "pass_exp.json", ["--formal-result", str(t / "fr1.json"), "--formal-result", str(t / "fr2_flip.json")])
            self.assertEqual(g.returncode, 2)
            self.assertIn("formal_required_mismatch:FP-monotone-2", json.loads(g.stdout)["reasons"])

            # 5. Stale/swapped plan_digest, wrong criterion_id, wrong checker_id, wrong subject, wrong oracle -> exit 2
            for label, patch, expected_prefix in (
                ("digest", {"plan_digest": "f" * 64}, "formal_digest_mismatch:FP-monotone-2"),
                ("crit", {"criterion_id": "C-99"}, "formal_criterion_mismatch:FP-monotone-2"),
                ("checker", {"checker_id": "other-checker/1.0"}, "formal_checker_mismatch:FP-monotone-2"),
                ("subj", {"subject_digest": "9" * 64}, "formal_subject_mismatch:FP-monotone-2"),
                ("oracle", {"oracle_sha256": "8" * 64}, "formal_oracle_mismatch:FP-monotone-2"),
                ("status", {"status": "invented"}, "invalid_formal_status:FP-monotone-2"),
            ):
                p = t / f"fr2_{label}.json"
                p.write_bytes(canon({**fr2_obj, **patch}))
                g = _gate(t / "pass_exp.json", ["--formal-result", str(t / "fr1.json"), "--formal-result", str(p)])
                self.assertEqual(g.returncode, 2, f"{label}: {g.stdout}")
                self.assertIn(expected_prefix, json.loads(g.stdout)["reasons"], label)

            # Omit a pin or both on just one of the two real checker results.
            for missing in (("subject_digest",), ("oracle_sha256",), ("subject_digest", "oracle_sha256")):
                with self.subTest(missing=missing):
                    unbound = t / ("fr2-missing-" + "-".join(missing) + ".json")
                    args = ["formal-check", "--plan", str(t / "fp2.json"), "--out", str(unbound)]
                    if "subject_digest" not in missing:
                        args.extend(["--subject-digest", subj_digest])
                    if "oracle_sha256" not in missing:
                        args.extend(["--oracle-sha256", oracle_sha])
                    generated = _run(args)
                    self.assertEqual(generated.returncode, 0, generated.stderr + generated.stdout)
                    emitted = json.loads(unbound.read_bytes())
                    self.assertEqual(emitted["status"], fr2_obj["status"])
                    self.assertEqual(emitted["plan_digest"], fr2_obj["plan_digest"])
                    for field in ("subject_digest", "oracle_sha256"):
                        if field in missing:
                            self.assertNotIn(field, emitted)
                        else:
                            self.assertEqual(emitted[field], fr2_obj[field])
                    g = _gate(t / "pass_exp.json", ["--formal-result", str(t / "fr1.json"),
                                                      "--formal-result", str(unbound)])
                    self.assertEqual(g.returncode, 2, g.stdout)
                    for key in missing:
                        label = "subject" if key == "subject_digest" else "oracle"
                        self.assertIn(f"formal_{label}_mismatch:FP-monotone-2", json.loads(g.stdout)["reasons"])

            # 6. Exact 2-of-2 valid proofs + passing behavior -> exit 0
            g = _gate(t / "pass_exp.json", ["--formal-result", str(t / "fr1.json"), "--formal-result", str(t / "fr2.json")])
            self.assertEqual(g.returncode, 0, g.stdout)

            # 7. Exact 2-of-2 valid proofs + failing behavior -> exit 1 (never overrides behavioral failure)
            g = _gate(t / "fail_exp.json", ["--formal-result", str(t / "fr1.json"), "--formal-result", str(t / "fr2.json")])
            self.assertEqual(g.returncode, 1, g.stdout)

            # 8. Counterexample on 1 required obligation + passing behavior -> exit 1
            (t / "fr2_cex.json").write_bytes(canon({**fr2_obj, "status": "counterexample", "gate_hold": True}))
            g = _gate(t / "pass_exp.json", ["--formal-result", str(t / "fr1.json"), "--formal-result", str(t / "fr2_cex.json")])
            self.assertEqual(g.returncode, 1, g.stdout)
            self.assertIn("formal_counterexample:FP-monotone-2", json.loads(g.stdout)["reasons"])

            # 9. Bounded-only no_counterexample_within_bounds on required obligation -> exit 2
            (t / "fr2_bnd.json").write_bytes(canon({**fr2_obj, "status": "no_counterexample_within_bounds", "gate_hold": True}))
            g = _gate(t / "pass_exp.json", ["--formal-result", str(t / "fr1.json"), "--formal-result", str(t / "fr2_bnd.json")])
            self.assertEqual(g.returncode, 2, g.stdout)
            self.assertIn("formal_required_no_counterexample_within_bounds:FP-monotone-2", json.loads(g.stdout)["reasons"])

            # 10. Independently change one dimension at a time, keeping all behavior fixed.
            from qasensei_v2.oracle import oracle_freeze, oracle_preview
            for field, value in (
                ("claim", "n_next >= n"),
                ("assumptions", ["inc >= 1"]),
                ("variables", {**fp2_draft["variables"], "n": {"min": 0, "max": 5}}),
            ):
                with self.subTest(field=field):
                    changed = freeze_formal_plan({**fp2_draft, field: value}, reviewer="qa-lead")
                    self.assertNotEqual(normalized_sha(changed), fr2_obj["plan_digest"])
                    updated = compile_plans_to_native(
                        subject=subj, acceptance_output=acc, verification_output=ver, integration_output=integ,
                        formal_plans=[json.loads((t / "fp1.json").read_bytes()), changed], catalog=catalog,
                    )
                    design = updated["compile_manifest"]["design_sha256"]
                    self.assertNotEqual(design, manifest["design_sha256"])
                    with self.assertRaises(QAError) as stale:
                        oracle_freeze(updated["inventory"], updated["draft"], approval, policy=policy, catalog=catalog)
                    self.assertEqual(stale.exception.code, "approval_digest_mismatch")
                    revised = oracle_preview(updated["inventory"], updated["draft"], policy=policy, catalog=catalog)
                    self.assertTrue(revised["valid_for_freeze"])
                    self.assertNotEqual(revised["design_sha256"], preview["design_sha256"])
                    test_approval = {**approval, "design_sha256": revised["design_sha256"],
                                     "approval_ref": "fixture-only-" + field}
                    _, new_ack = oracle_freeze(updated["inventory"], updated["draft"], test_approval,
                                               policy=policy, catalog=catalog)
                    self.assertNotEqual(new_ack["oracle_sha256"], oracle_sha)

            # 11. Optional formal obligation (required=False) omitted -> exit 0
            fp_opt = _transfer_plan(faulty=False, required=False, reviewed=False)
            fp_opt["plan_id"] = "FP-opt"
            fp_opt["criterion_id"] = "C-1"
            fp_opt_frozen = freeze_formal_plan(fp_opt, reviewer="qa-lead")
            self.assertEqual(
                gate_v2(
                    pass_exp,
                    expected_formal_obligations=[{
                        "plan_id": "FP-opt",
                        "criterion_id": "C-1",
                        "plan_digest": normalized_sha(fp_opt_frozen),
                        "checker_id": "qasensei-bounded-arith-checker/1.0",
                        "required": False,
                        "representation": "abstract_model",
                        "decision_ref": "FORMAL-FP-opt",
                    }],
                    formal_results=None,
                )["exit_code"],
                0,
            )

            # 12. Self-declared formal_obligations without --oracle/expected fails closed (RS-4DE7F5)
            hostile_exp = {
                **pass_exp,
                "formal_obligations": [{
                    "plan_id": "FP-opt",
                    "criterion_id": "C-1",
                    "plan_digest": normalized_sha(fp_opt_frozen),
                    "checker_id": "qasensei-bounded-arith-checker/1.0",
                    "required": False,
                    "representation": "abstract_model",
                    "decision_ref": "FORMAL-FP-opt",
                }],
            }
            g_hostile = gate_v2(hostile_exp, formal_results=None)
            self.assertEqual(g_hostile["exit_code"], 2)
            self.assertIn("formal_expected_obligations_untrusted", g_hostile["reasons"])

            # 13. Malformed formal_obligation decision in bind_plan raises QAError (RS-528256)
            from qasensei_v2.oracle import bind_plan
            oracle_obj = json.loads((t / "oracle.json").read_bytes())
            bad_oracle = json.loads(json.dumps(oracle_obj))
            bad_oracle["decisions"][0].pop("plan_digest", None)
            bad_bytes = canon(bad_oracle)
            with self.assertRaises(QAError) as ctx_bad:
                bind_plan(
                    bad_bytes, sha256_bytes(bad_bytes),
                    bad_oracle["obligations"][0]["obligation_id"],
                    "story", "pre_merge", "rk-bad-dec",
                    {"kind": "package", "label": "x", "source_qualified": False, "operation_id": "op-x", "artifact": {"kind": "wheel", "platform": "any", "algorithm": "sha256", "digest_scope": "wheel_archive", "expected_sha256": "a" * 64}},
                    "fixture-double/1",
                )
            self.assertEqual(ctx_bad.exception.code, "invalid_formal_obligation")


if __name__ == "__main__":
    unittest.main()
