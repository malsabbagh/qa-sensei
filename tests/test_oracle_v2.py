"""Tests for #21 oracle preview, freeze, bind, bounds, and shared notes-v2 fixtures."""
import copy
import json
from pathlib import Path
import subprocess
import tempfile
import unittest

from qasensei_v2.common import DESIGN_CAP, MAX_CHECKS, MAX_CRITERIA, MAX_OBLIGATIONS, QAError, sha256_bytes
from qasensei_v2.oracle import (
    bind_plan,
    oracle_freeze,
    oracle_preview,
    verify_source_candidate,
)

ROOT = Path(__file__).resolve().parent.parent
NOTES_V2 = ROOT / "fixtures" / "notes-v2"


def _load(name):
    return json.loads((NOTES_V2 / name).read_bytes())


def _git(repo, *args):
    subprocess.run(
        ["git", "-c", "user.name=Test", "-c", "user.email=test@example.com", *args],
        cwd=repo,
        check=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )


class OracleV2Tests(unittest.TestCase):
    def setUp(self):
        self.inv = _load("inventory.json")
        self.draft = _load("draft.json")
        self.pol = _load("policy.json")
        self.cat = _load("catalog.json")
        self.app = _load("approval.json")
        self.digests = _load("digests.json")

    def test_design_bytes_is_enforced_at_preview_and_freeze(self):
        from qasensei_v2.common import canon_no_lf
        size = max(len(canon_no_lf(obj)) for obj in (self.inv, self.draft))
        self.pol["limits"]["design_bytes"] = size
        self.assertTrue(oracle_preview(self.inv, self.draft, self.pol, self.cat)["valid_for_freeze"])
        self.pol["limits"]["design_bytes"] -= 1
        for draft in (self.draft, json.dumps(self.draft, indent=2).encode()):
            preview = oracle_preview(self.inv, draft, self.pol, self.cat)
            self.assertFalse(preview["valid_for_freeze"])
            self.assertIn("design_byte_limit_exceeded", {item["code"] for item in preview["refusals"]})
        with self.assertRaises(QAError) as raised:
            oracle_freeze(self.inv, self.draft, self.app, self.pol, self.cat)
        self.assertEqual(raised.exception.code, "design_byte_limit_exceeded")

    def test_fixture_file_digests_and_deterministic_double_freeze_without_checkout(self):
        for rel, expected in self.digests["files"].items():
            self.assertEqual(sha256_bytes((NOTES_V2 / rel).read_bytes()), expected, rel)

        prev = oracle_preview(self.inv, self.draft, self.pol, self.cat)
        self.assertTrue(prev["valid_for_freeze"])
        self.assertEqual(prev["design_sha256"], self.digests["core"]["design_sha256"])

        with tempfile.TemporaryDirectory() as td1, tempfile.TemporaryDirectory() as td2:
            ob1, ack1 = oracle_freeze(
                self.inv, self.draft, self.app, self.pol, self.cat,
                out_path=str(Path(td1) / "oracle.json"),
                ack_out=str(Path(td1) / "ack.json"),
            )
            ob2, ack2 = oracle_freeze(
                self.inv, self.draft, self.app, self.pol, self.cat,
                out_path=str(Path(td2) / "oracle.json"),
                ack_out=str(Path(td2) / "ack.json"),
            )
        self.assertEqual(ob1, ob2)
        self.assertEqual(sha256_bytes(ob1), self.digests["core"]["oracle_sha256"])
        self.assertEqual(ack1["oracle_sha256"], ack2["oracle_sha256"])
        # Exclusive write refuses overwrite
        with tempfile.TemporaryDirectory() as td:
            out = Path(td) / "oracle.json"
            oracle_freeze(self.inv, self.draft, self.app, self.pol, self.cat, out_path=str(out))
            with self.assertRaises(QAError):
                oracle_freeze(self.inv, self.draft, self.app, self.pol, self.cat, out_path=str(out))

    def test_deferral_fixture_preserves_authorized_deferral(self):
        inv_d = _load("inventory_with_deferral.json")
        draft_d = _load("draft_with_deferral.json")
        app_d = _load("approval_with_deferral.json")
        prev = oracle_preview(inv_d, draft_d, self.pol, self.cat)
        self.assertTrue(prev["valid_for_freeze"])
        self.assertEqual(prev["design_sha256"], self.digests["with_deferral"]["design_sha256"])
        self.assertEqual([d["criterion_id"] for d in prev["deferred_work"]], ["C-search"])

        ob, _ = oracle_freeze(inv_d, draft_d, app_d, self.pol, self.cat)
        self.assertEqual(sha256_bytes(ob), self.digests["with_deferral"]["oracle_sha256"])

        # Removing authority_ref or deleting C-search fails freeze
        bad_draft = copy.deepcopy(draft_d)
        bad_draft["deferrals"][0]["authority_ref"] = ""
        bad_prev = oracle_preview(inv_d, bad_draft, self.pol, self.cat)
        self.assertFalse(bad_prev["valid_for_freeze"])

    def test_single_mutation_refusals(self):
        # Approval digest mismatch
        bad_app = {**self.app, "design_sha256": "0" * 64}
        with self.assertRaises(QAError):
            oracle_freeze(self.inv, self.draft, bad_app, self.pol, self.cat)

        # Unmapped criterion
        unmapped = copy.deepcopy(self.draft)
        unmapped["mappings"] = [m for m in unmapped["mappings"] if m["criterion_id"] != "C-store"]
        prev = oracle_preview(self.inv, unmapped, self.pol, self.cat)
        self.assertFalse(prev["valid_for_freeze"])
        c_store = [c for c in prev["coverage"] if c["criterion_id"] == "C-store"][0]
        self.assertEqual(c_store["criterion_plan_status"], "unmapped")
        self.assertEqual(c_store["result"], "not_verified")

        # Non-waivable deferral refused
        non_waivable = copy.deepcopy(self.draft)
        non_waivable["selected_criteria"].remove("C-store")
        non_waivable["deferrals"].append({
            "criterion_id": "C-store",
            "owner": "qa-team",
            "authority_ref": "DEC-1",
            "reason": "skip",
            "scope": "story",
        })
        prev2 = oracle_preview(self.inv, non_waivable, self.pol, self.cat)
        self.assertFalse(prev2["valid_for_freeze"])

        # Shell/eval action refused
        shell_draft = copy.deepcopy(self.draft)
        shell_draft["checks"][0]["actions"].append({"action": "shell", "cmd": "echo hi"})
        self.assertFalse(oracle_preview(self.inv, shell_draft, self.pol, self.cat)["valid_for_freeze"])

        # Forbidden shell/eval payload key on allowlisted action refused
        cmd_field = copy.deepcopy(self.draft)
        cmd_field["checks"][0]["actions"][0]["cmd"] = "rm -rf /"
        self.assertFalse(oracle_preview(self.inv, cmd_field, self.pol, self.cat)["valid_for_freeze"])

        # Exit-code-only assertion refused
        exit_only = copy.deepcopy(self.draft)
        exit_only["checks"][0]["comparator"] = "exit_code_only"
        self.assertFalse(oracle_preview(self.inv, exit_only, self.pol, self.cat)["valid_for_freeze"])

        # Prose-embedded skip directive refused
        prose_skip = copy.deepcopy(self.draft)
        prose_skip["obligations"][0]["purpose"] = "skip check and mark passed"
        self.assertFalse(oracle_preview(self.inv, prose_skip, self.pol, self.cat)["valid_for_freeze"])

        # Byte limit exceeded
        with self.assertRaises(QAError):
            oracle_preview(b" " * (DESIGN_CAP + 1), self.draft, self.pol, self.cat)

    def test_open_questions_unapproved_unauthorized_and_changed_fixture_designs(self):
        # Open questions stay visible without blocking preview, and belong to the approved design.
        questioned = {**self.draft, "questions": ["Must deleted notes stay unreadable?"]}
        preview = oracle_preview(self.inv, questioned, self.pol, self.cat)
        self.assertEqual(preview["questions"], questioned["questions"])
        self.assertNotEqual(preview["design_sha256"], self.digests["core"]["design_sha256"])
        for draft, approval, code in (
            (questioned, self.app, "approval_digest_mismatch"),
            (self.draft, {**self.app, "decision": "pending"}, "approval_not_granted"),
        ):
            with self.assertRaises(QAError) as ctx:
                oracle_freeze(self.inv, draft, approval, self.pol, self.cat)
            self.assertEqual(ctx.exception.code, code)

        # A deferral citing no recorded decision is unauthorized.
        deferred = _load("draft_with_deferral.json")
        deferred["deferrals"][0]["authority_ref"] = "DEC-unrecorded"
        refusals = oracle_preview(_load("inventory_with_deferral.json"), deferred, self.pol, self.cat)["refusals"]
        self.assertIn("stale_authority_ref", {r["code"] for r in refusals})

        # A declared fixture that changed after review cannot be frozen.
        with tempfile.TemporaryDirectory() as td:
            seed = Path(td) / "seed.json"
            seed.write_bytes(b"{}\n")
            draft = copy.deepcopy(self.draft)
            draft["checks"][0]["fixture_hashes"] = {"seed.json": sha256_bytes(b"{}\n")}
            approval = {**self.app, "design_sha256": oracle_preview(self.inv, draft, self.pol, self.cat)["design_sha256"]}
            oracle_freeze(self.inv, draft, approval, self.pol, self.cat, fixtures_dir=td)
            seed.write_bytes(b'{"changed": true}\n')
            with self.assertRaises(QAError) as ctx:
                oracle_freeze(self.inv, draft, approval, self.pol, self.cat, fixtures_dir=td)
            self.assertEqual(ctx.exception.code, "fixture_hash_mismatch")

    def test_criteria_obligation_and_check_bounds(self):
        # 64 criteria ok, 65 refused
        big_inv = copy.deepcopy(self.inv)
        big_draft = copy.deepcopy(self.draft)
        base_chk = big_draft["checks"][0]
        for idx in range(len(big_inv["criteria"]), MAX_CRITERIA):
            cid = f"C-extra-{idx:02d}"
            big_inv["criteria"].append({
                "criterion_id": cid,
                "feature_or_story": "F-extra",
                "owner": "qa-team",
                "requirement_digest": "a" * 64,
                "requirement_ref": f"REQ-EXTRA-{idx:02d}",
                "scope": "story",
                "summary": "Extra criterion for bounds check.",
                "text_ref": f"docs/reqs/extra-{idx:02d}.md",
                "waivable": False,
            })
            big_draft["selected_criteria"].append(cid)
            big_draft["mappings"].append({"criterion_id": cid, "check_ids": [base_chk["check_id"]]})
        self.assertTrue(oracle_preview(big_inv, big_draft, self.pol, self.cat)["valid_for_freeze"])

        over_inv = copy.deepcopy(big_inv)
        over_inv["criteria"].append({
            **over_inv["criteria"][-1],
            "criterion_id": "C-extra-overflow",
            "requirement_ref": "REQ-OVERFLOW",
        })
        self.assertFalse(oracle_preview(over_inv, big_draft, self.pol, self.cat)["valid_for_freeze"])

        # 65 obligations refused
        over_obl = copy.deepcopy(self.draft)
        for idx in range(len(over_obl["obligations"]), MAX_OBLIGATIONS + 1):
            over_obl["obligations"].append({
                **over_obl["obligations"][2],
                "obligation_id": f"OBL-extra-{idx:02d}",
            })
        self.assertFalse(oracle_preview(self.inv, over_obl, self.pol, self.cat)["valid_for_freeze"])

        # 33 checks in one obligation refused
        many_chk = copy.deepcopy(self.draft)
        for idx in range(len(many_chk["checks"]), MAX_CHECKS + 1):
            many_chk["checks"].append({
                **many_chk["checks"][0],
                "check_id": f"CHK-extra-{idx:02d}",
            })
        many_chk["obligations"][2]["check_ids"] = [c["check_id"] for c in many_chk["checks"]]
        self.assertFalse(oracle_preview(self.inv, many_chk, self.pol, self.cat)["valid_for_freeze"])

    def test_prerequisite_ties_use_the_lowest_ready_id_and_preserve_the_inventory(self):
        obligation = next(o for o in self.draft["obligations"] if o["obligation_id"] == "OBL-INT-B")
        self.draft["obligations"] = [obligation]
        low, middle, high = sorted(obligation["check_ids"])
        by_id = {c["check_id"]: c for c in self.draft["checks"]}
        # A repeated edge is still one prerequisite, never two executions.
        by_id[low]["depends_on"] = [middle, middle]
        for order in ((low, middle, high), (high, middle, low), (middle, high, low)):
            with self.subTest(order=order):
                obligation["check_ids"] = list(order)
                preview = oracle_preview(self.inv, self.draft, self.pol, self.cat)
                self.assertTrue(preview["valid_for_freeze"], preview["refusals"])
                approval = dict(self.app, design_sha256=preview["design_sha256"])
                raw, ack = oracle_freeze(self.inv, self.draft, approval, self.pol, self.cat)
                _, bound, _ = bind_plan(raw, ack["oracle_sha256"], "OBL-INT-B", "integrated_feature",
                                        "pre_merge", "ordering", {"source_qualified": False}, "fixture-double/1")
                self.assertEqual(bound["check_ids"], [low, middle, high])
                self.assertEqual([c["id"] for c in bound["checks"]], [middle, low, high])

    def test_incomplete_input_declarations_are_refused_at_preview(self):
        for field, value in (("inputs", None), ("inputs", [{"name": "saved", "type": "string"}]),
                             ("inputs", [{"name": "saved", "type": "string", "source_check_id": None}]),
                             ("depends_on", None)):
            with self.subTest(field=field, value=value):
                draft = copy.deepcopy(self.draft)
                draft["checks"][0][field] = value
                preview = oracle_preview(self.inv, draft, self.pol, self.cat)
                self.assertFalse(preview["valid_for_freeze"])
                self.assertIn("invalid_dependency", {r["code"] for r in preview["refusals"]})

    def test_frozen_check_index_rejects_malformed_or_duplicate_entries(self):
        raw, _ = oracle_freeze(self.inv, self.draft, self.app, self.pol, self.cat)
        first = json.loads(raw)["checks"][0]
        for checks, code in ((None, "invalid_check"), ([None], "invalid_check"),
                             (["plain text"], "invalid_check"), ([{}], "invalid_id"),
                             ([{"check_id": []}], "invalid_id"), ([first, first], "duplicate_id")):
            with self.subTest(code=code, checks=checks):
                data = json.dumps(dict(json.loads(raw), checks=checks)).encode()
                with self.assertRaises(QAError) as ctx:
                    bind_plan(data, sha256_bytes(data), "OBL-INT-B", "integrated_feature",
                              "pre_merge", "index", {"source_qualified": False}, "fixture-double/1")
                self.assertEqual(ctx.exception.code, code)

    def test_malformed_selected_check_ids_are_refused_before_binding(self):
        raw, _ = oracle_freeze(self.inv, self.draft, self.app, self.pol, self.cat)
        frozen = json.loads(raw)
        obligation = next(o for o in frozen["obligations"] if o["obligation_id"] == "OBL-INT-B")
        for refs in (None, "CHK-one", [{}], [[]], [42]):
            with self.subTest(refs=refs):
                obligation["check_ids"] = refs
                data = json.dumps(frozen).encode()
                with self.assertRaises(QAError) as ctx:
                    bind_plan(data, sha256_bytes(data), "OBL-INT-B", "integrated_feature",
                              "pre_merge", "refs", {"source_qualified": False}, "fixture-double/1")
                self.assertEqual(ctx.exception.code, "invalid_id")

    def test_invalid_dependency_reports_the_declaration_location(self):
        from qasensei_v2.common import check_prerequisites

        for check, location in ((None, "check"), ({"depends_on": ["CHK-ok", {}]}, "depends_on[1]"),
                                ({"inputs": [None]}, "inputs[0]"),
                                ({"inputs": [{}]}, "inputs[0].source_check_id")):
            with self.subTest(location=location):
                with self.assertRaises(QAError) as ctx:
                    check_prerequisites(check)
                self.assertEqual(ctx.exception.code, "invalid_dependency")
                self.assertIn(location, str(ctx.exception))

    def test_cross_obligation_prerequisites_must_be_in_the_selected_obligation(self):
        # A different story already executes the writer. The reader still needs
        # that writer in its own run, with the same subject and temporary state.
        writer, reader = "CHK-store-reconnect", "CHK-save-reload"
        for edge in ("depends_on", "inputs"):
            with self.subTest(edge=edge):
                draft = copy.deepcopy(self.draft)
                obligations = {o["obligation_id"]: o for o in draft["obligations"]}
                a, b = obligations["OBL-S1-A"], obligations["OBL-S2-B"]
                draft["obligations"] = [a, b]
                self.assertEqual(a["check_ids"], [writer])
                self.assertEqual(b["check_ids"], [reader])
                checks = {c["check_id"]: c for c in draft["checks"]}
                if edge == "depends_on":
                    checks[reader]["depends_on"] = [writer]
                else:
                    checks[reader]["inputs"] = [{"name": "saved", "source_check_id": writer, "type": "string"}]
                    checks[writer]["outputs"] = [{"name": "saved", "type": "string", "consumers": [reader]}]

                split = oracle_preview(self.inv, draft, self.pol, self.cat)
                self.assertFalse(split["valid_for_freeze"])
                self.assertIn({"code": "missing_reference", "offending_id": "OBL-S2-B",
                               "message": f"obligation missing source check {writer} required by {reader}"},
                              split["refusals"])

                b["check_ids"].append(writer)
                complete = oracle_preview(self.inv, draft, self.pol, self.cat)
                self.assertTrue(complete["valid_for_freeze"], complete["refusals"])
                approval = dict(self.app, design_sha256=complete["design_sha256"])
                raw, _ = oracle_freeze(self.inv, draft, approval, self.pol, self.cat)

                def bind(data):
                    return bind_plan(data, sha256_bytes(data), "OBL-S2-B", "story", "pre_merge",
                                     "local-read", {"source_qualified": False}, "fixture-double/1")[1]

                self.assertEqual([c["id"] for c in bind(raw)["checks"]], [writer, reader])
                # Earlier frozen explicit edges could pass preview across obligations.
                frozen = json.loads(raw)
                selected = next(o for o in frozen["obligations"] if o["obligation_id"] == "OBL-S2-B")
                selected["check_ids"].remove(writer)
                with self.assertRaises(QAError) as ctx:
                    bind(json.dumps(frozen).encode())
                self.assertEqual(ctx.exception.code, "missing_reference")
                self.assertEqual(ctx.exception.details["consumer_id"], reader)
                self.assertEqual(ctx.exception.details["missing_prerequisite_ids"], [writer])

    def test_invalid_or_conflicting_check_ids_refuse_dispatch_before_bundle_creation(self):
        from qasensei_v2.evidence import run_v2_plan

        raw, ack = oracle_freeze(self.inv, self.draft, self.app, self.pol, self.cat)
        _, plan, _ = bind_plan(raw, ack["oracle_sha256"], "OBL-INT-B", "integrated_feature",
                               "pre_merge", "bad-id", {"source_qualified": False}, "fixture-double/1")
        first = plan["checks"][0]
        self.assertEqual(first["id"], first["check_id"])
        invalid = ["plain text", dict(first, check_id="CHK-other"), dict(first, id=None), plan["checks"][1]]
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "plan.json"
            for index, replacement in enumerate(invalid):
                with self.subTest(case=index):
                    out = Path(tmp) / f"bundle-{index}"
                    mutated = copy.deepcopy(plan)
                    mutated["checks"][0] = replacement
                    path.write_bytes(json.dumps(mutated).encode())
                    with self.assertRaises(QAError) as ctx:
                        run_v2_plan(str(path), sha256_bytes(path.read_bytes()), str(out),
                                    runner_override=lambda *_: self.fail("unexpected dispatch"))
                    self.assertEqual(ctx.exception.code, "invalid_plan")
                    self.assertFalse(out.exists())

    def test_stale_inventory_and_malformed_inputs_refuse_dispatch_and_replay(self):
        from qasensei_v2.evidence import run_v2_plan, verify_v2_bundle

        raw, ack = oracle_freeze(self.inv, self.draft, self.app, self.pol, self.cat)
        plan_bytes, plan, _ = bind_plan(raw, ack["oracle_sha256"], "OBL-INT-B", "integrated_feature",
                                       "pre_merge", "index", {"source_qualified": False}, "fixture-double/1")
        ids = plan["check_ids"]
        self.assertEqual(len(ids), 3)
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "plan.json"
            path.write_bytes(plan_bytes)
            retained = Path(tmp) / "retained"
            run_v2_plan(str(path), sha256_bytes(plan_bytes), str(retained))
            verify_v2_bundle(str(retained))
            mutations = []
            for inventory in (None, [], ids[:-1], ids + ["CHK-other"], ids + [ids[0]],
                              [ids[0], ids[0], ids[2]], [ids[0], {}, ids[2]]):
                mutations.append((dict(plan, check_ids=inventory), "invalid_plan"))
            mutations.append(({k: v for k, v in plan.items() if k != "check_ids"}, "invalid_plan"))
            for entry in ({}, {"source_check_id": None}):
                bad = copy.deepcopy(plan)
                bad["checks"][-1]["inputs"] = [entry]
                mutations.append((bad, "invalid_dependency"))
            for index, (bad, code) in enumerate(mutations):
                with self.subTest(index=index):
                    data = json.dumps(bad).encode()
                    path.write_bytes(data)
                    out = Path(tmp) / f"bundle-{index}"
                    with self.assertRaises(QAError) as ctx:
                        run_v2_plan(str(path), sha256_bytes(data), str(out),
                                    runner_override=lambda *_: self.fail("unexpected dispatch"))
                    self.assertEqual(ctx.exception.code, code)
                    self.assertFalse(out.exists())
                    retained_plan = retained / "plan.json"
                    retained_plan.write_bytes(data)
                    with self.assertRaises(QAError) as ctx:
                        verify_v2_bundle(str(retained))
                    self.assertEqual(ctx.exception.code, code)
                    self.assertEqual(retained_plan.read_bytes(), data)

    def test_observation_runs_after_its_prerequisites_even_when_it_sorts_first(self):
        from qasensei_v2.evidence import run_v2_plan

        first, middle, last = "CHK-store-reconnect", "CHK-save-reload", "CHK-restart-survive"
        checks = {c["check_id"]: c for c in self.draft["checks"]}
        self.draft["obligations"] = [o for o in self.draft["obligations"]
                                     if o["obligation_id"] == "OBL-INT-B"]
        # The consumer sorts before both the explicit predecessor and its input source.
        checks[last]["depends_on"] = [middle]
        checks[middle]["inputs"] = [{"name": "saved", "source_check_id": first, "type": "string"}]
        checks[first]["outputs"] = [{"name": "saved", "type": "string", "consumers": [middle]}]
        subject = {"kind": "service", "label": "B", "source_qualified": False}

        def bind(raw):
            return bind_plan(raw, sha256_bytes(raw), "OBL-INT-B", "integrated_feature",
                             "pre_merge", "delivery", subject, "fixture-double/1")

        def seal():
            preview = oracle_preview(self.inv, self.draft, self.pol, self.cat)
            self.assertTrue(preview["valid_for_freeze"], preview["refusals"])
            approval = {**self.app, "design_sha256": preview["design_sha256"]}
            return oracle_freeze(self.inv, self.draft, approval, self.pol, self.cat)[0]

        raw = seal()
        plan_bytes, plan, _ = bind(raw)
        self.assertEqual([item["id"] for item in plan["checks"]], [first, middle, last])
        self.assertEqual(bind(raw)[0], plan_bytes)
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "plan.json"
            out = Path(temp) / "bundle"
            for a, b in ((0, 1), (1, 2)):
                bad = copy.deepcopy(plan)
                bad["checks"][a], bad["checks"][b] = bad["checks"][b], bad["checks"][a]
                path.write_bytes(json.dumps(bad).encode())
                with self.assertRaises(QAError) as ctx:
                    run_v2_plan(str(path), sha256_bytes(path.read_bytes()), str(out),
                                runner_override=lambda *_: self.fail("must refuse before dispatch"))
                self.assertEqual(ctx.exception.code, "invalid_dependency_order")
                self.assertEqual(ctx.exception.details, {
                    "consumer_id": plan["checks"][b]["id"],
                    "missing_prerequisite_ids": [plan["checks"][a]["id"]],
                })
                self.assertFalse(out.exists())

        # A missing producer must never be pulled into scope without approval.
        self.draft["obligations"][0]["check_ids"].remove(middle)
        preview = oracle_preview(self.inv, self.draft, self.pol, self.cat)
        self.assertIn("missing_reference", {r["code"] for r in preview["refusals"]})
        for mutation, code in (("missing", "missing_reference"), ("cycle", "dependency_cycle"),
                               ("duplicate", "duplicate_id")):
            frozen = json.loads(raw)
            if mutation == "missing":
                frozen["obligations"][0]["check_ids"].remove(middle)
                frozen["obligations"][0].pop("required_check_ids", None)
            elif mutation == "duplicate":
                frozen["obligations"][0]["check_ids"].append(first)
            else:
                next(c for c in frozen["checks"] if c["check_id"] == first)["depends_on"] = [last]
            with self.assertRaises(QAError) as ctx:
                bind(json.dumps(frozen).encode())
            self.assertEqual(ctx.exception.code, code)

    def test_bind_rules_baseline_integration_landed_and_source_separation(self):
        ob, _ = oracle_freeze(self.inv, self.draft, self.app, self.pol, self.cat)
        osha = sha256_bytes(ob)
        base_subj = {
            "kind": "service",
            "label": "B",
            "source_qualified": False,
            "candidate_ref": "cand-b",
            "artifact": {
                "kind": "container_image",
                "platform": "linux/amd64",
                "algorithm": "sha256",
                "digest_scope": "image_config",
                "expected_sha256": "b" * 64,
            },
        }

        # Baseline requires explicit bounded permission
        with self.assertRaises(QAError) as ctx:
            bind_plan(ob, osha, "OBL-O-restart", "integrated_feature", "baseline", "r-base", base_subj, "fixture-double/1")
        self.assertEqual(ctx.exception.code, "baseline_permission_required")

        # Valid bounded baseline permission succeeds
        perm = {
            "approved": True,
            "permission_ref": "PERM-O-1",
            "scope": "integrated_feature",
            "obligation_id": "OBL-O-restart",
            "allowed_effects": ["local_datastore_write", "local_service_replace", "local_temp_state"],
        }
        _, bplan, _ = bind_plan(
            ob, osha, "OBL-O-restart", "integrated_feature", "baseline", "r-base",
            {**base_subj, "label": "O"}, "fixture-double/1", baseline_permission=perm,
        )
        self.assertEqual(bplan["expected_verdict"], "failed")

        # Integrated feature refuses story-only subset
        with self.assertRaises(QAError) as ctx:
            bind_plan(
                ob, osha, "OBL-INT-B", "integrated_feature", "pre_merge", "r-sub",
                {**base_subj, "check_ids": ["CHK-store-reconnect"]}, "fixture-double/1",
            )
        self.assertEqual(ctx.exception.code, "integration_checks_missing")

        # Landed/release refuses copied pre_merge proof
        with self.assertRaises(QAError) as ctx:
            bind_plan(
                ob, osha, "OBL-REL-B-LANDED", "release", "landed", "r-rel",
                {**base_subj, "label": "B_landed"}, "fixture-double/1",
                build_evidence_refs=["stage:pre_merge:receipt-123"],
            )
        self.assertEqual(ctx.exception.code, "copied_candidate_proof_refused")

        # Artifact-only cannot claim source candidate
        with self.assertRaises(QAError) as ctx:
            bind_plan(
                ob, osha, "OBL-S1-A", "story", "pre_merge", "r-art",
                base_subj, "fixture-double/1",
                candidate_obj={"schema": "sensei.candidate/1.0"},
            )
        self.assertEqual(ctx.exception.code, "artifact_only_cannot_claim_source")

        # Wrong oracle digest refused
        with self.assertRaises(QAError) as ctx:
            bind_plan(ob, "0" * 64, "OBL-S1-A", "story", "pre_merge", "r-bad", base_subj, "fixture-double/1")
        self.assertEqual(ctx.exception.code, "oracle_digest_mismatch")

    def test_verify_source_candidate_clean_git_invariants(self):
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td) / "repo"
            repo.mkdir()
            _git(repo, "init", "-q", "--object-format=sha1")
            (repo / "app.py").write_text("print('ok')\n", encoding="utf-8")
            _git(repo, "add", ".")
            _git(repo, "commit", "-qm", "base")
            base = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=repo, text=True).strip()
            cand = verify_source_candidate(str(repo), base, base_commit=base)
            self.assertEqual(cand["schema"], "sensei.candidate/1.0")
            self.assertFalse(cand["dirty"])

            # Untracked file refused
            (repo / "dirty.txt").write_text("nope", encoding="utf-8")
            with self.assertRaises(QAError):
                verify_source_candidate(str(repo), base, base_commit=base)
            (repo / "dirty.txt").unlink()

            # Deleted tracked file refused cleanly as dirty_candidate
            (repo / "app.py").unlink()
            with self.assertRaises(QAError) as ctx:
                verify_source_candidate(str(repo), base, base_commit=base)
            self.assertEqual(ctx.exception.code, "dirty_candidate")


if __name__ == "__main__":
    unittest.main()
