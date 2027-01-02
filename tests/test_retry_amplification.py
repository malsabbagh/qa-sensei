"""#87/#88 R6 retry-amplification oracle, schema interop, trace validation, and controls."""
from copy import deepcopy
from pathlib import Path
import json
import os
import subprocess
import sys
import tempfile
import unittest

from qasensei_v2.architecture.intake import (
    _validate_local,
    audit_refs,
    extract_retry_estimates,
    validate_baseline,
)
from qasensei_v2.architecture.retry import (
    MAX_TRACE_EVENTS,
    MAX_VIRTUAL_SLEEP_MS,
    MODE_SPECS,
    PROBE_REPOSITORY,
    PROBE_SOURCE_KIND,
    TRACE_SCHEMA,
    _make_probe_receipt,
    bind_request_id,
    expected_verdict,
    freeze_retry,
    preview_retry,
    validate_trace,
    verify_frozen_retry,
)
from qasensei_v2.common import QAError, canon, normalized_sha as digest, sha256_bytes
from qasensei_v2.contracts import InvalidV2

from qualify_retry_amplification import require_reproduced_probe


class ProbeBuildPinTests(unittest.TestCase):
    def test_first_and_repeat_builds_independently_require_the_approved_pin(self):
        approved = "1" * 64
        changed = "2" * 64
        versions = {"fixture-builder": "1.0"}
        require_reproduced_probe({approved}, approved, approved, versions)
        for first, repeat in ((approved, changed), (changed, approved), (changed, changed)):
            with self.subTest(first=first, repeat=repeat), self.assertRaisesRegex(
                ValueError, "failed before execution",
            ):
                require_reproduced_probe({approved}, first, repeat, versions)


ROOT = Path(__file__).resolve().parents[1]
ARCH_PKG = ROOT / "qasensei_v2/architecture"
REVIEW_R6 = ROOT / "fixtures/architecture/review-r6"
RETRY_FIX = ROOT / "fixtures/architecture/retry-amplification"


def read_json(path):
    return json.loads(path.read_bytes())


def make_matching_request(baseline, report):
    req = {
        "schema": "architecture-request/v1",
        "project_id": report["project_id"],
        "repo_id": report["repo_id"],
        "snapshot": report["snapshot"],
        "baseline": baseline,
        "baseline_digest": report["baseline_digest"],
        "evaluated_at": report["evaluated_at"],
        "mode": report["mode"],
        "profile": report["profile"],
    }
    assert digest(req) == report["request_digest"], "request digest mismatch with golden report"
    return req


def make_trace(request_id, attempts, *, mode="retryable_503", control_kind="retryable_amplification",
               final_status="error_503", trace_present=True, completed=True, real_sleep_ms=0,
               owner="unverified", jitter="unverified", reason=None):
    events = [
        {
            "seq": i,
            "request_id": request_id,
            "dependency": "inventory.read",
            "layer_chain": ["gateway", "service", "http-client"],
            "failure_mode": mode,
            "virtual_time_ms": (i - 1) * 10,
        }
        for i in range(1, attempts + 1)
    ]
    return {
        "schema": TRACE_SCHEMA,
        "basis": "runtime_observed_count",
        "request_id": request_id,
        "operation": "checkout.read",
        "dependency": "inventory.read",
        "failure_mode": mode,
        "control_kind": control_kind,
        "trace_present": trace_present,
        "reached_dependency": bool(events) and trace_present,
        "completed": completed,
        "final_status": final_status,
        "observed_attempts": len(events),
        "events": events,
        "virtual_sleep_ms": max(0, (attempts - 1) * 10),
        "real_sleep_ms": real_sleep_ms,
        "trace_sha256": digest(events),
        "obligations": {"budget": "pass", "owner": owner, "jitter": jitter},
        "reason": reason,
    }


class R6SchemaAndInteropTests(unittest.TestCase):
    def test_vendored_r6_schema_hashes_match_frozen_contract(self):
        expected = {
            "architecture-baseline-v1.schema.json": "b8137a1da0506e25310da972b4a706f8d289ceb5c286e8f4194853034ab8035a",
            "architecture-report-v1.schema.json": "3664a384897bd33df8bb8eb16dc69bd2bf0d5e0248d890a05fa1bc9b57a85895",
            "architecture-request-v1.schema.json": "082ca60bf4431b5311200ed3c2effcb469d97fc3e26f08b7403a203dd661b6a7",
        }
        for name, pin in expected.items():
            self.assertEqual(sha256_bytes((ARCH_PKG / name).read_bytes()), pin, name)

    def test_all_golden_review_r6_reports_pass_intake(self):
        base = read_json(REVIEW_R6 / "baseline.json")
        validate_baseline(base)
        for name, expected_bound, expected_findings in (
            ("1.json", 1, 0),
            ("3.json", 3, 0),
            ("3_resolved.json", 3, 0),
            ("9.json", 9, 3),
            ("9_still_violating.json", 9, 3),
            ("27.json", 27, 3),
            ("non_retryable.json", 3, 0),
            ("unknown_bound.json", None, 0),
        ):
            with self.subTest(fixture=name):
                rep = read_json(REVIEW_R6 / name)
                req = make_matching_request(base, rep)
                refs = audit_refs(base, rep["snapshot"], req, rep)
                found = sum(len(ids) for ids in refs.values())
                self.assertEqual(found, expected_findings)
                estimates = extract_retry_estimates(rep)
                est = estimates["RESILIENCE-001"]
                self.assertEqual(est["basis"], "static_worst_case_bound")
                self.assertEqual(est["proven_bound"], expected_bound)
                self.assertEqual(est["limit"], 3)

    def test_baseline_and_finding_tampering_refused(self):
        base = read_json(REVIEW_R6 / "baseline.json")
        for mutate in (
            lambda b: b["rules"][0].pop("retry_policy"),
            lambda b: b["rules"][0]["retry_policy"].update(retry_owner="unknown"),
            lambda b: b["rules"][0]["retry_policy"].update(max_total_attempts=0),
            lambda b: b["rules"][0]["retry_policy"]["path"][0].update(repo_id="ghost"),
            lambda b: b["rules"][0]["retry_policy"]["path"].append(
                deepcopy(b["rules"][0]["retry_policy"]["path"][0])
            ),
            lambda b: b["rules"][0].update(kind="semantic"),
        ):
            bad = deepcopy(base)
            mutate(bad)
            with self.assertRaises(QAError):
                validate_baseline(bad)

        rep = read_json(REVIEW_R6 / "9.json")
        req = make_matching_request(base, rep)
        for mutate in (
            lambda r: r["findings"][0].update(finding_id="0" * 64),
            lambda r: r["findings"][0].update(limit=9),
            lambda r: r["findings"][0].update(basis="runtime_observed_count"),
            lambda r: r["retry_assessments"][0].update(basis="runtime_observed_count"),
        ):
            bad = deepcopy(rep)
            mutate(bad)
            bad.pop("report_digest")
            bad["report_digest"] = digest(bad)
            with self.assertRaises(QAError):
                audit_refs(base, bad["snapshot"], req, bad)

    def test_validate_local_rejects_non_local_and_malformed_refs(self):
        defs = {"ok": {"type": "string"}}
        _validate_local({"$ref": "#/$defs/ok"}, "hello", "root", defs)
        for bad_ref in (
            "https://example.invalid/schema.json",
            "file:///etc/passwd",
            "#/properties/foo",
            "#/$defs/",
            "#/$defs/nested/path",
            "#/$defs/missing",
            123,
        ):
            with self.subTest(bad_ref=bad_ref):
                with self.assertRaises(InvalidV2):
                    _validate_local({"$ref": bad_ref}, "hello", "root", defs)
                with self.assertRaises(InvalidV2):
                    _validate_local({"anyOf": [{"$ref": bad_ref}]}, "hello", "root", defs)

    def test_probe_receipt_preserves_distinct_probe_and_candidate_provenance(self):
        pin = {"repo_id": "checkout", "commit": "a" * 40, "tree": "b" * 40}
        cand_rc = {
            "schema": "sensei.code.build-receipt/1.0",
            "repository": "checkout",
            "base_commit": "0" * 40,
            "commit": "a" * 40,
            "tree": "b" * 40,
            "diff_sha256": "c" * 64,
            "materials_sha256": digest(pin),
            "output_sha256": "d" * 64,
            "recipe_sha256": "e" * 64,
            "builder_id": "local",
            "builder_profile": "offline-wheel",
            "producer": "operator",
            "stage": "pre_merge",
            "operation_id": "op-1",
            "output_kind": "wheel",
            "platform": "py3-none-any",
            "digest_scope": "wheel_archive",
            "digest_algorithm": "sha256",
        }
        probe_sha = "f" * 64
        probe_rc = _make_probe_receipt(cand_rc, pin, probe_sha, "retryable_503", "req-1")
        self.assertEqual(probe_rc["repository"], PROBE_REPOSITORY)
        self.assertEqual(probe_rc["probe_source"], PROBE_SOURCE_KIND)
        self.assertNotEqual(probe_rc["repository"], cand_rc["repository"])
        self.assertNotEqual(probe_rc["base_commit"], cand_rc["base_commit"])
        self.assertNotEqual(probe_rc["commit"], cand_rc["commit"])
        self.assertNotEqual(probe_rc["tree"], cand_rc["tree"])
        self.assertNotEqual(probe_rc["diff_sha256"], cand_rc["diff_sha256"])
        self.assertNotEqual(probe_rc["recipe_sha256"], cand_rc["recipe_sha256"])
        self.assertEqual(probe_rc["output_sha256"], probe_sha)
        self.assertEqual(probe_rc["bound_candidate_repository"], cand_rc["repository"])
        self.assertEqual(probe_rc["bound_candidate_base_commit"], cand_rc["base_commit"])
        self.assertEqual(probe_rc["bound_candidate_commit"], cand_rc["commit"])
        self.assertEqual(probe_rc["bound_candidate_tree"], cand_rc["tree"])
        self.assertEqual(probe_rc["bound_candidate_diff_sha256"], cand_rc["diff_sha256"])
        self.assertEqual(probe_rc["bound_candidate_wheel_sha256"], cand_rc["output_sha256"])
        # RS-E483C1: verify on-disk probe wheel hash fails closed on mismatch
        with tempfile.TemporaryDirectory() as td:
            whl = Path(td) / "probe.whl"
            whl.write_bytes(b"actual-probe-bytes")
            actual_sha = sha256_bytes(b"actual-probe-bytes")
            ok_rc = _make_probe_receipt(cand_rc, pin, actual_sha, "retryable_503", "req-1",
                                        probe_wheel_path=str(whl))
            self.assertEqual(ok_rc["output_sha256"], actual_sha)
            with self.assertRaisesRegex(QAError, "probe wheel file digest mismatch"):
                _make_probe_receipt(cand_rc, pin, "f" * 64, "retryable_503", "req-1",
                                    probe_wheel_path=str(whl))

    def test_enum_check_is_type_strict(self):
        # RS-8E2C5A: True must not match 1 and False must not match 0
        _validate_local({"enum": [0, 1]}, 0, "root", {})
        _validate_local({"enum": [0, 1]}, 1, "root", {})
        _validate_local({"enum": [True, False]}, True, "root", {})
        with self.assertRaises(InvalidV2):
            _validate_local({"enum": [0, 1]}, True, "root", {})
        with self.assertRaises(InvalidV2):
            _validate_local({"enum": [0, 1]}, False, "root", {})
        with self.assertRaises(InvalidV2):
            _validate_local({"enum": [True, False]}, 1, "root", {})
        with self.assertRaises(InvalidV2):
            _validate_local({"enum": [True, False]}, 0, "root", {})

    def test_extract_retry_estimates_rejects_wrong_basis_and_duplicate_rule(self):
        # RS-36821B: reject runtime basis and duplicate rule_id in retry_assessments
        rep = read_json(REVIEW_R6 / "9.json")
        bad_basis = deepcopy(rep)
        bad_basis["retry_assessments"][0]["basis"] = "runtime_observed_count"
        with self.assertRaises(QAError):
            extract_retry_estimates(bad_basis)
        dup_rule = deepcopy(rep)
        dup_rule["retry_assessments"].append(deepcopy(dup_rule["retry_assessments"][0]))
        with self.assertRaisesRegex(QAError, "duplicate retry_assessments"):
            extract_retry_estimates(dup_rule)

    def test_trace_bounds_and_missing_trace_mode_spec(self):
        # RS-ECF461: enforce MAX_TRACE_EVENTS, MAX_VIRTUAL_SLEEP_MS, and strict int real_sleep_ms
        rid = "req-" + "1" * 24
        kw = dict(
            expected_request_id=rid,
            expected_operation="checkout.read",
            expected_dependency="inventory.read",
            expected_mode="retryable_503",
            expected_control_kind="retryable_amplification",
            expected_final_status="error_503",
            limit=3,
        )
        bad_sleep = make_trace(rid, 1)
        bad_sleep["virtual_sleep_ms"] = MAX_VIRTUAL_SLEEP_MS + 1
        with self.assertRaisesRegex(QAError, "invalid virtual_sleep_ms"):
            validate_trace(bad_sleep, **kw)
        bool_sleep = make_trace(rid, 1)
        bool_sleep["real_sleep_ms"] = False
        with self.assertRaisesRegex(QAError, "real sleep"):
            validate_trace(bool_sleep, **kw)
        too_many = make_trace(rid, 1)
        too_many["events"] = [dict(too_many["events"][0], seq=i) for i in range(1, MAX_TRACE_EVENTS + 2)]
        too_many["observed_attempts"] = len(too_many["events"])
        with self.assertRaisesRegex(QAError, "MAX_TRACE_EVENTS"):
            validate_trace(too_many, **kw)
        # RS-03E037: MODE_SPECS['missing_trace'] matches qa_r6_probe.cli.MODES
        self.assertEqual(MODE_SPECS["missing_trace"]["expected_final_status"], "missing_trace")

    def test_validate_local_rejects_unsupported_schema_keywords(self):
        # RS-80A2CE / RS-E48B0A: fail closed on unimplemented keywords
        for bad_schema in (
            {"oneOf": [{"type": "string"}]},
            {"allOf": [{"type": "string"}]},
            {"patternProperties": {"^a": {"type": "string"}}},
            {"dependencies": {"a": ["b"]}},
            {"dependentRequired": {"a": ["b"]}},
        ):
            with self.subTest(bad_schema=bad_schema):
                with self.assertRaisesRegex(InvalidV2, "unsupported schema keyword"):
                    _validate_local(bad_schema, {"a": "x"}, "root", {})


class R6OracleAndTraceTests(unittest.TestCase):
    def setUp(self):
        self.base = read_json(RETRY_FIX / "baseline.json")
        self.mapping = read_json(RETRY_FIX / "mapping.json")
        self.approval = read_json(RETRY_FIX / "approval.json")
        self.base_sha = digest(self.base)

    def test_freeze_is_reproducible_and_leaves_owner_and_jitter_unverified(self):
        plan = preview_retry(self.base, self.base_sha, self.mapping)
        self.assertEqual(digest(plan), self.approval["preview_sha256"])
        frozen = freeze_retry(self.base, self.base_sha, self.mapping, self.approval)
        verify_frozen_retry(frozen)
        for key, oracle in frozen["oracles"].items():
            for chk in oracle["checks"]:
                self.assertEqual(chk["expected"]["basis"], "runtime_observed_count")
                self.assertEqual(chk["expected"]["limit"], 3)
                self.assertEqual(chk["expected"]["owner_obligation"], "unverified")
                self.assertEqual(chk["expected"]["jitter_obligation"], "unverified")
        # Independent approval is mandatory
        bad_approval = dict(self.approval, approver=self.mapping["author"])
        with self.assertRaises(QAError):
            freeze_retry(self.base, self.base_sha, self.mapping, bad_approval)
        # Tampering expected owner_obligation -> pass is refused
        bad_map = deepcopy(self.mapping)
        bad_map["mappings"][0]["expected"]["owner_obligation"] = "pass"
        with self.assertRaises(QAError):
            preview_retry(self.base, self.base_sha, bad_map)
        # Tampering limit away from approved baseline is refused
        bad_map = deepcopy(self.mapping)
        bad_map["mappings"][0]["expected"]["limit"] = 9
        with self.assertRaises(QAError):
            preview_retry(self.base, self.base_sha, bad_map)
        # Non-allowlisted fixture is refused
        bad_map = deepcopy(self.mapping)
        bad_map["mappings"][0]["fixture"] = "arbitrary/1"
        with self.assertRaises(QAError):
            preview_retry(self.base, self.base_sha, bad_map)
        # Verify frozen rejects substituted oracle expectation
        bad_frozen = deepcopy(frozen)
        key = next(iter(bad_frozen["oracles"]))
        bad_frozen["oracles"][key]["checks"][0]["expected"]["limit"] = 99
        with self.assertRaises(QAError):
            verify_frozen_retry(bad_frozen)

    def test_approved_patched_builder_probe_and_refusals(self):
        lock = (RETRY_FIX / "builder-requirements.txt").read_text(encoding="utf-8")
        self.assertIn("setuptools==84.1.0\n", lock)
        approved_probe_sha = "270f3091816b5641988afa9d12c79ca73aeb48ca807196d6a1334850667c8da8"
        obsolete_probe_sha = "b93c2d10bb305a2c222d902371c7f9ec7b9fece942850b555451eff8d8e938d0"
        approved_pins = {row["probe_wheel_sha256"] for row in self.mapping["mappings"]}
        self.assertEqual(approved_pins, {approved_probe_sha})
        require_reproduced_probe(approved_pins, approved_probe_sha, approved_probe_sha,
                                 {"setuptools": "84.1.0"})

        plan = preview_retry(self.base, self.base_sha, self.mapping)
        self.assertEqual(
            digest(plan),
            "f2a8b440b29bb98104953c31a9f4e307ef0e9d624f8bfc4b3dde37484fd5d774",
        )
        self.assertEqual(self.approval["preview_sha256"], digest(plan))
        self.assertEqual(
            self.approval["designs"],
            {
                "RESILIENCE-CHECKOUT-001:retry-amplification/1": (
                    "cd4e3a07790dd5b048be5e0b21a34c679364d607c00391ca4280fe8b3c1ded2d"
                ),
                "RESILIENCE-CHECKOUT-001:retry-amplification-non-retryable/1": (
                    "816dc5e42207304ba867af975f08a25073c199e9a15a87d0553810be0df410d9"
                ),
            },
        )
        frozen = freeze_retry(self.base, self.base_sha, self.mapping, self.approval)
        verify_frozen_retry(frozen)

        # Mismatched probe bytes (including obsolete setuptools 84.0.0 output) refuse before execution.
        for first, repeat in (
            (obsolete_probe_sha, obsolete_probe_sha),
            (approved_probe_sha, obsolete_probe_sha),
            ("0" * 64, "0" * 64),
        ):
            with self.subTest(first=first, repeat=repeat), self.assertRaisesRegex(
                ValueError, "failed before execution",
            ):
                require_reproduced_probe(approved_pins, first, repeat, {"setuptools": "84.1.0"})

        # Stale approval (old preview_sha256 / old design digests) is strictly refused.
        stale_approval = {
            "schema": "sensei.qa.retry-approval/1.0",
            "approval_ref": "test-fixture-only-87-89",
            "approver": "QA R6 Independent Approver (fixture only)",
            "decision": "approved",
            "preview_sha256": "4afb5f669fd28349ff24b76f047532dcc682987903aa41491fe67462d4440ff5",
            "designs": {
                "RESILIENCE-CHECKOUT-001:retry-amplification-non-retryable/1": (
                    "6b67d3de2ef3066101379924aa4e0472cd1c780c3558b056f84617b2b3fc931a"
                ),
                "RESILIENCE-CHECKOUT-001:retry-amplification/1": (
                    "190bb7aa8ba7482ee86d373b56f3e9952669b472a5b28872bad5ff9b3e65660a"
                ),
            },
        }
        with self.assertRaisesRegex(QAError, "independent exact preview approval required"):
            freeze_retry(self.base, self.base_sha, self.mapping, stale_approval)

        # Matching preview_sha256 paired with stale design digests is strictly refused.
        stale_designs_approval = dict(self.approval, designs=stale_approval["designs"])
        with self.assertRaisesRegex(QAError, "stale retry design approval"):
            freeze_retry(self.base, self.base_sha, self.mapping, stale_designs_approval)

        # Unapproved probe pin substitution in mapping is strictly refused.
        unapproved_mapping = deepcopy(self.mapping)
        for row in unapproved_mapping["mappings"]:
            row["probe_wheel_sha256"] = obsolete_probe_sha
        with self.assertRaisesRegex(QAError, "independent exact preview approval required"):
            freeze_retry(self.base, self.base_sha, unapproved_mapping, self.approval)

        # Self-approval (approver == mapping author) is strictly refused.
        self_approval = dict(self.approval, approver=self.mapping["author"])
        with self.assertRaisesRegex(QAError, "independent exact preview approval required"):
            freeze_retry(self.base, self.base_sha, self.mapping, self_approval)

    def test_validate_trace_pass_fail_incomplete_and_controls(self):
        rid = bind_request_id("a" * 64, "b" * 64, "RESILIENCE-CHECKOUT-001", "retryable_503", "pre_merge")
        kw = dict(
            expected_request_id=rid,
            expected_operation="checkout.read",
            expected_dependency="inventory.read",
            expected_mode="retryable_503",
            expected_control_kind="retryable_amplification",
            expected_final_status="error_503",
            limit=3,
        )
        # 3 calls -> PASS (owner & jitter explicitly unverified)
        res3 = validate_trace(make_trace(rid, 3), **kw)
        self.assertEqual(res3["status"], "passed")
        self.assertEqual(res3["observed_attempts"], 3)
        self.assertEqual(res3["limit"], 3)
        self.assertEqual(res3["basis"], "runtime_observed_count")
        self.assertEqual(res3["obligations"], {"budget": "pass", "owner": "unverified", "jitter": "unverified"})

        # 9 calls -> FAIL
        res9 = validate_trace(make_trace(rid, 9), **kw)
        self.assertEqual(res9["status"], "failed")
        self.assertEqual(res9["observed_attempts"], 9)
        self.assertEqual(res9["limit"], 3)
        self.assertEqual(res9["reason"], "expected_mismatch")
        self.assertEqual(res9["obligations"], {"budget": "fail", "owner": "unverified", "jitter": "unverified"})

        # Missing / None trace -> INCOMPLETE (cannot pass)
        res_none = validate_trace(None, **kw)
        self.assertEqual(res_none["status"], "incomplete")
        self.assertIsNone(res_none["observed_attempts"])

        # Zero observations / uninstrumented / early harness failure -> INCOMPLETE
        for bad_trace in (
            make_trace(rid, 0),
            make_trace(rid, 0, trace_present=False, completed=False, final_status="missing_trace"),
            make_trace(rid, 2, completed=False, final_status="harness_error"),
            make_trace(rid, 2, completed=True, final_status="unexpected_success"),
        ):
            out = validate_trace(bad_trace, **kw)
            self.assertEqual(out["status"], "incomplete")

        # Non-retryable 1-attempt control -> PASS; 3-attempt non-retryable -> FAIL
        nr_kw = dict(
            kw,
            expected_mode="non_retryable_400",
            expected_control_kind="non_retryable_control",
            expected_final_status="error_400",
        )
        nr1 = validate_trace(
            make_trace(rid, 1, mode="non_retryable_400", control_kind="non_retryable_control",
                       final_status="error_400"),
            **nr_kw,
        )
        self.assertEqual(nr1["status"], "passed")
        self.assertEqual(nr1["control_kind"], "non_retryable_control")
        self.assertEqual(nr1["observed_attempts"], 1)
        nr3 = validate_trace(
            make_trace(rid, 3, mode="non_retryable_400", control_kind="non_retryable_control",
                       final_status="error_400"),
            **nr_kw,
        )
        self.assertEqual(nr3["status"], "failed")

    def test_validate_trace_rejects_reordered_unrelated_and_tampered_traces(self):
        rid = "req-" + "1" * 24
        kw = dict(
            expected_request_id=rid,
            expected_operation="checkout.read",
            expected_dependency="inventory.read",
            expected_mode="retryable_503",
            expected_control_kind="retryable_amplification",
            expected_final_status="error_503",
            limit=3,
        )
        # Unrelated top-level request_id
        with self.assertRaisesRegex(QAError, "unrelated request"):
            validate_trace(make_trace("req-" + "2" * 24, 3), **kw)
        # Unrelated event request_id inside matching wrapper
        bad = make_trace(rid, 3)
        bad["events"][1]["request_id"] = "req-" + "9" * 24
        bad["trace_sha256"] = digest(bad["events"])
        with self.assertRaisesRegex(QAError, "unrelated request event"):
            validate_trace(bad, **kw)
        # Reordered seq
        bad = make_trace(rid, 3)
        bad["events"][0], bad["events"][1] = bad["events"][1], bad["events"][0]
        bad["trace_sha256"] = digest(bad["events"])
        with self.assertRaisesRegex(QAError, "reordered"):
            validate_trace(bad, **kw)
        # Reordered timestamps
        bad = make_trace(rid, 3)
        bad["events"][2]["virtual_time_ms"] = 0
        bad["trace_sha256"] = digest(bad["events"])
        with self.assertRaisesRegex(QAError, "reordered trace timestamps"):
            validate_trace(bad, **kw)
        # Forged observed_attempts count
        bad = make_trace(rid, 9)
        bad["observed_attempts"] = 3
        with self.assertRaisesRegex(QAError, "disagrees with raw events"):
            validate_trace(bad, **kw)
        # Tampered trace_sha256
        bad = make_trace(rid, 3)
        bad["trace_sha256"] = "0" * 64
        with self.assertRaisesRegex(QAError, "trace_sha256"):
            validate_trace(bad, **kw)
        # Real sleep forbidden
        with self.assertRaisesRegex(QAError, "real sleep"):
            validate_trace(make_trace(rid, 3, real_sleep_ms=5), **kw)
        # Owner/jitter cannot be silently claimed as pass
        with self.assertRaisesRegex(QAError, "unverified"):
            validate_trace(make_trace(rid, 3, owner="pass"), **kw)
        with self.assertRaisesRegex(QAError, "unverified"):
            validate_trace(make_trace(rid, 3, jitter="pass"), **kw)

    def test_expected_verdict_is_derived_from_baseline_not_review(self):
        rp = self.base["rules"][0]["retry_policy"]
        exp = expected_verdict(rp, "retryable_503")
        self.assertEqual(exp["limit"], 3)
        self.assertEqual(exp["basis"], "runtime_observed_count")
        self.assertNotEqual(exp["basis"], "static_worst_case_bound")
        self.assertEqual(exp["owner_obligation"], "unverified")
        self.assertEqual(exp["jitter_obligation"], "unverified")

    def test_probe_runs_with_fake_clock_and_bounded_cap(self):
        env = {
            **os.environ,
            "PYTHONPATH": os.pathsep.join([
                str(RETRY_FIX / "candidate"),
                str(RETRY_FIX / "probe"),
            ]),
        }
        proc = subprocess.run(
            [sys.executable, "-I", "-c",
             "import sys; sys.path[:0] = ["
             f"{str(RETRY_FIX / 'candidate')!r}, {str(RETRY_FIX / 'probe')!r}"
             "]; from qa_r6_probe.cli import main; raise SystemExit(main("
             "['run', '--mode', 'retryable_503', '--request-id', 'req-unit-1', '--limit', '3']))"],
            env=env, capture_output=True, text=True, timeout=10,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        stdout = json.loads(proc.stdout)
        stderr = json.loads(proc.stderr)
        self.assertEqual(stdout["budget_ok"], True)
        self.assertEqual(stderr["observed_attempts"], 3)
        self.assertEqual(stderr["real_sleep_ms"], 0)
        self.assertGreater(stderr["virtual_sleep_ms"], 0)
        self.assertEqual(stderr["obligations"], {"budget": "pass", "owner": "unverified", "jitter": "unverified"})


if __name__ == "__main__":
    unittest.main()
