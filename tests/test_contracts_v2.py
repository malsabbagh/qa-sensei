"""Draft 2020-12 conformance and v1-invariance tests for QA-Sensei v2 contracts."""
import copy
from importlib.resources import files
import json
from pathlib import Path
import tempfile
import unittest

from jsonschema import Draft202012Validator

import qasensei_contracts
from qasensei_v2.common import QAError, sha256_bytes
from qasensei_v2.contracts import (
    InvalidV2,
    PUBLIC_V2,
    schema_digests_v2,
    standalone_v2,
    validate_v2,
)
from qasensei_v2.lifecycle import (
    HANDLE_SCHEMA,
    LifecycleError,
    verify_handle_contract,
    verify_replacement_transition,
)
from qasensei_v2.oracle import bind_plan, oracle_freeze, oracle_preview
from qasensei_v2.profiles import capabilities_v2, discover_profiles, get_profile_runner
from qasensei_v2.profiles.fixture_runner import FIXTURE_MODES, run_fixture_plan

ROOT = Path(__file__).resolve().parent.parent
NOTES_V2 = ROOT / "fixtures" / "notes-v2"


def _load(path):
    return json.loads(path.read_bytes())


class ContractsV2Tests(unittest.TestCase):
    def test_v1_schemas_remain_unchanged_and_valid(self):
        expected_v1 = (
            "spec", "observation", "plan", "receipt", "manifest",
            "running-marker", "complete-marker", "candidate", "artifact-ref",
            "export", "plan-result", "candidate-result", "run-result", "report",
            "blocked", "capabilities",
        )
        self.assertEqual(qasensei_contracts.PUBLIC, expected_v1)
        for name in qasensei_contracts.PUBLIC:
            doc = files("qasensei_contracts").joinpath("v1").joinpath(f"{name}.schema.json")
            published = json.loads(doc.read_bytes())
            self.assertEqual(published, qasensei_contracts.standalone(name))
            Draft202012Validator.check_schema(published)

    def test_all_17_v2_schemas_are_closed_draft202012_and_digest_matched(self):
        self.assertGreaterEqual(len(PUBLIC_V2), 17)
        digests = schema_digests_v2()
        self.assertEqual(set(digests), set(PUBLIC_V2))
        for name in PUBLIC_V2:
            with self.subTest(name=name):
                doc = files("qasensei_contracts").joinpath("v2").joinpath(f"{name}.schema.json")
                raw = doc.read_bytes()
                self.assertEqual(sha256_bytes(raw), digests[name])
                published = json.loads(raw)
                self.assertEqual(published, standalone_v2(name))
                self.assertEqual(published["$schema"], "https://json-schema.org/draft/2020-12/schema")
                self.assertEqual(published["$id"], f"urn:qasensei:schema:2.0:{name}")
                self.assertFalse(published.get("additionalProperties", True))
                Draft202012Validator.check_schema(published)

    def test_capabilities_v2_and_profile_discovery(self):
        caps = capabilities_v2()
        validate_v2("capabilities", caps)
        Draft202012Validator(standalone_v2("capabilities")).validate(caps)
        profiles = {p["id"]: p for p in discover_profiles()}
        self.assertTrue(profiles["python-json-check/1"]["available"])
        self.assertEqual(profiles["python-json-check/1"]["limits"]["timeout_seconds_per_check"], 60)
        self.assertTrue(profiles["fixture-double/1"]["available"])
        self.assertTrue(callable(get_profile_runner("fixture-double/1")))
        with self.assertRaises(QAError):
            get_profile_runner("does-not-exist/99")
        # Extra field rejected
        with self.assertRaises(InvalidV2):
            validate_v2("capabilities", {**caps, "unexpected": 1})

    def test_service_handle_and_replacement_transition(self):
        base_handle = {
            "schema": HANDLE_SCHEMA,
            "run_id": "run-1",
            "operation_id": "op-1",
            "subject_digest": "1" * 64,
            "generation": 1,
            "origin": "http://127.0.0.1:43210",
            "app_instance_id": "app-1",
            "datastore_instance_id": "ds-1",
            "datastore_start_identity": "start-1",
            "volume_id": "vol-1",
            "image_digest": "2" * 64,
            "platform": "linux/amd64",
            "scope": "integrated_feature",
            "readiness_proof_sha256": "3" * 64,
            "created_at": "2026-12-20T00:00:00Z",
            "deadline_monotonic": 999.0,
            "status": "active",
        }
        validate_v2("service-handle", base_handle)
        Draft202012Validator(standalone_v2("service-handle")).validate(base_handle)
        verify_handle_contract(base_handle, expected_run_id="run-1", expected_scope="integrated_feature")

        # Non-loopback origin rejected
        bad_origin = {**base_handle, "origin": "http://example.com:80"}
        with self.assertRaises(LifecycleError):
            verify_handle_contract(bad_origin)
        with self.assertRaises(InvalidV2):
            validate_v2("service-handle", bad_origin)

        # Valid replacement transition
        old_invalidated = {**base_handle, "status": "invalidated"}
        after_handle = {
            **base_handle,
            "generation": 2,
            "origin": "http://127.0.0.1:43211",
            "app_instance_id": "app-2",
            "readiness_proof_sha256": "4" * 64,
        }
        self.assertTrue(verify_replacement_transition(old_invalidated, after_handle))

        # Same app instance refused
        with self.assertRaises(LifecycleError):
            verify_replacement_transition(old_invalidated, {**after_handle, "app_instance_id": "app-1"})
        # Changed datastore refused
        with self.assertRaises(LifecycleError):
            verify_replacement_transition(old_invalidated, {**after_handle, "volume_id": "vol-2"})

    def test_fixture_runner_modes_and_oracle_schema_roundtrip(self):
        inv = _load(NOTES_V2 / "inventory.json")
        draft = _load(NOTES_V2 / "draft.json")
        pol = _load(NOTES_V2 / "policy.json")
        cat = _load(NOTES_V2 / "catalog.json")
        app = _load(NOTES_V2 / "approval.json")
        validate_v2("requirement-inventory", inv)
        validate_v2("oracle-draft", draft)
        prev = oracle_preview(inv, draft, pol, cat)
        validate_v2("oracle-preview", prev)

        oracle_bytes, ack = oracle_freeze(inv, draft, app, pol, cat)
        validate_v2("oracle", json.loads(oracle_bytes))
        validate_v2("oracle-ack", ack)

        _, plan_dict, _ = bind_plan(
            oracle_bytes,
            sha256_bytes(oracle_bytes),
            obligation_id="OBL-S1-A",
            scope="story",
            stage="pre_merge",
            run_key="fx-mode-check",
            subject={
                "kind": "service",
                "label": "A",
                "source_qualified": False,
                "candidate_ref": "cand-a",
                "artifact": {
                    "kind": "container_image",
                    "platform": "linux/amd64",
                    "algorithm": "sha256",
                    "digest_scope": "image_config",
                    "expected_sha256": "a" * 64,
                },
            },
            profile_id="fixture-double/1",
        )
        validate_v2("plan-v2", plan_dict)

        for mode in FIXTURE_MODES:
            with self.subTest(mode=mode), tempfile.TemporaryDirectory() as td:
                bundle = Path(td) / "bundle"
                (bundle / "evidence").mkdir(parents=True)
                caps_dir = Path(td) / "captures"
                caps_dir.mkdir()
                mod_plan = copy.deepcopy(plan_dict)
                mod_plan["checks"][0]["setup"]["fixture_mode"] = mode
                if mode in ("missing_capture", "tampered_capture"):
                    mod_plan["checks"][0]["setup"]["capture"] = True
                res = run_fixture_plan(mod_plan, str(bundle), captures_dir=str(caps_dir))
                self.assertEqual(len(res["checks"]), 1)
                self.assertIn(res["verdict"], ("passed", "failed", "incomplete"))

        # Pass mode with divergent setup.observed must fail as expected_mismatch
        with tempfile.TemporaryDirectory() as td:
            bundle = Path(td) / "bundle"
            (bundle / "evidence").mkdir(parents=True)
            div_plan = copy.deepcopy(plan_dict)
            div_plan["checks"][0]["setup"]["fixture_mode"] = "pass"
            div_plan["checks"][0]["setup"]["observed"] = {"different": True}
            div_res = run_fixture_plan(div_plan, str(bundle))
            self.assertEqual(div_res["checks"][0]["status"], "failed")
            self.assertEqual(div_res["checks"][0]["reason"], "expected_mismatch")


if __name__ == "__main__":
    unittest.main()
