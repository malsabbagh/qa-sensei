"""The optional keyed replay compares the whole Code subject, independent of path access."""
from copy import deepcopy
import hashlib
import json
from pathlib import Path
import unittest

from qualify_manager import check_keyed_subject, keyed_replay


def sha(value):
    raw = json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode()
    return hashlib.sha256(raw).hexdigest()


class KeyedReplay(unittest.TestCase):
    def setUp(self):
        source = Path(__file__).resolve().parents[1] / "fixtures/manager-m1/v1/candidate/candidate.json"
        self.candidate = json.loads(source.read_bytes())
        self.review = {"task_id": "review", "state": "passed", "candidate": self.candidate,
                       "handoff_operation_id": "op-review", "effects": "confirmed", "obligations": []}
        self.operation = {"component": "code-sensei", "attempt_id": "implement.1",
                          "operation_id": "op-implement", "component_run_ref": "original"}
        binding = {"workflow_id": "addition-pilot", "task_id": "implement", "attempt_id": "implement.1",
                   "candidate_sha256": sha(self.candidate), "operation_id": "op-implement"}
        common = {"schema": "code-sensei.manager-handoff/1", "qualification": "synthetic",
                  "run_id": "original", "binding": binding, "publication": None, "native_app_approval": "not_observed"}
        self.freeze = deepcopy(common) | {"candidate": deepcopy(self.candidate), "state": "candidate_observed",
                                          "independently_accepted": False}
        self.final = deepcopy(common) | {"state": "accepted", "independently_accepted": True,
                                        "frozen_sha256": sha(self.freeze),
                                        "review": {"task_id": "review", "operation_id": "op-review",
                                                   "receipt_sha256": sha(self.review)}}

    def verify(self, **changes):
        values = dict(candidate=self.candidate, operation=self.operation, freeze=self.freeze,
                      accepted=self.final, review=self.review)
        return check_keyed_subject(**(values | changes))

    def test_exact_subject_and_separate_settlement(self):
        summary = self.verify()
        self.assertEqual(summary["candidate_sha256"], sha(self.candidate))
        self.assertEqual(summary["frozen_sha256"], sha(self.freeze))
        self.assertEqual(summary["review_receipt_sha256"], sha(self.review))
        self.assertNotIn(self.candidate["repository"], json.dumps(summary))

    def test_every_candidate_field_is_bound_even_with_updated_internal_hashes(self):
        for field, value in self.candidate.items():
            altered = self.candidate | {field: True if field == "dirty" else str(value) + "x"}
            binding = self.freeze["binding"] | {"candidate_sha256": sha(altered)}
            freeze = self.freeze | {"candidate": altered, "binding": binding}
            accepted = self.final | {"binding": binding, "frozen_sha256": sha(freeze)}
            with self.subTest(field=field), self.assertRaises(RuntimeError):
                self.verify(freeze=freeze, accepted=accepted)
        for value in (0, None):
            with self.subTest(dirty=value), self.assertRaises(RuntimeError):
                self.verify(candidate=self.candidate | {"dirty": value})

    def test_same_head_cannot_substitute_another_operation_or_verdict(self):
        for changes in ({"run_id": "different"}, {"frozen_sha256": "0" * 64}, {"state": "candidate_observed"},
                        {"independently_accepted": False}, {"publication": {}}, {"qualification": "live"},
                        {"review": self.final["review"] | {"receipt_sha256": "c" * 64}},
                        {"binding": self.final["binding"] | {"operation_id": "different"}}):
            with self.subTest(changes=tuple(changes)), self.assertRaises(RuntimeError):
                self.verify(accepted=self.final | changes)
        for changes in ({"state": "blocked"}, {"effects": "unknown"}, {"obligations": ["needs_review"]}):
            review = self.review | changes
            accepted = self.final | {"review": self.final["review"] | {"receipt_sha256": sha(review)}}
            with self.subTest(review=tuple(changes)), self.assertRaises(RuntimeError):
                self.verify(review=review, accepted=accepted)
        freeze = self.freeze | {"independently_accepted": True}
        with self.assertRaises(RuntimeError):
            self.verify(freeze=freeze, accepted=self.final | {"frozen_sha256": sha(freeze)})

    def test_jointly_changed_incomplete_subject_is_never_a_clean_freeze(self):
        for field, replacement in (("tree", None), ("commit", "f" * 64), ("dirty", 0),
                                   ("fixture_sha256", ""), ("environment_sha256", "unknown")):
            wrong = self.candidate | {field: replacement}
            binding = self.freeze["binding"] | {"candidate_sha256": sha(wrong)}
            freeze = self.freeze | {"binding": binding, "candidate": wrong}
            review = self.review | {"candidate": wrong}
            accepted = self.final | {"binding": binding, "frozen_sha256": sha(freeze),
                                     "review": self.final["review"] | {"receipt_sha256": sha(review)}}
            with self.subTest(field=field), self.assertRaises(RuntimeError):
                self.verify(candidate=wrong, freeze=freeze, review=review, accepted=accepted)

    def test_settlement_without_a_distinct_checkpoint_is_explicitly_held(self):
        report = {"tasks": [{"role": "code"}]}
        with self.assertRaisesRegex(RuntimeError, "^Need a separate keyed freeze, review and settlement$"):
            keyed_replay(None, report, [{"task_id": "implement", "settings": {}}],
                         [{"task_id": "implement"}, {"task_id": "review"}], self.candidate)

    def test_missing_or_repeated_code_evidence_is_not_a_single_observation(self):
        code = {"role": "code"}
        dispatch = {"task_id": "implement", "settings": {}}
        for count in (0, 2):
            with self.subTest(tasks=count), self.assertRaisesRegex(RuntimeError, "^Expected one Code task$"):
                keyed_replay(None, {"tasks": [code] * count}, [dispatch], [], self.candidate)
            with self.subTest(dispatches=count), self.assertRaisesRegex(RuntimeError, "^Expected one Code dispatch$"):
                keyed_replay(None, {"tasks": [code]}, [dispatch] * count, [], self.candidate)

    def test_normalization_refuses_nonfinite_observations(self):
        for value in (float("nan"), float("inf"), -float("inf")):
            with self.subTest(value=value), self.assertRaisesRegex(RuntimeError, "^Expected finite fixture JSON$"):
                self.verify(freeze=self.freeze | {"usage": value})
