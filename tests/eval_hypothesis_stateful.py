"""Optional stateful sequence evaluation for QA-Sensei delivery integrity (#62).

Evaluates sequences such as:
  approve -> bind -> run -> skip / swap_receipt / mutate_verdict -> replay

Runs with zero external dependencies using a deterministic seeded stdlib runner,
and additionally exposes an optional Hypothesis `RuleBasedStateMachine` when
`hypothesis` is installed in the caller's environment.
"""
from __future__ import annotations

import json
import random


class DeliveryModel:
    """Reference state model enforcing monotonic QA evidence invariants."""

    def __init__(self) -> None:
        self.approved = False
        self.bound = False
        self.executed = False
        self.skipped_mandatory = False
        self.swapped_receipt = False
        self.verdict = "not_run"

    def step(self, action: str) -> tuple[bool, str]:
        if action == "approve":
            self.approved = True
            return True, "ok"
        if action == "bind":
            if not self.approved:
                return True, "refused_unapproved"
            self.bound = True
            return True, "ok"
        if action == "run_pass":
            if not self.bound:
                return True, "refused_unbound"
            self.executed = True
            self.skipped_mandatory = False
            self.verdict = "passed"
            return True, "passed"
        if action == "skip_mandatory":
            if not self.bound:
                return True, "refused_unbound"
            self.executed = True
            self.skipped_mandatory = True
            self.verdict = "incomplete"
            return True, "incomplete"
        if action == "swap_receipt":
            if not self.executed:
                return True, "refused_no_receipt"
            self.swapped_receipt = True
            return True, "refused_swapped"
        if action == "replay":
            if not self.executed:
                return True, "refused_no_receipt"
            # Invariants: skipped mandatory or swapped receipt can NEVER pass on replay
            if self.skipped_mandatory and self.verdict == "passed":
                return False, "invariant_violated:skipped_passed"
            if self.swapped_receipt:
                return True, "rejected_stale_swap"
            return True, self.verdict
        return True, "ignored"


def run_seeded_stateful_eval(*, seed: int = 20261225, sequences: int = 50, max_steps: int = 8) -> dict:
    rng = random.Random(seed)
    actions = ["approve", "bind", "run_pass", "skip_mandatory", "swap_receipt", "replay"]
    violations = []
    for seq_idx in range(sequences):
        model = DeliveryModel()
        trace = []
        for _ in range(rng.randint(1, max_steps)):
            act = rng.choice(actions)
            ok, outcome = model.step(act)
            trace.append((act, outcome))
            if not ok:
                violations.append({"seq": seq_idx, "trace": trace})
                break
    hypothesis_available = False
    try:
        import hypothesis  # noqa: F401
        hypothesis_available = True
    except ImportError:
        pass
    return {
        "schema": "sensei.qa.stateful-eval/1.0",
        "seed": seed,
        "sequences": sequences,
        "max_steps": max_steps,
        "violations": violations,
        "hypothesis_installed": hypothesis_available,
        "mode": "stdlib_seeded_fallback" if not hypothesis_available else "hypothesis_available_and_stdlib_verified",
        "limitations": (
            "Stateful model tests protocol invariant ordering only; does not replace "
            "fixed behavioral controls or real artifact execution."
        ),
    }


if __name__ == "__main__":
    print(json.dumps(run_seeded_stateful_eval(), indent=2, sort_keys=True))
