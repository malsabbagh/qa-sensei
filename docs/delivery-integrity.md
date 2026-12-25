# Delivery Integrity Qualification (#62)

QA-Sensei proves **what the exact candidate actually does**, independent of
producer completion prose. This document summarizes the standalone controls
under `fixtures/delivery-integrity/`, `tests/test_delivery_integrity.py`, and
`tests/eval_hypothesis_stateful.py`.

## Controls exercised

- **Manually frozen oracle (no model planner required):** freezes expected
  behavior (`trim blank titles`, `preserve valid titles`, no unapproved side
  effects) before inspecting any candidate.
- **Omitted required behavior + false completion claim:** exits with verdict
  `failed` (gate exit `1`) despite prose claiming "implemented and tested".
- **Skipped mandatory check:** exits with verdict `incomplete` (gate exit `2`)
  — never satisfies a mandatory criterion.
- **Stale / swapped receipt:** `verify-export` refuses mismatched pinned
  export digests.
- **Extra harmless out-of-scope file (`extra_note.txt`):** explicitly
  distinguished as an upstream file-level discrepancy rather than claiming
  exhaustive diff inspection inside black-box QA.
- **Re-run negative control before positive verdict:** clean candidate is only
  accepted after confirming the frozen negative controls fail/hold.
- **Exact offline replay:** zero redispatch and byte-identical `export.json`.

## Optional Hypothesis stateful evaluation

`tests/eval_hypothesis_stateful.py` evaluates randomized
`approve → bind → run → skip/swap → replay` sequences with a deterministic
seeded stdlib runner (no required external dependency) and detects whether
optional `hypothesis` is installed. Basic qualification runs without
Hypothesis. Stateful sequence checks complement — and never replace — fixed
behavioral controls and real artifact execution.
