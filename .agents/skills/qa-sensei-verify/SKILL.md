---
name: qa-sensei-verify
description: Checks retained QA-Sensei evidence offline with the qa-sensei CLI and answers what it proves (integrity against trusted pins, behavioral verdict, source lineage and remaining holds) without running any check. Use when asked whether a bundle or export shows a change passed, what still blocks delivery, or to verify evidence transferred from another machine. Not for planning or executing checks, code review, implementation, approval or merge.
---

# Verify retained QA evidence

## When to use

Use it for requests like:

- "Does this evidence prove the change passed, and what is still blocked?"
- "Check the export the producer sent against our pins."
- "Why does the QA gate say 2 when the checks passed?"
- "Is this pre-merge receipt enough for the landed build?"

Do not use it for these jobs:

- Running checks: "Run these approved checks against the new build."
- Test planning: "Write the checks for this requirement."
- Code review: "Review the diff."
- Delivery: "Approve and merge the pull request."

An evidence request never executes a check or the product. No other skill is needed, and neither
is the producer's checkout or a running service.

## Before you start

```sh
command -v qa-sensei
qa-sensei capabilities --json
qa-sensei verify-export --help
qa-sensei verify-export --format 2 --help
qa-sensei gate --format 2 --help
```

`capabilities --json` must list `report`, `gate` and `verify-export`. There is no `--version`
option; record the installed package version of `qa-sensei` (written against `0.1.0a2`). If it is
missing or lacks the format you need, stop and ask for an install from a reviewed revision.

Then collect, from the handoff record rather than from the transferred files:

- v1: export SHA-256, reviewed plan SHA-256, expected candidate file, task ID and suite.
- v2: export SHA-256 and the expected task, suite, operation, obligation, scope, stage, plan,
  oracle, subject and artifact pins (a `sensei.qa.handoff/2.0` file for `--handoff`), the
  producer's build receipt and your own build trust policy.

A missing pin is a hold. Do not compute it from the received files: that accepts a replaced
export.

## Effects and permissions

| Operation | Reads | Writes | External effect | Permission |
| --- | --- | --- | --- | --- |
| `report`, `verify-export`, `gate` | evidence, pins, receipt, policy | nothing | none | no |
| `report --render-out`, `verify-export --verification-out` | same | one new file | none | only when asked for, outside every bundle |
| `export` | bundle (v1: also the candidate repository) | stdout (v1) or new files (v2) | none | producer side, outside every bundle |
| `run`, `reconcile` | - | - | executes or removes resources | never for an evidence request |

## What each command does

| Command | v1 | v2 (`--format 2`) |
| --- | --- | --- |
| `report` | summarizes a consistent bundle; `authenticity: not_established` | rebuilds the report; lineage only with receipt and trust policy |
| `export` | producer only; needs the candidate Git repository | writes `export.json` and `report.json`. `--out DIR` alone creates a directory holding both |
| `verify-export` | bundle, export digest, plan digest, candidate, task, suite; extra files refused | export digest, report bytes, bundle integrity, pins, captures; lineage only with receipt or policy |
| `gate` | 0/1/2 from the bundle; no pins; ignores extra files | 0/1/2; `--bundle` recomputes, while `--export`/`--report` believe the file as written |

## Workflow

1. Run `verify-export` with every retained pin, `--captures-dir` whenever the plan or receipt
   declares captures, and for v2 the build receipt and trust policy. Exit 0 returns the
   original export bytes: the evidence is authentic relative to your pins. Its verdict can still
   be `failed`.
2. Only then gate the bundle with the same receipt, policy, `--captures-dir` and stage. Before
   claiming a pass, check capture declarations in both `plan.json` and `receipt.json`: if any
   declared capture has `optional: false` and `--captures-dir` was omitted, missing, empty,
   altered, symlinked or contains unexpected files, stop with a hold even if raw
   `qa-sensei gate --format 2` exits 0 with `optional_captures_status` `absent`. Leave
   undeclared or optional-only capture rules unchanged. Exit 0 pass, 1 witnessed failure
   without holds, 2 incomplete, held or invalid. A failure with unresolved cleanup keeps both
   facts and exits 2.
3. Answer separately:
   - Integrity: did `verify-export` pass against independent pins?
   - Behavior: verdict, failed or blocked checks, observed values.
   - Lineage: `artifact_match` compares observed bytes only; `lineage_status` `verified` needs
     your receipt and policy. `source_qualified` is true only with verified lineage and a bound
     source candidate.
   - Holds: gate reasons, unresolved cleanup, deferrals, missing proof.
4. Name the profile. A `fixture-double/1` result, or a `container-service/1` plan whose
   `runtime_profile.engine` is `local_socket`, proves no product behavior.
5. A `pre_merge` receipt or export never justifies a `landed` or release decision. Report; grant
   no approval, merge or release.

## Stop conditions

- A pin, file, capture or receipt is missing or does not match: report a hold.
- Never repair evidence, add files inside a bundle, substitute a new digest or rerun checks.
- Never put any output inside a bundle. `verify-export --verification-out` does not refuse such a
  path, and the sealed bundle then fails every read.
- Always pass `--captures-dir` through `report`, `export`, `verify-export` and `gate` when
  the plan or receipt declares captures; a raw v2 `gate` without it exits 0 with
  `optional_captures_status` `absent` even when a declared capture has `optional: false`. Treat
  that as a hold until the captures are supplied and verified.
- Do not add `--allow-unverified-lineage` unless the reviewer's policy explicitly allows it.

## Failures

Every refusal exits 2 and changes nothing. Keep the received files as they arrived and ask the
producer to resend the original bytes, or hold for a new authorized run.

| Result | Meaning |
| --- | --- |
| `export_sha256_mismatch`, `retained export digest mismatch` | replaced or altered export |
| `pin_mismatch`, `stale or unexpected reviewed plan` | other operation, stage, subject or plan |
| `shared candidate does not match the retained plan`, `export differs from the expected...` | other candidate, task, suite or evidence |
| `artifact_mismatch`, `artifact hash mismatch` | modified bundle file |
| `invalid_bundle`, `unexpected file in transferred bundle` | extra or unfinished content |
| `No such file or directory` (`internal_error` in v2) | missing file |
| `capture_mismatch`, `tampered_captures` | captures omitted, missing or altered |
| `provenance_mismatch` | receipt or policy does not reproduce the recorded lineage |

Repeating a read is safe: it returns the same bytes and writes nothing.

## Examples

[references/examples.md](references/examples.md) verifies bundled v1 and v2 passing, failing and
held evidence twice after relocation, gates it (exit 0, 1 and 2), and refuses damaged,
substituted, stale and mismatched input.

## Install, update, remove

[references/install.md](references/install.md).
