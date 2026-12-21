---
name: qa-sensei-plan
description: Turns a requirement into observable QA-Sensei checks with the qa-sensei CLI, shows which requirement each check proves and what is still undecided, then freezes an approved oracle and binds a plan for one build and stage. Use when someone asks how a behavior will be verified, wants a QA spec or oracle, or wants a reviewed plan bound to a subject. It stops before product code runs. Not for executing a frozen plan, judging existing evidence, code review or implementation.
---

# Plan independent QA checks with qa-sensei

## When to use

Use it for requests like:

- "How will we know the saved note survives a restart?"
- "Turn this acceptance criterion into QA checks before we build it."
- "Write the QA-Sensei spec for the cart total fix and create the plan. Do not run it."
- "Freeze the approved oracle and bind it for the landed build."

Do not use it for these jobs:

- Executing a frozen plan: "Run the approved plan against this wheel."
- Evidence verification: "Does yesterday's bundle prove the fix passed?"
- Code review: "Review this diff for bugs."
- Implementation: "Make the note persist across restarts."

A requirement pasted by the user is enough input. No coordinator or other skill is needed.

## Before you start

```sh
command -v qa-sensei
qa-sensei capabilities --json
qa-sensei capabilities --profiles --json
qa-sensei schema oracle --format 2
```

- `capabilities --json` must report `sensei.qa.capabilities/1.0` with `plan` in `operations` (v1).
- `capabilities --profiles --json` must report `formats` containing `2`. For the profile you
  intend to use, read `installed`, `available`, `qualified` and `missing_prerequisites`.
- There is no `--version` option. Set `QA_PY` to the Python of the environment where
  `qa-sensei` is installed (a venv's `bin/python`) and record
  `"$QA_PY" -I -c 'import importlib.metadata as m; print(m.version("qa-sensei"))'`.
  This skill was written against `0.1.0a2` (`cli_version` `2.0.0a1`).
- v1 also needs Git and a clean committed candidate.

If `qa-sensei` is missing, stop and ask the user to install it from a reviewed revision into an
environment they choose (`python -m pip install <checkout or wheel>`). Create nothing else. If a
v2 command fails, this build has no v2 support: offer v1 or ask for a newer build.

## Effects and permissions

| Operation | Reads | Writes | External effect | Permission |
| --- | --- | --- | --- | --- |
| `capabilities`, `schema` | installed package | nothing | none | no |
| `plan` (v1) | spec, candidate Git objects, checker, fixtures, interpreter | new plan file | none | no |
| `candidate` (v1) | plan, candidate Git | new candidate file | none | only when a handoff is requested |
| `oracle-preview` (v2) | inventory, draft, policy, catalog | `--out` file if given | none | no |
| `oracle-freeze` (v2) | the above, approval, fixtures | new oracle and ack files | records an approval in an immutable oracle | an approval written by the approver for this exact design |
| `bind` (v2) | frozen oracle, subject, runtime profile | new plan file | none | the frozen oracle pin |
| `run`, `reconcile` | - | - | executes product code | outside this skill |

Outputs are never overwritten. No step needs network access, a provider or credentials.

## Workflow

1. Write down the criteria: ID, owner, scope (`story`, `integrated_feature` or `release`),
   observable values and effects, a negative control that must fail, fixtures, timeouts and
   explicit deferrals. Derive expected values from the requirement, not from the implementation
   or an earlier observation.
2. Choose the version:
   - v1: trusted Python check scripts in one clean repository, exact JSON equality per check.
     Fits a one-check fix.
   - v2: several criteria or stories, a separate integrated check, stages (`baseline`,
     `pre_merge`, `landed`), authorized deferrals or digest-pinned artifacts.
3. v1: write `spec.json` (`qa-sensei schema spec`) with the absolute repository path, the 40-hex
   `HEAD`, and for each check its criterion ID, `argv` `[QA_PY, script]`, exact `expected`,
   `fixtures` (include the checker) and `timeout_seconds` (1-60). Then run
   `qa-sensei plan --spec spec.json --out plan.json`. Read `plan.json` (candidate commit and
   tree, argv, fixture digests, environment) and keep `plan_sha256` outside it. The
   `"verdict": "passed"` printed by `plan` only means the plan was written; no check ran. When a
   handoff is requested, `qa-sensei candidate --plan plan.json --base-commit BASE --out candidate.json`.
4. v2:
   1. Write the inventory (`qa-sensei schema requirement-inventory --format 2`), draft
      (`qa-sensei schema oracle-draft --format 2`), policy and catalog. Policy and catalog have
      no published schema; start from [the bundled ones](assets/notes/).
   2. `oracle-preview` exits 0 even for an invalid draft. Read `valid_for_freeze`, `refusals`,
      `coverage` (which checks prove each criterion), `questions`, `deferred_work` and
      `design_sha256`.
   3. Resolve every unmapped criterion with a check or an authorized deferral. The CLI does not
      block on `questions`: hold any question that changes an expected result.
   4. The approver writes `approval.json` for that exact `design_sha256`. Never create or edit an
      approval to make a freeze pass.
   5. `oracle-freeze ... --fixtures-dir DIR --out oracle.json --ack-out ack.json` with outputs
      outside `DIR`. Keep `oracle_sha256`, `design_sha256` and `policy_sha256`.
   6. `bind` one obligation to one subject, profile, stage, scope and run key. Stage and scope
      must match the obligation; bind again for a new stage. A `pre_merge` claim is not a
      `landed` claim. Keep `plan_sha256`. `bind` also prints `"verdict": "passed"` without
      running anything.
5. Report which requirement each check proves, what is deferred or unresolved, and the plan
   path and digest.

Profile notes:

- `installed-package/1` needs `--runtime-profile` and a subject naming the wheel SHA-256. Each
  check action needs the allowlisted `action` and the runner's `op` (`version`, `add`, `show`,
  `argv`). Without `op`, preview and bind succeed and the run is refused before dispatch
  (`unsupported_action_op`). `add` and `show` call `<entry> add --text T --json` and
  `<entry> show ID --json`; only the last JSON output is compared. Checks run in `check_id` order.
- `container-service/1` needs a digest-pinned image and a qualified host; check
  `capabilities --profiles` first.
- `fixture-double/1` is a test double and proves nothing about a product.

## Stop conditions

- Stop once the plan and its digest exist. Do not run `qa-sensei run` or the product.
- Report a hold and stop when a requirement decision, expected value or approval is missing, a
  required profile is unavailable or unqualified, or the candidate is dirty.
- Never replace a required profile with `fixture-double/1`, weaken an expectation to match an
  observation, invent an approval or edit the product.

## Failures and recovery

A refusal exits 2 with a `blocked` JSON result and writes nothing.

| Message or `code` | Next step |
| --- | --- |
| `candidate has untracked files`, `candidate bytes differ from HEAD` | ask the owner to commit or remove the changes; do not clean them yourself |
| `candidate commit mismatch` | update the spec to the intended commit and plan again |
| `v1 requires the current Python interpreter and repository script` | use `QA_PY` as `argv[0]` |
| `approval_digest_mismatch`, `approval_not_granted` | the design changed or is unapproved; get a new approval |
| `non_waivable_deferral`, `stale_authority_ref` | the deferral is unauthorized; restore the check or get a decision |
| `fixture_hash_mismatch` | the fixture changed; review it, then preview and approve again |
| `unknown_profile` | the profile is not in the approved catalog |
| `stage_mismatch`, `scope_mismatch` | bind the obligation made for that stage and scope |
| `output already exists`, `output_exists` | choose a new path; keep the earlier file and its digest |

A changed requirement, fixture or candidate needs a new preview, approval, oracle and plan. Keep
the earlier ones; repeating a command does not modify them.

## Examples

[references/examples.md](references/examples.md) plans a one-check cart fix (v1) and a
multi-story persistence requirement with an integrated restart check (v2), then exercises an
unapproved draft, an unauthorized deferral, a changed fixture, a dirty candidate and a missing
profile. Expected: exit 0 for plans, 2 for refusals, no check dispatch and no product edit.

## Install, update, remove

[references/install.md](references/install.md).
