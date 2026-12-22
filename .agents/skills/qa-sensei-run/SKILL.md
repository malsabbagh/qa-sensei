---
name: qa-sensei-run
description: Executes an already reviewed QA-Sensei plan once, using its trusted digest and the qa-sensei CLI, then reports observed behavior, verdict, check counts, evidence location, cleanup state and holds, and recovers interrupted or unclean runs without repeating work. Use when asked to run approved checks against a specific build or to deal with an interrupted QA run. Not for writing or changing plans, judging evidence that already exists, code review or implementation.
---

# Run an approved QA plan once

## When to use

Use it for requests like:

- "Run these approved checks against this exact build."
- "Execute plan.json with this digest against the wheel we built."
- "The last QA run was interrupted. What happened, and what is safe to do?"
- "Run the negative control on the memory-only build."

Do not use it for these jobs:

- Evidence verification: "Does this bundle prove the change passed?" Read it; run no checks.
- Test planning: "How should we check that notes survive a restart?"
- Implementation: "Fix the failing restart check."
- Code review: "Review this branch."

You need a plan and the digest from whoever reviewed it. No other skill is needed.

## Before you start

```sh
command -v qa-sensei
qa-sensei capabilities --json
qa-sensei capabilities --profiles --json
```

- `capabilities --json` must list `run` and `gate`; `--profiles` output must list format `2` for a
  v2 plan.
- There is no `--version` option. `QA_PY` is the Python of the environment where `qa-sensei` is
  installed; record `"$QA_PY" -I -c 'import importlib.metadata as m; print(m.version("qa-sensei"))'`
  (written against `0.1.0a2`).
- v1 plans also need Git and the planning interpreter. Profile needs are in
  [references/profiles.md](references/profiles.md).

If `qa-sensei` or a prerequisite is missing, stop, name it and the next action, and create nothing.

Then check the handoff. Stop at the first mismatch:

1. Digest: the plan file's SHA-256 equals the supplied digest. A digest you compute from the
   received file to make it match proves nothing.
2. Plan: version (`"version": 1` or `"schema": "sensei.qa.plan/2.0"`), checks, expected values,
   stage, scope, obligation, `profile_id`, `runtime_profile`.
3. Subject: v1, repository `HEAD` equals `candidate.commit` and `git status --porcelain` is
   empty; v2, the artifact file hashes to `subject.artifact.expected_sha256`.
4. Profile: `installed`, `available` and `qualified` on this host.
5. Authority: you may execute this product and checker. They run as your user; this is not a
   sandbox.
6. Output: a new path outside the candidate and any earlier bundle. No other run may own it.

## Effects and permissions

| Operation | Reads | Writes | External effect | Permission |
| --- | --- | --- | --- | --- |
| preflight, `report`, `gate` | plan, subject, bundle | nothing | none | no |
| `run` (v1) | plan, candidate, checker, fixtures | new bundle, plus whatever the checks write | runs the checker processes as you | yes |
| `run --format 2`, `installed-package/1` | plan, wheel, lock | new bundle, `.qasensei-journal-<id>.json` beside it, temporary venv | installs the wheel offline and runs it | yes |
| `run --format 2`, `container-service/1` | plan, image archive | bundle, journal | local Docker containers, network, volume | explicit opt-in |
| `reconcile` | journal | journal | stops owned processes, removes owned resources | explicit authorization |

## Workflow

1. Complete the checks above. Record the plan digest, output path and run key.
2. Run once:

   ```text
   qa-sensei run --plan PLAN --plan-sha256 DIGEST --out NEW_BUNDLE
   qa-sensei run --format 2 --plan PLAN --plan-sha256 DIGEST --out NEW_BUNDLE --captures-dir NEW_CAPTURES
   ```

   Pass `--captures-dir` whenever the plan or its profile declares captures.
3. Read the outcome. Exit 0 means the run finished, not that it passed: the verdict may be
   `failed` or `incomplete`. Exit 3 means refused before any check, with `not_run` evidence in
   the new bundle. Exit 2 means blocked: bad input, existing path or interrupted run.
4. Read the evidence:

   ```sh
   python3 -c 'import json, sys
   receipt = json.load(open(sys.argv[1] + "/receipt.json"))
   for check in receipt["checks"]:
       print(check["id"], check["status"], check["reason"], json.dumps(check["observed"]))
   print("verdict", receipt["verdict"], "cleanup", receipt.get("cleanup_status", "n/a"), receipt["counts"])' BUNDLE
   ```

   ```text
   qa-sensei report --bundle BUNDLE
   qa-sensei gate --bundle BUNDLE
   qa-sensei report --format 2 --bundle BUNDLE --captures-dir CAPTURES
   qa-sensei export --format 2 --bundle BUNDLE --out EXPORT_DIR --captures-dir CAPTURES --build-receipt RECEIPT --policy TRUST_POLICY
   qa-sensei verify-export --format 2 --export EXPORT_DIR/export.json --export-sha256 EXPORT_SHA256 --bundle BUNDLE --captures-dir CAPTURES --build-receipt RECEIPT --policy TRUST_POLICY
   qa-sensei gate --format 2 --bundle BUNDLE --captures-dir CAPTURES --build-receipt RECEIPT --policy TRUST_POLICY
   ```

   Carry `--captures-dir` through every applicable `run`, `report`, `export`, `verify-export`
   and `gate` command whenever the plan or receipt declares captures. Before claiming a pass,
   check capture declarations in both `plan.json` and `receipt.json`: if any declared capture
   has `optional: false`, an omitted, missing, empty, altered, symlinked or unexpected capture
   is a hold even if raw `qa-sensei gate --format 2` exits 0 with
   `optional_captures_status` `absent`. Undeclared or optional-only capture rules remain
   unchanged.

   `gate` exits 0 pass, 1 fail, 2 incomplete or held. A v2 gate also requires build lineage;
   without a receipt and trust policy it holds with `unverified_lineage`. Do not add
   `--allow-unverified-lineage` unless the reviewer's policy explicitly allows it.
5. Report the bundle path, plan digest, verdict, check counts, observed values, cleanup state
   with each `recovery_ref`, holds and skipped cases, separately from the process exit. Say when
   the profile was a test double or a simulation.

## Stop conditions

- Do not run with a missing or different digest, a stale subject, a missing or unqualified
  profile, unclear ownership or unauthorized effects.
- Never substitute `fixture-double/1` for a required profile.
- A `container-service/1` plan with `runtime_profile.engine` `local_socket` is a loopback
  simulation that the receipt does not mark. It is not container evidence.
- `browser-journey/1` cannot execute through the CLI: every check is `blocked` with
  `missing_lifecycle_controller`. Report the hold.
- Required captures (`optional: false` in the plan or receipt) omitted, missing, empty, altered,
  symlinked or joined by unexpected files are a hold even if raw `qa-sensei gate --format 2`
  exits 0 with `optional_captures_status` `absent`.
- If process inspection (`ps` or `/proc/<pid>/environ`) is unavailable or denied, do not infer
  clean shutdown from an empty process scan; report a hold.
- A request to inspect an existing bundle runs zero new checks.
- Do not rerun to turn a failure or hold into a pass. A new execution needs a new decision.

## Failures and recovery

Keep the bundle, journal, captures, plan, digest and run key. Never repair, delete or add files
to a bundle. [references/recovery.md](references/recovery.md) covers each case: refused runs,
existing output, interrupted runs, unfinished bundles and `reconcile`.

## Examples

[references/examples.md](references/examples.md) runs offline: a durable and a memory-only notes
build (`installed-package/1`), required-capture verification, a missing observation, a failure
with process-visibility check and validated recovery, an interrupted run, wrong digest, stale
subject, existing bundle, and v1 cart checks.

## Install, update, remove

[references/install.md](references/install.md).
