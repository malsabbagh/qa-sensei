# Recovery

Keep the original evidence in every case. A repeated request reads it; it does not execute again.

| Situation | What exists | Safe next action |
| --- | --- | --- |
| Exit 0, verdict `failed` or `incomplete` | complete bundle | report it. Product changes go to its owner; a later run needs a new plan or renewed approval |
| Exit 3, `precheck_blocked` or `pre_dispatch_refused` | complete bundle with `not_run` checks | fix the identity or prerequisite with its owner; run again only with approval, into a new path |
| `bundle already exists` / `output_exists` | the earlier bundle | `report` it |
| `plan_sha256 mismatch` / `plan_sha256_mismatch` | nothing new | get the reviewed plan and digest again |
| Interrupted or killed run | `IN_PROGRESS`, `plan.json`, `evidence/`; no `COMPLETE` | see below |
| `cleanup_status: "unresolved"` | complete bundle plus journal | `reconcile`, with authorization |

## Interrupted runs

`report` and `gate` exit 2 (`unfinished bundle` or `unfinished_bundle`), and `run` refuses the
same path. Checks may already have acted, so a new execution can repeat effects and is a separate
decision.

- v1 keeps no ownership journal. An interrupt stops the run; a hard kill can leave the checker
  process running in its own session. Identify it by the candidate path and ask its owner before
  stopping anything.
- `installed-package/1` writes `.qasensei-journal-<id>.json` beside the bundle (or at
  `runtime_profile.journal_path`). It stays `active` after a hard kill, with the temporary
  environment in place. `reconcile` removes exactly what that journal owns. An interrupted run may
  end with a traceback instead of a JSON result.

## Reconcile

Use only the profile and journal named by the evidence: the `recovery_ref` in an unresolved
obligation (`journal:<path>`, possibly followed by `#<kind>:<id>`; pass only `<path>`), or the
journal written beside the interrupted bundle.

```text
qa-sensei reconcile --format 2 --profile installed-package/1 --journal JOURNAL
qa-sensei reconcile --format 2 --profile container-service/1 --journal JOURNAL
```

- `installed-package/1`: success is `result.status` `reconciled`, `result.remaining_pids` empty
  and `result.prefix_removed` true. In `0.1.0a2` the command still exits 2 with
  `cleanup_status: "unresolved"` in that case (a defect in this version); read `result`.
- `container-service/1`: exit 0 with `cleanup_status: "clean"`; it needs the local Docker CLI and
  removes only resources carrying that run's ownership labels.
- `journal_unreadable` or `invalid_journal`: stop and keep the file.

Never kill processes by name, remove directories by guess or run a global prune. Reconciliation
does not change the bundle: it keeps its recorded verdict and unresolved obligation, and its gate
still holds.
