# QA-Sensei Checkpoint Workspace Binding (#65)

Opt-in durable workspace and checkpoint binding for QA-Sensei under
[ManagerSensei #123](https://github.com/malsabbagh/manager-sensei/issues/123) and
[QA #65](https://github.com/malsabbagh/qa-sensei/issues/65).

## Pinned Shared Contract (Manager #124)

| Field | Value |
| --- | --- |
| Contract version | `1.0.0` |
| Layout version | `1` |
| Contract repo | `malsabbagh/manager-sensei` |
| Pinned commit | `1ce904f3471917408730f88abbf3dc196a73770b` |
| Golden fixture `MANIFEST.json` SHA-256 | `5af54ac7cc1795439a9379892eb1add813ba78fc6784bcf37a017dd4b5ebb3dd` |
| Runtime dependencies | None (pure Python stdlib >= 3.11) |

The [merged Manager manifest](https://github.com/malsabbagh/manager-sensei/blob/1ce904f3471917408730f88abbf3dc196a73770b/fixtures/workspace-v1/MANIFEST.json)
includes a checkpoint with the wrong run namespace. The standalone test
uses that exact fixture, checks the collision refusal and restores the one
changed field to reproduce the valid Manager checkpoint. This checks the
shared data format. Cross-product restart remains tracked in
[Manager #126](https://github.com/malsabbagh/manager-sensei/issues/126).

No peer CLI (`manager-sensei`, `code-sensei`, `review-sensei`) is required.
When no workspace root is configured, all existing v1 and v2 standalone CLI
commands retain their exact prior behavior.

## Root Resolution and Precedence

1. Explicit `--sensei-dir PATH` (conflicting repeated flags fail closed with `conflicting_workspace_root`).
2. Environment variable `SENSEI_DIR`.
3. Project config field `workspace.root` via `--workspace-config PATH` (relative paths anchor strictly to the config file's parent directory, never shell `cwd`).
4. Unset: standalone default (`configured: false`, `source: "unset"`).

Empty/whitespace/NUL/non-string roots fail closed (`invalid_workspace_root`).
Symlink or non-directory roots fail closed (`unsafe_workspace_path`).

## Layout and Three-Tier Authority

```text
<sensei-root>/
  workspace.v1.json
  qa-sensei/v1/runs/<run-namespace>/
    manifest.json
    design/  stories/  tickets/
    checkpoints/
      qa-index.sqlite                # Private QA stage/attempt index (WAL)
      .qa-writer.lock                # Single-writer flock fence
      000000-qa-oracle-freeze.checkpoint.json
      native/                        # Native v1/v2 bundles and exports
    artifacts/sha256/<digest>        # Immutable content-addressed blobs
    events/events.jsonl              # Native-sequenced causal event export
    status/
      derived-status.json            # Disposable read-only derived view
      timeline.md                    # Disposable Markdown timeline
```

`<run-namespace> = <sanitized-native-run-id[:48]>--<sha256(repository_id + "\0" + native_run_id)[:12]>`.

- **Tier 1 (Authoritative native store):** Frozen oracle, native v1/v2 evidence bundles, and private `checkpoints/qa-index.sqlite` (single-writer fenced with `fcntl.flock` + recorded inode/device identity).
- **Tier 2 (Immutable redacted exports):** `workspace.v1.json`, `manifest.json`, `checkpoints/*.checkpoint.json`, `artifacts/sha256/<digest>`, `events/events.jsonl`.
- **Tier 3 (Disposable derived views):** `status/derived-status.json` and `status/timeline.md` (`authoritative: false`, `disposable: true`, `dispatch_authority: false`).

## Stage Capability Matrix and Unsupported Lanes

| Stage ID | Inspect | Reconcile | Resume | Replay | Hold | Read-only copy resumable |
| --- | --- | --- | --- | --- | --- | --- |
| `qa:oracle-freeze` | supported | supported | unsupported | supported | supported | `false` |
| `qa:plan-bind` | supported | supported | unsupported | supported | supported | `false` |
| `qa:run` | supported | supported | conditional | supported | supported | `false` |
| `qa:finalize` | supported | supported | supported | supported | supported | `false` |
| `qa:export` | supported | supported | supported | supported | supported | `false` |
| `qa:verify-export` | supported | supported | unsupported | supported | supported | `false` |
| `qa:gate` | supported | supported | supported | supported | supported | `false` |
| `qa:reconcile-cleanup` | supported | conditional | unsupported | unsupported | supported | `false` |

Explicitly unsupported lanes:
- `mid_process_check_resume`, `mid_container_check_resume`, `mid_browser_journey_resume`
- `read_only_copy_writer_resume` (a read-only restore or backup is never writer-resume proof)
- `actions_cache_as_authority`, `shared_network_sqlite_writer`
- `hosted_ephemeral_without_private_durable_backend` (unavailable backend holds explicitly)
- `planner_mid_model_call_resume`, `cross_tool_peer_dispatch`

## CLI Commands

```sh
qa-sensei workspace-capabilities
qa-sensei workspace-resolve [--sensei-dir PATH] [--workspace-config cfg.json]
qa-sensei workspace-init --sensei-dir /private/ws --repository-id repo --run-id run-1 \
  --oracle oracle.json --oracle-sha256 <sha256> --plan plan.json --plan-sha256 <sha256>
qa-sensei workspace-run --sensei-dir /private/ws --run-namespace <ns> [--policy policy.json] [--build-receipt br.json]
qa-sensei workspace-reconcile --sensei-dir /private/ws --run-namespace <ns> [--journal journal.json]
qa-sensei workspace-new-attempt --sensei-dir /private/ws --run-namespace <ns> --authorization-ref AUTH-1
qa-sensei workspace-inspect --sensei-dir /private/ws --run-namespace <ns> [--rebuild-status]
qa-sensei workspace-adopt --sensei-dir /private/ws --bundle path/to/bundle --repository-id repo --run-id run-1
qa-sensei workspace-rollback --sensei-dir /private/ws --run-namespace <ns>
qa-sensei workspace-backup --sensei-dir /private/ws --run-namespace <ns> --out /private/backup
qa-sensei workspace-verify-export --export export.json --export-sha256 <sha256> --bundle bundle/ --plan-sha256 <sha256>
```

## Recovery Semantics

- **Completed verified observations are reused:** Replaying `workspace-run` on an acknowledged attempt verifies the retained bundle and export and returns exact receipts with `checks_dispatched: 0`.
- **Interrupted before finalize / export / lost ack:** `workspace-reconcile` detects the valid `COMPLETE` bundle or existing verified export and completes locally with `checks_dispatched: 0`.
  The writer records the original gate decision (or an explicit `--no-gate`) and
  the expected export and report digests before publishing either file. Recovery
  verifies those pins and the native bundle. A missing decision, mismatched
  transfer or incomplete publication holds the attempt, including ambiguous
  interrupted exports from older writers. Replay cannot change the original
  decision by changing lineage options or omitting formal results. A staged
  receipt without transfer pins or published files is ready for its first export.
  A legacy gate can be read back repeatedly from its single confirmed decision
  event. Multiple gate events for one attempt and revision are ambiguous and hold.
- **Interrupted during check (`IN_PROGRESS`, no `COMPLETE`):** Transitions to `unknown` / `hold` (never silently reruns). This includes observations recorded by a real runner before the bundle is finalized. When a native cleanup journal is supplied, delegates cleanup to `installed-package/1` or `container-service/1` reconcilers.
- **Missing or corrupt native state:** Holds explicitly even if the SQLite index records a prior pass.
- **Changed oracle, plan, subject, candidate, or artifact pin:** Refused unless explicitly rebound via `workspace-new-attempt --authorization-ref <id>`, which assigns a new `attempt_id` and `native_operation_id` while retaining the previous attempt as `superseded`.
- **Quiescent backup / cold verification:** `workspace-backup` checkpoints WAL and uses `sqlite3.Connection.backup()` into `DELETE` journal mode (zero `-wal`/`-shm`/`-journal` sidecars), marking the replica `read_only_replica` / `inspect_only` / `offline_archive`. Read-only verification on an independent second host via `workspace-verify-export` executes zero checks.
