# `installed-package/1` Profile

`installed-package/1` installs a local, hash-verified Python wheel into a fresh disposable virtual environment outside the candidate checkout and bundle directory, verifies installed distribution provenance and launcher/import origin, runs declared non-shell CLI checks in isolated subprocesses, and cleans up owned processes and temporary roots with durable journaling.

The binder orders checks after their declared dependencies and input producers.
When multiple checks are ready, the lexicographically lowest ID runs first.
Each obligation starts a separate run with its own temporary state. A read
cannot rely on an earlier write performed by a different obligation. Select
both in the same obligation and declare the writer as a prerequisite. Every
named input needs a source check and a matching output from that check.

The `checks` list preserves execution order. The `check_ids` inventory stays
sorted and must include each selected check exactly once. Multiple references
to a producer require a single execution of that check. Rebind and rerun a
plan that reads before its prerequisite or has a stale inventory. Dispatch
and offline verification refuse those plans without rewriting pinned evidence.

## Prerequisites

- Supported platforms: `darwin`, `linux`
- Python stdlib `venv`, `ensurepip`, and `pip` available under `sys.executable`
- **Offline only:** no package index access or downloads are performed. If `venv` or `pip` is unavailable inside the disposable environment, checks report `blocked` with reason `missing_installer`.

## Fixture Wheel Builder

Build reproducible local fixture wheels and `--require-hashes` lock files using pure stdlib:

```bash
python3 fixtures/notes-cli-v2/builder.py --variant good --out-dir /tmp/notes-wheels --write-lock
```

Available variants:

| Variant | Behavior |
| --- | --- |
| `good` | Durable JSON store under `NOTES_DATA_DIR`; supports `--version`, `add --text ... --json`, `show <id> --json`. |
| `wrong_output` | Exits 0 on `show`, returns corrupted text (`WRONG:...`). |
| `broken_entry` | Console entry point targets nonexistent attribute (`notes_cli:missing_main`). |
| `missing_dep` | Imports undeclared `nonexistent_ambient_dep_xyz` at import time. |
| `timeout` | Sleeps past the op deadline during `notes add`. |
| `lingering_child` | Spawns a detached background child (ignoring `SIGTERM`) during `notes add`. |
| `volatile_memory` | `add` returns ID/text in memory; separate-process `show` exits 0 with `{"found": false, "id": null, "text": null}`. |

## Runtime Profile Configuration

All inputs in `plan.runtime_profile` are strictly allowlisted (`additionalProperties: false`):

- Required: `wheel_path`, `lock_path`, `dist_name`, `version`, `module_name`, `entry_point`
- Optional: `expected_wheel_sha256`, `expected_wheel_size`, `extra_wheels`, `install_timeout_seconds` (max 60), `boot_timeout_seconds` (max 10), `op_timeout_seconds` (max 15), `teardown_timeout_seconds` (max 15), `wall_timeout_seconds` (max 120), `private_root_parent`, `journal_path`, `allow_shell` (const `false`)

Preflight (`pre_dispatch_refusal`) rejects:

- editable (`-e`, `--editable`), VCS (`git+`, `hg+`, `svn+`, `bzr+`), and URL installs
- source archives (`.tar.gz`, `.tgz`, `.tar.bz2`, `.tar.xz`, `.zip`, `.egg`), directories, and non-`.whl` paths
- missing lock files, missing `--hash=sha256:...` entries, disallowed pip options in lock files, and undeclared extra packages
- `expected_wheel_sha256`, `expected_wheel_size`, or lock hash mismatches
- shell execution flags or shell command strings
- `private_root_parent` or `journal_path` inside the candidate checkout or bundle directory

## Isolation & Digest Boundaries

- **Immutable staging:** verified wheel(s) and lock file are copied (`0400`) into a `0700` private root (`qasensei-pkg-*`) outside the checkout and bundle. `observed_artifact` hashes the **staged wheel bytes actually consumed** with `digest_scope = "wheel_archive"`.
- **Separate auxiliary hashes:** interpreter, installer (`pip`), launcher script, `.dist-info/METADATA`, and installed module `.py` file SHA-256 digests are recorded under `observed_artifact.image_details` and are never compared to the wheel archive digest.
- **Sanitized environment:** starts empty; allowlists only `<venv>/bin:/usr/bin:/bin`, private `HOME`/`TMPDIR`/`TEMP`/`TMP`/`NOTES_DATA_DIR`, `PYTHONUTF8=1`, `PYTHONDONTWRITEBYTECODE=1`, `PYTHONNOUSERSITE=1`, offline `PIP_*` settings, and a non-secret per-run ownership marker (`QASENSEI_RUN_OWNER`). Caller `PYTHONPATH`, `PYTHONUSERBASE`, `PIP_*`, proxy, loader, and secret variables are stripped.
- **Isolated execution:** post-install checks verify exactly one matching distribution/version, no editable `.pth` or `direct_url.json`, no escaping symlinks, launcher inside venv prefix, and module `__file__` inside venv `site-packages`. Commands execute under `<venv>/bin/python -I <launcher> ...` from an empty private working directory.
- **Log bounds & redaction:** stdout and stderr are bounded to `CAP` (1 MiB combined) and redacted via `sanitize_bytes` before writing to bundle `evidence/`.

## Cleanup & Reconciliation Runbook

Before launching any subprocess, the profile writes a durable ownership journal (`journal.json`, mode `0600`) outside the bundle and checkout containing:

- `run_id` and `run_owner_token`
- `private_root` and `venv_dir`
- `owned_processes` (`pid`, `pgid`, `start_time`, `role`, `state`)

If a detached child process survives teardown (or prefix removal fails):

1. `cleanup_status` is reported as `"unresolved"` with a structured obligation:
   `{"kind": "owned_process", "count": N, "status": "unresolved", "recovery_ref": "journal:<path>"}`.
2. Verified check failures remain `verdict = "failed"` even when `cleanup_status = "unresolved"`.
3. The private root is preserved until reconciliation completes so the owning process is not corrupted mid-flight.
4. Reconcile using only the recorded ownership journal:

```python
from qasensei_v2.profiles.installed_package import reconcile_installed_package

result = reconcile_installed_package("/path/to/.qasensei-journal-<run_id>.json")
```

Reconciliation verifies each process's `pid`, `pgid`, `lstart`, and ownership marker (`QASENSEI_RUN_OWNER` or `__PYVENV_LAUNCHER__`) before sending `SIGTERM` (and escalating to `SIGKILL` only if needed). It never kills by process name and refuses to remove directories whose basename does not start with `qasensei-pkg-`.
