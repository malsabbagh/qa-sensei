# `container-service/1` Profile

The `container-service/1` profile verifies local container loading, startup,
service integration, datastore reconnect (`C-store`), app-only replacement
(`C-restart`), and reverse-order teardown for QA-Sensei v2.

## Qualification Policy

- **First qualification target:** `linux/amd64` local Docker Engine.
- **Host reporting:** `build_profile_descriptor()` checks the `docker` CLI,
  host platform, and effective Docker context without contacting the daemon.
- **Local daemon binding:** `DockerEngine` verifies a Unix-socket endpoint
  and passes it explicitly to every daemon command. Changing the selected
  context or its endpoint stops the run. New journals retain a hash of the
  binding so reconciliation requires the same context and endpoint. A
  changed binding records `docker_context_changed` in the journal and leaves
  cleanup unresolved.
- **Digest-pinned images only:** Tag-only references (`name:tag`, `latest`) are
  rejected. Image archives are SHA-256 verified before `docker load -i`, and
  independent `docker inspect` records archive, index, manifest, config, and
  runtime image IDs in `observed_artifact`.

## Containment Limits

Every container launched by `DockerEngine` uses:

| Setting | Value |
| --- | --- |
| Pull policy | `--pull=never` |
| Network | Private `--internal` Docker network (no outbound traffic) |
| Host exposure | App only, `127.0.0.1::<app_port>` ephemeral loopback publish |
| Datastore exposure | None (internal network only) |
| User | `65534:65534` (non-root) |
| Capabilities | `--cap-drop ALL` |
| Privilege escalation | `--security-opt no-new-privileges` |
| Root filesystem | `--read-only` with bounded `--tmpfs /tmp:rw,noexec,nosuid,size=64m` |
| CPU / Memory / PIDs | `--cpus 1`, `--memory 512m`, `--pids-limit 128` |
| Ownership labels | `sensei.qa.run_id`, `sensei.qa.owner_nonce`, `sensei.qa.role` |

Host HTTP probes use direct loopback requests. They return the initial
response status and bounded body for every redirect, including same-origin
redirects.

### Default Monotonic Budgets (300 s total)

- Load / preflight: `60 s`
- Start: `30 s`
- Readiness: `30 s`
- Assertions: `60 s`
- Replacement: `60 s`
- Teardown: `30 s`
- Total run deadline: `300 s`

## Lifecycle Journal & Recovery Runbook

`ContainerLifecycleController` writes a durable `journal.json` (exclusive create,
outside both candidate and evidence bundle) before every create, start, replace,
and teardown transition.

- **Ambiguous create reply:** If creating a network, volume, or container times
  out without a clear reply, the controller performs read-only label discovery
  for exact `sensei.qa.run_id` + `sensei.qa.owner_nonce` matches and never
  blindly recreates.
- **Replacement invariant (`C-restart`):** The previous `ServiceHandle` is
  invalidated before stopping/removing **only** the app container. The datastore
  container, datastore start identity, and persistent volume must remain
  identical while `app_instance_id` changes and `generation` increments by 1.
- **Reverse-order teardown:** Resources are removed in order:
  `app -> datastore -> volume -> network`. Global prune commands (`docker system
  prune`, `volume prune`, `network prune`, `container prune`) are never run.
- **Unresolved cleanup:** If removal fails or owned leftovers remain, teardown
  reports `cleanup_status: "unresolved"` with `unresolved_obligations` carrying
  `journal:<path>#<kind>:<id>` recovery references.
- **New-process reconciliation:** Call `controller.reconcile(journal_path)` to
  discover and remove **only** resources proven owned by the exact `run_id` and
  `owner_nonce` recorded in the journal. Unrelated sentinel containers, volumes,
  and networks are never touched. A linked reconciliation entry is appended to
  `journal.json`. For a legacy journal, select the run's original Docker
  context before reconciliation. The CLI verifies and pins the selected local
  context for that recovery.

## Local Fixtures & Real-HTTP Verification Without Docker

`fixtures/notes-service-v2/` provides pure-stdlib `datastore.py`, `app.py`,
`Dockerfile.app`, and `Dockerfile.datastore` supporting modes `O`, `A`, `B`,
and `faulty-memory`.

`LocalSocketEngine` runs the real `app.py` and `datastore.py` HTTP servers on
ephemeral `127.0.0.1:0` ports backed by a temporary volume directory so `C-store`
and `replace_service` can be exercised end-to-end without Docker.

Real Docker Engine qualification tests in `tests/test_container_service.py` are
opt-in via:

```sh
QA_SENSEI_REAL_DOCKER=1 python3 -m unittest discover -s tests -p 'test_container_service.py' -v
```
