# Profiles

`qa-sensei capabilities --profiles --json` lists `installed`, `available`, `qualified` and
`missing_prerequisites` per profile on this host. An unmet or unqualified requirement is a hold:
report it and the skipped checks.

## Local checks

- v1 `python-json-check/1`: trusted Python scripts run by the interpreter that runs `qa-sensei`,
  in a clean committed candidate. `run --format 2` cannot execute this profile and refuses it
  (`profile_unavailable`), even though capabilities list it.
- `fixture-double/1`: a deterministic test double on any platform. It simulates observations from
  the frozen setup and subject label without running any product, so it proves nothing about one.

## installed-package/1

The offline default for packaged Python products on `darwin` and `linux`. It needs `venv` and
`pip` in the interpreter running `qa-sensei`, a local wheel and a lock file with
`--hash=sha256:`. It never uses a package index.

`runtime_profile` requires `wheel_path` and `lock_path` (absolute), `dist_name`, `version`,
`module_name` and `entry_point`; optional timeouts are capped at install 60 s, boot 10 s,
operation 15 s and wall 120 s. The wheel is staged and verified in a fresh private venv that is
removed afterwards, and the product runs as your user.

## container-service/1 (opt-in)

Starts real containers. Require explicit permission and all of:

- `linux/amd64` with `qualified: true`, and a local Docker Engine over a Unix socket (a remote
  `DOCKER_HOST` is refused);
- a digest-pinned image: `runtime_profile.archive_path` and `subject.artifact.expected_sha256`
  naming that archive; no tags or pulls (`--pull=never`);
- `runtime_profile.engine` absent. `local_socket` replaces Docker with a loopback simulation and
  the receipt does not record the substitution.

Containers use an internal network, a loopback-only publish, a non-root user and dropped
capabilities. That is hardening for a test subject, not a sandbox guarantee. Elsewhere, report the
profile as unqualified and skip it.

## browser-journey/1 (opt-in)

Needs Playwright and Chromium, installed deliberately by their owner (never installed by a run),
qualification only on `linux/amd64`, and a service lifecycle supplied by an embedding harness with
a loopback-only origin. The `qa-sensei run` command supplies no lifecycle, so every check is
`blocked` with `missing_lifecycle_controller` and the verdict is `incomplete`.
