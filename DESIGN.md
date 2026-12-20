# QA pilot seam

This component owns acceptance execution and evidence, independently from product
implementation and ReviewSensei assessment. The selected placement is a standalone
stdlib Python CLI in this QA workspace. An alternative was importing TaskAlong
internals for process execution. That would couple QA to the implementation
controller and its private state; the small local process runner keeps the QA
oracle independently executable. No provider supervisor is added.

`plan` binds a reviewed CheckSpec, clean Git candidate, fixture content and local
executable. `run` requires the exact reviewed plan file SHA-256 and a new evidence
directory. `report` inspects existing evidence without executing checks. `gate`
translates verified QA acceptance into a CI exit code. Protocol completion and QA
acceptance are separate outcomes. Required missing, skipped, flaky or not-run
evidence cannot produce a passing verdict.

Check IDs serve as criterion IDs in this bootstrap. Each check emits a structured
observation with an effect trace. Expected observations are frozen before product
implementation. A process exit of zero alone cannot prove behavior. Tests may
invoke production serialization, but independent assertions must compare expected
state, byte counts and effects; invoking one helper twice is insufficient.

Source and check identities are rechecked before dispatch and source is checked
again after execution. Dirty and untracked source is refused in the initial
version. This conservative boundary avoids attributing a verdict to a different
candidate. Ignored build artifacts are outside source identity; dependency and
tool fingerprints must describe them separately when relevant.

The trusted operator reviews the plan and supplies its digest. This is not a
sandbox: trusted checks run as that operator. The runner omits ambient secrets
and routing environment variables and redacts common credential-bearing log
patterns. Redaction is best effort; checks must not intentionally print secrets.
Hashes establish byte identity within the retained bundle, not authenticity
against a same-user actor able to rewrite the bundle and all hashes.

An output directory is created exclusively before execution. An interrupted or
incomplete bundle is reported blocked and is never resumed or redispatched by
this CLI. Manager retains its operation record and decides the next action after
reconciliation. A completed bundle can be fetched repeatedly without rerunning
checks. Provider attempts, ReviewSensei accounting, publication and live ledger
recovery are outside this component.

The read-only `verify-export` command checks the retained native export against
the frozen handoff and the complete bundle after transport. It preserves the
producer's paths and returns the input file bytes. See the
[native evidence contract](docs/native-evidence.md) for pins and integrity
checks that can run without the producing repository.

Independent CLI controls cover pass, behavioral failure despite exit zero,
missing or duplicate-key observations, skip/flaky/not-run, bounded capture and
timeout, stale or modified source, reviewed-plan mismatch, tampered logs and
receipts, unfinished bundles and duplicate dispatch refusal. These are bootstrap
runner controls, not G34 product qualification.

The repository has no established ADR policy. This document records a reversible
bootstrap placement and proposed local interface; it does not mark a cross-project
ADR accepted. Future shared schemas and adapter extraction should follow the
integration owner's policy after real composition exposes a need.

## v2 Acceptance Verification Architecture (Epic #18)

The additive `qasensei_v2` package and 20 closed Draft 2020-12 schemas under
`qasensei_contracts/v2/` extend QA-Sensei with oracle-driven, real-artifact
acceptance verification while keeping `qasensei_contracts/v1/`, v1
`capabilities --json` (`sensei.qa.capabilities/1.0`), all v1 exit codes, and
`pyproject.toml` `dependencies = []` unchanged.

### Execution profiles

| Profile | Module | First qualification target | Status |
| --- | --- | --- | --- |
| `fixture-double/1` | `qasensei_v2/profiles/fixture_runner.py` | any | Installed, deterministic test double |
| `installed-package/1` | `qasensei_v2/profiles/installed_package.py` | `linux/amd64` & `darwin/arm64` (Python >= 3.11) | Installed, CI-verified from wheel |
| `container-service/1` | `qasensei_v2/profiles/container_service.py` | `linux/amd64` local Docker Engine | Installed; `qualified: false` pending opt-in real Docker run |
| `browser-journey/1` | `qasensei_v2/profiles/browser_journey.py` | `linux/amd64` Playwright Chromium | Installed; `qualified: false` pending opt-in real Playwright run |

### Threat boundaries & rollback

- **No arbitrary code/eval:** Oracles, plans, and browser action specs reject shell, eval, JS, scheme, and host-path keys before dispatch.
- **Origin & daemon containment:** `browser-journey/1` enforces loopback-only `OriginGuard` with redirects disabled. `container-service/1` enforces local daemon sockets only, `--pull=never`, internal private networks verified via `docker network inspect`, non-root hardened containers, no datastore host port exposure, and explicit `QA_OUTBOUND_BLOCKED` marker verification.
- **Digest-pinned provenance:** `container-service/1` requires `artifact.expected_sha256`. `provenance.py` never copies `build_receipt.output_sha256` into `observed_artifact_sha256`; a `pre_merge` receipt reused for `post_merge` yields `lineage_status: "mismatch"` even with identical bytes.
- **Bounded cleanup & explicit holds:** Unresolved cleanup produces `cleanup_status: "unresolved"`. Passing checks with unresolved cleanup yield `verdict: "incomplete"`; required failures with unresolved cleanup preserve `verdict: "failed"` alongside `cleanup_status: "unresolved"` (gate exit `2`). `qa-sensei reconcile --format 2 --profile <id> --journal <path>` cleans only exact-owned resources.
- **Rollback / disable:** Remove `--format 2` invocations or revert the v2 PRs; v1 CLI execution and `sensei.qa/1.0` exports remain fully isolated.

### Explicit limits & peer-repo boundaries

- Base wheel remains pure stdlib Python >= 3.11; Playwright and Docker are optional runtime prerequisites.
- Simulated/local-socket (`LocalSocketEngine`, `HttpJourneyDriver`, `FakeContainerEngine`, `FakeBrowserDriver`) tests are strictly separated from real-runtime qualification (`QA_SENSEI_REAL_DOCKER=1`, `QA_SENSEI_REAL_BROWSER=1`).
- Peer repository changes in `manager-sensei` (`#80`/`#81`) and `code-sensei` (`#100`) are owned outside this repo; `fixtures/notes-v2/manager_vectors.json` encodes the `#80` regression expectations.
