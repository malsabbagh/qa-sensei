# Progress

This is an alpha source component.

## Opt-in outbound planner privacy (#125)

The in-process [privacy binding](docs/staged-qa-planning.md#opt-in-outbound-privacy-for-embedded-qa)
composes QA's native checks with a local projector and verifier. It screens the
assembled HTTP request, provider responses, planner artifacts and v2 export
handoffs. Synthetic offline controls exercise the production HTTP adapters and
export paths. Native CLI model routes hold under the opt-in binding pending
verification of their context and wire bytes.

## Scoped evidence and offline QA qualification (#123–127)

- **#123** adds read-only [snapshot admission](docs/architecture-assurance.md#preview-an-offline-knowledge-snapshot)
  and compares the grant, repository vector and tracked source before using any fact.
  QA keeps a refused or incomplete snapshot out of planning.
- **#124** uses admitted impact to rank optional checks and independently
  executes the frozen mandatory checks against installed fixture wheels. The
  service-only candidate made nine calls against a limit of three, while the
  feasible candidate made three. The probe checked final-error propagation and
  first-call success separately. Layer callbacks distinguish client-owned
  retry from an equal-count gateway retry. An optional controlled entropy
  check distinguishes varied from fixed virtual delays.
- **#125** adds the opt-in outbound privacy binding described above.
- **#126** [binds selected routes](docs/staged-qa-planning.md#optional-route-compatibility-and-accounting)
  to a single native dispatch intent. Synthetic API and CLI tests exercise
  no-send and uncertain-send outcomes, receipt reconciliation and decimal
  cost estimates. Live charges and provider behavior await qualification.
- **#127** [retains private retry evidence](docs/architecture-assurance.md#durable-local-retry-replay).
  Installed QA reproduced terminal observations without rerunning tests.
  The separate producer/QA install verified fresh and cached scoped
  snapshots, recovery after cache removal, and read-only workspace v1
  inspection. A copied run, damaged evidence or unsettled intent holds.

This is local synthetic implementation and qualification. Joint QA, Code,
Review and Manager evidence for one identical runtime candidate, production
backoff timing, hosted routes and billing remain open.

## Planner budgets and completion

[Planner budget controls](docs/staged-qa-planning.md#planner-budgets-and-completion)
resolve independently of model selection. Offline fixtures cover whole-record
batching, call and time limits, stop reasons, failure evidence, replayable
receipts and the native design limits. No live provider qualification is
claimed for these changes.

## Explicit model configuration

[Planner routing](docs/staged-qa-planning.md#configure-model-routing) now
accepts stage-, QA-, and globally scoped environment values, a shared
`.sensei.yml` and the existing native JSON/overlay. This checkout selects the
documented DeepSeek/Ollama Cloud candidate without activating optional stages;
the prior local qualification remains an explicit opt-in profile. Missing applicable
routes refuse model dispatch. Same-operation live resume binds the exact
admitted route. The base/offline wheel stays dependency-free; installed YAML
support is available via the `routing-yaml` extra. Optional reasoning follows
the same precedence and is checked against exact adapter/model capabilities;
missing intent sends no reasoning option. Standalone receipts bind requested
effort and capability evidence, and older artifacts still replay offline.
Routing fixtures retain their canonical bytes across checkout line endings.
Cross-platform hosted CI and live
first-party provider qualification are separate from the local fixture controls.

## Installed boundary observations (#57, #76, #77)

The compiler keeps the scenario's native actions in the frozen design. The
installed ledger controls distinguish an incorrect read of the newest record
from an incorrect read of its predecessor, including when both commands exit zero.
They run against both pre-merge and landed obligations. These are real CLI
processes using synthetic ledger wheels and test-only planning inputs.
[Reproduction and limits](docs/staged-qa-planning.md#native-integration-observations)
include the separate host qualification requirements.

## Accounting checker qualification (#59, #78)

The [offline accounting pilot](docs/staged-qa-planning.md#independent-accounting-control)
crosses an independently encoded Z3 conservation check with installed good and
faulty applications. It retains the native counterexample and the separate
runtime witness. Fixture-only approvals remain distinct from independent
review of a live project translation.

## Installed DeepSeek restart-planning control (#115)

The versioned Integration prompt projects which boundaries need their own
post-restart read. Installed-package restart journeys are checked against the
same executable action binding used by the native compiler before a stage can
complete. The ledger fixture retains the invalid borrowed/early-read and
unrepresentable combined JSON-probe controls.

An isolated installed candidate produced both required restart journeys in one
manual `cloud-ollama/deepseek-v4.1-flash:1214` call using deterministic synthetic
Acceptance and Verification inputs. The unchanged Integration artifact compiled
and froze under a fixture-only approval; good and zero-exit faulty ledger wheels
returned native gates 0 and 1 in both phases. The planner artifact replay and
export readbacks ran without inference. This is not a fresh fully live upstream
planning graph, production approval, or proof for another route.

## Integration phase coverage (#57, #76)

The stage validator and native compiler now check the required boundaries in
each declared phase. Regression tests remove the restart or the entire scenario
from just one phase and substitute one assertion while leaving its sibling
intact. These controls exercise plan admission. Runtime and cross-product
qualification require separate evidence.

## Checkpoint recovery (#65)

Workspace export recovery now retains the original gate outcome and checks the
published files against the digests recorded before publication. Local tests
interrupt two real installed-package checks after they return observations and
before the bundle is complete. Recovery holds that attempt without dispatching
either check again. A separate-host handoff and hosted writer recovery require
their own qualification.

## Architecture assurance (#85–89)

The [local architecture pilot](docs/architecture-assurance.md) verifies the installed
QA schema commands at a clean Git revision and a disposable faulty revision.
The same frozen candidate-schema oracle discriminated an exit-zero fault while
the observation-schema check passed both times. Missing peer and manual obligations
remained explicit. This is local fixture evidence. Joint installed producer
qualification, hosted CI and release status are tracked separately.

## Required formal evidence (#59, #78)

The frozen gate now holds a required proof that lacks the exact subject or
oracle identity. The public CLI tests omit each identity and both, then
supply the exact pair. Changing the claim, assumptions or variable bounds
separately invalidates the plan, design approval and frozen oracle. Historical
optional evidence remains readable. See [required formal evidence](docs/staged-qa-planning.md#required-formal-evidence).

## Standalone QA readback

The [installed handoff test](tests/test_handoff.py) delivers the original
`COMPLETE` file last, after the producer checkout is gone. Until it arrives,
`report`, `gate` and `verify-export` refuse the unfinished bundle. After it
arrives, the original export replays byte for byte and the verdict remains
`incomplete`. Both gate calls exit 2. The test compares the retained files
after each read. QA CI checks that ManagerSensei is absent.

## Mixed invoice outcomes

The [installed replay test](docs/native-evidence.md#mixed-invoice-outcomes)
checks a failed invoice total and a passing cart calculation in one export.
The proposed mapping preserves both outcomes when the overall verdict is
`failed`. The archived single-check vectors and native schemas are unchanged.

## Keyed candidate replay

The [keyed fixture reader](docs/keyed-replay.md) compares the whole QA
candidate with the original Code freeze, independent Review receipt and
accepted Code run. A local two-tool replay recovered both native exports
after the producer went offline. Ordinary journals keep their existing
reader. The live product trial remains open.

## December 16, 2026: installed Manager replay

[Q2 qualification](docs/manager-q2.md) reproduced both the failing baseline
and passing candidate from the same journal after the producer disappeared.
An installed QA and Manager pair recovered both original exports byte for byte,
with no new dispatches. The separate import controls accepted 66 indexed files
and blocked all 17 malformed transfers. This is a deterministic fixture, not
a live provider run or a qualification of the final four-tool environment.

## Portable QA qualification

The `0.1.0a2` source and wheel include 16 independently usable Draft 2020-12
schemas. The installed CLI consumes the earlier native `sensei.qa/1.0` export
and the shared candidate fields defined in the [candidate schema](qasensei_contracts/v1/candidate.schema.json).
The [handoff tests](tests/test_handoff.py) exercise those identity fields.
`verify-export` checks a copied bundle
against the expected candidate, plan digest and export digest and returns the original bytes in a fresh
process after the producer checkout is gone.

The [invoice fixture](fixtures/manager-m1/v1/README.md) was collected from the
installed upstream `83d1d978` wheel. The independent criterion expected 725
cents, observed 325 at baseline `8d4630c5` and 725 at candidate `ef283b65`.
Each run appended one invoice. The installed qualification also interrupts a
new run after its first append, refuses redispatch into the unfinished bundle,
interrupts delivery of a completed report and retrieves the same verdict twice.

| Environment | Evidence |
| --- | --- |
| macOS 26.5.1 arm64, CPython 3.11.15 | At `3822319`, 27 bootstrap controls and 12 contract, handoff and invoice tests from the sdist passed against the installed wheel |
| macOS 26.5.1 arm64, CPython 3.14.6 | Same installed suites, source/wheel build and archive inspection |
| Hosted Ubuntu, Python 3.11 and 3.14 | Both installed test suites passed at `3822319`. [Pull request run](https://github.com/malsabbagh/qa-sensei/actions/runs/46275369076) |

The package declares Python 3.11 or newer. Qualification above covers the listed
OS and interpreter combinations. The current scope covers trusted POSIX Python checks.
The joint live candidate pilot still requires the other components' receipts. The [native handoff contract](docs/native-evidence.md) lists the
complete invocation, exit codes, supported execution profile and retention limits.

## Implemented

- Candidate-bound plans freezing trusted Python check scripts and fixture bytes.
- Reviewed plan digest checks, bounded execution and structured observations.
- Complete, failed and incomplete acceptance states, separate from protocol success.
- Content-addressed retained logs, receipts and integrity-checked report/gate commands.
- Shared candidate manifest and explicit Manager-compatible evidence exports.
- Portable source, deterministic controls, MIT packaging and initial CI configuration.
- Canonical `qa-sensei` entry point, retaining `sensei-qa` as a compatibility alias.

## Validation

For the initial November 9 alpha, local macOS / Python 3.14.6 passed 26 deterministic controls, including canonical CLI help.
The local source distribution and wheel build passed. A fresh installed wheel
passed CLI smoke checks. The tracked source, fresh Git history and both archive
formats passed credential-pattern, private-path/link and entropy screening; wheel
RECORD digests and MIT notices were verified. These checks are not an exhaustive
guarantee for arbitrary future evidence.
Hosted Linux CI on Python 3.11 and 3.14 passed controls, source/wheel builds and
installed-wheel checks for the initial publication ([verified run](https://github.com/malsabbagh/qa-sensei/actions/runs/42575216488)).
The workflow reruns on every push. No package-registry release is claimed.

## Not implemented or not qualified

`container-service/1` (`#20`) and `browser-journey/1` (`#23`) are qualified on
`linux/amd64` via the `pipefail`-enforced opt-in `workflow_dispatch` CI run
([`50641489422`](https://github.com/malsabbagh/qa-sensei/actions/runs/50641489422)
on `0673450`). Non-`linux/amd64` platforms remain `qualified: false` (and emit
`unqualified_platform:<os>/<arch>`). Peer repository work in `code-sensei`
(`#100`/`#101`), `review-sensei` (`#681`/`#682`), and `manager-sensei` (`#81`
Stage 2) is outside this repository. The local control suite validates this
runner, not every downstream product's acceptance criteria or a live automated
four-CLI workflow.

## Epic #18 v2 acceptance verification (December 20, 2026)

- Added additive `qasensei_v2` modules and 20 closed Draft 2020-12 schemas under `qasensei_contracts/v2/` without altering `qasensei_contracts/v1/`, v1 CLI behavior, or `dependencies = []`.
- `#21` (`oracle.py`, `fixtures/notes-v2/`): deterministic `oracle-preview`, `oracle-freeze`, `bind` with pinned `design_sha256` and `oracle_sha256`.
- `#19` (`evidence.py`, `provenance.py`, `cli.py`): Stage 1 evidence, capture, lineage, gate, and Stage 2 `reconcile --format 2`, `_derive_verdict` unresolved cleanup handling, `fixtures/notes-v2/manager_vectors.json`, and `tests/test_epic18_matrix.py`.
- `#22` (`installed-package/1`): isolated wheel installation, decoy `PATH`/`PYTHONPATH` resistance, and durable journal recovery.
- `#20` (`container-service/1`): local-only `DockerEngine` (hardened, internal network verified, explicit `QA_OUTBOUND_BLOCKED` marker, direct `probe_datastore_note`), `LocalSocketEngine` real loopback HTTP, and `FakeContainerEngine`.
- `#23` (`browser-journey/1`): lazy Playwright import, `OriginGuard`, allowlisted actions, `HttpJourneyDriver`, and `FakeBrowserDriver`.
- Verified real Linux `amd64` qualification ([run `50641489422`](https://github.com/malsabbagh/qa-sensei/actions/runs/50641489422) on `0673450`, `set -euo pipefail`, installed wheel, zero skips, zero failures):
  - `real-docker-opt-in` ([job `156262463852`](https://github.com/malsabbagh/qa-sensei/actions/runs/50641489422/job/156262463852)): Docker Engine `29.4.2`, API `1.54`, kernel `7.0.0-1024-azure`, `linux/amd64`, wheel SHA-256 `78ef272029719e87143bfb6931196429d802e25233375cb6b5486a23a8e33980`, `app_sha256=d749b35421de66d1124c4a7e391d8ad9411f4cbe81b0b55c128fa162f7b012b3`, `ds_sha256=93a110a7b682c7e0bd603d07c313e4e531d263fe598ce56c19a82e3f94f6ea31`, `runtime_image_id=sha256:78e5f1e052ead5cce7d20bed64f69121181a212fb5675fc267dd90370189e3ea`, `Ran 2 tests in 39.503s — OK`.
  - `real-browser-opt-in` ([job `156262463294`](https://github.com/malsabbagh/qa-sensei/actions/runs/50641489422/job/156262463294)): Playwright `1.66.1`, Chrome for Testing `161.0.8219.4` (`chromium-1260`), `chromium_sandbox=True` (`kernel.apparmor_restrict_unprivileged_userns = 0`), wheel SHA-256 `217d192ed8af80e920d3c9c984ece324878cc19604f1d156001ce7ef5754e81d`, `Ran 1 test in 9.518s — OK`.
  - `test (3.11)` ([job `156262463708`](https://github.com/malsabbagh/qa-sensei/actions/runs/50641489422/job/156262463708)) and `test (3.14)` ([job `156262463719`](https://github.com/malsabbagh/qa-sensei/actions/runs/50641489422/job/156262463719)): `success`.
- See [docs/v2-acceptance-guide.md](docs/v2-acceptance-guide.md) for worked CLI transcripts, schema/fixture digests, and simulated vs real qualification boundaries.

## Agent skills (December 21, 2026)

Added independent [plan](.agents/skills/qa-sensei-plan/SKILL.md), [run](.agents/skills/qa-sensei-run/SKILL.md)
and [verify](.agents/skills/qa-sensei-verify/SKILL.md) folders ([#39](https://github.com/malsabbagh/qa-sensei/issues/39),
[#40](https://github.com/malsabbagh/qa-sensei/issues/40), [#41](https://github.com/malsabbagh/qa-sensei/issues/41))
and [docs/skills.md](docs/skills.md). `tests/test_skills.py` runs each folder's documented commands in an
isolated project against the installed wheel; CI runs it from the source distribution. Local runs used
macOS arm64 with CPython 3.11.15, 3.13.12 and 3.14.6. Agent selection of the skills and the opt-in
container and browser profiles are not exercised.

## Epic #53 staged QA planning, formal lane, failure analyst, and delivery integrity (December 25, 2026)

Implemented over the existing native `oracle-preview` / `oracle-freeze` / `bind` / `run` / `report` / `export` / `verify-export` / `gate` pipeline with zero new runtime dependencies (`dependencies = []`), `manager-sensei` absent, and `qasensei_contracts/v1/` untouched. Starting base commit on `main`: `b1da1219532824b12f76607dbc387ddb1ce1d857`.

| Issue | PR | Merge commit | Scope |
| --- | --- | --- | --- |
| `#54` | [PR #64](https://github.com/malsabbagh/qa-sensei/pull/64) | `a302e49` | Versioned planner contracts, selective projections, default route + stage overrides (`no silent fallback`), offline zero-call replay |
| `#63` (planner layer) | [PR #67](https://github.com/malsabbagh/qa-sensei/pull/67) | `eec2f65` | Mandatory local per-call sanitization & task-local pseudonym vault; explicit opt-in seam for parallel draft PR #66 (`origin/privacy-local-sanitization`, left untouched) |
| `#55` | [PR #68](https://github.com/malsabbagh/qa-sensei/pull/68) | `f4bc571` | Acceptance Analyst stage (`AcceptancePlan/v1`, `plan-acceptance`) isolated from candidate code/diffs |
| `#56` | [PR #69](https://github.com/malsabbagh/qa-sensei/pull/69) | `3ba1fea` | Verification Designer stage (`VerificationPlan/v1`, `plan-verification`, passive QA P-Stack only; refuses `pstack.tdd`) |
| `#60` | [PR #71](https://github.com/malsabbagh/qa-sensei/pull/71) | `ad827b4` | Deterministic risk-based optional check selection (`plan-prioritize`; never waives mandatory criteria) |
| `#57` | [PR #70](https://github.com/malsabbagh/qa-sensei/pull/70) | `cbca4b4` | Integration Designer stage (`IntegrationPlan/v1`, `plan-integration`; `not_applicable` short-circuit) |
| `#58` | [PR #72](https://github.com/malsabbagh/qa-sensei/pull/72) | `e5f549b` | Deterministic oracle compiler (`compile-oracle`, `sensei.qa.compile-manifest/1.0`), `fixtures/ledger-v2/`, real live installed-wheel qualification |
| `#59` | [PR #73](https://github.com/malsabbagh/qa-sensei/pull/73) | `c97ce6a` | Optional AST-only formal-verification lane (`FormalPlan/v1`, `formal-check`, `qasensei-bounded-arith-checker/1.0`; holds bounded-only required claims; never claims implementation proof) |
| `#61` | [PR #74](https://github.com/malsabbagh/qa-sensei/pull/74) | `71c5aa8` | Read-only advisory Failure Analyst (`FailureExplanation/v1`, `explain-failure`; failed-only citable refs, bounded excerpts, hold degradation) |
| `#62` | [PR #75](https://github.com/malsabbagh/qa-sensei/pull/75) | `428f2a2` | Delivery-integrity controls (`fixtures/delivery-integrity/`, `tests/test_delivery_integrity.py`, `docs/delivery-integrity.md`) and optional stateful evaluation (`tests/eval_hypothesis_stateful.py`) |
| `#63` (retained text) | [PR #66](https://github.com/malsabbagh/qa-sensei/pull/66) | `012993d` | Local retained-text projection for QA v2 evidence (`qasensei_v2.local_sanitizer`); live authorized Daybreak and hosted provider qualification remain open |
| `#76`, `#77`, `#78` | [PR #84](https://github.com/malsabbagh/qa-sensei/pull/84) | `2ed28da` | Target architecture gaps: executable `IntegrationPlan/v1` oracle compilation (`#76`), opt-in `FormalPlan/v1` stage & oracle/gate binding (`#78`), Daybreak outbound evaluator seam, `project_fields` wildcard merge fix, `ledger-cli-v2` real 5-stage live installed-wheel qualification (`#77`) |
| `#58`–`#63` live follow-up | [PR #90](https://github.com/malsabbagh/qa-sensei/pull/90) | `60b5f0c` | Opt-in `require_landed_scenario` (`pre_merge` + `landed`), live `good` + `faulty_zero_exit` `landed` executions, live `#60` optional risk selection, `#59` formal gate negative controls, `#62` `oracle_sha256` pin check, `#63` live synthetic-secret wire-capture probe |
| Round-2 P0-1, P0-2, P1-1 | [PR #91](https://github.com/malsabbagh/qa-sensei/pull/91) | `663d417` | Refuse missing `IntegrationPlan` when `boundary_obligations` exist (`missing_integration_plan`), flow `#60` `risk_selection` into compiler decisions, strictly reconcile frozen required `FormalPlan/v1` obligations in `gate_v2` & public CLI (`compile-oracle --formal-plan`, `formal-freeze`, `formal-check --subject-digest/--oracle-sha256`, `gate --oracle`), fix `explain-failure` sanitizer bug, qualify installed CLI with selective P-Stack pins, distinct per-criterion checks, verified lineage (`bad`/`good`/`landed`), and ManagerSensei `#120` `delivery_ledger` consumption |
| Epic `#79` (`#80`–`#83`) | [PR #92](https://github.com/malsabbagh/qa-sensei/pull/92) | [af676ae](https://github.com/malsabbagh/qa-sensei/commit/af676aebe5084ce75e12a699ed875236e47c05dc) | The installed `workflow-explain` command displays the default recipe and optional specialist without dispatching a model. The [planning guide](docs/staged-qa-planning.md) records the earlier installed ledger pilot, workflow provenance and selective replay. That fixture covers the recorded wheel. A live four-tool delivery remains separate. |

- **Area A before/after reproduction (`#76`):** on audited `origin/main` `012993d`, two valid `IntegrationPlan/v1` envelopes differing solely in `boundary_assertions` produced identical `draft_sha256` (`594d33826cfe3939ca541a4c541cb5c86382c8d98949dddca2971e137b6647f2`) and `design_sha256` (`509b089401ab78bb6da6e76c81e5d974b4f96568f651ac579a6a1c258747677e`) with only `['CHK-C1']`. After compiling applicable scenarios into required `INT-<scenario_id>` native checks and stage-separated `pre_merge`/`landed` obligations, assertion mutations invalidate `draft_sha256`/`design_sha256` and reject prior approvals (`approval_digest_mismatch`).
- **Real 5-stage installed-wheel live qualification (`#58`, `#76`, `#77`, `#78`):** executed in a fresh venv outside the checkout (`manager-sensei` absent, wheel SHA-256 `01a61509711f75873e6cb3bb40e54dda2a5dab461cb885a0ac940e74d16427df`) over `ledger-cli-v2` and real `installed-package/1`:
  - All 5 planning/analysis stages (`acceptance`, `verification`, `integration` with `require_landed_scenario=True` on `qwen2.5-coder:14b` emitting `2` scenarios, `formal` → `proved_under_assumptions` `states_checked: 405`, `failure_analysis` advisory-only) completed live with `0` repair attempts and `0` replay calls (`cost_usd: null`).
  - Live `#63` synthetic-secret Acceptance probe (`gemma4:latest`): `status: "completed"`, `replacements_count: 3`, `fields_replaced_count: 1`, `raw_secrets_absent_on_wire: true`, `raw_secrets_absent_in_receipt: true`, `repeated_token_consistent: true`, replay `0` calls.
  - Real `installed-package/1` `pre_merge` and `landed` runs: faulty zero-exit failed (exit `1`) on both; good passed (exit `0`) on both (`landed_verify_export_ok: true`); `#60` optional check `OPT-high-risk` selected, `OPT-low-risk` deferred, mandatory waive refused; `#59` formal negative controls all `true`; relocated/tampered/changed-subject/skipped controls all `true`; `oracle_sha256` pin mismatch verified in `tests/test_target_arch_e2e.py` (fixed key name in `tests/qualify_live_pipeline.py`).
  - See [docs/staged-qa-planning.md](docs/staged-qa-planning.md) for full digests.
- **Optional Hypothesis stateful evaluation (`#62`):** `hypothesis_installed: false`, ran `stdlib_seeded_fallback` (`seed: 20261225`, `sequences: 50`, `max_steps: 8`, `violations: []`). Does not replace fixed behavioral controls.
- **Local installed-wheel + unpacked-sdist verification (CPython 3.14, macOS arm64, `manager-sensei` absent, `jsonschema>=4.18,<5`):** `tools/test_verify_merge_approvals.py` 10 OK; `test_qasensei.py` 27 OK; `tests/test_*.py` 175 total (`skipped=3` opt-in real Docker/Browser checks; `test_formal_lane.py` isolated-mode import fixed after run and re-verified separately).
- **Known limits:** `cost_usd` is `null` (unknown) for local Ollama inference; `container-service/1` and `browser-journey/1` remain qualified on `linux/amd64` only (skipped on macOS arm64, not claimed passed); `#63` remains open for live authorized Daybreak binary/service execution and external hosted provider boundary qualification.

## Delivery integrity (#62)

The [standalone title pilot](docs/delivery-integrity.md) uses the same frozen
expectations for an original build, faulty candidates, a clean candidate and a
separate local landing. It records an observed side effect, a real untracked
file outside runtime coverage, a skipped check, unavailable evidence and
independent offline replay. Joint acceptance remains with the other products.

## Recording future progress

Use a milestone issue for each bounded roadmap item. Record its acceptance
criteria, owner, exact candidate commit, checks, outcome and remaining blockers.
Close it only when the stated acceptance evidence exists; keep this file current.
