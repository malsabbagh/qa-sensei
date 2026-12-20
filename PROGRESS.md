# Progress

This is an alpha source component.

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

Real Linux amd64 Docker Engine (`container-service/1`) and Playwright Chromium
(`browser-journey/1`) qualification remain opt-in (`workflow_dispatch` with
`QA_SENSEI_REAL_DOCKER=1` / `QA_SENSEI_REAL_BROWSER=1`); both profiles report
`qualified: false` until those real-runtime runs execute. Peer repository work
in `manager-sensei` (`#80`/`#81`) and `code-sensei` (`#100`) is outside this
repository. The local control suite validates this runner, not every downstream
product's acceptance criteria or a live automated four-CLI workflow.

## Epic #18 v2 acceptance verification (December 20, 2026)

- Added additive `qasensei_v2` modules and 20 closed Draft 2020-12 schemas under `qasensei_contracts/v2/` without altering `qasensei_contracts/v1/`, v1 CLI behavior, or `dependencies = []`.
- `#21` (`oracle.py`, `fixtures/notes-v2/`): deterministic `oracle-preview`, `oracle-freeze`, `bind` with pinned `design_sha256` and `oracle_sha256`.
- `#19` (`evidence.py`, `provenance.py`, `cli.py`): Stage 1 evidence, capture, lineage, gate, and Stage 2 `reconcile --format 2`, `_derive_verdict` unresolved cleanup handling, `fixtures/notes-v2/manager_vectors.json`, and `tests/test_epic18_matrix.py`.
- `#22` (`installed-package/1`): isolated wheel installation, decoy `PATH`/`PYTHONPATH` resistance, and durable journal recovery.
- `#20` (`container-service/1`): local-only `DockerEngine` (hardened, internal network verified, explicit `QA_OUTBOUND_BLOCKED` marker, direct `probe_datastore_note`), `LocalSocketEngine` real loopback HTTP, and `FakeContainerEngine`.
- `#23` (`browser-journey/1`): lazy Playwright import, `OriginGuard`, allowlisted actions, `HttpJourneyDriver`, and `FakeBrowserDriver`.
- See [docs/v2-acceptance-guide.md](docs/v2-acceptance-guide.md) for worked CLI transcripts, schema/fixture digests, and simulated vs real qualification boundaries.

## Recording future progress

Use a milestone issue for each bounded roadmap item. Record its acceptance
criteria, owner, exact candidate commit, checks, outcome and remaining blockers.
Close it only when the stated acceptance evidence exists; keep this file current.
