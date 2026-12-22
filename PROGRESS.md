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

## Recording future progress

Use a milestone issue for each bounded roadmap item. Record its acceptance
criteria, owner, exact candidate commit, checks, outcome and remaining blockers.
Close it only when the stated acceptance evidence exists; keep this file current.
