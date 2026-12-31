# Roadmap

Unstarted work is not a completion claim or an execution authorization.

- [x] Candidate-bound Python checks, deterministic control suite and retained evidence.
- [x] MIT source packaging and local repository progress scaffolding.
- [x] Publish the initial MIT source under `malsabbagh/qa-sensei`.
- [x] Q1: Include standalone v1 schemas in source and wheel. Check positive and negative structural conformance.
- [x] Q2 (local): [Replay both QA verdicts from Manager M1](docs/manager-q2.md) with only the installed pair. Repeat on the final four-tool lock.
- [x] Q3 (local): Qualify the invoice product baseline and candidate, interrupted execution and repeated reporting from the installed CLI. The joint pilot needs TaskAlong's actual candidate.
- [x] Q4 (`linux/amd64`): `container-service/1` (`#20`) and `browser-journey/1` (`#23`) passed the `pipefail`-enforced opt-in real Linux `amd64` Docker Engine (`29.4.2`, API `1.54`) and Playwright Chromium (`1.66.1`, `chromium_sandbox=True`) suites ([run `50641489422`](https://github.com/malsabbagh/qa-sensei/actions/runs/50641489422) on `0673450`). Non-`linux/amd64` platforms remain `qualified: false`.
- [ ] Q5: Extend distribution qualification as needed. [Current platform evidence](PROGRESS.md), [v2 acceptance guide](docs/v2-acceptance-guide.md), and [local retention boundaries](docs/native-evidence.md) cover the tested interpreters and fixtures.
- [x] Q6: Standalone plan, run and verify [agent skills](docs/skills.md) with installed-wheel command tests. Observing agent selection is a separate step.
- [x] Q7 (Epic `#53`): Staged model-assisted QA planning (`#54`–`#58`, `#60`), local per-call planner sanitization (`#63` planner layer; parallel draft PR #66 retained separately), optional AST-only formal lane (`#59`), advisory Failure Analyst (`#61`), and delivery-integrity controls (`#62`). See [PROGRESS.md](PROGRESS.md) and [docs/staged-qa-planning.md](docs/staged-qa-planning.md).

## Optional knowledge and runtime evidence (#122)

- [x] #123–125 locally exercise scoped snapshot admission, independent frozen
  runtime checks and optional planner/export privacy.
- [x] #126 locally exercises synthetic API and CLI route binding, native
  dispatch recovery and usage reconciliation.
- [x] #127 exercises standalone installation, scoped snapshot exchange with an
  explicitly selected local producer, private checkpoint replay after cache
  eviction, and holds on missing acknowledgements.
- [ ] Qualify one identical candidate and runtime peer vector across the
  four products. Repeat with independently pinned build receipts, stale
  peers, partial graphs, recovery and standalone rollback.
- [ ] Qualify real backoff timing, hosted routes and billing separately from
  synthetic layer and virtual delay observations.

Each milestone needs a linked issue with concrete success/failure fixtures before
implementation. Do not turn protocol completion, a passed fixture or synthetic
evidence into an assertion that a hosted product or provider is qualified.
