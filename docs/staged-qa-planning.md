# Staged Live QA Planning and Installed-Wheel Qualification (#53, #58)

QA-Sensei's opt-in `qasensei_v2.planner` package layers bounded, stateless,
locally sanitized model stages over the existing native oracle and evidence
pipeline (`oracle-preview`, `oracle-freeze`, `bind`, `run`, `report`,
`export`, `verify-export`, `gate`). Existing v1 and v2 offline commands continue
to work without credentials, network access, or ManagerSensei.

## Stage pipeline

1. `qa-sensei planner-validate-config` (`sensei.qa.planner-config/1.0`):
   global `default_route` + explicit per-stage `stage_overrides`, no raw
   secrets in config, zero silent fallback.
2. `qa-sensei plan-acceptance` (`sensei.qa.acceptance-plan/1.0`):
   isolated from candidate code/diffs/test results; covers every authoritative
   requirement ID; gates dependent stages on `clarification_required`.
3. `qa-sensei plan-verification` (`sensei.qa.verification-plan/1.0`):
   selects qualified profiles, discriminating negative controls, fail-closed
   inconclusive dispositions, and optional passive QA P-Stack guidance only
   (`pstack.tdd` refused).
4. `qa-sensei plan-integration` (`sensei.qa.integration-plan/1.0`):
   boundary-crossing scenarios and restart controls; single-component stories
   short-circuit to `not_applicable` with zero model calls.
5. `qa-sensei plan-formal` (`sensei.qa.formal-plan/1.0`, optional):
   opt-in model-assisted `FormalPlan/v1` draft generation from selected
   formalizable criteria, explicit bounds, and assumptions. Model self-approval
   is refused (`formal_self_review_refused`); independent `freeze_formal_plan`
   must review the claim before running `qasensei-bounded-arith-checker/1.0`.
6. `qa-sensei compile-oracle` (`sensei.qa.compile-manifest/1.0`):
   deterministically compiles `VerificationPlan/v1`, every applicable
   `IntegrationPlan/v1` scenario/step/assertion/failure-restart obligation
   (via closed allowlisted actions into required `INT-<scenario_id>` native
   checks and stage-separated `pre_merge`/`landed` obligations), and optional
   frozen `FormalPlan/v1` obligations into native `sensei.qa.inventory/1.0` and
   `sensei.qa.oracle-draft/1.0` without auto-approval. Arbitrary shell
   commands and unrepresentable scenarios are refused; mutating a boundary
   assertion or formal claim/assumption changes `design_sha256` and invalidates
   prior freeze/approval. `gate --format 2 --formal-result` enforces 6-status
   formal precedence (required `counterexample` → exit 1; required
   `unknown_timeout`/`unsupported`/`no_counterexample_within_bounds`/`not_requested`
   → exit 2; `proved_under_assumptions` never upgrades failed/incomplete
   behavioral QA).
7. `qa-sensei planner-replay`:
   offline zero-call verification of any frozen `stage-output/1.0` artifact.

## Real installed-wheel live qualification receipt (`#58`, `#76`, `#77`, `#78`)

Executed on December 25, 2026 in a fresh isolated virtual environment outside
the checkout with `manager-sensei` verified absent (`standalone_manager_absent: true`).

- **Wheel SHA-256:** `3f0ea8ef4f1a381f960917590a93f48a7e4ca30eb17ba08c967a1eddf720c52c`
- **Story:** `ledger-cli-v2` (installable pure-stdlib cross-process durable CLI fixture under `fixtures/ledger-cli-v2/`)
- **Profile executed:** real `installed-package/1` (`bind -> run -> report -> export -> verify-export -> gate`; no direct Python shortcuts and no `fixture-double/1`)
- **Command:** `tests/qualify_live_pipeline.py --config live-config.json --fixtures-root fixtures --out live-receipt.json`
- **Acceptance Analyst (global default route):**
  - Provider/model: `local-ollama` / requested `gemma4:latest`, observed `gemma4:latest` (`mode: "live"`)
  - Calls / repair attempts: `1` / `0`
  - Usage: `544` input / `1691` output / `2235` total tokens (`cost_usd: null`, local inference)
  - Sanitization: `builtin-local/1` v`1.0.0` (`clean`, 0 replacements)
  - `input_digest`: `fc40dffaa1d54cb2e8fb70ccabc3f70c335ab687219585af71b69b334c9ba8b6`
  - `output_digest`: `dfa552a0d296785bc09e8e7579b3d140421de452f1f6db79cb6bc719597ef43`
  - `artifact_digest`: `d929bb71ed030749d5cb799ad9ade3eb5c7defefee784e3024c8648b9d2cd289`
  - Offline replay dispatched calls: `0`
- **Verification Designer (global default route):**
  - Provider/model: `local-ollama` / requested `gemma4:latest`, observed `gemma4:latest` (`mode: "live"`)
  - Calls / repair attempts: `1` / `0`
  - Usage: `1039` input / `1981` output / `3020` total tokens (`cost_usd: null`, local inference)
  - `boundary_obligations`: `["persist_across_subprocess_restart"]`
  - Sanitization: `builtin-local/1` v`1.0.0` (`clean`, 0 replacements)
  - `input_digest`: `595837e89ab12694b33c0e5c86d45ab1f9d095742cebbea2e057ae60c5ffee25`
  - `output_digest`: `41b867721fafcb6c07821df4f31949c1667064bae6dace33968857c1c6420c0b`
  - `artifact_digest`: `11023deb3100d89d7a0ad9f1a613922ed82a9a83c70ef7fae46468c3f1199c05`
  - Offline replay dispatched calls: `0`
- **Integration Designer (explicit per-stage override route):**
  - Provider/model: `local-ollama` / requested `qwen2.5-coder:14b`, observed `qwen2.5-coder:14b` (`mode: "live"`)
  - Applicability: `applicable` (`scenario_count: 1`, compiled check `INT-Persistence-Add`)
  - Calls / repair attempts: `2` / `1` (bounded stateless repair succeeded)
  - Usage: `1411` input / `1403` output / `2814` total tokens (`cost_usd: null`, local inference)
  - Sanitization: `builtin-local/1` v`1.0.0` (`clean`, 0 replacements)
  - `input_digest`: `b89dc7be75f2b363f7edf3f1b77f53f8e39528c85a4cc5f2f9ceb33eaf076f9f`
  - `output_digest`: `9cccb7b4fdbfd6f272fb296e9ca9076e15eb19365873bb4ec46e33e8e1472287`
  - `artifact_digest`: `b98a440f8c74523183afbb267ce86f506dad7cc3be4b21b7403b6faeb6157c82`
  - Offline replay dispatched calls: `0`
- **Optional Formal Designer (global default route) + independent pinned checker:**
  - Provider/model: `local-ollama` / requested `gemma4:latest`, observed `gemma4:latest` (`mode: "live"`)
  - Calls / repair attempts: `1` / `0`
  - Usage: `578` input / `1016` output / `1594` total tokens (`cost_usd: null`, local inference)
  - `input_digest`: `5354b66d852cab48207d0ac4153e9747a64c71056542173985bae03ba422c8a5`
  - `output_digest`: `c5760db57e18cac179de396f49c5e6127ad36e46f9fc7d5b3373e99e565b4e59`
  - `artifact_digest`: `bf8dd886e0c66c754fba3dc9710ebbc49146dbef4d2e0ac2d026f42e5bba9bbf`
  - Checker: `qasensei-bounded-arith-checker/1.0` v`1.0.0`, `plan_id: "FP-ledger-cli-conservation"`, `plan_digest`: `576ecd8edee01b71fb1334a34f7f92337df211606d310eb42db109aabd472076`, `status: "proved_under_assumptions"`, `states_checked: 405`, `correspondence_verified: false`, `implementation_proof_claimed: false`, `replaces_behavioral_qa: false`
  - Offline replay dispatched calls: `0`
- **Advisory Failure Analyst (global default route):**
  - Provider/model: `local-ollama` / requested `gemma4:latest`, observed `gemma4:latest` (`mode: "live"`)
  - Calls / repair attempts: `1` / `0`
  - Usage: `692` input / `1303` output / `1995` total tokens (`cost_usd: null`, local inference)
  - `input_digest`: `f21761aa2009d8f9ec51b0deebf8377823bcd51f9b5ecc0be41a5c50cc348c85`
  - `output_digest`: `1c55fe538a6a695dc4446d414dcce5cd9a54b4fd6239664d021f680b43ee8fdd`
  - `artifact_digest`: `7ed10bf0e78a0d76736b4cce026289a3d977f6a2cbd1bffe1e01972a34a81a6c`
  - `advisory_only: true`, `verdict_mutated: false`, `failure_analyst_export_unchanged: true`
  - Offline replay dispatched calls: `0`
- **Risk selection (`#60`):**
  - `selected_mandatory_check_ids`: `["CHK-C1-Persistence-Add", "CHK-C2-Persistence-Append", "CHK-C3-Conservation-Transfer"]`
  - `ignored_mandatory_waive_attempts`: `["CHK-C1-Persistence-Add"]`
- **Compiled & frozen native oracle (frozen before candidate exposure):**
  - `valid_for_freeze`: `true`
  - `compiled_integration_check_ids`: `["INT-Persistence-Add"]`
  - `design_sha256`: `9881cae2d067d94f04169ed226ee2a2e711f93c793bc90b4d2c8ea8711c4ae78`
  - `oracle_sha256`: `2c48c7d08bf19872b589c4ee2b9d0761adef0cec07038fdcac33f7dfe993f5d3`
  - `integration_assertion_mutation_invalidates_design`: `true`
- **Real `installed-package/1` behavioral runs & negative controls:**
  - Faulty zero-exit wheel (`cfd4e81b80e2988552582789165b07dd89d1a7c0a51256be7a13eb9c8462ef99`): `verdict: "failed"`, `gate_exit: 1`
  - Good wheel (`e428d83109fa8d23f8b98c0d69dfe4ba6d81fa819f7e8d0c9df475ac6a393`): `verdict: "passed"`, `gate_exit: 0`, `good_export_sha256`: `703a16f9d6e314dcc2ef8962ebdb20c3946df6072f4c8649da7eaa04de8fdfa5`
  - Relocated negative controls: `relocated_wrong_sha_refused: true`, `tampered_evidence_refused: true`, `changed_subject_refused: true`, `skipped_mandatory_held: true`
  - Landed obligation: `false` on this live model run (the model emitted a `pre_merge` scenario); `landed` obligation compilation and execution are additionally exercised deterministically in `tests/test_target_arch_e2e.py`.

## Limitations

- `cost_usd` is `null` (unknown) for local Ollama inference; remote cloud TLS
  calls (`cloud-ollama`) on macOS python.org Python require caller-configured
  `SSL_CERT_FILE` / CA bundle.
- `container-service/1` and `browser-journey/1` remain qualified on
  `linux/amd64` only (see `docs/container-service-profile.md` and
  `docs/browser-journey-profile.md`).
- Authorized Daybreak evaluation remains open under `#63` (no Daybreak
  binary/service is present on the qualification host).
