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

- **Wheel SHA-256:** `01a61509711f75873e6cb3bb40e54dda2a5dab461cb885a0ac940e74d16427df`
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
- **Integration Designer (explicit per-stage override route, `require_landed_scenario=True`):**
  - Provider/model: `local-ollama` / requested `qwen2.5-coder:14b`, observed `qwen2.5-coder:14b` (`mode: "live"`)
  - Applicability: `applicable` (`scenario_count: 2`, compiled checks `["INT-scenario1", "INT-scenario2"]`, `pre_merge` + `landed`)
  - Calls / repair attempts: `1` / `0`
  - Usage: `742` input / `921` output / `1663` total tokens (`cost_usd: null`, local inference)
  - Sanitization: `builtin-local/1` v`1.0.0` (`clean`, 0 replacements)
  - `input_digest`: `2ee77fac22c34cae75ac323371718af974c4f2b6b179bac14c2b663a62829f86`
  - `output_digest`: `695dcffc7d6c8b1ce3196340e7040f72f637596808d90ef1067cc924837dae13`
  - `artifact_digest`: `baf0b5f1a952b80195b38db9a6873dabe2b9dd0419dc52c5bb0f987cb35a98ec`
  - Offline replay dispatched calls: `0`
- **Optional Formal Designer (global default route) + independent pinned checker:**
  - Provider/model: `local-ollama` / requested `gemma4:latest`, observed `gemma4:latest` (`mode: "live"`)
  - Calls / repair attempts: `1` / `0`
  - Usage: `578` input / `1016` output / `1594` total tokens (`cost_usd: null`, local inference)
  - `input_digest`: `5354b66d852cab48207d0ac4153e9747a64c71056542173985bae03ba422c8a5`
  - `output_digest`: `c5760db57e18cac179de396f49c5e6127ad36e46f9fc7d5b3373e99e565b4e59`
  - `artifact_digest`: `bf8dd886e0c66c754fba3dc9710ebbc49146dbef4d2e0ac2d026f42e5bba9bbf`
  - Checker: `qasensei-bounded-arith-checker/1.0` v`1.0.0`, `plan_id: "FP-ledger-cli-conservation"`, `plan_digest`: `576ecd8edee01b71fb1334a34f7f92337df211606d310eb42db109aabd472076`, `status: "proved_under_assumptions"`, `states_checked: 405`, `correspondence_verified: false`, `implementation_proof_claimed: false`, `replaces_behavioral_qa: false`
  - Negative gate controls: `proved_does_not_upgrade_failed_qa: true`, `counterexample_fails_good_qa: true`, `bounded_only_required_holds_good_qa: true`
  - Offline replay dispatched calls: `0`
- **Advisory Failure Analyst (global default route):**
  - Provider/model: `local-ollama` / requested `gemma4:latest`, observed `gemma4:latest` (`mode: "live"`)
  - Calls / repair attempts: `1` / `0`
  - Usage: `689` input / `1370` output / `2059` total tokens (`cost_usd: null`, local inference)
  - `input_digest`: `c0f6a2d7683a919c3b857d0bb8fb979875821edfcb06307554f207b1e0cdb9e5`
  - `output_digest`: `0f78c69fa17aec4f140049811a3e227852ca6ef37e83d7c33828cf6f548448b4`
  - `artifact_digest`: `dcd63981182b9d0068dbc567dc816871499c4804e406b0470382065e2922cac9`
  - `advisory_only: true`, `verdict_mutated: false`, `failure_analyst_export_unchanged: true`
  - Offline replay dispatched calls: `0`
- **Live synthetic-secret sanitization & exact wire-capture probe (`#63`, global default route):**
  - Provider/model: `local-ollama` / requested `gemma4:latest`, observed `gemma4:latest` (`mode: "live"`)
  - Calls / repair attempts: `1` / `0`
  - Usage: `598` input / `1602` output / `2200` total tokens (`cost_usd: null`, local inference)
  - Sanitization: `builtin-local/1` v`1.0.0`, `policy_id: "qa-local-sanitize/1.0"`, `status: "applied"`, `replacements_count: 3`, `fields_replaced_count: 1`
  - Wire capture: `wire_contexts_captured: ["initial"]`, `raw_secrets_absent_on_wire: true`, `raw_secrets_absent_in_receipt: true`, `repeated_token_consistent: true`
  - `artifact_digest`: `5195df21ceb58471014c67c43e108fea38a894dd2804a1c495796b35c69521b4`, replay `0` calls
- **Risk selection (`#60`):**
  - `selected_mandatory_check_ids`: `["CHK-C1-Persistence-Add", "CHK-C2-Persistence-Append", "CHK-C3-Conservation-Transfer"]`
  - `ignored_mandatory_waive_attempts`: `["CHK-C1-Persistence-Add"]`
  - `selected_optional_check_ids`: `["OPT-high-risk"]`
  - `deprioritized_optional`: `OPT-low-risk` (`deferred_by_budget:unrelated formatting`, `risk_score: 15`, `estimated_cost_seconds: 30`)
- **Compiled & frozen native oracle (frozen before candidate exposure):**
  - `valid_for_freeze`: `true`
  - `compiled_integration_check_ids`: `["INT-scenario1", "INT-scenario2"]`
  - `design_sha256`: `baeadb0c127108d04fd722f4baec95777fd51f8cb9c03517ac8dadc0cabc489e`
  - `oracle_sha256`: `8176e8b74f989406178816aee193a5d5dad32fba44713d7f10ce3096f5996f05`
  - `integration_assertion_mutation_invalidates_design`: `true`
- **Real `installed-package/1` behavioral runs (`pre_merge` + `landed`) & negative controls:**
  - `pre_merge` faulty zero-exit wheel (`cfd4e81b80e2988552582789165b07dd89d1a7c0a51256be7a13eb9c8462ef99`): `verdict: "failed"`, `gate_exit: 1`
  - `pre_merge` good wheel (`e428d83109fa8d23f8b98c0d69dfe4ba6d81fa819f7e8d0c9df475ac6a393`): `verdict: "passed"`, `gate_exit: 0`, `good_export_sha256`: `a4c275caf1eb9807fff5edd19e5f987df4cec1ff078f7f36612fd3cfd155a063`
  - `landed` obligation (`landed_obligation_present: true`): good wheel `verdict: "passed"`, `gate_exit: 0`, `landed_verify_export_ok: true`; faulty zero-exit wheel `verdict: "failed"`, `gate_exit: 1`
  - Relocated negative controls: `relocated_wrong_sha_refused: true`, `tampered_evidence_refused: true`, `changed_subject_refused: true`, `skipped_mandatory_held: true`
  - Note on `stale_oracle_refused`: the live runner originally passed `"expected_oracle_sha256"` instead of `"oracle_sha256"` (`false` in that JSON); fixed to `"oracle_sha256"` with an assertion in `tests/qualify_live_pipeline.py` and verified (`pin_mismatch`) in `tests/test_target_arch_e2e.py`.

## Limitations

- `cost_usd` is `null` (unknown) for local Ollama inference; remote cloud TLS
  calls (`cloud-ollama`) on macOS python.org Python require caller-configured
  `SSL_CERT_FILE` / CA bundle.
- `container-service/1` and `browser-journey/1` remain qualified on
  `linux/amd64` only (see `docs/container-service-profile.md` and
  `docs/browser-journey-profile.md`).
- Authorized Daybreak evaluation remains open under `#63` (no Daybreak
  binary/service is present on the qualification host).
