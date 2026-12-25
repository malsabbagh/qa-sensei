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
5. `qa-sensei compile-oracle` (`sensei.qa.compile-manifest/1.0`):
   deterministically emits native `sensei.qa.inventory/1.0` and
   `sensei.qa.oracle-draft/1.0` without auto-approval.
6. `qa-sensei planner-replay`:
   offline zero-call verification of any frozen `stage-output/1.0` artifact.

## Real installed-wheel live qualification receipt (`#58`)

Executed on December 25, 2026 in a fresh isolated virtual environment outside
the checkout with `manager-sensei` verified absent (`standalone_manager_absent: true`).

- **Wheel SHA-256:** `64d6e358464aff3c0ad81d9d9628c06dc04b4d3cffe7718c7261027773f1899a`
- **Story:** `expense-ledger-v2` (unseen non-notes fixture under `fixtures/ledger-v2/`)
- **Command:** `tests/qualify_live_pipeline.py --config live-config.json --fixtures-root fixtures --out live-receipt.json`
- **Acceptance Analyst (global default route):**
  - Provider/model: `local-ollama` / requested `gemma4:latest`, observed `gemma4:latest` (`mode: "live"`)
  - Calls / repair attempts: `1` / `0`
  - Usage: `584` input / `1606` output / `2190` total tokens (`cost_usd: null`, local inference)
  - Sanitization: `builtin-local/1` v`1.0.0` (`clean`, 0 replacements)
  - `input_digest`: `baf1a4e83add8702514084e5b438fb05e1e8c273007cd4f4fa5bf75b8472cca2`
  - `output_digest`: `fc39a402688ee9ad07f273f09016114f1a6b56621bf94a7f542076d852653dba`
  - `artifact_digest`: `3a6708bd7b65b1ddad9402728a4cd747ab00dae9772cc9df48fccfb1cc941d9e`
  - Offline replay dispatched calls: `0`
- **Verification Designer (explicit per-stage override route):**
  - Provider/model: `local-ollama` / requested `qwen2.5-coder:14b`, observed `qwen2.5-coder:14b` (`mode: "live"`)
  - Calls / repair attempts: `1` / `0`
  - Usage: `556` input / `617` output / `1173` total tokens (`cost_usd: null`, local inference)
  - Sanitization: `builtin-local/1` v`1.0.0` (`clean`, 0 replacements)
  - `input_digest`: `e525e1fd0ee7b4a58b4215024fe19b1ac2e803088992e5f918c4504de8496729`
  - `output_digest`: `8b88c7c6001c683d36b06aa6a91d523d96918bb870faa127285778a4b57d2aaa`
  - `artifact_digest`: `495027774d45a5f783990a1b9cd9336c8c73584bdf341199076618461b3085b2`
  - Offline replay dispatched calls: `0`
- **Integration Designer:**
  - Status: `not_applicable` (`calls: 0`, `artifact_digest`: `7e53b9715f1760dc09a9155d9f020efe3c16ad413ff34f933f56008877c926d0`)
- **Compiled & frozen native oracle:**
  - `valid_for_freeze`: `true`
  - `design_sha256`: `c89c8f7a879b451512369c73cab71733a54b37f6368ddbc283de33b8bff703e5`
  - `oracle_sha256`: `eed2129bd7098bdd92320ac407ce8b848c647db19c4b13ae0b6c4b27f15fa8f3`
- **Real behavioral controls (`expense-ledger-v2`):**
  - Faulty baseline (`ledger_faulty.py`, exit `0`): `printed_total_cents: 375`, `stored_total_cents: 375`, `negative_rejected: false`, `ledger_unchanged_on_negative: false` → `faulty_baseline_rejected: true`
  - Fixed candidate (`ledger_fixed.py`): `printed_total_cents: 875`, `stored_total_cents: 875`, `preserved_previous_entries: true`, `negative_rejected: true`, `ledger_unchanged_on_negative: true` → `fixed_candidate_passed: true`

## Limitations

- `cost_usd` is `null` (unknown) for local Ollama inference; remote cloud TLS
  calls (`cloud-ollama`) on macOS python.org Python require caller-configured
  `SSL_CERT_FILE` / CA bundle.
- `container-service/1` and `browser-journey/1` remain qualified on
  `linux/amd64` only (see `docs/container-service-profile.md` and
  `docs/browser-journey-profile.md`).
