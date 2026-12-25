# Local Per-Call Sanitization and Pseudonymization (#63)

Every model-bound call in `qasensei_v2.planner.transport.call_stage_model()`
passes through a local/offline sanitization step **before** JSON serialization
and HTTP transmission. This applies to:

- Initial stage calls (`acceptance`, `verification`, `integration`, `formal`,
  `failure-analysis`).
- Every bounded stage-local repair/retry call.
- All outbound text fields: `system_prompt` (persona/instructions),
  `qualified_skills`, `projected_input`, `repair_diagnostic`, and any
  projected evidence excerpts.

Deterministic local QA execution, oracle verification, and `verify-export`
remain completely independent of model sanitization and require no network or
external security service.

## Data categories (`builtin-local/1`, v1.0.0)

| Category | Handling |
| --- | --- |
| `api_keys_and_tokens` | Pattern match (GitHub tokens, `sk-` keys, AWS `AKIA`, Slack `xox`, Google `AIza`, `Bearer`, JWT) → task-scoped opaque token (`[SECRET_1]`, `[TOKEN_1]`) |
| `private_keys` | PEM private key block → `[PRIVATE_KEY_1]` |
| `connection_strings` | DB/broker URLs (`postgres://`, `mysql://`, `mongodb://`, `redis://`, `amqp://`, `mssql://`) → `[CONNECTION_STRING_1]` |
| `pii_email` | Email address → `[EMAIL_1]` |
| `pii_phone` | US/North American phone number → `[PHONE_1]` |
| `pii_ssn_gov_id` | SSN-shaped identifier → `[GOV_ID_1]` |
| `pii_credit_card` | Luhn-verified 13–19 digit card number → `[CREDIT_CARD_1]` |
| `sensitive_field_names` | Keys such as `password`, `secret`, `api_key`, `token`, `cookie`, `authorization`, `credentials`, `ssn`, `credit_card` → whole-field replacement `[REDACTED_FIELD:<KEY>_<N>]` |

## Task-scoped consistency and privacy boundary

- `LocalPseudonymVault` keeps the original-to-placeholder mapping solely in
  local memory for the lifetime of a task. Repeated values receive the exact
  same opaque token (preserving intra-task relationships).
- Original values and the reverse map never appear in outbound model packets,
  `stage-output/1.0` receipts, logs, or diagnostics.
- Only non-sensitive metadata (`policy_id`, `sanitizer_id`,
  `sanitizer_version`, `categories_checked`, `replacements_count`,
  `fields_replaced_count`, `status`) is exported.

## Continue-by-default and fail-closed rules

- Detection of sensitive text does **not** introduce a review hold; QA planning
  continues with the sanitized remainder by default.
- If the configured sanitizer backend is unavailable or raises an exception,
  `call_stage_model()` fails closed with `sanitization_unavailable` or
  `sanitization_failed` **before** any network I/O. It never falls back to
  transmitting unsanitized text.

## Daybreak seam, PR #66 composition, and external candidate evaluation

- When the complementary cross-repo `qasensei_v2.local_sanitizer` module
  (`sensei-local-sanitizer/1`, merged via PR #66 for QA v2 retained text
  evidence) is installed, `BuiltinLocalSanitizer.sanitize_packet()` composes
  `active_sanitizer().project()` on top of its own pass and aggregates the
  counts without bypassing any restriction.
- `register_sanitizer_backend()` / `resolve_sanitizer()` allow wiring an
  external local security module (such as Daybreak) without duplicating or
  bypassing independent security restrictions and without adding mandatory
  runtime dependencies (`pyproject.toml` stays `dependencies = []`).
- Outbound evaluator seam (Daybreak integration surface):
  `register_outbound_evaluator()`, `unregister_outbound_evaluator()`,
  `list_outbound_evaluators()`, `evaluate_outbound_request()`, and
  `evaluate_retained_evidence_bytes()` route exact serialized outbound
  `messages` for both `initial` and `repair` attempts inside
  `call_stage_model()` — plus `retained_evidence` bytes — through an
  authorized evaluator. When configured or required, missing/unavailable
  evaluators or rejected verdicts fail closed before transmission or export.
- **Live synthetic-secret wire-capture proof (`#63`, `local-ollama` / `gemma4:latest`):**
  an installed-wheel Acceptance call carrying repeated synthetic email,
  synthetic GitHub token, and a whole-field `api_key` continued without hold
  (`status: "completed"`, `builtin-local/1` v`1.0.0`, `status: "applied"`,
  `replacements_count: 3`, `fields_replaced_count: 1`, `replay_dispatched_calls: 0`).
  Exact serialized wire capture via the outbound evaluator seam confirmed
  `raw_secrets_absent_on_wire: true`, `raw_secrets_absent_in_receipt: true`,
  and `repeated_token_consistent: true` (`artifact_digest`:
  `5195df21ceb58471014c67c43e108fea38a894dd2804a1c495796b35c69521b4`).
- **Open qualification boundary (`#63`):** no authorized Daybreak binary or
  service is present on the macOS arm64 qualification host. Synthetic tests
  verify the seam and fail-closed behavior across `initial`, `repair`, and
  `retained_evidence`, and the probe above verified live `local-ollama`
  redaction, but `#63` intentionally remains **open** for live authorized
  Daybreak execution and external hosted provider boundary qualification.

External candidates under separate evaluation (not preapproved or bundled):
Presidio, detect-secrets, and Gitleaks.

## Limitations and false positives

`builtin-local/1` is a deterministic stdlib baseline using regexes, Luhn
checks, and sensitive field-name matching. It makes **no** claim of perfect
detection:

- Arbitrary domain-specific secrets, free-form passwords, non-US government IDs,
  or obfuscated/encoded credentials may not be detected.
- Benign identifiers matching email/phone/key shapes (or benign fields named
  `token` or `secret`) can produce false positives.
- Exclude unnecessary real test data at intake rather than relying solely on
  pattern sanitization.
