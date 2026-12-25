# Local evidence projection

Tracked by [QA #63](https://github.com/malsabbagh/qa-sensei/issues/63).

QA v2 executes local, trusted checks and does not call a model. Its text
evidence writer applies `sensei-local-sanitizer/1` after the existing secret
scrub. A v2 CLI command starts a task-scoped in-memory label session. Repeated
recognized values in logs receive the same opaque label, invalid UTF-8 evidence
is removed as a field, and clean text is retained. Verdicts still come from the
local oracle and existing evidence gates. No new runtime package or service is
required.

QA v1 retains its existing proof-based stdout redaction behavior. Its verifier
derives status from the retained stdout, so changing that protocol requires a
versioned proof contract. Optional future model stages require their own exact
request projection and tests before qualification. The comparative synthetic
evaluation is recorded in ReviewSensei's
`docs/privacy-library-evaluation.md`.
