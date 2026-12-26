# Checkout Read Resilience Policy (R6 Qualification Fixture)

Operation: `checkout.read`
Dependency: `inventory.read`
Call path: `gateway -> service -> http-client -> inventory.read`

## Approved Limit

- `max_total_attempts`: `3` (including the initial call, per single request)
- `max_retry_layers`: `1`
- `retry_owner`: `gateway`
- `require_backoff`: `true`
- `require_jitter`: `true`

Runtime attempt counts prove only the `budget` obligation under the tested
failure mode. A passing runtime attempt count alone leaves `owner` and `jitter`
obligations `unverified`.
