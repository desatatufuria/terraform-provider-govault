# Changelog

## Unreleased

### Added

- Retries during a GoVault failover: reads retry connection failures, timeouts
  and HTTP 429, 502, 503 and 504 with exponential backoff and jitter, honouring
  `Retry-After`; AppRole and workload logins retry only when the request never
  reached GoVault or GoVault refused it before doing anything (429, or 503 from
  a sealed vault, a standby instance or unavailable persistence). The new
  provider attribute `retry_timeout_seconds` bounds the retrying of one
  operation (default 60, at most 3600, `0` disables). A 503 "vault is sealed"
  is retried for 5 s at most: a sealed vault normally waits for an
  administrator, and only a provider switch seals it for a moment. Every
  attempt is cut at the time left in the budget. A login answered with 503
  "authentication temporarily unavailable" (the old active instance during a
  lock loss or a database outage) is deliberately not retried, because the
  SecretID use may already be spent, so a login in that window fails.
- `govault_value` ephemeral resource: reads one name, whether GoVault holds it as
  a secret or as a parameter, and returns `kind`, `value` and `version` without
  storing them in the plan or the state. Requires a GoVault server that offers
  `GET /ns/{namespace}/values/item`.
