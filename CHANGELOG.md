# Changelog

## 0.1.0-rc.4 - 2026-12-31

Tagged `v0.1.0-rc.4`. A tag is not a Terraform Registry publication; see the
README.

### Changed

- Built with Go 1.27.5 and current modules, GoReleaser 2.20.7 and current
  actions.

## 0.1.0-rc.3 - 2026-12-24

Tagged `v0.1.0-rc.3`. A tag is not a Terraform Registry publication; see the
README.

### Added

- `govault_pki_certificate` ephemeral resource: issues a certificate from a
  GoVault PKI role with a private key generated inside the provider process.
  Only a certificate request reaches GoVault, and neither the key nor the
  certificate is stored in the plan or the state. A sign request is retried only
  when it never reached GoVault or GoVault refused it before doing anything.
- `govault_pki_bundle` data source: the public CA certificates of a namespace, or
  of one issuer. It needs no policy and sends no credentials.
- Retries during a GoVault failover: reads retry connection failures, timeouts
  and HTTP 429, 502, 503 and 504 with exponential backoff and jitter, honouring
  `Retry-After`; AppRole and workload logins retry only when the request never
  reached GoVault or GoVault refused it before doing anything (429, or 503 from
  a sealed vault, a standby instance or unavailable persistence). The new
  provider attribute `retry_timeout_seconds` bounds the retrying of one
  operation (default 60, at most 3600, `0` disables). A 503 "vault is sealed"
  is retried for 5 s at most: a sealed vault normally waits for an
  administrator, and only a provider switch seals it for a moment. Every
  attempt is cut at the time left in the budget.
- AppRole and workload logins answered with 503 and the header
  `GoVault-Login-Not-Applied: true` (GoVault proves the login spent no SecretID
  use and issued no token) are retried within `retry_timeout_seconds`. The
  marker counts only on a 503 with exactly one header set to `true`; a body
  `reason` other than `login_not_applied` voids it. A login 503 without the
  marker, such as "authentication temporarily unavailable" when the use may be
  spent, is still not retried and fails. Requires a GoVault server that sends
  the marker; with an older server logins behave as before.
- `govault_value` ephemeral resource: reads one name, whether GoVault holds it as
  a secret or as a parameter, and returns `kind`, `value` and `version` without
  storing them in the plan or the state. Requires a GoVault server that offers
  `GET /ns/{namespace}/values/item`.
