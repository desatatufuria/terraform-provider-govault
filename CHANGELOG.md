# Changelog

## Unreleased

### Added

- `govault_value` ephemeral resource: reads one name, whether GoVault holds it as
  a secret or as a parameter, and returns `kind`, `value` and `version` without
  storing them in the plan or the state. Requires a GoVault server that offers
  `GET /ns/{namespace}/values/item`.
