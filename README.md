# Terraform Provider for GoVault

This repository contains the standalone Terraform provider for GoVault. It supports AppRole, product-neutral workload authentication, explicit token bootstrap, verified TLS configuration, ephemeral secret reads, an ephemeral read by name of a secret or a parameter, ephemeral PKI certificates with a locally generated key, and read-only data sources for non-secret parameters and public CA bundles.

## Requirements

- Terraform 1.10 or newer
- Go 1.27.5 or newer for provider development

The provider serves Terraform plugin protocol 6 at `registry.terraform.io/desatatufuria/govault`. The Terraform 1.10 product floor is intentionally stricter than protocol compatibility because GoVault secret reads use Terraform ephemeral resources.

## AppRole authentication

Use AppRole for unattended runners that have a durable GoVault role but no
external identity provider. Supply both credentials through the process
environment before Terraform starts:

```shell
export GOVAULT_ROLE_ID="..."
export GOVAULT_SECRET_ID="..."
terraform plan
```

```hcl
terraform {
  required_version = ">= 1.10.0"

  required_providers {
    govault = {
      source = "desatatufuria/govault"
    }
  }
}

provider "govault" {
  address      = "https://govault.example.com"
  auth_method  = "approle"
  ca_cert_file = "/etc/govault/ca.pem"
}
```

Do not put RoleID or SecretID values in HCL. They are intentionally absent
from the provider schema and are read only from `GOVAULT_ROLE_ID` and
`GOVAULT_SECRET_ID`. For an AppRole outside the root namespace, add the
non-secret locator `approle_namespace = "team-a"`.

The AppRole is the durable machine identity. Each provider configuration
performs one login and keeps the returned short-lived token only in
memory. The provider does **not** retry an ambiguous AppRole login: a
limited-use SecretID may already have been consumed. It sends the login again
only when the request provably never reached GoVault, GoVault refused it
before doing anything, or GoVault marked the 503 as not applied (see [Retries during a failover](#retries-during-a-failover)).
After any other failure, start a new Terraform operation with a still-valid
SecretID, or issue a replacement, instead of expecting an automatic replay.

## Workload authentication

Use workload authentication when an external identity platform can issue an
assertion to the Terraform runner. Put that assertion in one explicitly named
environment variable; do not put it in Terraform configuration.

```hcl
terraform {
  required_version = ">= 1.10.0"

  required_providers {
    govault = {
      source = "desatatufuria/govault"
    }
  }
}

provider "govault" {
  address                = "https://govault.example.com"
  auth_method            = "workload"
  workload_role_ref      = "terraform-production"
  workload_assertion_env = "GOVAULT_WORKLOAD_ASSERTION"
  ca_cert_file           = "/etc/govault/ca.pem"
}
```

The runner must set `GOVAULT_WORKLOAD_ASSERTION` before Terraform starts. The
provider sends the assertion and `workload_role_ref` to
`POST /auth/workload/login`. GoVault chooses the namespace, policies, and
session lifetime from its server-side role; Terraform cannot override them.

The assertion is read on initial login and again only after the GoVault session
has expired. The resulting session token remains in provider memory. An
unexpected `401` is terminal: the provider does not exchange another assertion,
replay the secret request, fall back to token authentication, or try another
assertion source.

On Unix-like systems, a protected regular file is also supported:

```hcl
provider "govault" {
  address                 = "https://govault.example.com"
  auth_method             = "workload"
  workload_role_ref       = "terraform-production"
  workload_assertion_file = "/run/identity/govault.assertion"
}
```

The file must not be a symlink, must grant no permissions to group or other
users, and must be at most 262,144 bytes. Windows supports environment
assertions only. Configure exactly one of `workload_assertion_env` and
`workload_assertion_file`; there is no automatic source discovery or fallback.

## Token authentication

Use direct token authentication only when the runner already has a GoVault
token:

```hcl
provider "govault" {
  address      = "https://govault.example.com"
  auth_method  = "token"
  token_env    = "GOVAULT_TOKEN"
  ca_cert_file = "/etc/govault/ca.pem"
}
```

`token_env` names the only environment variable read for token bootstrap and
defaults to `GOVAULT_TOKEN` when omitted. There is deliberately no inline token
argument and no fallback to workload authentication or another environment
variable.

The name in `token_env` and in `workload_assertion_env` must start with
`GOVAULT_` and use only upper case letters, digits and underscores
(`^GOVAULT_[A-Z0-9_]+$`). The provider refuses any other name before it reads
the environment, because the selected value is sent to the configured
`address`: a configuration written by someone who does not control the runner
must not be able to point the provider at a cloud key or a CI token. Provider
configuration is still as trusted as the environment of the runner that applies
it.

## TLS and authority

Provider configuration requires HTTPS, performs normal certificate and hostname
verification, and may add the PEM certificates selected by `ca_cert_file` to
the system trust roots (the file is added to them, not substituted for them).
The file must be a regular file of at most 1 MiB; a FIFO, a device or a larger
file is refused before it is read, so a configuration cannot hang the runner.
Requests use a 30-second timeout and honor Terraform
cancellation. Token authentication obtains its namespace from
`GET /auth/whoami`; workload and AppRole authentication obtain it from their
login responses. In AppRole mode, `approle_namespace` locates the role but the
response remains authoritative for the session namespace.

Authentication diagnostics contain stable error classes and HTTP status codes only. GoVault response bodies and token values are not copied into diagnostics.

## Retries during a failover

GoVault in active/standby mode is unreachable for a few seconds while a standby
takes over (usually 7-15 s, about 30 s when the database fails over too). The
provider retries through that window with exponential backoff (0.5 s doubling
to 8 s, with jitter), honours `Retry-After`, and stops when the Terraform
operation is cancelled. `retry_timeout_seconds` bounds the time one operation
may spend retrying: 60 by default, at most 3600, and `0` disables retries.

| Operation | Retried on |
| --- | --- |
| Reads: `/auth/whoami`, secrets, values, parameters, parameter lists and public CA bundles (`GET`) | refused or reset connections, timeouts, HTTP 429, 502, 503 and 504 |
| AppRole and workload login (`POST`, issues a session) | refused connection (nothing was sent), HTTP 429, HTTP 503 from a sealed vault, a standby instance or unavailable persistence, which GoVault answers before doing anything, and HTTP 503 marked `GoVault-Login-Not-Applied: true` |
| PKI certificate request (`POST`, issues a certificate) | refused connection, HTTP 429, and HTTP 503 from a sealed vault, a standby instance or unavailable persistence |

GoVault marks a login 503 with the header `GoVault-Login-Not-Applied: true`
(and the body field `"reason": "login_not_applied"`) only when it proves the
login changed nothing: no SecretID use was spent and no token was issued. This
is what the old active instance answers while it loses its lock or its database
before the use was recorded. The provider sends the same login again after
`Retry-After`, within `retry_timeout_seconds`. It trusts the marker only on a
503 with exactly one header set to `true`; a `reason` in the body that says
anything else voids it, and the marker is ignored on any other status.

A login is never retried after a reset, a timeout, HTTP 502 or 504, or a 503
without the marker: the request may have reached GoVault and spent a SecretID
use or an assertion (for example 503 "authentication temporarily unavailable"
when the database stopped after the use was recorded). Such a login fails: run
the Terraform operation again (with a SecretID that still has uses). The marker
needs a GoVault server that sends it; with an older server every login 503
"authentication temporarily unavailable" is unmarked and fails, as before.

Every attempt, the first included, is cut at the time left in the budget, so a
peer that never completes the TLS handshake or never answers cannot make one
operation outlast `retry_timeout_seconds`. A 503 "vault is sealed" is retried for 5 s at most (never beyond
`retry_timeout_seconds`): GoVault unseals before it serves and a persisted seal
in HA mode waits for an administrator, so only the moment a provider switch
seals and unseals the vault is worth waiting for. Certificate errors and unknown host names fail at once. Retries are
logged at debug level with the method, the attempt and the reason only; bodies,
URLs, tokens and values are never logged.

## Ephemeral secrets

```hcl
ephemeral "govault_secret" "example" {
  path    = "infrastructure/example"
  version = 1 # optional; omit for latest
}
```

`value` and `resolved_version` are computed, sensitive, ephemeral results. The resource has no namespace, role, or policy selector, and secrets are never exposed through a data source or a managed resource.

## Ephemeral values (secret or parameter)

```hcl
ephemeral "govault_value" "example" {
  name = "app/log-level"
}
```

`govault_value` reads the current value of one name, whether GoVault holds it as
a secret or as a parameter. A name has one kind in a project. It returns `kind`
(`secret` or `parameter`), `value` and `version`; `value` and `version` are
sensitive and all results are ephemeral, so nothing reaches the plan or the
state. It is never a data source, because the answer may be a secret. There is
no version argument: use `govault_secret` or `govault_parameter` for an exact
version. A sensitive secret that GoVault withholds, a denied read and a missing
name each fail with a distinct diagnostic. It needs a GoVault server that offers
`GET /ns/{namespace}/values/item`.

## Parameters (data sources)

GoVault parameters are **non-secret configuration** values with versions. Two
read-only data sources expose them:

```hcl
data "govault_parameter" "log_level" {
  name = "app/log-level"
  # version = 2 # optional; omit for the current version
}

data "govault_parameters" "app" {
  prefix = "app/" # optional; omit to read every parameter
}
```

`govault_parameter` returns `value`, `version`, `description`, `revision`,
`created_at`, `updated_at` and `created_by`. `govault_parameters` returns a
`values` map (name to value) and a `parameters` list with the same details,
and follows the server paging for you.

**Parameter values are not sensitive.** They appear in plan output and are
stored in clear in Terraform state. Parameters are for non-secret
configuration only; use the `govault_secret` ephemeral resource for secrets.
Managing parameters from Terraform is not offered: there is no
`govault_parameter` resource. Reads use the namespace of the authenticated
session; there is no namespace argument. A missing parameter, a denied read, a
sealed vault and a rate limit each fail with a distinct diagnostic that never
includes a token or a response body.

## PKI certificates

```hcl
ephemeral "govault_pki_certificate" "api" {
  namespace   = "team-a"
  role        = "web"
  common_name = "api.example.test"
  alt_names   = ["api.example.test"]
  ttl         = "24h"
}

data "govault_pki_bundle" "team_a" {
  namespace = "team-a"
}
```

`govault_pki_certificate` generates the private key inside the provider process (`key_type`: `ecdsa-p256` default, `ecdsa-p384`, `rsa-2048`, `rsa-4096`), builds a certificate request and sends only that request to `POST /ns/{namespace}/pki/sign/{role}`. GoVault never sees the key, and the provider refuses a certificate that does not match the generated key. Set `self = true` for a self-issue profile role (no names are sent; combining it with any name is a plan-time error). When GoVault refuses a request with 400, 409 or 422, the error shows its fixed refusal message after sanitising (control characters removed, 200 bytes at most, dropped if it looks like PEM).

Every open issues a new certificate. The sign call is sent again only when GoVault provably did not process it (see [Retries during a failover](#retries-during-a-failover)); after a reset, a timeout or any other error it is not repeated, and the failed call may still have issued a certificate (find it in the certificate list of the namespace and revoke it if needed). There is no renewal: ephemeral results cannot change after they are opened, so re-run Terraform to get a new certificate.

**The private key is sensitive and must only be passed to write-only or ephemeral-capable destinations** (a write-only attribute such as `data_wo` of a Kubernetes secret, or another ephemeral consumer). Any ordinary resource attribute would store it in Terraform state. See `examples/ephemeral-resources/govault_pki_certificate`.

`govault_pki_bundle` is a data source for public data only: the CA certificates of a namespace (or of one intermediate with `issuer`), read from the unauthenticated `/pki/public/...` routes. It needs no policy and receives no credentials.

Terraform acceptance uses explicitly supplied local binaries only: set `TF_ACC_TERRAFORM_1_10`, `TF_ACC_TERRAFORM_1_11` and `TF_ACC_TERRAFORM_1_17` (CI uses 1.10.5, 1.11.4 and 1.17.3). Tests skip missing binaries and never download Terraform.

## Development

```shell
go test ./...
go test -race ./...
go vet ./...
go build ./...
```

## Publishing a release

Releases are built only from immutable SemVer tags by
`.github/workflows/release.yml`. The newest release candidate tag is
`v0.1.0-rc.3`; consumers must pin a release candidate exactly until a stable
version exists:

```hcl
terraform {
  required_providers {
    govault = {
      source  = "desatatufuria/govault"
      version = "= 0.1.0-rc.3"
    }
  }
}
```

A tag is not a Registry publication. As of December 2026 the Terraform Registry
is recorded as listing only `0.1.0-rc.1` and `0.1.0-rc.2`, so check it before
pinning `rc.3`. What each candidate has:

| Version | Provides |
| --- | --- |
| `0.1.0-rc.1` | `govault_secret` with token or workload authentication. No AppRole. |
| `0.1.0-rc.2` | Adds AppRole (`approle_namespace`). |
| `0.1.0-rc.3` | Adds `govault_value`, the parameter data sources, PKI certificates and bundles, and retries (`retry_timeout_seconds`). |

### Signing prerequisites

Create a dedicated RSA GPG key for provider releases. Keep the private key and
its passphrase outside the repository, and publish only the public key. The
release workflow reads these repository secrets:

| GitHub secret | Value |
| --- | --- |
| `GPG_PRIVATE_KEY` | ASCII-armored private key exported for the dedicated release identity |
| `GPG_PASSPHRASE` | Passphrase for that private key |

`GITHUB_TOKEN` is supplied automatically by GitHub Actions; operators do not
create a repository secret with that name. The workflow imports the key only
inside the release job and passes its fingerprint to GoReleaser. Upload the
corresponding ASCII-armored **public** key when the provider is registered in
the Terraform Registry. Registry registration is a separate, explicitly
authorized operation and is not performed by this repository.

### Release procedure

1. Verify that the intended commit is on `main` and CI has passed.
2. Create one annotated immutable tag, for example `vX.Y.Z`, at that exact
   commit.
3. Push only that tag after release publication has been authorized.
4. Confirm that the GitHub release contains the expected assets below.
5. Verify the checksum signature before registering or synchronizing the
   release with the Terraform Registry.

Never move or reuse a published tag, and never replace assets on an existing
release. Publish a new SemVer version for every correction.

For version `X.Y.Z`, the release must contain:

- 11 platform ZIP archives named
  `terraform-provider-govault_X.Y.Z_<os>_<arch>.zip`;
- `terraform-provider-govault_X.Y.Z_SHA256SUMS`;
- detached signature
  `terraform-provider-govault_X.Y.Z_SHA256SUMS.sig`;
- `terraform-provider-govault_X.Y.Z_manifest.json` declaring protocol
  version `6.0`.

Each ZIP contains only the versioned provider executable. Verify the release
with the dedicated public key in an otherwise empty temporary keyring:

```shell
GNUPGHOME="$(mktemp -d)"
export GNUPGHOME
gpg --import terraform-provider-govault-release-public.asc
gpg --verify \
  terraform-provider-govault_X.Y.Z_SHA256SUMS.sig \
  terraform-provider-govault_X.Y.Z_SHA256SUMS
sha256sum --check terraform-provider-govault_X.Y.Z_SHA256SUMS
rm -rf "${GNUPGHOME}"
unset GNUPGHOME
```

Run the checksum command in a directory containing every listed release asset.
Do not add the private signing key, exported secret values, `dist/`, or release
binaries to the repository.
