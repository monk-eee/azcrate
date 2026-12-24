# ADR-0002: Signed ACR token service for `az acr login`, Docker, Podman and ORAS

- **Status:** Proposed
- **Date:** 2026-12-24

## Context

`az acr login`, Docker, Podman and ORAS authenticate to Azure Container
Registry through its token service, not by sending an Entra ID token to `/v2`.
The protocol, from the
[ACR authentication overview](https://learn.microsoft.com/azure/container-registry/container-registry-authentication),
[anonymous pull](https://learn.microsoft.com/azure/container-registry/anonymous-pull-access),
the
[ACR OAuth specification](https://github.com/Azure/acr/blob/main/docs/AAD-OAuth.md)
and Azure CLI 2.94.1
([exchange and discovery](https://github.com/Azure/azure-cli/blob/azure-cli-2.94.1/src/azure-cli/azure/cli/command_modules/acr/_docker_utils.py),
[login command](https://github.com/Azure/azure-cli/blob/azure-cli-2.94.1/src/azure-cli/azure/cli/command_modules/acr/custom.py)), is:

1. An anonymous `GET /v2/` returns `401` with
   `WWW-Authenticate: Bearer realm="https://<login server>/oauth2/token",service="<login server>"`.
   The Azure CLI parser expects one space after `Bearer`, no spaces between
   the parameters, and an HTTPS realm on the same authority as the registry.
2. `POST /oauth2/exchange` with `grant_type=access_token`, `service`, `tenant`
   and an Entra ID `access_token` returns an ACR refresh token that lasts
   3 hours. `az acr login --expose-token` prints it, and clients log in with
   it as the password of user `00000000-0000-0000-0000-000000000000`.
3. `GET /oauth2/token` with Basic credentials, or `POST /oauth2/token` with
   `grant_type=refresh_token` or `grant_type=password`, returns an access
   token for the requested `scope` values
   (`repository:<name>:pull,push,delete,*`, `registry:catalog:*`). The token
   grants only the access the caller holds, following the
   [Distribution scope contract](https://distribution.github.io/distribution/spec/auth/scope/).
4. A request the access token doesn't cover returns `401` with the challenge,
   the needed `scope` and `error="insufficient_scope"`. Clients print
   `insufficient_scope: authorization failed`.
5. With anonymous pull, the token endpoint issues pull-only tokens without
   credentials. It never grants catalog access.

Azcrate needs a token service that keeps the
[specification](../specs/azcrate.md)'s guarantee that every credential is
verified.

## Decision and scope

1. With HTTPS and `--auth jwks`, Azcrate serves `/oauth2/exchange` and
   `/oauth2/token`. Without both, it serves neither and `--anonymous-pull`
   fails at startup.
2. Refresh and access tokens are ES256 JWTs signed with one P-256 key stored
   as `acr-token-key.p8` in `--location`, or generated per process when there
   is no location. Their issuer is `<origin>/oauth2/v2.0` and their audience
   is the login server. A `grant_type` claim tells the two kinds apart, and
   neither is accepted in place of the other.
3. The exchange validates the Entra ID token with the configured JWKS
   validator: signature, issuer, audience, lifetime and algorithm, the
   `tenant` form value against `tid`, and at least one registry role.
   Validation can't be turned off.
4. Every Azcrate token is validated with zero clock tolerance against the
   service key, issuer and audience. Access tokens carry an ACR `access`
   claim and are checked against the access the request needs, including
   `*` and `registry:catalog:*`. A request whose need Azcrate can't
   determine is denied with `403 DENIED`.
5. A `401` carries ACR's message, the challenge, and an `UNAUTHORIZED` body
   whose detail names the denied access. Token endpoint errors use the OCI
   error envelope and `Cache-Control: no-store`.
6. Entra ID bearer tokens and `--basic-*` users still authorize `/v2`
   requests directly, as before.

## Alternatives and consequences

- **Opaque random tokens in memory.** Simpler, but they'd need a shared
  store, wouldn't survive a restart, and couldn't be inspected as ACR's JWTs
  can. Rejected.
- **Accept Entra ID tokens only and skip the token service.** Docker, Podman,
  ORAS and `az acr login` can't use Entra ID tokens directly, so this would
  fail the ACR clients Azcrate exists to serve. Rejected.
- **A switch that disables token verification.** Rejected; it would make
  tests pass against a registry that accepts forged tokens.
- **Accepted costs.** Azcrate's tokens differ from real ACR tokens: the
  issuer isn't `Azure Container Registry`, there's no `jti`, and there's no
  per-token revocation, repository name wildcard or `artifact-repository`
  scope. `AcrDelete` maps to the existing admin role. Rotating the key file
  invalidates every outstanding token, which is the only revocation.

## Verification criteria

- [`acr_and_access`](../../crates/azcrate/tests/acr_and_access.rs) fails if a wrong audience, expired,
  tampered, foreign-key, foreign-issuer, roleless, foreign-tenant or refresh
  token is exchanged; if a token grants more than the caller holds; if an
  out-of-scope push, delete, mount or catalog request succeeds; if the
  challenge format breaks Azure CLI's parser; if a refresh token authorizes
  `/v2`; if tokens outlive 3 hours or 75 minutes; or if anonymous pull grants
  push or catalog access.
- Real clients: `az acr login` and `az acr login --expose-token` against a
  local registry discovered through the CLI profile, with an Azguard-issued
  token. Docker or Podman and ORAS log in, push and pull, and an out-of-scope
  push fails. This requires a local cloud/profile with registry discovery and
  shared CA trust; neither is supplied by the Azcrate server.
- Keep the existing unauthenticated FSTOP startup smoke test. An authenticated
  FSTOP scenario uses `/readyz` for readiness and asserts the `401` challenge
  from `/v2/` separately. It supplies a stable registry authority, trusts its
  CA, configures Azguard's JWKS URL, issuer and audience, and provisions local
  reader and writer identities. It must keep the Distribution backend private.

## Rollout and rollback

The token service is additive and only runs with HTTPS and `--auth jwks`.
Existing Entra ID bearer and Basic clients keep working. To roll back, revert
the change; deleting `acr-token-key.p8` invalidates issued tokens.
