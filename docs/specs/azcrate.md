# Azcrate Product Specification

## 1. Purpose and scope

Azcrate provides local **Azure Container Registry (ACR)** and **OCI Distribution v2** compatibility within the [Azuniverse](https://github.com/monk-eee/azuniverse) emulator family. It enables developers and CI pipelines to:

- Push synthetic tool bundles with ORAS, resolve tags to immutable digests, and pull exact verified bytes from private build containers without contacting Azure.
- Push and pull ordinary container images with Podman or Docker without modifying global insecure-registry daemon settings.
- Exercise ACR data-plane listing and metadata APIs (`/acr/v1/_catalog`, `/_tags`, `/_manifests`) against a deterministic local endpoint.
- Inject deterministic faults (`429 Retry-After`, `503`, interrupted mid-stream downloads) and test opt-in local identity (Basic or Azguard/JWKS with `TestClock` expiry).
- HTTPS with JWKS: an ACR token service at `/oauth2/exchange` and `/oauth2/token` for `az acr login`, Docker, Podman and ORAS (section 4.3).

## 2. Ownership boundaries

| Component | Owns | Explicit exclusions |
| --- | --- | --- |
| CNCF Distribution `3.0.0` | Upload sessions, content-addressed blobs, manifests, tags, storage persistence, GC | No ACR data APIs, no deterministic faults, no Azguard RBAC |
| Azcrate (`serve`) | Streaming OCI facade, ACR `/acr/v1/...` translation, deterministic faults, opt-in local identity, bounded seeding, admin health/metrics | No duplicate blob store, no engine socket access, no arbitrary per-request upstream selection |
| Azcrate (`up` / `down`) | Optional local convenience launcher probing Podman then Docker, labeled owned container & volume lifecycle | No global prune, no engine switching after creation, never owns external backends |
| Azuniverse (`=0.3.9`) | `arty` runtime, `clock`, `faults`, `identity`, `seed`, `tls`, `trace`, `testkit` | No registry or ACR semantics in shared crates |
| FSTOP & Smokey | Declarative pack (`fstop/pack.yaml`), pinned artifact lock staging, network isolation, quick probes | No nested container orchestration inside Azcrate |

## 3. Port registry allocation

Azcrate uses the next unassigned 10-port block in the Azuniverse port registry (following Azguard `10050`–`10051`):

- `10060`: Registry OCI/ACR data listener (trusted HTTPS by default via `azuniverse-tls`; `--allow-insecure-http` for explicit isolated HTTP dev).
- `10061`: Loopback admin listener (`/healthz`, `/readyz`, `/status`, `/metrics`, `/requests`, opt-in `/faults`, `/clock`).

All tests bind ephemeral port `0`. Data and admin listeners are always distinct.

### 3.1 Host and Origin

The rules are shared by the emulator family and come from `azuniverse-runtime` (`DataHosts`, `PageOrigin` and `AdminAccess`). Azcrate has no parser of its own.

**Registry listener.** Checked before authentication, fault injection and forwarding, with authentication on or off:

- **Host** (or HTTP/2 `:authority`; when both are present they must agree): exactly one, well-formed, on any port. Accepted: IP addresses, single-label names, `*.localhost`, `*.internal`, `*.local`, `*.invalid`, `*.test`, `*.azurecr.io` (one label), the host of `--external-origin`, `--tls-host`, the DNS names in a supplied certificate, and `--allow-host` / `AZCRATE_ALLOW_HOST`.
- **Origin**: usually absent. When present it must be the request's own scheme, host and port, the external origin, or an exact origin from `--allow-origin` / `AZCRATE_ALLOW_ORIGIN`. Names the listener answers to are not trusted as web pages. `null` is always refused.
- On `/v2/` Azcrate passes on the upstream's CORS headers. It adds none, so an accepted page can read replies only if the upstream allows it.
- Refusals are `403` in the OCI error envelope with code `DENIED`. They name the setting, carry no CORS headers and are never forwarded. This includes `OPTIONS`.

**Admin listener.** On loopback it answers loopback names and addresses. On any other address it also answers IP addresses, single-label names and private suffixes. `--allow-admin-host` / `AZCRATE_ALLOW_ADMIN_HOST` adds names. `Origin`, when present, must match the address. `/healthz` and `/readyz` answer any name when there is no `Origin`. Refusals are `403` JSON with `error` set to `forbidden`.

`--bind` applies to both listeners. Neither check is authentication.

## 4. Protocol contracts

### 4.1 OCI Distribution v2 (`/v2/...`)

- `GET /v2/`: registry version probe; admin `/readyz` checks upstream reachability and required seed completion while `/healthz` checks process liveness only.
- `HEAD/GET /v2/{name}/manifests/{reference}`: nested repositories, tags and digests, negotiated media types (`OCI image manifest`, `OCI image index`, `Docker v2 schema 2`, `Docker manifest list`), exact byte identity, `Docker-Content-Digest`, `Content-Length`, and `HEAD` semantics.
- `HEAD/GET /v2/{name}/blobs/{digest}`: end-to-end streaming with backpressure, preserving `Range`, `206 Partial Content`, `416 Range Not Satisfiable`, `ETag`, and `Docker-Content-Digest`. Zero full-layer buffering (verified at 2–3 MiB RSS delta on a 256 MiB transfer, well under the 64 MiB budget).
- Upload sessions (`POST`, `PATCH`, `PUT`, `DELETE` under `/v2/{name}/blobs/uploads/...`): preserves raw paths and opaque query parameters, rewrites only backend-owned `Location` and `Link` headers to the configured external origin, strips hop-by-hop headers and client credentials, rejects untrusted redirect targets (`502`), and never automatically retries mutating requests.
- `DELETE` of a manifest, tag or blob: refused with `405 UNSUPPORTED` and not forwarded, with authentication on or off. `--allow-upstream-deletes`, or `AZCRATE_ALLOW_UPSTREAM_DELETES=true`, forwards it. There is no exception for loopback registries or `azcrate up`: Azcrate cannot know what listens on a port. `X-HTTP-Method-Override`, `X-HTTP-Method` and `X-Method-Override` are never forwarded. Methods outside the registry API follow the same rule. Pushes, tag moves and `DELETE` of an upload session are not affected.

### 4.2 Azure Container Registry data plane (`/acr/v1/...`)

- `GET /acr/v1/_catalog` (`n`, `last`, `Link` pagination, in the upstream registry's order). Azcrate asks the upstream to continue after `last` only if its `Link` shows that it continues by name, as CNCF Distribution and GitLab do. Harbor and Zot send the whole catalogue at once and Quay continues with its own tokens, so for those each page reads the whole catalogue and Azcrate sorts it by path. The `order` in its `Link` keeps one listing in one order. Tag lists are always read whole, because Distribution 2.8 ignores `last` and 3.0.0 can skip a tag
- `GET /acr/v1/{name}/_tags` and `GET /acr/v1/{name}/_tags/{reference}`
- `GET /acr/v1/{name}/_manifests` and `GET /acr/v1/{name}/_manifests/{digest}`. The list has only manifests with a tag, because the OCI API cannot list others. Its `Link` has a `listing` ID, with which later pages reuse the tags that the first page looked up. A push or delete through Azcrate discards them, and a request without the ID always looks them up again. If the client of a push leaves before the upstream registry has stored it, a listing that is already running may still show the old tags.
- Timestamps (`createdTime`/`lastUpdateTime`) and writable `changeableAttributes` are intentionally omitted rather than fabricated from OCI metadata. `orderby=timedesc`/`timeasc` returns `400 UNSUPPORTED`; mutating ACR metadata requests (`PATCH`) and unimplemented `/acr/v1/...` routes return `501 UNSUPPORTED`.

### 4.3 ACR token service (`/oauth2/...`)

Served only over HTTPS (the default) with `--auth jwks`. [ADR-0002](../adr.d/0002-acr-token-service.md) records the design.

- **Challenge.** A `401` from `/v2` or `/acr/v1` carries `WWW-Authenticate: Bearer realm="<origin>/oauth2/token",service="<authority>"`, with no space after the commas, plus `scope="..."` for the access the request needs and `error="insufficient_scope"` when an access token lacks it. The authority is the configured HTTPS host and port, not a value taken from the incoming request. The body is `UNAUTHORIZED` with ACR's message `authentication required, visit https://aka.ms/acr/authorization for more information.` and a detail that names the denied access.
- **`POST /oauth2/exchange`** takes `grant_type=access_token`, `service`, an optional `tenant` and an Entra ID `access_token`. The token is validated against the JWKS, issuers and audiences of `--auth jwks`: signature, issuer, audience, lifetime and algorithm. `tenant` must match its `tid`, and it must hold `AcrPull`, `AcrPush`, `AcrDelete` or another registry role. The reply is `{"refresh_token": ...}`, valid for 3 hours.
- **`/oauth2/token`** returns `{"access_token", "token", "expires_in"}`, valid for 75 minutes, for `GET` with Basic credentials or `POST` with `grant_type=refresh_token` or `grant_type=password`. A credential is a refresh token with the username `00000000-0000-0000-0000-000000000000`, or a `--basic-*` user. Each `scope` (at most 32) is granted only as far as the caller's roles allow: `AcrPull` pulls, reads repository metadata and lists the catalog (`registry:catalog:*`); `AcrPush` also pushes and gets `metadata_write` scope; `AcrDelete` or the admin role also deletes where the server allows upstream deletes. `repository:<name>:*` expands only to actions permitted on that exact repository. Push needs `pull,push`; mounting a blob from another repository also needs `pull` on the source. Scope does not enable unimplemented ACR metadata writes.
- **Tokens** are ES256 JWTs signed with `acr-token-key.p8` in `--location`, or with a per-process key without one. Every Azcrate token's signature, issuer `<origin>/oauth2/v2.0`, audience `<authority>`, lifetime (no clock tolerance) and kind are checked, and a refresh token is never accepted as an access token. Requests whose access Azcrate can't determine get `403 DENIED` with an access token.
- **`--anonymous-pull`** issues pull-only tokens without credentials, as ACR's anonymous pull does. It never grants push, delete or the catalog, and startup fails without the token service.
- Errors use the OCI error envelope (`UNSUPPORTED` 400 for a malformed form, `UNAUTHORIZED` 401, `405`, `415` for a non-form body) with `Cache-Control: no-store`.
- Entra ID bearer tokens and `--basic-*` users still authorize `/v2` requests directly.
- Not implemented: ACR's `Azure Container Registry` issuer, `jti`, token revocation (replacing the key file revokes every token), repository name wildcards and the `artifact-repository` scope.

## 5. Explicit non-goals

- ARM control plane, Azure CLI registry discovery and setup of a local Azure CLI identity profile, registry provisioning, ACR Tasks, geo-replication, content trust/signing, vulnerability scanning, private endpoints, and cloud federation.
- Implementing a custom blob/manifest storage engine or inspecting Docker/Podman internal storage.
