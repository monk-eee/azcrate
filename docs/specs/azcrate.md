# Azcrate Product Specification

## 1. Purpose and scope

Azcrate provides local **Azure Container Registry (ACR)** and **OCI Distribution v2** compatibility within the [Azuniverse](https://github.com/monk-eee/azuniverse) emulator family. It enables developers and CI pipelines to:

- Push synthetic tool bundles with ORAS, resolve tags to immutable digests, and pull exact verified bytes from private build containers without contacting Azure.
- Push and pull ordinary container images with Podman or Docker without modifying global insecure-registry daemon settings.
- Exercise ACR data-plane listing and metadata APIs (`/acr/v1/_catalog`, `/_tags`, `/_manifests`) against a deterministic local endpoint.
- Inject deterministic faults (`429 Retry-After`, `503`, interrupted mid-stream downloads) and test opt-in local identity (Basic or Azguard/JWKS with `TestClock` expiry).

## 2. Ownership boundaries

| Component | Owns | Explicit exclusions |
| --- | --- | --- |
| CNCF Distribution `3.0.0` | Upload sessions, content-addressed blobs, manifests, tags, storage persistence, GC | No ACR data APIs, no deterministic faults, no Azguard RBAC |
| Azcrate (`serve`) | Streaming OCI facade, ACR `/acr/v1/...` translation, deterministic faults, opt-in local identity, bounded seeding, admin health/metrics | No duplicate blob store, no engine socket access, no arbitrary per-request upstream selection |
| Azcrate (`up` / `down`) | Optional local convenience launcher probing Podman then Docker, labeled owned container & volume lifecycle | No global prune, no engine switching after creation, never owns external backends |
| Azuniverse (exact `azuniverse-*` pins in [`Cargo.toml`](../../Cargo.toml)) | `arty` runtime, `clock`, `faults`, `identity`, `seed`, `tls`, `trace`, `testkit` | No registry or ACR semantics in shared crates |
| FSTOP & Smokey | Declarative pack (`fstop/pack.yaml`), pinned artifact lock staging, network isolation, quick probes | No nested container orchestration inside Azcrate |

## 3. Port registry allocation

Azcrate uses the next unassigned 10-port block in the Azuniverse port registry (following Azguard `10050`–`10051`):

- `10060`: Registry OCI/ACR data listener (trusted HTTPS by default via `azuniverse-tls`; `--allow-insecure-http` for explicit isolated HTTP dev).
- `10061`: Admin listener, loopback by default (`/healthz`, `/readyz`, `/status`, `/metrics`, `/requests`, opt-in `/faults`, `/clock`).

All tests bind ephemeral port `0`. Data and admin listeners are always distinct.

### 3.1 Host and Origin

The rules are shared by the emulator family and come from `azuniverse-runtime` (`DataHosts`, `PageOrigin` and `AdminAccess`). Azcrate has no parser of its own.

**Registry listener.** Checked before authentication, fault injection and forwarding, with authentication on or off:

- **Host** (or HTTP/2 `:authority`; when both are present they must agree): exactly one, well-formed, on any port. Accepted: IP addresses, single-label names, `*.localhost`, `*.internal`, `*.local`, `*.invalid`, `*.test`, `*.azurecr.io` (one label), the host of `--external-origin`, `--tls-host`, the DNS names in a supplied certificate, and `--allow-host` / `AZCRATE_ALLOW_HOST`.
- **Origin**: usually absent. When present it must be the request's own scheme, host and port, the external origin, or an exact origin from `--allow-origin` / `AZCRATE_ALLOW_ORIGIN`. Names the listener answers to are not trusted as web pages. `null` is always refused.
- On `/v2/` Azcrate passes on the upstream's CORS headers. It adds none, so an accepted page can read replies only if the upstream allows it.
- Refusals are `403` in the OCI error envelope with code `DENIED`. They name the setting, carry no CORS headers and are never forwarded. This includes `OPTIONS`.

**Admin listener.** On loopback it answers loopback names and addresses. On any other address it also answers IP addresses, single-label names and private suffixes. `--allow-admin-host` / `AZCRATE_ALLOW_ADMIN_HOST` adds names. `Origin`, when present, must match the address. `/healthz` and `/readyz` answer any name when there is no `Origin`. Refusals are `403` JSON with `error` set to `forbidden`.

`--bind` applies to the registry listener. With a non-loopback `--bind`, the admin listener stays on `127.0.0.1` unless `--admin-bind same` / `AZCRATE_ADMIN_BIND=same` puts it on the same address. Neither check is authentication.

### 3.2 Admin token

The admin token follows Azuniverse ADR-0031 through `azuniverse-runtime` (`RuntimeConfig::load_admin_token`, `AdminAuth`, `AdminClient`); Azcrate has no token code of its own.

- Every admin route and method except exact `/healthz` and `/readyz` requires `Authorization: Bearer <token>`, including Azcrate's `/requests`, `/faults` and `/clock`. `AdminAccess` runs first, so a refused host or page gets `403` before the token check. A missing or malformed token gets `401` with `WWW-Authenticate: Bearer realm="azcrate admin"`; a wrong one adds `error="invalid_token"`. Nothing turns the check off.
- Source order: `--admin-token-file`, then `AZCRATE_ADMIN_TOKEN` or `AZCRATE_ADMIN_TOKEN_FILE` (both set stops the start), then `admin-token` in `--location`, generated with 256 random bits on first start. `--in-memory` generates into a private temporary folder kept for the server's lifetime. The log names the file or variable, never the value.
- `azcrate status` reads the token the same way without creating one; `azcrate status --ready` uses open `/readyz`.
- Host registration (`AZUNIVERSE_ADMIN_URL`) sends the host's token from `AZUNIVERSE_ADMIN_TOKEN` or `AZUNIVERSE_ADMIN_TOKEN_FILE` (both set stops the start) and announces a loopback `admin_url` with Azcrate's own `admin_token`, which the host uses only for its own admin calls. A refused or failed registration logs a warning and never stops the start. Registration needs an Azuniverse `0.4.0` or later host.
- The container image runs `--bind 0.0.0.0 --admin-bind same` and generates its token into `/data/admin-token`; it bakes in no credential. Deployments that call `/status` or `/metrics` from outside mount a secret and set `AZCRATE_ADMIN_TOKEN_FILE`.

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

## 5. Explicit non-goals

- `az acr login`, Azure CLI discovery, ARM control plane, registry provisioning, ACR Tasks, geo-replication, content trust/signing, vulnerability scanning, private endpoints, and cloud federation.
- Implementing a custom blob/manifest storage engine or inspecting Docker/Podman internal storage.
