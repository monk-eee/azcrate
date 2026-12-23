# Azcrate

<p align="center">
  <img src="assets/azcrate_logo.jpg" alt="Azcrate logo" width="360">
</p>

[![CI](https://github.com/monk-eee/azcrate/actions/workflows/ci.yml/badge.svg?branch=main&event=push)](https://github.com/monk-eee/azcrate/actions/workflows/ci.yml)
[![Release](https://github.com/monk-eee/azcrate/actions/workflows/release.yml/badge.svg?event=push)](https://github.com/monk-eee/azcrate/actions/workflows/release.yml)
[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue)](LICENSE-MIT)

**A standalone Rust local Azure Container Registry (ACR) and OCI compatibility facade built on [Azuniverse](https://github.com/monk-eee/azuniverse).**

Push synthetic tool bundles with ORAS, resolve tags to immutable digests, pull exact bytes from private build containers, use ordinary images with Podman or Docker, exercise ACR data-plane APIs (`/acr/v1/_catalog`, `/_tags`, `/_manifests`), inject deterministic faults (`429 Retry-After`, `503`, interrupted mid-stream downloads), and test opt-in local identity (Basic or Azguard JWKS with `TestClock` expiry) without contacting Azure. Azcrate runs completely standalone without an Azuniverse host process.

Azcrate delegates content-addressed storage, upload sessions, and garbage collection to a pinned CNCF **Distribution `3.0.0`** backend (`Apache-2.0`). It does **not** reimplement a blob store, inspect engine internals, or require a container engine socket when running `azcrate serve`.

[Standalone usage](#standalone-usage) | [Interoperability & Azuniverse](#interoperability-with-azuniverse) | [GitHub Actions & Azure DevOps CI](#use-in-ci-github-actions--azure-devops) | [Default ports](#default-ports) | [Status](#status) | [Project docs](#project-docs)

> Personal open-source project. Not affiliated with, endorsed by, or supported by Microsoft. "Azure" and "Azure Container Registry" are used only to describe wire compatibility. **Never publish company artifacts, credentials, or private registry addresses into examples, fixtures, or issues.**

## Status

**[`v0.1.2`](https://github.com/monk-eee/azcrate/releases/tag/v0.1.2) published (`azcrate-oci` and `azcrate` on [crates.io](https://crates.io/crates/azcrate), Homebrew `monk-eee/tap/azcrate`, multi-arch `ghcr.io/monk-eee/azcrate:0.1.2`, and 6 signed native binaries on GitHub Releases).**

- **Control experiment verified**: CNCF Distribution `3.0.0` (`docker.io/library/registry@sha256:6c5666b861f3505b116bb9aa9b25175e71210414bd010d92035ff64018f9457e`) passed live ORAS `v1.2.3` push, tag-to-digest resolution, tag move + immutable old-digest pull, nested repositories, and negative checks. See the [control experiment report](docs/control-experiment.md).
- **Streaming OCI Distribution v2 facade**: Zero full-layer buffering between Axum and Hyper on `arty` workers. Measured **2–3 MiB RSS delta** while streaming a 256 MiB layer (budget: `< 64 MiB`). Preserves raw paths, opaque upload query state, `Range` (`206`/`416`), `ETag`, `Docker-Content-Digest`, `HEAD` semantics, and negotiated media types; strips hop-by-hop headers and client credentials; rewrites only backend-owned `Location`/`Link` URLs.
- **ACR data-plane API subset**: `GET /acr/v1/_catalog`, `GET /acr/v1/{name}/_tags`, `GET /acr/v1/{name}/_tags/{reference}`, `GET /acr/v1/{name}/_manifests`, and `GET /acr/v1/{name}/_manifests/{digest}` with percent-encoded nested repository/digest support, `configMediaType`, `docker-distribution-api-version: registry/2.0`, `n`/`last`/`Link` pagination, and explicit `400`/`501 UNSUPPORTED` for unimplemented mutations. Never fabricates Azure timestamps or writable `changeableAttributes`. Verified against unmodified `.NET 10` `Azure.Containers.ContainerRegistry 1.2.0` ([SDK spike](tests/acr-sdk-spike/Program.cs)) and 10 sanitized live-Azure ACR captures ([differential evidence](tests/differential/evidence/azure-acr-live.md)).
- **Deterministic faults & opt-in local identity**: Loopback `/faults` rules (`429 Retry-After`, `503`, interrupted download with clean digest recovery) via `azuniverse-faults`, plus opt-in Basic and Azguard/JWKS reader/writer RBAC (`--jwks-file` or live auto-refreshing `--jwks-url` across key rotations) with `TestClock` expiry via `azuniverse-identity`.
- **Azuniverse host & Workbench UI discovery**: Automatically registers with a supervising `azuniverse` host when `AZUNIVERSE_ADMIN_URL` is set (`POST /discovery/register` + graceful deregistration), surfacing repositories, tags, and manifests in the Azuniverse Workbench UI Registry Explorer.
- **Bounded artifact seeding**: TOML `[[artifact]]` seeding via `azuniverse-seed` with symlink containment, pre-upload SHA-256 verification, idempotency, pinned-tag conflict protection, and distinct file/manifest digest receipts.
- **FSTOP pack, CI live integration & quality pipelines**: Declarative [`fstop/pack.yaml`](fstop/pack.yaml) + [`smokey/suite.yaml`](smokey/suite.yaml) verified offline with `fstop pack check`, a required live Distribution `3.0.0` + ORAS `v1.2.3` + `.NET` ACR SDK + Docker image CI job in [`.github/workflows/ci.yml`](.github/workflows/ci.yml), nightly Bolero parser fuzzing & scoped `cargo-mutants` in [`.github/workflows/quality.yml`](.github/workflows/quality.yml), and release/crates.io workflows in [`.github/workflows/release.yml`](.github/workflows/release.yml) and [`.github/workflows/publish-crates.yml`](.github/workflows/publish-crates.yml).

## Standalone usage

### Install and start

```sh
# Homebrew (macOS & Linux)
brew install monk-eee/tap/azcrate

# Or crates.io
cargo install azcrate --locked

# Option A: managed Distribution 3.0.0 backend + Azcrate facade (Probes Podman then Docker)
azcrate up --engine auto --location ./data
# Then run the `azcrate serve` command that it prints.
# Stop and optionally wipe state:
# azcrate down --location ./data --clean
```

**Option B: bring your own Distribution backend** (defaults to trusted HTTPS with a generated local CA at `./data/azcrate-ca.pem`; pass `--allow-insecure-http` for plaintext local testing):

```sh
docker run -d --rm --name azcrate-dist -p 127.0.0.1:5000:5000 registry:3.0.0
azcrate serve --registry http://127.0.0.1:5000 --location ./data
```

Or run the multi-arch distroless container from GHCR against an existing Distribution backend:

```sh
docker run --rm -p 127.0.0.1:10060:10060 -p 127.0.0.1:10061:10061 \
  ghcr.io/monk-eee/azcrate:0.1.2 \
  serve --registry http://host.docker.internal:5000 --bind 0.0.0.0 --allow-insecure-http
```

### Verify readiness and push/query artifacts

```sh
curl --noproxy 127.0.0.1 --fail http://127.0.0.1:10061/readyz
curl --noproxy 127.0.0.1 --fail --cacert ./data/azcrate-ca.pem https://127.0.0.1:10060/acr/v1/_catalog
```

### Host names and web pages

The registry listener only answers names that belong to your machine or a private network, so other websites open in your browser cannot use it. These work without any setting:

- `localhost`, `*.localhost` and any IP address, on any port
- names without a dot, such as container and Compose service names
- names ending in `.internal`, `.local`, `.invalid` or `.test`, including `host.docker.internal` and `host.containers.internal`
- `*.azurecr.io`, and the names in `--external-origin` and `--tls-host`

For any other name, start Azcrate with `--allow-host registry.example.com`. Repeat the flag for more names, or set `AZCRATE_ALLOW_HOST=one.example.com,two.example.com`. Give the name only, without a scheme, port or path.

`--tls-host` does more than name the certificate: Azcrate also answers to those names and trusts web pages on them. A wildcard such as `*.registry.example.com` covers every name directly under it, so only use one for a domain you control, never a broad one such as `*.com`.

Requests with an `Origin` header come from web pages. Azcrate accepts them from its own address and from names you configured. To use a registry browser on `http://localhost:8080`, add `--allow-host localhost`; every web page on `localhost` can then use the registry. Registry clients and the Azure SDKs do not send `Origin`.

### Deletes

Azcrate keeps no content of its own: everything lives in the registry you name with `--registry`. By default it does not pass deletes on to that registry, so a delete against Azcrate cannot remove content from a shared or real one. Azcrate cannot tell a throwaway registry from a real one, and a delete cannot be undone. Clients get `405 UNSUPPORTED` with this reason and the setting to use.

If the registry is yours to change, start Azcrate with `--allow-upstream-deletes` or set `AZCRATE_ALLOW_UPSTREAM_DELETES=true`. `azcrate up` prints a serve command that includes the flag, because it just created that registry for you. Pushes always go through, including one that moves a tag.

## Interoperability with Azuniverse

Azcrate is part of the **[Azuniverse](https://github.com/monk-eee/azuniverse)** `az*` family (`azuniverse-* =0.3.0`) and composes with the rest of the family over standard Azure/OCI protocols:

- **Entra ID RS256 OAuth + reader/writer RBAC with [Azguard](https://github.com/monk-eee/azguard):** Point Azcrate at Azguard's live JWKS URL so OCI/ACR clients authenticate with RS256 tokens and auto-refresh across key rotations without restarts:

```sh
azcrate serve \
  --registry http://127.0.0.1:5000 \
  --location ./data \
  --auth jwks \
  --jwks-url http://127.0.0.1:10050/contoso.local/discovery/v2.0/keys \
  --issuer http://127.0.0.1:10050/<tenant-id>/ \
  --issuer http://127.0.0.1:10050/<tenant-id>/v2.0 \
  --audience <registry-audience>
```

- **Workbench UI Registry Explorer with [Azuniverse](https://github.com/monk-eee/azuniverse):** Export `AZUNIVERSE_ADMIN_URL=http://127.0.0.1:10010` before `azcrate serve` to auto-register into the [Azuniverse Workbench UI](https://github.com/monk-eee/azuniverse#workbench-ui) (`http://127.0.0.1:10010/ui`) — browse repositories, tags, manifests, and layers, inject deterministic faults (`429 Retry-After`, `503`, interrupted streams), and advance `TestClock` in lockstep with Azguard token expiry.
- **One-command multi-service stack:** Pass `--with-azcrate` to the [Azuniverse local stack launcher](https://github.com/monk-eee/azuniverse/blob/main/docs/local-stack.md) (`python3 examples/local-stack/up.py --mode azguard --with-ui --with-azcrate`).

| Product | Azure service | Default ports | Latest |
| --- | --- | --- | --- |
| **[Azuniverse](https://github.com/monk-eee/azuniverse)** | Optional shared host, local CA, `TestClock` fan-out & Workbench `/ui` | `10010` admin/UI, `10011` identity | `v0.3.0` |
| **[Azuifer](https://github.com/monk-eee/azuifer)** | Azure Storage (Blob, Queue, Table, DFS, Files) | `10000`–`10004` data, `10005` admin | `v0.5.2` |
| **[Azcipher](https://github.com/monk-eee/azcipher)** | Azure Key Vault (Secrets, Keys, Certificates) | `10020` HTTPS, `10021` admin | `v0.2.0` |
| **[Azbus](https://github.com/monk-eee/azbus)** | Azure Service Bus (AMQP 1.0, AtomPub, WebSockets) | `10040` AMQP, `10041` HTTP, `10042` admin | `v0.1.2` |
| **[Azguard](https://github.com/monk-eee/azguard)** | Microsoft Entra ID (OIDC, OAuth 2.0, Managed Identity, MISE) | `10050` OIDC, `10051` admin | `v0.1.3` |
| **Azcrate** *(this repo)* | Azure Container Registry (OCI v2 & `/acr/v1/*`) | `10060` HTTPS, `10061` admin | `v0.1.2` |

## Use in CI (GitHub Actions & Azure DevOps)

### GitHub Actions

Pair the pinned CNCF Distribution `3.0.0` service with `ghcr.io/monk-eee/azcrate:0.1.2` (its default `CMD` targets `http://distribution:5000`):

```yaml
jobs:
  test:
    runs-on: ubuntu-latest
    services:
      distribution:
        image: registry:3.0.0
      azcrate:
        image: ghcr.io/monk-eee/azcrate:0.1.2
        ports:
          - 10060:10060
          - 10061:10061
    steps:
      - uses: actions/checkout@v4
      - name: Wait for Azcrate
        run: curl --noproxy 127.0.0.1 --fail --retry 15 --retry-connrefused http://127.0.0.1:10061/readyz
      - name: Run OCI / ACR integration tests
        env:
          ACR_ENDPOINT: https://127.0.0.1:10060
        run: dotnet test
```

### Azure DevOps Pipelines

Run Distribution `3.0.0` and Azcrate side-by-side on Microsoft-hosted Ubuntu agents (`azure-pipelines.yml`):

```yaml
trigger:
  - main

pool:
  vmImage: ubuntu-latest

resources:
  containers:
    - container: distribution
      image: registry:3.0.0
    - container: azcrate
      image: ghcr.io/monk-eee/azcrate:0.1.2
      ports:
        - 10060:10060
        - 10061:10061

services:
  distribution: distribution
  azcrate: azcrate

steps:
  - script: |
      curl --noproxy 127.0.0.1 --fail --retry 15 --retry-connrefused http://127.0.0.1:10061/readyz
    displayName: Wait for Azcrate
  - script: dotnet test
    displayName: Run OCI / ACR integration tests
    env:
      ACR_ENDPOINT: https://127.0.0.1:10060
```

## Default ports

Every port can be overridden via CLI flags (`--port`, `--admin-port`). Tests always use ephemeral port `0`. Data and admin listeners are strictly distinct.

| Port | Role |
| --- | --- |
| `10060` | Azcrate OCI Distribution v2 & ACR data-plane listener (HTTPS by default) |
| `10061` | Azuniverse loopback admin server (`/healthz`, `/readyz`, `/status`, `/metrics`, `/requests`, opt-in `/faults`, `/clock`) |

## Workspace crates

| Crate | Responsibility |
| --- | --- |
| [`azcrate-oci`](crates/azcrate-oci/README.md) | Transport-independent (`axum`/`tokio`-free), zero-`unsafe` OCI/ACR protocol contracts, URL rewriting, seed schema, access classification, and container ownership validation |
| [`azcrate`](crates/azcrate/README.md) | Streaming OCI/ACR facade binary and library on `azuniverse-* =0.3.0` (`arty`, ring-only TLS, faults, identity, bounded seeding, and optional `up`/`down` launcher) |

## Run checks locally

```sh
cargo fmt --all -- --check
cargo clippy --locked --workspace --all-targets --all-features -- -D warnings
cargo test --locked --workspace --all-features
cargo deny --all-features --locked check
```

Repository audits (Python 3.11+, stdlib only):

```sh
uv run scripts/audit-docs.py
uv run scripts/audit-file-size.py
uv run scripts/audit-packages.py
uv run scripts/test_audits.py
```

FSTOP source pack check (offline):

```sh
fstop pack check fstop --json
```

## Project docs

| Start here | What you'll find |
| --- | --- |
| [Product specification](docs/specs/azcrate.md) | Architecture, protocol contracts, streaming bounds, ACR scope, FSTOP/CI deployment, and explicit non-goals |
| [Control experiment report](docs/control-experiment.md) | Pinned Distribution `3.0.0` + ORAS `v1.2.3` measurements, missing behaviors, and platform compatibility matrix |
| [Architecture decision records](docs/adr.d/README.md) | Design decisions, alternatives, consequences, and falsifiable verification criteria |
| [Onboarding](ONBOARDING.md) | Workspace layering, runtime model, and local development guide |
| [Contributing](CONTRIBUTING.md) | Validation commands, DCO sign-off, and PR checklist |
| [Agent instructions](AGENTS.md) | Rust, safety, Oxidizer/`arty`, and governance rules |
| [Changelog](CHANGELOG.md) | Release history and milestones |
| [Security policy](SECURITY.md) | Threat boundary and private vulnerability reporting |
| [Code of conduct](CODE_OF_CONDUCT.md) | Community standards and reporting |

Licensed under either the [MIT License](LICENSE-MIT) or the [Apache License 2.0](LICENSE-APACHE), at your option.
