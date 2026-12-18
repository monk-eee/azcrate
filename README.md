# Azcrate

<p align="center">
  <img src="assets/azcrate_logo.jpg" alt="Azcrate logo" width="360">
</p>

[![CI](https://github.com/monk-eee/azcrate/actions/workflows/ci.yml/badge.svg?branch=main&event=push)](https://github.com/monk-eee/azcrate/actions/workflows/ci.yml)
[![Release](https://github.com/monk-eee/azcrate/actions/workflows/release.yml/badge.svg?event=push)](https://github.com/monk-eee/azcrate/actions/workflows/release.yml)
[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue)](LICENSE-MIT)

**A standalone Rust local Azure Container Registry (ACR) and OCI compatibility facade built on [Azuniverse](https://github.com/monk-eee/azuniverse).**

Push synthetic tool bundles with ORAS, resolve tags to immutable digests, pull exact bytes from private build containers, use ordinary images with Podman or Docker, exercise ACR data-plane APIs (`/acr/v1/_catalog`, `/_tags`, `/_manifests`), inject deterministic faults (`429 Retry-After`, `503`, interrupted mid-stream downloads), and test opt-in local identity (Basic or Azguard JWKS with `TestClock` expiry) without contacting Azure.

Azcrate delegates content-addressed storage, upload sessions, and garbage collection to a pinned CNCF **Distribution `3.0.0`** backend (`Apache-2.0`). It does **not** reimplement a blob store, inspect engine internals, or require a container engine socket when running `azcrate serve`.

> Personal open-source project. Not affiliated with, endorsed by, or supported by Microsoft. "Azure" and "Azure Container Registry" are used only to describe wire compatibility. **Never publish company artifacts, credentials, or private registry addresses into examples, fixtures, or issues.**

## Status

**[`v0.1.2`](https://github.com/monk-eee/azcrate/releases/tag/v0.1.2) published (`azcrate-oci` and `azcrate` on [crates.io](https://crates.io/crates/azcrate), Homebrew `monk-eee/tap/azcrate`, multi-arch `ghcr.io/monk-eee/azcrate`, and 6 signed native binaries on GitHub Releases).**

- **Control experiment verified**: CNCF Distribution `3.0.0` (`docker.io/library/registry@sha256:6c5666b861f3505b116bb9aa9b25175e71210414bd010d92035ff64018f9457e`) passed live ORAS `v1.2.3` push, tag-to-digest resolution, tag move + immutable old-digest pull, nested repositories, and negative checks. See the [control experiment report](docs/control-experiment.md).
- **Streaming OCI Distribution v2 facade**: Zero full-layer buffering between Axum and Hyper on `arty` workers. Measured **2–3 MiB RSS delta** while streaming a 256 MiB layer (budget: `< 64 MiB`). Preserves raw paths, opaque upload query state, `Range` (`206`/`416`), `ETag`, `Docker-Content-Digest`, `HEAD` semantics, and negotiated media types; strips hop-by-hop headers and client credentials; rewrites only backend-owned `Location`/`Link` URLs.
- **ACR data-plane API subset**: `GET /acr/v1/_catalog`, `GET /acr/v1/{name}/_tags`, `GET /acr/v1/{name}/_tags/{reference}`, `GET /acr/v1/{name}/_manifests`, and `GET /acr/v1/{name}/_manifests/{digest}` with percent-encoded nested repository/digest support, `configMediaType`, `docker-distribution-api-version: registry/2.0`, `n`/`last`/`Link` pagination, and explicit `400`/`501 UNSUPPORTED` for unimplemented mutations. Never fabricates Azure timestamps or writable `changeableAttributes`. Verified against unmodified `.NET 10` `Azure.Containers.ContainerRegistry 1.2.0` ([SDK spike](tests/acr-sdk-spike/Program.cs)) and 10 sanitized live-Azure ACR captures ([differential evidence](tests/differential/evidence/azure-acr-live.md)).
- **Deterministic faults & opt-in local identity**: Loopback `/faults` rules (`429 Retry-After`, `503`, interrupted download with clean digest recovery) via `azuniverse-faults`, plus opt-in Basic and Azguard/JWKS reader/writer RBAC (`--jwks-file` or live auto-refreshing `--jwks-url` across key rotations) with `TestClock` expiry via `azuniverse-identity`.
- **Azuniverse host & Workbench UI discovery**: Automatically registers with a supervising `azuniverse` host when `AZUNIVERSE_ADMIN_URL` is set (`POST /discovery/register` + graceful deregistration), surfacing repositories, tags, and manifests in the Azuniverse Workbench UI Registry Explorer.
- **Bounded artifact seeding**: TOML `[[artifact]]` seeding via `azuniverse-seed` with symlink containment, pre-upload SHA-256 verification, idempotency, pinned-tag conflict protection, and distinct file/manifest digest receipts.
- **FSTOP pack, CI live integration & quality pipelines**: Declarative [`fstop/pack.yaml`](fstop/pack.yaml) + [`smokey/suite.yaml`](smokey/suite.yaml) verified offline with `fstop pack check`, a required live Distribution `3.0.0` + ORAS `v1.2.3` + `.NET` ACR SDK + Docker image CI job in [`.github/workflows/ci.yml`](.github/workflows/ci.yml), nightly Bolero parser fuzzing & scoped `cargo-mutants` in [`.github/workflows/quality.yml`](.github/workflows/quality.yml), and release/crates.io workflows in [`.github/workflows/release.yml`](.github/workflows/release.yml) and [`.github/workflows/publish-crates.yml`](.github/workflows/publish-crates.yml).

## Quick start

Install via Homebrew, crates.io, or GHCR:

```sh
brew install monk-eee/tap/azcrate
# or
cargo install azcrate --locked
# or multi-arch distroless container (fronting a private Distribution backend)
docker run --rm -p 127.0.0.1:10060:10060 -p 127.0.0.1:10061:10061 ghcr.io/monk-eee/azcrate:0.1.2 serve --registry http://host.docker.internal:5000 --bind 0.0.0.0
```

Run `azcrate serve` against an existing private Distribution backend on the Azuniverse `10060` port block (defaults to trusted HTTPS with a local CA generated in `--location/azcrate-ca.pem`):

```sh
cargo run --locked -p azcrate --bin azcrate -- serve \
  --registry http://127.0.0.1:5000 \
  --bind 127.0.0.1 \
  --port 10060 \
  --admin-port 10061 \
  --location ./data
```

Check process liveness vs. upstream + seed readiness on the separate admin listener:

```sh
curl http://127.0.0.1:10061/healthz
curl http://127.0.0.1:10061/readyz
curl http://127.0.0.1:10061/status
```

For isolated local development without TLS, pass `--allow-insecure-http` explicitly.

Optional managed backend convenience (probes Podman then Docker, pins Distribution `3.0.0` by digest, owns only resources it creates):

```sh
azcrate up --engine auto --location ./data
azcrate down --location ./data
azcrate down --location ./data --clean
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
