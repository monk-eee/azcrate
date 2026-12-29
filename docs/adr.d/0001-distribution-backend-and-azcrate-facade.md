# ADR-0001: Pinned Distribution 3.0.0 backend, streaming Azcrate facade, ACR data subset, and 10060 port block

- **Status:** Accepted
- **Date:** 2026-12-18

## Context

Developers and CI jobs in the Azuniverse ecosystem need a local, offline-capable Azure Container Registry (ACR) and OCI registry for pushing synthetic ORAS tool bundles, pulling by immutable digest from private build containers, testing Docker/Podman image workflows, and exercising ACR data-plane APIs, deterministic faults, and local identity policies without contacting Azure.

A live backend-only control experiment ([control experiment report](../control-experiment.md)) verified that CNCF Distribution `3.0.0` (`Apache-2.0`, pinned by multi-arch OCI index digest `sha256:6c5666b861f3505b116bb9aa9b25175e71210414bd010d92035ff64018f9457e`) passes all OCI Distribution v2 and ORAS `v1.2.3` push/resolve/move-tag/old-digest-pull checks, while lacking `/acr/v1/*` endpoints, deterministic fault injection, opt-in local Azguard/JWKS identity, and Azuniverse admin/seeding integration.

## Decision

1. **Delegate OCI storage to pinned CNCF Distribution `3.0.0`**: Azcrate never implements a custom blob/manifest store or inspects Docker/Podman engine internals.
2. **Two-crate Rust workspace on exact published `azuniverse-*` pins (0.2.1 when decided; the current pin lives in `Cargo.toml`) and `arty`**:
   - `azcrate-oci`: transport-independent (`tokio`/`axum`-free), zero-`unsafe` protocol contracts, `map_location`/`map_link`, hop-by-hop filtering, ACR models/pagination, seed schema, RBAC classification, and container ownership validation.
   - `azcrate`: `arty`-powered streaming Hyper/Axum reverse proxy (zero full-layer buffering), ACR `/acr/v1/...` handlers, `azuniverse-tls` trusted HTTPS default, `azuniverse-faults`, `azuniverse-identity` + `TestClock`, `azuniverse-seed` artifact runner, and optional shell-free `up`/`down` launcher.
3. **Separate data and admin bindings on the `10060` port block**: `10060` for OCI/ACR data traffic (HTTPS by default) and `10061` for loopback admin (`/healthz` process liveness vs. `/readyz` upstream + seed readiness, `/status`, `/metrics`, `/requests`, opt-in `/faults` and `/clock`).
4. **Honest ACR metadata**: Implement `/acr/v1/_catalog`, `/_tags`, `/_tags/{ref}`, `/_manifests`, and `/_manifests/{digest}` without fabricating Azure timestamps or writable `changeableAttributes`; return explicit `400`/`501 UNSUPPORTED` for unimplemented behaviors.
5. **No engine socket in `serve`**: CI and FSTOP own the backend container and run `azcrate serve` as an unprivileged binary.

## Alternatives considered

- **Implement a custom OCI registry in Rust**: Rejected; duplicates battle-tested upload sessions, content-addressed storage, and garbage collection without adding ACR value.
- **Evaluate Zot instead of Distribution**: Deferred; CNCF Distribution `3.0.0` passed the control experiment on the first run with Apache-2.0 licensing and 7 Linux architectures.
- **Buffer proxied bodies through `azuniverse-http`**: Rejected for OCI layers because `azuniverse-http` enforces bounded whole-body limits designed for small JSON/JWKS payloads, not 256 MiB+ streaming layers.

## Consequences

- Layer transfers stream directly between Axum and Hyper with backpressure; measured 256 MiB RSS delta is 2–3 MiB (target `< 64 MiB`).
- `azcrate serve` works identically in CI service-container jobs, FSTOP packs, and standalone developer setups with zero container-engine socket exposure.
- Because bare OCI metadata carries no Azure creation timestamps or write-lock flags, callers requiring timestamp sorting (`orderby=timedesc`) or writable attribute mutations receive explicit unsupported errors until a reconciled metadata store is specified.

## Verification criteria

- `cargo fmt --all -- --check`, `cargo clippy --locked --workspace --all-targets --all-features -- -D warnings`, `cargo test --locked --workspace --all-features`, and `cargo deny --all-features --locked check` all pass.
- `streaming_256_mib_layer_keeps_rss_growth_under_64_mib` transfers 256 MiB through Azcrate with verified SHA-256 and measured RSS delta `< 64 MiB`.
- Live Distribution `3.0.0` + ORAS `v1.2.3` integration tests pass through Azcrate HTTPS with scoped CA trust (locally and in `.github/workflows/ci.yml`).
- `fstop pack check fstop --json` returns `outcome: succeeded` with zero warnings.
- `uv run scripts/audit-docs.py`, `audit-file-size.py`, `audit-packages.py`, and `test_audits.py` all pass.
