# Onboarding to Azcrate

## Mental model

Azcrate is a thin, streaming Rust facade in front of a pinned CNCF **Distribution `3.0.0`** OCI registry:

```text
ORAS / OCI client / Podman / Docker / Azure SDK
                | HTTPS (default via azuniverse-tls)
        azcrate serve (10060 data | 10061 admin) ---- optional local identity
                | private HTTP(S)
     CNCF Distribution 3.0.0 (5000) ---- owned persistent volume
```

- **Distribution** owns blobs, manifests, upload sessions, tags, persistence, and garbage collection.
- **Azcrate** adds ACR data-plane endpoints (`/acr/v1/_catalog`, `/_tags`, `/_manifests`), deterministic faults (`429 Retry-After`, `503`, mid-stream download interruption), opt-in local identity (Basic and Azguard/JWKS + `TestClock` expiry), bounded TOML artifact seeding, and shared Azuniverse admin/health/metrics surfaces.
- **`azcrate serve`** connects to one fixed private backend and never touches a container engine socket.
- **`azcrate up` / `azcrate down`** is an optional local convenience CLI that probes Podman then Docker, launches a digest-pinned Distribution container with strict owner-ID labels, and removes only proven owned resources.

## Workspace layout

| Path | Role |
| --- | --- |
| [`crates/azcrate-oci`](crates/azcrate-oci/README.md) | Pure protocol library (no `tokio`/`axum`): OCI validation, `map_location`/`map_link`, hop-by-hop filtering, ACR models & pagination, seed schema, RBAC scope classification, container ownership validation |
| [`crates/azcrate`](crates/azcrate/README.md) | Executable & library on the pinned `azuniverse-*` crates: `arty` HTTP/HTTPS servers, streaming Hyper proxy (`registry.rs`), ACR handlers (`acr_handler.rs`), faults & identity (`access.rs`), seed runner (`seed_runner.rs`), and shell-free launcher (`launcher_exec.rs`) |
| [`crates/azcrate/tests`](crates/azcrate/tests/oci_conformance.rs) | Offline + optional live OCI conformance, 256 MiB streaming RSS proof, ACR/faults/identity, and seeding/readiness integration tests |
| [`fstop/`](fstop/pack.yaml) & [`smokey/`](smokey/suite.yaml) | Declarative FSTOP v1 pack and Smokey startup smoke suite |
| [`docs/`](docs/specs/azcrate.md) | Product specification, control experiment report, and ADRs |

## First local run

```sh
cargo test --locked --workspace --all-features
```

To run the live OCI + ACR conformance test against a local Distribution `3.0.0` container:

```sh
AZCRATE_LIVE_REGISTRY=http://127.0.0.1:5000 \
  cargo test --locked -p azcrate --test oci_conformance \
  live_distribution_backend_and_facade_conformance_when_configured -- --nocapture
```
