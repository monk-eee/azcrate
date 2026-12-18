# azcrate

Standalone Rust binary and library providing local Azure Container Registry (ACR) and OCI Distribution compatibility on top of [Azuniverse](https://github.com/monk-eee/azuniverse) and a pinned CNCF Distribution backend.

## Capabilities

- **Streaming OCI Distribution v2 facade** (`/v2/...`) with zero full-layer buffering, raw path/query fidelity, backend-owned `Location`/`Link` rewriting, hop-by-hop header stripping, range preservation (`206`/`416`), and cancellation propagation.
- **Azure Container Registry data API subset** (`/acr/v1/_catalog`, `/acr/v1/{name}/_tags`, `/acr/v1/{name}/_manifests`) matching `Azure.Containers.ContainerRegistry` wire contracts without fabricating timestamps or writable attributes.
- **Deterministic fault injection** (`429 Retry-After`, `503`, interrupted mid-stream downloads) via `azuniverse-faults`.
- **Opt-in local identity policy** (`off`, `basic`, `jwks` / Azguard) with separate reader/writer authorization and `TestClock` token expiry via `azuniverse-identity` and `azuniverse-clock`.
- **Bounded TOML artifact seeding** via `azuniverse-seed` with pre-upload SHA-256 validation, idempotent re-runs, and pinned-tag conflict protection.
- **Optional managed local launcher** (`azcrate up` / `azcrate down`) probing Podman then Docker with strict owner-ID verification and no global prune.

Licensed under either the [MIT License](LICENSE-MIT) or the [Apache License 2.0](LICENSE-APACHE), at your option.
