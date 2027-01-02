# Working on Azcrate

> Azcrate provides local Azure Container Registry (ACR) data-plane compatibility,
> deterministic faults, and opt-in local identity on top of [Azuniverse](https://github.com/monk-eee/azuniverse)
> and a pinned CNCF Distribution backend — without duplicating a blob store or
> adding pass-through wrappers.

Read the [product specification](docs/specs/azcrate.md),
[control experiment report](docs/control-experiment.md), and
[ADR index](docs/adr.d/README.md) before changing architecture, streaming
transport, ACR wire contracts, seeding, identity, or launcher ownership rules.

## Architecture and boundaries

- Dependencies point strictly downward: `azcrate` -> `azcrate-oci`
  (transport-independent, no `axum`/`tokio`) and `azcrate` -> `azuniverse-*`.
- Call published `azuniverse-*` crates (exact pins in `Cargo.toml`) directly (`azuniverse_runtime::boot`,
  `azuniverse_runtime::serve_arty`, `azuniverse_clock`, `azuniverse_faults`,
  `azuniverse_identity`, `azuniverse_seed`, `azuniverse_tls`, `azuniverse_trace`).
  Do not add thin wrapper layers.
- Never implement a blob store or inspect Docker/Podman storage internals.
- `azcrate serve` must never invoke a container engine, mount a daemon socket,
  or delete backend data.
- Keep `Cargo.toml` on exact published crates.io versions (never git dependencies).

## Rust, Oxidizer, and safety

- Pinned toolchain in [rust-toolchain.toml](rust-toolchain.toml) (`1.101.0`,
  Rust 2024 edition, MSRV `1.101`), committed `Cargo.lock`, and [deny.toml](deny.toml).
- `#![forbid(unsafe_code)]`, `clippy::unwrap_used = "deny"`, and
  `clippy::expect_used = "deny"` outside tests in every crate. Never use
  `panic!()` or `todo!()` on normal execution paths.
- Boot `azcrate` with `azuniverse_runtime::boot::block_on_with` (`arty`
  across all cores, `MonitorPolicy::disabled()` by default) and serve HTTP/HTTPS
  with `azuniverse_runtime::serve_arty`. Never spawn listeners on `axum::serve`.
- Stream OCI layers end-to-end with Hyper + Axum; never buffer a layer into memory.
- Strip hop-by-hop headers and client credentials (`Authorization`, `Cookie`) before
  proxying upstream; translate only backend-owned `Location`/`Link` URLs; never
  follow untrusted redirects or expose backend-only hostnames.
- Never fabricate Azure timestamps or writable `changeableAttributes` from bare OCI metadata.
- Source files at 1,000–1,999 lines are an informational watch band; 2,000+ is a
  hard failure ([audit-file-size.py](scripts/audit-file-size.py)).

## Local safety and validation

- Bind `127.0.0.1` by default and default `serve` to trusted HTTPS.
  Refuse `--test-clock` and `--fault-injection` on non-loopback binds.
- Never check in PowerShell scripts; keep scripts portable Python (stdlib only,
  run via `uv run`).
- Do not publish company artifacts, names, credentials, or private registry
  addresses in examples, fixtures, recordings, or issues.
- Run the full merge gate before finishing:

```sh
cargo fmt --all -- --check
cargo clippy --locked --workspace --all-targets --all-features -- -D warnings
cargo test --locked --workspace --all-features
cargo deny --all-features --locked check
uv run scripts/audit-docs.py
uv run scripts/audit-file-size.py
uv run scripts/audit-packages.py
uv run python -m unittest discover -s scripts -p "test_*.py"
uv run python -m unittest discover -s packaging -p "test_*.py"
uv run python -m unittest discover -s tests/differential -p "test_*.py"
```

See [CONTRIBUTING.md](CONTRIBUTING.md) for DCO sign-off and PR checklists.
