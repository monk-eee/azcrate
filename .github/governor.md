# Azcrate governor rules

The [configuration](governor.json) extends the installed multi-agent governor
for Azcrate.

## Architecture and evidence boundaries

- Never implement a custom blob store or inspect Docker/Podman internal storage.
- `azcrate serve` must never mount or invoke a container engine socket.
- Stream OCI layers end-to-end with zero full-layer buffering (`< 64 MiB` RSS
  delta on 256 MiB transfer).
- Never fabricate Azure timestamps or writable `changeableAttributes` from bare
  OCI metadata; return explicit `400`/`501 UNSUPPORTED`.
- Never include company artifacts, credentials, or private registry addresses
  in examples, fixtures, recordings, or issues.

## Structure, documentation, and CI

- Keep `azcrate-oci` transport-independent (`tokio`/`axum`-free) and keep all
  crates `#![forbid(unsafe_code)]` with `unwrap_used`/`expect_used` denied.
- Keep `fstop/pack.yaml` declarative and verified offline with
  `fstop pack check fstop --json`.
- Require `Live OCI, ACR, and ORAS integration (Distribution 3.0.0)` and the
  Linux/Windows Rust/audit checks on `main`; macOS checks run nightly on `main`,
  on PRs labelled `mac`, and in the Rust checks of a release preview.
