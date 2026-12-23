# Changelog

All notable changes to Azcrate are documented in this file.

## [Unreleased]

### Security

- **The registry listener refuses requests from other websites.** It checks the `Host` and `Origin` headers before authentication and before anything is sent to the upstream registry. Everyone who runs Azcrate 0.1.2 or earlier should upgrade.
- **Deletes are no longer passed on to the upstream registry by default.** This protects a shared or real registry from a delete that was meant for a local copy. It applies with authentication on or off.

### Upgrade notes

- **Changed default:** deleting a manifest, tag or blob now gets `405 UNSUPPORTED` unless you start Azcrate with `--allow-upstream-deletes` or set `AZCRATE_ALLOW_UPSTREAM_DELETES=true`. Azcrate keeps no content of its own, so this includes a registry container you started yourself and named with `--registry`. A backend started with `azcrate up` needs no setting when `azcrate serve` uses the same `--location`. The Delete button in the Azuniverse Registry Explorer follows the same rule. Pushes, moving a tag and cancelling an upload work as before.
- These work without any setting: `localhost`, any IP address, names without a dot (container and Compose service names), names ending in `.localhost`, `.internal`, `.local`, `.invalid` or `.test` (including `host.docker.internal` and `host.containers.internal`), `*.azurecr.io`, and the names in `--external-origin` and `--tls-host`.
- Any other host name now gets `403 DENIED`. If you reach Azcrate through one, start it with `--allow-host <name>` (repeatable) or set `AZCRATE_ALLOW_HOST` (comma-separated). This includes names that are only in your own `--tls-cert` or `--tls-pfx` certificate.
- A web page on another address, such as a registry browser on `http://localhost:8080`, also gets `403 DENIED`. Add its host name with `--allow-host localhost`. Docker, Podman, ORAS, Helm, crane and the Azure SDKs are not affected.
- A missing, repeated or malformed `Host` gets `400 DENIED`.
- Library users: `ServerOptions` has new `allow_hosts` and `allow_upstream_deletes` fields.

## [0.1.2] - 2026-12-18

- **Live `--jwks-url` auto-refresh**: `--auth jwks` now accepts `--jwks-url <URL>` (backed by `azuniverse_identity::RemoteJwksValidator`) to auto-refresh across Azguard key rotations without restarting Azcrate.
- **Azuniverse Workbench UI discovery**: opt-in loopback registration via `AZUNIVERSE_ADMIN_URL` (`POST /discovery/register` + graceful `DELETE /discovery/register/azcrate`) so Azcrate appears live in the Azuniverse `v0.3.0` Registry Explorer.
- **Live Azure ACR evidence replay**: added offline differential replay suite (`crates/azcrate/tests/live_acr_differential.rs`) verifying Azcrate against archived live Azure Container Registry Basic captures.
- **Multi-arch GHCR container publishing**: `release.yml` and `Dockerfile` (`prebuilt` stage + distroless `HEALTHCHECK`) now build, push, and attest `linux/amd64` + `linux/arm64` images at `ghcr.io/monk-eee/azcrate:0.1.2`.

## [0.1.1] - 2026-12-18

- **Azuniverse `0.3.0` + Oxidizer lockstep**: upgraded all 8 `azuniverse-*` platform crate pins from `=0.2.1` to `=0.3.0` (Oxidizer `arty 0.8`, `anyspawn 0.13`, `bytesbuf 0.16`, `fetch 0.23`, `tick 0.11`, `observed 0.32`).
- **Release channels & hygiene**: documented GitHub Releases, crates.io (`cargo install azcrate --locked`), and Homebrew (`brew install monk-eee/tap/azcrate`) installation paths, added the push-scoped Release badge, and ignored local `.env` files in `.gitignore`.

## [0.1.0] - 2026-12-18

- **Streaming OCI Distribution v2 facade** on `azuniverse-* =0.2.1` and `arty` fronting a digest-pinned CNCF Distribution `3.0.0` backend, with zero full-layer buffering (2–3 MiB RSS delta on a 256 MiB transfer), default trusted HTTPS via `azuniverse-tls`, strict backend-only `Location`/`Link` rewriting, and zero client credential forwarding.
- **Azure Container Registry data-plane subset** (`/acr/v1/_catalog`, `/_tags`, `/_tags/{ref}`, `/_manifests`, `/_manifests/{digest}`) with percent-encoded nested repository/digest decoding, `configMediaType`, `docker-distribution-api-version: registry/2.0`, pagination, and explicit `400`/`501 UNSUPPORTED` errors without fabricating timestamps or writable attributes — verified live against unmodified `.NET 10` `Azure.Containers.ContainerRegistry 1.2.0`, ORAS `v1.2.3`, ordinary Docker image push/pull, and 10 sanitized live-Azure ACR captures.
- **Deterministic faults, opt-in local identity, and bounded seeding**: loopback `/faults` (`429 Retry-After`, `503`, interrupted mid-stream downloads with clean digest recovery), Basic and Azguard/JWKS reader/writer RBAC with `TestClock` expiry, and idempotent `azuniverse-seed` TOML artifact seeding with SHA-256 verification and pinned-tag conflict protection.
- **Operations & packaging**: shell-free `azcrate up`/`down [--clean]` launcher with strict owner-ID verification, declarative FSTOP pack (`fstop/pack.yaml`) + Smokey suite (`smokey/suite.yaml`), distroless `Dockerfile`, Bolero parser fuzzing + nightly `quality.yml`, and cross-platform release/Homebrew/crates.io workflows.
