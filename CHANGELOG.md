# Changelog

All notable changes to Azcrate are documented in this file.

## [Unreleased]

### Added

- Initial `v0.1.0` two-crate workspace (`azcrate-oci` and `azcrate`) pinned to `azuniverse-* =0.2.1` and `arty`.
- Recorded backend-only control experiment verifying CNCF Distribution `3.0.0` with ORAS `v1.2.3`.
- Streaming OCI Distribution v2 facade (`GET /v2/`, manifests, blobs with `206`/`416` ranges, monolithic and chunked uploads, `tags/list`, strict backend-only `Location`/`Link` rewriting, hop-by-hop & credential header stripping) verified at 2–3 MiB RSS delta on a 256 MiB layer transfer.
- Azure Container Registry data-plane subset (`GET /acr/v1/_catalog`, `/_tags`, `/_tags/{ref}`, `/_manifests`, `/_manifests/{digest}`) with `n`/`last`/`Link` pagination and explicit `501 UNSUPPORTED` errors.
- Opt-in deterministic fault injection (`429 Retry-After`, `503`, interrupted mid-stream download) and opt-in local identity (Basic + Azguard/JWKS reader/writer RBAC with `TestClock` expiry).
- Bounded TOML `[[artifact]]` seeding via `azuniverse-seed` with pre-upload SHA-256 verification, idempotency, and pinned-tag conflict protection.
- Optional shell-free `azcrate up` / `azcrate down` launcher probing Podman then Docker with strict owner-ID verification.
- Declarative FSTOP pack (`fstop/pack.yaml`), Smokey suite (`smokey/suite.yaml`), distroless `Dockerfile`, and CI live integration lane against pinned Distribution `3.0.0` and ORAS `v1.2.3`.
