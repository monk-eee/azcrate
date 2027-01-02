# Backend-Only Control Experiment Report

**Date:** 18 December 2026

Before placing Azcrate on the data path, we executed a live backend-only control experiment against a pinned **CNCF Distribution `3.0.0`** registry using **Podman `6.2.1`** and **ORAS `v1.2.3`** inside an isolated private container network.

## Pinned backend and client versions

| Artifact | Version | Immutable digest | License | Architectures |
| --- | --- | --- | --- | --- |
| CNCF Distribution (`docker.io/library/registry`) | `3.0.0` (rev `f83883590f5afda69afafbc5aaa5fde3686f47cf`) | `sha256:6c5666b861f3505b116bb9aa9b25175e71210414bd010d92035ff64018f9457e` (index)<br>`sha256:5b12b22f21522fe69443079df04c0f3f42cb9977857f3c20404386652a6c6d8e` (`linux/amd64`)<br>`sha256:832ef18332f0dde1edff9b45d796231c68f9b9108cf91acb5e6fac450b8fbdcb` (`linux/arm64/v8`) | `Apache-2.0` | `linux/amd64`, `linux/arm64/v8`, `linux/arm/v6`, `linux/arm/v7`, `linux/ppc64le`, `linux/riscv64`, `linux/s390x` |
| ORAS CLI (`ghcr.io/oras-project/oras`) | `v1.2.3` | `sha256:63266a046d1cf5ebebb1461733ed7548148f122e0d422096e177cfa70b521cb1` (index)<br>`sha256:60acaf26092935c452436c865ede9ad8dcd181b6feff961eac8af05311e64ad8` (`linux/amd64`) | `Apache-2.0` | `linux/amd64`, `linux/arm64`, `linux/arm/v7`, `linux/s390x` |

Because Distribution `3.0.0` passed all OCI Distribution v2 and ORAS requirements cleanly, evaluating Zot was unnecessary.

## Control experiment results (bare Distribution `3.0.0`)

| Check | Result | Recorded evidence |
| --- | --- | --- |
| `GET /v2/` | Passed | HTTP `200`, `Docker-Distribution-Api-Version: registry/2.0` |
| Nested repo ORAS push (`demo/tools/bundle:1.0.0`) | Passed | File SHA-256 `c38de0f6bc4e0837a288fb2162a012e8be20e9177f698577b48eda4ce2035e20` -> manifest digest `sha256:2a1542bb2c583c41f3160b1d8c447d9ad783caa6f5f1a9ec0dd066e10face354` |
| Tag move (`1.0.0` -> v2) | Passed | New file SHA-256 `25f0a0497f07027dd5c100faedb49603b6e4d7d817a151c9a40c71feb8f41c0e` -> manifest digest `sha256:50d5bd29be91e8bd3053a560474b13a7b16940163c1e113f9dfb47b106ec91ef` |
| Immutable pull of old digest from separate private container | Passed | Pulled `tool-v1.bin` SHA-256 matched original `c38de0f6...` byte-for-byte (`MATCH=True`) |
| Missing tag (`demo/tools/bundle:missing`) | Passed | Rejected with `not found` (exit `1`) |
| Unknown/corrupted digest (`sha256:0000...`) | Passed | Rejected with `not found` (exit `1`) |
| `GET /v2/_catalog` & `/v2/demo/tools/bundle/tags/list` | Passed | HTTP `200` returning `demo/tools/bundle` and `["1.0.0"]` |
| `GET /acr/v1/_catalog` | **Missing** | HTTP `404` |
| `GET /acr/v1/{name}/_tags` | **Missing** | HTTP `404` |
| `GET /acr/v1/{name}/_manifests` | **Missing** | HTTP `404` |
| Deterministic faults (`429/Retry-After`, `503`, mid-stream reset) | **Missing** | Not supported by bare Distribution |
| Opt-in local Azguard/JWKS + `TestClock` RBAC | **Missing** | Not supported by bare Distribution |

## Conclusion justifying Azcrate on the data path

Bare CNCF Distribution `3.0.0` satisfies M1 OCI storage and ORAS mechanics, confirming we must **not** reimplement an image/blob store. Placing Azcrate on the data path is justified specifically to provide:

1. ACR data-plane endpoints (`/acr/v1/_catalog`, `/_tags`, `/_manifests`).
2. Deterministic opt-in fault injection (`429 Retry-After`, `503`, mid-stream download interruption).
3. Opt-in local identity policy (Basic and Azguard/JWKS reader/writer RBAC with `TestClock` expiry).
4. Shared Azuniverse admin readiness/liveness, bounded metrics, local CA TLS, and bounded TOML artifact seeding.

## Platform verification matrix

| Platform / target | Status | Notes |
| --- | --- | --- |
| Windows `x86_64` host + Linux `amd64` Podman 6.2.1 VM (`registry:3.0.0` + `oras:v1.2.3`) | Passed | Unit, integration, 256 MiB streaming RSS (`2–3 MiB` delta), live Distribution `3.0.0` + ORAS `v1.2.3`, and `fstop pack check` verified |
| Linux `amd64` (GitHub Actions `ubuntu-latest`) | Configured in CI | Required `oci-live-integration` + Linux/Windows Rust & audit matrix in [`.github/workflows/ci.yml`](../.github/workflows/ci.yml) and [`rust.yml`](../.github/workflows/rust.yml) |
| Linux `arm64` | Release smoke test only | A release preview builds the `aarch64-unknown-linux-gnu` archive on `ubuntu-22.04-arm` and checks its `--version`, and starts the `linux/arm64` image; the Rust tests and live engine lane don't run on `arm64`. Pinned Distribution `3.0.0` and ORAS `v1.2.3` multi-arch indexes include `linux/arm64` manifests |
| macOS `arm64` / `x86_64` | Configured in CI | `x86_64` (`macos-15-intel`) Rust & audit checks run nightly on `main` and on PRs labelled `mac`; a release preview runs the Rust checks on `macos-15-intel` and the `arm64` archive's tests on `macos-15`; live engine lane untested locally |
