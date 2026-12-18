# Security Policy

## Threat boundary

Azcrate is a **local development and CI compatibility emulator** for OCI Distribution and Azure Container Registry (ACR). It is **not** a production container registry and must never hold production credentials, real tenant tokens, or proprietary artifacts.

Key security invariants enforced by Azcrate:

1. **Loopback and HTTPS defaults**: `azcrate serve` binds `127.0.0.1` and generates a scoped local CA (`azuniverse-tls`) by default. Plain HTTP requires explicit `--allow-insecure-http`.
2. **No credential leakage**: Client `Authorization` and `Cookie` headers are stripped before proxying to the private backend and never recorded in `/requests` or `/metrics`.
3. **No untrusted redirects**: Only backend-owned `Location` and `Link` URLs are rewritten to the configured external origin; unrelated origins and protocol-relative URLs are rejected with `502 Bad Gateway`.
4. **No engine socket in `serve`**: The server process never invokes Docker or Podman. Optional `up`/`down` commands run via argument arrays (never a shell), validate strict owner-ID labels, and never run `prune`.
5. **Memory safety**: `#![forbid(unsafe_code)]` across every crate and ring-only TLS (`deny.toml` denies git/unknown registries and unapproved licenses).

## Reporting a vulnerability

Please do not open a public issue with exploit details or sensitive material. Report security concerns privately through GitHub Security Advisories on the repository.
