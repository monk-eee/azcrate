# azcrate-oci

Transport-independent, zero-`unsafe` OCI Distribution and Azure Container Registry (ACR) data-plane protocol contracts for [Azcrate](https://github.com/monk-eee/azcrate).

## Responsibilities

- OCI Distribution path/digest/repository validation, media types, and standard error envelopes.
- Strict backend-owned `Location` and `Link` URL rewriting that preserves opaque upload state while rejecting untrusted origins.
- RFC 9110 hop-by-hop header filtering.
- Azure Container Registry (`/acr/v1/_catalog`, `/acr/v1/{name}/_tags`, `/acr/v1/{name}/_manifests`) response models, pagination, sorting, and explicit unsupported-operation errors.
- Bounded TOML artifact seed schema and pre-upload SHA-256 verification.
- Pure OCI/ACR access-scope classification (reader vs. writer) and managed container-engine ownership checks.

This crate has no `tokio` or `axum` runtime dependencies.

Licensed under either the [MIT License](LICENSE-MIT) or the [Apache License 2.0](LICENSE-APACHE), at your option.
