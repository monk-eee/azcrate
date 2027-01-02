# Azcrate

<p align="center">
  <img src="assets/azcrate_logo.jpg" alt="Azcrate logo" width="360">
</p>

[![CI](https://github.com/monk-eee/azcrate/actions/workflows/ci.yml/badge.svg?branch=main&event=push)](https://github.com/monk-eee/azcrate/actions/workflows/ci.yml)
[![Release](https://github.com/monk-eee/azcrate/actions/workflows/release.yml/badge.svg?event=push)](https://github.com/monk-eee/azcrate/actions/workflows/release.yml)
[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue)](LICENSE-MIT)

**A standalone Rust local Azure Container Registry (ACR) and OCI compatibility facade built on [Azuniverse](https://github.com/monk-eee/azuniverse).**

Push synthetic tool bundles with ORAS, resolve tags to immutable digests, pull exact bytes from private build containers, use ordinary images with Podman or Docker, exercise ACR data-plane APIs (`/acr/v1/_catalog`, `/_tags`, `/_manifests`), inject deterministic faults (`429 Retry-After`, `503`, interrupted mid-stream downloads), and test opt-in local identity (Basic or Azguard JWKS with `TestClock` expiry) without contacting Azure. Azcrate runs completely standalone without an Azuniverse host process.

Azcrate delegates content-addressed storage, upload sessions, and garbage collection to a pinned CNCF **Distribution `3.0.0`** backend (`Apache-2.0`). It does **not** reimplement a blob store, inspect engine internals, or require a container engine socket when running `azcrate serve`.

[Standalone usage](#standalone-usage) | [Interoperability & Azuniverse](#interoperability-with-azuniverse) | [GitHub Actions & Azure DevOps CI](#use-in-ci-github-actions--azure-devops) | [Default ports](#default-ports) | [Status](#status) | [Project docs](#project-docs)

> Personal open-source project. Not affiliated with, endorsed by, or supported by Microsoft. "Azure" and "Azure Container Registry" are used only to describe wire compatibility. **Never publish company artifacts, credentials, or private registry addresses into examples, fixtures, or issues.**

## Status

**Published releases are on the [latest release page](https://github.com/monk-eee/azcrate/releases/latest), which lists that release's native binaries and container image. For the installs that release offers, read the README it shipped with: open the release's tag from that page, or choose it on the [tags page](https://github.com/monk-eee/azcrate/tags).** Image tags in the examples below are the version in [`Cargo.toml`](Cargo.toml). Until that version has its own release page, it is the target of the next release and not yet published, so use the latest release's version with the examples in its own README, because flags can differ between versions.

- **Control experiment verified**: CNCF Distribution `3.0.0` (`docker.io/library/registry@sha256:6c5666b861f3505b116bb9aa9b25175e71210414bd010d92035ff64018f9457e`) passed live ORAS `v1.2.3` push, tag-to-digest resolution, tag move + immutable old-digest pull, nested repositories, and negative checks. See the [control experiment report](docs/control-experiment.md).
- **Streaming OCI Distribution v2 facade**: Zero full-layer buffering between Axum and Hyper on `arty` workers. Measured **2–3 MiB RSS delta** while streaming a 256 MiB layer (budget: `< 64 MiB`). Preserves raw paths, opaque upload query state, `Range` (`206`/`416`), `ETag`, `Docker-Content-Digest`, `HEAD` semantics, and negotiated media types; strips hop-by-hop headers and client credentials; rewrites only backend-owned `Location`/`Link` URLs.
- **ACR data-plane API subset**: `GET /acr/v1/_catalog`, `GET /acr/v1/{name}/_tags`, `GET /acr/v1/{name}/_tags/{reference}`, `GET /acr/v1/{name}/_manifests`, and `GET /acr/v1/{name}/_manifests/{digest}` with percent-encoded nested repository/digest support, `configMediaType`, `docker-distribution-api-version: registry/2.0`, `n`/`last`/`Link` pagination, and explicit `400`/`501 UNSUPPORTED` for unimplemented mutations. Never fabricates Azure timestamps or writable `changeableAttributes`. Verified against unmodified `.NET 10` `Azure.Containers.ContainerRegistry 1.2.0` ([SDK spike](tests/acr-sdk-spike/Program.cs)) and 10 sanitized live-Azure ACR captures ([differential evidence](tests/differential/evidence/azure-acr-live.md)).
- **Deterministic faults & opt-in local identity**: Loopback `/faults` rules (`429 Retry-After`, `503`, interrupted download with clean digest recovery) via `azuniverse-faults`, plus opt-in Basic and Azguard/JWKS reader/writer RBAC (`--jwks-file` or live auto-refreshing `--jwks-url` across key rotations) with `TestClock` expiry via `azuniverse-identity`.
- **Azuniverse host & Workbench UI discovery**: Automatically registers with a supervising `azuniverse` `0.4.0` or later host when `AZUNIVERSE_ADMIN_URL` and the host's admin token are set (`POST /discovery/register` + graceful deregistration), surfacing repositories, tags, and manifests in the Azuniverse Workbench UI Registry Explorer.
- **Bounded artifact seeding**: TOML `[[artifact]]` seeding via `azuniverse-seed` with symlink containment, pre-upload SHA-256 verification, idempotency, pinned-tag conflict protection, and distinct file/manifest digest receipts.
- **FSTOP pack, CI live integration & quality pipelines**: Declarative [`fstop/pack.yaml`](fstop/pack.yaml) + [`smokey/suite.yaml`](smokey/suite.yaml) verified offline with `fstop pack check`, a required live Distribution `3.0.0` + ORAS `v1.2.3` + `.NET` ACR SDK + Docker image CI job in [`.github/workflows/ci.yml`](.github/workflows/ci.yml), nightly Bolero parser fuzzing & scoped `cargo-mutants` in [`.github/workflows/quality.yml`](.github/workflows/quality.yml), and release/crates.io workflows in [`.github/workflows/release.yml`](.github/workflows/release.yml) and [`.github/workflows/publish-crates.yml`](.github/workflows/publish-crates.yml).

## Standalone usage

### Install and start

```sh
# Homebrew (macOS & Linux)
brew install monk-eee/tap/azcrate

# Or crates.io
cargo install azcrate --locked

# Option A: managed Distribution 3.0.0 backend + Azcrate facade (Probes Podman then Docker)
azcrate up --engine auto --location ./data
# Then run the `azcrate serve` command that it prints.
# Stop and optionally wipe state:
# azcrate down --location ./data --clean
```

Check what you installed. CI runs these against the build and compares the output ([CONTRIBUTING](CONTRIBUTING.md#replaying-documented-commands)):

<!-- replay -->
```console
$ azcrate --version
azcrate [version]
```

<!-- replay -->
```console
$ azcrate --help
Local Azure Container Registry (ACR) and OCI compatibility facade built on Azuniverse

Usage: azcrate [OPTIONS] <COMMAND>

Commands:
  serve        Serve the Azcrate OCI/ACR facade against one fixed private OCI registry backend
  up           Start an owned pinned Distribution backend container (optional local convenience)
  down         Stop and remove only the owned backend container recorded under `--location`
  seed         Apply a bounded TOML artifact seed manifest directly against an OCI registry origin
  status       Query a running Azcrate instance via its admin endpoint
  conformance  Export the canonical Azcrate conformance manifest (`json` or `markdown`)
  help         Print this message or the help of the given subcommand(s)

Options:
...
```

**Option B: bring your own Distribution backend** (defaults to trusted HTTPS with a generated local CA at `./data/azcrate-ca.pem`; pass `--allow-insecure-http` for plaintext local testing):

```sh
docker run -d --rm --name azcrate-dist -p 127.0.0.1:5000:5000 registry:3.0.0
azcrate serve --registry http://127.0.0.1:5000 --location ./data
```

`serve` prints where its listeners are and which file or variable holds the admin token, never the token itself. It starts even when the registry isn't reachable yet: `/healthz` answers, and `/readyz` answers `503` until the registry does.

<!-- replay -->
```console
$ azcrate serve --in-memory --allow-insecure-http --registry http://127.0.0.1:9 &
azcrate data plane: http://127.0.0.1:10060
azcrate admin: http://127.0.0.1:10061
azcrate admin token file: [..]admin-token
$ curl -s http://127.0.0.1:10061/healthz
ok
```

Or run the multi-arch distroless container from GHCR against an existing Distribution backend:

```sh
docker run --rm -p 127.0.0.1:10060:10060 -p 127.0.0.1:10061:10061 \
  ghcr.io/monk-eee/azcrate:0.2.0 \
  serve --registry http://host.docker.internal:5000 --bind 0.0.0.0 --admin-bind same --allow-insecure-http
```

### Verify readiness and push/query artifacts

```sh
curl --noproxy 127.0.0.1 --fail http://127.0.0.1:10061/readyz
curl --noproxy 127.0.0.1 --fail --cacert ./data/azcrate-ca.pem https://127.0.0.1:10060/acr/v1/_catalog
```

### Host names and web pages

Both listeners refuse requests that other websites send. The check runs before authentication.

| How you reach Azcrate | What to set |
| --- | --- |
| The registry (`10060`) by `localhost`, any IP address, a name without a dot such as the Compose service name `azcrate`, a name ending in `.localhost`, `.internal`, `.local`, `.invalid` or `.test`, or a registry name such as `example.azurecr.io` (one part before `.azurecr.io`) | Nothing. Any port works. |
| The registry by a name in `--external-origin`, `--tls-host` or your own `--tls-cert` or `--tls-pfx` certificate | Nothing |
| The registry by any other name, such as `registry.example.com`, `azcrate.my-namespace` in Kubernetes, `azcrate.my-network` in Docker or `example.eastus.data.azurecr.io` | `--allow-host registry.example.com` |
| The registry from a web page on another address, such as a registry browser on `http://localhost:8080` | `--allow-origin http://localhost:8080` |
| The admin listener (`10061`) by `localhost`, `127.0.0.1` or `[::1]` | Nothing. Any port works. |
| The admin listener by IP address or container name, when `--bind` is not loopback | Nothing |
| The admin listener by any other name | `--allow-admin-host admin.example.com` |

Repeat a flag for each value, or use the comma-separated `AZCRATE_ALLOW_HOST`, `AZCRATE_ALLOW_ORIGIN` and `AZCRATE_ALLOW_ADMIN_HOST`. Values are exact, and names have no scheme or port. A wildcard in `--tls-host` or in your certificate covers one label, so only use one for a domain you control. `/healthz` and `/readyz` answer any name.

Registry clients and the Azure SDKs do not send `Origin`, so the web page check does not affect them.

A web page needs more than `--allow-origin` to read replies. On `/v2/`, Azcrate passes on the CORS headers of the upstream registry. It adds none itself, so pages cannot read `/acr/v1/`. If the upstream does not send `Access-Control-Allow-Origin` for that page, the browser hides the reply. For CNCF Distribution, set them under `http.headers` in its configuration.

### What other machines can reach

By default nothing: both listeners are on `127.0.0.1`. `--bind 0.0.0.0` opens the registry to every machine that can reach yours. The checks above keep websites out, but they are not a login. Those machines can then list, pull and push images, unless you turn on `--auth`, and delete them if you set `--allow-upstream-deletes`.

With `--bind 0.0.0.0`, the admin listener stays on `127.0.0.1` and the log says so. Add `--admin-bind same` (or `AZCRATE_ADMIN_BIND=same`) to open it on the `--bind` address too. Other machines then still need the admin token, except for `/healthz` and `/readyz`.

`--fault-injection` and `--test-clock` do not start with `--bind 0.0.0.0`, so other machines cannot change faults or the clock.

A container needs `--bind 0.0.0.0`, and `--admin-bind same` to reach `10061` from outside it; the image's default command sets both. Publish its ports on loopback, as in the example above: `-p 127.0.0.1:10060:10060 -p 127.0.0.1:10061:10061`. If only the registry is needed, leave out the second one. Other containers on the same network can still reach both.

### Admin API token

Every admin route except `/healthz` and `/readyz` needs `Authorization: Bearer <token>`. That includes `/status`, `/metrics`, `/requests`, `/faults` and `/clock`. Without the token, Azcrate answers `401`; a page from another website still gets `403` first.

- **Default:** Azcrate creates a random token in `admin-token` in the `--location` folder on the first start and reuses it. With `--in-memory`, the token goes into a temporary file that is removed on exit. The log names the file, never the token.
- **Your own token:** set `AZCRATE_ADMIN_TOKEN` (32 to 512 visible characters) or `AZCRATE_ADMIN_TOKEN_FILE`, or pass `--admin-token-file`. Set only one variable. For a container, mount a secret file and set `AZCRATE_ADMIN_TOKEN_FILE`; don't bake a token into an image.
- **`azcrate status`** finds the token the same way: pass the same `--location`, or set the same variable. `azcrate status --ready` needs none.

```sh
curl --noproxy 127.0.0.1 --fail -H "Authorization: Bearer $(cat ./data/admin-token)" http://127.0.0.1:10061/status
```

To rotate the token, stop Azcrate, delete `admin-token` and start it again.

### Deletes

Azcrate keeps no content of its own: everything lives in the registry you name with `--registry`. By default it does not pass deletes on to that registry, so a delete against Azcrate cannot remove content from a shared or real one. Azcrate cannot tell a throwaway registry from a real one, and a delete cannot be undone. Clients get `405 UNSUPPORTED` with this reason and the setting to use.

If the registry is yours to change, start Azcrate with `--allow-upstream-deletes` or set `AZCRATE_ALLOW_UPSTREAM_DELETES=true`. `azcrate up` prints a serve command that includes the flag, because it just created that registry for you. Pushes always go through, including one that moves a tag.

### Many requests at once

Azcrate does not limit how many requests run at once, but the operating system limits open files, and each connection counts as one. At that limit new connections fail, clients can get `502`, and Azcrate's log says `Too many open files`. On Linux and macOS, see the limit with `ulimit -n` and raise it in the shell that starts Azcrate, for example `ulimit -n 4096`. For a container, use `docker run --ulimit nofile=4096`. To refuse extra requests with `503` instead, set `--max-concurrent`.

## Interoperability with Azuniverse

Azcrate is part of the **[Azuniverse](https://github.com/monk-eee/azuniverse)** `az*` family (exact `azuniverse-*` pins in [`Cargo.toml`](Cargo.toml)) and composes with the rest of the family over standard Azure/OCI protocols:

- **Entra ID RS256 OAuth + reader/writer RBAC with [Azguard](https://github.com/monk-eee/azguard):** Point Azcrate at Azguard's live JWKS URL so OCI/ACR clients authenticate with RS256 tokens and auto-refresh across key rotations without restarts:

```sh
azcrate serve \
  --registry http://127.0.0.1:5000 \
  --location ./data \
  --auth jwks \
  --jwks-url http://127.0.0.1:10050/contoso.local/discovery/v2.0/keys \
  --issuer http://127.0.0.1:10050/<tenant-id>/ \
  --issuer http://127.0.0.1:10050/<tenant-id>/v2.0 \
  --audience <registry-audience>
```

- **Workbench UI Registry Explorer with [Azuniverse](https://github.com/monk-eee/azuniverse):** Export `AZUNIVERSE_ADMIN_URL=http://127.0.0.1:10010` and the host's admin token (`AZUNIVERSE_ADMIN_TOKEN` or `AZUNIVERSE_ADMIN_TOKEN_FILE`) before `azcrate serve` to auto-register into the [Azuniverse Workbench UI](https://github.com/monk-eee/azuniverse#workbench-ui) (`http://127.0.0.1:10010/ui`) — browse repositories, tags, manifests, and layers, inject deterministic faults (`429 Retry-After`, `503`, interrupted streams), and advance `TestClock` in lockstep with Azguard token expiry. Registration needs an Azuniverse `0.4.0` or later host. `azuniverse up` can't start Azcrate, because it can't pass `--registry`, so start the host and Azcrate separately with one shared token file, each in its own shell:

```sh
(umask 077 && openssl rand -hex 32 > azuniverse-admin-token)
export AZUNIVERSE_ADMIN_TOKEN_FILE="$PWD/azuniverse-admin-token"
azuniverse serve --in-memory
# In a second shell, after exporting the same AZUNIVERSE_ADMIN_TOKEN_FILE:
AZUNIVERSE_ADMIN_URL=http://127.0.0.1:10010 azcrate serve --in-memory --allow-insecure-http --registry http://127.0.0.1:5000
```

- **One-command multi-service stack:** Pass `--with-azcrate` to the [Azuniverse local stack launcher](https://github.com/monk-eee/azuniverse/blob/main/docs/local-stack.md) (`python3 examples/local-stack/up.py --mode azguard --with-ui --with-azcrate`).

| Product | Azure service | Default ports | Releases |
| --- | --- | --- | --- |
| **[Azuniverse](https://github.com/monk-eee/azuniverse)** | Optional shared host, local CA, `TestClock` fan-out & Workbench `/ui` | `10010` admin/UI, `10011` identity | [latest](https://github.com/monk-eee/azuniverse/releases/latest) |
| **[Azuifer](https://github.com/monk-eee/azuifer)** | Azure Storage (Blob, Queue, Table, DFS, Files) | `10000`–`10004` data, `10005` admin | [latest](https://github.com/monk-eee/azuifer/releases/latest) |
| **[Azcipher](https://github.com/monk-eee/azcipher)** | Azure Key Vault (Secrets, Keys, Certificates) | `10020` HTTPS, `10021` admin | [latest](https://github.com/monk-eee/azcipher/releases/latest) |
| **[Azbus](https://github.com/monk-eee/azbus)** | Azure Service Bus (AMQP 1.0, AtomPub, WebSockets) | `10040` AMQP, `10041` HTTP, `10042` admin | [latest](https://github.com/monk-eee/azbus/releases/latest) |
| **[Azguard](https://github.com/monk-eee/azguard)** | Microsoft Entra ID (OIDC, OAuth 2.0, Managed Identity, MISE) | `10050` OIDC, `10051` admin | [latest](https://github.com/monk-eee/azguard/releases/latest) |
| **Azcrate** *(this repo)* | Azure Container Registry (OCI v2 & `/acr/v1/*`) | `10060` HTTPS, `10061` admin | [latest](https://github.com/monk-eee/azcrate/releases/latest) |
| **[Azforge](https://github.com/monk-eee/azforge)** | GitHub and Azure Repos (Git smart HTTP and APIs) | `10070` Git and APIs, `10071` admin | [latest](https://github.com/monk-eee/azforge/releases/latest) |
| **[Azredit](https://github.com/monk-eee/azredit)** | Azure Cache for Redis (a Redis `6.0.20` fork in a Linux container, `ghcr.io/monk-eee/azredit`) | `6380` TLS; no admin port | [latest](https://github.com/monk-eee/azredit/releases/latest) |

## Use in CI (GitHub Actions & Azure DevOps)

### GitHub Actions

Pair the pinned CNCF Distribution `3.0.0` service with `ghcr.io/monk-eee/azcrate:0.2.0` (its default `CMD` targets `http://distribution:5000`):

```yaml
jobs:
  test:
    runs-on: ubuntu-latest
    services:
      distribution:
        image: registry:3.0.0
      azcrate:
        image: ghcr.io/monk-eee/azcrate:0.2.0
        ports:
          - 10060:10060
          - 10061:10061
    steps:
      - uses: actions/checkout@v4
      - name: Wait for Azcrate
        run: curl --noproxy 127.0.0.1 --fail --retry 15 --retry-connrefused http://127.0.0.1:10061/readyz
      - name: Run OCI / ACR integration tests
        env:
          ACR_ENDPOINT: https://127.0.0.1:10060
        run: dotnet test
```

### Azure DevOps Pipelines

Run Distribution `3.0.0` and Azcrate side-by-side on Microsoft-hosted Ubuntu agents (`azure-pipelines.yml`):

```yaml
trigger:
  - main

pool:
  vmImage: ubuntu-latest

resources:
  containers:
    - container: distribution
      image: registry:3.0.0
    - container: azcrate
      image: ghcr.io/monk-eee/azcrate:0.2.0
      ports:
        - 10060:10060
        - 10061:10061

services:
  distribution: distribution
  azcrate: azcrate

steps:
  - script: |
      curl --noproxy 127.0.0.1 --fail --retry 15 --retry-connrefused http://127.0.0.1:10061/readyz
    displayName: Wait for Azcrate
  - script: dotnet test
    displayName: Run OCI / ACR integration tests
    env:
      ACR_ENDPOINT: https://127.0.0.1:10060
```

## Default ports

Every port can be overridden via CLI flags (`--port`, `--admin-port`). Tests always use ephemeral port `0`. Data and admin listeners are strictly distinct.

| Port | Role |
| --- | --- |
| `10060` | Azcrate OCI Distribution v2 & ACR data-plane listener (HTTPS by default) |
| `10061` | Azuniverse admin server, loopback by default (open `/healthz` and `/readyz`; `/status`, `/metrics`, `/requests`, opt-in `/faults`, `/clock` need the [admin token](#admin-api-token)) |

## Workspace crates

| Crate | Responsibility |
| --- | --- |
| [`azcrate-oci`](crates/azcrate-oci/README.md) | Transport-independent (`axum`/`tokio`-free), zero-`unsafe` OCI/ACR protocol contracts, URL rewriting, seed schema, access classification, and container ownership validation |
| [`azcrate`](crates/azcrate/README.md) | Streaming OCI/ACR facade binary and library on the pinned `azuniverse-*` crates (`arty`, ring-only TLS, faults, identity, bounded seeding, and optional `up`/`down` launcher) |

## Run checks locally

```sh
cargo fmt --all -- --check
cargo clippy --locked --workspace --all-targets --all-features -- -D warnings
cargo test --locked --workspace --all-features
cargo deny --all-features --locked check
```

Repository audits (Python 3.11+, stdlib only):

```sh
uv run scripts/audit-docs.py
uv run scripts/audit-file-size.py
uv run scripts/audit-packages.py
uv run python -m unittest discover -s scripts -p "test_*.py"
uv run python -m unittest discover -s packaging -p "test_*.py"
uv run python -m unittest discover -s tests/differential -p "test_*.py"
```

FSTOP source pack check (offline):

```sh
fstop pack check fstop --json
```

## Project docs

| Start here | What you'll find |
| --- | --- |
| [Product specification](docs/specs/azcrate.md) | Architecture, protocol contracts, streaming bounds, ACR scope, FSTOP/CI deployment, and explicit non-goals |
| [Control experiment report](docs/control-experiment.md) | Pinned Distribution `3.0.0` + ORAS `v1.2.3` measurements, missing behaviors, and platform compatibility matrix |
| [Architecture decision records](docs/adr.d/README.md) | Design decisions, alternatives, consequences, and falsifiable verification criteria |
| [Onboarding](ONBOARDING.md) | Workspace layering, runtime model, and local development guide |
| [Contributing](CONTRIBUTING.md) | Validation commands, DCO sign-off, and PR checklist |
| [Agent instructions](AGENTS.md) | Rust, safety, Oxidizer/`arty`, and governance rules |
| [Changelog](CHANGELOG.md) | Release history and milestones |
| [Security policy](SECURITY.md) | Threat boundary and private vulnerability reporting |
| [Code of conduct](CODE_OF_CONDUCT.md) | Community standards and reporting |

Licensed under either the [MIT License](LICENSE-MIT) or the [Apache License 2.0](LICENSE-APACHE), at your option.
