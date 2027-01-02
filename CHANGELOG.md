# Changelog

All notable changes to Azcrate are documented in this file.

## [Unreleased]

### Added

- CI replays the README's `<!-- replay -->` blocks (`azcrate --version` and `azcrate --help`)
  against the build on every system the Rust checks run on, with Azuniverse's shared
  `replay-docs.py` and a new [replay.toml](replay.toml); see
  [CONTRIBUTING](CONTRIBUTING.md#replaying-documented-commands) (Azuniverse ADR-0032).
  The README's `azcrate serve` block is replayed too.
- `azcrate.exe` has Windows version details. Its product name, version, description and
  copyright now show in Windows and in code-signing checks; see [Releasing](CONTRIBUTING.md#releasing).

### Fixed

- `azcrate serve` now prints its listeners on standard output once both are bound, like the
  other Azuniverse products: `azcrate data plane: <url>`, `azcrate admin: <url>` (with the
  real ports, so `--port 0` and `--admin-port 0` show the ones chosen), then the file or
  variable that holds the admin token, never the token itself. Before, it reported them only
  in its log on standard error. The JSON log line is unchanged.
- `azcrate --help` starts with Azcrate's own description instead of the description of
  Azuniverse's shared runtime flags ("Flags shared by every product…"); `azcrate -h` was
  already right.

## [0.2.0] - 2026-12-30

The admin listener (`10061`) now needs a token, and `--bind 0.0.0.0` no longer opens it. Registry clients on `10060` need no change. Check these before you upgrade:

- **Something reads `/status`, `/metrics` or `/requests`, or changes `/faults` or `/clock`:** send `Authorization: Bearer <token>`. The token is in `admin-token` in the `--location` folder, or set your own with `AZCRATE_ADMIN_TOKEN` or `AZCRATE_ADMIN_TOKEN_FILE`. Probes on `/healthz` and `/readyz`, and `azcrate status --ready`, keep working without one.
- **You start Azcrate with `--bind 0.0.0.0` yourself and call `10061` from outside its machine or container:** add `--admin-bind same`. The image's default command already has it, so containers started without a command of their own need nothing.
- **You run Azcrate under an Azuniverse host (`AZUNIVERSE_ADMIN_URL`):** use an Azuniverse `0.4.0` or later host and give Azcrate its token (`azuniverse up` does). Otherwise Azcrate still starts, but isn't registered and logs why.

### Security

- **The admin API needs a token.** Every admin route except `/healthz` and `/readyz` now answers `401` without `Authorization: Bearer <token>`: `/status`, `/metrics`, `/requests`, `/faults` and `/clock`. Before, any program that could reach the port could read recent requests and change faults or the test clock.
  - By default, Azcrate creates a random token in `admin-token` in the data folder and reuses it. With `--in-memory`, it is in a temporary file. The log names the file, never the token.
  - To choose the token, set `AZCRATE_ADMIN_TOKEN` or `AZCRATE_ADMIN_TOKEN_FILE`, or pass `--admin-token-file`.
  - **If a script or monitor reads `/status` or `/metrics`,** send the token. Health checks that use `/readyz` or `azcrate status --ready` need no change.
- **`--bind 0.0.0.0` no longer opens the admin listener.** It stays on `127.0.0.1` unless you add `--admin-bind same` or set `AZCRATE_ADMIN_BIND=same`. The container image's default command sets it, so its published `10061` port still answers.

### Changed

- **`azcrate status`** sends the admin token. Pass the same `--location` as `serve`, or set the same token variable. It explains a `401`.
- **Registration with an Azuniverse host** sends the host's token from `AZUNIVERSE_ADMIN_TOKEN` or `AZUNIVERSE_ADMIN_TOKEN_FILE`, and gives the host Azcrate's own token so the Workbench can still call Azcrate's admin API. It needs an Azuniverse `0.4.0` or later host. Setting both variables stops the start.
- Updated to Azuniverse `0.4.0`.

## [0.1.6] - 2026-12-24

Upgrade if other people have an account on the same Windows computer, or if you use `--test-clock`. You don't have to change any settings.

### Security

- **On Windows, the key of the local certificate authority is now private to you.** You are affected only if other people have an account on the same computer and the data folder is outside your own user folder, for example on `D:`. They could read and replace `local-ca.pem`. With that key, someone can make certificates that every program accepts where you trusted Azcrate's certificate. On Linux and macOS, only you could open this file before too.
  - The next start makes an existing `local-ca.pem` private. A data folder that Azcrate creates from now on is private as a whole.
  - **If you see "other users of this computer can add and rename files in ...",** stop Azcrate and run the command in that warning. In the default log format, it has extra backslashes; start Azcrate with `--log-format text` to copy it. Or copy the folder into your user folder, use the copy and delete the old one. Don't move it, because a moved folder keeps its old permissions. If you don't trust the other users, start with a new, empty folder there instead, because a copy keeps anything they changed. Azcrate doesn't change an existing folder by itself.
  - **If someone you don't trust could already have read the key,** replace it: stop Azcrate, delete `local-ca.pem` in the data folder and start Azcrate again. Remove the old certificate wherever you trusted it, and trust the new one.

### Fixed

- **HTTPS works with a moved test clock.** The certificate got the date of `--test-clock`. With a date far in the future, clients refused it, and Azcrate didn't start again with the real time. **If Azcrate doesn't start after this update because its certificate has the wrong date,** delete `local-ca.pem` in the data folder, start Azcrate and trust the new certificate. This can also happen if you always used the same `--test-clock` date and had no trouble until now. The error names the file.

### Changed

- **On Windows, another account can't read `azcrate-ca.pem`** in a data folder that Azcrate creates from now on. If another account needs it, create the folder first, or copy the file.
- Updated to Azuniverse `0.3.9`, and updated dependencies such as Tokio.

## [0.1.5] - 2026-12-24

Upgrade if you use `--log-file`. If Azcrate then stops with an error, it couldn't write that file before either: correct the path, or remove the option.

### Fixed

- **Azcrate no longer starts without the log you asked for.** If the file given with `--log-file` can't be opened, it stops and names the file and the reason. Before, it ran without any log and didn't tell you.

### Changed

- Updated to Azuniverse `0.3.7`.

## [0.1.4] - 2026-12-23

Upgrade if you use Azcrate with large images, many images or many requests at once, or start it from a script. You don't have to change any settings.

### Fixed

- **One slow or silent HTTPS client no longer holds up everyone else.** New connections had to wait up to 10 seconds for it.
- **A log that nobody reads no longer stops Azcrate.** This happened when a script started it with a pipe for standard error and never read it. Lines that nobody takes are now dropped, and the log says how many.
- **On Windows, a refused upload of up to 1 MiB gets the `403` that names the setting to add.** Before, the client could get a dropped connection instead. That can still happen with larger ones.
- **Slow uploads of large layers no longer fail after 30 seconds.** `--upstream-timeout-secs` now counts only time in which nothing moves. An upload that keeps sending can take as long as it needs; a stalled one still gets `504`. (#17)
- **More than 256 requests at once no longer get `503`.** There is no limit unless you set `--max-concurrent`. (#18)
- **ACR lists no longer stop early.** `/acr/v1/_catalog` stopped after 100 pages of the upstream registry, and `_tags` and `_manifests` after the first page of tags, so existing repositories and tags could look missing. If a page, a tag or a manifest can't be read, Azcrate now answers with an error that names it instead of a shorter list. `_manifests` still lists only manifests that have a tag. (#19)
- Reading a large catalogue no longer reads all of it again for every page, if the upstream registry continues lists by name as CNCF Distribution does. (#19)
- Listing the manifests of a repository with many tags looks up each tag once instead of once per page. (#25)
- **An upstream registry that stops in the middle of a reply no longer blocks lists and `/readyz`.** They fail after `--upstream-timeout-secs` without data, with `504` for lists.
- When a request to the upstream registry fails, the log now has the system's reason, such as "too many open files".
- Looking up a tag while the upstream registry fails gives an error instead of "tag not found". (#19)

### Changed

- Updated to Azuniverse `0.3.6`. On Linux, small requests over plain HTTP are answered faster.
- If you build on the `azcrate` library: `tls::TlsListener` is gone. Use `azuniverse_runtime::TlsListener` instead.

## [0.1.3] - 2026-12-23

Upgrade if you run Azcrate 0.1.2 or earlier. This release keeps other websites away from a local Azcrate, and keeps deletes away from the registry behind it unless you allow them.

### What may break

| If you | You now get | Do this |
| --- | --- | --- |
| Delete images through Azcrate, also with the Delete button in the Azuniverse Registry Explorer | `405` | Add `--allow-upstream-deletes`. This applies to every registry, including a local container. |
| Reach the registry by a DNS name of your own, such as `registry.example.com`, `azcrate.my-namespace` in Kubernetes or `azcrate.my-network` in Docker, or by a longer Azure name such as `example.eastus.data.azurecr.io` | `403` | Add `--allow-host NAME` |
| Use a registry web page on another address, such as `http://localhost:8080` | `403` | Add `--allow-origin http://localhost:8080`. The upstream registry must also send CORS headers, or the browser hides the replies. |
| Call the admin listener by a name other than `localhost`, for example `host.docker.internal` from a container while Azcrate runs outside containers | `403` | Add `--allow-admin-host NAME` |
| Build on the `azcrate` library | A compile error | Set the new `ServerOptions` fields, or start from `ServerOptions::ephemeral_http` |

Each flag has an environment variable: `AZCRATE_ALLOW_UPSTREAM_DELETES=true`, and `AZCRATE_ALLOW_HOST`, `AZCRATE_ALLOW_ORIGIN` and `AZCRATE_ALLOW_ADMIN_HOST` with comma-separated values. The refusal names the flag.

These need no change: `localhost`, IP addresses, names without a dot such as the Compose service name `azcrate`, names ending in `.localhost`, `.internal`, `.local`, `.invalid` or `.test`, registry names with one part before `.azurecr.io` such as `example.azurecr.io`, and names in `--external-origin`, `--tls-host` or your own certificate. Docker, Podman, containerd, ORAS, Helm, crane and the Azure SDKs work as before. So do pushes, moving a tag and cancelling an upload.

### Security

- **Both listeners refuse requests from other websites.** They check `Host` and `Origin` before authentication, before anything is sent to the upstream registry, and before any admin route. The rules are the ones all emulators in the family share.
- **Deletes are not passed on to the upstream registry by default.** Azcrate can't tell a throwaway registry from a real one, and a delete can't be undone. `azcrate up` prints a serve command that includes `--allow-upstream-deletes`, because it just created that registry for you.
- Headers that ask a server to treat a request as another method are never passed on.
- The README now says what other machines can reach when you use `--bind 0.0.0.0`.

### Fixed

- **The arm64 container image starts.** The 0.1.2 image stopped at once on arm64, because the program needed a newer glibc than the image has. The amd64 image was not affected. Both are now started and checked before a release is published.
- The Linux downloads also run on older systems, such as Ubuntu 22.04.
- `azcrate up` printed the old port when the container engine gave a restarted backend a new one.

### Changed

- Updated to Azuniverse `0.3.4`.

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
