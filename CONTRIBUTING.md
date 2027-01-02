# Contributing to Azcrate

Contributions are welcome under the repository's dual `MIT OR Apache-2.0` license.

## Commits and DCO sign-off

- Use focused branches from `main` and Conventional Commits (`feat:`, `fix:`, `docs:`, `test:`, `chore:`).
- Sign off every commit with `git commit -s` (`Signed-off-by: Name <email>`).
- Keep `Cargo.lock` committed and on public crates.io sources only.

## Validation

Run the complete local merge gate before opening a pull request:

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
fstop pack check fstop --json
```

## Replaying documented commands

A `console` block whose line before the fence is `<!-- replay -->` is checked against the build. CI replays every marked block after the Rust tests on each system it checks, using Azuniverse's shared [`replay-docs.py`](https://github.com/monk-eee/azuniverse/blob/242d415a8dc68de64cd3573f4098f30339ea68f6/scripts/replay-docs.py) pinned to a commit ([Azuniverse ADR-0032](https://github.com/monk-eee/azuniverse/blob/242d415a8dc68de64cd3573f4098f30339ea68f6/docs/adr.d/0032-replay-documented-commands-in-every-product.md)). A line starting `$ ` is a command and the lines after it are its output; `[..]` matches any text within a line, a line of `...` any number of lines, and `[version]` the workspace version. Only `azcrate` and loopback `curl` run, without a shell. [replay.toml](replay.toml) names the binary and the lines on which `serve` announces its ports and becomes ready. When a block fails, correct the page, not the product. To replay locally from the repository root:

```sh
uv run https://raw.githubusercontent.com/monk-eee/azuniverse/242d415a8dc68de64cd3573f4098f30339ea68f6/scripts/replay-docs.py --repo-root .
```

To skip the build, pass `--binary target/debug/azcrate`; otherwise the script runs `cargo build --locked`. Don't copy the script into this repository; move the pin in this section and in [rust.yml](.github/workflows/rust.yml) to take a fix.

## PR checklist

- [ ] No `unsafe` code, `unwrap()`/`expect()` outside tests, or `panic!()` on normal paths.
- [ ] Layer data streams without buffering; 256 MiB streaming test stays under 64 MiB RSS delta.
- [ ] No fabricated Azure timestamps or writable attributes in ACR responses.
- [ ] No company artifacts, credentials, or private registry addresses in fixtures, tests, or docs.
- [ ] ADRs updated and synced in [docs/adr.d/README.md](docs/adr.d/README.md) when architecture changes.

## Mac checks

Macs are scarce, so neither pull requests nor merges run the Mac checks. A change
that breaks macOS shows up the next night or in a release preview:

- **Every night** they run on `main`, but only if its newest commit hasn't passed them
  yet. If they fail, hang or never get a Mac, an issue opens automatically.
  Cancelling a run by hand doesn't open one.
- **A release preview** runs the Rust checks on the exact commit to release.

Run them before merging if you change:

- how files or folders are read, written, renamed, locked or deleted
- paths, links or temporary folders
- HTTPS, certificates or keys
- starting or stopping processes
- signals, sockets, pipes or shutdown

To do that, add the `mac` label to the pull request before your next push. The
label keeps the Mac checks on until you remove it. To test a branch without
pushing, run `gh workflow run ci.yml --ref your-branch` and link the run in the
pull request.

## Releasing

1. Set the version and write its section in `CHANGELOG.md`. `uv run scripts/audit-docs.py`
   then lists every page whose image tag, release link or `azuniverse-*` pin no longer
   matches `Cargo.toml`.
2. Run the **Release** workflow by hand on the commit you will tag. This preview
   runs all checks, builds and tests the six archives and the container image, and
   publishes nothing. If a job fails, choose **Re-run failed jobs**. After
   **Re-run all jobs** it's unclear which files were tested, so a tag refuses them.
3. Push a `vX.Y.Z` tag on exactly that commit. It publishes the preview's files and
   image in a few minutes and needs no Mac. It stops if that commit has no passed
   preview, if the preview's files have expired (after 90 days) or if the version is
   already released. The release page links to the preview, because the signed
   provenance names the tag's run, which only fetched the files.
4. Publish the crates once that release is finished:

   ```sh
   gh workflow run publish-crates.yml --ref vX.Y.Z -f dry_run=false
   ```

   It stops if it isn't started from the tag, or if the tag's release didn't succeed.
   It signs in with [crates.io Trusted Publishing](https://crates.io/docs/trusted-publishing)
   (`auth_mode: oidc`, the default). `azcrate` and `azcrate-oci` trust repository
   `monk-eee/azcrate`, workflow `publish-crates.yml` and environment `release`; no registry
   token is stored. `auth_mode: bootstrap_token` is only for creating a new crate: add a
   short-lived `CARGO_REGISTRY_TOKEN` to the `release` environment, publish, register Trusted
   Publishing for the crate, then delete the secret and revoke the token.

`azcrate.exe` carries a Windows version resource, which code signing and Windows security
tools read. The [build script](crates/azcrate/build.rs) embeds it for Windows targets only,
using [`winresource`](https://crates.io/crates/winresource) and the resource compiler of the
Windows SDK. It takes the file and product versions from the crate version and the company
and copyright from `crates/azcrate/LICENSE-MIT`, so they can't drift. The
[`version_resource` test](crates/azcrate/tests/version_resource.rs) reads them back from the
built executable in the Windows leg of CI. To check a downloaded executable, run
`(Get-Item azcrate.exe).VersionInfo | Format-List` in PowerShell.
