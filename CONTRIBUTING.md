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
uv run scripts/test_audits.py
fstop pack check fstop --json
```

## PR checklist

- [ ] No `unsafe` code, `unwrap()`/`expect()` outside tests, or `panic!()` on normal paths.
- [ ] Layer data streams without buffering; 256 MiB streaming test stays under 64 MiB RSS delta.
- [ ] No fabricated Azure timestamps or writable attributes in ACR responses.
- [ ] No company artifacts, credentials, or private registry addresses in fixtures, tests, or docs.
- [ ] ADRs updated and synced in [docs/adr.d/README.md](docs/adr.d/README.md) when architecture changes.
