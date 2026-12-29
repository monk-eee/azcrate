//! Test-only overlay for the ADR-0024 ACR tag ledger. It lives only on the
//! `verify/acr-tag-ledger` branch, because it needs the unreleased `ledger`
//! module of `azuniverse-testkit`. It builds only with
//! `--cfg azcrate_candidate_ledger` and a patch of that crate.
//!
//! `AZCRATE_LEDGER_MODE=update` rewrites stale ledger files. Any other value,
//! or none, checks them and writes nothing.
#![cfg(azcrate_candidate_ledger)]

use azcrate_oci::acr::{ACR_SERVICE, NAMED_OPERATIONS};
use azuniverse_testkit::{Ledger, LedgerSync, PinnedOperations, scan_markers};
use std::error::Error;
use std::path::Path;

#[test]
fn acr_tag_ledger_is_current() -> Result<(), Box<dyn Error>> {
    let crate_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let docs = crate_dir.join("../../docs/compatibility/acr-tags");
    let pinned = PinnedOperations::from_json(&std::fs::read(docs.join("pinned.json"))?)?;
    let source = std::fs::read_to_string(crate_dir.join("tests/acr_lists.rs"))?;
    let markers = scan_markers(&source, "crates/azcrate/tests/acr_lists.rs")?;
    let registered: Vec<(&str, &str)> = NAMED_OPERATIONS
        .iter()
        .map(|operation| (ACR_SERVICE, *operation))
        .collect();
    let ledger = Ledger::build(&pinned, &registered, &markers)?;
    let markdown = docs.join("LEDGER.md");
    let json = docs.join("ledger.json");

    let update = std::env::var("AZCRATE_LEDGER_MODE").is_ok_and(|mode| mode == "update");
    if update {
        let rewritten = ledger.sync(Some(&markdown), Some(&json), LedgerSync::Update)?;
        println!("ledger update rewrote: {rewritten:?}");
        let left = ledger.sync(Some(&markdown), Some(&json), LedgerSync::Check)?;
        assert!(left.is_empty(), "still stale after update: {left:?}");
    } else {
        let stale = ledger.sync(Some(&markdown), Some(&json), LedgerSync::Check)?;
        assert!(
            stale.is_empty(),
            "stale ledger files (Check mode, nothing rewritten): {stale:?}"
        );
    }
    Ok(())
}
