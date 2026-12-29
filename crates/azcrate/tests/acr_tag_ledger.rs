//! ADR-0024 pilot: the ACR tag operation ledger is generated from the route
//! table and the `// covers:` markers in `acr_lists.rs`, never written by hand.
//!
//! It needs the `ledger` module of `azuniverse-testkit`, which no published
//! release has yet, so it builds only with `--cfg azcrate_candidate_ledger`
//! and a test-only patch to that crate. See
//! `docs/compatibility/acr-tags/README.md`.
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
    // Update rewrites stale files, so a stale ledger fails this run and is left for review.
    let stale = ledger.sync(
        Some(&docs.join("LEDGER.md")),
        Some(&docs.join("ledger.json")),
        LedgerSync::Update,
    )?;
    assert!(
        stale.is_empty(),
        "regenerated stale ledger files: {stale:?}"
    );
    Ok(())
}
