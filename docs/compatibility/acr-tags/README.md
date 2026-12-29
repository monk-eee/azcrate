# ACR tag operation ledger (ADR-0024 pilot)

This folder will hold a generated coverage ledger for two ACR data-plane
operations:

| Operation | Request |
| --- | --- |
| `ContainerRegistry_GetTags` | `GET /acr/v1/{name}/_tags` |
| `ContainerRegistry_GetTagProperties` | `GET /acr/v1/{name}/_tags/{reference}` |

The pilot covers only these two. [pinned.json](pinned.json) lists them
from the ACR data-plane REST specification, `2021-07-01`, at revision
`f9a6d8b3ea13a55487777d3651380b49a787f1f6` of `Azure/azure-rest-api-specs`.
It leaves out every other operation in that specification, including
`ContainerRegistry_UpdateTagAttributes` and `ContainerRegistry_DeleteTag`,
which Azcrate answers with `501`. So the ledger doesn't describe Azcrate's
ACR support as a whole.

The ledger reads three inputs and nothing typed by hand:

- the pinned list in [pinned.json](pinned.json);
- the operation IDs that Azcrate's ACR route parser returns,
  `azcrate_oci::acr::NAMED_OPERATIONS`;
- the `// covers: containerregistry <operation>` comments before tests in
  `crates/azcrate/tests/acr_lists.rs`.

A marked test sends that request to Azcrate over HTTP. The ledger shows that
such a test exists; it doesn't show that Azcrate's reply matches Azure's.

## Generating it

`LEDGER.md` and `ledger.json` aren't here yet. They come from
`crates/azcrate/tests/acr_tag_ledger.rs`, which needs the `ledger` module of
`azuniverse-testkit`. No published Azuniverse release has that module yet, so
the test builds only with `--cfg azcrate_candidate_ledger` and a test-only
patch of `azuniverse-testkit` to the Azuniverse commit that adds it. Azcrate's
published `=0.3.9` pins don't change. Once Azcrate moves to an Azuniverse
release with the module, the `cfg` and the patch go away and CI checks the
ledger on every change.
