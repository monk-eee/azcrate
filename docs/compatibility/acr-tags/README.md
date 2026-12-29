# ACR tag operation ledger (ADR-0024 pilot)

This folder holds a generated coverage ledger, [LEDGER.md](LEDGER.md) and
[ledger.json](ledger.json), for two ACR data-plane operations:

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

`LEDGER.md` and `ledger.json` are generated, never edited by hand. The
generator is the `ledger` module of `azuniverse-testkit`, which no published
Azuniverse release has yet. Until Azcrate moves to a release that has it,
the files are generated and checked on a separate verification branch. That
branch patches only `azuniverse-testkit` to the Azuniverse commit that adds the
module, `8da128eb06d55d99671703dc64139ec35f57d8e4`. Azcrate's published
`=0.3.9` pins, its `Cargo.lock` and its normal CI don't change, so nothing
here checks the files on every change yet. Once Azcrate's pins include the
module, a test in Azcrate's own CI will check the ledger on every change.
