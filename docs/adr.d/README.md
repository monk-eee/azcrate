# Architecture decision records

The [specification](../specs/azcrate.md) describes the target.
An ADR records a bounded choice, alternatives, consequences and falsifiable
verification criteria. Start with the [template](template.md).

## Status

A decision remains **Proposed** until reviewed and its implementing change
merges, then becomes **Accepted**. A later replacement marks the earlier
record **Superseded by ADR-NNNN**. **Rejected** and **Deprecated** retain
decisions and their history. Status is not proof that all verification
criteria have been met; record missing evidence explicitly.

Number records consecutively from 0001, with no gaps or duplicate numbers.
Keep each status identical here and in the record. The
[docs audit](../../scripts/audit-docs.py) checks this relationship.

| Record | Status |
| --- | --- |
| [ADR-0001: Pinned Distribution 3.0.0 backend, streaming Azcrate facade, ACR data subset, and 10060 port block](0001-distribution-backend-and-azcrate-facade.md) | Accepted |
| [ADR-0002: Signed ACR token service for `az acr login`, Docker, Podman and ORAS](0002-acr-token-service.md) | Accepted |
