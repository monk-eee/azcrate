# Live Azure Container Registry (ACR) Wire Recording Harness

Records sanitized OCI Distribution v2 and ACR `/acr/v1/*` + `/oauth2/token` wire
responses against a disposable Azure Container Registry Basic instance using
pure Python stdlib HTTP (no Docker daemon required).

Ordinary CI stays **100% offline** (`test_differential.py` verifies sanitizer
guarantees). Never commit real ACR hostnames, admin credentials, or raw JWTs.

## Run against a disposable Azure Container Registry Basic

```sh
export AZCRATE_LIVE_REGISTRY="<disposable>.azurecr.io"
export AZCRATE_LIVE_USERNAME="<disposable>"
export AZCRATE_LIVE_PASSWORD="<admin-password>"
python tests/differential/run_diff.py --out tests/differential/evidence
```

`sanitize.py` redacts `.azurecr.io` hostnames, Basic/Bearer credentials, JWTs,
UUIDs, and timestamps before writing to disk and aborts if any forbidden pattern
survives.

## Archived live Azure Container Registry (Basic) evidence

- [`evidence/azure-acr-live.json`](evidence/azure-acr-live.json) and
  [`evidence/azure-acr-live.md`](evidence/azure-acr-live.md) — 10 sanitized wire
  captures against a disposable live Azure Container Registry Basic instance:
  `/v2/` unauthorized `401` + `WWW-Authenticate`, `/oauth2/token` scope exchange,
  `/v2/` authorized `200`, OCI config/layer blob uploads (`201` +
  `Docker-Content-Digest`), OCI manifest `PUT`/`HEAD`/`GET`, `404 MANIFEST_UNKNOWN`
  error envelope, `/acr/v1/_catalog`, `/acr/v1/{repo}/_tags` + `_tags/{tag}`,
  and `/acr/v1/{repo}/_manifests` + `_manifests/{digest}`.
- Note on `oci_get_manifest_and_blob`: live ACR redirects `GET /v2/{repo}/blobs/{digest}`
  to a SAS-signed Azure Storage URL; clients (like `urllib` by default) that
  forward the ACR `Authorization: Bearer` header across the cross-origin redirect
  receive `401` from Storage, which is preserved honestly in the recording.
