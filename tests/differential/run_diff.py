# /// script
# requires-python = ">=3.11"
# dependencies = []
# ///
"""Live Azure Container Registry (ACR) OCI Distribution v2 + /acr/v1/* wire recorder.

Uses pure Python stdlib HTTP (no Docker daemon required) to exercise a disposable
Azure Container Registry Basic instance, capture sanitized responses across OCI v2
and ACR `/acr/v1/*` + `/oauth2/token` routes, and write sanitized evidence JSON/MD.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import sys
import time
from typing import Any
from urllib.error import HTTPError, URLError
import urllib.parse
import urllib.request

DIFF_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(DIFF_DIR))

from sanitize import assert_sanitized, sanitize_value  # noqa: E402

KEEP_HEADERS = frozenset(
    {
        "content-type",
        "docker-distribution-api-version",
        "docker-content-digest",
        "www-authenticate",
        "link",
        "x-ms-ratelimit-remaining-calls-per-second",
    }
)


def sha256_digest(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def http_req(
    method: str,
    url: str,
    *,
    headers: dict[str, str] | None = None,
    body: bytes | None = None,
) -> tuple[int, dict[str, str], bytes]:
    last_err: Exception | None = None
    for attempt in range(3):
        req = urllib.request.Request(url, data=body, method=method, headers=headers or {})
        try:
            with urllib.request.urlopen(req, timeout=30) as resp:
                return resp.status, dict(resp.headers), resp.read()
        except HTTPError as err:
            return err.code, dict(err.headers), err.read()
        except (URLError, OSError) as err:
            last_err = err
            if attempt < 2:
                time.sleep(0.5 * (attempt + 1))
    assert last_err is not None
    raise last_err


def keep_headers(raw: dict[str, str]) -> dict[str, str]:
    return {k.lower(): v for k, v in raw.items() if k.lower() in KEEP_HEADERS}


def decode_json_or_text(raw: bytes) -> Any:
    if not raw:
        return None
    text = raw.decode("utf-8", "replace")
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        return text[:400]


def get_acr_token(registry: str, username: str, password: str, scope: str) -> tuple[int, dict[str, str], str]:
    basic = base64.b64encode(f"{username}:{password}".encode("utf-8")).decode("ascii")
    qs = urllib.parse.urlencode({"service": registry, "scope": scope})
    st, hdrs, raw = http_req(
        "GET",
        f"https://{registry}/oauth2/token?{qs}",
        headers={"Authorization": f"Basic {basic}"},
    )
    payload = decode_json_or_text(raw)
    tok = payload.get("access_token", "") if isinstance(payload, dict) else ""
    return st, keep_headers(hdrs), tok


def upload_blob(registry: str, repo: str, data: bytes, token: str) -> tuple[int, dict[str, str]]:
    auth = {"Authorization": f"Bearer {token}"}
    st, hdrs, _ = http_req("POST", f"https://{registry}/v2/{repo}/blobs/uploads/", headers=auth)
    if st != 202:
        raise RuntimeError(f"POST blobs/uploads failed: HTTP {st}")
    loc = hdrs.get("Location") or hdrs.get("location")
    if not loc:
        raise RuntimeError("POST blobs/uploads missing Location header")
    upload_url = urllib.parse.urljoin(f"https://{registry}", loc)
    sep = "&" if "?" in upload_url else "?"
    put_url = f"{upload_url}{sep}digest={urllib.parse.quote(sha256_digest(data), safe=':')}"
    st2, hdrs2, _ = http_req(
        "PUT",
        put_url,
        headers={
            **auth,
            "Content-Type": "application/octet-stream",
            "Content-Length": str(len(data)),
        },
        body=data,
    )
    return st2, keep_headers(hdrs2)


def record_live_acr(registry: str, username: str, password: str) -> dict[str, Any]:
    repo = "demo/app"
    captures: dict[str, Any] = {}

    # 1. Unauthenticated /v2/ ping challenge
    st, hdrs, raw = http_req("GET", f"https://{registry}/v2/")
    captures["v2_ping_unauthorized"] = {
        "method": "GET",
        "path": "/v2/",
        "status": st,
        "headers": keep_headers(hdrs),
        "body": decode_json_or_text(raw),
    }

    # 2. Scope token exchange (/oauth2/token)
    tok_st, tok_hdrs, push_tok = get_acr_token(registry, username, password, f"repository:{repo}:pull,push")
    captures["oauth2_scope_token"] = {
        "method": "GET",
        "path": f"/oauth2/token?service=<registry>.azurecr.io&scope=repository:{repo}:pull,push",
        "status": tok_st,
        "headers": tok_hdrs,
        "has_access_token": bool(push_tok),
    }
    if not push_tok:
        raise RuntimeError(f"failed to exchange ACR scope token (HTTP {tok_st})")

    # 3. Authenticated /v2/ ping
    _, _, cat_tok = get_acr_token(registry, username, password, "registry:catalog:*")
    auth_cat = {"Authorization": f"Bearer {cat_tok or push_tok}"}
    auth_repo = {"Authorization": f"Bearer {push_tok}"}

    st, hdrs, raw = http_req("GET", f"https://{registry}/v2/", headers=auth_repo)
    captures["v2_ping_authorized"] = {
        "method": "GET",
        "path": "/v2/",
        "status": st,
        "headers": keep_headers(hdrs),
        "body": decode_json_or_text(raw),
    }

    # 4. Push tiny OCI image config + layer blobs + OCI image manifest
    config_bytes = json.dumps({"architecture": "amd64", "os": "linux", "rootfs": {"type": "layers", "diff_ids": []}}).encode("utf-8")
    layer_bytes = b"synthetic-azcrate-live-acr-layer-fixture\n"
    cfg_st, cfg_hdrs = upload_blob(registry, repo, config_bytes, push_tok)
    lay_st, lay_hdrs = upload_blob(registry, repo, layer_bytes, push_tok)
    captures["oci_blob_upload"] = {
        "config_status": cfg_st,
        "config_headers": cfg_hdrs,
        "layer_status": lay_st,
        "layer_headers": lay_hdrs,
    }

    manifest_obj = {
        "schemaVersion": 2,
        "mediaType": "application/vnd.oci.image.manifest.v1+json",
        "config": {
            "mediaType": "application/vnd.oci.image.config.v1+json",
            "digest": sha256_digest(config_bytes),
            "size": len(config_bytes),
        },
        "layers": [
            {
                "mediaType": "application/vnd.oci.image.layer.v1.tar",
                "digest": sha256_digest(layer_bytes),
                "size": len(layer_bytes),
            }
        ],
    }
    manifest_bytes = json.dumps(manifest_obj).encode("utf-8")
    manifest_digest = sha256_digest(manifest_bytes)
    st, hdrs, raw = http_req(
        "PUT",
        f"https://{registry}/v2/{repo}/manifests/v1",
        headers={
            **auth_repo,
            "Content-Type": "application/vnd.oci.image.manifest.v1+json",
            "Content-Length": str(len(manifest_bytes)),
        },
        body=manifest_bytes,
    )
    captures["oci_put_manifest"] = {
        "method": "PUT",
        "path": f"/v2/{repo}/manifests/v1",
        "status": st,
        "headers": keep_headers(hdrs),
        "digest_matches": (hdrs.get("Docker-Content-Digest") or hdrs.get("docker-content-digest")) == manifest_digest,
    }

    # 5. HEAD + GET manifest + GET blob
    st_h, hdrs_h, _ = http_req(
        "HEAD",
        f"https://{registry}/v2/{repo}/manifests/v1",
        headers={**auth_repo, "Accept": "application/vnd.oci.image.manifest.v1+json"},
    )
    st_g, hdrs_g, raw_g = http_req(
        "GET",
        f"https://{registry}/v2/{repo}/manifests/v1",
        headers={**auth_repo, "Accept": "application/vnd.oci.image.manifest.v1+json"},
    )
    st_b, hdrs_b, raw_b = http_req(
        "GET",
        f"https://{registry}/v2/{repo}/blobs/{sha256_digest(layer_bytes)}",
        headers=auth_repo,
    )
    captures["oci_get_manifest_and_blob"] = {
        "head_status": st_h,
        "head_headers": keep_headers(hdrs_h),
        "get_status": st_g,
        "get_headers": keep_headers(hdrs_g),
        "manifest_bytes_match": raw_g == manifest_bytes,
        "blob_status": st_b,
        "blob_bytes_match": raw_b == layer_bytes,
    }

    # 6. Missing manifest error shape
    st, hdrs, raw = http_req(
        "GET",
        f"https://{registry}/v2/{repo}/manifests/does-not-exist",
        headers={**auth_repo, "Accept": "application/vnd.oci.image.manifest.v1+json"},
    )
    captures["oci_missing_manifest"] = {
        "method": "GET",
        "path": f"/v2/{repo}/manifests/does-not-exist",
        "status": st,
        "headers": keep_headers(hdrs),
        "body": decode_json_or_text(raw),
    }

    # 7. ACR /acr/v1/_catalog
    st, hdrs, raw = http_req("GET", f"https://{registry}/acr/v1/_catalog", headers=auth_cat)
    captures["acr_v1_catalog"] = {
        "method": "GET",
        "path": "/acr/v1/_catalog",
        "status": st,
        "headers": keep_headers(hdrs),
        "body": decode_json_or_text(raw),
    }

    # 8. ACR /acr/v1/{repo}/_tags and _tags/v1
    st_tl, hdrs_tl, raw_tl = http_req("GET", f"https://{registry}/acr/v1/{repo}/_tags", headers=auth_repo)
    st_tp, hdrs_tp, raw_tp = http_req("GET", f"https://{registry}/acr/v1/{repo}/_tags/v1", headers=auth_repo)
    captures["acr_v1_tags"] = {
        "list_status": st_tl,
        "list_headers": keep_headers(hdrs_tl),
        "list_body": decode_json_or_text(raw_tl),
        "props_status": st_tp,
        "props_headers": keep_headers(hdrs_tp),
        "props_body": decode_json_or_text(raw_tp),
    }

    # 9. ACR /acr/v1/{repo}/_manifests and _manifests/{digest}
    st_ml, hdrs_ml, raw_ml = http_req("GET", f"https://{registry}/acr/v1/{repo}/_manifests", headers=auth_repo)
    st_mp, hdrs_mp, raw_mp = http_req(
        "GET", f"https://{registry}/acr/v1/{repo}/_manifests/{manifest_digest}", headers=auth_repo
    )
    captures["acr_v1_manifests"] = {
        "list_status": st_ml,
        "list_headers": keep_headers(hdrs_ml),
        "list_body": decode_json_or_text(raw_ml),
        "props_status": st_mp,
        "props_headers": keep_headers(hdrs_mp),
        "props_body": decode_json_or_text(raw_mp),
    }

    return {"service": "Azure Container Registry (Basic)", "captures": captures}


def render_markdown(doc: dict[str, Any]) -> str:
    lines = [
        "# Live Azure Container Registry (Basic) Wire Recording",
        "",
        "| Capture | HTTP Status | Highlights |",
        "| --- | --- | --- |",
    ]
    for name, c in doc["captures"].items():
        st = c.get("status") or c.get("get_status") or c.get("list_status") or c.get("config_status")
        lines.append(f"| `{name}` | `{st}` | captured & sanitized |")
    return "\n".join(lines) + "\n"


def main() -> int:
    parser = argparse.ArgumentParser(description="Record sanitized live Azure Container Registry wire evidence")
    parser.add_argument("--registry", default=os.environ.get("AZCRATE_LIVE_REGISTRY", ""), help="<name>.azurecr.io")
    parser.add_argument("--username", default=os.environ.get("AZCRATE_LIVE_USERNAME", ""))
    parser.add_argument("--password-env", default="AZCRATE_LIVE_PASSWORD")
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()

    password = os.environ.get(args.password_env, "").strip()
    if not args.registry or not args.username or not password:
        print("error: requires --registry, --username, and AZCRATE_LIVE_PASSWORD", file=sys.stderr)
        return 2

    raw = record_live_acr(args.registry, args.username, password)
    short = args.registry.split(".")[0]
    extra = (password, args.username, short)
    clean = sanitize_value(raw, extra_secrets=extra)
    assert_sanitized(clean, extra_secrets=extra)

    args.out.mkdir(parents=True, exist_ok=True)
    (args.out / "azure-acr-live.json").write_text(
        json.dumps(clean, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    (args.out / "azure-acr-live.md").write_text(render_markdown(clean), encoding="utf-8")
    print(f"ACR_LIVE_RECORD_OK: {len(clean['captures'])} sanitized captures written to {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
