//! Reusable streaming OCI Distribution v2 client used by seeding and conformance tests.

use crate::upstream::{UpstreamClient, UpstreamError, read_bounded_body};
use axum::body::Body;
use azcrate_oci::oci::{
    MEDIA_TYPE_DOCKER_MANIFEST_V2, MEDIA_TYPE_OCI_INDEX, MEDIA_TYPE_OCI_MANIFEST, Origin,
    sha256_digest,
};
use bytes::Bytes;
use http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use serde::Deserialize;
use std::path::Path;
use std::time::Duration;
use thiserror::Error;

const ACCEPT_ALL_MANIFESTS: &str = "application/vnd.oci.image.manifest.v1+json, application/vnd.oci.image.index.v1+json, application/vnd.docker.distribution.manifest.v2+json, application/vnd.docker.distribution.manifest.list.v2+json";

#[derive(Debug, Error)]
pub enum OciClientError {
    #[error(transparent)]
    Upstream(#[from] UpstreamError),
    #[error("OCI registry returned unexpected status {status} on {operation}: {body}")]
    HttpStatus {
        operation: &'static str,
        status: StatusCode,
        body: String,
    },
    #[error("OCI registry omitted required header '{0}'")]
    MissingHeader(&'static str),
    #[error("digest verification failed: expected {expected}, got {actual}")]
    DigestMismatch { expected: String, actual: String },
    #[error("failed to parse OCI JSON response: {0}")]
    Json(#[from] serde_json::Error),
}

/// Fetched OCI manifest with exact bytes, content digest, and negotiated media type.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FetchedManifest {
    pub bytes: Bytes,
    pub digest: String,
    pub media_type: String,
}

#[derive(Deserialize)]
struct TagsListBody {
    #[serde(default)]
    tags: Option<Vec<String>>,
}

#[derive(Clone)]
pub struct OciClient {
    upstream: UpstreamClient,
    auth_header: Option<HeaderValue>,
}

impl OciClient {
    pub fn new(
        origin: Origin,
        ca_pems: &[&Path],
        timeout: Duration,
    ) -> Result<Self, OciClientError> {
        Ok(Self {
            upstream: UpstreamClient::new(origin, ca_pems, timeout)?,
            auth_header: None,
        })
    }

    #[must_use]
    pub fn with_authorization(mut self, value: HeaderValue) -> Self {
        self.auth_header = Some(value);
        self
    }

    #[must_use]
    pub const fn upstream(&self) -> &UpstreamClient {
        &self.upstream
    }

    fn base_headers(&self) -> HeaderMap {
        let mut h = HeaderMap::new();
        if let Some(auth) = &self.auth_header {
            h.insert(header::AUTHORIZATION, auth.clone());
        }
        h
    }

    /// `GET /v2/` version probe.
    pub async fn check_v2(&self) -> Result<StatusCode, OciClientError> {
        let resp = self
            .upstream
            .send_streaming(Method::GET, "/v2/", self.base_headers(), Body::empty())
            .await?;
        let status = resp.status();
        let _ = read_bounded_body(resp.into_body(), 64 * 1024).await;
        Ok(status)
    }

    /// `HEAD /v2/{repo}/blobs/{digest}`.
    pub async fn blob_exists(&self, repo: &str, digest: &str) -> Result<bool, OciClientError> {
        let path = format!("/v2/{repo}/blobs/{digest}");
        let resp = self
            .upstream
            .send_streaming(Method::HEAD, &path, self.base_headers(), Body::empty())
            .await?;
        let status = resp.status();
        let _ = read_bounded_body(resp.into_body(), 64 * 1024).await;
        match status {
            StatusCode::OK => Ok(true),
            StatusCode::NOT_FOUND => Ok(false),
            other => Err(OciClientError::HttpStatus {
                operation: "HEAD blob",
                status: other,
                body: String::new(),
            }),
        }
    }

    /// Uploads a blob monolithically (POST upload session -> PUT with digest) if absent.
    pub async fn push_blob_if_missing(
        &self,
        repo: &str,
        bytes: Bytes,
    ) -> Result<String, OciClientError> {
        let digest = sha256_digest(&bytes);
        if self.blob_exists(repo, &digest).await? {
            return Ok(digest);
        }
        self.push_blob_monolithic(repo, bytes, &digest).await?;
        Ok(digest)
    }

    /// Uploads a blob via POST `/v2/{repo}/blobs/uploads/` followed by monolithic PUT.
    pub async fn push_blob_monolithic(
        &self,
        repo: &str,
        bytes: Bytes,
        digest: &str,
    ) -> Result<(), OciClientError> {
        let start_path = format!("/v2/{repo}/blobs/uploads/");
        let start = self
            .upstream
            .send_streaming(
                Method::POST,
                &start_path,
                self.base_headers(),
                Body::empty(),
            )
            .await?;
        let start_status = start.status();
        let location = start
            .headers()
            .get(header::LOCATION)
            .and_then(|v| v.to_str().ok())
            .map(ToOwned::to_owned);
        let start_body = read_bounded_body(start.into_body(), 64 * 1024).await?;
        if start_status != StatusCode::ACCEPTED {
            return Err(OciClientError::HttpStatus {
                operation: "POST blob upload",
                status: start_status,
                body: String::from_utf8_lossy(&start_body).into_owned(),
            });
        }
        let loc = location.ok_or(OciClientError::MissingHeader("Location"))?;
        let put_path = location_to_path_and_query(&loc, Some(digest));

        let mut headers = self.base_headers();
        headers.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/octet-stream"),
        );
        if let Ok(len) = HeaderValue::from_str(&bytes.len().to_string()) {
            headers.insert(header::CONTENT_LENGTH, len);
        }
        let put = self
            .upstream
            .send_streaming(Method::PUT, &put_path, headers, Body::from(bytes))
            .await?;
        let put_status = put.status();
        let put_body = read_bounded_body(put.into_body(), 64 * 1024).await?;
        if put_status != StatusCode::CREATED {
            return Err(OciClientError::HttpStatus {
                operation: "PUT blob upload",
                status: put_status,
                body: String::from_utf8_lossy(&put_body).into_owned(),
            });
        }
        Ok(())
    }

    /// Uploads a blob in two or more PATCH chunks followed by a finalizing PUT.
    pub async fn push_blob_chunked(
        &self,
        repo: &str,
        chunks: &[Bytes],
        digest: &str,
    ) -> Result<(), OciClientError> {
        let start_path = format!("/v2/{repo}/blobs/uploads/");
        let start = self
            .upstream
            .send_streaming(
                Method::POST,
                &start_path,
                self.base_headers(),
                Body::empty(),
            )
            .await?;
        let start_status = start.status();
        let mut loc = start
            .headers()
            .get(header::LOCATION)
            .and_then(|v| v.to_str().ok())
            .map(ToOwned::to_owned)
            .ok_or(OciClientError::MissingHeader("Location"))?;
        let start_body = read_bounded_body(start.into_body(), 64 * 1024).await?;
        if start_status != StatusCode::ACCEPTED {
            return Err(OciClientError::HttpStatus {
                operation: "POST chunked upload",
                status: start_status,
                body: String::from_utf8_lossy(&start_body).into_owned(),
            });
        }

        let mut offset = 0usize;
        for chunk in chunks {
            if chunk.is_empty() {
                continue;
            }
            let end = offset + chunk.len() - 1;
            let patch_path = location_to_path_and_query(&loc, None);
            let mut headers = self.base_headers();
            headers.insert(
                header::CONTENT_TYPE,
                HeaderValue::from_static("application/octet-stream"),
            );
            if let Ok(range) = HeaderValue::from_str(&format!("{offset}-{end}")) {
                headers.insert(header::CONTENT_RANGE, range);
            }
            if let Ok(len) = HeaderValue::from_str(&chunk.len().to_string()) {
                headers.insert(header::CONTENT_LENGTH, len);
            }
            let patch = self
                .upstream
                .send_streaming(
                    Method::PATCH,
                    &patch_path,
                    headers,
                    Body::from(chunk.clone()),
                )
                .await?;
            let status = patch.status();
            if let Some(next_loc) = patch
                .headers()
                .get(header::LOCATION)
                .and_then(|v| v.to_str().ok())
            {
                loc = next_loc.to_owned();
            }
            let patch_body = read_bounded_body(patch.into_body(), 64 * 1024).await?;
            if status != StatusCode::ACCEPTED {
                return Err(OciClientError::HttpStatus {
                    operation: "PATCH blob chunk",
                    status,
                    body: String::from_utf8_lossy(&patch_body).into_owned(),
                });
            }
            offset += chunk.len();
        }

        let final_path = location_to_path_and_query(&loc, Some(digest));
        let mut headers = self.base_headers();
        headers.insert(header::CONTENT_LENGTH, HeaderValue::from_static("0"));
        let put = self
            .upstream
            .send_streaming(Method::PUT, &final_path, headers, Body::empty())
            .await?;
        let put_status = put.status();
        let put_body = read_bounded_body(put.into_body(), 64 * 1024).await?;
        if put_status != StatusCode::CREATED {
            return Err(OciClientError::HttpStatus {
                operation: "PUT chunked upload finalize",
                status: put_status,
                body: String::from_utf8_lossy(&put_body).into_owned(),
            });
        }
        Ok(())
    }

    /// `PUT /v2/{repo}/manifests/{reference}`. Returns the verified `Docker-Content-Digest`.
    pub async fn put_manifest(
        &self,
        repo: &str,
        reference: &str,
        media_type: &str,
        bytes: Bytes,
    ) -> Result<String, OciClientError> {
        let expected = sha256_digest(&bytes);
        let path = format!("/v2/{repo}/manifests/{reference}");
        let mut headers = self.base_headers();
        if let Ok(ct) = HeaderValue::from_str(media_type) {
            headers.insert(header::CONTENT_TYPE, ct);
        }
        if let Ok(len) = HeaderValue::from_str(&bytes.len().to_string()) {
            headers.insert(header::CONTENT_LENGTH, len);
        }
        let resp = self
            .upstream
            .send_streaming(Method::PUT, &path, headers, Body::from(bytes))
            .await?;
        let status = resp.status();
        let server_digest = resp
            .headers()
            .get("docker-content-digest")
            .and_then(|v| v.to_str().ok())
            .map(ToOwned::to_owned);
        let body = read_bounded_body(resp.into_body(), 64 * 1024).await?;
        if status != StatusCode::CREATED {
            return Err(OciClientError::HttpStatus {
                operation: "PUT manifest",
                status,
                body: String::from_utf8_lossy(&body).into_owned(),
            });
        }
        let digest = server_digest.unwrap_or_else(|| expected.clone());
        if digest != expected {
            return Err(OciClientError::DigestMismatch {
                expected,
                actual: digest,
            });
        }
        Ok(digest)
    }

    /// `HEAD /v2/{repo}/manifests/{reference}` -> returns `Some(digest)` or `None` on 404.
    pub async fn resolve_manifest_digest(
        &self,
        repo: &str,
        reference: &str,
    ) -> Result<Option<String>, OciClientError> {
        let path = format!("/v2/{repo}/manifests/{reference}");
        let mut headers = self.base_headers();
        headers.insert(
            header::ACCEPT,
            HeaderValue::from_static(ACCEPT_ALL_MANIFESTS),
        );
        let resp = self
            .upstream
            .send_streaming(Method::HEAD, &path, headers, Body::empty())
            .await?;
        let status = resp.status();
        let digest = resp
            .headers()
            .get("docker-content-digest")
            .and_then(|v| v.to_str().ok())
            .map(ToOwned::to_owned);
        let body = read_bounded_body(resp.into_body(), 64 * 1024).await?;
        match status {
            StatusCode::OK => Ok(Some(
                digest.ok_or(OciClientError::MissingHeader("Docker-Content-Digest"))?,
            )),
            StatusCode::NOT_FOUND => Ok(None),
            other => Err(OciClientError::HttpStatus {
                operation: "HEAD manifest",
                status: other,
                body: String::from_utf8_lossy(&body).into_owned(),
            }),
        }
    }

    /// `GET /v2/{repo}/manifests/{reference}` with full byte & digest verification.
    pub async fn get_manifest(
        &self,
        repo: &str,
        reference: &str,
        accept: Option<&str>,
    ) -> Result<FetchedManifest, OciClientError> {
        let path = format!("/v2/{repo}/manifests/{reference}");
        let mut headers = self.base_headers();
        let accept_val = accept.unwrap_or(ACCEPT_ALL_MANIFESTS);
        if let Ok(hv) = HeaderValue::from_str(accept_val) {
            headers.insert(header::ACCEPT, hv);
        }
        let resp = self
            .upstream
            .send_streaming(Method::GET, &path, headers, Body::empty())
            .await?;
        let status = resp.status();
        let media_type = resp
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or(MEDIA_TYPE_OCI_MANIFEST)
            .to_owned();
        let header_digest = resp
            .headers()
            .get("docker-content-digest")
            .and_then(|v| v.to_str().ok())
            .map(ToOwned::to_owned);
        let bytes = read_bounded_body(resp.into_body(), 4 * 1024 * 1024).await?;
        if status != StatusCode::OK {
            return Err(OciClientError::HttpStatus {
                operation: "GET manifest",
                status,
                body: String::from_utf8_lossy(&bytes).into_owned(),
            });
        }
        let computed = sha256_digest(&bytes);
        if let Some(expected) = header_digest
            && expected != computed
        {
            return Err(OciClientError::DigestMismatch {
                expected,
                actual: computed,
            });
        }
        if reference.starts_with("sha256:") && reference != computed {
            return Err(OciClientError::DigestMismatch {
                expected: reference.to_owned(),
                actual: computed,
            });
        }
        Ok(FetchedManifest {
            bytes,
            digest: computed,
            media_type,
        })
    }

    /// `GET /v2/{repo}/blobs/{digest}` with full digest verification.
    pub async fn get_blob(&self, repo: &str, digest: &str) -> Result<Bytes, OciClientError> {
        let path = format!("/v2/{repo}/blobs/{digest}");
        let resp = self
            .upstream
            .send_streaming(Method::GET, &path, self.base_headers(), Body::empty())
            .await?;
        let status = resp.status();
        let bytes = read_bounded_body(resp.into_body(), 32 * 1024 * 1024).await?;
        if status != StatusCode::OK {
            return Err(OciClientError::HttpStatus {
                operation: "GET blob",
                status,
                body: String::from_utf8_lossy(&bytes).into_owned(),
            });
        }
        let computed = sha256_digest(&bytes);
        if computed != digest {
            return Err(OciClientError::DigestMismatch {
                expected: digest.to_owned(),
                actual: computed,
            });
        }
        Ok(bytes)
    }

    /// `GET /v2/{repo}/tags/list`.
    pub async fn list_tags(&self, repo: &str) -> Result<Vec<String>, OciClientError> {
        let path = format!("/v2/{repo}/tags/list");
        let resp = self
            .upstream
            .send_streaming(Method::GET, &path, self.base_headers(), Body::empty())
            .await?;
        let status = resp.status();
        let bytes = read_bounded_body(resp.into_body(), 4 * 1024 * 1024).await?;
        if status != StatusCode::OK {
            return Err(OciClientError::HttpStatus {
                operation: "GET tags/list",
                status,
                body: String::from_utf8_lossy(&bytes).into_owned(),
            });
        }
        let parsed: TagsListBody = serde_json::from_slice(&bytes)?;
        Ok(parsed.tags.unwrap_or_default())
    }
}

/// Converts a relative or absolute `Location` header into a path+query and optionally appends `digest=...`.
#[must_use]
pub fn location_to_path_and_query(location: &str, digest: Option<&str>) -> String {
    let base = if location.starts_with('/') {
        location.to_owned()
    } else if let Ok(uri) = location.parse::<http::Uri>() {
        uri.path_and_query()
            .map_or_else(|| "/".to_owned(), |pq| pq.as_str().to_owned())
    } else {
        location.to_owned()
    };
    match digest {
        Some(d) => {
            let sep = if base.contains('?') { '&' } else { '?' };
            format!("{base}{sep}digest={d}")
        }
        None => base,
    }
}

/// Synthetic OCI media types exported for conformance fixtures.
pub const CONFORMANCE_MEDIA_TYPES: [&str; 3] = [
    MEDIA_TYPE_OCI_MANIFEST,
    MEDIA_TYPE_OCI_INDEX,
    MEDIA_TYPE_DOCKER_MANIFEST_V2,
];
