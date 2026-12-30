//! Lightweight in-process OCI Distribution v2 test backend for offline integration tests.
//!
//! Runs on `serve_arty` with a dynamic loopback port and includes a zero-allocation
//! 256 MiB deterministic streaming layer generator so RSS measurements isolate Azcrate's
//! own streaming memory footprint.

#![allow(dead_code)]

use axum::Json;
use axum::Router;
use axum::body::Body;
use axum::extract::State;
use axum::http::{
    HeaderMap, HeaderName, HeaderValue, Method, Request, Response, StatusCode, header,
};
use axum::response::IntoResponse as _;
use azcrate_oci::oci::{OciErrorEnvelope, Origin, sha256_digest};
use azuniverse_runtime::exec::spawn;
use azuniverse_runtime::{Shutdown, serve_arty};
use bytes::Bytes;
use futures_util::stream;
use http_body_util::BodyExt as _;
use serde_json::json;
use std::collections::{BTreeMap, BTreeSet};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use tokio::net::TcpListener;
use tokio::sync::Notify;

/// 256 MiB streaming test layer size (`256 * 1024 * 1024`).
pub const LARGE_STREAM_TOTAL_BYTES: usize = 256 * 1024 * 1024;
const LARGE_STREAM_CHUNK_BYTES: usize = 256 * 1024;
/// Digest of `{}`, the OCI empty config.
const EMPTY_DIGEST: &str =
    "sha256:44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a";
pub const LARGE_STREAM_REPO: &str = "perf/large";
pub const LARGE_STREAM_DIGEST: &str =
    "sha256:d4e0d5a6082e9536f1ff4fbc69855d8b3e458328f27af8d72cb104d8e81b5bc2";

#[derive(Clone)]
struct StoredManifest {
    bytes: Bytes,
    media_type: String,
    digest: String,
}

/// How a real registry orders and continues a name list.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum ListStyle {
    /// Sorted by bytes; continues after `last`.
    #[default]
    ByName,
    /// Distribution's catalogue: `a/b` comes before `a-b`; continues after `last`.
    ByPath,
    /// Distribution 2.8 tags: storage order, always everything.
    Unsorted,
    /// Harbor's catalogue without `n`: sorted, always everything.
    Everything,
    /// Distribution 3.0.0 tags: skips one name too many if `last` does not exist.
    SkipsAfterDeleted,
    /// Quay's catalogue: storage order, continues only with its own tokens.
    OwnTokens,
}

/// Lets a test decide when manifest pushes are stored. They are never answered.
#[derive(Clone, Default)]
pub struct HeldPush {
    pub arrived: Arc<Notify>,
    pub store: Arc<Notify>,
    pub stored: Arc<Notify>,
}

/// An order that is neither ascending nor descending.
fn storage_order(name: &str) -> String {
    name.chars().rev().collect()
}

#[derive(Default)]
struct RegistryData {
    blobs: BTreeMap<String, Bytes>,
    /// `repo -> reference (tag or digest) -> StoredManifest`
    manifests: BTreeMap<String, BTreeMap<String, StoredManifest>>,
    /// `repo -> set of tags`
    tags: BTreeMap<String, BTreeSet<String>>,
    /// `upload_id -> accumulated bytes`
    uploads: BTreeMap<String, Vec<u8>>,
    next_upload: u64,
    /// Records every `Authorization` / `Cookie` header received by backend (must stay empty!).
    leaked_credentials: Vec<String>,
    /// `METHOD path` of every request except the readiness probe (`GET /v2/`).
    requests: Vec<String>,
    /// Splits the catalogue and tag lists into pages of this size.
    page_size: Option<usize>,
    /// Makes every next-page link point at the first page.
    repeat_pages: bool,
    catalogue: ListStyle,
    tag_lists: ListStyle,
    held_push: Option<HeldPush>,
    /// Answers 503 for manifest requests with this reference.
    failing_reference: Option<String>,
}

struct BackendState {
    origin: String,
    data: Mutex<RegistryData>,
}

pub struct MockOciBackend {
    pub addr: SocketAddr,
    pub origin: Origin,
    state: Arc<BackendState>,
    shutdown: Shutdown,
    task: azuniverse_runtime::anyspawn::JoinHandle<()>,
}

impl MockOciBackend {
    pub async fn start() -> Result<Self, ohno::AppError> {
        let listener = TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
            .await
            .map_err(ohno::AppError::new)?;
        let addr = listener.local_addr().map_err(ohno::AppError::new)?;
        let origin_str = format!("http://{addr}");
        let origin = Origin::parse(&origin_str).map_err(ohno::AppError::new)?;
        let state = Arc::new(BackendState {
            origin: origin_str,
            data: Mutex::new(RegistryData::default()),
        });
        let router = Router::new()
            .fallback(handle_backend)
            .with_state(Arc::clone(&state));
        let shutdown = Shutdown::new();
        let sd = shutdown.clone();
        let task = spawn(async move {
            serve_arty(listener, router, sd).await;
        });
        Ok(Self {
            addr,
            origin,
            state,
            shutdown,
            task,
        })
    }

    pub fn leaked_credentials(&self) -> Vec<String> {
        self.state
            .data
            .lock()
            .map(|g| g.leaked_credentials.clone())
            .unwrap_or_default()
    }

    /// Adds one small manifest under each `repo:tag`, without going through the facade.
    pub fn add_tags(&self, tags: impl IntoIterator<Item = (String, String)>) {
        if let Ok(mut data) = self.state.data.lock() {
            for (repo, tag) in tags {
                let bytes = Bytes::from(format!(
                    r#"{{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json","config":{{"mediaType":"application/vnd.oci.empty.v1+json","digest":"{EMPTY_DIGEST}","size":2}},"layers":[],"annotations":{{"tag":"{tag}"}}}}"#
                ));
                let manifest = StoredManifest {
                    digest: sha256_digest(&bytes),
                    media_type: "application/vnd.oci.image.manifest.v1+json".to_owned(),
                    bytes,
                };
                let stored = data.manifests.entry(repo.clone()).or_default();
                stored.insert(manifest.digest.clone(), manifest.clone());
                stored.insert(tag.clone(), manifest);
                data.tags.entry(repo).or_default().insert(tag);
            }
        }
    }

    pub fn split_lists(&self, page_size: usize, repeat_pages: bool) {
        if let Ok(mut data) = self.state.data.lock() {
            data.page_size = Some(page_size);
            data.repeat_pages = repeat_pages;
        }
    }

    pub fn list_like(&self, catalogue: ListStyle, tag_lists: ListStyle) {
        if let Ok(mut data) = self.state.data.lock() {
            data.catalogue = catalogue;
            data.tag_lists = tag_lists;
        }
    }

    /// Deletes a tag, or a whole repository when `tag` is `None`.
    pub fn remove(&self, repo: &str, tag: Option<&str>) {
        if let Ok(mut data) = self.state.data.lock() {
            if let Some(tag) = tag {
                data.tags.entry(repo.to_owned()).or_default().remove(tag);
                data.manifests
                    .entry(repo.to_owned())
                    .or_default()
                    .remove(tag);
            } else {
                data.tags.remove(repo);
                data.manifests.remove(repo);
            }
        }
    }

    pub fn hold_pushes(&self) -> HeldPush {
        let held = HeldPush::default();
        if let Ok(mut data) = self.state.data.lock() {
            data.held_push = Some(held.clone());
        }
        held
    }

    pub fn fail_reference(&self, reference: &str) {
        if let Ok(mut data) = self.state.data.lock() {
            data.failing_reference = Some(reference.to_owned());
        }
    }

    /// Returns and clears the requests that reached this backend, without readiness probes.
    pub fn take_requests(&self) -> Vec<String> {
        self.state
            .data
            .lock()
            .map(|mut g| std::mem::take(&mut g.requests))
            .unwrap_or_default()
    }

    pub async fn stop(self) {
        self.shutdown.trigger();
        let _ = self.task.await;
    }
}

/// Answers one page of a name list, with a `Link` to the next one if there is more.
fn name_list(
    data: &RegistryData,
    style: ListStyle,
    path: &str,
    query: &str,
    key: &str,
    mut names: Vec<String>,
) -> Response<Body> {
    let cursor = match style {
        ListStyle::OwnTokens => "token",
        ListStyle::Unsorted | ListStyle::Everything => "none",
        _ => "last",
    };
    let last = query_param(query, cursor)
        .unwrap_or_default()
        .replace("%2F", "/")
        .replace("%2D", "-");
    match style {
        ListStyle::ByPath => names.sort_by_key(|name| name.replace('/', "\0")),
        ListStyle::Unsorted | ListStyle::OwnTokens => {
            names.sort_by_key(|name| storage_order(name));
        }
        _ => names.sort(),
    }
    if !last.is_empty() {
        let start = match style {
            ListStyle::ByPath => {
                names.partition_point(|n| n.replace('/', "\0") <= last.replace('/', "\0"))
            }
            ListStyle::OwnTokens => {
                names.partition_point(|n| storage_order(n) <= storage_order(&last))
            }
            ListStyle::SkipsAfterDeleted => names.partition_point(|n| *n < last) + 1,
            _ => names.partition_point(|n| *n <= last),
        };
        names.drain(..start.min(names.len()));
    }
    let size = match style {
        ListStyle::Unsorted | ListStyle::Everything => usize::MAX,
        _ => data.page_size.unwrap_or(usize::MAX),
    };
    let more = names.len() > size;
    names.truncate(size);
    let link = more.then(|| match names.last() {
        Some(name) if !data.repeat_pages => format!("<{path}?{cursor}={name}>; rel=\"next\""),
        _ => format!("<{path}>; rel=\"next\""),
    });
    let mut resp = (StatusCode::OK, Json(json!({ key: names }))).into_response();
    add_v2_header(resp.headers_mut());
    if let Some(Ok(link)) = link.map(|l| HeaderValue::from_str(&l)) {
        resp.headers_mut().insert(header::LINK, link);
    }
    resp
}

async fn handle_backend(
    State(state): State<Arc<BackendState>>,
    req: Request<Body>,
) -> Response<Body> {
    let (parts, req_body) = req.into_parts();
    let method = parts.method;
    let path = parts.uri.path().to_owned();
    let query = parts.uri.query().unwrap_or_default().to_owned();
    let headers = parts.headers;

    // Record if client credentials ever reached the backend (security regression check).
    if let Ok(mut data) = state.data.lock() {
        if path != "/v2/" {
            data.requests.push(format!("{method} {path}"));
        }
        for name in [header::AUTHORIZATION, header::COOKIE] {
            if let Some(val) = headers.get(&name)
                && let Ok(s) = val.to_str()
            {
                data.leaked_credentials.push(format!("{name}: {s}"));
            }
        }
    }

    // Special route to verify Azcrate rejects untrusted redirect Locations.
    if path == "/v2/test/evil-redirect" {
        let mut resp = StatusCode::TEMPORARY_REDIRECT.into_response();
        resp.headers_mut().insert(
            header::LOCATION,
            HeaderValue::from_static("https://evil.example/steal"),
        );
        return resp;
    }

    // Special route for 256 MiB deterministic zero-allocation streaming layer proof.
    if path == format!("/v2/{LARGE_STREAM_REPO}/blobs/{LARGE_STREAM_DIGEST}")
        && (method == Method::GET || method == Method::HEAD)
    {
        return serve_large_stream(&method);
    }

    if path == "/v2" || path == "/v2/" {
        let mut resp = (StatusCode::OK, Json(json!({}))).into_response();
        add_v2_header(resp.headers_mut());
        return resp;
    }

    if path == "/v2/_catalog" && method == Method::GET {
        let Ok(data) = state.data.lock() else {
            return StatusCode::INTERNAL_SERVER_ERROR.into_response();
        };
        let repos = data.manifests.keys().cloned().collect();
        return name_list(&data, data.catalogue, &path, &query, "repositories", repos);
    }

    let Some(rest) = path.strip_prefix("/v2/") else {
        return oci_err(StatusCode::NOT_FOUND, "UNSUPPORTED", "not found");
    };

    // GET /v2/{name}/tags/list
    if let Some(repo) = rest.strip_suffix("/tags/list")
        && method == Method::GET
    {
        let Ok(data) = state.data.lock() else {
            return StatusCode::INTERNAL_SERVER_ERROR.into_response();
        };
        let Some(tags) = data.tags.get(repo) else {
            return oci_err(StatusCode::NOT_FOUND, "NAME_UNKNOWN", "repository unknown");
        };
        let tags = tags.iter().cloned().collect();
        return name_list(&data, data.tag_lists, &path, &query, "tags", tags);
    }

    // POST /v2/{name}/blobs/uploads/
    if let Some(repo) = rest.strip_suffix("/blobs/uploads/")
        && method == Method::POST
    {
        let Ok(mut data) = state.data.lock() else {
            return StatusCode::INTERNAL_SERVER_ERROR.into_response();
        };
        data.next_upload += 1;
        let id = format!("upload-{}", data.next_upload);
        data.uploads.insert(id.clone(), Vec::new());
        let loc = format!(
            "{}/v2/{repo}/blobs/uploads/{id}?_state=opaque%2Btoken",
            state.origin
        );
        let mut resp = StatusCode::ACCEPTED.into_response();
        add_v2_header(resp.headers_mut());
        if let Ok(hv) = HeaderValue::from_str(&loc) {
            resp.headers_mut().insert(header::LOCATION, hv);
        }
        if let Ok(hv) = HeaderValue::from_str(&id) {
            resp.headers_mut()
                .insert(HeaderName::from_static("docker-upload-uuid"), hv);
        }
        resp.headers_mut()
            .insert(header::RANGE, HeaderValue::from_static("0-0"));
        return resp;
    }

    // PATCH / PUT / DELETE /v2/{name}/blobs/uploads/{id}
    if let Some((repo, upload_id)) = rest.rsplit_once("/blobs/uploads/") {
        if !query.contains("_state=opaque%2Btoken") {
            return oci_err(
                StatusCode::BAD_REQUEST,
                "BLOB_UPLOAD_INVALID",
                "opaque upload state query parameter was lost",
            );
        }
        if method == Method::DELETE {
            if let Ok(mut data) = state.data.lock() {
                data.uploads.remove(upload_id);
            }
            return StatusCode::NO_CONTENT.into_response();
        }
        let body_bytes = match req_body.collect().await {
            Ok(c) => c.to_bytes(),
            Err(_) => return StatusCode::BAD_REQUEST.into_response(),
        };
        if method == Method::PATCH {
            let Ok(mut data) = state.data.lock() else {
                return StatusCode::INTERNAL_SERVER_ERROR.into_response();
            };
            let Some(buf) = data.uploads.get_mut(upload_id) else {
                return oci_err(
                    StatusCode::NOT_FOUND,
                    "BLOB_UPLOAD_UNKNOWN",
                    "unknown upload",
                );
            };
            buf.extend_from_slice(&body_bytes);
            let end = buf.len().saturating_sub(1);
            let loc = format!(
                "{}/v2/{repo}/blobs/uploads/{upload_id}?_state=opaque%2Btoken",
                state.origin
            );
            let mut resp = StatusCode::ACCEPTED.into_response();
            add_v2_header(resp.headers_mut());
            if let Ok(hv) = HeaderValue::from_str(&loc) {
                resp.headers_mut().insert(header::LOCATION, hv);
            }
            if let Ok(hv) = HeaderValue::from_str(&format!("0-{end}")) {
                resp.headers_mut().insert(header::RANGE, hv);
            }
            return resp;
        }
        if method == Method::PUT {
            let expected_digest = query_param(&query, "digest").unwrap_or_default();
            let Ok(mut data) = state.data.lock() else {
                return StatusCode::INTERNAL_SERVER_ERROR.into_response();
            };
            let Some(mut buf) = data.uploads.remove(upload_id) else {
                return oci_err(
                    StatusCode::NOT_FOUND,
                    "BLOB_UPLOAD_UNKNOWN",
                    "unknown upload",
                );
            };
            buf.extend_from_slice(&body_bytes);
            let actual = sha256_digest(&buf);
            if actual != expected_digest {
                return oci_err(
                    StatusCode::BAD_REQUEST,
                    "DIGEST_INVALID",
                    "provided digest did not match uploaded content",
                );
            }
            data.blobs.insert(actual.clone(), Bytes::from(buf));
            let loc = format!("{}/v2/{repo}/blobs/{actual}", state.origin);
            let mut resp = StatusCode::CREATED.into_response();
            add_v2_header(resp.headers_mut());
            if let Ok(hv) = HeaderValue::from_str(&loc) {
                resp.headers_mut().insert(header::LOCATION, hv);
            }
            if let Ok(hv) = HeaderValue::from_str(&actual) {
                resp.headers_mut()
                    .insert(HeaderName::from_static("docker-content-digest"), hv);
            }
            return resp;
        }
        return oci_err(
            StatusCode::METHOD_NOT_ALLOWED,
            "UNSUPPORTED",
            "unsupported upload method",
        );
    }

    // HEAD / GET /v2/{name}/blobs/{digest}
    if let Some((_repo, digest)) = rest.rsplit_once("/blobs/")
        && (method == Method::GET || method == Method::HEAD)
    {
        let blob = state
            .data
            .lock()
            .ok()
            .and_then(|d| d.blobs.get(digest).cloned());
        let Some(bytes) = blob else {
            return oci_err(StatusCode::NOT_FOUND, "BLOB_UNKNOWN", "blob unknown");
        };
        return serve_blob_with_range(&method, &headers, digest, bytes);
    }

    // HEAD / GET / PUT / DELETE /v2/{name}/manifests/{reference}
    if let Some((repo, reference)) = rest.rsplit_once("/manifests/") {
        let failing = state
            .data
            .lock()
            .is_ok_and(|d| d.failing_reference.as_deref() == Some(reference));
        if failing {
            return oci_err(StatusCode::SERVICE_UNAVAILABLE, "UNAVAILABLE", "try later");
        }
        if method == Method::PUT {
            let media_type = headers
                .get(header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("application/vnd.oci.image.manifest.v1+json")
                .to_owned();
            let body_bytes = match req_body.collect().await {
                Ok(c) => c.to_bytes(),
                Err(_) => return StatusCode::BAD_REQUEST.into_response(),
            };
            let digest = sha256_digest(&body_bytes);
            if reference.starts_with("sha256:") && reference != digest {
                return oci_err(
                    StatusCode::BAD_REQUEST,
                    "DIGEST_INVALID",
                    "manifest digest mismatch",
                );
            }
            let held = state.data.lock().ok().and_then(|d| d.held_push.clone());
            if let Some(held) = &held {
                held.arrived.notify_one();
                held.store.notified().await;
            }
            let stored = StoredManifest {
                bytes: body_bytes,
                media_type,
                digest: digest.clone(),
            };
            if let Ok(mut data) = state.data.lock() {
                let repo_map = data.manifests.entry(repo.to_owned()).or_default();
                repo_map.insert(digest.clone(), stored.clone());
                repo_map.insert(reference.to_owned(), stored);
                if !reference.starts_with("sha256:") {
                    data.tags
                        .entry(repo.to_owned())
                        .or_default()
                        .insert(reference.to_owned());
                }
            }
            if let Some(held) = held {
                held.stored.notify_one();
                std::future::pending::<()>().await;
            }
            let mut resp = StatusCode::CREATED.into_response();
            add_v2_header(resp.headers_mut());
            if let Ok(hv) = HeaderValue::from_str(&digest) {
                resp.headers_mut()
                    .insert(HeaderName::from_static("docker-content-digest"), hv);
            }
            let loc = format!("{}/v2/{repo}/manifests/{digest}", state.origin);
            if let Ok(hv) = HeaderValue::from_str(&loc) {
                resp.headers_mut().insert(header::LOCATION, hv);
            }
            return resp;
        }
        if method == Method::GET || method == Method::HEAD {
            let stored = state.data.lock().ok().and_then(|d| {
                d.manifests
                    .get(repo)
                    .and_then(|m| m.get(reference).cloned())
            });
            let Some(m) = stored else {
                return oci_err(
                    StatusCode::NOT_FOUND,
                    "MANIFEST_UNKNOWN",
                    "manifest unknown",
                );
            };
            let mut builder = Response::builder().status(StatusCode::OK);
            if let Some(h) = builder.headers_mut() {
                add_v2_header(h);
                if let Ok(ct) = HeaderValue::from_str(&m.media_type) {
                    h.insert(header::CONTENT_TYPE, ct);
                }
                if let Ok(len) = HeaderValue::from_str(&m.bytes.len().to_string()) {
                    h.insert(header::CONTENT_LENGTH, len);
                }
                if let Ok(d) = HeaderValue::from_str(&m.digest) {
                    h.insert(HeaderName::from_static("docker-content-digest"), d);
                }
            }
            let body = if method == Method::HEAD {
                Body::empty()
            } else {
                Body::from(m.bytes)
            };
            return builder
                .body(body)
                .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response());
        }
        if method == Method::DELETE {
            if let Ok(mut data) = state.data.lock()
                && let Some(m) = data.manifests.get_mut(repo)
            {
                m.remove(reference);
            }
            return StatusCode::ACCEPTED.into_response();
        }
    }

    oci_err(StatusCode::NOT_FOUND, "UNSUPPORTED", "unmatched OCI route")
}

fn serve_blob_with_range(
    method: &Method,
    req_headers: &HeaderMap,
    digest: &str,
    bytes: Bytes,
) -> Response<Body> {
    let total = bytes.len();
    if let Some(range_val) = req_headers.get(header::RANGE).and_then(|v| v.to_str().ok())
        && let Some(spec) = range_val.strip_prefix("bytes=")
        && let Some((s, e)) = spec.split_once('-')
    {
        let start = s.parse::<usize>().unwrap_or(usize::MAX);
        let end = if e.is_empty() {
            total.saturating_sub(1)
        } else {
            e.parse::<usize>()
                .unwrap_or(usize::MAX)
                .min(total.saturating_sub(1))
        };
        if start >= total || start > end {
            let mut resp = StatusCode::RANGE_NOT_SATISFIABLE.into_response();
            if let Ok(hv) = HeaderValue::from_str(&format!("bytes */{total}")) {
                resp.headers_mut().insert(header::CONTENT_RANGE, hv);
            }
            return resp;
        }
        let slice = bytes.slice(start..=end);
        let mut builder = Response::builder().status(StatusCode::PARTIAL_CONTENT);
        if let Some(h) = builder.headers_mut() {
            add_v2_header(h);
            h.insert(
                header::CONTENT_TYPE,
                HeaderValue::from_static("application/octet-stream"),
            );
            if let Ok(hv) = HeaderValue::from_str(&format!("bytes {start}-{end}/{total}")) {
                h.insert(header::CONTENT_RANGE, hv);
            }
            if let Ok(hv) = HeaderValue::from_str(&slice.len().to_string()) {
                h.insert(header::CONTENT_LENGTH, hv);
            }
            if let Ok(hv) = HeaderValue::from_str(digest) {
                h.insert(HeaderName::from_static("docker-content-digest"), hv);
            }
            if let Ok(hv) = HeaderValue::from_str(&format!("\"{digest}\"")) {
                h.insert(header::ETAG, hv);
            }
        }
        let body = if *method == Method::HEAD {
            Body::empty()
        } else {
            Body::from(slice)
        };
        return builder
            .body(body)
            .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response());
    }

    let mut builder = Response::builder().status(StatusCode::OK);
    if let Some(h) = builder.headers_mut() {
        add_v2_header(h);
        h.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/octet-stream"),
        );
        if let Ok(hv) = HeaderValue::from_str(&total.to_string()) {
            h.insert(header::CONTENT_LENGTH, hv);
        }
        if let Ok(hv) = HeaderValue::from_str(digest) {
            h.insert(HeaderName::from_static("docker-content-digest"), hv);
        }
        if let Ok(hv) = HeaderValue::from_str(&format!("\"{digest}\"")) {
            h.insert(header::ETAG, hv);
        }
    }
    let body = if *method == Method::HEAD {
        Body::empty()
    } else {
        Body::from(bytes)
    };
    builder
        .body(body)
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}

fn serve_large_stream(method: &Method) -> Response<Body> {
    let mut builder = Response::builder().status(StatusCode::OK);
    if let Some(h) = builder.headers_mut() {
        add_v2_header(h);
        h.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/octet-stream"),
        );
        if let Ok(hv) = HeaderValue::from_str(&LARGE_STREAM_TOTAL_BYTES.to_string()) {
            h.insert(header::CONTENT_LENGTH, hv);
        }
        if let Ok(hv) = HeaderValue::from_str(LARGE_STREAM_DIGEST) {
            h.insert(HeaderName::from_static("docker-content-digest"), hv);
        }
    }
    if *method == Method::HEAD {
        return builder
            .body(Body::empty())
            .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response());
    }
    // Reuse a single static 256 KiB chunk 1024 times -> 256 MiB streamed with ~256 KiB RAM.
    let chunk = Bytes::from(vec![0x5Au8; LARGE_STREAM_CHUNK_BYTES]);
    let chunks = LARGE_STREAM_TOTAL_BYTES / LARGE_STREAM_CHUNK_BYTES;
    let body = Body::from_stream(stream::iter(
        (0..chunks).map(move |_| Ok::<Bytes, std::io::Error>(chunk.clone())),
    ));
    builder
        .body(body)
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}

fn add_v2_header(headers: &mut HeaderMap) {
    headers.insert(
        HeaderName::from_static("docker-distribution-api-version"),
        HeaderValue::from_static("registry/2.0"),
    );
}

fn oci_err(status: StatusCode, code: &str, msg: &str) -> Response<Body> {
    let mut resp = (status, Json(OciErrorEnvelope::single(code, msg))).into_response();
    add_v2_header(resp.headers_mut());
    resp
}

fn query_param<'a>(query: &'a str, key: &str) -> Option<&'a str> {
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=')
            && k == key
        {
            return Some(v);
        }
    }
    None
}

/// GETs `path` from a running server's admin API, sending its bearer token.
pub async fn admin_get(
    server: &azcrate::RunningServer,
    path: &'static str,
) -> Result<azuniverse_runtime::AdminResponse, ohno::AppError> {
    let client = azuniverse_runtime::AdminClient::new(
        format!("http://{}", server.admin_addr),
        Some(server.admin_token().clone()),
    );
    Ok(azuniverse_runtime::exec::spawn_blocking(move || client.get(path)).await??)
}
