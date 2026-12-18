//! Azure Container Registry (ACR) `/acr/v1/...` data-plane handlers.
//!
//! Translates repository catalog, tag listing/properties, and manifest metadata
//! queries against the configured private OCI backend without inventing Azure
//! timestamps or writable `changeableAttributes`. Unsupported ACR endpoints and
//! mutating attribute updates return explicit `501 Not Implemented` responses.

use crate::registry::ProxyState;
use axum::Json;
use axum::body::Body;
use axum::http::{HeaderValue, Method, Request, Response, StatusCode, header};
use axum::response::IntoResponse as _;
use azcrate_oci::acr::{
    AcrCatalogResponse, AcrManifestAttributes, AcrManifestListResponse,
    AcrManifestPropertiesResponse, AcrRoute, AcrTagAttributes, AcrTagListResponse,
    AcrTagPropertiesResponse, ListQuery, format_acr_next_link, paginate_by_key, parse_acr_route,
};
use azcrate_oci::oci::{
    OciErrorEnvelope, parse_config_platform, parse_manifest_summary, sha256_digest,
};
use serde::Deserialize;
use std::collections::BTreeMap;
use std::sync::Arc;

const ACCEPT_MANIFESTS: &str = "application/vnd.oci.image.manifest.v1+json, application/vnd.oci.image.index.v1+json, application/vnd.docker.distribution.manifest.v2+json, application/vnd.docker.distribution.manifest.list.v2+json";

#[derive(Deserialize)]
struct OciCatalog {
    #[serde(default)]
    repositories: Option<Vec<String>>,
}

#[derive(Deserialize)]
struct OciTagsList {
    #[serde(default)]
    tags: Option<Vec<String>>,
}

/// Dispatches an `/acr/v1/...` request.
pub async fn handle_acr_request(state: &Arc<ProxyState>, req: Request<Body>) -> Response<Body> {
    let method = req.method().clone();
    let path = req.uri().path().to_owned();
    let query_str = req.uri().query().unwrap_or_default().to_owned();

    if method != Method::GET && method != Method::HEAD {
        return acr_error(
            StatusCode::NOT_IMPLEMENTED,
            "UNSUPPORTED",
            "mutating ACR metadata operations are not implemented by Azcrate",
        );
    }

    let Some(route) = parse_acr_route(&path) else {
        return acr_error(StatusCode::NOT_FOUND, "NAME_UNKNOWN", "unknown ACR route");
    };

    let (query, api_version) = parse_query(&query_str);

    let mut resp = match route {
        AcrRoute::Catalog => handle_catalog(state, &path, &query, api_version.as_deref()).await,
        AcrRoute::TagsList { repository } => {
            handle_tags_list(state, &path, &repository, &query, api_version.as_deref()).await
        }
        AcrRoute::TagProperties { repository, tag } => {
            handle_tag_properties(state, &repository, &tag).await
        }
        AcrRoute::ManifestsList { repository } => {
            handle_manifests_list(state, &path, &repository, &query, api_version.as_deref()).await
        }
        AcrRoute::ManifestProperties { repository, digest } => {
            handle_manifest_properties(state, &repository, &digest).await
        }
        AcrRoute::Unsupported { reason } => {
            acr_error(StatusCode::NOT_IMPLEMENTED, "UNSUPPORTED", reason)
        }
    };
    resp.headers_mut().insert(
        header::HeaderName::from_static("docker-distribution-api-version"),
        HeaderValue::from_static("registry/2.0"),
    );
    resp
}

async fn handle_catalog(
    state: &Arc<ProxyState>,
    path: &str,
    query: &ListQuery,
    api_version: Option<&str>,
) -> Response<Body> {
    let limit = match query.validate() {
        Ok(n) => n,
        Err(err) => {
            return acr_error(StatusCode::BAD_REQUEST, "UNSUPPORTED", &err.to_string());
        }
    };

    let mut repos = Vec::new();
    let mut next_path = Some("/v2/_catalog".to_owned());
    let mut pages = 0usize;
    while let Some(page_path) = next_path.take() {
        pages += 1;
        if pages > 100 {
            break;
        }
        let Ok((status, headers, body)) = state
            .upstream
            .get_bounded(Method::GET, &page_path, None)
            .await
        else {
            return acr_error(
                StatusCode::BAD_GATEWAY,
                "UNAVAILABLE",
                "upstream OCI registry backend is unavailable",
            );
        };
        if status != StatusCode::OK {
            return acr_error(status, "UNAVAILABLE", "backend catalog query failed");
        }
        let parsed: OciCatalog = match serde_json::from_slice(&body) {
            Ok(p) => p,
            Err(_) => {
                return acr_error(
                    StatusCode::BAD_GATEWAY,
                    "UNAVAILABLE",
                    "backend returned invalid catalog JSON",
                );
            }
        };
        if let Some(mut page_repos) = parsed.repositories {
            repos.append(&mut page_repos);
        }
        next_path = extract_next_link_path(&headers);
    }

    let (page, next) = paginate_by_key(repos, query.last.as_deref(), limit, String::as_str);

    let mut resp = (
        StatusCode::OK,
        Json(AcrCatalogResponse { repositories: page }),
    )
        .into_response();
    if let Some(last_key) = next {
        let link = format_acr_next_link(path, &last_key, limit, api_version);
        if let Ok(hv) = HeaderValue::from_str(&link) {
            resp.headers_mut().insert(header::LINK, hv);
        }
    }
    resp
}

async fn handle_tags_list(
    state: &Arc<ProxyState>,
    path: &str,
    repository: &str,
    query: &ListQuery,
    api_version: Option<&str>,
) -> Response<Body> {
    let limit = match query.validate() {
        Ok(n) => n,
        Err(err) => {
            return acr_error(StatusCode::BAD_REQUEST, "UNSUPPORTED", &err.to_string());
        }
    };

    let tags = match fetch_repo_tags(state, repository).await {
        Ok(t) => t,
        Err(resp) => return resp,
    };

    let (page_names, next) = paginate_by_key(tags, query.last.as_deref(), limit, String::as_str);

    let mut entries = Vec::with_capacity(page_names.len());
    for tag in page_names {
        if let Some(digest) = resolve_tag_digest(state, repository, &tag).await {
            entries.push(AcrTagAttributes { name: tag, digest });
        }
    }

    let mut resp = (
        StatusCode::OK,
        Json(AcrTagListResponse {
            registry: state.external_origin.authority(),
            image_name: repository.to_owned(),
            tags: entries,
        }),
    )
        .into_response();
    if let Some(last_key) = next {
        let link = format_acr_next_link(path, &last_key, limit, api_version);
        if let Ok(hv) = HeaderValue::from_str(&link) {
            resp.headers_mut().insert(header::LINK, hv);
        }
    }
    resp
}

async fn handle_tag_properties(
    state: &Arc<ProxyState>,
    repository: &str,
    tag: &str,
) -> Response<Body> {
    match resolve_tag_digest(state, repository, tag).await {
        Some(digest) => (
            StatusCode::OK,
            Json(AcrTagPropertiesResponse {
                registry: state.external_origin.authority(),
                image_name: repository.to_owned(),
                tag: AcrTagAttributes {
                    name: tag.to_owned(),
                    digest,
                },
            }),
        )
            .into_response(),
        None => acr_error(
            StatusCode::NOT_FOUND,
            "TAG_UNKNOWN",
            "tag not found in repository",
        ),
    }
}

async fn handle_manifests_list(
    state: &Arc<ProxyState>,
    path: &str,
    repository: &str,
    query: &ListQuery,
    api_version: Option<&str>,
) -> Response<Body> {
    let limit = match query.validate() {
        Ok(n) => n,
        Err(err) => {
            return acr_error(StatusCode::BAD_REQUEST, "UNSUPPORTED", &err.to_string());
        }
    };

    let tags = match fetch_repo_tags(state, repository).await {
        Ok(t) => t,
        Err(resp) => return resp,
    };

    // Map each distinct manifest digest to all tags pointing to it.
    let mut by_digest: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for tag in tags {
        if let Some(digest) = resolve_tag_digest(state, repository, &tag).await {
            by_digest.entry(digest).or_default().push(tag);
        }
    }

    let mut digests: Vec<String> = by_digest.keys().cloned().collect();
    digests.sort();
    let (page_digests, next) =
        paginate_by_key(digests, query.last.as_deref(), limit, String::as_str);

    let mut manifests = Vec::with_capacity(page_digests.len());
    for digest in page_digests {
        let mut tag_list = by_digest.remove(&digest).unwrap_or_default();
        tag_list.sort();
        if let Ok(attrs) = fetch_manifest_attributes(state, repository, &digest, tag_list).await {
            manifests.push(attrs);
        }
    }

    let mut resp = (
        StatusCode::OK,
        Json(AcrManifestListResponse {
            registry: state.external_origin.authority(),
            image_name: repository.to_owned(),
            manifests,
        }),
    )
        .into_response();
    if let Some(last_key) = next {
        let link = format_acr_next_link(path, &last_key, limit, api_version);
        if let Ok(hv) = HeaderValue::from_str(&link) {
            resp.headers_mut().insert(header::LINK, hv);
        }
    }
    resp
}

async fn handle_manifest_properties(
    state: &Arc<ProxyState>,
    repository: &str,
    digest: &str,
) -> Response<Body> {
    let mut matching_tags = Vec::new();
    if let Ok(tags) = fetch_repo_tags(state, repository).await {
        for tag in tags {
            if resolve_tag_digest(state, repository, &tag).await.as_deref() == Some(digest) {
                matching_tags.push(tag);
            }
        }
        matching_tags.sort();
    }

    match fetch_manifest_attributes(state, repository, digest, matching_tags).await {
        Ok(manifest) => (
            StatusCode::OK,
            Json(AcrManifestPropertiesResponse {
                registry: state.external_origin.authority(),
                image_name: repository.to_owned(),
                manifest,
            }),
        )
            .into_response(),
        Err(resp) => resp,
    }
}

async fn fetch_repo_tags(
    state: &Arc<ProxyState>,
    repository: &str,
) -> Result<Vec<String>, Response<Body>> {
    let path = format!("/v2/{repository}/tags/list");
    let Ok((status, _, body)) = state.upstream.get_bounded(Method::GET, &path, None).await else {
        return Err(acr_error(
            StatusCode::BAD_GATEWAY,
            "UNAVAILABLE",
            "upstream OCI registry backend is unavailable",
        ));
    };
    if status == StatusCode::NOT_FOUND {
        return Err(acr_error(
            StatusCode::NOT_FOUND,
            "NAME_UNKNOWN",
            "repository name not known to registry",
        ));
    }
    if status != StatusCode::OK {
        return Err(acr_error(
            status,
            "UNAVAILABLE",
            "backend tags listing failed",
        ));
    }
    let parsed: OciTagsList = serde_json::from_slice(&body).map_err(|_| {
        acr_error(
            StatusCode::BAD_GATEWAY,
            "UNAVAILABLE",
            "backend returned invalid tags JSON",
        )
    })?;
    Ok(parsed.tags.unwrap_or_default())
}

async fn resolve_tag_digest(
    state: &Arc<ProxyState>,
    repository: &str,
    tag: &str,
) -> Option<String> {
    let path = format!("/v2/{repository}/manifests/{tag}");
    let (status, headers, _) = state
        .upstream
        .get_bounded(Method::HEAD, &path, Some(ACCEPT_MANIFESTS))
        .await
        .ok()?;
    if status != StatusCode::OK {
        return None;
    }
    headers
        .get("docker-content-digest")
        .and_then(|v| v.to_str().ok())
        .map(ToOwned::to_owned)
}

async fn fetch_manifest_attributes(
    state: &Arc<ProxyState>,
    repository: &str,
    digest: &str,
    tags: Vec<String>,
) -> Result<AcrManifestAttributes, Response<Body>> {
    let path = format!("/v2/{repository}/manifests/{digest}");
    let Ok((status, headers, body)) = state
        .upstream
        .get_bounded(Method::GET, &path, Some(ACCEPT_MANIFESTS))
        .await
    else {
        return Err(acr_error(
            StatusCode::BAD_GATEWAY,
            "UNAVAILABLE",
            "upstream OCI registry backend is unavailable",
        ));
    };
    if status == StatusCode::NOT_FOUND {
        return Err(acr_error(
            StatusCode::NOT_FOUND,
            "MANIFEST_UNKNOWN",
            "manifest unknown",
        ));
    }
    if status != StatusCode::OK {
        return Err(acr_error(
            status,
            "UNAVAILABLE",
            "backend manifest lookup failed",
        ));
    }

    let computed = sha256_digest(&body);
    if computed != digest {
        return Err(acr_error(
            StatusCode::BAD_GATEWAY,
            "DIGEST_INVALID",
            "backend manifest bytes did not match requested digest",
        ));
    }

    let header_ct = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok());
    let summary = parse_manifest_summary(&body, header_ct).map_err(|_| {
        acr_error(
            StatusCode::BAD_GATEWAY,
            "MANIFEST_INVALID",
            "manifest JSON could not be parsed",
        )
    })?;

    let mut architecture = summary.platform_architecture;
    let mut os = summary.platform_os;

    if (architecture.is_none() || os.is_none())
        && let Some(cfg_digest) = summary.config_digest
    {
        let cfg_path = format!("/v2/{repository}/blobs/{cfg_digest}");
        if let Ok((StatusCode::OK, _, cfg_bytes)) = state
            .upstream
            .get_bounded(Method::GET, &cfg_path, None)
            .await
        {
            let (cfg_arch, cfg_os) = parse_config_platform(&cfg_bytes);
            if architecture.is_none() {
                architecture = cfg_arch;
            }
            if os.is_none() {
                os = cfg_os;
            }
        }
    }

    Ok(AcrManifestAttributes {
        digest: computed,
        image_size: summary.total_size,
        media_type: summary.media_type,
        config_media_type: summary.config_media_type,
        tags,
        architecture,
        os,
    })
}

fn extract_next_link_path(headers: &http::HeaderMap) -> Option<String> {
    let raw = headers.get(header::LINK)?.to_str().ok()?;
    for entry in raw.split(',') {
        let entry = entry.trim();
        if !entry.contains("rel=\"next\"") {
            continue;
        }
        let rest = entry.strip_prefix('<')?;
        let (url, _) = rest.split_once('>')?;
        if url.starts_with('/') {
            return Some(url.to_owned());
        }
        if let Ok(uri) = url.parse::<http::Uri>()
            && let Some(pq) = uri.path_and_query()
        {
            return Some(pq.as_str().to_owned());
        }
    }
    None
}

fn parse_query(raw: &str) -> (ListQuery, Option<String>) {
    let mut q = ListQuery::default();
    let mut api_version = None;
    for pair in raw.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        let decoded = percent_encoding::percent_decode_str(v)
            .decode_utf8_lossy()
            .into_owned();
        match k {
            "last" if !decoded.is_empty() => q.last = Some(decoded),
            "n" => {
                q.n = decoded.parse::<usize>().ok().or(Some(0));
            }
            "orderby" if !decoded.is_empty() => q.orderby = Some(decoded),
            "api-version" if !decoded.is_empty() => api_version = Some(decoded),
            _ => {}
        }
    }
    (q, api_version)
}

fn acr_error(status: StatusCode, code: &str, message: &str) -> Response<Body> {
    let mut resp = (status, Json(OciErrorEnvelope::single(code, message))).into_response();
    resp.headers_mut().insert(
        header::HeaderName::from_static("docker-distribution-api-version"),
        HeaderValue::from_static("registry/2.0"),
    );
    resp
}
