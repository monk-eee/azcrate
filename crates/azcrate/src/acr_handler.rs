//! Azure Container Registry (ACR) `/acr/v1/...` data-plane handlers.
//!
//! Translates repository catalog, tag listing/properties, and manifest metadata
//! queries against the configured private OCI backend without inventing Azure
//! timestamps or writable `changeableAttributes`. Unsupported ACR endpoints and
//! mutating attribute updates return explicit `501 Not Implemented` responses.

use crate::manifest_listings::TagsByDigest;
use crate::registry::{ProxyState, map_upstream_error};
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
use futures_util::stream::{self, StreamExt as _};
use percent_encoding::{NON_ALPHANUMERIC, percent_decode_str, utf8_percent_encode};
use serde::{Deserialize, Deserializer};
use std::collections::HashSet;
use std::sync::Arc;

const ACCEPT_MANIFESTS: &str = "application/vnd.oci.image.manifest.v1+json, application/vnd.oci.image.index.v1+json, application/vnd.docker.distribution.manifest.v2+json, application/vnd.docker.distribution.manifest.list.v2+json";

/// One page of `/v2/_catalog` or `/v2/{name}/tags/list`.
#[derive(Deserialize)]
struct NamePage {
    #[serde(
        default,
        rename = "repositories",
        alias = "tags",
        deserialize_with = "null_as_empty"
    )]
    names: Vec<String>,
}

/// Distribution sends `null` for a repository without tags.
fn null_as_empty<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Vec<String>, D::Error> {
    Option::deserialize(deserializer).map(Option::unwrap_or_default)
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
    let own_param = |name: &str| {
        let mut pairs = query_str.split('&').filter_map(|pair| pair.split_once('='));
        pairs.find(|(key, _)| *key == name).map(|(_, value)| value)
    };
    let listing = own_param("listing");
    let order = own_param("order").and_then(CatalogueOrder::parse);

    let mut resp = match route {
        AcrRoute::Catalog => {
            handle_catalog(state, &path, &query, api_version.as_deref(), order).await
        }
        AcrRoute::TagsList { repository } => {
            handle_tags_list(state, &path, &repository, &query, api_version.as_deref()).await
        }
        AcrRoute::TagProperties { repository, tag } => {
            handle_tag_properties(state, &repository, &tag).await
        }
        AcrRoute::ManifestsList { repository } => {
            let api_version = api_version.as_deref();
            handle_manifests_list(state, &path, &repository, &query, api_version, listing).await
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
    order: Option<CatalogueOrder>,
) -> Response<Body> {
    let limit = match query.validate() {
        Ok(n) => n,
        Err(err) => {
            return acr_error(StatusCode::BAD_REQUEST, "UNSUPPORTED", &err.to_string());
        }
    };

    let (page, next, order) =
        match fetch_catalogue_page(state, query.last.as_deref(), limit, order).await {
            Ok(page) => page,
            Err(resp) => return resp,
        };

    let mut resp = (
        StatusCode::OK,
        Json(AcrCatalogResponse { repositories: page }),
    )
        .into_response();
    if let Some(last_key) = next {
        let link = with_param(
            &format_acr_next_link(path, &last_key, limit, api_version),
            "order",
            order.as_str(),
        );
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
        Ok(tags) => tags,
        Err(resp) => return resp,
    };

    let (page_names, next) = paginate_by_key(tags, query.last.as_deref(), limit, String::as_str);

    let mut entries = Vec::with_capacity(page_names.len());
    for tag in page_names {
        match resolve_tag_digest(state, repository, &tag).await {
            Ok(Some(digest)) => entries.push(AcrTagAttributes { name: tag, digest }),
            // Deleted since the list was read.
            Ok(None) => {}
            Err(resp) => return resp,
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
        Ok(Some(digest)) => (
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
        Ok(None) => acr_error(
            StatusCode::NOT_FOUND,
            "TAG_UNKNOWN",
            "tag not found in repository",
        ),
        Err(resp) => resp,
    }
}

async fn handle_manifests_list(
    state: &Arc<ProxyState>,
    path: &str,
    repository: &str,
    query: &ListQuery,
    api_version: Option<&str>,
    listing: Option<&str>,
) -> Response<Body> {
    let limit = match query.validate() {
        Ok(n) => n,
        Err(err) => {
            return acr_error(StatusCode::BAD_REQUEST, "UNSUPPORTED", &err.to_string());
        }
    };

    let changes = state.manifest_listings.changes();
    let kept = listing.and_then(|id| state.manifest_listings.find(id, repository));
    let is_kept = kept.is_some();
    let by_digest = match kept {
        Some(tags) => tags,
        None => match fetch_tags_by_digest(state, repository).await {
            Ok(tags) => Arc::new(tags),
            Err(resp) => return resp,
        },
    };

    let digests: Vec<String> = by_digest.keys().cloned().collect();
    let (page_digests, next) =
        paginate_by_key(digests, query.last.as_deref(), limit, String::as_str);

    let mut manifests = Vec::with_capacity(page_digests.len());
    for digest in page_digests {
        let tag_list = by_digest.get(&digest).cloned().unwrap_or_default();
        match fetch_manifest_attributes(state, repository, &digest, tag_list).await {
            Ok(attrs) => manifests.push(attrs),
            Err(resp) if resp.status() == StatusCode::NOT_FOUND => {}
            Err(resp) => return resp,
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
        let mut link = format_acr_next_link(path, &last_key, limit, api_version);
        let id = if is_kept {
            listing.map(ToOwned::to_owned)
        } else {
            state
                .manifest_listings
                .keep(repository, &by_digest, changes)
        };
        if let Some(id) = id {
            link = with_param(&link, "listing", &id);
        }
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
    let tags = match fetch_repo_tags(state, repository).await {
        Ok(tags) => tags,
        // Some registries answer 404 here when a repository holds only untagged manifests.
        Err(resp) if resp.status() == StatusCode::NOT_FOUND => Vec::new(),
        Err(resp) => return resp,
    };
    let mut matching_tags = Vec::new();
    for tag in tags {
        match resolve_tag_digest(state, repository, &tag).await {
            Ok(found) if found.as_deref() == Some(digest) => matching_tags.push(tag),
            Ok(_) => {}
            Err(resp) => return resp,
        }
    }
    matching_tags.sort();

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

/// Looks up the manifest behind every tag, a few at a time.
async fn fetch_tags_by_digest(
    state: &Arc<ProxyState>,
    repository: &str,
) -> Result<TagsByDigest, Response<Body>> {
    let mut tags = fetch_repo_tags(state, repository).await?;
    tags.sort();
    let mut lookups = stream::iter(tags)
        .map(|tag| async move {
            let digest = resolve_tag_digest(state, repository, &tag).await?;
            Ok::<_, Response<Body>>((tag, digest))
        })
        .buffered(8);
    let mut by_digest = TagsByDigest::new();
    while let Some(lookup) = lookups.next().await {
        if let (tag, Some(digest)) = lookup? {
            by_digest.entry(digest).or_default().push(tag);
        }
    }
    Ok(by_digest)
}

/// Always reads the whole list. Registries can't be trusted to continue a tag list: Distribution
/// 2.8 ignores `last` and does not sort, and 3.0 skips a tag if the one in `last` was deleted.
async fn fetch_repo_tags(
    state: &Arc<ProxyState>,
    repository: &str,
) -> Result<Vec<String>, Response<Body>> {
    fetch_all_names(state, &format!("/v2/{repository}/tags/list")).await
}

/// Reads every page of an upstream name list. A list that can't be completed is an
/// error, because a short one would look as if the missing names did not exist.
async fn fetch_all_names(
    state: &Arc<ProxyState>,
    list: &str,
) -> Result<Vec<String>, Response<Body>> {
    let mut pages = NamePages::new(state, list.to_owned());
    let mut names = Vec::new();
    while let Some(mut page) = pages.next().await? {
        names.append(&mut page.names);
    }
    Ok(names)
}

const CATALOGUE: &str = "/v2/_catalog";

/// Who decides the order of a catalogue listing. Azcrate's `Link` carries it from page to page,
/// so that a listing never changes its order on the way.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum CatalogueOrder {
    /// The upstream continues by name.
    Upstream,
    /// Azcrate reads the whole catalogue for each page and sorts it by path.
    Path,
}

impl CatalogueOrder {
    fn parse(value: &str) -> Option<Self> {
        match value {
            "upstream" => Some(Self::Upstream),
            "path" => Some(Self::Path),
            _ => None,
        }
    }

    const fn as_str(self) -> &'static str {
        match self {
            Self::Upstream => "upstream",
            Self::Path => "path",
        }
    }
}

/// Adds a parameter of our own to the URL in a `Link` value.
fn with_param(link: &str, name: &str, value: &str) -> String {
    link.replacen('>', &format!("&{name}={value}>"), 1)
}

/// Reads up to `limit` repositories that follow `last`, the name to continue from if there are
/// more, and the order to continue in. Reads only the upstream pages it needs if the upstream
/// continues by name, and otherwise the whole list.
async fn fetch_catalogue_page(
    state: &Arc<ProxyState>,
    last: Option<&str>,
    limit: usize,
    order: Option<CatalogueOrder>,
) -> Result<(Vec<String>, Option<String>, CatalogueOrder), Response<Body>> {
    let continued = if order == Some(CatalogueOrder::Path) {
        None
    } else {
        continue_by_name(state, last, limit).await?
    };
    let (mut names, order) = match continued {
        Some(names) => (names, CatalogueOrder::Upstream),
        None => {
            let all = fetch_all_names(state, CATALOGUE).await?;
            if order == Some(CatalogueOrder::Upstream) {
                (rest_of_upstream_order(all, last), CatalogueOrder::Upstream)
            } else {
                (rest_by_path(all, last), CatalogueOrder::Path)
            }
        }
    };
    let more = names.len() > limit;
    names.truncate(limit);
    let next = names.last().filter(|_| more).cloned();
    Ok((names, next, order))
}

/// Asks the upstream for the repositories after `last`, in its own order, until there are more
/// than `limit`. Returns `None` unless its links show that it really continues by name: some
/// registries ignore `last`, and Quay continues with tokens of its own.
async fn continue_by_name(
    state: &Arc<ProxyState>,
    last: Option<&str>,
    limit: usize,
) -> Result<Option<Vec<String>>, Response<Body>> {
    let first_page = last.map_or_else(
        || CATALOGUE.to_owned(),
        |last| {
            format!(
                "{CATALOGUE}?last={}",
                utf8_percent_encode(last, NON_ALPHANUMERIC)
            )
        },
    );
    let mut pages = NamePages::new(state, first_page);
    let mut names = Vec::new();
    while names.len() <= limit
        && let Some(mut page) = pages.next().await?
    {
        let trusted = match &pages.next_page {
            Some(next) => {
                continues_after(next, &page.names)
                    && !last.is_some_and(|last| page.names.iter().any(|name| name == last))
            }
            None if !names.is_empty() => true,
            // The rest of the list, or all of it again? The start of the list tells.
            None if last.is_some() => {
                let mut start = NamePages::new(state, CATALOGUE.to_owned());
                let first = start.next().await?;
                first
                    .zip(start.next_page)
                    .is_some_and(|(first, next)| continues_after(&next, &first.names))
            }
            None => false,
        };
        if !trusted {
            return Ok(None);
        }
        names.append(&mut page.names);
    }
    Ok(Some(names))
}

/// Whether the next-page link continues after the last name on the page.
fn continues_after(next: &str, names: &[String]) -> bool {
    next.split_once('?')
        .into_iter()
        .flat_map(|(_, query)| query.split('&'))
        .find_map(|pair| pair.strip_prefix("last="))
        .is_some_and(|last| {
            percent_decode_str(last)
                .decode_utf8()
                .is_ok_and(|last| names.last().is_some_and(|name| *name == last))
        })
}

/// Sorts by path as Distribution does: `a`, `a/b`, `a-b`.
fn by_path(name: &str) -> String {
    name.replace('/', "\0")
}

/// The names in a complete list that follow `last` by path, whatever order the list has.
fn rest_by_path(mut names: Vec<String>, last: Option<&str>) -> Vec<String> {
    names.sort_by_key(|name| by_path(name));
    if let Some(last) = last {
        names.retain(|name| by_path(name) > by_path(last));
    }
    names
}

/// The rest of a listing that began in the upstream's own order, when what is left of the
/// catalogue has shrunk to a single page. That order is by path in Distribution and by name in
/// others.
fn rest_of_upstream_order(mut names: Vec<String>, last: Option<&str>) -> Vec<String> {
    let is_by_path = names.is_sorted_by_key(|name| by_path(name));
    let is_by_name = names.is_sorted();
    if !is_by_path {
        names.sort();
    }
    let Some(last) = last else {
        return names;
    };
    if let Some(index) = names.iter().position(|name| name == last) {
        return names.split_off(index + 1);
    }
    // `last` was deleted. If both orders fit, prefer a repeated name to a missing one.
    names.retain(|name| {
        (is_by_path && by_path(name) > by_path(last))
            || ((is_by_name || !is_by_path) && name.as_str() > last)
    });
    names
}

/// Walks an upstream name list page by page.
struct NamePages<'a> {
    state: &'a Arc<ProxyState>,
    next_page: Option<String>,
    seen: HashSet<String>,
}

impl<'a> NamePages<'a> {
    fn new(state: &'a Arc<ProxyState>, first_page: String) -> Self {
        Self {
            state,
            next_page: Some(first_page),
            seen: HashSet::new(),
        }
    }

    async fn next(&mut self) -> Result<Option<NamePage>, Response<Body>> {
        let Some(page) = self.next_page.take() else {
            return Ok(None);
        };
        let (status, headers, body) = self
            .state
            .upstream
            .get_bounded(Method::GET, &page, None)
            .await
            .map_err(|err| map_upstream_error(&err))?;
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
                "the upstream registry could not list all names",
            ));
        }
        let parsed = serde_json::from_slice(&body).map_err(|_| {
            acr_error(
                StatusCode::BAD_GATEWAY,
                "UNAVAILABLE",
                "the upstream registry returned an invalid list",
            )
        })?;
        self.seen.insert(page);
        self.next_page = match next_link(&headers) {
            NextLink::None => None,
            NextLink::Page(next) if !self.seen.contains(&next) => Some(next),
            NextLink::Page(_) | NextLink::Invalid => {
                return Err(acr_error(
                    StatusCode::BAD_GATEWAY,
                    "UNAVAILABLE",
                    "the upstream registry's list can't be completed: its link to the next page \
                     is invalid or repeats a page",
                ));
            }
        };
        Ok(Some(parsed))
    }
}

/// Looks up the digest behind a tag. `Ok(None)` means the tag does not exist.
async fn resolve_tag_digest(
    state: &Arc<ProxyState>,
    repository: &str,
    tag: &str,
) -> Result<Option<String>, Response<Body>> {
    let path = format!("/v2/{repository}/manifests/{tag}");
    let (status, headers, _) = state
        .upstream
        .get_bounded(Method::HEAD, &path, Some(ACCEPT_MANIFESTS))
        .await
        .map_err(|err| map_upstream_error(&err))?;
    if status == StatusCode::NOT_FOUND {
        return Ok(None);
    }
    let digest = headers
        .get("docker-content-digest")
        .and_then(|v| v.to_str().ok());
    match digest {
        Some(digest) if status == StatusCode::OK => Ok(Some(digest.to_owned())),
        _ => Err(acr_error(
            StatusCode::BAD_GATEWAY,
            "UNAVAILABLE",
            &format!("the upstream registry did not return a digest for tag '{tag}'"),
        )),
    }
}

async fn fetch_manifest_attributes(
    state: &Arc<ProxyState>,
    repository: &str,
    digest: &str,
    tags: Vec<String>,
) -> Result<AcrManifestAttributes, Response<Body>> {
    let path = format!("/v2/{repository}/manifests/{digest}");
    let (status, headers, body) = state
        .upstream
        .get_bounded(Method::GET, &path, Some(ACCEPT_MANIFESTS))
        .await
        .map_err(|err| map_upstream_error(&err))?;
    if status == StatusCode::NOT_FOUND {
        return Err(acr_error(
            StatusCode::NOT_FOUND,
            "MANIFEST_UNKNOWN",
            &format!("manifest {digest} is unknown"),
        ));
    }
    if status != StatusCode::OK {
        return Err(acr_error(
            status,
            "UNAVAILABLE",
            &format!("the upstream registry could not return manifest {digest}"),
        ));
    }

    let computed = sha256_digest(&body);
    if computed != digest {
        return Err(acr_error(
            StatusCode::BAD_GATEWAY,
            "DIGEST_INVALID",
            &format!("the upstream registry returned other content for manifest {digest}"),
        ));
    }

    let header_ct = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok());
    let summary = parse_manifest_summary(&body, header_ct).map_err(|_| {
        acr_error(
            StatusCode::BAD_GATEWAY,
            "MANIFEST_INVALID",
            &format!("manifest {digest} is not valid manifest JSON"),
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

#[derive(Debug, Eq, PartialEq)]
enum NextLink {
    None,
    /// Path and query on the configured upstream; the link's own host is ignored.
    Page(String),
    Invalid,
}

fn next_link(headers: &http::HeaderMap) -> NextLink {
    for value in headers.get_all(header::LINK) {
        let Ok(value) = value.to_str() else {
            return NextLink::Invalid;
        };
        for entry in value.split(',') {
            let (target, params) = entry.split_once('>').unwrap_or((entry, ""));
            let is_next = params.split(';').any(|param| {
                param.split_once('=').is_some_and(|(name, rel)| {
                    name.trim().eq_ignore_ascii_case("rel")
                        && rel.trim().trim_matches('"').eq_ignore_ascii_case("next")
                })
            });
            if !is_next {
                continue;
            }
            let page = target
                .trim()
                .strip_prefix('<')
                .and_then(|url| url.parse::<http::Uri>().ok())
                .and_then(|uri| uri.path_and_query().map(ToString::to_string))
                .filter(|page| page.starts_with("/v2/"));
            return page.map_or(NextLink::Invalid, NextLink::Page);
        }
    }
    NextLink::None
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn next_link_is_found_in_every_common_form() {
        let page = |p: &str| NextLink::Page(p.to_owned());
        for (value, expected) in [
            (
                "</v2/_catalog?last=b>; rel=\"next\"",
                page("/v2/_catalog?last=b"),
            ),
            (
                "</v2/_catalog?last=b>; rel=next",
                page("/v2/_catalog?last=b"),
            ),
            (
                "<https://registry.example.com/v2/a/tags/list?last=b&n=1>;rel=\"next\"",
                page("/v2/a/tags/list?last=b&n=1"),
            ),
            (
                "</v2/_catalog>; rel=\"first\", </v2/_catalog?last=b>; rel=\"next\"",
                page("/v2/_catalog?last=b"),
            ),
            ("</v2/_catalog>; rel=\"first\"", NextLink::None),
            ("</admin>; rel=\"next\"", NextLink::Invalid),
            ("<>; rel=\"next\"", NextLink::Invalid),
        ] {
            let mut headers = http::HeaderMap::new();
            headers.insert(header::LINK, HeaderValue::from_static(value));
            assert_eq!(next_link(&headers), expected, "{value}");
        }
        assert_eq!(next_link(&http::HeaderMap::new()), NextLink::None);
    }
}
