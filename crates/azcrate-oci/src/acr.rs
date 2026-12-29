//! Azure Container Registry (ACR) data-plane REST contracts (`/acr/v1/...`).
//!
//! Targets the wire contract used by `Azure.Containers.ContainerRegistry`
//! (`api-version=2021-07-01` / `2021-04-01`):
//! - `GET /acr/v1/_catalog`
//! - `GET /acr/v1/{name}/_tags`
//! - `GET /acr/v1/{name}/_tags/{reference}`
//! - `GET /acr/v1/{name}/_manifests`
//! - `GET /acr/v1/{name}/_manifests/{digest}`
//!
//! Azcrate intentionally never fabricates Azure timestamps or writable
//! `changeableAttributes` from OCI metadata that does not contain them.

use crate::oci::{is_valid_repository_name, is_valid_sha256_digest, is_valid_tag};
use percent_encoding::{NON_ALPHANUMERIC, utf8_percent_encode};
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Default maximum page size when `n` is omitted.
pub const DEFAULT_PAGE_SIZE: usize = 100;
/// Hard ceiling on `n` to bound response work.
pub const MAX_PAGE_SIZE: usize = 1_000;

/// Supported ACR data-plane route classification.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum AcrRoute {
    Catalog,
    TagsList {
        repository: String,
    },
    TagProperties {
        repository: String,
        tag: String,
    },
    ManifestsList {
        repository: String,
    },
    ManifestProperties {
        repository: String,
        digest: String,
    },
    /// Recognised `/acr/v1/...` path whose operation is explicitly unsupported.
    Unsupported {
        reason: &'static str,
    },
}

/// Service name in ACR operation coverage ledgers (ADR-0024).
pub const ACR_SERVICE: &str = "containerregistry";
/// REST `operationId` of `GET /acr/v1/{name}/_tags` in the ACR data-plane specification.
pub const GET_TAGS: &str = "ContainerRegistry_GetTags";
/// REST `operationId` of `GET /acr/v1/{name}/_tags/{reference}`.
pub const GET_TAG_PROPERTIES: &str = "ContainerRegistry_GetTagProperties";
/// Every operation ID that [`AcrRoute::operation_id`] returns.
pub const NAMED_OPERATIONS: [&str; 2] = [GET_TAGS, GET_TAG_PROPERTIES];

impl AcrRoute {
    /// The REST `operationId` a `GET` or `HEAD` on this route serves, for routes
    /// that are named so far. Other methods never reach a route handler.
    #[must_use]
    pub const fn operation_id(&self) -> Option<&'static str> {
        match self {
            Self::TagsList { .. } => Some(GET_TAGS),
            Self::TagProperties { .. } => Some(GET_TAG_PROPERTIES),
            Self::Catalog
            | Self::ManifestsList { .. }
            | Self::ManifestProperties { .. }
            | Self::Unsupported { .. } => None,
        }
    }
}

/// Parses an `/acr/v1/...` path into a typed [`AcrRoute`].
///
/// The Azure Container Registry SDKs (e.g. `Azure.Containers.ContainerRegistry`)
/// percent-encode `/` inside nested repository names (`demo%2Ftool`) and `:` inside
/// manifest digests (`sha256%3A...`), so path segments are decoded before validation.
#[must_use]
pub fn parse_acr_route(path: &str) -> Option<AcrRoute> {
    let rest = path.strip_prefix("/acr/v1/")?;
    if rest == "_catalog" {
        return Some(AcrRoute::Catalog);
    }

    if let Some(raw_repo) = rest.strip_suffix("/_tags") {
        let repo = decode_segment(raw_repo);
        if is_valid_repository_name(&repo) {
            return Some(AcrRoute::TagsList { repository: repo });
        }
        return Some(AcrRoute::Unsupported {
            reason: "invalid repository name in /acr/v1/{name}/_tags",
        });
    }

    if let Some((raw_repo, raw_tag)) = rest.rsplit_once("/_tags/") {
        let repo = decode_segment(raw_repo);
        let tag = decode_segment(raw_tag);
        if is_valid_repository_name(&repo) && is_valid_tag(&tag) {
            return Some(AcrRoute::TagProperties {
                repository: repo,
                tag,
            });
        }
        return Some(AcrRoute::Unsupported {
            reason: "invalid repository or tag in /acr/v1/{name}/_tags/{reference}",
        });
    }

    if let Some(raw_repo) = rest.strip_suffix("/_manifests") {
        let repo = decode_segment(raw_repo);
        if is_valid_repository_name(&repo) {
            return Some(AcrRoute::ManifestsList { repository: repo });
        }
        return Some(AcrRoute::Unsupported {
            reason: "invalid repository name in /acr/v1/{name}/_manifests",
        });
    }

    if let Some((raw_repo, raw_digest)) = rest.rsplit_once("/_manifests/") {
        let repo = decode_segment(raw_repo);
        let digest = decode_segment(raw_digest);
        if is_valid_repository_name(&repo) && is_valid_sha256_digest(&digest) {
            return Some(AcrRoute::ManifestProperties {
                repository: repo,
                digest,
            });
        }
        return Some(AcrRoute::Unsupported {
            reason: "invalid repository or digest in /acr/v1/{name}/_manifests/{digest}",
        });
    }

    Some(AcrRoute::Unsupported {
        reason: "ACR endpoint is not implemented by Azcrate",
    })
}

fn decode_segment(raw: &str) -> String {
    percent_encoding::percent_decode_str(raw)
        .decode_utf8_lossy()
        .into_owned()
}

/// Pagination parameters for ACR list operations (`last`, `n`, `orderby`).
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ListQuery {
    pub last: Option<String>,
    pub n: Option<usize>,
    pub orderby: Option<String>,
}

#[derive(Debug, Error, Eq, PartialEq)]
pub enum ListQueryError {
    #[error("query parameter 'n' must be a positive integer up to {MAX_PAGE_SIZE}")]
    InvalidPageSize,
    #[error("orderby '{0}' is not supported because OCI metadata does not carry Azure timestamps")]
    UnsupportedOrderBy(String),
}

impl ListQuery {
    pub fn validate(&self) -> Result<usize, ListQueryError> {
        let limit = match self.n {
            Some(0) => return Err(ListQueryError::InvalidPageSize),
            Some(n) if n > MAX_PAGE_SIZE => return Err(ListQueryError::InvalidPageSize),
            Some(n) => n,
            None => DEFAULT_PAGE_SIZE,
        };
        if let Some(orderby) = &self.orderby {
            let trimmed = orderby.trim();
            if !trimmed.is_empty() {
                return Err(ListQueryError::UnsupportedOrderBy(trimmed.to_owned()));
            }
        }
        Ok(limit)
    }
}

/// Sorts items lexicographically by key and applies cursor pagination (`last`, `n`).
///
/// Returns `(page_items, next_cursor)` where `next_cursor` is `Some` when additional items exist.
#[must_use]
pub fn paginate_by_key<T, F>(
    mut items: Vec<T>,
    last: Option<&str>,
    limit: usize,
    key_fn: F,
) -> (Vec<T>, Option<String>)
where
    F: Fn(&T) -> &str,
{
    items.sort_by(|a, b| key_fn(a).cmp(key_fn(b)));
    let filtered: Vec<T> = match last {
        Some(cursor) if !cursor.is_empty() => items
            .into_iter()
            .filter(|item| key_fn(item) > cursor)
            .collect(),
        _ => items,
    };
    if filtered.len() > limit {
        let page: Vec<T> = filtered.into_iter().take(limit).collect();
        let next = page.last().map(|item| key_fn(item).to_owned());
        (page, next)
    } else {
        (filtered, None)
    }
}

/// Formats an RFC 8288 `Link: <...>; rel="next"` header for ACR pagination.
#[must_use]
pub fn format_acr_next_link(
    base_path: &str,
    last: &str,
    n: usize,
    api_version: Option<&str>,
) -> String {
    let encoded_last = utf8_percent_encode(last, NON_ALPHANUMERIC);
    let mut uri = format!("{base_path}?last={encoded_last}&n={n}");
    if let Some(ver) = api_version.filter(|v| !v.is_empty()) {
        let encoded_ver = utf8_percent_encode(ver, NON_ALPHANUMERIC);
        uri.push_str("&api-version=");
        uri.push_str(&encoded_ver.to_string());
    }
    format!("<{uri}>; rel=\"next\"")
}

/// `GET /acr/v1/_catalog` response body.
#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
pub struct AcrCatalogResponse {
    pub repositories: Vec<String>,
}

/// Tag summary inside `GET /acr/v1/{name}/_tags` and `GET /acr/v1/{name}/_tags/{reference}`.
///
/// Timestamps and `changeableAttributes` are omitted because bare OCI metadata does
/// not supply authentic Azure timestamps or write-lock attributes.
#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
pub struct AcrTagAttributes {
    pub name: String,
    pub digest: String,
}

/// `GET /acr/v1/{name}/_tags` response body.
#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
pub struct AcrTagListResponse {
    pub registry: String,
    #[serde(rename = "imageName")]
    pub image_name: String,
    pub tags: Vec<AcrTagAttributes>,
}

/// `GET /acr/v1/{name}/_tags/{reference}` response body.
#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
pub struct AcrTagPropertiesResponse {
    pub registry: String,
    #[serde(rename = "imageName")]
    pub image_name: String,
    pub tag: AcrTagAttributes,
}

/// Manifest metadata inside `GET /acr/v1/{name}/_manifests` and `GET /acr/v1/{name}/_manifests/{digest}`.
#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
pub struct AcrManifestAttributes {
    pub digest: String,
    #[serde(rename = "imageSize")]
    pub image_size: u64,
    #[serde(rename = "mediaType")]
    pub media_type: String,
    #[serde(
        rename = "configMediaType",
        skip_serializing_if = "Option::is_none",
        default
    )]
    pub config_media_type: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub tags: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub architecture: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub os: Option<String>,
}

/// `GET /acr/v1/{name}/_manifests` response body.
#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
pub struct AcrManifestListResponse {
    pub registry: String,
    #[serde(rename = "imageName")]
    pub image_name: String,
    pub manifests: Vec<AcrManifestAttributes>,
}

/// `GET /acr/v1/{name}/_manifests/{digest}` response body.
#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
pub struct AcrManifestPropertiesResponse {
    pub registry: String,
    #[serde(rename = "imageName")]
    pub image_name: String,
    pub manifest: AcrManifestAttributes,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_nested_acr_routes() {
        assert_eq!(parse_acr_route("/acr/v1/_catalog"), Some(AcrRoute::Catalog));
        assert_eq!(
            parse_acr_route("/acr/v1/demo/tools/bundle/_tags"),
            Some(AcrRoute::TagsList {
                repository: "demo/tools/bundle".to_owned(),
            })
        );
        assert_eq!(
            parse_acr_route("/acr/v1/demo/tools/bundle/_tags/1.0.0"),
            Some(AcrRoute::TagProperties {
                repository: "demo/tools/bundle".to_owned(),
                tag: "1.0.0".to_owned(),
            })
        );
        let digest = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        assert_eq!(
            parse_acr_route(&format!("/acr/v1/demo/tools/bundle/_manifests/{digest}")),
            Some(AcrRoute::ManifestProperties {
                repository: "demo/tools/bundle".to_owned(),
                digest: digest.to_owned(),
            })
        );
        // Azure.Containers.ContainerRegistry percent-encodes '/' in nested repo names and ':' in digests.
        assert_eq!(
            parse_acr_route("/acr/v1/demo%2Ftool/_tags/1.0.0"),
            Some(AcrRoute::TagProperties {
                repository: "demo/tool".to_owned(),
                tag: "1.0.0".to_owned(),
            })
        );
        assert_eq!(
            parse_acr_route(&format!(
                "/acr/v1/demo%2Ftool/_manifests/sha256%3A{}",
                "a".repeat(64)
            )),
            Some(AcrRoute::ManifestProperties {
                repository: "demo/tool".to_owned(),
                digest: digest.to_owned(),
            })
        );
        assert!(matches!(
            parse_acr_route("/acr/v1/demo/tools/bundle/_unknown"),
            Some(AcrRoute::Unsupported { .. })
        ));
    }

    #[test]
    fn tag_routes_name_their_rest_operations() {
        let digest = format!("sha256:{}", "a".repeat(64));
        let cases = [
            ("/acr/v1/demo/_tags".to_owned(), Some(GET_TAGS)),
            ("/acr/v1/demo%2Ftool/_tags".to_owned(), Some(GET_TAGS)),
            (
                "/acr/v1/demo/tools/_tags/1.0.0".to_owned(),
                Some(GET_TAG_PROPERTIES),
            ),
            (
                "/acr/v1/demo%2Ftool/_tags/1.0.0".to_owned(),
                Some(GET_TAG_PROPERTIES),
            ),
            ("/acr/v1/_catalog".to_owned(), None),
            ("/acr/v1/demo/_manifests".to_owned(), None),
            (format!("/acr/v1/demo/_manifests/{digest}"), None),
            ("/acr/v1/demo/_tags/bad tag".to_owned(), None),
            ("/acr/v1/demo/_unknown".to_owned(), None),
        ];
        let mut returned = Vec::new();
        for (path, expected) in cases {
            let id = parse_acr_route(&path).and_then(|route| route.operation_id());
            assert_eq!(id, expected, "{path}");
            returned.extend(id);
        }
        returned.sort_unstable();
        returned.dedup();
        let mut named = NAMED_OPERATIONS.to_vec();
        named.sort_unstable();
        named.dedup();
        assert_eq!(
            named.len(),
            NAMED_OPERATIONS.len(),
            "duplicate operation ID"
        );
        assert_eq!(returned, named, "NAMED_OPERATIONS must match operation_id");
    }

    #[test]
    fn paginates_sorted_items_and_rejects_fabricated_time_ordering() {
        let items = vec!["c".to_owned(), "a".to_owned(), "b".to_owned()];
        let (page1, next1) = paginate_by_key(items.clone(), None, 2, |s| s.as_str());
        assert_eq!(page1, vec!["a", "b"]);
        assert_eq!(next1.as_deref(), Some("b"));

        let (page2, next2) = paginate_by_key(items, next1.as_deref(), 2, |s| s.as_str());
        assert_eq!(page2, vec!["c"]);
        assert_eq!(next2, None);

        let query = ListQuery {
            last: None,
            n: Some(10),
            orderby: Some("timedesc".to_owned()),
        };
        assert!(matches!(
            query.validate(),
            Err(ListQueryError::UnsupportedOrderBy(_))
        ));
    }
}
