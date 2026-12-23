//! OCI Distribution v2 domain types, error envelopes, hop-by-hop filtering,
//! and strict backend-owned URL rewriting.

use http::header::HeaderName;
use http::{HeaderMap, StatusCode, Uri};
use ring::digest::{SHA256, digest};
use serde::{Deserialize, Serialize};
use std::fmt;
use thiserror::Error;

pub const MEDIA_TYPE_OCI_MANIFEST: &str = "application/vnd.oci.image.manifest.v1+json";
pub const MEDIA_TYPE_OCI_INDEX: &str = "application/vnd.oci.image.index.v1+json";
pub const MEDIA_TYPE_OCI_EMPTY_CONFIG: &str = "application/vnd.oci.empty.v1+json";
pub const MEDIA_TYPE_DOCKER_MANIFEST_V2: &str =
    "application/vnd.docker.distribution.manifest.v2+json";
pub const MEDIA_TYPE_DOCKER_MANIFEST_LIST: &str =
    "application/vnd.docker.distribution.manifest.list.v2+json";

const MAX_REPOSITORY_BYTES: usize = 256;
const MAX_TAG_BYTES: usize = 128;

/// A validated `http://` or `https://` origin (`scheme://host[:port]`) with no path,
/// query, fragment, or embedded credentials.
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct Origin {
    scheme: String,
    host: String,
    port: Option<u16>,
}

#[derive(Debug, Error, Eq, PartialEq)]
pub enum OriginError {
    #[error("origin URI is malformed: {0}")]
    InvalidUri(String),
    #[error("origin scheme must be http or https")]
    UnsupportedScheme,
    #[error("origin must specify a host")]
    MissingHost,
    #[error("origin must not contain embedded userinfo credentials")]
    ContainsCredentials,
    #[error("origin must not include a path, query, or fragment")]
    UnexpectedPathOrQuery,
}

impl Origin {
    /// Parses and validates an `http` or `https` origin.
    pub fn parse(raw: &str) -> Result<Self, OriginError> {
        let trimmed = raw.trim();
        let uri: Uri = trimmed
            .parse()
            .map_err(|e: http::uri::InvalidUri| OriginError::InvalidUri(e.to_string()))?;
        let scheme = uri
            .scheme_str()
            .ok_or(OriginError::UnsupportedScheme)?
            .to_ascii_lowercase();
        if scheme != "http" && scheme != "https" {
            return Err(OriginError::UnsupportedScheme);
        }
        let authority = uri.authority().ok_or(OriginError::MissingHost)?;
        if authority.as_str().contains('@') {
            return Err(OriginError::ContainsCredentials);
        }
        if let Some(pq) = uri.path_and_query()
            && pq.as_str() != "/"
            && !pq.as_str().is_empty()
        {
            return Err(OriginError::UnexpectedPathOrQuery);
        }
        if trimmed.contains('#') {
            return Err(OriginError::UnexpectedPathOrQuery);
        }
        let host = authority.host().to_ascii_lowercase();
        if host.is_empty() {
            return Err(OriginError::MissingHost);
        }
        Ok(Self {
            scheme,
            host,
            port: authority.port_u16(),
        })
    }

    #[must_use]
    pub fn scheme(&self) -> &str {
        &self.scheme
    }

    #[must_use]
    pub fn host(&self) -> &str {
        &self.host
    }

    #[must_use]
    pub const fn port(&self) -> Option<u16> {
        self.port
    }

    #[must_use]
    pub fn effective_port(&self) -> u16 {
        self.port
            .unwrap_or(if self.scheme == "https" { 443 } else { 80 })
    }

    /// Returns `host` or `host:port` (preserving IPv6 bracket formatting).
    #[must_use]
    pub fn authority(&self) -> String {
        match self.port {
            Some(port) => format!("{}:{port}", self.host),
            None => self.host.clone(),
        }
    }

    /// Returns `true` when `other` represents the same scheme, host, and effective port.
    #[must_use]
    pub fn same_origin(&self, other: &Self) -> bool {
        self.scheme == other.scheme
            && self.host == other.host
            && self.effective_port() == other.effective_port()
    }

    #[must_use]
    pub fn is_https(&self) -> bool {
        self.scheme == "https"
    }

    /// Builds an absolute URL by combining this origin with a raw path-and-query starting with `/`.
    #[must_use]
    pub fn join_path_and_query(&self, path_and_query: &str) -> String {
        if path_and_query.starts_with('/') {
            format!("{self}{path_and_query}")
        } else {
            format!("{self}/{path_and_query}")
        }
    }
}

impl fmt::Display for Origin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}://{}", self.scheme, self.authority())
    }
}

/// Computes lowercase hex SHA-256 of `bytes`.
#[must_use]
pub fn sha256_hex(bytes: &[u8]) -> String {
    let d = digest(&SHA256, bytes);
    let mut out = String::with_capacity(64);
    for b in d.as_ref() {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

/// Computes `sha256:<64-hex>` OCI digest of `bytes`.
#[must_use]
pub fn sha256_digest(bytes: &[u8]) -> String {
    format!("sha256:{}", sha256_hex(bytes))
}

/// Validates a `sha256:<64 lowercase hex>` digest string.
#[must_use]
pub fn is_valid_sha256_digest(value: &str) -> bool {
    let Some(hex) = value.strip_prefix("sha256:") else {
        return false;
    };
    is_valid_sha256_hex(hex)
}

/// Validates a 64-character lowercase hexadecimal SHA-256 string.
#[must_use]
pub fn is_valid_sha256_hex(hex: &str) -> bool {
    hex.len() == 64
        && hex
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Validates an OCI repository name (supports nested segments like `demo/tools/bundle`).
#[must_use]
pub fn is_valid_repository_name(name: &str) -> bool {
    if name.is_empty() || name.len() > MAX_REPOSITORY_BYTES {
        return false;
    }
    for segment in name.split('/') {
        if segment.is_empty() {
            return false;
        }
        let bytes = segment.as_bytes();
        if !bytes[0].is_ascii_lowercase() && !bytes[0].is_ascii_digit() {
            return false;
        }
        if !bytes[bytes.len() - 1].is_ascii_lowercase() && !bytes[bytes.len() - 1].is_ascii_digit()
        {
            return false;
        }
        let mut prev_sep = false;
        for &b in bytes {
            let is_alnum = b.is_ascii_lowercase() || b.is_ascii_digit();
            let is_sep = matches!(b, b'.' | b'_' | b'-');
            if !is_alnum && !is_sep {
                return false;
            }
            if is_sep && prev_sep && b != b'_' && b != b'-' {
                return false;
            }
            prev_sep = is_sep;
        }
    }
    true
}

/// Validates an OCI tag reference.
#[must_use]
pub fn is_valid_tag(tag: &str) -> bool {
    if tag.is_empty() || tag.len() > MAX_TAG_BYTES {
        return false;
    }
    let bytes = tag.as_bytes();
    if !(bytes[0].is_ascii_alphanumeric() || bytes[0] == b'_') {
        return false;
    }
    bytes
        .iter()
        .all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

#[derive(Debug, Error, Eq, PartialEq)]
pub enum LocationRewriteError {
    #[error("header value is empty")]
    Empty,
    #[error("protocol-relative redirect URL is forbidden")]
    ProtocolRelative,
    #[error("invalid URI in header: {0}")]
    InvalidUri(String),
    #[error("refusing to expose or follow untrusted non-backend origin")]
    UntrustedOrigin,
}

/// Translates a backend-owned `Location` header value to the configured external origin,
/// preserving exact raw paths and opaque upload query parameters.
///
/// Relative paths starting with `/` (and not `//`) are preserved as-is.
/// Absolute URLs pointing to unrelated origins are rejected to prevent open redirects
/// or credential leakage.
pub fn map_location(
    raw: &str,
    backend: &Origin,
    external: &Origin,
) -> Result<String, LocationRewriteError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(LocationRewriteError::Empty);
    }
    if trimmed.starts_with("//") {
        return Err(LocationRewriteError::ProtocolRelative);
    }
    if trimmed.starts_with('/') {
        return Ok(trimmed.to_owned());
    }

    let uri: Uri = trimmed
        .parse()
        .map_err(|e: http::uri::InvalidUri| LocationRewriteError::InvalidUri(e.to_string()))?;
    let scheme = uri
        .scheme_str()
        .ok_or_else(|| LocationRewriteError::InvalidUri("missing scheme".to_owned()))?
        .to_ascii_lowercase();
    let authority = uri
        .authority()
        .ok_or_else(|| LocationRewriteError::InvalidUri("missing authority".to_owned()))?;
    if authority.as_str().contains('@') {
        return Err(LocationRewriteError::UntrustedOrigin);
    }
    let target_origin = Origin {
        scheme,
        host: authority.host().to_ascii_lowercase(),
        port: authority.port_u16(),
    };
    let pq = uri.path_and_query().map_or("/", |v| v.as_str());

    if target_origin.same_origin(backend) || target_origin.same_origin(external) {
        Ok(external.join_path_and_query(pq))
    } else {
        Err(LocationRewriteError::UntrustedOrigin)
    }
}

/// Rewrites any backend-owned URI inside an RFC 8288 `Link` header (`<uri>; rel="next"`).
pub fn map_link(
    raw: &str,
    backend: &Origin,
    external: &Origin,
) -> Result<String, LocationRewriteError> {
    let mut parts = Vec::new();
    for entry in raw.split(',') {
        let entry = entry.trim();
        if entry.is_empty() {
            continue;
        }
        let Some(rest) = entry.strip_prefix('<') else {
            return Err(LocationRewriteError::InvalidUri(
                "Link entry missing '<'".to_owned(),
            ));
        };
        let Some((url, params)) = rest.split_once('>') else {
            return Err(LocationRewriteError::InvalidUri(
                "Link entry missing '>'".to_owned(),
            ));
        };
        let rewritten = map_location(url, backend, external)?;
        parts.push(format!("<{rewritten}>{params}"));
    }
    if parts.is_empty() {
        return Err(LocationRewriteError::Empty);
    }
    Ok(parts.join(", "))
}

const STATIC_HOP_BY_HOP: &[&str] = &[
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailer",
    "trailers",
    "transfer-encoding",
    "upgrade",
];

/// Parses header names nominated in any `Connection` header (RFC 9110 §7.6.1).
#[must_use]
pub fn parse_connection_tokens(headers: &HeaderMap) -> Vec<String> {
    let mut tokens = Vec::new();
    for val in headers.get_all(http::header::CONNECTION) {
        if let Ok(s) = val.to_str() {
            for part in s.split(',') {
                let token = part.trim().to_ascii_lowercase();
                if !token.is_empty() {
                    tokens.push(token);
                }
            }
        }
    }
    tokens
}

/// Returns `true` if `name` is a hop-by-hop header (static RFC 9110 set or listed in `Connection`).
#[must_use]
pub fn is_hop_by_hop(name: &HeaderName, connection_tokens: &[String]) -> bool {
    let lower = name.as_str();
    STATIC_HOP_BY_HOP.contains(&lower) || connection_tokens.iter().any(|t| t == lower)
}

/// Returns `true` if a client request header must not be forwarded to the private backend.
///
/// Strips hop-by-hop headers, `host` (Hyper sets the upstream `Host`), and client
/// credentials (`authorization`, `cookie`) so Azcrate never forwards client tokens to
/// unrelated origins or an anonymous local backend. Also strips headers that ask a
/// server to treat the request as another method, which would hide a delete.
#[must_use]
pub fn should_strip_upstream_request_header(
    name: &HeaderName,
    connection_tokens: &[String],
) -> bool {
    let lower = name.as_str();
    is_hop_by_hop(name, connection_tokens)
        || matches!(
            lower,
            "host"
                | "authorization"
                | "cookie"
                | "x-http-method-override"
                | "x-http-method"
                | "x-method-override"
        )
}

/// Standard OCI Distribution / ACR JSON error entry.
#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
pub struct OciErrorEntry {
    pub code: String,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<serde_json::Value>,
}

/// Standard OCI Distribution / ACR JSON error envelope (`{"errors": [...]}`).
#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
pub struct OciErrorEnvelope {
    pub errors: Vec<OciErrorEntry>,
}

impl OciErrorEnvelope {
    #[must_use]
    pub fn single(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            errors: vec![OciErrorEntry {
                code: code.into(),
                message: message.into(),
                detail: None,
            }],
        }
    }

    #[must_use]
    pub fn with_detail(
        code: impl Into<String>,
        message: impl Into<String>,
        detail: serde_json::Value,
    ) -> Self {
        Self {
            errors: vec![OciErrorEntry {
                code: code.into(),
                message: message.into(),
                detail: Some(detail),
            }],
        }
    }

    /// Maps an HTTP status and OCI error code into a canonical error envelope.
    #[must_use]
    pub fn for_status(
        status: StatusCode,
        code: &str,
        message: impl Into<String>,
    ) -> (StatusCode, Self) {
        (status, Self::single(code, message))
    }
}

/// Parsed summary of an OCI or Docker v2 manifest or index for ACR metadata translation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ManifestSummary {
    pub media_type: String,
    pub config_media_type: Option<String>,
    pub config_digest: Option<String>,
    pub total_size: u64,
    pub platform_architecture: Option<String>,
    pub platform_os: Option<String>,
}

#[derive(Debug, Deserialize)]
struct RawDescriptor {
    #[serde(rename = "mediaType", default)]
    media_type: Option<String>,
    #[serde(default)]
    digest: Option<String>,
    #[serde(default)]
    size: Option<u64>,
    #[serde(default)]
    platform: Option<RawPlatform>,
}

#[derive(Debug, Deserialize)]
struct RawPlatform {
    #[serde(default)]
    architecture: Option<String>,
    #[serde(default)]
    os: Option<String>,
}

#[derive(Debug, Deserialize)]
struct RawManifest {
    #[serde(rename = "mediaType", default)]
    media_type: Option<String>,
    #[serde(default)]
    config: Option<RawDescriptor>,
    #[serde(default)]
    layers: Option<Vec<RawDescriptor>>,
    #[serde(default)]
    manifests: Option<Vec<RawDescriptor>>,
}

#[derive(Debug, Error)]
pub enum ManifestParseError {
    #[error("manifest JSON is malformed: {0}")]
    InvalidJson(#[from] serde_json::Error),
}

/// Extracts deterministic size, media type, and config digest from an OCI/Docker manifest or index.
pub fn parse_manifest_summary(
    raw_bytes: &[u8],
    header_media_type: Option<&str>,
) -> Result<ManifestSummary, ManifestParseError> {
    let parsed: RawManifest = serde_json::from_slice(raw_bytes)?;
    let media_type = parsed
        .media_type
        .or_else(|| header_media_type.map(ToOwned::to_owned))
        .unwrap_or_else(|| MEDIA_TYPE_OCI_MANIFEST.to_owned());

    let mut total_size = u64::try_from(raw_bytes.len()).unwrap_or(u64::MAX);
    let mut config_media_type = None;
    let mut config_digest = None;
    let mut platform_architecture = None;
    let mut platform_os = None;

    if let Some(cfg) = parsed.config {
        config_media_type = cfg.media_type.filter(|s| !s.is_empty());
        config_digest = cfg.digest;
        total_size = total_size.saturating_add(cfg.size.unwrap_or(0));
    }
    if let Some(layers) = parsed.layers {
        for layer in layers {
            total_size = total_size.saturating_add(layer.size.unwrap_or(0));
        }
    }
    if let Some(manifests) = parsed.manifests {
        for desc in &manifests {
            total_size = total_size.saturating_add(desc.size.unwrap_or(0));
        }
        if manifests.len() == 1
            && let Some(platform) = &manifests[0].platform
        {
            platform_architecture.clone_from(&platform.architecture);
            platform_os.clone_from(&platform.os);
        }
    }

    Ok(ManifestSummary {
        media_type,
        config_media_type,
        config_digest,
        total_size,
        platform_architecture,
        platform_os,
    })
}

/// Extracts `architecture` and `os` from an OCI image config JSON blob when present.
#[must_use]
pub fn parse_config_platform(config_bytes: &[u8]) -> (Option<String>, Option<String>) {
    #[derive(Deserialize)]
    struct ImageConfig {
        #[serde(default)]
        architecture: Option<String>,
        #[serde(default)]
        os: Option<String>,
    }
    let Ok(cfg) = serde_json::from_slice::<ImageConfig>(config_bytes) else {
        return (None, None);
    };
    let arch = cfg.architecture.filter(|s| !s.is_empty());
    let os = cfg.os.filter(|s| !s.is_empty());
    (arch, os)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn origin_validation_accepts_http_and_https_and_rejects_paths_or_creds()
    -> Result<(), Box<dyn std::error::Error>> {
        let o = Origin::parse("http://127.0.0.1:5000")?;
        assert_eq!(o.to_string(), "http://127.0.0.1:5000");
        assert!(!o.is_https());

        let o2 = Origin::parse("https://registry.local")?;
        assert_eq!(o2.effective_port(), 443);
        assert!(o2.is_https());

        assert_eq!(
            Origin::parse("http://user:pass@127.0.0.1:5000"),
            Err(OriginError::ContainsCredentials)
        );
        assert_eq!(
            Origin::parse("http://127.0.0.1:5000/v2"),
            Err(OriginError::UnexpectedPathOrQuery)
        );
        assert_eq!(
            Origin::parse("ftp://127.0.0.1:5000"),
            Err(OriginError::UnsupportedScheme)
        );
        Ok(())
    }

    #[test]
    fn map_location_rewrites_only_backend_owned_urls_and_preserves_opaque_query()
    -> Result<(), Box<dyn std::error::Error>> {
        let backend = Origin::parse("http://127.0.0.1:5000")?;
        let external = Origin::parse("https://azcrate.local:10060")?;

        // Absolute backend URL -> rewritten to external, opaque query preserved verbatim.
        let rewritten = map_location(
            "http://127.0.0.1:5000/v2/demo/tools/blobs/uploads/abc-123?_state=opaque%2Btoken&offset=10",
            &backend,
            &external,
        )?;
        assert_eq!(
            rewritten,
            "https://azcrate.local:10060/v2/demo/tools/blobs/uploads/abc-123?_state=opaque%2Btoken&offset=10"
        );

        // Relative path preserved verbatim.
        let rel = map_location(
            "/v2/demo/tools/blobs/uploads/abc-123?_state=xyz",
            &backend,
            &external,
        )?;
        assert_eq!(rel, "/v2/demo/tools/blobs/uploads/abc-123?_state=xyz");

        // Protocol-relative and untrusted origins rejected.
        assert_eq!(
            map_location("//evil.example/v2/blobs/123", &backend, &external),
            Err(LocationRewriteError::ProtocolRelative)
        );
        assert_eq!(
            map_location("https://evil.example/v2/blobs/123", &backend, &external),
            Err(LocationRewriteError::UntrustedOrigin)
        );
        Ok(())
    }

    #[test]
    fn map_link_rewrites_next_page_headers() -> Result<(), Box<dyn std::error::Error>> {
        let backend = Origin::parse("http://127.0.0.1:5000")?;
        let external = Origin::parse("https://127.0.0.1:10060")?;
        let mapped = map_link(
            "<http://127.0.0.1:5000/v2/_catalog?last=demo&n=2>; rel=\"next\"",
            &backend,
            &external,
        )?;
        assert_eq!(
            mapped,
            "<https://127.0.0.1:10060/v2/_catalog?last=demo&n=2>; rel=\"next\""
        );
        Ok(())
    }

    #[test]
    fn repository_and_tag_validation_handles_nested_paths() {
        assert!(is_valid_repository_name("demo/tools/bundle"));
        assert!(is_valid_repository_name("my_org/sub.team/app-1"));
        assert!(!is_valid_repository_name("Demo/Uppercase"));
        assert!(!is_valid_repository_name("demo//double"));
        assert!(!is_valid_repository_name("../escape"));
        assert!(is_valid_tag("1.0.0-rc.1"));
        assert!(!is_valid_tag(".leading-dot"));
    }

    #[test]
    fn hop_by_hop_and_credential_headers_are_stripped() {
        let mut map = HeaderMap::new();
        map.insert(
            http::header::CONNECTION,
            http::HeaderValue::from_static("keep-alive, x-custom-hop"),
        );
        let tokens = parse_connection_tokens(&map);
        assert!(should_strip_upstream_request_header(
            &HeaderName::from_static("x-custom-hop"),
            &tokens
        ));
        assert!(should_strip_upstream_request_header(
            &http::header::AUTHORIZATION,
            &tokens
        ));
        assert!(should_strip_upstream_request_header(
            &http::header::COOKIE,
            &tokens
        ));
        for name in [
            "x-http-method-override",
            "x-http-method",
            "x-method-override",
        ] {
            assert!(
                should_strip_upstream_request_header(&HeaderName::from_static(name), &tokens),
                "{name}"
            );
        }
        assert!(!should_strip_upstream_request_header(
            &http::header::RANGE,
            &tokens
        ));
    }
}
