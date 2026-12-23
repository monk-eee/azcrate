//! Host and Origin rule for the registry listener.
//!
//! The registry answers names that can only mean this machine or a private network,
//! plus the names the user configured. Registry clients never send `Origin`, so a
//! request that carries one comes from a web page and must come from this server
//! or from a configured name.

use azcrate_oci::oci::Origin;
use http::{HeaderMap, Request, StatusCode, Uri, header};
use ohno::AppError;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Environment variable holding extra accepted host names, separated by commas.
pub const ALLOW_HOST_ENV: &str = "AZCRATE_ALLOW_HOST";

/// Suffixes that never resolve to a stranger's server. Covers `host.docker.internal`,
/// `host.containers.internal` and `*.azurecr.io` (used with a hosts-file entry).
const ACCEPTED_SUFFIXES: &[&str] = &[
    ".localhost",
    ".internal",
    ".local",
    ".invalid",
    ".test",
    ".azurecr.io",
];

/// A parsed, lowercased host without its port.
#[derive(Clone, Debug, Eq, PartialEq)]
enum HostName {
    Ip(IpAddr),
    Dns(String),
}

impl HostName {
    /// Parses an IPv4 address or DNS name. Underscores are valid in Compose service names.
    fn parse(raw: &str) -> Option<Self> {
        if let Ok(ip) = raw.parse::<Ipv4Addr>() {
            return Some(Self::Ip(ip.into()));
        }
        let name = raw.strip_suffix('.').unwrap_or(raw);
        let valid = name.len() <= 253
            && name.split('.').all(|label| {
                (1..=63).contains(&label.len())
                    && label
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
            });
        valid.then(|| Self::Dns(name.to_ascii_lowercase()))
    }

    fn is_accepted_by_default(&self) -> bool {
        match self {
            Self::Ip(_) => true,
            Self::Dns(name) => {
                !name.contains('.')
                    || ACCEPTED_SUFFIXES
                        .iter()
                        .any(|suffix| name.ends_with(suffix))
            }
        }
    }

    /// Whether every local process shares this name, so it cannot identify one web app.
    fn is_shared(&self) -> bool {
        match self {
            Self::Ip(_) => true,
            Self::Dns(name) => name == "localhost",
        }
    }
}

impl fmt::Display for HostName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ip(ip) => ip.fmt(f),
            Self::Dns(name) => f.write_str(name),
        }
    }
}

#[derive(Debug, Eq, PartialEq)]
struct Authority {
    name: HostName,
    port: Option<u16>,
}

impl Authority {
    fn parse(raw: &str) -> Option<Self> {
        let (name, tail) = if let Some(rest) = raw.strip_prefix('[') {
            let (v6, tail) = rest.split_once(']')?;
            (HostName::Ip(v6.parse::<Ipv6Addr>().ok()?.into()), tail)
        } else {
            let (name, tail) = raw.split_at(raw.find(':').unwrap_or(raw.len()));
            (HostName::parse(name)?, tail)
        };
        let port = if tail.is_empty() {
            None
        } else {
            let digits = tail.strip_prefix(':')?;
            if !digits.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            Some(digits.parse().ok()?)
        };
        Some(Self { name, port })
    }
}

#[derive(Clone, Debug)]
enum NameRule {
    Exact(HostName),
    /// `*.suffix` from a wildcard certificate name; stores `.suffix`.
    OneLabel(String),
}

impl NameRule {
    fn matches(&self, host: &HostName) -> bool {
        match (self, host) {
            (Self::Exact(name), host) => name == host,
            (Self::OneLabel(suffix), HostName::Dns(name)) => name
                .strip_suffix(suffix.as_str())
                .is_some_and(|label| !label.is_empty() && !label.contains('.')),
            (Self::OneLabel(_), HostName::Ip(_)) => false,
        }
    }

    fn from_tls_host(raw: &str) -> Option<Self> {
        if let Some(parent) = raw.strip_prefix("*.") {
            return match HostName::parse(parent)? {
                HostName::Dns(name) => Some(Self::OneLabel(format!(".{name}"))),
                HostName::Ip(_) => None,
            };
        }
        HostName::parse(raw)
            .filter(|name| !name.is_shared())
            .map(Self::Exact)
    }
}

/// Why the registry refused a request before looking at it further.
#[derive(Debug, Eq, PartialEq)]
pub enum Refusal {
    /// No `Host`, more than one, or one that is not `name[:port]`.
    InvalidHost,
    HostNotAllowed(String),
    /// Holds the origin's host when it has one (`null` and malformed values do not).
    OriginNotAllowed(Option<String>),
}

impl Refusal {
    #[must_use]
    pub const fn status(&self) -> StatusCode {
        match self {
            Self::InvalidHost => StatusCode::BAD_REQUEST,
            Self::HostNotAllowed(_) | Self::OriginNotAllowed(_) => StatusCode::FORBIDDEN,
        }
    }
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidHost => {
                f.write_str("send exactly one valid Host header, such as 127.0.0.1:10060")
            }
            Self::HostNotAllowed(name) => write!(
                f,
                "azcrate does not accept the host name '{name}'. If you trust it, restart azcrate \
                 with --allow-host {name} or set {ALLOW_HOST_ENV}={name}"
            ),
            Self::OriginNotAllowed(Some(name)) => write!(
                f,
                "azcrate does not accept requests from web pages on '{name}'. If you trust it, \
                 restart azcrate with --allow-host {name} or set {ALLOW_HOST_ENV}={name}"
            ),
            Self::OriginNotAllowed(None) => {
                f.write_str("azcrate does not accept requests from this web page's origin")
            }
        }
    }
}

/// The names and origins one running registry listener accepts.
#[derive(Clone, Debug)]
pub struct RequestGuard {
    scheme: &'static str,
    external_origin: Origin,
    names: Vec<NameRule>,
}

impl RequestGuard {
    /// Builds the rule for a listener serving `scheme`.
    ///
    /// # Errors
    ///
    /// Fails when an `allow_hosts` entry is not a plain host name or IP address.
    pub fn new(
        scheme: &'static str,
        external_origin: Origin,
        tls_hosts: &[String],
        allow_hosts: &[String],
    ) -> Result<Self, AppError> {
        let mut names = allow_hosts
            .iter()
            .map(|raw| parse_allow_host(raw).map(NameRule::Exact))
            .collect::<Result<Vec<_>, _>>()?;
        // `azuniverse-tls` reports invalid certificate names; one it never sees cannot match.
        names.extend(tls_hosts.iter().filter_map(|h| NameRule::from_tls_host(h)));
        names.extend(NameRule::from_tls_host(external_origin.host()));
        Ok(Self {
            scheme,
            external_origin,
            names,
        })
    }

    /// Checks the request's host and, when present, its web origin.
    ///
    /// # Errors
    ///
    /// Returns the [`Refusal`] to send back.
    pub fn check<B>(&self, request: &Request<B>) -> Result<(), Refusal> {
        let target = request_authority(request.headers(), request.uri())?;
        if !target.name.is_accepted_by_default() && !self.is_configured(&target.name) {
            return Err(Refusal::HostNotAllowed(target.name.to_string()));
        }
        self.check_origin(request.headers(), &target)
    }

    fn check_origin(&self, headers: &HeaderMap, target: &Authority) -> Result<(), Refusal> {
        let mut values = headers.get_all(header::ORIGIN).iter();
        let Some(value) = values.next() else {
            return Ok(());
        };
        let refused = Refusal::OriginNotAllowed;
        if values.next().is_some() {
            return Err(refused(None));
        }
        let origin = value.to_str().ok().and_then(|v| Origin::parse(v).ok());
        let Some((origin, name)) =
            origin.and_then(|o| Authority::parse(&o.authority()).map(|a| (o, a.name)))
        else {
            return Err(refused(None));
        };

        let default_port = if self.scheme == "https" { 443 } else { 80 };
        let is_own = origin.scheme() == self.scheme
            && name == target.name
            && origin.effective_port() == target.port.unwrap_or(default_port);
        if is_own || origin.same_origin(&self.external_origin) || self.is_configured(&name) {
            Ok(())
        } else {
            Err(refused(Some(name.to_string())))
        }
    }

    fn is_configured(&self, host: &HostName) -> bool {
        self.names.iter().any(|rule| rule.matches(host))
    }
}

fn parse_allow_host(raw: &str) -> Result<HostName, AppError> {
    let raw = raw.trim();
    raw.parse::<IpAddr>()
        .map(HostName::Ip)
        .ok()
        .or_else(|| HostName::parse(raw))
        .ok_or_else(|| {
            AppError::new(format!(
                "invalid --allow-host or {ALLOW_HOST_ENV} value '{raw}': use a host name or IP \
                 address without a scheme, port, path or wildcard"
            ))
        })
}

/// Reads the requested authority from `Host` (HTTP/1.1) or `:authority` (HTTP/2).
fn request_authority(headers: &HeaderMap, uri: &Uri) -> Result<Authority, Refusal> {
    let parse = |raw: &str| Authority::parse(raw).ok_or(Refusal::InvalidHost);
    let mut values = headers.get_all(header::HOST).iter();
    let from_header = values
        .next()
        .map(|v| v.to_str().map_err(|_| Refusal::InvalidHost).and_then(parse))
        .transpose()?;
    if values.next().is_some() {
        return Err(Refusal::InvalidHost);
    }
    let from_uri = uri.authority().map(|a| parse(a.as_str())).transpose()?;
    match (from_uri, from_header) {
        (Some(uri), Some(host)) if uri.name != host.name => Err(Refusal::InvalidHost),
        (Some(authority), _) | (None, Some(authority)) => Ok(authority),
        (None, None) => Err(Refusal::InvalidHost),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn guard(
        external: &str,
        tls_hosts: &[&str],
        allow_hosts: &[&str],
    ) -> Result<RequestGuard, AppError> {
        let owned = |v: &[&str]| v.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();
        RequestGuard::new(
            "https",
            Origin::parse(external)?,
            &owned(tls_hosts),
            &owned(allow_hosts),
        )
    }

    fn check(
        guard: &RequestGuard,
        host: &str,
        origin: Option<&str>,
    ) -> Result<Result<(), Refusal>, AppError> {
        let mut request = Request::builder().uri("/v2/").header(header::HOST, host);
        if let Some(origin) = origin {
            request = request.header(header::ORIGIN, origin);
        }
        Ok(guard.check(&request.body(())?))
    }

    #[test]
    fn accepts_local_and_private_names_on_any_port() -> Result<(), AppError> {
        let guard = guard("https://127.0.0.1:10060", &[], &[])?;
        for host in [
            "localhost",
            "LOCALHOST:10060",
            "localhost.:10060",
            "registry.localhost",
            "127.0.0.1:49152",
            "192.0.2.10",
            "[::1]:10060",
            "[2001:db8::1]",
            "azcrate:10060",
            "my_registry-1",
            "registry.internal",
            "host.docker.internal:10060",
            "host.containers.internal",
            "devbox.local",
            "registry.invalid",
            "registry.test",
            "example.azurecr.io",
            "example.eastus.data.azurecr.io",
        ] {
            assert_eq!(check(&guard, host, None)?, Ok(()), "{host}");
        }
        Ok(())
    }

    #[test]
    fn refuses_public_and_lookalike_names() -> Result<(), AppError> {
        let guard = guard("https://127.0.0.1:10060", &[], &[])?;
        for host in [
            "registry.example.com",
            "localhost.example.com",
            "127.0.0.1.example.com",
            "azurecr.io",
            "example.azurecr.io.example.com",
            "exampleazurecr.io",
            "host.docker.internal.example.com",
        ] {
            assert_eq!(
                check(&guard, host, None)?,
                Err(Refusal::HostNotAllowed(host.to_owned())),
                "{host}"
            );
        }
        Ok(())
    }

    #[test]
    fn refuses_malformed_hosts() -> Result<(), AppError> {
        let guard = guard("https://127.0.0.1:10060", &[], &[])?;
        for host in [
            "",
            ":10060",
            "localhost:",
            "localhost:+80",
            "localhost:65536",
            "localhost:80:80",
            "localhost, example.com",
            "localhost/path",
            "user@localhost",
            "::1",
            "[::1",
            "[localhost]",
            "[::1]x",
            "a..local",
        ] {
            assert_eq!(
                check(&guard, host, None)?,
                Err(Refusal::InvalidHost),
                "{host}"
            );
        }
        Ok(())
    }

    #[test]
    fn configured_names_are_accepted_as_host_and_origin() -> Result<(), AppError> {
        let guard = guard(
            "https://registry.example.com:8443",
            &["*.wild.example.com", "san.example.com"],
            &["Extra.Example.Com"],
        )?;
        for name in [
            "registry.example.com",
            "one.wild.example.com",
            "san.example.com",
            "extra.example.com",
        ] {
            assert_eq!(check(&guard, name, None)?, Ok(()), "{name}");
            let origin = format!("https://{name}:9000");
            assert_eq!(check(&guard, "localhost", Some(&origin))?, Ok(()), "{name}");
        }
        for name in ["wild.example.com", "a.b.wild.example.com"] {
            assert!(check(&guard, name, None)?.is_err(), "{name}");
        }
        Ok(())
    }

    #[test]
    fn origin_must_be_this_server_or_a_configured_name() -> Result<(), AppError> {
        let guard = guard("https://127.0.0.1:9443", &["localhost", "192.0.2.10"], &[])?;
        for (host, origin) in [
            ("localhost:49152", "https://localhost:49152"),
            ("localhost", "https://localhost"),
            ("localhost:443", "https://localhost"),
            ("[::1]:10060", "https://[::1]:10060"),
            ("azcrate:10060", "https://127.0.0.1:9443"),
        ] {
            assert_eq!(check(&guard, host, Some(origin))?, Ok(()), "{origin}");
        }
        for origin in [
            "null",
            "",
            "file://",
            "https://example.com",
            "https://192.0.2.10",
            "https://azcrate:10060",
            "https://example.azurecr.io",
            "http://localhost:10060",
            "https://localhost:3000",
            "https://localhost:10060/path",
        ] {
            assert!(
                matches!(
                    check(&guard, "localhost:10060", Some(origin))?,
                    Err(Refusal::OriginNotAllowed(_))
                ),
                "{origin}"
            );
        }
        Ok(())
    }

    #[test]
    fn allow_host_can_trust_web_pages_on_localhost() -> Result<(), AppError> {
        let guard = guard("https://127.0.0.1:10060", &[], &["localhost"])?;
        assert_eq!(
            check(&guard, "127.0.0.1:10060", Some("http://localhost:3000"))?,
            Ok(())
        );
        Ok(())
    }

    #[test]
    fn allow_host_rejects_anything_but_a_plain_name() -> Result<(), AppError> {
        for raw in [
            "",
            "https://example.com",
            "example.com:443",
            "*.example.com",
            "a/b",
        ] {
            let origin = Origin::parse("https://127.0.0.1")?;
            assert!(
                RequestGuard::new("https", origin, &[], &[raw.to_owned()]).is_err(),
                "{raw}"
            );
        }
        Ok(())
    }

    #[test]
    fn uri_authority_and_host_must_agree() -> Result<(), AppError> {
        let guard = guard("https://127.0.0.1:10060", &[], &[])?;
        let request = |uri: &str, host: Option<&str>| {
            let mut builder = Request::builder().uri(uri);
            if let Some(host) = host {
                builder = builder.header(header::HOST, host);
            }
            Ok::<_, AppError>(guard.check(&builder.body(())?))
        };
        assert_eq!(request("https://localhost:10060/v2/", None)?, Ok(()));
        assert_eq!(
            request("https://localhost:10060/v2/", Some("localhost:10060"))?,
            Ok(())
        );
        assert_eq!(
            request("https://example.com/v2/", Some("localhost"))?,
            Err(Refusal::InvalidHost)
        );
        assert_eq!(
            request("https://example.com/v2/", None)?,
            Err(Refusal::HostNotAllowed("example.com".to_owned()))
        );
        assert_eq!(request("/v2/", None)?, Err(Refusal::InvalidHost));
        Ok(())
    }
}
