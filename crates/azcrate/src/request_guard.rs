//! Which requests the registry listener answers.
//!
//! The rules themselves are shared by the emulator family and live in
//! `azuniverse-runtime`. This module adds the registry's own names. Registry clients
//! send no `Origin`, so a request that carries one comes from a web page and must
//! come from this server or from an exact origin the user listed.

use azcrate_oci::oci::Origin;
use azuniverse_runtime::{AllowedHost, DataHosts, PageOrigin, WebOrigin};
use http::{HeaderMap, Uri};
use ohno::{AppError, IntoAppError as _};
use std::fmt;

/// Environment variable holding extra host names, separated by commas.
pub const ALLOW_HOST_ENV: &str = "AZCRATE_ALLOW_HOST";
/// Environment variable holding extra trusted web origins, separated by commas.
pub const ALLOW_ORIGIN_ENV: &str = "AZCRATE_ALLOW_ORIGIN";

/// A hosts file may point a real registry name here.
const ACR_NAMES: &str = "*.azurecr.io";

/// Why the registry refused a request before looking at it further.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Refusal {
    /// `Host` is missing, repeated, malformed or not an accepted name.
    Host,
    /// `Origin` is another web page.
    Origin,
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Host => write!(
                f,
                "Azcrate does not answer to this host name. Use localhost or 127.0.0.1, or start \
                 azcrate with --allow-host NAME or {ALLOW_HOST_ENV}=NAME."
            ),
            Self::Origin => write!(
                f,
                "Azcrate refuses requests from other web pages. If you trust this one, start \
                 azcrate with --allow-origin ORIGIN or {ALLOW_ORIGIN_ENV}=ORIGIN, such as \
                 http://localhost:8080."
            ),
        }
    }
}

/// The names and web origins one running registry listener accepts.
#[derive(Clone, Debug)]
pub struct RequestGuard {
    hosts: DataHosts,
    scheme: &'static str,
    trusted_origins: Vec<WebOrigin>,
}

impl RequestGuard {
    /// Builds the rule for a listener serving `scheme`. Certificate names and
    /// `allow_hosts` say what the listener is called; only `allow_origins` and
    /// `external_origin` say which web pages to trust.
    ///
    /// # Errors
    ///
    /// Fails when `external_origin` is not a web origin.
    pub fn new(
        scheme: &'static str,
        external_origin: &Origin,
        certificate_names: &[String],
        allow_hosts: Vec<AllowedHost>,
        allow_origins: Vec<WebOrigin>,
    ) -> Result<Self, AppError> {
        let hosts = DataHosts::new()
            .allow_hosts(allow_hosts)
            .allow_certificate_names(certificate_names.iter().map(String::as_str))
            .allow_certificate_names([ACR_NAMES, external_origin.host()]);
        let mut trusted_origins = allow_origins;
        trusted_origins.push(
            external_origin
                .to_string()
                .parse::<WebOrigin>()
                .into_app_err("external origin is not a web origin")?,
        );
        Ok(Self {
            hosts,
            scheme,
            trusted_origins,
        })
    }

    /// Checks the request's host and, when present, its web origin.
    ///
    /// # Errors
    ///
    /// Returns the [`Refusal`] to send back.
    pub fn check(&self, uri: &Uri, headers: &HeaderMap) -> Result<(), Refusal> {
        self.hosts.check(uri, headers).map_err(|_| Refusal::Host)?;
        match PageOrigin::of(uri, headers) {
            PageOrigin::Absent => Ok(()),
            PageOrigin::Same(origin) if origin.scheme() == self.scheme => Ok(()),
            PageOrigin::Same(origin) | PageOrigin::Other(origin)
                if self.trusted_origins.contains(&origin) =>
            {
                Ok(())
            }
            _ => Err(Refusal::Origin),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use http::{HeaderValue, header};

    fn guard() -> Result<RequestGuard, AppError> {
        RequestGuard::new(
            "https",
            &Origin::parse("https://registry.example.com:8443")?,
            &[
                "*.wild.example.com".to_owned(),
                "san.example.com".to_owned(),
                "localhost".to_owned(),
            ],
            vec!["extra.example.com".parse()?, "192.0.2.10".parse()?],
            vec!["http://localhost:8080".parse()?],
        )
    }

    fn check(host: &str, origin: Option<&str>) -> Result<Result<(), Refusal>, AppError> {
        let mut headers = HeaderMap::new();
        headers.insert(header::HOST, HeaderValue::from_str(host)?);
        if let Some(origin) = origin {
            headers.insert(header::ORIGIN, HeaderValue::from_str(origin)?);
        }
        Ok(guard()?.check(&Uri::from_static("/v2/"), &headers))
    }

    #[test]
    fn answers_private_registry_certificate_and_added_names() -> Result<(), AppError> {
        for host in [
            "localhost:49152",
            "127.0.0.1:10060",
            "[::1]:10060",
            "azcrate:10060",
            "host.docker.internal:10060",
            "example.azurecr.io",
            "registry.example.com",
            "one.wild.example.com",
            "san.example.com",
            "extra.example.com",
        ] {
            assert_eq!(check(host, None)?, Ok(()), "{host}");
        }
        for host in [
            "other.example.com",
            "a.b.wild.example.com",
            "azurecr.io",
            "example.azurecr.io.example.com",
            "localhost.example.com",
            "user@localhost",
        ] {
            assert_eq!(check(host, None)?, Err(Refusal::Host), "{host}");
        }
        Ok(())
    }

    #[test]
    fn trusts_only_own_external_and_listed_origins() -> Result<(), AppError> {
        for (host, origin) in [
            ("localhost:49152", "https://localhost:49152"),
            ("localhost", "https://localhost"),
            ("localhost:443", "https://localhost"),
            ("[::1]:10060", "https://[::1]:10060"),
            ("127.0.0.1:10060", "https://registry.example.com:8443"),
            ("127.0.0.1:10060", "http://localhost:8080"),
        ] {
            assert_eq!(check(host, Some(origin))?, Ok(()), "{host} {origin}");
        }
        // Names the listener answers to are not trusted pages by themselves.
        for origin in [
            "null",
            "",
            "https://other.example.com",
            "https://san.example.com",
            "https://one.wild.example.com",
            "https://extra.example.com",
            "https://192.0.2.10",
            "https://registry.example.com",
            "https://example.azurecr.io",
            "https://azcrate:10060",
            "http://localhost:10060",
            "http://localhost:8081",
            "https://localhost:8080",
        ] {
            assert_eq!(
                check("localhost:10060", Some(origin))?,
                Err(Refusal::Origin),
                "{origin}"
            );
        }
        Ok(())
    }
}
