//! Opt-in service registration with a supervising `azuniverse` host (`AZUNIVERSE_ADMIN_URL`).
//!
//! When `azcrate serve` is launched alongside `azuniverse` (for example `azuniverse up --with azcrate`
//! or the local stack launcher), `AZUNIVERSE_ADMIN_URL` points to the host's loopback admin API
//! (such as `http://127.0.0.1:10010`). Azcrate registers its registry endpoint at
//! `POST /discovery/register` so the Azuniverse Workbench UI Registry Explorer can browse it,
//! and deregisters at `DELETE /discovery/register/azcrate` on graceful shutdown. Only loopback
//! `http://` host URLs are contacted.

use azcrate_oci::oci::Origin;
use azuniverse_runtime::AdminToken;
use serde_json::json;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::Path;
use std::time::Duration;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpStream;
use tracing::warn;

/// Environment variable set by `azuniverse up` pointing to its loopback admin API.
pub const ADMIN_URL_ENV: &str = "AZUNIVERSE_ADMIN_URL";
/// The host's admin token, which its `/discovery/register` route requires.
pub const ADMIN_TOKEN_ENV: &str = "AZUNIVERSE_ADMIN_TOKEN";
/// A file holding the host's admin token, instead of [`ADMIN_TOKEN_ENV`].
pub const ADMIN_TOKEN_FILE_ENV: &str = "AZUNIVERSE_ADMIN_TOKEN_FILE";
/// Required header for mutating `azuniverse` host admin endpoints (`azuniverse_ui::MUTATION_HEADER`).
const MUTATION_HEADER: &str = "x-azuniverse-ui";
const HOST_IO_TIMEOUT: Duration = Duration::from_secs(2);

/// Reads the host's admin token from the value of [`ADMIN_TOKEN_ENV`] or the file named by
/// [`ADMIN_TOKEN_FILE_ENV`]. `Ok(None)` when neither is set.
///
/// # Errors
///
/// Returns a message naming the variable when both are set, the value isn't a valid token,
/// or the file can't be read. The message never contains the token.
pub fn host_admin_token(
    value: Option<&str>,
    file: Option<&str>,
) -> Result<Option<AdminToken>, String> {
    match (value, file) {
        (Some(_), Some(_)) => Err(format!(
            "set only one of {ADMIN_TOKEN_ENV} and {ADMIN_TOKEN_FILE_ENV}"
        )),
        (Some(value), None) => AdminToken::parse(value).map(Some).map_err(|_| {
            format!("{ADMIN_TOKEN_ENV} must be 32 to 512 visible ASCII characters and no spaces")
        }),
        (None, Some("")) => Err(format!(
            "{ADMIN_TOKEN_FILE_ENV} must be a nonempty file path"
        )),
        (None, Some(path)) => AdminToken::read_file(Path::new(path))
            .map(Some)
            .map_err(|err| format!("{ADMIN_TOKEN_FILE_ENV}: {err}")),
        (None, None) => Ok(None),
    }
}

/// Active registration handle held by [`crate::RunningServer`] to deregister on shutdown.
#[derive(Debug, Clone)]
pub struct HostRegistration {
    host_addr: SocketAddr,
    host_header: String,
    host_token: Option<AdminToken>,
    service_name: String,
}

impl HostRegistration {
    /// Registers `azcrate` with a loopback `azuniverse` host at `host_admin_url`, sending
    /// `host_token` as the bearer credential and announcing `own_admin_token` so the host can
    /// call Azcrate's admin API.
    ///
    /// Returns `None` (without failing startup) if `host_admin_url` is not a valid loopback
    /// `http://` URL or if the host is unreachable or refuses the registration.
    pub async fn register(
        host_admin_url: &str,
        host_token: Option<AdminToken>,
        own_admin_token: AdminToken,
        azcrate_admin_addr: SocketAddr,
        external_origin: &Origin,
        data_port: u16,
    ) -> Option<Self> {
        let (host_addr, host_header) = parse_loopback_http(host_admin_url)?;
        let registry_url = external_origin.to_string();
        let payload = json!({
            "name": "azcrate",
            "admin_url": format!("http://{}", local_admin_addr(azcrate_admin_addr)),
            "admin_token": own_admin_token.expose(),
            "endpoints": [
                {
                    "name": "registry",
                    "url": registry_url,
                    "port": data_port,
                }
            ],
            "connection_strings": [
                {
                    "env": "AZCRATE_REGISTRY_URL",
                    "value": registry_url,
                }
            ],
        })
        .to_string();

        match send_host_request(
            host_addr,
            &host_header,
            host_token.as_ref(),
            "POST",
            "/discovery/register",
            Some(&payload),
        )
        .await
        {
            Ok(status) if (200..300).contains(&status) => Some(Self {
                host_addr,
                host_header,
                host_token,
                service_name: "azcrate".to_owned(),
            }),
            Ok(401) => {
                warn!(
                    url = %host_admin_url,
                    "azuniverse host refused discovery registration: set {ADMIN_TOKEN_ENV} or {ADMIN_TOKEN_FILE_ENV} to the host's admin token"
                );
                None
            }
            Ok(status) => {
                warn!(status, url = %host_admin_url, "azuniverse host rejected discovery registration");
                None
            }
            Err(err) => {
                warn!(error = %err, url = %host_admin_url, "could not reach azuniverse host for discovery registration");
                None
            }
        }
    }

    /// Best-effort deregistration called during graceful shutdown.
    pub async fn deregister(&self) {
        let path = format!("/discovery/register/{}", self.service_name);
        let _ = send_host_request(
            self.host_addr,
            &self.host_header,
            self.host_token.as_ref(),
            "DELETE",
            &path,
            None,
        )
        .await;
    }
}

/// The host only accepts a loopback `admin_url`; an unspecified bind is reachable there.
fn local_admin_addr(addr: SocketAddr) -> SocketAddr {
    let ip = match addr.ip() {
        IpAddr::V4(ip) if ip.is_unspecified() => IpAddr::V4(Ipv4Addr::LOCALHOST),
        IpAddr::V6(ip) if ip.is_unspecified() => IpAddr::V6(Ipv6Addr::LOCALHOST),
        ip => ip,
    };
    SocketAddr::new(ip, addr.port())
}

/// Parses a loopback `http://` URL into `(SocketAddr, host_header)`. Refuses non-loopback hosts.
pub(crate) fn parse_loopback_http(url: &str) -> Option<(SocketAddr, String)> {
    let rest = url.trim().strip_prefix("http://")?;
    let authority = rest.split('/').next()?.trim();
    if authority.is_empty() || authority.contains('@') {
        return None;
    }
    if let Ok(addr) = authority.parse::<SocketAddr>() {
        return addr
            .ip()
            .is_loopback()
            .then(|| (addr, authority.to_owned()));
    }
    if let Some((host, port_raw)) = authority.rsplit_once(':')
        && host.eq_ignore_ascii_case("localhost")
        && let Ok(port) = port_raw.parse::<u16>()
        && port != 0
    {
        let addr = SocketAddr::new(IpAddr::V4(std::net::Ipv4Addr::LOCALHOST), port);
        return Some((addr, authority.to_owned()));
    }
    None
}

async fn send_host_request(
    addr: SocketAddr,
    host_header: &str,
    host_token: Option<&AdminToken>,
    method: &str,
    path: &str,
    json_body: Option<&str>,
) -> Result<u16, String> {
    let fut = async {
        let mut stream = TcpStream::connect(addr).await.map_err(|e| e.to_string())?;
        let body = json_body.unwrap_or("");
        let mut req = format!(
            "{method} {path} HTTP/1.1\r\nHost: {host_header}\r\n{MUTATION_HEADER}: 1\r\nConnection: close\r\nContent-Length: {}\r\n",
            body.len()
        );
        if let Some(token) = host_token {
            req.push_str("Authorization: ");
            req.push_str(&token.bearer());
            req.push_str("\r\n");
        }
        if json_body.is_some() {
            req.push_str("Content-Type: application/json\r\n");
        }
        req.push_str("\r\n");
        req.push_str(body);
        stream
            .write_all(req.as_bytes())
            .await
            .map_err(|e| e.to_string())?;
        let mut buf = vec![0u8; 4096];
        let n = stream.read(&mut buf).await.map_err(|e| e.to_string())?;
        let head = String::from_utf8_lossy(&buf[..n]);
        let status = head
            .lines()
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|s| s.parse::<u16>().ok())
            .ok_or_else(|| "malformed HTTP status from azuniverse host".to_owned())?;
        Ok(status)
    };
    tokio::time::timeout(HOST_IO_TIMEOUT, fut)
        .await
        .map_err(|_| "azuniverse host request timed out".to_owned())?
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_only_loopback_http_admin_urls() {
        assert!(parse_loopback_http("http://127.0.0.1:10010").is_some());
        assert!(parse_loopback_http("http://[::1]:10010").is_some());
        assert!(parse_loopback_http("http://localhost:10010").is_some());
        assert!(parse_loopback_http("http://10.0.0.5:10010").is_none());
        assert!(parse_loopback_http("http://example.com:10010").is_none());
        assert!(parse_loopback_http("https://127.0.0.1:10010").is_none());
        assert!(parse_loopback_http("http://user:pass@127.0.0.1:10010").is_none());
    }

    #[test]
    fn reads_the_host_token_from_one_source_only() {
        let token = "t".repeat(32);
        assert_eq!(host_admin_token(None, None), Ok(None));
        let parsed = host_admin_token(Some(&token), None);
        assert_eq!(
            parsed
                .as_ref()
                .ok()
                .and_then(Option::as_ref)
                .map(AdminToken::expose),
            Some(token.as_str())
        );
        let both = host_admin_token(Some(&token), Some("token.txt"));
        assert!(both.is_err_and(|e| e.contains(ADMIN_TOKEN_FILE_ENV) && !e.contains(&token)));
        let short = host_admin_token(Some("short"), None);
        assert!(short.is_err_and(|e| e.contains(ADMIN_TOKEN_ENV) && !e.contains("short")));
        assert!(host_admin_token(None, Some("")).is_err());
        let missing = std::env::temp_dir().join("azcrate-missing-host-admin-token");
        assert!(host_admin_token(None, missing.to_str()).is_err());
    }

    #[test]
    fn announces_a_loopback_admin_url_for_an_unspecified_bind() {
        let any = SocketAddr::from((Ipv4Addr::UNSPECIFIED, 10061));
        assert_eq!(local_admin_addr(any).to_string(), "127.0.0.1:10061");
        let v6 = SocketAddr::from((Ipv6Addr::UNSPECIFIED, 10061));
        assert_eq!(local_admin_addr(v6).to_string(), "[::1]:10061");
        let lo = SocketAddr::from((Ipv4Addr::LOCALHOST, 1));
        assert_eq!(local_admin_addr(lo), lo);
    }
}
