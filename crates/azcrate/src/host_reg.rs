//! Opt-in service registration with a supervising `azuniverse` host (`AZUNIVERSE_ADMIN_URL`).
//!
//! When `azcrate serve` is launched alongside `azuniverse` (for example `azuniverse up --with azcrate`
//! or the local stack launcher), `AZUNIVERSE_ADMIN_URL` points to the host's loopback admin API
//! (such as `http://127.0.0.1:10010`). Azcrate registers its registry endpoint at
//! `POST /discovery/register` so the Azuniverse Workbench UI Registry Explorer can browse it,
//! and deregisters at `DELETE /discovery/register/azcrate` on graceful shutdown. Only loopback
//! `http://` host URLs are contacted.

use azcrate_oci::oci::Origin;
use serde_json::json;
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpStream;
use tracing::warn;

/// Environment variable set by `azuniverse up` pointing to its loopback admin API.
pub const ADMIN_URL_ENV: &str = "AZUNIVERSE_ADMIN_URL";
/// Required header for mutating `azuniverse` host admin endpoints (`azuniverse_ui::MUTATION_HEADER`).
const MUTATION_HEADER: &str = "x-azuniverse-ui";
const HOST_IO_TIMEOUT: Duration = Duration::from_secs(2);

/// Active registration handle held by [`crate::RunningServer`] to deregister on shutdown.
#[derive(Debug, Clone)]
pub struct HostRegistration {
    host_addr: SocketAddr,
    host_header: String,
    service_name: String,
}

impl HostRegistration {
    /// Registers `azcrate` with a loopback `azuniverse` host at `host_admin_url`.
    ///
    /// Returns `None` (without failing startup) if `host_admin_url` is not a valid loopback
    /// `http://` URL or if the host is unreachable.
    pub async fn register(
        host_admin_url: &str,
        azcrate_admin_addr: SocketAddr,
        external_origin: &Origin,
        data_port: u16,
    ) -> Option<Self> {
        let (host_addr, host_header) = parse_loopback_http(host_admin_url)?;
        let registry_url = external_origin.to_string();
        let payload = json!({
            "name": "azcrate",
            "admin_url": format!("http://{azcrate_admin_addr}"),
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
            "POST",
            "/discovery/register",
            Some(&payload),
        )
        .await
        {
            Ok(status) if (200..300).contains(&status) => Some(Self {
                host_addr,
                host_header,
                service_name: "azcrate".to_owned(),
            }),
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
        let _ = send_host_request(self.host_addr, &self.host_header, "DELETE", &path, None).await;
    }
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
}
