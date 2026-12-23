//! Requests that another website sends, or points at this machine, are refused.

mod common;

use azcrate::{ServerOptions, start_server};
use azuniverse_runtime::boot::{BootOptions, block_on_with};
use azuniverse_runtime::{AdminAccess, Shutdown};
use ohno::{AppError, IntoAppError as _};
use std::net::SocketAddr;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpStream;

async fn status(
    address: SocketAddr,
    request: &str,
    host: &str,
    origin: Option<&str>,
) -> Result<String, AppError> {
    let origin = origin.map_or_else(String::new, |value| format!("Origin: {value}\r\n"));
    let mut stream = TcpStream::connect(address).await?;
    let text = format!(
        "{request} HTTP/1.1\r\nHost: {host}\r\n{origin}Connection: close\r\nContent-Length: 0\r\n\r\n"
    );
    stream.write_all(text.as_bytes()).await?;
    let mut reply = String::new();
    stream.read_to_string(&mut reply).await?;
    let code = reply.split(' ').nth(1).into_app_err("no status line")?;
    Ok(code.to_owned())
}

#[test]
fn both_listeners_refuse_names_and_origins_from_other_websites() -> Result<(), AppError> {
    block_on_with(&BootOptions::new("host-checks"), |_| async {
        let backend = common::MockOciBackend::start().await?;
        let mut options = ServerOptions::ephemeral_http(backend.origin.clone());
        options.allow_hosts = vec!["registry.example.test".parse()?];
        options.admin_access = AdminAccess::new().allow_hosts(["azcrate".parse()?]);
        let server = start_server(options, Shutdown::new()).await?;
        let (data, admin) = (server.data_addr, server.admin_addr);
        let own = admin.to_string();

        for host in [
            "localhost:10060",
            "azcrate:10060",
            "myregistry.azurecr.io",
            "registry.example.test",
        ] {
            assert_eq!(status(data, "GET /v2/", host, None).await?, "200", "{host}");
        }
        for request in [
            "GET /v2/",
            "POST /v2/app/blobs/uploads/",
            "GET /acr/v1/_catalog",
        ] {
            let code = status(data, request, "other.example.test", None).await?;
            assert_eq!(code, "403", "{request}");
        }

        for (host, origin, expected) in [
            (own.as_str(), None, "200"),
            ("azcrate:10061", None, "200"),
            ("other.example.test", None, "403"),
            (own.as_str(), Some("https://other.example.test"), "403"),
        ] {
            let code = status(admin, "GET /requests", host, origin).await?;
            assert_eq!(code, expected, "{host} {origin:?}");
        }
        assert_eq!(
            status(admin, "GET /readyz", "probe.example.test", None).await?,
            "200"
        );

        server.stop().await;
        backend.stop().await;
        Ok::<(), AppError>(())
    })?
}
