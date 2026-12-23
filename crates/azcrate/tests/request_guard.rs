//! The registry listener refuses other websites before anything reaches the upstream.

mod common;

use azcrate::access::{AccessPolicy, BasicCredential};
use azcrate::{RunningServer, ServerOptions, start_server};
use azcrate_oci::access::RegistryRole;
use azcrate_oci::oci::sha256_digest;
use azuniverse_runtime::Shutdown;
use azuniverse_runtime::boot::{BootOptions, block_on_with};
use azuniverse_runtime::exec::spawn_blocking;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use http::{Request, StatusCode};
use http_body_util::{BodyExt as _, Empty};
use hyper_util::rt::{TokioExecutor, TokioIo};
use ohno::AppError;
use serde_json::Value;
use std::io::{BufRead as _, BufReader};
use std::process::{Child, Command, Stdio};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpStream;

const DIGEST: &str = "sha256:44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a";

struct KillOnDrop(Child);

impl Drop for KillOnDrop {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

struct Reply {
    status: u16,
    head: String,
    body: String,
}

/// Sends exactly the given header lines, so tests control `Host` completely.
async fn send(
    server: &RunningServer,
    method: &str,
    path: &str,
    headers: &[&str],
) -> Result<Reply, AppError> {
    let mut stream = TcpStream::connect(server.data_addr).await?;
    let mut request = format!("{method} {path} HTTP/1.1\r\n");
    for line in headers {
        request.push_str(line);
        request.push_str("\r\n");
    }
    request.push_str("Content-Length: 0\r\nConnection: close\r\n\r\n");
    stream.write_all(request.as_bytes()).await?;
    let mut raw = String::new();
    stream.read_to_string(&mut raw).await?;
    let (head, body) = raw
        .split_once("\r\n\r\n")
        .ok_or_else(|| AppError::new("incomplete response"))?;
    let status = head
        .split(' ')
        .nth(1)
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| AppError::new("missing status"))?;
    Ok(Reply {
        status,
        head: head.to_ascii_lowercase(),
        body: body.to_owned(),
    })
}

fn assert_refused(reply: &Reply, status: u16, mention: &str, case: &str) -> Result<(), AppError> {
    assert_eq!(reply.status, status, "{case}: {}", reply.body);
    let body: Value = serde_json::from_str(&reply.body)?;
    assert_eq!(body["errors"][0]["code"], "DENIED", "{case}");
    let message = body["errors"][0]["message"].as_str().unwrap_or_default();
    assert!(message.contains(mention), "{case}: {message}");
    assert!(!reply.head.contains("access-control-"), "{case}");
    Ok(())
}

/// Every kind of registry request, so no route or method can skip the rule.
fn every_operation() -> Vec<(&'static str, String)> {
    vec![
        ("GET", "/v2/".to_owned()),
        ("GET", "/v2/_catalog".to_owned()),
        ("GET", "/v2/demo/app/tags/list".to_owned()),
        ("GET", "/acr/v1/_catalog".to_owned()),
        ("DELETE", format!("/v2/demo/app/manifests/{DIGEST}")),
        ("DELETE", format!("/v2/demo/app/blobs/{DIGEST}")),
        ("PUT", "/v2/demo/app/manifests/1.0.0".to_owned()),
        ("POST", "/v2/demo/app/blobs/uploads/".to_owned()),
        (
            "POST",
            format!("/v2/demo/app/blobs/uploads/?mount={DIGEST}&from=demo/base"),
        ),
        ("PATCH", "/v2/demo/app/blobs/uploads/id".to_owned()),
        (
            "PUT",
            format!("/v2/demo/app/blobs/uploads/id?digest={DIGEST}"),
        ),
        ("DELETE", "/v2/demo/app/blobs/uploads/id".to_owned()),
        ("OPTIONS", "/v2/demo/app/manifests/1.0.0".to_owned()),
    ]
}

#[test]
fn other_websites_are_refused_and_never_reach_the_upstream() -> Result<(), AppError> {
    block_on_with(&BootOptions::new("guard-refused"), |_| async {
        let backend = common::MockOciBackend::start().await?;
        let server = start_server(
            ServerOptions::ephemeral_http(backend.origin.clone()),
            Shutdown::new(),
        )
        .await?;
        let host = format!("Host: {}", server.data_addr);
        let _ = backend.take_requests();

        for (method, path) in every_operation() {
            for (headers, status, mention) in [
                (
                    vec!["Host: registry.example.com"],
                    403,
                    "--allow-host registry.example.com",
                ),
                (
                    vec![host.as_str(), "Origin: https://example.com"],
                    403,
                    "AZCRATE_ALLOW_HOST=example.com",
                ),
                (vec![host.as_str(), "Origin: null"], 403, "origin"),
                (vec![], 400, "Host"),
                (
                    vec![host.as_str(), "Host: registry.example.com"],
                    400,
                    "Host",
                ),
                (vec!["Host: user@localhost"], 400, "Host"),
            ] {
                let case = format!("{method} {path} {headers:?}");
                let reply = send(&server, method, &path, &headers).await?;
                assert_refused(&reply, status, mention, &case)?;
                assert_eq!(backend.take_requests(), Vec::<String>::new(), "{case}");
            }
        }

        server.stop().await;
        backend.stop().await;
        Ok::<(), AppError>(())
    })?
}

#[test]
fn registry_clients_and_own_pages_are_served() -> Result<(), AppError> {
    block_on_with(&BootOptions::new("guard-allowed"), |_| async {
        let backend = common::MockOciBackend::start().await?;
        let mut options = ServerOptions::ephemeral_http(backend.origin.clone());
        options.allow_hosts = vec!["registry.example.com".to_owned()];
        let server = start_server(options, Shutdown::new()).await?;
        let port = server.data_addr.port();
        let _ = backend.take_requests();

        for headers in [
            vec!["Host: localhost:49152".to_owned()],
            vec![format!("Host: 127.0.0.1:{port}")],
            vec![format!("Host: [::1]:{port}")],
            vec!["Host: azcrate:10060".to_owned()],
            vec!["Host: example.azurecr.io".to_owned()],
            vec!["Host: registry.example.com".to_owned()],
            vec![
                "Host: localhost:49152".to_owned(),
                "Origin: http://localhost:49152".to_owned(),
            ],
            vec![
                format!("Host: 127.0.0.1:{port}"),
                "Origin: https://registry.example.com".to_owned(),
            ],
        ] {
            let lines: Vec<&str> = headers.iter().map(String::as_str).collect();
            let upload = send(&server, "POST", "/v2/demo/app/blobs/uploads/", &lines).await?;
            assert_eq!(upload.status, 202, "{headers:?}: {}", upload.body);
            assert!(
                upload
                    .head
                    .contains(&format!("location: {}", server.external_origin)),
                "{}",
                upload.head
            );
            assert_eq!(
                backend.take_requests(),
                ["POST /v2/demo/app/blobs/uploads/"],
                "{headers:?}"
            );
        }

        server.stop().await;
        backend.stop().await;
        Ok::<(), AppError>(())
    })?
}

#[test]
fn http2_authority_is_checked() -> Result<(), AppError> {
    block_on_with(&BootOptions::new("guard-http2"), |_| async {
        let backend = common::MockOciBackend::start().await?;
        let server = start_server(
            ServerOptions::ephemeral_http(backend.origin.clone()),
            Shutdown::new(),
        )
        .await?;
        let _ = backend.take_requests();

        let stream = TcpStream::connect(server.data_addr).await?;
        let (mut client, connection) =
            hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(stream))
                .await?;
        let _connection = azuniverse_runtime::exec::spawn(async move {
            let _ = connection.await;
        });
        for (authority, status, forwarded) in [
            ("localhost:10060", StatusCode::OK, 1),
            ("registry.example.com", StatusCode::FORBIDDEN, 0),
        ] {
            let request = Request::builder()
                .uri(format!("http://{authority}/v2/_catalog"))
                .body(Empty::<bytes::Bytes>::new())?;
            let response = client.send_request(request).await?;
            assert_eq!(response.status(), status, "{authority}");
            let _ = response.into_body().collect().await?;
            assert_eq!(backend.take_requests().len(), forwarded, "{authority}");
        }

        server.stop().await;
        backend.stop().await;
        Ok::<(), AppError>(())
    })?
}

#[test]
fn valid_credentials_do_not_bypass_the_rule() -> Result<(), AppError> {
    block_on_with(&BootOptions::new("guard-auth"), |_| async {
        let backend = common::MockOciBackend::start().await?;
        let mut options = ServerOptions::ephemeral_http(backend.origin.clone());
        options.access = AccessPolicy::Enforced {
            basic_users: vec![BasicCredential::new(
                "admin",
                "local-only",
                RegistryRole::Admin,
            )],
            bearer_validator: None,
            realm: "azcrate".to_owned(),
        };
        let server = start_server(options, Shutdown::new()).await?;
        let host = format!("Host: {}", server.data_addr);
        let auth = format!(
            "Authorization: Basic {}",
            STANDARD.encode("admin:local-only")
        );
        let _ = backend.take_requests();
        let path = format!("/v2/demo/app/manifests/{}", sha256_digest(b"{}"));

        for (headers, mention) in [
            (
                vec!["Host: registry.example.com", &auth],
                "registry.example.com",
            ),
            (
                vec![&host, &auth, "Origin: https://example.com"],
                "example.com",
            ),
        ] {
            let reply = send(&server, "DELETE", &path, &headers).await?;
            assert_refused(&reply, 403, mention, "with credentials")?;
        }
        assert_eq!(backend.take_requests(), Vec::<String>::new());

        let unauthenticated = send(&server, "GET", "/v2/_catalog", &[&host]).await?;
        assert_eq!(unauthenticated.status, 401);
        let catalog = send(&server, "GET", "/v2/_catalog", &[&host, &auth]).await?;
        assert_eq!(catalog.status, 200);

        server.stop().await;
        backend.stop().await;
        Ok::<(), AppError>(())
    })?
}

#[test]
fn binary_reads_extra_names_from_flag_and_environment() -> Result<(), AppError> {
    block_on_with(&BootOptions::new("guard-cli"), |_| async {
        let backend = common::MockOciBackend::start().await?;
        let child = Command::new(env!("CARGO_BIN_EXE_azcrate"))
            .args(["serve", "--registry", &backend.origin.to_string()])
            .args(["--port", "0", "--admin-port", "0", "--in-memory"])
            .args(["--allow-insecure-http", "--log-format", "json"])
            .args(["--allow-host", "flag.example.com"])
            .env("AZCRATE_ALLOW_HOST", "one.example.com, two.example.com")
            .env_remove("AZUNIVERSE_ADMIN_URL")
            .stderr(Stdio::piped())
            .spawn()?;
        let mut child = KillOnDrop(child);
        let stderr = child
            .0
            .stderr
            .take()
            .ok_or_else(|| AppError::new("missing stderr"))?;
        let (port, _keep_stderr_open) = spawn_blocking(move || {
            let mut lines = BufReader::new(stderr).lines();
            let port = lines
                .by_ref()
                .map_while(Result::ok)
                .filter(|line| line.contains("azcrate facade listening"))
                .find_map(|line| {
                    let (_, rest) = line.split_once("http://127.0.0.1:")?;
                    rest.split(|c: char| !c.is_ascii_digit())
                        .next()?
                        .parse::<u16>()
                        .ok()
                });
            (port, lines)
        })
        .await?;
        let port = port.ok_or_else(|| AppError::new("azcrate did not report its port"))?;

        for (host, status) in [
            ("flag.example.com", 200),
            ("one.example.com", 200),
            ("two.example.com", 200),
            ("three.example.com", 403),
        ] {
            let mut stream = TcpStream::connect(("127.0.0.1", port)).await?;
            let request =
                format!("GET /v2/_catalog HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n");
            stream.write_all(request.as_bytes()).await?;
            let mut raw = String::new();
            stream.read_to_string(&mut raw).await?;
            assert!(
                raw.starts_with(&format!("HTTP/1.1 {status} ")),
                "{host}: {raw}"
            );
        }

        drop(child);
        backend.stop().await;
        Ok::<(), AppError>(())
    })?
}
