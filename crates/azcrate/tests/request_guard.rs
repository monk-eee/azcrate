//! Both listeners refuse other websites: nothing reaches the upstream or the admin state.

mod common;

use azcrate::access::{AccessPolicy, BasicCredential};
use azcrate::{RunningServer, ServerOptions, start_server};
use azcrate_oci::access::RegistryRole;
use azcrate_oci::oci::sha256_digest;
use azuniverse_clock::TestClock;
use azuniverse_faults::{Faults, RuleSpec};
use azuniverse_runtime::boot::{BootOptions, block_on_with};
use azuniverse_runtime::exec::spawn_blocking;
use azuniverse_runtime::{AdminAccess, Shutdown};
use azuniverse_tls::{LocalCa, Settings};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use http::{Request, StatusCode};
use http_body_util::{BodyExt as _, Empty};
use hyper_util::rt::{TokioExecutor, TokioIo};
use ohno::AppError;
use rustls::RootCertStore;
use rustls::pki_types::pem::PemObject as _;
use rustls::pki_types::{CertificateDer, ServerName};
use serde_json::Value;
use std::io::{BufRead as _, BufReader};
use std::net::SocketAddr;
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::SystemTime;
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};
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
    exchange(
        TcpStream::connect(server.data_addr).await?,
        method,
        path,
        headers,
    )
    .await
}

async fn exchange(
    mut stream: impl AsyncRead + AsyncWrite + Unpin,
    method: &str,
    path: &str,
    headers: &[&str],
) -> Result<Reply, AppError> {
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

fn assert_refused(reply: &Reply, mention: &str, case: &str) -> Result<(), AppError> {
    assert_eq!(reply.status, 403, "{case}: {}", reply.body);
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
fn a_refused_upload_still_gets_its_answer() -> Result<(), AppError> {
    block_on_with(&BootOptions::new("guard-body"), |_| async {
        let backend = common::MockOciBackend::start().await?;
        let server = start_server(
            ServerOptions::ephemeral_http(backend.origin.clone()),
            Shutdown::new(),
        )
        .await?;
        let body = vec![b'x'; 512 * 1024];
        let head = format!(
            "PUT /v2/demo/app/manifests/1.0.0 HTTP/1.1\r\nHost: registry.example.com\r\n\
             Content-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        );
        // Whether an unread body breaks the connection depends on timing.
        for _ in 0..20 {
            let mut stream = TcpStream::connect(server.data_addr).await?;
            stream.write_all(head.as_bytes()).await?;
            stream.write_all(&body).await?;
            let mut reply = String::new();
            stream.read_to_string(&mut reply).await?;
            assert!(reply.starts_with("HTTP/1.1 403 "), "{reply}");
            assert!(reply.contains("--allow-host"), "{reply}");
        }
        assert_eq!(backend.take_requests(), Vec::<String>::new());

        server.stop().await;
        backend.stop().await;
        Ok::<(), AppError>(())
    })?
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
            for (headers, mention) in [
                (vec!["Host: registry.example.com"], "--allow-host"),
                (
                    vec![host.as_str(), "Origin: https://example.com"],
                    "--allow-origin",
                ),
                (vec![host.as_str(), "Origin: null"], "--allow-origin"),
                (vec![], "--allow-host"),
                (
                    vec![host.as_str(), "Host: registry.example.com"],
                    "--allow-host",
                ),
                (vec!["Host: user@localhost"], "--allow-host"),
            ] {
                let case = format!("{method} {path} {headers:?}");
                let reply = send(&server, method, &path, &headers).await?;
                assert_refused(&reply, mention, &case)?;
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
        options.allow_hosts = vec!["registry.example.com".parse()?];
        options.allow_origins = vec!["http://localhost:8080".parse()?];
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
                "Origin: http://localhost:8080".to_owned(),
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
            (vec!["Host: registry.example.com", &auth], "--allow-host"),
            (
                vec![&host, &auth, "Origin: https://example.com"],
                "--allow-origin",
            ),
        ] {
            let reply = send(&server, "DELETE", &path, &headers).await?;
            assert_refused(&reply, mention, "with credentials")?;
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
fn names_in_the_users_own_certificate_are_answered() -> Result<(), AppError> {
    block_on_with(&BootOptions::new("guard-certificate"), |_| async {
        let backend = common::MockOciBackend::start().await?;
        let dir = tempfile::TempDir::new()?;
        let path = std::fs::canonicalize(dir.path())?;
        let now = SystemTime::now();
        let ca = LocalCa::load_or_create(&path, now)?;
        let leaf = ca.issue_server(&["*.wild.example.com", "registry.example.com"], now)?;
        let (cert, key) = (path.join("server.pem"), path.join("server.key"));
        std::fs::write(&cert, leaf.certificate_pem())?;
        std::fs::write(&key, leaf.private_key_pem().as_bytes())?;
        let mut options = ServerOptions::ephemeral_http(backend.origin.clone());
        options.tls = Some(Settings::Pem { cert, key });
        let server = start_server(options, Shutdown::new()).await?;

        let mut roots = RootCertStore::empty();
        roots.add(CertificateDer::from_pem_slice(
            ca.certificate_pem().as_bytes(),
        )?)?;
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let config = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()?
            .with_root_certificates(roots)
            .with_no_client_auth();
        let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
        for (headers, status) in [
            (vec!["Host: registry.example.com"], 200),
            (vec!["Host: one.wild.example.com"], 200),
            (vec!["Host: other.example.com"], 403),
            // A certificate says what the server is called, not which pages to trust.
            (
                vec![
                    "Host: localhost:10060",
                    "Origin: https://registry.example.com",
                ],
                403,
            ),
        ] {
            let tcp = TcpStream::connect(server.data_addr).await?;
            let tls = connector
                .connect(ServerName::try_from("localhost")?, tcp)
                .await?;
            let reply = exchange(tls, "GET", "/v2/_catalog", &headers).await?;
            assert_eq!(reply.status, status, "{headers:?}: {}", reply.body);
        }

        server.stop().await;
        backend.stop().await;
        Ok::<(), AppError>(())
    })?
}

#[test]
fn other_websites_can_neither_read_nor_change_admin_state() -> Result<(), AppError> {
    block_on_with(&BootOptions::new("guard-admin"), |_| async {
        let backend = common::MockOciBackend::start().await?;
        let clock = Arc::new(TestClock::frozen(SystemTime::UNIX_EPOCH));
        let faults = Arc::new(Faults::new(0));
        faults.add(RuleSpec {
            status: Some(503),
            ..RuleSpec::default()
        })?;
        let mut options = ServerOptions::ephemeral_http(backend.origin.clone());
        options.clock = clock.clone();
        options.test_clock = Some(clock.clone());
        options.faults = Some(faults.clone());
        options.admin_access = AdminAccess::new().allow_hosts(["admin.example.com".parse()?]);
        let server = start_server(options, Shutdown::new()).await?;
        let own = format!("Host: {}", server.admin_addr);
        let bearer = format!("Authorization: {}", server.admin_token().bearer());
        let admin = async |method: &str, path: &str, headers: &[&str]| {
            let stream = TcpStream::connect(server.admin_addr).await?;
            exchange(stream, method, path, headers).await
        };

        for (method, path) in [
            ("GET", "/status"),
            ("GET", "/metrics"),
            ("GET", "/requests"),
            ("GET", "/faults"),
            ("GET", "/clock"),
            ("DELETE", "/faults"),
            ("DELETE", "/faults/1"),
            ("POST", "/faults"),
            ("POST", "/clock/advance"),
            ("POST", "/clock/freeze"),
            ("POST", "/clock/resume"),
        ] {
            for headers in [
                vec!["Host: other.example.com"],
                vec![own.as_str(), "Origin: https://other.example.com"],
                vec![own.as_str(), "Origin: null"],
            ] {
                let reply = admin(method, path, &headers).await?;
                assert_eq!(reply.status, 403, "{method} {path} {headers:?}");
                let body: Value = serde_json::from_str(&reply.body)?;
                assert_eq!(body["error"], "forbidden", "{method} {path}");
            }
        }
        assert!(clock.is_frozen());
        assert_eq!(faults.snapshot()?.rules.len(), 1);

        // A trusted host still needs the admin token, except on the probes.
        let wrong = format!("Authorization: Bearer {}", "w".repeat(40));
        for (method, path) in [
            ("GET", "/status"),
            ("GET", "/metrics"),
            ("GET", "/requests"),
            ("GET", "/faults"),
            ("POST", "/clock/resume"),
            ("DELETE", "/faults"),
        ] {
            for headers in [vec![own.as_str()], vec![own.as_str(), wrong.as_str()]] {
                let reply = admin(method, path, &headers).await?;
                assert_eq!(reply.status, 401, "{method} {path} {headers:?}");
                assert!(
                    reply.head.contains("www-authenticate: bearer"),
                    "{method} {path}"
                );
                assert!(!reply.body.contains(server.admin_token().expose()));
            }
        }
        assert!(clock.is_frozen());
        assert_eq!(faults.snapshot()?.rules.len(), 1);
        for path in ["/healthz", "/readyz"] {
            let reply = admin("GET", path, &[own.as_str()]).await?;
            assert_eq!(reply.status, 200, "{path} needs no token");
        }

        for (method, path, host, status) in [
            ("GET", "/readyz", "Host: other.example.com", 200),
            ("GET", "/status", "Host: admin.example.com:10061", 200),
            ("GET", "/requests", own.as_str(), 200),
            ("POST", "/clock/resume", own.as_str(), 204),
            ("DELETE", "/faults", own.as_str(), 204),
        ] {
            let reply = admin(method, path, &[host, bearer.as_str()]).await?;
            assert_eq!(reply.status, status, "{method} {path} {host}");
        }
        assert!(!clock.is_frozen());
        assert!(faults.snapshot()?.rules.is_empty());

        server.stop().await;
        backend.stop().await;
        Ok::<(), AppError>(())
    })?
}

/// The admin token the binary tests give `azcrate serve` and `azcrate status`.
const TEST_ADMIN_TOKEN: &str = "azcrate-request-guard-test-admin-token";

fn serve_command(registry: &str) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_azcrate"));
    command
        .args(["serve", "--registry", registry])
        .args(["--port", "0", "--admin-port", "0", "--in-memory"])
        .args(["--allow-insecure-http", "--log-format", "json"])
        .env_remove("AZUNIVERSE_ADMIN_URL")
        .env_remove("AZCRATE_ADMIN_TOKEN_FILE")
        .env_remove("AZCRATE_ADMIN_BIND")
        .env("AZCRATE_ADMIN_TOKEN", TEST_ADMIN_TOKEN)
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    command
}

fn status_command(admin: SocketAddr, token: Option<&str>) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_azcrate"));
    command
        .args(["status", "--in-memory", "--admin-port"])
        .arg(admin.port().to_string())
        .env_remove("AZCRATE_ADMIN_TOKEN_FILE")
        .env_remove("AZCRATE_ADMIN_TOKEN")
        .env_remove("AZCRATE_ADMIN_BIND")
        .stdin(Stdio::null());
    if let Some(token) = token {
        command.env("AZCRATE_ADMIN_TOKEN", token);
    }
    command
}

#[test]
fn binary_reads_names_and_origins_from_flags_and_environment() -> Result<(), AppError> {
    block_on_with(&BootOptions::new("guard-cli"), |_| async {
        let backend = common::MockOciBackend::start().await?;
        let child = serve_command(&backend.origin.to_string())
            .args(["--allow-host", "flag.example.com"])
            .args(["--allow-admin-host", "flag.example.com"])
            .args(["--allow-origin", "http://localhost:8080"])
            .env("AZCRATE_ALLOW_HOST", "one.example.com, two.example.com")
            .env("AZCRATE_ALLOW_ADMIN_HOST", "two.example.com")
            .env("AZCRATE_ALLOW_ORIGIN", "http://localhost:9090")
            .spawn()?;
        let mut child = KillOnDrop(child);
        let stderr = child
            .0
            .stderr
            .take()
            .ok_or_else(|| AppError::new("missing stderr"))?;
        let (line, _keep_stderr_open) = spawn_blocking(move || {
            let mut lines = BufReader::new(stderr).lines();
            let line = lines
                .by_ref()
                .map_while(Result::ok)
                .find(|line| line.contains("azcrate facade listening"));
            (line, lines)
        })
        .await?;
        let line = line.ok_or_else(|| AppError::new("azcrate did not start"))?;
        let started: Value = serde_json::from_str(&line)?;
        let address = |field: &str| {
            let text = started["fields"][field].as_str().unwrap_or_default();
            text.trim_start_matches("http://").parse::<SocketAddr>()
        };
        let (data, admin) = (address("data_url")?, address("admin_addr")?);

        for (listener, path, headers, status) in [
            (data, "/v2/", vec!["Host: flag.example.com"], 200),
            (data, "/v2/", vec!["Host: one.example.com"], 200),
            (data, "/v2/", vec!["Host: two.example.com"], 200),
            (data, "/v2/", vec!["Host: three.example.com"], 403),
            (
                data,
                "/v2/",
                vec!["Host: localhost", "Origin: http://localhost:8080"],
                200,
            ),
            (
                data,
                "/v2/",
                vec!["Host: localhost", "Origin: http://localhost:9090"],
                200,
            ),
            (
                data,
                "/v2/",
                vec!["Host: localhost", "Origin: http://localhost:7070"],
                403,
            ),
            (admin, "/status", vec!["Host: flag.example.com"], 200),
            (admin, "/status", vec!["Host: two.example.com"], 200),
            (admin, "/status", vec!["Host: one.example.com"], 403),
        ] {
            let stream = TcpStream::connect(listener).await?;
            let bearer = format!("Authorization: Bearer {TEST_ADMIN_TOKEN}");
            let mut headers: Vec<&str> = headers.into_iter().collect();
            if listener == admin {
                headers.push(&bearer);
            }
            let reply = exchange(stream, "GET", path, &headers).await?;
            assert_eq!(reply.status, status, "{path} {headers:?}");
        }

        // `azcrate status` sends the token from AZCRATE_ADMIN_TOKEN, and explains a refusal.
        let ok = spawn_blocking(move || status_command(admin, Some(TEST_ADMIN_TOKEN)).output())
            .await??;
        let stdout = String::from_utf8_lossy(&ok.stdout);
        assert!(
            ok.status.success(),
            "{}",
            String::from_utf8_lossy(&ok.stderr)
        );
        assert!(stdout.contains("azcrate"), "{stdout}");
        let refused = spawn_blocking(move || status_command(admin, None).output()).await??;
        assert!(!refused.status.success());
        let error = String::from_utf8_lossy(&refused.stderr);
        assert!(
            error.contains("401") && error.contains("AZCRATE_ADMIN_TOKEN"),
            "{error}"
        );
        let ready = spawn_blocking(move || {
            let mut command = status_command(admin, None);
            command.arg("--ready");
            command.output()
        })
        .await??;
        assert!(
            ready.status.success(),
            "{}",
            String::from_utf8_lossy(&ready.stderr)
        );
        drop(child);

        for (name, value) in [
            ("AZCRATE_ALLOW_HOST", "https://example.com"),
            ("AZCRATE_ALLOW_ADMIN_HOST", "*.example.com"),
            ("AZCRATE_ALLOW_ORIGIN", "null"),
        ] {
            let mut command = serve_command(&backend.origin.to_string());
            command.env(name, value);
            let output = spawn_blocking(move || command.output()).await??;
            assert!(!output.status.success(), "{name}={value}");
            let error = String::from_utf8_lossy(&output.stderr);
            assert!(error.contains(name), "{error}");
        }

        backend.stop().await;
        Ok::<(), AppError>(())
    })?
}
