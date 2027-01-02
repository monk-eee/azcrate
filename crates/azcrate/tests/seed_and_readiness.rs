//! Seeding, idempotency, conflict protection, and `/healthz` vs `/readyz` tests.

mod common;

use azcrate::oci_client::OciClient;
use azcrate::seed_runner::{SeedRunError, apply_seed_file};
use azcrate::upstream::{DEFAULT_HEADER_TIMEOUT, UpstreamClient};
use azcrate::{ServerOptions, start_server};
use azcrate_oci::oci::{Origin, sha256_hex};
use azcrate_oci::seed::SeedItemStatus;
use azuniverse_runtime::Shutdown;
use azuniverse_runtime::boot::{BootOptions, block_on_with};
use http::{Method, StatusCode};
use ohno::AppError;
use std::process::{Command, Stdio};
use std::time::Duration;
use tempfile::TempDir;

#[test]
fn bounded_seed_verifies_hash_is_idempotent_and_protects_pinned_tags() -> Result<(), AppError> {
    let boot = BootOptions::new("seed-runner");
    block_on_with(&boot, |_| async {
        let backend = common::MockOciBackend::start().await?;

        let fixture_dir = TempDir::new()?;
        let fixture_root = std::fs::canonicalize(fixture_dir.path())?;
        let fixtures_sub = fixture_root.join("fixtures");
        std::fs::create_dir_all(&fixtures_sub)?;
        let v1_path = fixtures_sub.join("tool.tar");
        let v1_bytes = b"synthetic-seed-tool-v1-bytes";
        std::fs::write(&v1_path, v1_bytes)?;
        let v1_sha = sha256_hex(v1_bytes);

        let seed_toml_path = fixture_root.join("seed.toml");
        std::fs::write(
            &seed_toml_path,
            format!(
                r#"[[artifact]]
repository = "demo/tool"
tag = "1.0.0"
media_type = "application/vnd.example.tool.v1+tar"
file = "fixtures/tool.tar"
sha256 = "{v1_sha}"
"#
            ),
        )?;

        // Start server with --seed -> applies seed before /readyz becomes 200.
        let mut opts = ServerOptions::ephemeral_http(backend.origin.clone());
        opts.seed_file = Some(seed_toml_path.clone());
        let server = start_server(opts, Shutdown::new()).await?;

        assert_eq!(server.seed_receipts.len(), 1);
        let receipt = &server.seed_receipts[0];
        assert_eq!(receipt.status, SeedItemStatus::Uploaded);
        assert_eq!(receipt.file_sha256, v1_sha);
        assert_ne!(receipt.manifest_digest, receipt.blob_digest);

        // Re-running identical seed is an idempotent no-op.
        let client = OciClient::new(server.external_origin.clone(), &[], DEFAULT_HEADER_TIMEOUT)?;
        let rerun = apply_seed_file(&client, &seed_toml_path).await?;
        assert_eq!(rerun[0].status, SeedItemStatus::Unchanged);
        assert_eq!(rerun[0].manifest_digest, receipt.manifest_digest);

        // Changing bytes for the same pinned tag fails unless replace = true.
        let v2_bytes = b"synthetic-seed-tool-v2-different";
        std::fs::write(&v1_path, v2_bytes)?;
        let v2_sha = sha256_hex(v2_bytes);
        std::fs::write(
            &seed_toml_path,
            format!(
                r#"[[artifact]]
repository = "demo/tool"
tag = "1.0.0"
media_type = "application/vnd.example.tool.v1+tar"
file = "fixtures/tool.tar"
sha256 = "{v2_sha}"
"#
            ),
        )?;
        let conflict = apply_seed_file(&client, &seed_toml_path).await;
        assert!(matches!(
            conflict,
            Err(SeedRunError::ConflictingPinnedTag { .. })
        ));

        // Explicit replace = true succeeds.
        std::fs::write(
            &seed_toml_path,
            format!(
                r#"[[artifact]]
repository = "demo/tool"
tag = "1.0.0"
media_type = "application/vnd.example.tool.v1+tar"
file = "fixtures/tool.tar"
sha256 = "{v2_sha}"
replace = true
"#
            ),
        )?;
        let replaced = apply_seed_file(&client, &seed_toml_path).await?;
        assert_eq!(replaced[0].status, SeedItemStatus::Replaced);
        assert_ne!(replaced[0].manifest_digest, receipt.manifest_digest);

        // Corrupted SHA-256 is rejected before upload.
        std::fs::write(
            &seed_toml_path,
            format!(
                r#"[[artifact]]
repository = "demo/tool"
tag = "2.0.0"
media_type = "application/vnd.example.tool.v1+tar"
file = "fixtures/tool.tar"
sha256 = "{}"
"#,
                "0".repeat(64)
            ),
        )?;
        assert!(matches!(
            apply_seed_file(&client, &seed_toml_path).await,
            Err(SeedRunError::Validation { .. })
        ));

        // Path traversal outside fixture root is rejected by azuniverse-seed.
        std::fs::write(
            &seed_toml_path,
            format!(
                r#"[[artifact]]
repository = "demo/tool"
tag = "3.0.0"
media_type = "application/vnd.example.tool.v1+tar"
file = "../escape.tar"
sha256 = "{v2_sha}"
"#
            ),
        )?;
        assert!(matches!(
            apply_seed_file(&client, &seed_toml_path).await,
            Err(SeedRunError::Payload { .. })
        ));

        server.stop().await;
        backend.stop().await;
        Ok::<(), AppError>(())
    })?
}

#[test]
fn liveness_checks_process_while_readiness_tracks_backend_and_metrics_stay_bounded()
-> Result<(), AppError> {
    let boot = BootOptions::new("health-and-metrics");
    block_on_with(&boot, |_| async {
        let backend = common::MockOciBackend::start().await?;
        let server = start_server(
            ServerOptions::ephemeral_http(backend.origin.clone()),
            Shutdown::new(),
        )
        .await?;

        let admin_origin = Origin::parse(&format!("http://{}", server.admin_addr))?;
        let admin = UpstreamClient::new(admin_origin, &[], DEFAULT_HEADER_TIMEOUT)?;

        // Distinct data and admin ports.
        assert_ne!(server.data_addr, server.admin_addr);

        let (h_st, _, _) = admin.get_bounded(Method::GET, "/healthz", None).await?;
        let (r_st, _, _) = admin.get_bounded(Method::GET, "/readyz", None).await?;
        assert_eq!(h_st, StatusCode::OK);
        assert_eq!(r_st, StatusCode::OK);

        // Every admin route but the probes needs the bearer token.
        let (m_anon, _, _) = admin.get_bounded(Method::GET, "/metrics", None).await?;
        assert_eq!(m_anon, StatusCode::UNAUTHORIZED);

        // Send a request to a unique repository name and verify /metrics does NOT emit unbounded repo labels.
        let data =
            UpstreamClient::new(server.external_origin.clone(), &[], DEFAULT_HEADER_TIMEOUT)?;
        let _ = data
            .get_bounded(Method::GET, "/v2/unique-unbounded-repo-xyz/tags/list", None)
            .await?;
        let metrics = common::admin_get(&server, "/metrics").await?;
        assert_eq!(metrics.status, 200);
        let metrics_text = metrics.body;
        assert!(metrics_text.contains("azcrate_requests_total{route=\"oci_list\"}"));
        assert!(
            !metrics_text.contains("unique-unbounded-repo-xyz"),
            "metrics must never emit unbounded repository labels"
        );

        // Stop upstream backend -> /readyz transitions to 503 while /healthz stays 200!
        backend.stop().await;
        let mut ready_dropped = false;
        for _ in 0..10 {
            tokio::time::sleep(Duration::from_millis(250)).await;
            let (r_after, _, _) = admin.get_bounded(Method::GET, "/readyz", None).await?;
            if r_after == StatusCode::SERVICE_UNAVAILABLE {
                ready_dropped = true;
                break;
            }
        }
        assert!(
            ready_dropped,
            "/readyz should become 503 when upstream stops"
        );

        let (h_after, _, _) = admin.get_bounded(Method::GET, "/healthz", None).await?;
        assert_eq!(
            h_after,
            StatusCode::OK,
            "/healthz must only check the process"
        );

        server.stop().await;
        Ok::<(), AppError>(())
    })?
}

#[test]
fn a_log_file_that_cannot_be_opened_stops_the_start() -> Result<(), AppError> {
    let dir = TempDir::new()?;
    let log = dir.path().join("missing").join("azcrate.log");
    let Err(reason) = std::fs::File::create(&log) else {
        return Err(AppError::new("the log file could be created"));
    };
    let mut child = Command::new(env!("CARGO_BIN_EXE_azcrate"))
        .args(["serve", "--registry", "http://127.0.0.1:9"])
        .args(["--port", "0", "--admin-port", "0", "--in-memory"])
        .arg("--allow-insecure-http")
        .arg("--log-file")
        .arg(&log)
        .env_remove("AZUNIVERSE_ADMIN_URL")
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()?;
    for _ in 0..100 {
        if child.try_wait()?.is_some() {
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    // Does nothing if it stopped by itself.
    child.kill()?;
    let output = child.wait_with_output()?;
    let stderr = String::from_utf8_lossy(&output.stderr);
    let expected = format!(
        "error: --log-file {}: could not open the log file: {reason}",
        log.display()
    );
    assert!(stderr.contains(&expected), "{stderr}");
    assert_eq!(output.status.code(), Some(1));
    Ok(())
}

/// The admin token `serve_announces_its_listeners_on_standard_output` gives the binary.
const ANNOUNCE_TEST_TOKEN: &str = "azcrate-announce-test-admin-token-value";

#[test]
fn serve_announces_its_listeners_on_standard_output() -> Result<(), AppError> {
    use std::io::{BufRead as _, BufReader};

    let child = Command::new(env!("CARGO_BIN_EXE_azcrate"))
        .args(["serve", "--registry", "http://127.0.0.1:9"])
        .args(["--port", "0", "--admin-port", "0", "--in-memory"])
        .arg("--allow-insecure-http")
        .env_remove("AZUNIVERSE_ADMIN_URL")
        .env_remove("AZCRATE_ADMIN_TOKEN_FILE")
        .env_remove("AZCRATE_ADMIN_BIND")
        .env("AZCRATE_ADMIN_TOKEN", ANNOUNCE_TEST_TOKEN)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    let mut child = KillOnDrop(child);
    let stdout = child
        .0
        .stdout
        .take()
        .ok_or_else(|| AppError::new("missing stdout"))?;
    let (sender, receiver) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let lines: Vec<String> = BufReader::new(stdout)
            .lines()
            .map_while(Result::ok)
            .take(3)
            .collect();
        let _ = sender.send(lines);
    });
    let lines = receiver
        .recv_timeout(Duration::from_secs(60))
        .map_err(|_| AppError::new("azcrate printed no listeners within 60 seconds"))?;
    let [data, admin, token] = lines.as_slice() else {
        return Err(AppError::new(format!("azcrate printed {lines:?}")));
    };
    let port = |line: &str, prefix: &str| -> Result<u16, AppError> {
        let addr = line
            .strip_prefix(prefix)
            .ok_or_else(|| AppError::new(format!("unexpected line {line:?}")))?;
        let port = addr.parse::<std::net::SocketAddr>()?.port();
        assert_ne!(port, 0, "{line}");
        Ok(port)
    };
    let data_port = port(data, "azcrate data plane: http://")?;
    let admin_port = port(admin, "azcrate admin: http://")?;
    assert_ne!(data_port, admin_port);
    assert_eq!(token, "azcrate admin token variable: AZCRATE_ADMIN_TOKEN");
    assert!(
        lines.iter().all(|line| !line.contains(ANNOUNCE_TEST_TOKEN)),
        "{lines:?}"
    );

    // The printed admin port is the one the listener really bound.
    let mut stream = std::net::TcpStream::connect(("127.0.0.1", admin_port))?;
    std::io::Write::write_all(
        &mut stream,
        b"GET /healthz HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
    )?;
    let mut reply = String::new();
    std::io::Read::read_to_string(&mut stream, &mut reply)?;
    assert!(reply.starts_with("HTTP/1.1 200"), "{reply}");
    Ok(())
}

#[test]
fn long_help_describes_azcrate_itself() -> Result<(), AppError> {
    let output = Command::new(env!("CARGO_BIN_EXE_azcrate"))
        .arg("--help")
        .output()?;
    assert!(output.status.success());
    let help = String::from_utf8_lossy(&output.stdout);
    assert!(
        help.starts_with(
            "Local Azure Container Registry (ACR) and OCI compatibility facade built on Azuniverse"
        ),
        "{help}"
    );
    assert!(!help.contains("Flags shared by every product"), "{help}");
    Ok(())
}

struct KillOnDrop(std::process::Child);

impl Drop for KillOnDrop {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}
