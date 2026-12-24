//! Facade gate proofs:
//! 1. Streaming a 256 MiB layer end-to-end through Azcrate keeps process RSS growth < 64 MiB.
//! 2. Trusted HTTPS via `azuniverse-tls` generated local CA + scoped CA trust PEM works end-to-end.

mod common;

use azcrate::oci_client::OciClient;
use azcrate::upstream::{DEFAULT_HEADER_TIMEOUT, UpstreamClient};
use azcrate::{ServerOptions, start_server};
use azcrate_oci::oci::Origin;
use azuniverse_clock::TestClock;
use azuniverse_runtime::Shutdown;
use azuniverse_runtime::boot::{BootOptions, block_on_with};
use azuniverse_tls::{LocalCa, Settings as TlsSettings};
use http::{HeaderMap, Method, StatusCode};
use http_body_util::BodyExt as _;
use ohno::AppError;
use ring::digest::{Context, SHA256};
use std::sync::Arc;
use std::time::{Duration, SystemTime};
use sysinfo::{Pid, ProcessRefreshKind, ProcessesToUpdate, System};
use tempfile::TempDir;

fn current_rss_bytes() -> u64 {
    let Ok(mut sys) = System::new() else {
        return 0;
    };
    let pid = Pid::from_u32(std::process::id());
    sys.refresh_processes_specifics(
        ProcessesToUpdate::Some(&[pid]),
        true,
        ProcessRefreshKind::nothing().with_memory(),
    );
    sys.process(pid).map_or(0, sysinfo::Process::memory)
}

#[test]
fn streaming_256_mib_layer_keeps_rss_growth_under_64_mib() -> Result<(), AppError> {
    let boot = BootOptions::new("streaming-rss");
    block_on_with(&boot, |_| async {
        let backend = common::MockOciBackend::start().await?;
        let server = start_server(
            ServerOptions::ephemeral_http(backend.origin.clone()),
            Shutdown::new(),
        )
        .await?;

        let client =
            UpstreamClient::new(server.external_origin.clone(), &[], DEFAULT_HEADER_TIMEOUT)?;
        // Warm up connection pool once before measuring idle baseline RSS.
        assert!(client.check_backend().await?.is_ready());
        let bytes_out_before = server.metrics.bytes_out();
        let baseline_rss = current_rss_bytes();

        let path = format!(
            "/v2/{}/blobs/{}",
            common::LARGE_STREAM_REPO,
            common::LARGE_STREAM_DIGEST
        );
        let resp = client
            .send_streaming(
                Method::GET,
                &path,
                HeaderMap::new(),
                axum::body::Body::empty(),
            )
            .await?;
        assert_eq!(resp.status(), StatusCode::OK);

        let mut body = resp.into_body();
        let mut total_bytes: usize = 0;
        let mut peak_rss = baseline_rss;
        let mut hasher = Context::new(&SHA256);
        let mut frame_count: usize = 0;

        while let Some(frame_res) = body.frame().await {
            let frame = frame_res?;
            if let Some(data) = frame.data_ref() {
                total_bytes += data.len();
                hasher.update(data);
                frame_count += 1;
                if frame_count.is_multiple_of(128) {
                    peak_rss = peak_rss.max(current_rss_bytes());
                }
            }
        }
        peak_rss = peak_rss.max(current_rss_bytes());

        assert_eq!(total_bytes, common::LARGE_STREAM_TOTAL_BYTES);
        let digest = hasher.finish();
        let mut hex = String::with_capacity(64);
        for b in digest.as_ref() {
            use std::fmt::Write as _;
            let _ = write!(&mut hex, "{b:02x}");
        }
        assert_eq!(format!("sha256:{hex}"), common::LARGE_STREAM_DIGEST);

        let rss_delta_bytes = peak_rss.saturating_sub(baseline_rss);
        let rss_delta_mib = rss_delta_bytes / (1024 * 1024);
        eprintln!(
            "256 MiB stream RSS measurement: baseline={} MiB, peak={} MiB, delta={} MiB ({} bytes)",
            baseline_rss / (1024 * 1024),
            peak_rss / (1024 * 1024),
            rss_delta_mib,
            rss_delta_bytes
        );
        assert!(
            rss_delta_mib < 64,
            "streaming 256 MiB layer caused RSS delta of {rss_delta_mib} MiB (baseline={}, peak={}); limit is 64 MiB",
            baseline_rss / (1024 * 1024),
            peak_rss / (1024 * 1024)
        );
        assert_eq!(
            server.metrics.bytes_out().saturating_sub(bytes_out_before),
            u64::try_from(common::LARGE_STREAM_TOTAL_BYTES).unwrap_or(u64::MAX)
        );

        server.stop().await;
        backend.stop().await;
        Ok::<(), AppError>(())
    })?
}

#[test]
fn trusted_https_with_scoped_local_ca_serves_oci_v2() -> Result<(), AppError> {
    let boot = BootOptions::new("https-local-ca");
    block_on_with(&boot, |_| async {
        let backend = common::MockOciBackend::start().await?;
        let dir = TempDir::new()?;
        let dir_path = std::fs::canonicalize(dir.path())?;
        let mut opts = ServerOptions::ephemeral_http(backend.origin.clone());
        opts.location = Some(dir_path);
        opts.tls = Some(TlsSettings::Generate);
        opts.tls_hosts = vec!["registry.internal.test".to_owned()];

        let server = start_server(opts, Shutdown::new()).await?;
        assert!(server.external_origin.is_https());
        let ca_path = server
            .ca_pem_path
            .as_ref()
            .ok_or_else(|| AppError::new("expected generated azcrate-ca.pem"))?;
        assert!(ca_path.exists());

        // Client trusting ONLY the generated scoped CA succeeds over HTTPS.
        let client = OciClient::new(
            server.external_origin.clone(),
            &[ca_path.as_path()],
            DEFAULT_HEADER_TIMEOUT,
        )?;
        assert_eq!(client.check_v2().await?, StatusCode::OK);

        server.stop().await;
        backend.stop().await;
        Ok::<(), AppError>(())
    })?
}

/// Clients compare the certificate with their own clock, not with the test clock.
#[test]
fn a_test_clock_does_not_date_the_certificate() -> Result<(), AppError> {
    block_on_with(&BootOptions::new("https-test-clock"), |_| async {
        let backend = common::MockOciBackend::start().await?;
        let dir = TempDir::new()?;
        let location = std::fs::canonicalize(dir.path())?;
        let in_2040 = SystemTime::UNIX_EPOCH + Duration::from_secs(2_208_988_800);
        let clock = Arc::new(TestClock::frozen(in_2040));
        for test_clock in [Some(clock), None] {
            let mut options = ServerOptions::ephemeral_http(backend.origin.clone());
            options.location = Some(location.clone());
            options.tls = Some(TlsSettings::Generate);
            if let Some(clock) = test_clock {
                options.clock = clock.clone();
                options.test_clock = Some(clock);
            }
            let server = start_server(options, Shutdown::new()).await?;
            let ca = server.ca_pem_path.clone();
            let ca = ca.ok_or_else(|| AppError::new("no CA certificate"))?;
            let origin = server.external_origin.clone();
            let client = OciClient::new(origin, &[ca.as_path()], DEFAULT_HEADER_TIMEOUT)?;
            assert_eq!(client.check_v2().await?, StatusCode::OK);
            server.stop().await;
        }
        backend.stop().await;
        Ok::<(), AppError>(())
    })?
}

/// Azcrate 0.1.5 and earlier dated the authority with the test clock.
#[test]
fn an_authority_with_the_wrong_date_names_the_file_to_delete() -> Result<(), AppError> {
    block_on_with(&BootOptions::new("https-wrong-date"), |_| async {
        let dir = TempDir::new()?;
        let location = std::fs::canonicalize(dir.path())?;
        let in_2040 = SystemTime::UNIX_EPOCH + Duration::from_secs(2_208_988_800);
        LocalCa::load_or_create(&location, in_2040)?;
        let mut options = ServerOptions::ephemeral_http(Origin::parse("http://127.0.0.1:9")?);
        options.location = Some(location.clone());
        options.tls = Some(TlsSettings::Generate);

        let Err(error) = start_server(options, Shutdown::new()).await else {
            return Err(AppError::new("started with a certificate from 2040"));
        };
        let text = error.to_string();
        let file = location.join("local-ca.pem").display().to_string();
        assert!(text.contains(&file), "{text}");
        assert!(text.contains("delete"), "{text}");
        assert!(text.contains("trust the new certificate"), "{text}");
        Ok::<(), AppError>(())
    })?
}

/// `icacls` shows `AU` for everyone who is signed in, and `FR` for reading.
#[cfg(windows)]
#[test]
fn the_data_folder_and_its_files_are_not_open_to_others() -> Result<(), AppError> {
    fn permissions(path: &std::path::Path) -> Result<String, AppError> {
        let folder = TempDir::new()?;
        let saved = folder.path().join("saved");
        let mut icacls = std::process::Command::new("icacls");
        icacls.arg(path).arg("/save").arg(&saved);
        assert!(icacls.output()?.status.success());
        let text = std::fs::read(saved)?.into_iter().filter(|byte| *byte != 0);
        Ok(text.map(char::from).collect())
    }
    block_on_with(&BootOptions::new("https-folder"), |_| async {
        let folder = TempDir::new()?;
        let mut icacls = std::process::Command::new("icacls");
        icacls
            .arg(folder.path())
            .args(["/grant", "*S-1-5-11:(OI)(CI)M"]);
        assert!(icacls.output()?.status.success());
        let existing = folder.path().join("existing");
        std::fs::create_dir(&existing)?;
        for (location, certificate) in [(folder.path().join("new"), false), (existing, true)] {
            let origin = Origin::parse("http://127.0.0.1:9")?;
            let mut options = ServerOptions::ephemeral_http(origin);
            options.location = Some(location.clone());
            options.tls = Some(TlsSettings::Generate);
            let server = start_server(options, Shutdown::new()).await?;
            let key = permissions(&location.join("local-ca.pem"))?;
            assert!(!key.contains(";;;AU)"), "{key}");
            let public = permissions(&location.join("azcrate-ca.pem"))?;
            assert_eq!(public.contains(";;FR;;;AU)"), certificate, "{public}");
            assert_eq!(public.contains(";;;AU)"), certificate, "{public}");
            server.stop().await;
        }
        Ok::<(), AppError>(())
    })?
}
