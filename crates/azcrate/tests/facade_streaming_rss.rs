//! Facade gate proofs:
//! 1. Streaming a 256 MiB layer end-to-end through Azcrate keeps process RSS growth < 64 MiB.
//! 2. Trusted HTTPS via `azuniverse-tls` generated local CA + scoped CA trust PEM works end-to-end.

mod common;

use azcrate::oci_client::OciClient;
use azcrate::upstream::{DEFAULT_HEADER_TIMEOUT, UpstreamClient};
use azcrate::{ServerOptions, start_server};
use azuniverse_runtime::Shutdown;
use azuniverse_runtime::boot::{BootOptions, block_on_with};
use azuniverse_tls::Settings as TlsSettings;
use http::{HeaderMap, Method, StatusCode};
use http_body_util::BodyExt as _;
use ohno::AppError;
use ring::digest::{Context, SHA256};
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
