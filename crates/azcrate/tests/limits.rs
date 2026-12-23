//! Large, slow and parallel transfers are not cut off by arbitrary limits.

mod common;

use axum::body::Body;
use azcrate::oci_client::OciClient;
use azcrate::upstream::{DEFAULT_HEADER_TIMEOUT, UpstreamClient, UpstreamError};
use azcrate::{RunningServer, ServerOptions, start_server};
use azcrate_oci::oci::Origin;
use azuniverse_faults::{Faults, RuleSpec};
use azuniverse_runtime::Shutdown;
use azuniverse_runtime::boot::{BootOptions, block_on_with};
use azuniverse_runtime::exec::spawn;
use azuniverse_tls::Settings;
use bytes::Bytes;
use futures_util::{StreamExt as _, future, stream};
use http::{HeaderMap, Method, Request, StatusCode, header};
use http_body_util::{BodyExt as _, Empty};
use hyper_util::rt::{TokioExecutor, TokioIo};
use ohno::AppError;
use std::io;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream};

const TIMEOUT: Duration = Duration::from_secs(1);

/// Sends `chunks` pieces of 1 KiB with a pause before each.
fn slow_body(chunks: usize, pause: Duration) -> Body {
    Body::from_stream(stream::iter(0..chunks).then(move |_| async move {
        tokio::time::sleep(pause).await;
        Ok::<_, io::Error>(Bytes::from_static(&[7; 1024]))
    }))
}

#[test]
fn an_upload_slower_than_the_timeout_succeeds_while_data_moves() -> Result<(), AppError> {
    block_on_with(&BootOptions::new("limits-slow-upload"), |_| async {
        let backend = common::MockOciBackend::start().await?;
        let mut options = ServerOptions::ephemeral_http(backend.origin.clone());
        options.header_timeout = TIMEOUT;
        let server = start_server(options, Shutdown::new()).await?;
        let client = OciClient::new(server.external_origin.clone(), &[], DEFAULT_HEADER_TIMEOUT)?;
        let send = async |method, path: String, body| {
            client
                .upstream()
                .send_streaming(method, &path, HeaderMap::new(), body)
                .await
        };

        let session = send(
            Method::POST,
            "/v2/demo/slow/blobs/uploads/".to_owned(),
            Body::empty(),
        )
        .await?;
        let location = session
            .headers()
            .get(header::LOCATION)
            .and_then(|v| v.to_str().ok())
            .ok_or_else(|| AppError::new("missing upload location"))?;
        let path = azcrate::oci_client::location_to_path_and_query(location, None);

        let started = Instant::now();
        let reply = send(
            Method::PATCH,
            path,
            slow_body(12, Duration::from_millis(200)),
        )
        .await?;
        assert_eq!(reply.status(), StatusCode::ACCEPTED);
        assert!(started.elapsed() > 2 * TIMEOUT);
        assert_eq!(
            reply.headers().get(header::RANGE).map(|v| v.as_bytes()),
            Some(&b"0-12287"[..])
        );

        server.stop().await;
        backend.stop().await;
        Ok::<(), AppError>(())
    })?
}

#[test]
fn a_stalled_upstream_or_client_still_times_out() -> Result<(), AppError> {
    block_on_with(&BootOptions::new("limits-stalled"), |_| async {
        for (reads, body) in [
            // Reads everything, never answers.
            (true, Body::from("complete")),
            // Never reads, so an endless upload fills the buffers and stops.
            (
                false,
                Body::from_stream(stream::repeat_with(|| {
                    Ok::<_, io::Error>(Bytes::from_static(&[7; 64 * 1024]))
                })),
            ),
            // Reads, but the client stops sending after one piece.
            (
                true,
                Body::from_stream(
                    stream::once(future::ready(Ok::<_, io::Error>(Bytes::from_static(
                        b"one",
                    ))))
                    .chain(stream::pending()),
                ),
            ),
        ] {
            let listener = TcpListener::bind("127.0.0.1:0").await?;
            let origin = Origin::parse(&format!("http://{}", listener.local_addr()?))?;
            let _upstream = spawn(async move {
                if let Ok((mut stream, _)) = listener.accept().await {
                    let mut buffer = vec![0; 64 * 1024];
                    while reads && stream.read(&mut buffer).await.is_ok_and(|n| n > 0) {}
                    future::pending::<()>().await;
                }
            });
            let client = UpstreamClient::new(origin, &[], TIMEOUT)?;
            let result = tokio::time::timeout(
                Duration::from_secs(20),
                client.send_streaming(Method::POST, "/v2/", HeaderMap::new(), body),
            )
            .await?;
            assert!(
                matches!(result, Err(UpstreamError::Timeout(_))),
                "reads={reads}: {result:?}"
            );
        }
        Ok::<(), AppError>(())
    })?
}

/// Answers the readiness probe properly until `stall` is set, then sends headers and stops.
async fn stalling_upstream(stall: Arc<AtomicBool>) -> Result<Origin, AppError> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let origin = Origin::parse(&format!("http://{}", listener.local_addr()?))?;
    let _upstream = spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let stall = Arc::clone(&stall);
            let _connection = spawn(async move {
                let mut buffer = vec![0; 4096];
                while stream.read(&mut buffer).await.is_ok_and(|n| n > 0) {
                    let body = if stall.load(Ordering::SeqCst) {
                        "{"
                    } else {
                        "{}"
                    };
                    let reply = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{body}"
                    );
                    if stream.write_all(reply.as_bytes()).await.is_err() {
                        break;
                    }
                }
            });
        }
    });
    Ok(origin)
}

#[test]
fn an_upstream_that_stops_after_the_headers_times_out() -> Result<(), AppError> {
    block_on_with(&BootOptions::new("limits-body-stall"), |_| async {
        let stall = Arc::new(AtomicBool::new(false));
        let mut options = ServerOptions::ephemeral_http(stalling_upstream(stall.clone()).await?);
        options.header_timeout = TIMEOUT;
        let server = start_server(options, Shutdown::new()).await?;
        let client = OciClient::new(server.external_origin.clone(), &[], DEFAULT_HEADER_TIMEOUT)?;
        assert!(server.readiness.is_ready());

        stall.store(true, Ordering::SeqCst);
        let list = client
            .upstream()
            .get_bounded(Method::GET, "/acr/v1/_catalog", None);
        let (status, _, _) = tokio::time::timeout(Duration::from_secs(20), list).await??;
        assert_eq!(status, StatusCode::GATEWAY_TIMEOUT);
        let not_ready = async {
            while server.readiness.is_ready() {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        };
        tokio::time::timeout(Duration::from_secs(20), not_ready).await?;

        server.stop().await;
        Ok::<(), AppError>(())
    })?
}

#[test]
fn a_failed_connection_reports_the_systems_reason() -> Result<(), AppError> {
    block_on_with(&BootOptions::new("limits-reason"), |_| async {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let origin = Origin::parse(&format!("http://{}", listener.local_addr()?))?;
        drop(listener);
        let result = UpstreamClient::new(origin, &[], DEFAULT_HEADER_TIMEOUT)?
            .check_backend()
            .await;
        let Err(error) = result else {
            return Err(AppError::new("nothing listens there"));
        };
        assert!(error.to_string().contains("os error"), "{error}");
        Ok::<(), AppError>(())
    })?
}

/// Sends `count` requests that all wait inside Azcrate at the same time, over a few HTTP/2
/// connections, and returns how many got each status.
async fn at_once(server: &RunningServer, count: usize) -> Result<(usize, usize), AppError> {
    const PER_CONNECTION: usize = 100;
    let mut replies = Vec::new();
    for first in (0..count).step_by(PER_CONNECTION) {
        let stream = TcpStream::connect(server.data_addr).await?;
        let (client, connection) =
            hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(stream))
                .await?;
        let _connection = spawn(async move {
            let _ = connection.await;
        });
        for _ in first..count.min(first + PER_CONNECTION) {
            let mut client = client.clone();
            let request = Request::builder()
                .uri(format!("http://{}/v2/demo/held", server.data_addr))
                .body(Empty::<Bytes>::new())?;
            replies.push(async move {
                let response = client.send_request(request).await?;
                let status = response.status();
                response.into_body().collect().await?;
                Ok::<_, hyper::Error>(status)
            });
        }
    }
    let statuses = future::try_join_all(replies).await?;
    let held = statuses.iter().filter(|s| **s == StatusCode::IM_A_TEAPOT);
    let refused = statuses
        .iter()
        .filter(|s| **s == StatusCode::SERVICE_UNAVAILABLE);
    Ok((held.count(), refused.count()))
}

#[test]
fn requests_at_once_are_unlimited_unless_a_limit_is_set() -> Result<(), AppError> {
    block_on_with(&BootOptions::new("limits-parallel"), |_| async {
        let backend = common::MockOciBackend::start().await?;
        for (limit, count, expected) in [(None, 600, (600, 0)), (Some(2), 5, (2, 3))] {
            // Holds every request, so they really are in progress together.
            let faults = Arc::new(Faults::new(0));
            faults.add(RuleSpec {
                path_prefix: Some("/v2/demo/held".to_owned()),
                delay_ms: 2_000,
                status: Some(418),
                ..RuleSpec::default()
            })?;
            let mut options = ServerOptions::ephemeral_http(backend.origin.clone());
            options.faults = Some(faults);
            if let Some(limit) = limit {
                options.max_concurrent_requests = limit;
            }
            let server = start_server(options, Shutdown::new()).await?;
            assert_eq!(at_once(&server, count).await?, expected, "{limit:?}");
            server.stop().await;
        }
        backend.stop().await;
        Ok::<(), AppError>(())
    })?
}

#[test]
fn a_silent_https_client_does_not_hold_up_others() -> Result<(), AppError> {
    block_on_with(&BootOptions::new("limits-silent-tls"), |_| async {
        let backend = common::MockOciBackend::start().await?;
        let mut options = ServerOptions::ephemeral_http(backend.origin.clone());
        options.tls = Some(Settings::Generate);
        let server = start_server(options, Shutdown::new()).await?;
        let ca = server
            .ca_pem_path
            .as_ref()
            .ok_or_else(|| AppError::new("no CA certificate"))?;
        let client = OciClient::new(
            server.external_origin.clone(),
            &[ca.as_path()],
            DEFAULT_HEADER_TIMEOUT,
        )?;

        let silent = TcpStream::connect(server.data_addr).await?;
        // Less than a handshake may take, so waiting for the silent client fails the test.
        let answered = tokio::time::timeout(Duration::from_secs(5), client.check_v2()).await;
        assert!(matches!(answered, Ok(Ok(StatusCode::OK))), "{answered:?}");
        // It was still connected all the time.
        let read = silent.try_read(&mut [0; 1]);
        assert!(
            matches!(&read, Err(error) if error.kind() == io::ErrorKind::WouldBlock),
            "{read:?}"
        );

        drop(silent);
        server.stop().await;
        backend.stop().await;
        Ok::<(), AppError>(())
    })?
}
