//! Ring-only streaming HTTP/HTTPS client to the single configured private OCI backend.
//!
//! Uses `hyper_util::client::legacy::Client` + `hyper_rustls` (backed exclusively by
//! `ring`) so layer uploads and downloads stream end-to-end without buffering whole
//! blobs in memory. Never follows redirects automatically and never connects to any
//! origin other than the configured fixed private backend.

use axum::body::Body;
use azcrate_oci::oci::Origin;
use bytes::Bytes;
use http::{HeaderMap, HeaderValue, Method, Request, Response, StatusCode, Uri};
use http_body::{Body as HttpBody, Frame, SizeHint};
use http_body_util::BodyExt as _;
use hyper::body::Incoming;
use hyper_rustls::{HttpsConnector, HttpsConnectorBuilder};
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::TokioExecutor;
use rustls::RootCertStore;
use rustls::pki_types::CertificateDer;
use rustls::pki_types::pem::PemObject as _;
use std::path::Path;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;
use thiserror::Error;
use tokio::sync::Notify;

/// Default time a request to the backend may go without any progress before its response
/// headers arrive.
pub const DEFAULT_HEADER_TIMEOUT: Duration = Duration::from_secs(30);
/// Hard cap for small metadata/JSON responses read by ACR translation or seed verification.
pub const MAX_METADATA_BYTES: usize = 8 * 1024 * 1024;

#[derive(Debug, Error)]
pub enum UpstreamError {
    #[error("failed to load upstream CA bundle '{path}': {source}")]
    CaLoad {
        path: String,
        #[source]
        source: std::io::Error,
    },
    #[error("no valid PEM certificates found in '{0}'")]
    EmptyCaBundle(String),
    #[error("invalid upstream URI: {0}")]
    InvalidUri(#[from] http::uri::InvalidUri),
    #[error("invalid HTTP request: {0}")]
    InvalidRequest(#[from] http::Error),
    #[error("upstream request made no progress for {0:?}")]
    Timeout(Duration),
    #[error("upstream connection error: {0}")]
    Transport(String),
    #[error("upstream response body error: {0}")]
    Body(String),
    #[error("upstream metadata response exceeded {limit} byte limit")]
    MetadataTooLarge { limit: usize },
}

/// Many errors leave out the operating system's reason. Hyper's own message is only "client
/// error (Connect)"; that there are too many open files is further down.
pub(crate) fn with_causes(error: &dyn std::error::Error) -> String {
    let mut text = error.to_string();
    let mut cause = error.source();
    while let Some(error) = cause {
        text.push_str(": ");
        text.push_str(&error.to_string());
        cause = error.source();
    }
    text
}

/// Reports every frame that Hyper takes from the request body. Hyper takes the next one
/// only when the backend has room for it, so a stalled client and a stalled backend both
/// stop the reports.
struct ProgressBody {
    inner: Body,
    progress: Arc<Notify>,
}

impl HttpBody for ProgressBody {
    type Data = Bytes;
    type Error = axum::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, axum::Error>>> {
        let polled = Pin::new(&mut self.inner).poll_frame(cx);
        if polled.is_ready() {
            self.progress.notify_one();
        }
        polled
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

/// Fixed-origin streaming client for the single configured private OCI registry backend.
#[derive(Clone)]
pub struct UpstreamClient {
    origin: Origin,
    client: Client<HttpsConnector<HttpConnector>, Body>,
    header_timeout: Duration,
}

impl UpstreamClient {
    /// Builds a ring-only HTTP/HTTPS client bound strictly to `origin`.
    ///
    /// When `extra_ca_pems` are supplied, those certificates are added to the
    /// trust store for scoped private CA verification.
    pub fn new(
        origin: Origin,
        extra_ca_pems: &[&Path],
        header_timeout: Duration,
    ) -> Result<Self, UpstreamError> {
        let mut roots = RootCertStore::empty();
        for pem_path in extra_ca_pems {
            let iter =
                CertificateDer::pem_file_iter(pem_path).map_err(|e| UpstreamError::CaLoad {
                    path: pem_path.display().to_string(),
                    source: std::io::Error::other(e.to_string()),
                })?;
            let mut loaded = 0usize;
            for item in iter {
                let cert = item.map_err(|e| UpstreamError::CaLoad {
                    path: pem_path.display().to_string(),
                    source: std::io::Error::other(e.to_string()),
                })?;
                if roots.add(cert).is_ok() {
                    loaded += 1;
                }
            }
            if loaded == 0 {
                return Err(UpstreamError::EmptyCaBundle(pem_path.display().to_string()));
            }
        }

        let mut http = HttpConnector::new();
        http.enforce_http(false);
        http.set_nodelay(true);
        http.set_connect_timeout(Some(header_timeout.min(Duration::from_secs(10))));

        // Azuniverse mandates ring-only crypto (deny.toml forbids aws-lc-rs).
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let https = if roots.is_empty() {
            HttpsConnectorBuilder::new()
                .with_provider_and_native_roots(provider)
                .map_err(|e| UpstreamError::Transport(format!("native root store: {e}")))?
                .https_or_http()
                .enable_http1()
                .enable_http2()
                .wrap_connector(http)
        } else {
            let tls_config = rustls::ClientConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .map_err(|e| UpstreamError::Transport(format!("TLS protocol versions: {e}")))?
                .with_root_certificates(Arc::new(roots))
                .with_no_client_auth();
            HttpsConnectorBuilder::new()
                .with_tls_config(tls_config)
                .https_or_http()
                .enable_http1()
                .enable_http2()
                .wrap_connector(http)
        };

        let client = Client::builder(TokioExecutor::new())
            .pool_idle_timeout(Duration::from_secs(60))
            .pool_max_idle_per_host(32)
            .build(https);

        Ok(Self {
            origin,
            client,
            header_timeout,
        })
    }

    #[must_use]
    pub const fn origin(&self) -> &Origin {
        &self.origin
    }

    /// Sends a streaming HTTP request to `path_and_query` on the fixed backend origin.
    ///
    /// Returns as soon as response headers arrive; the returned [`Incoming`] body is
    /// streamed directly by the caller with backpressure and zero full-body buffering.
    /// The timeout counts silence only: it restarts whenever part of `body` moves on to
    /// the backend, so a slow upload can take as long as it needs.
    pub async fn send_streaming(
        &self,
        method: Method,
        path_and_query: &str,
        headers: HeaderMap,
        body: Body,
    ) -> Result<Response<Incoming>, UpstreamError> {
        let target: Uri = self.origin.join_path_and_query(path_and_query).parse()?;
        let mut builder = Request::builder().method(method).uri(target);
        if let Some(dst) = builder.headers_mut() {
            *dst = headers;
        }
        let progress = Arc::new(Notify::new());
        let req = builder.body(Body::new(ProgressBody {
            inner: body,
            progress: Arc::clone(&progress),
        }))?;
        let mut response = std::pin::pin!(self.client.request(req));
        loop {
            tokio::select! {
                biased;
                result = &mut response => {
                    return result.map_err(|err| UpstreamError::Transport(with_causes(&err)));
                }
                () = progress.notified() => {}
                () = tokio::time::sleep(self.header_timeout) => {
                    return Err(UpstreamError::Timeout(self.header_timeout));
                }
            }
        }
    }

    /// Reads a small response body, with this client's timeout for silence.
    pub(crate) async fn read_body(
        &self,
        response: Response<Incoming>,
        limit: usize,
    ) -> Result<Bytes, UpstreamError> {
        read_body(response.into_body(), limit, self.header_timeout).await
    }

    /// Probes backend reachability and OCI Distribution v2 readiness (`GET /v2/`).
    pub async fn check_backend(&self) -> Result<BackendProbe, UpstreamError> {
        let resp = self
            .send_streaming(Method::GET, "/v2/", HeaderMap::new(), Body::empty())
            .await?;
        let status = resp.status();
        let api_version = resp
            .headers()
            .get("docker-distribution-api-version")
            .and_then(|v| v.to_str().ok())
            .map(ToOwned::to_owned);
        // Drain small response body to allow connection reuse. A backend that stops in the
        // middle of it is not ready.
        if let Err(err @ UpstreamError::Timeout(_)) = self.read_body(resp, 64 * 1024).await {
            return Err(err);
        }
        Ok(BackendProbe {
            status,
            api_version,
        })
    }

    /// Issues a bounded GET or HEAD request for small OCI metadata payloads (catalog, tags, manifests).
    pub async fn get_bounded(
        &self,
        method: Method,
        path_and_query: &str,
        accept: Option<&str>,
    ) -> Result<(StatusCode, HeaderMap, Bytes), UpstreamError> {
        let mut headers = HeaderMap::new();
        if let Some(accept_val) = accept
            && let Ok(hv) = HeaderValue::from_str(accept_val)
        {
            headers.insert(http::header::ACCEPT, hv);
        }
        let resp = self
            .send_streaming(method, path_and_query, headers, Body::empty())
            .await?;
        let status = resp.status();
        let resp_headers = resp.headers().clone();
        let body = self.read_body(resp, MAX_METADATA_BYTES).await?;
        Ok((status, resp_headers, body))
    }
}

/// Result of probing the backend `/v2/` endpoint.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BackendProbe {
    pub status: StatusCode,
    pub api_version: Option<String>,
}

impl BackendProbe {
    #[must_use]
    pub fn is_ready(&self) -> bool {
        self.status.is_success() || self.status == StatusCode::UNAUTHORIZED
    }
}

/// Reads an [`Incoming`] HTTP body up to `limit` bytes, aborting immediately if exceeded or
/// if nothing arrives for [`DEFAULT_HEADER_TIMEOUT`].
pub async fn read_bounded_body(body: Incoming, limit: usize) -> Result<Bytes, UpstreamError> {
    read_body(body, limit, DEFAULT_HEADER_TIMEOUT).await
}

async fn read_body(
    mut body: Incoming,
    limit: usize,
    silence: Duration,
) -> Result<Bytes, UpstreamError> {
    let mut buf = Vec::new();
    while let Some(frame_res) = tokio::time::timeout(silence, body.frame())
        .await
        .map_err(|_| UpstreamError::Timeout(silence))?
    {
        let frame = frame_res.map_err(|e| UpstreamError::Body(with_causes(&e)))?;
        if let Some(data) = frame.data_ref() {
            if buf.len().saturating_add(data.len()) > limit {
                return Err(UpstreamError::MetadataTooLarge { limit });
            }
            buf.extend_from_slice(data);
        }
    }
    Ok(Bytes::from(buf))
}
