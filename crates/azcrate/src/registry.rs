//! Streaming OCI Distribution v2 facade (`forward`) with zero full-layer buffering.
//!
//! Request and response bodies stream frame-by-frame between Axum and Hyper with
//! backpressure and cancellation propagation. Hop-by-hop headers and client
//! credentials are stripped, and only backend-owned `Location` and `Link` URLs
//! are rewritten to the configured external origin.

use crate::access::AccessPolicy;
use crate::acr_handler::handle_acr_request;
use crate::manifest_listings::ManifestListings;
use crate::metrics::RegistryMetrics;
use crate::request_guard::RequestGuard;
use crate::upstream::{UpstreamClient, UpstreamError};
use axum::Json;
use axum::body::Body;
use axum::extract::State;
use axum::http::{HeaderMap, HeaderName, HeaderValue, Request, Response, StatusCode, header};
use axum::response::IntoResponse as _;
use azcrate_oci::access::is_destructive;
use azcrate_oci::oci::{
    OciErrorEnvelope, Origin, is_hop_by_hop, map_link, map_location, parse_connection_tokens,
    should_strip_upstream_request_header,
};
use azuniverse_clock::Clock;
use azuniverse_faults::{Faults, Outcome};
use azuniverse_runtime::discard_body;
use azuniverse_trace::RequestId;
use bytes::Bytes;
use http_body::{Body as HttpBody, Frame, SizeHint};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};
use tokio::sync::Semaphore;
use tracing::warn;

/// No limit by default: bodies are streamed, so a waiting request costs little, and a
/// client that gets 503 for one layer fails the whole pull or push.
pub const DEFAULT_MAX_CONCURRENT_REQUESTS: usize = Semaphore::MAX_PERMITS;

/// Environment variable with the same effect as `--allow-upstream-deletes`.
pub const ALLOW_UPSTREAM_DELETES_ENV: &str = "AZCRATE_ALLOW_UPSTREAM_DELETES";

/// Shared state for the Azcrate data-plane router.
pub struct ProxyState {
    pub upstream: UpstreamClient,
    pub external_origin: Origin,
    pub guard: RequestGuard,
    /// Whether requests that remove stored content may reach the upstream registry.
    pub allow_upstream_deletes: bool,
    pub access: AccessPolicy,
    pub(crate) oauth: Option<crate::oauth::Exchange>,
    pub faults: Option<Arc<Faults>>,
    pub clock: Arc<dyn Clock>,
    pub metrics: Arc<RegistryMetrics>,
    pub manifest_listings: ManifestListings,
    pub concurrency: Arc<Semaphore>,
}

/// Primary data-plane entrypoint serving `/v2/...` (streaming OCI) and `/acr/v1/...` (ACR).
pub async fn dispatch(State(state): State<Arc<ProxyState>>, req: Request<Body>) -> Response<Body> {
    let started = Instant::now();
    let method = req.method().clone();
    let path = req.uri().path().to_owned();
    let request_id = RequestId::new_v4().to_string();

    // Refuse other websites before auth, faults or the upstream see the request.
    if let Err(refusal) = state.guard.check(req.uri(), req.headers()) {
        // Otherwise a client that is still sending may lose the connection before it reads why.
        discard_body(req.into_body()).await;
        let resp = error_response(
            StatusCode::FORBIDDEN,
            "DENIED",
            &refusal.to_string(),
            None,
            &request_id,
        );
        record_done(
            &state,
            method.as_str(),
            &path,
            resp.status(),
            started,
            &request_id,
        );
        return resp;
    }

    let Ok(_permit) = state.concurrency.clone().try_acquire_owned() else {
        let resp = error_response(
            StatusCode::SERVICE_UNAVAILABLE,
            "UNAVAILABLE",
            "more requests at once than --max-concurrent allows",
            Some(1),
            &request_id,
        );
        record_done(
            &state,
            method.as_str(),
            &path,
            resp.status(),
            started,
            &request_id,
        );
        return resp;
    };

    state.metrics.inc_in_flight();

    // 1. Access control (anonymous by default; opt-in Basic / Azguard JWKS).
    let authorization = if let Some(exchange) = &state.oauth {
        if matches!(path.as_str(), "/oauth2/exchange" | "/oauth2/token") {
            let mut resp = exchange.handle(req, state.clock.as_ref()).await;
            attach_request_id(resp.headers_mut(), &request_id);
            state.metrics.dec_in_flight();
            record_done(
                &state,
                method.as_str(),
                &path,
                resp.status(),
                started,
                &request_id,
            );
            return resp;
        }
        exchange
            .authorize(&state, &method, req.uri(), req.headers())
            .await
    } else {
        state.access.authorize(&method, &path, req.headers()).await
    };
    if let Err(denied) = authorization {
        let mut resp = *denied;
        attach_request_id(resp.headers_mut(), &request_id);
        state.metrics.dec_in_flight();
        record_done(
            &state,
            method.as_str(),
            &path,
            resp.status(),
            started,
            &request_id,
        );
        return resp;
    }

    // 2. Deterministic fault injection (opt-in via --fault-injection).
    let mut interrupt_download = false;
    if let Some(faults) = &state.faults
        && let Ok(Some(matched)) = faults.take_match("registry", method.as_str(), &path)
    {
        if matched.action.delay_ms > 0 {
            tokio::time::sleep(Duration::from_millis(matched.action.delay_ms)).await;
        }
        match matched.action.outcome {
            Outcome::Continue => {}
            Outcome::Respond(spec) => {
                let status =
                    StatusCode::from_u16(spec.status).unwrap_or(StatusCode::SERVICE_UNAVAILABLE);
                let resp = error_response(
                    status,
                    &spec.error_code,
                    &spec.message,
                    spec.retry_after_secs,
                    &request_id,
                );
                state.metrics.dec_in_flight();
                record_done(
                    &state,
                    method.as_str(),
                    &path,
                    resp.status(),
                    started,
                    &request_id,
                );
                return resp;
            }
            Outcome::ResetConnection => {
                interrupt_download = true;
            }
        }
    }

    // 3. Route ACR data-plane endpoints vs streaming OCI v2 proxy.
    let mut resp = if path.starts_with("/acr/v1/") {
        handle_acr_request(&state, req).await
    } else if !state.allow_upstream_deletes && is_destructive(&method, &path) {
        error_response(
            StatusCode::METHOD_NOT_ALLOWED,
            "UNSUPPORTED",
            // The setting comes first: some clients show only the start of an error.
            &format!(
                "Nothing was deleted. If this registry is yours to change, start azcrate with \
                 --allow-upstream-deletes. Azcrate can't tell a throwaway registry from a real \
                 one, and deletes can't be undone. {ALLOW_UPSTREAM_DELETES_ENV}=true does the same."
            ),
            None,
            &request_id,
        )
    } else if path == "/v2" || path == "/v2/" || path.starts_with("/v2/") {
        let _change = (!method.is_safe() && path.contains("/manifests/"))
            .then(|| state.manifest_listings.change());
        forward(&state, req, interrupt_download).await
    } else {
        error_response(
            StatusCode::NOT_FOUND,
            "UNSUPPORTED",
            "route is not supported by Azcrate",
            None,
            &request_id,
        )
    };

    attach_request_id(resp.headers_mut(), &request_id);
    state.metrics.dec_in_flight();
    record_done(
        &state,
        method.as_str(),
        &path,
        resp.status(),
        started,
        &request_id,
    );
    resp
}

/// Streams an OCI Distribution v2 request directly to the fixed private backend and
/// streams the response back without buffering layers in memory.
async fn forward(
    state: &Arc<ProxyState>,
    req: Request<Body>,
    interrupt_response: bool,
) -> Response<Body> {
    let method = req.method().clone();
    let path_and_query = req
        .uri()
        .path_and_query()
        .map_or("/", |pq| pq.as_str())
        .to_owned();

    // Strip hop-by-hop and client credential headers before forwarding upstream.
    let req_conn_tokens = parse_connection_tokens(req.headers());
    let mut upstream_headers = HeaderMap::new();
    for (name, value) in req.headers() {
        if !should_strip_upstream_request_header(name, &req_conn_tokens) {
            upstream_headers.append(name.clone(), value.clone());
        }
    }

    let counted_req_body = Body::new(CountingBody::new(
        req.into_body(),
        Arc::clone(&state.metrics),
        Direction::Inbound,
    ));

    let upstream_resp = match state
        .upstream
        .send_streaming(method, &path_and_query, upstream_headers, counted_req_body)
        .await
    {
        Ok(resp) => resp,
        Err(err) => return map_upstream_error(&err),
    };

    let status = upstream_resp.status();
    let resp_conn_tokens = parse_connection_tokens(upstream_resp.headers());
    let mut out_headers = HeaderMap::new();

    for (name, value) in upstream_resp.headers() {
        if is_hop_by_hop(name, &resp_conn_tokens) {
            continue;
        }
        if name == header::LOCATION {
            let Ok(raw) = value.to_str() else {
                return bad_gateway("backend returned non-UTF-8 Location header");
            };
            match map_location(raw, state.upstream.origin(), &state.external_origin) {
                Ok(rewritten) => {
                    if let Ok(hv) = HeaderValue::from_str(&rewritten) {
                        out_headers.append(header::LOCATION, hv);
                    }
                }
                Err(_) => {
                    return bad_gateway("backend returned untrusted redirect Location");
                }
            }
            continue;
        }
        if name == header::LINK {
            let Ok(raw) = value.to_str() else {
                return bad_gateway("backend returned non-UTF-8 Link header");
            };
            match map_link(raw, state.upstream.origin(), &state.external_origin) {
                Ok(rewritten) => {
                    if let Ok(hv) = HeaderValue::from_str(&rewritten) {
                        out_headers.append(header::LINK, hv);
                    }
                }
                Err(_) => {
                    return bad_gateway("backend returned untrusted Link header");
                }
            }
            continue;
        }
        out_headers.append(name.clone(), value.clone());
    }

    let body = if interrupt_response {
        Body::new(InterruptBody::new(upstream_resp.into_body()))
    } else {
        Body::new(CountingBody::new(
            upstream_resp.into_body(),
            Arc::clone(&state.metrics),
            Direction::Outbound,
        ))
    };

    let mut builder = Response::builder().status(status);
    if let Some(headers) = builder.headers_mut() {
        *headers = out_headers;
    }
    builder
        .body(body)
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}

/// Logs the reason and answers without it: it can name addresses the client need not see.
pub(crate) fn map_upstream_error(err: &UpstreamError) -> Response<Body> {
    warn!(error = %err, "request to the upstream registry failed");
    let (status, code, msg) = match err {
        UpstreamError::Timeout(_) => (
            StatusCode::GATEWAY_TIMEOUT,
            "UNAVAILABLE",
            "the upstream registry made no progress within the time set by --upstream-timeout-secs",
        ),
        _ => (
            StatusCode::BAD_GATEWAY,
            "UNAVAILABLE",
            "the upstream registry is unavailable; Azcrate's log has the reason",
        ),
    };
    let envelope = OciErrorEnvelope::single(code, msg);
    let mut resp = (status, Json(envelope)).into_response();
    resp.headers_mut().insert(
        HeaderName::from_static("docker-distribution-api-version"),
        HeaderValue::from_static("registry/2.0"),
    );
    resp
}

fn bad_gateway(message: &str) -> Response<Body> {
    let envelope = OciErrorEnvelope::single("UNAVAILABLE", message);
    (StatusCode::BAD_GATEWAY, Json(envelope)).into_response()
}

pub(crate) fn error_response(
    status: StatusCode,
    code: &str,
    message: &str,
    retry_after_secs: Option<u64>,
    request_id: &str,
) -> Response<Body> {
    let envelope = OciErrorEnvelope::single(code, message);
    let mut resp = (status, Json(envelope)).into_response();
    resp.headers_mut().insert(
        HeaderName::from_static("docker-distribution-api-version"),
        HeaderValue::from_static("registry/2.0"),
    );
    if let Some(secs) = retry_after_secs
        && let Ok(hv) = HeaderValue::from_str(&secs.to_string())
    {
        resp.headers_mut().insert(header::RETRY_AFTER, hv);
    }
    attach_request_id(resp.headers_mut(), request_id);
    resp
}

fn attach_request_id(headers: &mut HeaderMap, request_id: &str) {
    if let Ok(hv) = HeaderValue::from_str(request_id) {
        headers.insert(HeaderName::from_static("x-ms-request-id"), hv);
    }
}

fn record_done(
    state: &ProxyState,
    method: &str,
    path: &str,
    status: StatusCode,
    started: Instant,
    request_id: &str,
) {
    state.metrics.record_request(
        method,
        path,
        status.as_u16(),
        started.elapsed(),
        request_id,
        state.clock.now(),
    );
}

#[derive(Clone, Copy)]
enum Direction {
    Inbound,
    Outbound,
}

/// Zero-copy streaming body adapter that tallies bytes without buffering frames.
struct CountingBody<B> {
    inner: B,
    metrics: Arc<RegistryMetrics>,
    direction: Direction,
}

impl<B> CountingBody<B> {
    const fn new(inner: B, metrics: Arc<RegistryMetrics>, direction: Direction) -> Self {
        Self {
            inner,
            metrics,
            direction,
        }
    }
}

impl<B> HttpBody for CountingBody<B>
where
    B: HttpBody<Data = Bytes> + Unpin,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    type Data = Bytes;
    type Error = axum::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        match Pin::new(&mut self.inner).poll_frame(cx) {
            Poll::Ready(Some(Ok(frame))) => {
                if let Some(data) = frame.data_ref() {
                    let n = u64::try_from(data.len()).unwrap_or(u64::MAX);
                    match self.direction {
                        Direction::Inbound => self.metrics.add_bytes_in(n),
                        Direction::Outbound => self.metrics.add_bytes_out(n),
                    }
                }
                Poll::Ready(Some(Ok(frame)))
            }
            Poll::Ready(Some(Err(err))) => Poll::Ready(Some(Err(axum::Error::new(err)))),
            Poll::Ready(None) => Poll::Ready(None),
            Poll::Pending => Poll::Pending,
        }
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

/// Deterministic mid-stream fault adapter: emits at most one partial chunk, then aborts
/// with an I/O connection-reset error to prove client resilience and clean recovery.
struct InterruptBody<B> {
    inner: B,
    sent_prefix: bool,
}

impl<B> InterruptBody<B> {
    const fn new(inner: B) -> Self {
        Self {
            inner,
            sent_prefix: false,
        }
    }
}

impl<B> HttpBody for InterruptBody<B>
where
    B: HttpBody<Data = Bytes> + Unpin,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    type Data = Bytes;
    type Error = axum::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        if self.sent_prefix {
            return Poll::Ready(Some(Err(axum::Error::new(std::io::Error::new(
                std::io::ErrorKind::ConnectionReset,
                "fault-injected mid-stream download interruption",
            )))));
        }
        match Pin::new(&mut self.inner).poll_frame(cx) {
            Poll::Ready(Some(Ok(frame))) => {
                self.sent_prefix = true;
                if let Some(data) = frame.data_ref() {
                    let cut = (data.len() / 2).max(1).min(data.len());
                    return Poll::Ready(Some(Ok(Frame::data(data.slice(..cut)))));
                }
                Poll::Ready(Some(Err(axum::Error::new(std::io::Error::new(
                    std::io::ErrorKind::ConnectionReset,
                    "fault-injected mid-stream download interruption",
                )))))
            }
            Poll::Ready(Some(Err(err))) => Poll::Ready(Some(Err(axum::Error::new(err)))),
            Poll::Ready(None) => Poll::Ready(Some(Err(axum::Error::new(std::io::Error::new(
                std::io::ErrorKind::ConnectionReset,
                "fault-injected mid-stream download interruption",
            ))))),
            Poll::Pending => Poll::Pending,
        }
    }
}
