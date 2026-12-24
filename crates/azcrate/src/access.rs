//! Opt-in local identity enforcement (`azuniverse-identity` + `azuniverse-clock`)
//! and deterministic fault/clock admin routes (`azuniverse-faults`).

use axum::extract::{Path as AxumPath, State};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use azcrate_oci::access::{AccessOperation, RegistryRole, classify_operation, is_authorized};
use azcrate_oci::oci::OciErrorEnvelope;
use azuniverse_clock::TestClock;
use azuniverse_faults::{Faults, RuleSpec};
use azuniverse_identity::{Principal, Rejected, RemoteJwksValidator, Validator, bearer};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use subtle::ConstantTimeEq as _;

/// Configured local basic credential for isolated reader/writer fixtures.
#[derive(Clone)]
pub struct BasicCredential {
    pub username: String,
    password: String,
    pub role: RegistryRole,
}

impl BasicCredential {
    #[must_use]
    pub fn new(
        username: impl Into<String>,
        password: impl Into<String>,
        role: RegistryRole,
    ) -> Self {
        Self {
            username: username.into(),
            password: password.into(),
            role,
        }
    }

    fn matches(&self, user: &str, pass: &str) -> bool {
        let user_ok: bool = self.username.as_bytes().ct_eq(user.as_bytes()).into();
        let pass_ok: bool = self.password.as_bytes().ct_eq(pass.as_bytes()).into();
        user_ok && pass_ok
    }
}

impl std::fmt::Debug for BasicCredential {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BasicCredential")
            .field("username", &self.username)
            .field("role", &self.role)
            .finish_non_exhaustive()
    }
}

/// Bearer JWT validator backing `--auth jwks` (static `--jwks-file` or live auto-refreshing `--jwks-url`).
#[derive(Clone)]
pub enum BearerValidator {
    /// Static JWKS loaded once from `--jwks-file`.
    Static(Arc<Validator>),
    /// Live JWKS fetched and auto-refreshed across key rotations from `--jwks-url`.
    Remote(Arc<RemoteJwksValidator>),
}

impl BearerValidator {
    pub(crate) async fn validate(&self, token: &str) -> Result<Principal, Rejected> {
        match self {
            Self::Static(v) => v.validate(token),
            Self::Remote(v) => v.validate(token).await,
        }
    }
}

pub(crate) fn registry_roles(principal: &Principal) -> Vec<RegistryRole> {
    principal
        .trusted_roles()
        .unwrap_or_default()
        .iter()
        .filter_map(|r| RegistryRole::from_role_claim(r))
        .collect()
}

/// Active data-plane access control policy.
#[derive(Clone, Default)]
pub enum AccessPolicy {
    /// Anonymous isolated local baseline (default).
    #[default]
    Anonymous,
    /// Opt-in local Basic and/or Bearer JWKS (Azguard) authorization with reader/writer RBAC.
    Enforced {
        basic_users: Vec<BasicCredential>,
        bearer_validator: Option<BearerValidator>,
        realm: String,
    },
}

impl AccessPolicy {
    /// The role of the configured Basic credential `user`:`pass`, if any.
    pub(crate) fn basic_role(&self, user: &str, pass: &str) -> Option<RegistryRole> {
        let Self::Enforced { basic_users, .. } = self else {
            return None;
        };
        basic_users
            .iter()
            .find(|cred| cred.matches(user, pass))
            .map(|cred| cred.role)
    }

    /// Evaluates whether the incoming request is allowed to execute `method` on `path`.
    ///
    /// Returns `Ok(())` when permitted, or a ready-to-send OCI `401`/`403` error response
    /// with `WWW-Authenticate` and zero leaked credential material.
    pub async fn authorize(
        &self,
        method: &Method,
        path: &str,
        headers: &HeaderMap,
    ) -> Result<(), Box<Response>> {
        let Self::Enforced {
            bearer_validator,
            realm,
            ..
        } = self
        else {
            return Ok(());
        };

        let op = classify_operation(method, path);
        let auth_header = headers
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok());

        let Some(raw_auth) = auth_header else {
            return Err(Box::new(unauthorized_response(
                realm,
                "authentication required",
            )));
        };

        // 1. Try Bearer JWT validation (Azguard / azuniverse-identity).
        if let Some(token) = bearer(raw_auth) {
            let Some(validator) = bearer_validator else {
                return Err(Box::new(unauthorized_response(
                    realm,
                    "bearer authentication is not enabled",
                )));
            };
            let principal = validator.validate(token).await.map_err(|_| {
                Box::new(unauthorized_response(
                    realm,
                    "invalid or expired bearer token",
                ))
            })?;
            return check_roles(&registry_roles(&principal), op);
        }

        // 2. Try HTTP Basic fixture credentials (constant-time comparison).
        if raw_auth
            .get(..6)
            .is_some_and(|scheme| scheme.eq_ignore_ascii_case("basic "))
        {
            let Some((user, pass)) = basic_credentials(raw_auth) else {
                return Err(Box::new(unauthorized_response(
                    realm,
                    "malformed basic authorization header",
                )));
            };
            if let Some(role) = self.basic_role(&user, &pass) {
                return check_roles(&[role], op);
            }
            return Err(Box::new(unauthorized_response(
                realm,
                "invalid credentials",
            )));
        }

        Err(Box::new(unauthorized_response(
            realm,
            "unsupported authorization scheme",
        )))
    }
}

/// The user and password of a `Basic` authorization header.
pub(crate) fn basic_credentials(authorization: &str) -> Option<(String, String)> {
    let (scheme, encoded) = authorization.split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("basic") {
        return None;
    }
    let decoded = STANDARD.decode(encoded.trim()).ok()?;
    let (user, pass) = std::str::from_utf8(&decoded).ok()?.split_once(':')?;
    Some((user.to_owned(), pass.to_owned()))
}

fn check_roles(roles: &[RegistryRole], op: AccessOperation) -> Result<(), Box<Response>> {
    if is_authorized(roles, op) {
        Ok(())
    } else {
        let body = OciErrorEnvelope::single("DENIED", "requested access to the resource is denied");
        let mut resp = (StatusCode::FORBIDDEN, Json(body)).into_response();
        resp.headers_mut().insert(
            header::HeaderName::from_static("docker-distribution-api-version"),
            HeaderValue::from_static("registry/2.0"),
        );
        Err(Box::new(resp))
    }
}

fn unauthorized_response(realm: &str, message: &str) -> Response {
    let body = OciErrorEnvelope::single("UNAUTHORIZED", message);
    let mut resp = (StatusCode::UNAUTHORIZED, Json(body)).into_response();
    if let Ok(challenge) = HeaderValue::from_str(&format!("Bearer realm=\"{realm}\"")) {
        resp.headers_mut()
            .insert(header::WWW_AUTHENTICATE, challenge);
    }
    resp.headers_mut().insert(
        header::HeaderName::from_static("docker-distribution-api-version"),
        HeaderValue::from_static("registry/2.0"),
    );
    resp
}

/// Builds admin extension routes for opt-in fault injection (`/faults`) and test clock (`/clock`).
pub fn admin_extension_routes(
    faults: Option<Arc<Faults>>,
    test_clock: Option<Arc<TestClock>>,
    request_log: Arc<crate::metrics::RegistryMetrics>,
) -> Router {
    let mut router = Router::new().route(
        "/requests",
        get({
            let metrics = Arc::clone(&request_log);
            move || {
                let metrics = Arc::clone(&metrics);
                async move {
                    match metrics
                        .request_log()
                        .read(&azuniverse_trace::Filter::default())
                    {
                        Ok(report) => (StatusCode::OK, Json(report)).into_response(),
                        Err(err) => (
                            StatusCode::INTERNAL_SERVER_ERROR,
                            Json(serde_json::json!({ "error": err.to_string() })),
                        )
                            .into_response(),
                    }
                }
            }
        }),
    );

    if let Some(faults) = faults {
        let fault_routes = Router::new()
            .route(
                "/faults",
                get(list_faults).post(add_fault).delete(clear_faults),
            )
            .route("/faults/{id}", delete(remove_fault))
            .with_state(faults);
        router = router.merge(fault_routes);
    }

    if let Some(clock) = test_clock {
        let clock_routes = Router::new()
            .route("/clock", get(get_clock))
            .route("/clock/advance", post(advance_clock))
            .route("/clock/freeze", post(freeze_clock))
            .route("/clock/resume", post(resume_clock))
            .with_state(clock);
        router = router.merge(clock_routes);
    }

    router
}

#[derive(Serialize)]
struct AddFaultResponse {
    id: u64,
}

async fn list_faults(State(faults): State<Arc<Faults>>) -> impl IntoResponse {
    match faults.snapshot() {
        Ok(saved) => (
            StatusCode::OK,
            Json(serde_json::json!({ "rules": saved.rules })),
        )
            .into_response(),
        Err(err) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": err.to_string() })),
        )
            .into_response(),
    }
}

async fn add_fault(
    State(faults): State<Arc<Faults>>,
    Json(rule): Json<RuleSpec>,
) -> impl IntoResponse {
    match faults.add(rule) {
        Ok(id) => (StatusCode::CREATED, Json(AddFaultResponse { id })).into_response(),
        Err(err) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": err.to_string() })),
        )
            .into_response(),
    }
}

async fn remove_fault(
    State(faults): State<Arc<Faults>>,
    AxumPath(id): AxumPath<u64>,
) -> impl IntoResponse {
    match faults.remove(id) {
        Ok(true) => StatusCode::NO_CONTENT.into_response(),
        Ok(false) => StatusCode::NOT_FOUND.into_response(),
        Err(err) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": err.to_string() })),
        )
            .into_response(),
    }
}

async fn clear_faults(State(faults): State<Arc<Faults>>) -> impl IntoResponse {
    match faults.clear() {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(err) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": err.to_string() })),
        )
            .into_response(),
    }
}

#[derive(Deserialize)]
struct AdvanceClockBody {
    seconds: i64,
}

async fn get_clock(State(clock): State<Arc<TestClock>>) -> impl IntoResponse {
    let now_ms = clock
        .now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_millis());
    Json(serde_json::json!({ "unix_ms": now_ms }))
}

async fn advance_clock(
    State(clock): State<Arc<TestClock>>,
    Json(body): Json<AdvanceClockBody>,
) -> impl IntoResponse {
    if body.seconds < 0 {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": "seconds must be non-negative" })),
        )
            .into_response();
    }
    clock.advance(std::time::Duration::from_secs(body.seconds.unsigned_abs()));
    let now_ms = clock
        .now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_millis());
    (
        StatusCode::OK,
        Json(serde_json::json!({ "unix_ms": now_ms })),
    )
        .into_response()
}

async fn freeze_clock(State(clock): State<Arc<TestClock>>) -> impl IntoResponse {
    clock.freeze();
    StatusCode::NO_CONTENT
}

async fn resume_clock(State(clock): State<Arc<TestClock>>) -> impl IntoResponse {
    clock.resume();
    StatusCode::NO_CONTENT
}
