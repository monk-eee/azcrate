//! Local ACR grants. Only the HTTPS listener with a configured JWKS validator
//! issues tokens; neither credentials nor exchange requests reach Distribution.

use crate::access::{AccessPolicy, BearerValidator, registry_roles, unauthorized_response};
use crate::registry::ProxyState;
use axum::body::{Body, to_bytes};
use axum::extract::FromRequest;
use axum::http::{HeaderMap, HeaderValue, Method, Request, StatusCode, Uri, header};
use axum::response::{IntoResponse, Response};
use axum::{Form, Json};
use azcrate_oci::access::{AccessOperation, RegistryRole, classify_operation, is_authorized};
use azcrate_oci::oci::{OciErrorEnvelope, Origin, is_valid_repository_name, sha256_hex};
use azuniverse_clock::Clock;
use azuniverse_identity::bearer;
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use serde::Deserialize;
use serde_json::json;
use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use uuid::Uuid;

const ACR_USER: &str = "00000000-0000-0000-0000-000000000000";
const MAX_GRANTS: usize = 4096;

pub(crate) struct Exchange {
    validator: BearerValidator,
    service: String,
    grants: Mutex<HashMap<String, Grant>>,
}

#[derive(Clone)]
struct Grant {
    expires: SystemTime,
    kind: Kind,
}

#[derive(Clone)]
enum Kind {
    Refresh(Vec<RegistryRole>),
    Probe,
    Repository {
        name: String,
        pull: bool,
        push: bool,
    },
}

#[derive(Deserialize)]
struct Params {
    service: String,
    grant_type: Option<String>,
    access_token: Option<String>,
    refresh_token: Option<String>,
    tenant: Option<String>,
    scope: Option<String>,
}

#[derive(Clone, Copy)]
struct Failure(StatusCode, &'static str);

const INVALID: Failure = Failure(StatusCode::BAD_REQUEST, "invalid_request");
const REJECTED: Failure = Failure(StatusCode::UNAUTHORIZED, "invalid_grant");
const DENIED: Failure = Failure(StatusCode::FORBIDDEN, "invalid_scope");
const BUSY: Failure = Failure(StatusCode::SERVICE_UNAVAILABLE, "temporarily_unavailable");

impl Exchange {
    pub(crate) fn new(policy: &AccessPolicy, origin: &Origin) -> Option<Self> {
        let AccessPolicy::Enforced {
            bearer_validator: Some(validator),
            ..
        } = policy
        else {
            return None;
        };
        Some(Self {
            validator: validator.clone(),
            service: origin.authority(),
            grants: Mutex::default(),
        })
    }

    pub(crate) async fn handle(&self, request: Request<Body>, clock: &dyn Clock) -> Response {
        let mut response = match self.issue(request, clock).await {
            Ok(result) => Json(result).into_response(),
            Err(Failure(status, error)) => (status, Json(json!({"error":error}))).into_response(),
        };
        response
            .headers_mut()
            .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
        response
    }

    async fn issue(
        &self,
        req: Request<Body>,
        clock: &dyn Clock,
    ) -> Result<serde_json::Value, Failure> {
        let exchange = req.uri().path() == "/oauth2/exchange";
        let get = req.method() == Method::GET;
        if !(req.method() == Method::POST || get && !exchange) {
            return Err(Failure(StatusCode::METHOD_NOT_ALLOWED, "invalid_request"));
        }
        let basic = req.headers().get(header::AUTHORIZATION).cloned();
        let (parts, body) = req.into_parts();
        let bytes = to_bytes(body, 32 * 1024).await.map_err(|_| INVALID)?;
        let Form(form) =
            Form::<Params>::from_request(Request::from_parts(parts, Body::from(bytes)), &())
                .await
                .map_err(|_| INVALID)?;
        if form.service != self.service {
            return Err(INVALID);
        }
        if exchange {
            if form.grant_type.as_deref() != Some("access_token") || form.refresh_token.is_some() {
                return Err(INVALID);
            }
            let token = form.access_token.as_deref().ok_or(INVALID)?;
            let principal = self.validator.validate(token).await.map_err(|_| REJECTED)?;
            if form.tenant.is_some() && form.tenant != principal.tid {
                return Err(REJECTED);
            }
            let roles = registry_roles(&principal);
            if roles.is_empty() {
                return Err(DENIED);
            }
            // The validator verifies the JWT but does not expose exp on Principal.
            // Read only its expiry, after validation, to cap both derived grants.
            #[derive(Deserialize)]
            struct Expiry {
                exp: f64,
            }
            let payload = URL_SAFE_NO_PAD
                .decode(token.split('.').nth(1).ok_or(REJECTED)?)
                .map_err(|_| REJECTED)?;
            let expiry: Expiry = serde_json::from_slice(&payload).map_err(|_| REJECTED)?;
            let now = clock.now();
            let expires = UNIX_EPOCH
                .checked_add(Duration::try_from_secs_f64(expiry.exp).map_err(|_| REJECTED)?)
                .ok_or(REJECTED)?
                .min(now.checked_add(Duration::from_secs(3600)).ok_or(REJECTED)?);
            let refresh = self.insert(Kind::Refresh(roles), expires, now)?;
            return Ok(json!({"refresh_token":refresh}));
        }

        // ORAS uses HTTP Basic on the token GET when given the ACR zero-GUID login.
        let refresh = if get {
            if form.refresh_token.is_some() || form.grant_type.is_some() {
                return Err(INVALID);
            }
            let raw = basic
                .as_ref()
                .and_then(|h| h.to_str().ok())
                .ok_or(REJECTED)?;
            let encoded = raw.strip_prefix("Basic ").ok_or(REJECTED)?;
            let decoded = STANDARD.decode(encoded).map_err(|_| REJECTED)?;
            let (user, password) = std::str::from_utf8(&decoded)
                .map_err(|_| REJECTED)?
                .split_once(':')
                .ok_or(REJECTED)?;
            if user != ACR_USER {
                return Err(REJECTED);
            }
            password.to_owned()
        } else {
            if form.grant_type.as_deref() != Some("refresh_token") {
                return Err(INVALID);
            }
            form.refresh_token.ok_or(INVALID)?
        };
        let now = clock.now();
        let grant = self.lookup(&refresh, now).ok_or(REJECTED)?;
        let Kind::Refresh(roles) = grant.kind else {
            return Err(REJECTED);
        };
        let kind = Kind::from_scope(form.scope.as_deref().unwrap_or_default(), &roles)?;
        let expires = grant
            .expires
            .min(now.checked_add(Duration::from_secs(300)).ok_or(REJECTED)?);
        let token = self.insert(kind, expires, now)?;
        Ok(
            json!({"access_token":token,"token":token,"expires_in":expires.duration_since(now).map_err(|_| REJECTED)?.as_secs()}),
        )
    }

    fn insert(&self, kind: Kind, expires: SystemTime, now: SystemTime) -> Result<String, Failure> {
        if expires <= now {
            return Err(REJECTED);
        }
        let mut grants = self.grants.lock().map_err(|_| BUSY)?;
        if grants.len() >= MAX_GRANTS {
            grants.retain(|_, grant| grant.expires > now);
            if grants.len() >= MAX_GRANTS {
                return Err(BUSY);
            }
        }
        let token = format!("azc_{}", Uuid::new_v4().simple());
        grants.insert(sha256_hex(token.as_bytes()), Grant { expires, kind });
        Ok(token)
    }

    fn lookup(&self, token: &str, now: SystemTime) -> Option<Grant> {
        self.grants
            .lock()
            .ok()?
            .get(&sha256_hex(token.as_bytes()))
            .filter(|g| g.expires > now)
            .cloned()
    }

    pub(crate) async fn authorize(
        &self,
        state: &ProxyState,
        method: &Method,
        uri: &Uri,
        headers: &HeaderMap,
    ) -> Result<(), Box<Response>> {
        let local = headers
            .get(header::AUTHORIZATION)
            .and_then(|h| h.to_str().ok())
            .and_then(bearer)
            .filter(|t| t.starts_with("azc_"));
        let mut denied = if let Some(token) = local {
            if let Some(grant) = self.lookup(token, state.clock.now()) {
                if grant.kind.allows(method, uri) {
                    return Ok(());
                }
                if !matches!(grant.kind, Kind::Refresh(_)) {
                    return Err(Box::new(
                        (
                            StatusCode::FORBIDDEN,
                            Json(OciErrorEnvelope::single("DENIED", "insufficient scope")),
                        )
                            .into_response(),
                    ));
                }
            }
            Box::new(unauthorized_response(
                "azcrate",
                "invalid or expired access token",
            ))
        } else {
            match state.access.authorize(method, uri.path(), headers).await {
                Ok(()) => return Ok(()),
                Err(response) => response,
            }
        };
        if denied.status() == StatusCode::UNAUTHORIZED {
            let challenge = format!(
                "Bearer realm=\"{}/oauth2/token\",service=\"{}\"",
                state.external_origin, self.service
            );
            if let Ok(value) = HeaderValue::from_str(&challenge) {
                denied.headers_mut().insert(header::WWW_AUTHENTICATE, value);
            }
        }
        Err(denied)
    }
}

impl Kind {
    fn from_scope(scope: &str, roles: &[RegistryRole]) -> Result<Self, Failure> {
        if scope.is_empty() {
            return Ok(Self::Probe);
        }
        let (name, actions) = scope
            .strip_prefix("repository:")
            .and_then(|s| s.split_once(':'))
            .ok_or(DENIED)?;
        if !is_valid_repository_name(name) {
            return Err(DENIED);
        }
        let (mut pull, mut push) = (false, false);
        for action in actions.split(',') {
            match action {
                "pull" if is_authorized(roles, AccessOperation::Read) => pull = true,
                "push" if is_authorized(roles, AccessOperation::Write) => push = true,
                _ => return Err(DENIED),
            }
        }
        Ok(Self::Repository {
            name: name.to_owned(),
            pull,
            push,
        })
    }

    fn allows(&self, method: &Method, uri: &Uri) -> bool {
        let op = classify_operation(method, uri.path());
        if op == AccessOperation::VersionCheck {
            return !matches!(self, Self::Refresh(_));
        }
        let Self::Repository { name, pull, push } = self else {
            return false;
        };
        let Some(rest) = uri
            .path()
            .strip_prefix("/v2/")
            .and_then(|p| p.strip_prefix(name))
            .and_then(|p| p.strip_prefix('/'))
        else {
            return false;
        };
        let segment = |s: &str| !matches!(s, "" | "." | "..") && !s.contains(['/', '%', '\\']);
        let manifest = rest.strip_prefix("manifests/").is_some_and(segment);
        match op {
            AccessOperation::Read => {
                *pull
                    && (manifest
                        || rest == "tags/list"
                        || rest.strip_prefix("blobs/").is_some_and(segment)
                        || rest.strip_prefix("referrers/").is_some_and(segment))
            }
            AccessOperation::Write if *push => {
                // A cross-repository mount needs a second grant, which we do not issue.
                if rest == "blobs/uploads/" && *method == Method::POST {
                    return uri
                        .query()
                        .is_none_or(|q| q.starts_with("digest=") && !q.contains('&'));
                }
                (manifest && *method == Method::PUT)
                    || (matches!(*method, Method::PATCH | Method::PUT)
                        && rest.strip_prefix("blobs/uploads/").is_some_and(segment))
            }
            _ => false,
        }
    }
}
