//! The ACR token service: `/oauth2/exchange` swaps an Entra access token for
//! an ACR refresh token, and `/oauth2/token` swaps a refresh token or
//! credential for a repository-scoped ACR access token. Both are signed JWTs
//! that Azcrate validates itself; Distribution never sees them.

mod scope;

use crate::access::{AccessPolicy, BearerValidator, basic_credentials, registry_roles};
use axum::Json;
use axum::body::{Body, to_bytes};
use axum::http::{HeaderMap, HeaderValue, Method, Request, StatusCode, Uri, header};
use axum::response::{IntoResponse, Response};
use azcrate_oci::access::RegistryRole;
use azcrate_oci::oci::{OciErrorEnvelope, Origin};
use azuniverse_clock::Clock;
use azuniverse_identity::{
    AllowedAlgorithms, ClientPolicy, IssuerConfig, LocalIssuer, MintRequest, SigningKey,
    ValidationMode, Validator, ValidatorConfig, bearer,
};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use percent_encoding::percent_decode;
use scope::{Access, Grantee, Need};
use serde::Deserialize;
use serde_json::{Map, Value, json};
use std::collections::HashMap;
use std::fmt::Write as _;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

/// The user name ACR pairs with a refresh token as a password.
const TOKEN_USER: &str = "00000000-0000-0000-0000-000000000000";
/// `az acr login` documents its refresh tokens as valid for three hours.
const REFRESH_TTL: Duration = Duration::from_secs(3 * 60 * 60);
/// ACR's published access-token example is valid for 75 minutes.
const ACCESS_TTL: Duration = Duration::from_secs(75 * 60);
/// The largest form or query a token request may carry.
const MAX_FORM_BYTES: usize = 32 * 1024;
/// The key file, in `--location`, that keeps tokens valid across restarts.
const KEY_FILE: &str = "acr-token-key.p8";
/// The message ACR sends with every `UNAUTHORIZED` error.
const UNAUTHORIZED_MESSAGE: &str =
    "authentication required, visit https://aka.ms/acr/authorization for more information.";

/// Loads the same signing key for both issuers, creating it on first use.
/// Without a location, the key is generated for this process. Blocking.
pub(crate) fn load_signing_keys(
    location: Option<&Path>,
) -> Result<(SigningKey, SigningKey), String> {
    let Some(location) = location else {
        let (refresh, der) = SigningKey::generate().map_err(|e| e.to_string())?;
        let access = SigningKey::from_pkcs8(&der).map_err(|e| e.to_string())?;
        return Ok((refresh, access));
    };
    std::fs::create_dir_all(location).map_err(|e| e.to_string())?;
    let path = location.join(KEY_FILE);
    let key = SigningKey::load_or_generate(&path).map_err(|e| e.to_string())?;
    let reread = SigningKey::load_or_generate(&path).map_err(|e| e.to_string())?;
    if reread.kid() != key.kid() {
        return Err(format!("{} changed while it was read", path.display()));
    }
    Ok((key, reread))
}

pub(crate) struct Exchange {
    entra: BearerValidator,
    refresh: LocalIssuer,
    access: LocalIssuer,
    validator: Validator,
    service: String,
    realm: String,
    anonymous_pull: bool,
}

/// What a token request was refused for.
struct Failure(StatusCode, &'static str, &'static str);

const fn unsupported(message: &'static str) -> Failure {
    Failure(StatusCode::BAD_REQUEST, "UNSUPPORTED", message)
}

const fn unauthorized(message: &'static str) -> Failure {
    Failure(StatusCode::UNAUTHORIZED, "UNAUTHORIZED", message)
}

/// The claims Azcrate adds to its own tokens.
#[derive(Deserialize)]
struct AcrClaims {
    grant_type: String,
    #[serde(default)]
    tenant: Option<String>,
    #[serde(default)]
    access: Vec<Access>,
}

/// The parameters of a token request.
#[derive(Default)]
struct Form {
    fields: HashMap<String, String>,
    scopes: Vec<String>,
}

impl Form {
    fn parse(raw: &[u8]) -> Result<Self, Failure> {
        if raw.len() > MAX_FORM_BYTES {
            return Err(unsupported("the form is too large"));
        }
        let malformed = unsupported("malformed form parameters");
        let mut form = Self::default();
        for pair in raw.split(|&b| b == b'&').filter(|p| !p.is_empty()) {
            let (name, value) = match pair.iter().position(|&b| b == b'=') {
                Some(at) => (&pair[..at], &pair[at + 1..]),
                None => (pair, &[][..]),
            };
            let (Some(name), Some(value)) = (decode_form_part(name), decode_form_part(value))
            else {
                return Err(malformed);
            };
            if name == "scope" {
                form.scopes.push(value);
            } else if form.fields.insert(name, value).is_some() {
                return Err(unsupported("a form parameter is repeated"));
            }
        }
        Ok(form)
    }

    fn get(&self, name: &str) -> Option<&str> {
        self.fields.get(name).map(String::as_str)
    }

    fn scopes(&self) -> impl Iterator<Item = &str> {
        self.scopes
            .iter()
            .flat_map(|value| value.split(' '))
            .filter(|s| !s.is_empty())
    }
}

fn decode_form_part(part: &[u8]) -> Option<String> {
    let escapes_ok = part.iter().enumerate().all(|(i, &b)| {
        b != b'%'
            || part
                .get(i + 1..i + 3)
                .is_some_and(|hex| hex.iter().all(u8::is_ascii_hexdigit))
    });
    if !escapes_ok {
        return None;
    }
    let plus: Vec<u8> = part
        .iter()
        .map(|&b| if b == b'+' { b' ' } else { b })
        .collect();
    percent_decode(&plus)
        .decode_utf8()
        .ok()
        .map(|s| s.into_owned())
}

impl Exchange {
    /// The token service for a configured Entra bearer validator.
    pub(crate) fn new(
        entra: BearerValidator,
        origin: &Origin,
        keys: (SigningKey, SigningKey),
        clock: Arc<dyn Clock>,
        anonymous_pull: bool,
    ) -> Result<Self, String> {
        let service = origin.authority();
        let issuer = |key, ttl| {
            let config = IssuerConfig {
                base_url: origin.to_string().trim_end_matches('/').to_owned(),
                tenant: "oauth2".to_owned(),
                token_ttl: ttl,
                clients: ClientPolicy::Registered(Vec::new()),
                managed_identity: None,
            };
            LocalIssuer::new(key, config, Arc::clone(&clock))
        };
        let refresh = issuer(keys.0, REFRESH_TTL);
        let access = issuer(keys.1, ACCESS_TTL);
        let validator = Validator::new(
            ValidatorConfig {
                mode: ValidationMode::Jwks,
                issuers: vec![refresh.issuer()],
                audiences: vec![service.clone()],
                tolerance: Duration::ZERO,
                allowed_algorithms: AllowedAlgorithms::es256_only(),
            },
            refresh.key_set(),
            Arc::clone(&clock),
        )
        .map_err(|e| e.to_string())?;
        Ok(Self {
            entra,
            refresh,
            access,
            validator,
            realm: format!("{}/oauth2/token", origin.to_string().trim_end_matches('/')),
            service,
            anonymous_pull,
        })
    }

    /// Serves `/oauth2/exchange` and `/oauth2/token`.
    pub(crate) async fn handle(&self, request: Request<Body>, policy: &AccessPolicy) -> Response {
        let result = if request.uri().path() == "/oauth2/exchange" {
            self.exchange(request).await
        } else {
            self.token(request, policy).await
        };
        let mut response = match result {
            Ok(body) => Json(body).into_response(),
            Err(Failure(status, code, message)) => {
                (status, Json(OciErrorEnvelope::single(code, message))).into_response()
            }
        };
        let headers = response.headers_mut();
        headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
        headers.insert(header::PRAGMA, HeaderValue::from_static("no-cache"));
        response
    }

    async fn exchange(&self, request: Request<Body>) -> Result<Value, Failure> {
        if request.method() != Method::POST {
            return Err(Failure(
                StatusCode::METHOD_NOT_ALLOWED,
                "UNSUPPORTED",
                "the exchange endpoint takes POST",
            ));
        }
        let form = read_form(request).await?;
        self.check_service(&form)?;
        if form.get("grant_type") != Some("access_token") {
            return Err(unsupported("grant_type must be access_token"));
        }
        let token = form
            .get("access_token")
            .ok_or(unsupported("access_token is required"))?;
        let principal = self
            .entra
            .validate(token)
            .await
            .map_err(|_| unauthorized("the access token is not valid for this registry"))?;
        let tenant = principal.tid.clone();
        if let Some(asked) = form.get("tenant")
            && tenant
                .as_deref()
                .is_none_or(|tid| !tid.eq_ignore_ascii_case(asked))
        {
            return Err(unauthorized("the access token is from another tenant"));
        }
        let roles = registry_roles(&principal);
        if roles.is_empty() {
            return Err(unauthorized("the identity holds no registry role"));
        }
        let subject = principal
            .oid
            .or(principal.appid)
            .ok_or(unauthorized("the access token names no identity"))?;
        let mut extra = Map::new();
        extra.insert("grant_type".into(), "refresh_token".into());
        if let Some(tenant) = tenant {
            extra.insert("tenant".into(), tenant.into());
        }
        let token = self.mint(&self.refresh, subject, role_claims(&roles), extra)?;
        Ok(json!({ "refresh_token": token.0 }))
    }

    async fn token(&self, request: Request<Body>, policy: &AccessPolicy) -> Result<Value, Failure> {
        let authorization = request
            .headers()
            .get(header::AUTHORIZATION)
            .map(|v| v.to_str().map(str::to_owned))
            .transpose()
            .map_err(|_| unauthorized("malformed authorization header"))?;
        let (form, subject, grantee, tenant) = match *request.method() {
            Method::GET => {
                let form = Form::parse(request.uri().query().unwrap_or_default().as_bytes())?;
                let (subject, grantee, tenant) = match authorization {
                    None if self.anonymous_pull => {
                        ("anonymous".to_owned(), Grantee::Anonymous, None)
                    }
                    None => return Err(unauthorized(UNAUTHORIZED_MESSAGE)),
                    Some(raw) => {
                        let (user, pass) = basic_credentials(&raw)
                            .ok_or(unauthorized("the token endpoint takes Basic credentials"))?;
                        self.credential(policy, user, &pass)?
                    }
                };
                (form, subject, grantee, tenant)
            }
            Method::POST => {
                if authorization.is_some() {
                    return Err(unauthorized("send credentials in the form, not a header"));
                }
                let form = read_form(request).await?;
                let (subject, grantee, tenant) = match form.get("grant_type") {
                    Some("refresh_token") => {
                        let token = form
                            .get("refresh_token")
                            .ok_or(unsupported("refresh_token is required"))?;
                        self.refresh_grantee(token)?
                    }
                    Some("password") => {
                        let user = form
                            .get("username")
                            .ok_or(unsupported("username is required"))?;
                        let pass = form
                            .get("password")
                            .ok_or(unsupported("password is required"))?;
                        self.credential(policy, user.to_owned(), pass)?
                    }
                    _ => return Err(unsupported("grant_type must be refresh_token or password")),
                };
                (form, subject, grantee, tenant)
            }
            _ => {
                return Err(Failure(
                    StatusCode::METHOD_NOT_ALLOWED,
                    "UNSUPPORTED",
                    "the token endpoint takes GET or POST",
                ));
            }
        };
        self.check_service(&form)?;
        let access = scope::grant(form.scopes(), &grantee)
            .map_err(|_| unsupported("a scope is malformed or there are too many"))?;
        let mut extra = Map::new();
        extra.insert("grant_type".into(), "access_token".into());
        extra.insert("access".into(), json!(access));
        if let Some(tenant) = tenant {
            extra.insert("tenant".into(), tenant.into());
        }
        let (token, expires_in) = self.mint(&self.access, subject, Vec::new(), extra)?;
        Ok(json!({ "access_token": token, "token": token, "expires_in": expires_in }))
    }

    /// Resolves a `Basic` or `password` credential: the ACR token user with a
    /// refresh token, or a configured `--basic-*` user.
    fn credential(
        &self,
        policy: &AccessPolicy,
        user: String,
        pass: &str,
    ) -> Result<(String, Grantee, Option<String>), Failure> {
        if user == TOKEN_USER {
            return self.refresh_grantee(pass);
        }
        let role = policy
            .basic_role(&user, pass)
            .ok_or(unauthorized("invalid credentials"))?;
        Ok((user, Grantee::Roles(vec![role]), None))
    }

    fn refresh_grantee(&self, token: &str) -> Result<(String, Grantee, Option<String>), Failure> {
        let invalid = || unauthorized("the refresh token is not valid");
        let (principal, claims) = self.verify(token).ok_or_else(invalid)?;
        if claims.grant_type != "refresh_token" {
            return Err(invalid());
        }
        let roles = registry_roles(&principal);
        let subject = principal.oid.ok_or_else(invalid)?;
        Ok((subject, Grantee::Roles(roles), claims.tenant))
    }

    fn check_service(&self, form: &Form) -> Result<(), Failure> {
        match form.get("service") {
            Some(service) if service.eq_ignore_ascii_case(&self.service) => Ok(()),
            _ => Err(unsupported("service must name this registry")),
        }
    }

    fn mint(
        &self,
        issuer: &LocalIssuer,
        subject: String,
        roles: Vec<String>,
        mut extra: Map<String, Value>,
    ) -> Result<(String, u64), Failure> {
        extra.insert("version".into(), "1.0".into());
        let minted = issuer
            .mint(&MintRequest {
                audience: self.service.clone(),
                object_id: subject,
                app_id: None,
                roles,
                extra,
            })
            .map_err(|_| {
                Failure(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "UNKNOWN",
                    "the token could not be signed",
                )
            })?;
        Ok((minted.access_token, minted.expires_in))
    }

    /// Validates one of Azcrate's own tokens: signature, issuer, audience,
    /// and lifetime before reading its ACR-specific claims.
    fn verify(&self, token: &str) -> Option<(azuniverse_identity::Principal, AcrClaims)> {
        let principal = self.validator.validate(token).ok()?;
        let payload = URL_SAFE_NO_PAD.decode(token.split('.').nth(1)?).ok()?;
        let claims: AcrClaims = serde_json::from_slice(&payload).ok()?;
        Some((principal, claims))
    }

    /// Authorizes a `/v2` or `/acr/v1` request. An Azcrate access token must
    /// carry the access the request needs; anything else falls back to
    /// `--auth`, and every `401` carries the challenge ACR clients follow.
    pub(crate) async fn authorize(
        &self,
        policy: &AccessPolicy,
        method: &Method,
        uri: &Uri,
        headers: &HeaderMap,
    ) -> Result<(), Box<Response>> {
        let need = scope::required(method, uri.path(), uri.query());
        let token = headers
            .get(header::AUTHORIZATION)
            .and_then(|h| h.to_str().ok())
            .and_then(bearer);
        if let Some((_, claims)) = token.and_then(|token| self.verify(token)) {
            if claims.grant_type != "access_token" {
                return Err(Box::new(self.challenge(&need, false)));
            }
            return match need {
                _ if need.met_by(&claims.access) => Ok(()),
                Need::Unknown => Err(Box::new(denied())),
                _ => Err(Box::new(self.challenge(&need, true))),
            };
        }
        match policy.authorize(method, uri.path(), headers).await {
            Err(denied) if denied.status() == StatusCode::UNAUTHORIZED => {
                Err(Box::new(self.challenge(&need, false)))
            }
            result => result,
        }
    }

    /// ACR's `401`: a challenge naming the token endpoint, the service and
    /// the scope the request needs, and the denied access in the body.
    fn challenge(&self, need: &Need, insufficient: bool) -> Response {
        // `az acr login` splits parameters on bare commas, so none may follow a space.
        let mut challenge = format!(
            "Bearer realm=\"{}\",service=\"{}\"",
            self.realm, self.service
        );
        if let Some(scope) = need.scope() {
            let _ = write!(challenge, ",scope=\"{scope}\"");
        }
        if insufficient {
            challenge.push_str(",error=\"insufficient_scope\"");
        }
        let body = match need.detail() {
            Some(detail) => {
                OciErrorEnvelope::with_detail("UNAUTHORIZED", UNAUTHORIZED_MESSAGE, detail)
            }
            None => OciErrorEnvelope::single("UNAUTHORIZED", UNAUTHORIZED_MESSAGE),
        };
        let mut response = (StatusCode::UNAUTHORIZED, Json(body)).into_response();
        let headers = response.headers_mut();
        if let Ok(value) = HeaderValue::from_str(&challenge) {
            headers.insert(header::WWW_AUTHENTICATE, value);
        }
        headers.insert(
            header::HeaderName::from_static("docker-distribution-api-version"),
            HeaderValue::from_static("registry/2.0"),
        );
        response
    }
}

fn denied() -> Response {
    let body = OciErrorEnvelope::single("DENIED", "requested access to the resource is denied");
    let mut response = (StatusCode::FORBIDDEN, Json(body)).into_response();
    response.headers_mut().insert(
        header::HeaderName::from_static("docker-distribution-api-version"),
        HeaderValue::from_static("registry/2.0"),
    );
    response
}

/// The canonical ACR role names for `roles`, which map back to the same roles.
fn role_claims(roles: &[RegistryRole]) -> Vec<String> {
    let mut claims: Vec<String> = roles
        .iter()
        .map(|role| {
            match role {
                RegistryRole::Reader => "AcrPull",
                RegistryRole::Writer => "AcrPush",
                RegistryRole::Admin => "AcrDelete",
            }
            .to_owned()
        })
        .collect();
    claims.sort();
    claims.dedup();
    claims
}

async fn read_form(request: Request<Body>) -> Result<Form, Failure> {
    let form_type = request
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split(';').next())
        .is_some_and(|v| {
            v.trim()
                .eq_ignore_ascii_case("application/x-www-form-urlencoded")
        });
    if !form_type {
        return Err(Failure(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "UNSUPPORTED",
            "the body must be application/x-www-form-urlencoded",
        ));
    }
    let bytes = to_bytes(request.into_body(), MAX_FORM_BYTES)
        .await
        .map_err(|_| unsupported("the form is too large"))?;
    Form::parse(&bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn forms_decode_strictly_and_keep_every_scope() -> Result<(), String> {
        let form = Form::parse(b"service=a.io&scope=repository%3Ax%3Apull+registry:catalog:*&scope=repository:y:push&empty")
            .map_err(|f| f.2.to_owned())?;
        assert_eq!(form.get("service"), Some("a.io"));
        assert_eq!(form.get("empty"), Some(""));
        assert_eq!(
            form.scopes().collect::<Vec<_>>(),
            [
                "repository:x:pull",
                "registry:catalog:*",
                "repository:y:push"
            ]
        );
        for bad in [&b"a=%zz"[..], b"a=%4", b"a=%ff", b"a=1&a=2"] {
            assert!(Form::parse(bad).is_err(), "{bad:?}");
        }
        Ok(())
    }

    #[test]
    fn role_claims_round_trip() {
        let roles = [
            RegistryRole::Writer,
            RegistryRole::Reader,
            RegistryRole::Writer,
        ];
        let claims = role_claims(&roles);
        assert_eq!(claims, ["AcrPull", "AcrPush"]);
        let back: Vec<_> = claims
            .iter()
            .filter_map(|c| RegistryRole::from_role_claim(c))
            .collect();
        assert_eq!(back, [RegistryRole::Reader, RegistryRole::Writer]);
    }
}
