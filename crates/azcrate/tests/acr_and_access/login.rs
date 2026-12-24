//! The ACR login protocol: the `/v2/` challenge `az acr login` parses, the
//! Entra token to ACR refresh token exchange, scoped ACR access tokens, and
//! how the registry enforces them.

use super::common;

use azcrate::access::{AccessPolicy, BasicCredential, BearerValidator};
use azcrate::oci_client::OciClient;
use azcrate::upstream::{DEFAULT_HEADER_TIMEOUT, UpstreamClient, read_bounded_body};
use azcrate::{RunningServer, ServerOptions, start_server};
use azcrate_oci::access::RegistryRole;
use azcrate_oci::oci::{Origin, sha256_digest};
use azcrate_oci::seed::{EMPTY_CONFIG_BYTES, build_oci_artifact_manifest};
use azuniverse_clock::TestClock;
use azuniverse_identity::{
    ClientPolicy, IssuerConfig, LocalIssuer, MintRequest, SigningKey, ValidationMode, Validator,
    ValidatorConfig,
};
use azuniverse_runtime::Shutdown;
use azuniverse_runtime::boot::{BootOptions, block_on_with};
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use bytes::Bytes;
use http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use ohno::AppError;
use serde_json::{Value, json};
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

// Token time is fixed; the server's TLS certificate still uses wall time.
fn token_epoch() -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(1_800_000_000)
}

const AUDIENCE: &str = "https://containerregistry.azure.net";
const TOKEN_USER: &str = "00000000-0000-0000-0000-000000000000";
const ACR_MESSAGE: &str =
    "authentication required, visit https://aka.ms/acr/authorization for more information.";

/// A local Entra stand-in, as Azguard would be.
struct Entra {
    issuer: LocalIssuer,
    validator: Arc<Validator>,
}

impl Entra {
    fn new(der: &[u8], base_url: &str, ttl: u64, clock: &Arc<TestClock>) -> Result<Self, AppError> {
        let issuer = LocalIssuer::new(
            SigningKey::from_pkcs8(der)?,
            IssuerConfig {
                base_url: base_url.to_owned(),
                tenant: "tenant".to_owned(),
                token_ttl: Duration::from_secs(ttl),
                clients: ClientPolicy::AnyClient,
                managed_identity: None,
            },
            clock.clone(),
        );
        let validator = Arc::new(Validator::new(
            ValidatorConfig {
                mode: ValidationMode::Jwks,
                issuers: vec![issuer.issuer()],
                audiences: vec![AUDIENCE.to_owned()],
                tolerance: Duration::ZERO,
                ..ValidatorConfig::default()
            },
            issuer.key_set(),
            clock.clone(),
        )?);
        Ok(Self { issuer, validator })
    }

    fn token(&self, audience: &str, oid: &str, roles: &[&str]) -> Result<String, AppError> {
        Ok(self
            .issuer
            .mint(&MintRequest {
                audience: audience.to_owned(),
                object_id: oid.to_owned(),
                roles: roles.iter().map(|&r| r.to_owned()).collect(),
                ..MintRequest::default()
            })?
            .access_token)
    }
}

/// One HTTP exchange with the registry.
struct Reply {
    status: StatusCode,
    headers: HeaderMap,
    body: Value,
}

impl Reply {
    fn challenge(&self) -> &str {
        self.headers
            .get(header::WWW_AUTHENTICATE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default()
    }

    fn string(&self, field: &str) -> Result<String, AppError> {
        self.body[field]
            .as_str()
            .map(str::to_owned)
            .ok_or_else(|| AppError::new(format!("{field} missing from {}", self.body)))
    }
}

struct Registry {
    server: RunningServer,
    http: UpstreamClient,
    service: String,
}

impl Registry {
    async fn start(
        backend: &common::MockOciBackend,
        entra: &Entra,
        clock: &Arc<TestClock>,
        location: &Path,
        port: u16,
        anonymous_pull: bool,
    ) -> Result<Self, AppError> {
        let mut opts = ServerOptions::ephemeral_http(backend.origin.clone());
        opts.port = port;
        opts.location = Some(location.to_path_buf());
        opts.tls = Some(azuniverse_tls::Settings::Generate);
        opts.clock = clock.clone();
        opts.test_clock = Some(clock.clone());
        opts.anonymous_pull = anonymous_pull;
        opts.access = AccessPolicy::Enforced {
            basic_users: vec![BasicCredential::new(
                "writer-user",
                "secret-writer-pw",
                RegistryRole::Writer,
            )],
            bearer_validator: Some(BearerValidator::Static(entra.validator.clone())),
            realm: "azcrate".to_owned(),
        };
        let server = start_server(opts, Shutdown::new()).await?;
        let ca = server
            .ca_pem_path
            .clone()
            .ok_or_else(|| AppError::new("missing test CA"))?;
        let http = UpstreamClient::new(
            server.external_origin.clone(),
            &[ca.as_path()],
            DEFAULT_HEADER_TIMEOUT,
        )?;
        Ok(Self {
            service: server.external_origin.authority(),
            server,
            http,
        })
    }

    fn client(&self, token: &str) -> Result<OciClient, AppError> {
        let ca = self
            .server
            .ca_pem_path
            .as_deref()
            .ok_or_else(|| AppError::new("missing test CA"))?;
        Ok(OciClient::new(
            self.server.external_origin.clone(),
            &[ca],
            DEFAULT_HEADER_TIMEOUT,
        )?
        .with_authorization(HeaderValue::from_str(&format!("Bearer {token}"))?))
    }

    async fn send(
        &self,
        method: Method,
        path: &str,
        authorization: Option<&str>,
        form: Option<&str>,
    ) -> Result<Reply, AppError> {
        let mut headers = HeaderMap::new();
        if let Some(value) = authorization {
            headers.insert(header::AUTHORIZATION, HeaderValue::from_str(value)?);
        }
        if form.is_some() {
            headers.insert(
                header::CONTENT_TYPE,
                HeaderValue::from_static("application/x-www-form-urlencoded"),
            );
        }
        let body = axum::body::Body::from(form.unwrap_or_default().to_owned());
        let response = self
            .http
            .send_streaming(method, path, headers, body)
            .await?;
        let status = response.status();
        let headers = response.headers().clone();
        let bytes = read_bounded_body(response.into_body(), 64 * 1024).await?;
        let body = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
        Ok(Reply {
            status,
            headers,
            body,
        })
    }

    async fn bearer(&self, method: Method, path: &str, token: &str) -> Result<Reply, AppError> {
        self.send(method, path, Some(&format!("Bearer {token}")), None)
            .await
    }

    /// `POST /oauth2/exchange`, as `az acr login` sends it.
    async fn exchange(&self, entra_token: &str) -> Result<Reply, AppError> {
        let form = format!(
            "grant_type=access_token&service={}&tenant=tenant&access_token={entra_token}",
            self.service
        );
        let reply = self
            .send(Method::POST, "/oauth2/exchange", None, Some(&form))
            .await?;
        assert_eq!(reply.headers[header::CACHE_CONTROL], "no-store");
        Ok(reply)
    }

    /// `POST /oauth2/token` with a refresh token, as Docker and ORAS send it.
    async fn token(&self, refresh: &str, scopes: &[&str]) -> Result<Reply, AppError> {
        let mut form = format!(
            "grant_type=refresh_token&service={}&refresh_token={refresh}",
            self.service
        );
        for scope in scopes {
            form.push_str(&format!("&scope={}", scope.replace(' ', "+")));
        }
        let reply = self
            .send(Method::POST, "/oauth2/token", None, Some(&form))
            .await?;
        assert_eq!(reply.headers[header::CACHE_CONTROL], "no-store");
        Ok(reply)
    }

    async fn access(&self, refresh: &str, scopes: &[&str]) -> Result<String, AppError> {
        let reply = self.token(refresh, scopes).await?;
        assert_eq!(reply.status, StatusCode::OK, "{}", reply.body);
        reply.string("access_token")
    }

    /// `GET /oauth2/token` with Basic credentials, as Docker sends it.
    async fn basic_token(&self, user: &str, pass: &str, scope: &str) -> Result<Reply, AppError> {
        let basic = format!("Basic {}", STANDARD.encode(format!("{user}:{pass}")));
        self.send(
            Method::GET,
            &format!("/oauth2/token?service={}&scope={scope}", self.service),
            Some(&basic),
            None,
        )
        .await
    }
}

/// The claims of a compact JWT, read without verification.
fn claims(token: &str) -> Result<Value, AppError> {
    let payload = token
        .split('.')
        .nth(1)
        .ok_or_else(|| AppError::new("not a JWT"))?;
    Ok(serde_json::from_slice(&URL_SAFE_NO_PAD.decode(payload)?)?)
}

/// Parses a challenge the way `az acr login` does: the scheme, then
/// parameters split on bare commas.
fn az_parse(challenge: &str) -> Vec<(String, String)> {
    let Some((scheme, params)) = challenge.split_once(' ') else {
        return Vec::new();
    };
    assert_eq!(scheme, "Bearer");
    params
        .split(',')
        .filter_map(|p| p.trim().split_once('='))
        .map(|(k, v)| (k.to_owned(), v.trim_matches('"').to_owned()))
        .collect()
}

fn expect_challenge(reply: &Reply, registry: &Registry, scope: Option<&str>, insufficient: bool) {
    assert_eq!(reply.status, StatusCode::UNAUTHORIZED, "{}", reply.body);
    let service = &registry.service;
    let mut expected =
        format!("Bearer realm=\"https://{service}/oauth2/token\",service=\"{service}\"");
    if let Some(scope) = scope {
        expected.push_str(&format!(",scope=\"{scope}\""));
    }
    if insufficient {
        expected.push_str(",error=\"insufficient_scope\"");
    }
    assert_eq!(reply.challenge(), expected);
    assert_eq!(reply.body["errors"][0]["code"], "UNAUTHORIZED");
    assert_eq!(reply.body["errors"][0]["message"], ACR_MESSAGE);
    assert_eq!(
        reply.headers["docker-distribution-api-version"],
        "registry/2.0"
    );
}

#[test]
fn acr_login_exchanges_validated_entra_tokens_for_scoped_acr_tokens() -> Result<(), AppError> {
    let boot = BootOptions::new("acr-login");
    block_on_with(&boot, |_| async {
        let backend = common::MockOciBackend::start().await?;
        let clock = Arc::new(TestClock::frozen(token_epoch()));
        let (_, der) = SigningKey::generate()?;
        let entra = Entra::new(&der, "https://azguard.local", 4 * 3600, &clock)?;
        let short_lived = Entra::new(&der, "https://azguard.local", 60, &clock)?;
        let (_, other_der) = SigningKey::generate()?;
        let impostor = Entra::new(&other_der, "https://azguard.local", 3600, &clock)?;
        let other_issuer = Entra::new(&der, "https://elsewhere.local", 3600, &clock)?;
        let dir = tempfile::tempdir()?;
        let location = dir.path().canonicalize()?;
        let acr = Registry::start(&backend, &entra, &clock, &location, 0, false).await?;
        let service = acr.service.clone();

        // `az acr login` probes `/v2/` and reads realm and service from the challenge.
        let probe = acr.send(Method::GET, "/v2/", None, None).await?;
        expect_challenge(&probe, &acr, None, false);
        let params = az_parse(probe.challenge());
        assert_eq!(
            params,
            [
                (
                    "realm".to_owned(),
                    format!("https://{service}/oauth2/token")
                ),
                ("service".to_owned(), service.clone()),
            ]
        );
        let pull = acr
            .send(Method::GET, "/v2/demo/app/manifests/1.0", None, None)
            .await?;
        expect_challenge(&pull, &acr, Some("repository:demo/app:pull"), false);
        assert_eq!(
            pull.body["errors"][0]["detail"],
            json!([{"Type": "repository", "Name": "demo/app", "Action": "pull"}])
        );

        // The exchange checks the Entra token's signature, issuer, audience, lifetime,
        // tenant and role before it issues a refresh token.
        let writer = entra.token(AUDIENCE, "writer-oid", &["AcrPush"])?;
        let reader = entra.token(AUDIENCE, "reader-oid", &["AcrPull"])?;
        let expiring = short_lived.token(AUDIENCE, "writer-oid", &["AcrPush"])?;
        let exchanged = acr.exchange(&writer).await?;
        assert_eq!(exchanged.status, StatusCode::OK, "{}", exchanged.body);
        let refresh = exchanged.string("refresh_token")?;
        let refresh_claims = claims(&refresh)?;
        assert_eq!(refresh_claims["aud"], service.as_str());
        assert_eq!(
            refresh_claims["iss"],
            format!("https://{service}/oauth2/v2.0")
        );
        assert_eq!(refresh_claims["grant_type"], "refresh_token");
        assert_eq!(refresh_claims["tenant"], "tenant");
        assert_eq!(refresh_claims["roles"], json!(["AcrPush"]));
        assert_eq!(refresh_claims["sub"], "writer-oid");
        assert_eq!(
            refresh_claims["exp"].as_i64().unwrap_or_default()
                - refresh_claims["iat"].as_i64().unwrap_or_default(),
            3 * 3600
        );
        let reader_refresh = acr.exchange(&reader).await?.string("refresh_token")?;

        // One signature character changed in its high bits, and a reader's signature on
        // a payload that claims AcrDelete.
        let mut tampered = writer.clone().into_bytes();
        let at = tampered.len() - 20;
        tampered[at] = if tampered[at] == b'A' { b'g' } else { b'A' };
        let tampered = String::from_utf8(tampered)?;
        let mut forged_claims = claims(&reader)?;
        forged_claims["roles"] = json!(["AcrDelete"]);
        let parts: Vec<&str> = reader.split('.').collect();
        let forged = format!(
            "{}.{}.{}",
            parts[0],
            URL_SAFE_NO_PAD.encode(serde_json::to_vec(&forged_claims)?),
            parts[2]
        );
        clock.advance(Duration::from_secs(61));
        for rejected in [
            entra.token("https://management.azure.com", "writer-oid", &["AcrPush"])?,
            expiring,
            tampered,
            forged,
            impostor.token(AUDIENCE, "writer-oid", &["AcrPush"])?,
            other_issuer.token(AUDIENCE, "writer-oid", &["AcrPush"])?,
            entra.token(AUDIENCE, "no-role-oid", &[])?,
            entra.token(AUDIENCE, "other-role-oid", &["Storage Blob Data Reader"])?,
            refresh.clone(),
        ] {
            let reply = acr.exchange(&rejected).await?;
            assert_eq!(reply.status, StatusCode::UNAUTHORIZED, "{}", reply.body);
            assert_eq!(reply.body["errors"][0]["code"], "UNAUTHORIZED");
            assert!(reply.body.get("refresh_token").is_none());
        }
        let other_tenant = acr
            .send(
                Method::POST,
                "/oauth2/exchange",
                None,
                Some(&format!(
                    "grant_type=access_token&service={service}&tenant=other&access_token={writer}"
                )),
            )
            .await?;
        assert_eq!(other_tenant.status, StatusCode::UNAUTHORIZED);
        for (form, status) in [
            (
                format!("grant_type=access_token&service=wrong.test&access_token={writer}"),
                StatusCode::BAD_REQUEST,
            ),
            (
                format!("grant_type=refresh_token&service={service}&refresh_token={refresh}"),
                StatusCode::BAD_REQUEST,
            ),
            (
                format!("grant_type=access_token&service={service}"),
                StatusCode::BAD_REQUEST,
            ),
            (
                format!(
                    "grant_type=access_token&service={service}&service={service}&access_token={writer}"
                ),
                StatusCode::BAD_REQUEST,
            ),
            (
                format!("grant_type=access_token&service={service}&access_token=%zz"),
                StatusCode::BAD_REQUEST,
            ),
        ] {
            let reply = acr
                .send(Method::POST, "/oauth2/exchange", None, Some(&form))
                .await?;
            assert_eq!(reply.status, status, "{form}");
        }
        let get = acr
            .send(Method::GET, "/oauth2/exchange", None, None)
            .await?;
        assert_eq!(get.status, StatusCode::METHOD_NOT_ALLOWED);
        let json_body = acr
            .http
            .send_streaming(
                Method::POST,
                "/oauth2/exchange",
                HeaderMap::new(),
                axum::body::Body::from(format!("grant_type=access_token&service={service}")),
            )
            .await?;
        assert_eq!(json_body.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);

        // Access tokens carry only the requested access the identity holds.
        let push_scope = "repository:demo/app:pull,push";
        let reply = acr.token(&refresh, &[push_scope]).await?;
        assert_eq!(reply.status, StatusCode::OK, "{}", reply.body);
        let push = reply.string("access_token")?;
        assert_eq!(reply.string("token")?, push);
        assert_eq!(reply.body["expires_in"], 4500);
        let push_claims = claims(&push)?;
        assert_eq!(push_claims["grant_type"], "access_token");
        assert_eq!(
            push_claims["access"],
            json!([{"type": "repository", "name": "demo/app", "actions": ["pull", "push"]}])
        );
        let reader_push = acr.access(&reader_refresh, &[push_scope]).await?;
        assert_eq!(
            claims(&reader_push)?["access"],
            json!([{"type": "repository", "name": "demo/app", "actions": ["pull"]}])
        );
        let several = acr
            .access(
                &refresh,
                &[
                    "repository:demo/app:pull registry:catalog:*",
                    "repository:demo/app:push",
                    "repository:demo/app:delete",
                    "repository:*:pull",
                ],
            )
            .await?;
        assert_eq!(
            claims(&several)?["access"],
            json!([
                {"type": "repository", "name": "demo/app", "actions": ["pull", "push"]},
                {"type": "registry", "name": "catalog", "actions": ["*"]},
            ])
        );
        for (scopes, status) in [
            (vec!["repository:demo/app"], StatusCode::BAD_REQUEST),
            (
                vec!["repository:demo/app:pull"; 33],
                StatusCode::BAD_REQUEST,
            ),
        ] {
            assert_eq!(acr.token(&refresh, &scopes).await?.status, status);
        }
        for not_refresh in [push.clone(), writer.clone()] {
            let reply = acr.token(&not_refresh, &[push_scope]).await?;
            assert_eq!(reply.status, StatusCode::UNAUTHORIZED);
        }
        let with_header = acr
            .send(
                Method::POST,
                "/oauth2/token",
                Some(&format!("Bearer {writer}")),
                Some(&format!(
                    "grant_type=refresh_token&service={service}&refresh_token={refresh}"
                )),
            )
            .await?;
        assert_eq!(with_header.status, StatusCode::UNAUTHORIZED);
        let wrong_grant = acr
            .send(
                Method::POST,
                "/oauth2/token",
                None,
                Some(&format!(
                    "grant_type=access_token&service={service}&access_token={writer}"
                )),
            )
            .await?;
        assert_eq!(wrong_grant.status, StatusCode::BAD_REQUEST);

        // A scoped token pushes and pulls its repository.
        let pusher = acr.client(&push)?;
        let payload = Bytes::from_static(b"acr-login-bundle");
        let built =
            build_oci_artifact_manifest(&payload, "application/vnd.example.v1+tar", None, "a.tar");
        pusher
            .push_blob_if_missing("demo/app", Bytes::from_static(EMPTY_CONFIG_BYTES))
            .await?;
        pusher
            .push_blob_if_missing("demo/app", payload.clone())
            .await?;
        pusher
            .put_manifest(
                "demo/app",
                "1.0",
                &built.media_type,
                Bytes::from(built.bytes),
            )
            .await?;
        assert_eq!(
            acr.client(&reader_push)?
                .get_blob("demo/app", &built.layer_digest)
                .await?,
            payload
        );
        assert_eq!(acr.client(&push)?.list_tags("demo/app").await?, ["1.0"]);

        // Anything outside the token is a 401 naming the scope it needs, so clients fetch
        // a new token; paths no scope covers are denied.
        let other = acr
            .bearer(Method::GET, "/v2/demo/other/manifests/1.0", &push)
            .await?;
        expect_challenge(&other, &acr, Some("repository:demo/other:pull"), true);
        let reader_upload = acr
            .bearer(Method::POST, "/v2/demo/app/blobs/uploads/", &reader_push)
            .await?;
        expect_challenge(&reader_upload, &acr, Some(push_scope), true);
        assert_eq!(
            reader_upload.body["errors"][0]["detail"],
            json!([
                {"Type": "repository", "Name": "demo/app", "Action": "pull"},
                {"Type": "repository", "Name": "demo/app", "Action": "push"},
            ])
        );
        let delete = acr
            .bearer(
                Method::DELETE,
                &format!("/v2/demo/app/manifests/{}", built.manifest_digest),
                &push,
            )
            .await?;
        expect_challenge(&delete, &acr, Some("repository:demo/app:delete"), true);
        let catalog = acr.bearer(Method::GET, "/v2/_catalog", &push).await?;
        expect_challenge(&catalog, &acr, Some("registry:catalog:*"), true);
        for path in ["/v2/_catalog", "/acr/v1/_catalog"] {
            assert_eq!(
                acr.bearer(Method::GET, path, &several).await?.status,
                StatusCode::OK
            );
        }
        let digest = sha256_digest(b"cross-repository");
        let mount = format!("/v2/demo/copy/blobs/uploads/?mount={digest}&from=demo%2Fapp");
        let copy_only = acr
            .access(&refresh, &["repository:demo/copy:pull,push"])
            .await?;
        let refused = acr.bearer(Method::POST, &mount, &copy_only).await?;
        expect_challenge(
            &refused,
            &acr,
            Some("repository:demo/copy:pull,push repository:demo/app:pull"),
            true,
        );
        let both = acr
            .access(
                &refresh,
                &["repository:demo/copy:pull,push", "repository:demo/app:pull"],
            )
            .await?;
        let mounted = acr.bearer(Method::POST, &mount, &both).await?;
        assert!(mounted.status.is_success(), "{}", mounted.status);
        let unknown = acr
            .bearer(Method::PUT, &format!("/v2/demo/app/blobs/{digest}"), &push)
            .await?;
        assert_eq!(unknown.status, StatusCode::FORBIDDEN);
        assert_eq!(unknown.body["errors"][0]["code"], "DENIED");

        // A refresh token is not an access token.
        let refresh_bearer = acr.bearer(Method::GET, "/v2/", &refresh).await?;
        expect_challenge(&refresh_bearer, &acr, None, false);

        // Docker and ORAS send the token user with the refresh token as Basic credentials;
        // configured Basic users get tokens too.
        let login = acr.basic_token(TOKEN_USER, &refresh, "").await?;
        assert_eq!(login.status, StatusCode::OK, "{}", login.body);
        let login = login.string("token")?;
        assert_eq!(
            acr.bearer(Method::GET, "/v2/", &login).await?.status,
            StatusCode::OK
        );
        let blob = acr
            .bearer(
                Method::GET,
                &format!("/v2/demo/app/blobs/{}", built.layer_digest),
                &login,
            )
            .await?;
        expect_challenge(&blob, &acr, Some("repository:demo/app:pull"), true);
        let basic_user = acr
            .basic_token(
                "writer-user",
                "secret-writer-pw",
                "repository%3Ademo%2Fapp%3Apush",
            )
            .await?;
        assert_eq!(
            claims(&basic_user.string("token")?)?["access"],
            json!([{"type": "repository", "name": "demo/app", "actions": ["push"]}])
        );
        for (user, pass) in [("writer-user", "wrong"), (TOKEN_USER, push.as_str())] {
            let reply = acr.basic_token(user, pass, "").await?;
            assert_eq!(reply.status, StatusCode::UNAUTHORIZED);
        }
        let password = acr
            .send(
                Method::POST,
                "/oauth2/token",
                None,
                Some(&format!(
                    "grant_type=password&service={service}&username={TOKEN_USER}&password={refresh}&scope=repository:demo/app:pull"
                )),
            )
            .await?;
        assert_eq!(password.status, StatusCode::OK, "{}", password.body);
        let no_credentials = acr
            .send(
                Method::GET,
                &format!("/oauth2/token?service={service}"),
                None,
                None,
            )
            .await?;
        assert_eq!(no_credentials.status, StatusCode::UNAUTHORIZED);
        let bearer_get = acr
            .send(
                Method::GET,
                &format!("/oauth2/token?service={service}"),
                Some(&format!("Bearer {writer}")),
                None,
            )
            .await?;
        assert_eq!(bearer_get.status, StatusCode::UNAUTHORIZED);

        // Entra tokens are still accepted directly, as before the token service.
        let direct = acr.bearer(Method::GET, "/v2/", &writer).await?;
        assert_eq!(direct.status, StatusCode::OK);

        // Access tokens last 75 minutes and refresh tokens three hours.
        clock.advance(Duration::from_secs(4501));
        let expired = acr.bearer(Method::GET, "/v2/", &push).await?;
        expect_challenge(&expired, &acr, None, false);
        let fresh = acr.access(&refresh, &[push_scope]).await?;
        assert_eq!(
            acr.bearer(Method::GET, "/v2/", &fresh).await?.status,
            StatusCode::OK
        );

        // The signing key in --location keeps refresh tokens valid across a restart.
        let port = acr.server.data_addr.port();
        let admin = UpstreamClient::new(
            Origin::parse(&format!("http://{}", acr.server.admin_addr))?,
            &[],
            DEFAULT_HEADER_TIMEOUT,
        )?;
        let (status, _, requests) = admin.get_bounded(Method::GET, "/requests", None).await?;
        assert_eq!(status, StatusCode::OK);
        let requests = String::from_utf8_lossy(&requests);
        for secret in [
            &writer,
            &reader,
            &refresh,
            &push,
            &login,
            &fresh,
            "secret-writer-pw",
        ] {
            assert!(!requests.contains(secret));
        }
        acr.server.stop().await;
        let acr = Registry::start(&backend, &entra, &clock, &location, port, false).await?;
        assert_eq!(acr.service, service);
        let restarted = acr.access(&refresh, &[push_scope]).await?;
        assert_eq!(
            acr.bearer(Method::GET, "/v2/", &restarted).await?.status,
            StatusCode::OK
        );

        clock.advance(Duration::from_secs(3 * 3600));
        assert_eq!(
            acr.token(&refresh, &[push_scope]).await?.status,
            StatusCode::UNAUTHORIZED
        );

        assert!(backend.leaked_credentials().is_empty());
        acr.server.stop().await;
        backend.stop().await;
        Ok::<(), AppError>(())
    })?
}

#[test]
fn anonymous_pull_issues_pull_only_tokens_without_credentials() -> Result<(), AppError> {
    let boot = BootOptions::new("acr-anonymous-pull");
    block_on_with(&boot, |_| async {
        let backend = common::MockOciBackend::start().await?;
        backend.add_tags([("demo/app".to_owned(), "1.0".to_owned())]);
        let clock = Arc::new(TestClock::frozen(token_epoch()));
        let (_, der) = SigningKey::generate()?;
        let entra = Entra::new(&der, "https://azguard.local", 3600, &clock)?;
        let dir = tempfile::tempdir()?;
        let location = dir.path().canonicalize()?;
        let acr = Registry::start(&backend, &entra, &clock, &location, 0, true).await?;
        let service = &acr.service;

        let reply = acr
            .send(
                Method::GET,
                &format!(
                    "/oauth2/token?service={service}&scope=repository:demo/app:pull,push&scope=registry:catalog:*"
                ),
                None,
                None,
            )
            .await?;
        assert_eq!(reply.status, StatusCode::OK, "{}", reply.body);
        let token = reply.string("token")?;
        assert_eq!(claims(&token)?["sub"], "anonymous");
        assert_eq!(
            claims(&token)?["access"],
            json!([{"type": "repository", "name": "demo/app", "actions": ["pull"]}])
        );
        let manifest = acr
            .bearer(Method::GET, "/v2/demo/app/manifests/1.0", &token)
            .await?;
        assert_eq!(manifest.status, StatusCode::OK);
        let catalog = acr.bearer(Method::GET, "/v2/_catalog", &token).await?;
        expect_challenge(&catalog, &acr, Some("registry:catalog:*"), true);
        let upload = acr
            .bearer(Method::POST, "/v2/demo/app/blobs/uploads/", &token)
            .await?;
        expect_challenge(&upload, &acr, Some("repository:demo/app:pull,push"), true);
        // Requests without a token are still challenged, so clients fetch one.
        let anonymous = acr
            .send(Method::GET, "/v2/demo/app/manifests/1.0", None, None)
            .await?;
        expect_challenge(&anonymous, &acr, Some("repository:demo/app:pull"), false);
        acr.server.stop().await;

        // Anonymous pull needs the token service, which needs TLS.
        let mut plain = ServerOptions::ephemeral_http(backend.origin.clone());
        plain.anonymous_pull = true;
        assert!(start_server(plain, Shutdown::new()).await.is_err());

        let no_jwks = location.join("no-jwks");
        let mut options = ServerOptions::ephemeral_http(backend.origin.clone());
        options.location = Some(no_jwks.clone());
        options.tls = Some(azuniverse_tls::Settings::Generate);
        let server = start_server(options, Shutdown::new()).await?;
        assert!(!no_jwks.join("acr-token-key.p8").exists());
        server.stop().await;
        backend.stop().await;
        Ok::<(), AppError>(())
    })?
}
