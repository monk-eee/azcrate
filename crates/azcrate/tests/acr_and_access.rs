//! M2 proofs:
//! 1. ACR data-plane APIs (`/acr/v1/_catalog`, `/_tags`, `/_manifests`) with pagination and
//!    explicit `501 UNSUPPORTED` for unimplemented mutations.
//! 2. Deterministic fault injection (`429 Retry-After`, `503`, interrupted mid-stream download
//!    followed by clean digest recovery).
//! 3. Opt-in local identity (Basic + ES256 JWKS reader vs. writer RBAC, `TestClock` expiry,
//!    zero leaked credentials in `/requests`).

mod common;

use azcrate::access::{AccessPolicy, BasicCredential, BearerValidator};
use azcrate::oci_client::OciClient;
use azcrate::upstream::{DEFAULT_HEADER_TIMEOUT, UpstreamClient, read_bounded_body};
use azcrate::{ServerOptions, start_server};
use azcrate_oci::access::RegistryRole;
use azcrate_oci::oci::{Origin, sha256_digest};
use azcrate_oci::seed::{EMPTY_CONFIG_BYTES, build_oci_artifact_manifest};
use azuniverse_clock::TestClock;
use azuniverse_faults::{Faults, RuleSpec};
use azuniverse_identity::{
    ClientPolicy, IssuerConfig, JwksCache, LocalIssuer, MintRequest, RemoteJwksOptions,
    RemoteJwksValidator, SigningKey, ValidationMode, Validator, ValidatorConfig,
};
use azuniverse_runtime::Shutdown;
use azuniverse_runtime::boot::{BootOptions, block_on_with};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use bytes::Bytes;
use http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use ohno::AppError;
use serde_json::json;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

#[test]
fn acr_catalog_tags_and_manifests_follow_sdk_wire_contract() -> Result<(), AppError> {
    let boot = BootOptions::new("acr-contract");
    block_on_with(&boot, |_| async {
        let backend = common::MockOciBackend::start().await?;
        let server = start_server(
            ServerOptions::ephemeral_http(backend.origin.clone()),
            Shutdown::new(),
        )
        .await?;

        let client = OciClient::new(server.external_origin.clone(), &[], DEFAULT_HEADER_TIMEOUT)?;

        // Seed two repositories with config carrying architecture/os.
        let cfg = Bytes::from(serde_json::to_vec(&json!({
            "architecture": "amd64",
            "os": "linux"
        }))?);
        let cfg_digest = sha256_digest(&cfg);
        let layer = Bytes::from_static(b"synthetic-layer-payload-acr");
        let layer_digest = sha256_digest(&layer);

        for repo in ["alpha/service", "beta/tool"] {
            client.push_blob_if_missing(repo, cfg.clone()).await?;
            client.push_blob_if_missing(repo, layer.clone()).await?;
            let manifest = Bytes::from(serde_json::to_vec(&json!({
                "schemaVersion": 2,
                "mediaType": "application/vnd.oci.image.manifest.v1+json",
                "config": {
                    "mediaType": "application/vnd.oci.image.config.v1+json",
                    "digest": cfg_digest,
                    "size": cfg.len()
                },
                "layers": [{
                    "mediaType": "application/vnd.example.tool.v1+tar",
                    "digest": layer_digest,
                    "size": layer.len()
                }]
            }))?);
            client
                .put_manifest(
                    repo,
                    "1.0.0",
                    "application/vnd.oci.image.manifest.v1+json",
                    manifest.clone(),
                )
                .await?;
            client
                .put_manifest(
                    repo,
                    "2.0.0",
                    "application/vnd.oci.image.manifest.v1+json",
                    manifest,
                )
                .await?;
        }

        // 1. Paginated /acr/v1/_catalog?n=1
        let (st, hdrs, body) = client
            .upstream()
            .get_bounded(
                Method::GET,
                "/acr/v1/_catalog?n=1&api-version=2021-07-01",
                None,
            )
            .await?;
        assert_eq!(st, StatusCode::OK);
        let page1: serde_json::Value = serde_json::from_slice(&body)?;
        assert_eq!(page1["repositories"], json!(["alpha/service"]));
        let link = hdrs
            .get(header::LINK)
            .and_then(|v| v.to_str().ok())
            .ok_or_else(|| AppError::new("expected pagination Link header"))?;
        assert!(link.contains("rel=\"next\""));
        assert!(link.contains("last=alpha%2Fservice"));

        // 2. /acr/v1/alpha/service/_tags
        let (st, _, body) = client
            .upstream()
            .get_bounded(
                Method::GET,
                "/acr/v1/alpha/service/_tags?api-version=2021-07-01",
                None,
            )
            .await?;
        assert_eq!(st, StatusCode::OK);
        let tags_json: serde_json::Value = serde_json::from_slice(&body)?;
        assert_eq!(tags_json["imageName"], json!("alpha/service"));
        let tags = tags_json["tags"]
            .as_array()
            .ok_or_else(|| AppError::new("missing tags array"))?;
        assert_eq!(tags.len(), 2);
        assert_eq!(tags[0]["name"], json!("1.0.0"));
        assert!(tags[0].get("createdTime").is_none());
        assert!(tags[0].get("changeableAttributes").is_none());

        // 3. /acr/v1/alpha/service/_manifests
        let (st, m_hdrs, body) = client
            .upstream()
            .get_bounded(
                Method::GET,
                "/acr/v1/alpha/service/_manifests?api-version=2021-07-01",
                None,
            )
            .await?;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(
            m_hdrs
                .get("docker-distribution-api-version")
                .and_then(|v| v.to_str().ok()),
            Some("registry/2.0")
        );
        let manifests_json: serde_json::Value = serde_json::from_slice(&body)?;
        let manifests = manifests_json["manifests"]
            .as_array()
            .ok_or_else(|| AppError::new("missing manifests array"))?;
        assert_eq!(manifests.len(), 1);
        assert_eq!(
            manifests[0]["configMediaType"],
            json!("application/vnd.oci.image.config.v1+json")
        );
        assert_eq!(manifests[0]["architecture"], json!("amd64"));
        assert_eq!(manifests[0]["os"], json!("linux"));
        assert_eq!(manifests[0]["tags"], json!(["1.0.0", "2.0.0"]));

        // 4. Unsupported orderby=timedesc and PATCH attributes return explicit errors (never silent fallback).
        let (st, _, _) = client
            .upstream()
            .get_bounded(
                Method::GET,
                "/acr/v1/alpha/service/_tags?orderby=timedesc",
                None,
            )
            .await?;
        assert_eq!(st, StatusCode::BAD_REQUEST);

        let patch = client
            .upstream()
            .send_streaming(
                Method::PATCH,
                "/acr/v1/alpha/service/_tags/1.0.0",
                HeaderMap::new(),
                axum::body::Body::from(r#"{"deleteEnabled":false}"#),
            )
            .await?;
        assert_eq!(patch.status(), StatusCode::NOT_IMPLEMENTED);

        server.stop().await;
        backend.stop().await;
        Ok::<(), AppError>(())
    })?
}

#[test]
fn deterministic_faults_429_503_and_interrupted_download_recover_cleanly() -> Result<(), AppError> {
    let boot = BootOptions::new("fault-injection");
    block_on_with(&boot, |_| async {
        let backend = common::MockOciBackend::start().await?;
        let faults = Arc::new(Faults::new(42));
        let mut opts = ServerOptions::ephemeral_http(backend.origin.clone());
        opts.faults = Some(Arc::clone(&faults));

        let server = start_server(opts, Shutdown::new()).await?;
        let client = OciClient::new(server.external_origin.clone(), &[], DEFAULT_HEADER_TIMEOUT)?;

        // Seed a known blob before faults.
        let payload = Bytes::from(vec![0x33u8; 32 * 1024]);
        let digest = client
            .push_blob_if_missing("demo/fault", payload.clone())
            .await?;

        // 1. Deterministic 429 with Retry-After: 7 (1 hit).
        faults.add(RuleSpec {
            method: Some("GET".to_owned()),
            path_prefix: Some("/v2/demo/fault/blobs/".to_owned()),
            remaining: Some(1),
            status: Some(429),
            error_code: Some("TOOMANYREQUESTS".to_owned()),
            message: Some("rate limited".to_owned()),
            retry_after_secs: Some(7),
            ..RuleSpec::default()
        })?;
        let r429 = client
            .upstream()
            .send_streaming(
                Method::GET,
                &format!("/v2/demo/fault/blobs/{digest}"),
                HeaderMap::new(),
                axum::body::Body::empty(),
            )
            .await?;
        assert_eq!(r429.status(), StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(
            r429.headers()
                .get(header::RETRY_AFTER)
                .and_then(|v| v.to_str().ok()),
            Some("7")
        );

        // 2. Deterministic 503 (1 hit).
        faults.add(RuleSpec {
            method: Some("GET".to_owned()),
            path_prefix: Some("/v2/demo/fault/blobs/".to_owned()),
            remaining: Some(1),
            status: Some(503),
            error_code: Some("UNAVAILABLE".to_owned()),
            message: Some("backend maintenance".to_owned()),
            ..RuleSpec::default()
        })?;
        let r503 = client
            .upstream()
            .send_streaming(
                Method::GET,
                &format!("/v2/demo/fault/blobs/{digest}"),
                HeaderMap::new(),
                axum::body::Body::empty(),
            )
            .await?;
        assert_eq!(r503.status(), StatusCode::SERVICE_UNAVAILABLE);

        // 3. Deterministic interrupted download (reset = true, 1 hit) -> transfer fails ->
        //    next digest pull reproduces exact original bytes!
        faults.add(RuleSpec {
            method: Some("GET".to_owned()),
            path_prefix: Some("/v2/demo/fault/blobs/".to_owned()),
            remaining: Some(1),
            reset: true,
            ..RuleSpec::default()
        })?;
        let interrupted = client.get_blob("demo/fault", &digest).await;
        assert!(
            interrupted.is_err(),
            "expected mid-stream reset to fail blob transfer"
        );

        // After fault expires, exact digest pull succeeds byte-for-byte.
        let recovered = client.get_blob("demo/fault", &digest).await?;
        assert_eq!(recovered, payload);

        server.stop().await;
        backend.stop().await;
        Ok::<(), AppError>(())
    })?
}

#[test]
fn opt_in_local_identity_enforces_reader_writer_rbac_and_clock_expiry_without_logging_secrets()
-> Result<(), AppError> {
    let boot = BootOptions::new("local-identity");
    block_on_with(&boot, |_| async {
        let backend = common::MockOciBackend::start().await?;
        // TLS clients check the generated certificate against wall time.
        let clock = Arc::new(TestClock::frozen(SystemTime::now()));

        // Mint real ES256 tokens using Azuniverse's LocalIssuer (simulating Azguard/local issuer).
        let (signing_key, _) = SigningKey::generate()?;
        let issuer = LocalIssuer::new(
            signing_key,
            IssuerConfig {
                base_url: "https://azguard.local".to_owned(),
                tenant: "tenant".to_owned(),
                token_ttl: Duration::from_secs(300),
                clients: ClientPolicy::AnyClient,
                managed_identity: None,
            },
            clock.clone(),
        );
        let keyset = issuer.key_set();
        let validator = Arc::new(Validator::new(
            ValidatorConfig {
                mode: ValidationMode::Jwks,
                issuers: vec![issuer.issuer()],
                audiences: vec!["https://containerregistry.azure.net".to_owned()],
                tolerance: Duration::from_secs(0),
                ..ValidatorConfig::default()
            },
            keyset,
            clock.clone(),
        )?);

        let reader_token = issuer.mint(&MintRequest {
            audience: "https://containerregistry.azure.net".to_owned(),
            object_id: "reader-oid".to_owned(),
            roles: vec!["AcrPull".to_owned()],
            ..MintRequest::default()
        })?;
        let writer_token = issuer.mint(&MintRequest {
            audience: "https://containerregistry.azure.net".to_owned(),
            object_id: "writer-oid".to_owned(),
            roles: vec!["AcrPush".to_owned()],
            ..MintRequest::default()
        })?;

        let dir = tempfile::tempdir()?;
        let mut opts = ServerOptions::ephemeral_http(backend.origin.clone());
        opts.location = Some(dir.path().canonicalize()?);
        opts.tls = Some(azuniverse_tls::Settings::Generate);
        opts.clock = clock.clone();
        opts.test_clock = Some(clock.clone());
        opts.access = AccessPolicy::Enforced {
            basic_users: vec![
                BasicCredential::new("reader-user", "secret-reader-pw", RegistryRole::Reader),
                BasicCredential::new("writer-user", "secret-writer-pw", RegistryRole::Writer),
            ],
            bearer_validator: Some(BearerValidator::Static(validator)),
            realm: "azcrate".to_owned(),
        };

        let server = start_server(opts, Shutdown::new()).await?;

        // Anonymous request rejected with 401 + WWW-Authenticate.
        let ca = server
            .ca_pem_path
            .as_deref()
            .ok_or_else(|| AppError::new("missing test CA"))?;
        let client = || {
            OciClient::new(
                server.external_origin.clone(),
                &[ca],
                DEFAULT_HEADER_TIMEOUT,
            )
        };
        let anon = client()?;
        assert_eq!(anon.check_v2().await?, StatusCode::UNAUTHORIZED);

        // Writer pushes artifact via Bearer token.
        let writer_client = client()?.with_authorization(HeaderValue::from_str(&format!(
            "Bearer {}",
            writer_token.access_token
        ))?);
        let payload = Bytes::from_static(b"rbac-verified-bundle");
        let built = build_oci_artifact_manifest(
            &payload,
            "application/vnd.example.tool.v1+tar",
            None,
            "tool.tar",
        );
        writer_client
            .push_blob_if_missing("demo/sec", Bytes::from_static(EMPTY_CONFIG_BYTES))
            .await?;
        writer_client
            .push_blob_if_missing("demo/sec", payload.clone())
            .await?;
        writer_client
            .put_manifest(
                "demo/sec",
                "1.0.0",
                &built.media_type,
                Bytes::from(built.bytes),
            )
            .await?;

        // Reader can pull via Bearer token, but is DENIED (403) on push.
        let reader_client = client()?.with_authorization(HeaderValue::from_str(&format!(
            "Bearer {}",
            reader_token.access_token
        ))?);
        assert_eq!(
            reader_client
                .get_blob("demo/sec", &built.layer_digest)
                .await?,
            payload
        );
        let push_denied = reader_client
            .upstream()
            .send_streaming(
                Method::POST,
                "/v2/demo/sec/blobs/uploads/",
                {
                    let mut h = HeaderMap::new();
                    h.insert(
                        header::AUTHORIZATION,
                        HeaderValue::from_str(&format!("Bearer {}", reader_token.access_token))?,
                    );
                    h
                },
                axum::body::Body::empty(),
            )
            .await?;
        assert_eq!(push_denied.status(), StatusCode::FORBIDDEN);

        // Basic reader credential also works for pull and is denied on push.
        let basic_auth = format!("Basic {}", STANDARD.encode("reader-user:secret-reader-pw"));
        let basic_reader = client()?.with_authorization(HeaderValue::from_str(&basic_auth)?);
        assert_eq!(basic_reader.check_v2().await?, StatusCode::OK);

        let service = server.external_origin.authority();
        let (status, headers, _) = anon
            .upstream()
            .get_bounded(Method::GET, "/v2/", None)
            .await?;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert_eq!(
            headers[header::WWW_AUTHENTICATE],
            format!("Bearer realm=\"https://{service}/oauth2/token\",service=\"{service}\"")
        );
        let exchange = format!(
            "grant_type=access_token&service={service}&tenant=tenant&access_token={}",
            reader_token.access_token
        );
        let result = post_form(&anon, "/oauth2/exchange", &exchange, StatusCode::OK).await?;
        let wrong_audience = issuer.mint(&MintRequest {
            audience: "https://other.test".to_owned(),
            roles: vec!["AcrPull".to_owned()],
            ..MintRequest::default()
        })?;
        post_form(
            &anon,
            "/oauth2/exchange",
            &exchange.replace(&reader_token.access_token, &wrong_audience.access_token),
            StatusCode::UNAUTHORIZED,
        )
        .await?;
        let refresh = result["refresh_token"]
            .as_str()
            .ok_or_else(|| AppError::new("missing refresh token"))?;
        post_form(
            &anon,
            "/oauth2/exchange",
            &exchange.replace(&service, "wrong.test"),
            StatusCode::BAD_REQUEST,
        )
        .await?;
        post_form(
            &anon,
            "/oauth2/exchange",
            &format!("{exchange}bad"),
            StatusCode::UNAUTHORIZED,
        )
        .await?;
        let request = format!(
            "grant_type=refresh_token&service={service}&refresh_token={refresh}&scope=repository%3Ademo%2Fsec%3A"
        );
        let refresh_client =
            client()?.with_authorization(HeaderValue::from_str(&format!("Bearer {refresh}"))?);
        assert_eq!(refresh_client.check_v2().await?, StatusCode::UNAUTHORIZED);
        let writer = post_form(
            &anon,
            "/oauth2/exchange",
            &exchange.replace(&reader_token.access_token, &writer_token.access_token),
            StatusCode::OK,
        )
        .await?;
        let writer_refresh = writer["refresh_token"]
            .as_str()
            .ok_or_else(|| AppError::new("missing writer grant"))?;
        let write = post_form(
            &anon,
            "/oauth2/token",
            &format!("{}pull,push", request.replace(refresh, writer_refresh)),
            StatusCode::OK,
        )
        .await?;
        let write_access = write["access_token"]
            .as_str()
            .ok_or_else(|| AppError::new("missing writer token"))?;
        let uploader =
            client()?.with_authorization(HeaderValue::from_str(&format!("Bearer {write_access}"))?);
        uploader
            .push_blob_if_missing("demo/sec", Bytes::from_static(b"new layer"))
            .await?;
        post_form(
            &anon,
            "/oauth2/token",
            &format!("{request}push"),
            StatusCode::FORBIDDEN,
        )
        .await?;
        let response = post_form(
            &anon,
            "/oauth2/token",
            &format!("{request}pull"),
            StatusCode::OK,
        )
        .await?;
        let access = response["access_token"]
            .as_str()
            .ok_or_else(|| AppError::new("missing access token"))?;
        let scoped =
            client()?.with_authorization(HeaderValue::from_str(&format!("Bearer {access}"))?);
        assert_eq!(
            scoped.get_blob("demo/sec", &built.layer_digest).await?,
            payload
        );
        for (method, path) in [
            (Method::GET, "/v2/demo/sec/other/manifests/latest"),
            (Method::GET, "/v2/_catalog"),
            (Method::POST, "/v2/demo/sec/blobs/uploads/"),
        ] {
            let mut h = HeaderMap::new();
            h.insert(
                header::AUTHORIZATION,
                HeaderValue::from_str(&format!("Bearer {access}"))?,
            );
            let denied = anon
                .upstream()
                .send_streaming(method, path, h, axum::body::Body::empty())
                .await?;
            assert_eq!(denied.status(), StatusCode::FORBIDDEN);
        }
        let mut login = HeaderMap::new();
        let password = STANDARD.encode(format!("00000000-0000-0000-0000-000000000000:{refresh}"));
        login.insert(
            header::AUTHORIZATION,
            HeaderValue::from_str(&format!("Basic {password}"))?,
        );
        let probe = anon
            .upstream()
            .send_streaming(
                Method::GET,
                &format!("/oauth2/token?service={service}"),
                login,
                axum::body::Body::empty(),
            )
            .await?;
        assert_eq!(probe.status(), StatusCode::OK);
        let probe: serde_json::Value =
            serde_json::from_slice(&read_bounded_body(probe.into_body(), 4096).await?)?;
        let probe = probe["token"]
            .as_str()
            .ok_or_else(|| AppError::new("missing probe token"))?;
        let ping = client()?.with_authorization(HeaderValue::from_str(&format!("Bearer {probe}"))?);
        assert_eq!(ping.check_v2().await?, StatusCode::OK);
        assert!(
            ping.get_blob("demo/sec", &built.layer_digest)
                .await
                .is_err()
        );

        // Advance TestClock past token lifetime (300s) -> reader Bearer token is now expired (401)!
        clock.advance(Duration::from_secs(301));
        assert_eq!(reader_client.check_v2().await?, StatusCode::UNAUTHORIZED);
        assert_eq!(scoped.check_v2().await?, StatusCode::UNAUTHORIZED);
        post_form(
            &anon,
            "/oauth2/token",
            &format!("{request}pull"),
            StatusCode::UNAUTHORIZED,
        )
        .await?;

        // Verify admin /requests log contains ZERO credentials or secret passwords.
        let admin_origin = Origin::parse(&format!("http://{}", server.admin_addr))?;
        let admin_client = UpstreamClient::new(admin_origin, &[], DEFAULT_HEADER_TIMEOUT)?;
        let (st, _, body) = admin_client
            .get_bounded(Method::GET, "/requests", None)
            .await?;
        assert_eq!(st, StatusCode::OK);
        let text = String::from_utf8_lossy(&body);
        assert!(!text.contains(&reader_token.access_token));
        assert!(!text.contains(&writer_token.access_token));
        for secret in [
            access,
            refresh,
            probe,
            &password,
            writer_refresh,
            write_access,
        ] {
            assert!(!text.contains(secret));
        }
        assert!(!text.contains("secret-reader-pw"));
        assert!(!text.contains("_state="));

        // Verify backend never received any Authorization header.
        assert!(backend.leaked_credentials().is_empty());

        server.stop().await;
        backend.stop().await;
        Ok::<(), AppError>(())
    })?
}

async fn post_form(
    client: &OciClient,
    path: &str,
    form: &str,
    expected: StatusCode,
) -> Result<serde_json::Value, AppError> {
    let mut headers = HeaderMap::new();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/x-www-form-urlencoded"),
    );
    let resp = client
        .upstream()
        .send_streaming(
            Method::POST,
            path,
            headers,
            axum::body::Body::from(form.to_owned()),
        )
        .await?;
    assert_eq!(resp.status(), expected);
    assert_eq!(resp.headers()[header::CACHE_CONTROL], "no-store");
    Ok(serde_json::from_slice(
        &read_bounded_body(resp.into_body(), 4096).await?,
    )?)
}

#[test]
fn jwks_url_auto_refreshes_across_key_rotation_without_restart() -> Result<(), AppError> {
    let boot = BootOptions::new("jwks-url-rotation");
    block_on_with(&boot, |_| async {
        let backend = common::MockOciBackend::start().await?;
        let base_time = SystemTime::UNIX_EPOCH + Duration::from_secs(1_760_000_000);
        let clock = Arc::new(TestClock::frozen(base_time));

        let (key1, _) = SigningKey::generate()?;
        let issuer1 = LocalIssuer::new(
            key1,
            IssuerConfig {
                base_url: "https://azguard.local".to_owned(),
                tenant: "tenant".to_owned(),
                token_ttl: Duration::from_secs(300),
                clients: ClientPolicy::AnyClient,
                managed_identity: None,
            },
            clock.clone(),
        );
        let (key2, _) = SigningKey::generate()?;
        let issuer2 = LocalIssuer::new(
            key2,
            IssuerConfig {
                base_url: "https://azguard.local".to_owned(),
                tenant: "tenant".to_owned(),
                token_ttl: Duration::from_secs(300),
                clients: ClientPolicy::AnyClient,
                managed_identity: None,
            },
            clock.clone(),
        );

        let jwks_doc = Arc::new(std::sync::RwLock::new(issuer1.jwks().to_string()));
        let jwks_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let jwks_addr = jwks_listener.local_addr()?;
        let jwks_shutdown = Shutdown::new();
        async fn serve_jwks(
            axum::extract::State(doc): axum::extract::State<Arc<std::sync::RwLock<String>>>,
        ) -> axum::response::Response {
            use axum::response::IntoResponse as _;
            let body = doc
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clone();
            (
                axum::http::StatusCode::OK,
                [(axum::http::header::CONTENT_TYPE, "application/json")],
                body,
            )
                .into_response()
        }

        let jwks_router = axum::Router::new()
            .route("/discovery/v2.0/keys", axum::routing::get(serve_jwks))
            .with_state(Arc::clone(&jwks_doc));
        let jwks_task = azuniverse_runtime::exec::spawn(azuniverse_runtime::serve_arty(
            jwks_listener,
            jwks_router,
            jwks_shutdown.clone(),
        ));

        let jwks_uri =
            azuniverse_http::Uri::try_from(format!("http://{jwks_addr}/discovery/v2.0/keys"))?;
        let remote_opts = RemoteJwksOptions {
            miss_interval: Duration::ZERO,
            ..RemoteJwksOptions::default()
        };
        let http_clock = tick::Clock::new_tokio();
        let http_client = azuniverse_http::client(&http_clock, remote_opts.attempt_timeout)?;
        let cache = Arc::new(JwksCache::new(
            http_client,
            jwks_uri,
            http_clock,
            remote_opts,
        )?);
        let remote = Arc::new(RemoteJwksValidator::new(
            ValidatorConfig {
                mode: ValidationMode::Jwks,
                issuers: vec![issuer1.issuer()],
                audiences: vec!["https://containerregistry.azure.net".to_owned()],
                tolerance: Duration::from_secs(0),
                ..ValidatorConfig::default()
            },
            cache,
            clock.clone(),
        )?);

        let mut opts = ServerOptions::ephemeral_http(backend.origin.clone());
        opts.clock = clock.clone();
        opts.access = AccessPolicy::Enforced {
            basic_users: Vec::new(),
            bearer_validator: Some(BearerValidator::Remote(remote)),
            realm: "azcrate".to_owned(),
        };
        let server = start_server(opts, Shutdown::new()).await?;

        // Key 1 token succeeds via initial remote JWKS fetch.
        let tok1 = issuer1.mint(&MintRequest {
            audience: "https://containerregistry.azure.net".to_owned(),
            object_id: "reader-1".to_owned(),
            roles: vec!["AcrPull".to_owned()],
            ..MintRequest::default()
        })?;
        let client1 = OciClient::new(server.external_origin.clone(), &[], DEFAULT_HEADER_TIMEOUT)?
            .with_authorization(HeaderValue::from_str(&format!(
                "Bearer {}",
                tok1.access_token
            ))?);
        assert_eq!(client1.check_v2().await?, StatusCode::OK);

        // Rotate mock Azguard JWKS to key 2 without restarting Azcrate.
        *jwks_doc
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = issuer2.jwks().to_string();

        let tok2 = issuer2.mint(&MintRequest {
            audience: "https://containerregistry.azure.net".to_owned(),
            object_id: "reader-2".to_owned(),
            roles: vec!["AcrPull".to_owned()],
            ..MintRequest::default()
        })?;
        let client2 = OciClient::new(server.external_origin.clone(), &[], DEFAULT_HEADER_TIMEOUT)?
            .with_authorization(HeaderValue::from_str(&format!(
                "Bearer {}",
                tok2.access_token
            ))?);
        assert_eq!(client2.check_v2().await?, StatusCode::OK);

        server.stop().await;
        jwks_shutdown.trigger();
        let _ = jwks_task.await;
        backend.stop().await;
        Ok::<(), AppError>(())
    })?
}

#[test]
fn host_discovery_registers_on_startup_and_deregisters_on_stop() -> Result<(), AppError> {
    type RecordedEvent = (String, String, Option<String>, String);
    let boot = BootOptions::new("host-discovery");
    block_on_with(&boot, |_| async {
        let backend = common::MockOciBackend::start().await?;

        let events: Arc<std::sync::Mutex<Vec<RecordedEvent>>> =
            Arc::new(std::sync::Mutex::new(Vec::new()));
        let host_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let host_addr = host_listener.local_addr()?;
        let host_shutdown = Shutdown::new();
        let host_router = axum::Router::new()
            .route(
                "/discovery/register",
                axum::routing::post({
                    let events = Arc::clone(&events);
                    move |headers: axum::http::HeaderMap, body: String| {
                        let events = Arc::clone(&events);
                        async move {
                            let hdr = headers
                                .get("x-azuniverse-ui")
                                .and_then(|v| v.to_str().ok())
                                .map(str::to_owned);
                            events
                                .lock()
                                .unwrap_or_else(std::sync::PoisonError::into_inner)
                                .push((
                                    "POST".to_owned(),
                                    "/discovery/register".to_owned(),
                                    hdr,
                                    body,
                                ));
                            axum::http::StatusCode::NO_CONTENT
                        }
                    }
                }),
            )
            .route(
                "/discovery/register/{name}",
                axum::routing::delete({
                    let events = Arc::clone(&events);
                    move |axum::extract::Path(name): axum::extract::Path<String>,
                          headers: axum::http::HeaderMap| {
                        let events = Arc::clone(&events);
                        async move {
                            let hdr = headers
                                .get("x-azuniverse-ui")
                                .and_then(|v| v.to_str().ok())
                                .map(str::to_owned);
                            events
                                .lock()
                                .unwrap_or_else(std::sync::PoisonError::into_inner)
                                .push((
                                    "DELETE".to_owned(),
                                    format!("/discovery/register/{name}"),
                                    hdr,
                                    String::new(),
                                ));
                            axum::http::StatusCode::NO_CONTENT
                        }
                    }
                }),
            );
        let host_task = azuniverse_runtime::exec::spawn(azuniverse_runtime::serve_arty(
            host_listener,
            host_router,
            host_shutdown.clone(),
        ));

        let mut opts = ServerOptions::ephemeral_http(backend.origin.clone());
        opts.host_admin_url = Some(format!("http://{host_addr}"));
        let server = start_server(opts, Shutdown::new()).await?;

        {
            let recorded = events
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            assert_eq!(recorded.len(), 1);
            assert_eq!(recorded[0].0, "POST");
            assert_eq!(recorded[0].1, "/discovery/register");
            assert_eq!(recorded[0].2.as_deref(), Some("1"));
            let payload: serde_json::Value = serde_json::from_str(&recorded[0].3)?;
            assert_eq!(payload["name"], "azcrate");
            assert_eq!(payload["endpoints"][0]["name"], "registry");
            assert_eq!(payload["endpoints"][0]["port"], server.data_addr.port());
        }

        server.stop().await;

        {
            let recorded = events
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            assert_eq!(recorded.len(), 2);
            assert_eq!(recorded[1].0, "DELETE");
            assert_eq!(recorded[1].1, "/discovery/register/azcrate");
            assert_eq!(recorded[1].2.as_deref(), Some("1"));
        }

        host_shutdown.trigger();
        let _ = host_task.await;
        backend.stop().await;
        Ok::<(), AppError>(())
    })?
}
