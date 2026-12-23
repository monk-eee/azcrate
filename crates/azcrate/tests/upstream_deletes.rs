//! Requests that remove stored content stay away from the upstream unless allowed.

mod common;

use azcrate::access::{AccessPolicy, BasicCredential};
use azcrate::oci_client::OciClient;
use azcrate::upstream::{DEFAULT_HEADER_TIMEOUT, read_bounded_body};
use azcrate::{ServerOptions, start_server};
use azcrate_oci::access::RegistryRole;
use azuniverse_runtime::Shutdown;
use azuniverse_runtime::boot::{BootOptions, block_on_with};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use ohno::AppError;
use serde_json::Value;

const DIGEST: &str = "sha256:44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a";
const UPLOAD: &str = "/v2/demo/app/blobs/uploads/";

fn admin_only() -> AccessPolicy {
    AccessPolicy::Enforced {
        basic_users: vec![BasicCredential::new(
            "admin",
            "local-only",
            RegistryRole::Admin,
        )],
        bearer_validator: None,
        realm: "azcrate".to_owned(),
    }
}

/// Sends `method path` with admin credentials and returns the status, body and what the
/// upstream received.
async fn exchange(
    options: ServerOptions,
    backend: &common::MockOciBackend,
    requests: &[(Method, String)],
) -> Result<Vec<(StatusCode, String, Vec<String>)>, AppError> {
    let server = start_server(options, Shutdown::new()).await?;
    let client = OciClient::new(server.external_origin.clone(), &[], DEFAULT_HEADER_TIMEOUT)?;
    let mut headers = HeaderMap::new();
    let credentials = format!("Basic {}", STANDARD.encode("admin:local-only"));
    headers.insert(header::AUTHORIZATION, HeaderValue::from_str(&credentials)?);
    let _ = backend.take_requests();

    let mut out = Vec::new();
    for (method, path) in requests {
        let response = client
            .upstream()
            .send_streaming(
                method.clone(),
                path,
                headers.clone(),
                axum::body::Body::empty(),
            )
            .await?;
        let status = response.status();
        let body = read_bounded_body(response.into_body(), 4096).await?;
        out.push((
            status,
            String::from_utf8_lossy(&body).into_owned(),
            backend.take_requests(),
        ));
    }
    server.stop().await;
    Ok(out)
}

#[test]
fn deletes_stay_local_by_default_with_and_without_auth() -> Result<(), AppError> {
    block_on_with(&BootOptions::new("deletes-refused"), |_| async {
        let backend = common::MockOciBackend::start().await?;
        let deletes = [
            (Method::DELETE, format!("/v2/demo/app/manifests/{DIGEST}")),
            (Method::DELETE, "/v2/demo/app/manifests/1.0.0".to_owned()),
            (Method::DELETE, format!("/v2/demo/app/blobs/{DIGEST}")),
            (Method::DELETE, format!("{UPLOAD}../{DIGEST}")),
        ];
        for access in [AccessPolicy::Anonymous, admin_only()] {
            let mut options = ServerOptions::ephemeral_http(backend.origin.clone());
            options.access = access;
            for (status, body, forwarded) in exchange(options, &backend, &deletes).await? {
                assert_eq!(status, StatusCode::METHOD_NOT_ALLOWED, "{body}");
                // The Azuniverse 0.3.3 Registry Explorer shows the first 200 bytes.
                assert!(
                    body.get(..200)
                        .is_some_and(|start| start.contains("--allow-upstream-deletes")),
                    "{body}"
                );
                let body: Value = serde_json::from_str(&body)?;
                assert_eq!(body["errors"][0]["code"], "UNSUPPORTED");
                let message = body["errors"][0]["message"].as_str().unwrap_or_default();
                assert!(message.contains("can't be undone"), "{message}");
                assert!(
                    message.contains("AZCRATE_ALLOW_UPSTREAM_DELETES=true"),
                    "{message}"
                );
                assert_eq!(forwarded, Vec::<String>::new());
            }
        }
        backend.stop().await;
        Ok::<(), AppError>(())
    })?
}

#[test]
fn allowed_deletes_reach_the_upstream_once() -> Result<(), AppError> {
    block_on_with(&BootOptions::new("deletes-allowed"), |_| async {
        let backend = common::MockOciBackend::start().await?;
        let path = format!("/v2/demo/app/manifests/{DIGEST}");
        let mut options = ServerOptions::ephemeral_http(backend.origin.clone());
        options.allow_upstream_deletes = true;
        let replies = exchange(options, &backend, &[(Method::DELETE, path.clone())]).await?;
        assert_eq!(replies[0].0, StatusCode::ACCEPTED);
        assert_eq!(replies[0].2, [format!("DELETE {path}")]);
        assert!(backend.leaked_credentials().is_empty());
        backend.stop().await;
        Ok::<(), AppError>(())
    })?
}

#[test]
fn pushes_and_upload_cancellation_need_no_setting() -> Result<(), AppError> {
    block_on_with(&BootOptions::new("deletes-push"), |_| async {
        let backend = common::MockOciBackend::start().await?;
        let options = ServerOptions::ephemeral_http(backend.origin.clone());
        let cancel = format!("{UPLOAD}upload-1?_state=opaque%2Btoken");
        let replies = exchange(
            options,
            &backend,
            &[
                (Method::POST, UPLOAD.to_owned()),
                (Method::DELETE, cancel),
                (Method::PUT, "/v2/demo/app/manifests/1.0.0".to_owned()),
            ],
        )
        .await?;
        let statuses: Vec<_> = replies.iter().map(|(status, ..)| *status).collect();
        assert_eq!(
            statuses,
            [
                StatusCode::ACCEPTED,
                StatusCode::NO_CONTENT,
                StatusCode::CREATED
            ]
        );
        assert!(replies.iter().all(|(_, _, forwarded)| forwarded.len() == 1));
        backend.stop().await;
        Ok::<(), AppError>(())
    })?
}
