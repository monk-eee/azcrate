//! ACR lists are complete, or an error says that they are not.

mod common;

use azcrate::oci_client::OciClient;
use azcrate::upstream::DEFAULT_HEADER_TIMEOUT;
use azcrate::{ServerOptions, start_server};
use azuniverse_runtime::Shutdown;
use azuniverse_runtime::boot::{BootOptions, block_on_with};
use http::{Method, StatusCode};
use ohno::AppError;
use serde_json::Value;

/// More upstream pages than the 100 that Azcrate used to read.
const REPOSITORIES: usize = 120;

async fn get(client: &OciClient, path: &str) -> Result<(StatusCode, Value), AppError> {
    let (status, _, body) = client
        .upstream()
        .get_bounded(Method::GET, path, None)
        .await?;
    Ok((status, serde_json::from_slice(&body)?))
}

fn len(body: &Value, key: &str) -> usize {
    body[key].as_array().map_or(0, Vec::len)
}

#[test]
fn every_upstream_page_is_listed() -> Result<(), AppError> {
    block_on_with(&BootOptions::new("acr-lists-complete"), |_| async {
        let backend = common::MockOciBackend::start().await?;
        backend.add_tags((0..REPOSITORIES).map(|n| (format!("demo/r{n:03}"), "1".to_owned())));
        backend.add_tags((0..5).map(|n| ("demo/tags".to_owned(), format!("v{n}"))));
        backend.split_lists(1, false);
        let server = start_server(
            ServerOptions::ephemeral_http(backend.origin.clone()),
            Shutdown::new(),
        )
        .await?;
        let client = OciClient::new(server.external_origin.clone(), &[], DEFAULT_HEADER_TIMEOUT)?;

        let (status, body) = get(&client, "/acr/v1/_catalog?n=1000").await?;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(len(&body, "repositories"), REPOSITORIES + 1);
        let (status, body) = get(&client, "/acr/v1/demo/tags/_tags").await?;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(len(&body, "tags"), 5, "{body}");
        let (status, body) = get(&client, "/acr/v1/demo/tags/_manifests").await?;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(len(&body, "manifests"), 5, "{body}");

        server.stop().await;
        backend.stop().await;
        Ok::<(), AppError>(())
    })?
}

/// Reads the whole catalogue as an SDK does, 100 names at a time, and returns the names and
/// how many requests that took upstream.
async fn read_catalogue(
    backend: &common::MockOciBackend,
) -> Result<(Vec<String>, usize), AppError> {
    let server = start_server(
        ServerOptions::ephemeral_http(backend.origin.clone()),
        Shutdown::new(),
    )
    .await?;
    let client = OciClient::new(server.external_origin.clone(), &[], DEFAULT_HEADER_TIMEOUT)?;
    let _ = backend.take_requests();
    let mut names = Vec::new();
    let mut next = Some("/acr/v1/_catalog?n=100".to_owned());
    while let Some(path) = next {
        let (status, headers, body) = client
            .upstream()
            .get_bounded(Method::GET, &path, None)
            .await?;
        assert_eq!(status, StatusCode::OK);
        let body: Value = serde_json::from_slice(&body)?;
        for name in body["repositories"].as_array().into_iter().flatten() {
            names.push(name.as_str().unwrap_or_default().to_owned());
        }
        assert!(names.len() <= CATALOGUE, "the list does not end");
        next = headers
            .get(http::header::LINK)
            .and_then(|link| link.to_str().ok())
            .and_then(|link| link.strip_prefix('<')?.split_once('>'))
            .map(|(path, _)| path.to_owned());
    }
    let requests = backend.take_requests().len();
    server.stop().await;
    Ok((names, requests))
}

const CATALOGUE: usize = 2_000;

#[test]
fn a_client_reads_a_large_catalogue_about_once() -> Result<(), AppError> {
    block_on_with(&BootOptions::new("acr-lists-large"), |_| async {
        let backend = common::MockOciBackend::start().await?;
        backend.add_tags((0..CATALOGUE).map(|n| (format!("demo/r{n:05}"), "1".to_owned())));
        backend.split_lists(100, false);
        let (names, requests) = read_catalogue(&backend).await?;
        assert!(names.is_sorted_by(|a, b| a < b));
        assert_eq!(names.len(), CATALOGUE);
        // Each client page may look one upstream page ahead.
        assert!(requests <= 2 * CATALOGUE / 100, "{requests} requests");

        // An upstream that ignores `last` still gives every name once.
        backend.use_own_page_tokens();
        let (names, _) = read_catalogue(&backend).await?;
        assert!(names.is_sorted_by(|a, b| a < b));
        assert_eq!(names.len(), CATALOGUE);
        backend.stop().await;
        Ok::<(), AppError>(())
    })?
}

#[test]
fn an_incomplete_list_is_an_error() -> Result<(), AppError> {
    block_on_with(&BootOptions::new("acr-lists-incomplete"), |_| async {
        let backend = common::MockOciBackend::start().await?;
        backend.add_tags((0..3).map(|n| ("demo/tags".to_owned(), format!("v{n}"))));
        backend.add_tags([("demo/other".to_owned(), "1".to_owned())]);
        let server = start_server(
            ServerOptions::ephemeral_http(backend.origin.clone()),
            Shutdown::new(),
        )
        .await?;
        let client = OciClient::new(server.external_origin.clone(), &[], DEFAULT_HEADER_TIMEOUT)?;

        // One tag can't be looked up: it exists, so it must not be left out or called unknown.
        backend.fail_reference("v1");
        for path in [
            "/acr/v1/demo/tags/_tags",
            "/acr/v1/demo/tags/_tags/v1",
            "/acr/v1/demo/tags/_manifests",
        ] {
            let (status, body) = get(&client, path).await?;
            assert_eq!(status, StatusCode::BAD_GATEWAY, "{path}: {body}");
            let message = body["errors"][0]["message"].as_str().unwrap_or_default();
            assert!(message.contains("'v1'"), "{path}: {message}");
        }
        // A manifest that can't be read is named too.
        let (_, tag) = get(&client, "/acr/v1/demo/tags/_tags/v0").await?;
        let digest = tag["tag"]["digest"].as_str().unwrap_or_default().to_owned();
        backend.fail_reference(&digest);
        let (status, body) = get(&client, "/acr/v1/demo/tags/_manifests").await?;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
        let message = body["errors"][0]["message"].as_str().unwrap_or_default();
        assert!(message.contains(&digest), "{message}");

        let (status, _) = get(&client, "/acr/v1/demo/tags/_tags/missing").await?;
        assert_eq!(status, StatusCode::NOT_FOUND);

        backend.split_lists(1, true);
        for path in ["/acr/v1/_catalog", "/acr/v1/demo/tags/_tags"] {
            let (status, body) = get(&client, path).await?;
            assert_eq!(status, StatusCode::BAD_GATEWAY, "{path}: {body}");
            let message = body["errors"][0]["message"].as_str().unwrap_or_default();
            assert!(message.contains("can't be completed"), "{path}: {message}");
        }

        server.stop().await;
        backend.stop().await;
        Ok::<(), AppError>(())
    })?
}
