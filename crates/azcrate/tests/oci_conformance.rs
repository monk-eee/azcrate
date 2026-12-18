//! Step A + M1 OCI Distribution conformance tests (`verify_round_trip`).
//!
//! Runs offline against the in-process OCI backend through the Azcrate facade,
//! and also supports running the exact same round-trip against a live pinned
//! Distribution registry when `AZCRATE_LIVE_REGISTRY` is set (used in CI).

mod common;

use azcrate::oci_client::{OciClient, OciClientError};
use azcrate::upstream::DEFAULT_HEADER_TIMEOUT;
use azcrate::{ServerOptions, start_server};
use azcrate_oci::oci::{
    MEDIA_TYPE_DOCKER_MANIFEST_V2, MEDIA_TYPE_OCI_INDEX, Origin, sha256_digest,
};
use azcrate_oci::seed::{EMPTY_CONFIG_BYTES, build_oci_artifact_manifest};
use azuniverse_runtime::Shutdown;
use azuniverse_runtime::boot::{BootOptions, block_on_with};
use bytes::Bytes;
use http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use ohno::AppError;
use serde_json::json;

/// Core OCI round-trip conformance fixture used against both bare backends and Azcrate.
///
/// Proves:
/// 1. `GET /v2/` readiness check
/// 2. Nested repository push (`demo/tools/bundle:1.0.0`) with monolithic & chunked uploads
/// 3. Tag resolution to immutable digest and exact byte-for-byte pull
/// 4. Moving tag `1.0.0` to v2 without changing an earlier digest pull
/// 5. OCI image index and Docker v2 schema 2 media-type & byte fidelity + HEAD semantics
/// 6. Range downloads (`206 Partial Content`, `416 Range Not Satisfiable`)
/// 7. Negative cases: missing tag (`404`), corrupted digest upload (`400`)
async fn verify_round_trip(origin: Origin, repo: &str) -> Result<(), AppError> {
    let client = OciClient::new(origin, &[], DEFAULT_HEADER_TIMEOUT)?;

    assert_eq!(client.check_v2().await?, StatusCode::OK);

    // Push v1 synthetic tool bundle (monolithic upload).
    let v1_bytes = Bytes::from_static(b"synthetic-tool-bundle-v1-0123456789abcdef");
    let v1_manifest = build_oci_artifact_manifest(
        &v1_bytes,
        "application/vnd.example.tool.v1+tar",
        Some("application/vnd.example.tool.v1"),
        "tool.tar",
    );
    client
        .push_blob_if_missing(repo, Bytes::from_static(EMPTY_CONFIG_BYTES))
        .await?;
    client.push_blob_if_missing(repo, v1_bytes.clone()).await?;
    let digest_v1 = client
        .put_manifest(
            repo,
            "1.0.0",
            &v1_manifest.media_type,
            Bytes::from(v1_manifest.bytes.clone()),
        )
        .await?;
    assert_eq!(digest_v1, v1_manifest.manifest_digest);

    // Resolve tag -> digest and verify exact bytes.
    let resolved_v1 = client.resolve_manifest_digest(repo, "1.0.0").await?;
    assert_eq!(resolved_v1.as_deref(), Some(digest_v1.as_str()));
    let pulled_v1_blob = client.get_blob(repo, &v1_manifest.layer_digest).await?;
    assert_eq!(pulled_v1_blob, v1_bytes);

    // Push v2 using chunked PATCH upload and move tag 1.0.0 -> v2.
    let v2_chunk_a = Bytes::from_static(b"synthetic-tool-bundle-v2-part-one-");
    let v2_chunk_b = Bytes::from_static(b"part-two-9876543210");
    let mut v2_full = Vec::new();
    v2_full.extend_from_slice(&v2_chunk_a);
    v2_full.extend_from_slice(&v2_chunk_b);
    let v2_digest = sha256_digest(&v2_full);
    client
        .push_blob_chunked(repo, &[v2_chunk_a, v2_chunk_b], &v2_digest)
        .await?;
    let v2_manifest = build_oci_artifact_manifest(
        &v2_full,
        "application/vnd.example.tool.v1+tar",
        Some("application/vnd.example.tool.v1"),
        "tool.tar",
    );
    let digest_v2 = client
        .put_manifest(
            repo,
            "1.0.0",
            &v2_manifest.media_type,
            Bytes::from(v2_manifest.bytes.clone()),
        )
        .await?;
    assert_ne!(digest_v1, digest_v2);

    // Re-resolving moved tag gives v2, while pulling old digest still returns exact v1 bytes!
    assert_eq!(
        client
            .resolve_manifest_digest(repo, "1.0.0")
            .await?
            .as_deref(),
        Some(digest_v2.as_str())
    );
    let old_manifest = client.get_manifest(repo, &digest_v1, None).await?;
    assert_eq!(old_manifest.bytes.as_ref(), v1_manifest.bytes.as_slice());
    assert_eq!(
        client.get_blob(repo, &v1_manifest.layer_digest).await?,
        v1_bytes
    );

    // Docker v2 schema 2 manifest and OCI image index media-type preservation.
    let docker_manifest = serde_json::to_vec(&json!({
        "schemaVersion": 2,
        "mediaType": MEDIA_TYPE_DOCKER_MANIFEST_V2,
        "config": {
            "mediaType": "application/vnd.docker.container.image.v1+json",
            "size": EMPTY_CONFIG_BYTES.len(),
            "digest": sha256_digest(EMPTY_CONFIG_BYTES),
        },
        "layers": [{
            "mediaType": "application/vnd.docker.image.rootfs.diff.tar.gzip",
            "size": v1_bytes.len(),
            "digest": v1_manifest.layer_digest,
        }]
    }))?;
    let docker_digest = client
        .put_manifest(
            repo,
            "docker-v2",
            MEDIA_TYPE_DOCKER_MANIFEST_V2,
            Bytes::from(docker_manifest.clone()),
        )
        .await?;
    let fetched_docker = client
        .get_manifest(repo, "docker-v2", Some(MEDIA_TYPE_DOCKER_MANIFEST_V2))
        .await?;
    assert_eq!(fetched_docker.media_type, MEDIA_TYPE_DOCKER_MANIFEST_V2);
    assert_eq!(fetched_docker.bytes.as_ref(), docker_manifest.as_slice());

    let oci_index = serde_json::to_vec(&json!({
        "schemaVersion": 2,
        "mediaType": MEDIA_TYPE_OCI_INDEX,
        "manifests": [{
            "mediaType": MEDIA_TYPE_DOCKER_MANIFEST_V2,
            "size": docker_manifest.len(),
            "digest": docker_digest,
            "platform": { "architecture": "amd64", "os": "linux" }
        }]
    }))?;
    client
        .put_manifest(
            repo,
            "multi-arch",
            MEDIA_TYPE_OCI_INDEX,
            Bytes::from(oci_index.clone()),
        )
        .await?;
    let fetched_index = client
        .get_manifest(repo, "multi-arch", Some(MEDIA_TYPE_OCI_INDEX))
        .await?;
    assert_eq!(fetched_index.media_type, MEDIA_TYPE_OCI_INDEX);
    assert_eq!(fetched_index.bytes.as_ref(), oci_index.as_slice());

    // Tag listing includes pushed tags.
    let tags = client.list_tags(repo).await?;
    assert!(tags.contains(&"1.0.0".to_owned()));
    assert!(tags.contains(&"docker-v2".to_owned()));
    assert!(tags.contains(&"multi-arch".to_owned()));

    // Range request (206 Partial Content) and out-of-bounds range (416).
    let mut range_headers = HeaderMap::new();
    range_headers.insert(header::RANGE, HeaderValue::from_static("bytes=0-8"));
    let partial = client
        .upstream()
        .send_streaming(
            Method::GET,
            &format!("/v2/{repo}/blobs/{}", v1_manifest.layer_digest),
            range_headers,
            axum::body::Body::empty(),
        )
        .await?;
    assert_eq!(partial.status(), StatusCode::PARTIAL_CONTENT);
    let partial_bytes = azcrate::upstream::read_bounded_body(partial.into_body(), 1024).await?;
    assert_eq!(partial_bytes.as_ref(), b"synthetic");

    let mut bad_range = HeaderMap::new();
    bad_range.insert(
        header::RANGE,
        HeaderValue::from_static("bytes=99999-100000"),
    );
    let oob = client
        .upstream()
        .send_streaming(
            Method::GET,
            &format!("/v2/{repo}/blobs/{}", v1_manifest.layer_digest),
            bad_range,
            axum::body::Body::empty(),
        )
        .await?;
    assert_eq!(oob.status(), StatusCode::RANGE_NOT_SATISFIABLE);

    // Negative cases: missing tag -> None (404), corrupted blob digest upload -> 400.
    assert_eq!(
        client
            .resolve_manifest_digest(repo, "does-not-exist")
            .await?,
        None
    );
    let corrupted_err = client
        .push_blob_monolithic(
            repo,
            Bytes::from_static(b"actual-bytes"),
            "sha256:0000000000000000000000000000000000000000000000000000000000000000",
        )
        .await;
    assert!(matches!(
        corrupted_err,
        Err(OciClientError::HttpStatus {
            status: StatusCode::BAD_REQUEST,
            ..
        })
    ));

    Ok(())
}

#[test]
fn oci_round_trip_and_proxy_security_through_azcrate_facade() -> Result<(), AppError> {
    let boot = BootOptions::new("oci-conformance");
    block_on_with(&boot, |_| async {
        let backend = common::MockOciBackend::start().await?;
        let server = start_server(
            ServerOptions::ephemeral_http(backend.origin.clone()),
            Shutdown::new(),
        )
        .await?;

        // Run complete OCI conformance suite through Azcrate.
        verify_round_trip(server.external_origin.clone(), "demo/tools/bundle").await?;

        // Verify Azcrate never leaks backend origin in Location headers and rejects untrusted redirects.
        let client = OciClient::new(server.external_origin.clone(), &[], DEFAULT_HEADER_TIMEOUT)?;
        let evil = client
            .upstream()
            .send_streaming(
                Method::GET,
                "/v2/test/evil-redirect",
                HeaderMap::new(),
                axum::body::Body::empty(),
            )
            .await?;
        assert_eq!(evil.status(), StatusCode::BAD_GATEWAY);

        // Verify client Authorization and Cookie headers are never forwarded to the private backend.
        let mut cred_headers = HeaderMap::new();
        cred_headers.insert(
            header::AUTHORIZATION,
            HeaderValue::from_static("Bearer secret-token-must-not-leak"),
        );
        cred_headers.insert(header::COOKIE, HeaderValue::from_static("session=secret"));
        let _ = client
            .upstream()
            .send_streaming(Method::GET, "/v2/", cred_headers, axum::body::Body::empty())
            .await?;
        assert!(
            backend.leaked_credentials().is_empty(),
            "credentials leaked to backend: {:?}",
            backend.leaked_credentials()
        );

        server.stop().await;
        backend.stop().await;
        Ok::<(), AppError>(())
    })?
}

#[test]
fn live_distribution_backend_and_facade_conformance_when_configured() -> Result<(), AppError> {
    let Ok(live_url) = std::env::var("AZCRATE_LIVE_REGISTRY") else {
        return Ok(());
    };
    let live_origin = Origin::parse(&live_url)?;
    let boot = BootOptions::new("oci-live-conformance");
    block_on_with(&boot, |_| async move {
        // 1. Direct backend control round-trip.
        verify_round_trip(live_origin.clone(), "ci/control/tool").await?;

        // 2. Same round-trip through Azcrate facade!
        let server =
            start_server(ServerOptions::ephemeral_http(live_origin), Shutdown::new()).await?;
        verify_round_trip(server.external_origin.clone(), "ci/facade/tool").await?;

        // 3. Verify ACR APIs work through Azcrate against live Distribution!
        let client = OciClient::new(server.external_origin.clone(), &[], DEFAULT_HEADER_TIMEOUT)?;
        let (status, _, body) = client
            .upstream()
            .get_bounded(Method::GET, "/acr/v1/_catalog?api-version=2021-07-01", None)
            .await?;
        assert_eq!(status, StatusCode::OK);
        let catalog: serde_json::Value = serde_json::from_slice(&body)?;
        let repos = catalog["repositories"]
            .as_array()
            .ok_or_else(|| AppError::new("missing repositories"))?;
        assert!(repos.iter().any(|v| v.as_str() == Some("ci/facade/tool")));

        server.stop().await;
        Ok::<(), AppError>(())
    })?
}
