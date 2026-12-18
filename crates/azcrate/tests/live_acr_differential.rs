//! Offline structural differential replay against the archived sanitized live
//! Azure Container Registry (Basic) wire recording (`tests/differential/evidence/azure-acr-live.json`).
//!
//! Pushes the exact OCI config/layer/manifest fixture recorded against live ACR
//! through the real Azcrate server (`start_server` + in-process `MockOciBackend`)
//! and compares HTTP status codes, OCI error codes, digests, and `/acr/v1/*`
//! JSON shapes directly against the live Azure recording.

mod common;

use azcrate::access::{AccessPolicy, BasicCredential};
use azcrate::oci_client::OciClient;
use azcrate::upstream::DEFAULT_HEADER_TIMEOUT;
use azcrate::{ServerOptions, start_server};
use azcrate_oci::access::RegistryRole;
use azcrate_oci::oci::sha256_digest;
use azuniverse_runtime::Shutdown;
use azuniverse_runtime::boot::{BootOptions, block_on_with};
use bytes::Bytes;
use http::{Method, StatusCode, header};
use ohno::AppError;
use serde_json::Value;

const LIVE_ACR_EVIDENCE: &str =
    include_str!("../../../tests/differential/evidence/azure-acr-live.json");

#[test]
fn azcrate_matches_archived_live_azure_acr_wire_contract() -> Result<(), AppError> {
    let evidence: Value = serde_json::from_str(LIVE_ACR_EVIDENCE)?;
    let captures = &evidence["captures"];

    // Exact config & layer bytes pushed to live ACR Basic during capture (produces identical SHA-256 digests).
    let config_bytes = Bytes::from_static(
        br#"{"architecture": "amd64", "os": "linux", "rootfs": {"type": "layers", "diff_ids": []}}"#,
    );
    let layer_bytes = Bytes::from_static(b"synthetic-azcrate-live-acr-layer-fixture\n");
    let config_digest = sha256_digest(&config_bytes);
    let layer_digest = sha256_digest(&layer_bytes);

    // Sanity-check our fixture matches the exact digests returned by live Azure ACR Basic.
    assert_eq!(
        config_digest,
        captures["oci_blob_upload"]["config_headers"]["docker-content-digest"]
            .as_str()
            .unwrap_or_default()
    );
    assert_eq!(
        layer_digest,
        captures["oci_blob_upload"]["layer_headers"]["docker-content-digest"]
            .as_str()
            .unwrap_or_default()
    );

    let manifest_bytes = Bytes::from(format!(
        r#"{{"schemaVersion": 2, "mediaType": "application/vnd.oci.image.manifest.v1+json", "config": {{"mediaType": "application/vnd.oci.image.config.v1+json", "digest": "{config_digest}", "size": {}}}, "layers": [{{"mediaType": "application/vnd.oci.image.layer.v1.tar", "digest": "{layer_digest}", "size": {}}}]}}"#,
        config_bytes.len(),
        layer_bytes.len()
    ));
    let manifest_digest = sha256_digest(&manifest_bytes);
    assert_eq!(
        manifest_digest,
        captures["oci_put_manifest"]["headers"]["docker-content-digest"]
            .as_str()
            .unwrap_or_default()
    );

    let boot = BootOptions::new("azcrate-live-acr-diff");
    block_on_with(&boot, |_| async {
        let backend = common::MockOciBackend::start().await?;
        let server = start_server(
            ServerOptions::ephemeral_http(backend.origin.clone()),
            Shutdown::new(),
        )
        .await?;
        let client = OciClient::new(server.external_origin.clone(), &[], DEFAULT_HEADER_TIMEOUT)?;

        // 1. /v2/ ping status matches live ACR Basic.
        let ping_st = client.check_v2().await?;
        assert_eq!(
            u64::from(ping_st.as_u16()),
            captures["v2_ping_authorized"]["status"]
                .as_u64()
                .unwrap_or_default()
        );

        // 2. Push config + layer blobs + OCI manifest (`demo/app:v1`).
        client
            .push_blob_if_missing("demo/app", config_bytes.clone())
            .await?;
        client
            .push_blob_if_missing("demo/app", layer_bytes.clone())
            .await?;
        let put_digest = client
            .put_manifest(
                "demo/app",
                "v1",
                "application/vnd.oci.image.manifest.v1+json",
                manifest_bytes.clone(),
            )
            .await?;
        assert_eq!(put_digest, manifest_digest);

        // 3. GET manifest + GET blob match live ACR digest, media type, and exact bytes.
        let got_manifest = client.get_manifest("demo/app", "v1", None).await?;
        assert_eq!(got_manifest.digest, manifest_digest);
        assert_eq!(
            got_manifest.media_type,
            captures["oci_get_manifest_and_blob"]["get_headers"]["content-type"]
                .as_str()
                .unwrap_or_default()
        );
        assert_eq!(got_manifest.bytes, manifest_bytes);
        assert_eq!(
            client.get_blob("demo/app", &layer_digest).await?,
            layer_bytes
        );

        // 4. Missing manifest returns 404 + MANIFEST_UNKNOWN matching live ACR Basic.
        let (st, _, body) = client
            .upstream()
            .get_bounded(
                Method::GET,
                "/v2/demo/app/manifests/does-not-exist",
                Some("application/vnd.oci.image.manifest.v1+json"),
            )
            .await?;
        assert_eq!(
            u64::from(st.as_u16()),
            captures["oci_missing_manifest"]["status"]
                .as_u64()
                .unwrap_or_default()
        );
        let err_json: Value = serde_json::from_slice(&body)?;
        assert_eq!(
            err_json["errors"][0]["code"],
            captures["oci_missing_manifest"]["body"]["errors"][0]["code"]
        );

        // 5. /acr/v1/_catalog matches live ACR Basic repository list.
        let (st, _, body) = client
            .upstream()
            .get_bounded(Method::GET, "/acr/v1/_catalog", None)
            .await?;
        assert_eq!(
            u64::from(st.as_u16()),
            captures["acr_v1_catalog"]["status"]
                .as_u64()
                .unwrap_or_default()
        );
        let catalog: Value = serde_json::from_slice(&body)?;
        assert_eq!(
            catalog["repositories"],
            captures["acr_v1_catalog"]["body"]["repositories"]
        );

        // 6. /acr/v1/demo/app/_tags and /acr/v1/demo/app/_tags/v1 match live ACR schema & digest.
        let (st, _, body) = client
            .upstream()
            .get_bounded(Method::GET, "/acr/v1/demo/app/_tags", None)
            .await?;
        assert_eq!(
            u64::from(st.as_u16()),
            captures["acr_v1_tags"]["list_status"]
                .as_u64()
                .unwrap_or_default()
        );
        let tags_list: Value = serde_json::from_slice(&body)?;
        let live_tags_list = &captures["acr_v1_tags"]["list_body"];
        assert_eq!(tags_list["imageName"], live_tags_list["imageName"]);
        assert_eq!(
            tags_list["tags"][0]["name"],
            live_tags_list["tags"][0]["name"]
        );
        assert_eq!(
            tags_list["tags"][0]["digest"],
            live_tags_list["tags"][0]["digest"]
        );

        let (st, _, body) = client
            .upstream()
            .get_bounded(Method::GET, "/acr/v1/demo/app/_tags/v1", None)
            .await?;
        assert_eq!(
            u64::from(st.as_u16()),
            captures["acr_v1_tags"]["props_status"]
                .as_u64()
                .unwrap_or_default()
        );
        let tag_props: Value = serde_json::from_slice(&body)?;
        let live_tag_props = &captures["acr_v1_tags"]["props_body"];
        assert_eq!(tag_props["imageName"], live_tag_props["imageName"]);
        assert_eq!(tag_props["tag"]["name"], live_tag_props["tag"]["name"]);
        assert_eq!(tag_props["tag"]["digest"], live_tag_props["tag"]["digest"]);

        // 7. /acr/v1/demo/app/_manifests and _manifests/{digest} match live ACR platform, media types & digest.
        let (st, _, body) = client
            .upstream()
            .get_bounded(Method::GET, "/acr/v1/demo/app/_manifests", None)
            .await?;
        assert_eq!(
            u64::from(st.as_u16()),
            captures["acr_v1_manifests"]["list_status"]
                .as_u64()
                .unwrap_or_default()
        );
        let manifests_list: Value = serde_json::from_slice(&body)?;
        let live_manifests = &captures["acr_v1_manifests"]["list_body"];
        assert_eq!(manifests_list["imageName"], live_manifests["imageName"]);
        for field in [
            "digest",
            "architecture",
            "os",
            "mediaType",
            "configMediaType",
            "tags",
        ] {
            assert_eq!(
                manifests_list["manifests"][0][field], live_manifests["manifests"][0][field],
                "manifest list field `{field}` drifted from live ACR Basic"
            );
        }

        let (st, _, body) = client
            .upstream()
            .get_bounded(
                Method::GET,
                &format!("/acr/v1/demo/app/_manifests/{manifest_digest}"),
                None,
            )
            .await?;
        assert_eq!(
            u64::from(st.as_u16()),
            captures["acr_v1_manifests"]["props_status"]
                .as_u64()
                .unwrap_or_default()
        );
        let manifest_props: Value = serde_json::from_slice(&body)?;
        let live_props = &captures["acr_v1_manifests"]["props_body"];
        assert_eq!(manifest_props["imageName"], live_props["imageName"]);
        for field in [
            "digest",
            "architecture",
            "os",
            "mediaType",
            "configMediaType",
            "tags",
        ] {
            assert_eq!(
                manifest_props["manifest"][field], live_props["manifest"][field],
                "manifest props field `{field}` drifted from live ACR Basic"
            );
        }

        server.stop().await;

        // 8. Unauthenticated /v2/ under enforced AccessPolicy matches live ACR 401 + UNAUTHORIZED + WWW-Authenticate.
        let mut auth_opts = ServerOptions::ephemeral_http(backend.origin.clone());
        auth_opts.access = AccessPolicy::Enforced {
            basic_users: vec![BasicCredential::new(
                "reader",
                "local-synthetic-pass",
                RegistryRole::Reader,
            )],
            bearer_validator: None,
            realm: "azcrate".to_owned(),
        };
        let auth_server = start_server(auth_opts, Shutdown::new()).await?;
        let auth_client = OciClient::new(
            auth_server.external_origin.clone(),
            &[],
            DEFAULT_HEADER_TIMEOUT,
        )?;
        let (st, hdrs, body) = auth_client
            .upstream()
            .get_bounded(Method::GET, "/v2/", None)
            .await?;
        assert_eq!(st, StatusCode::UNAUTHORIZED);
        assert_eq!(
            u64::from(st.as_u16()),
            captures["v2_ping_unauthorized"]["status"]
                .as_u64()
                .unwrap_or_default()
        );
        assert!(hdrs.contains_key(header::WWW_AUTHENTICATE));
        let unauth_json: Value = serde_json::from_slice(&body)?;
        assert_eq!(
            unauth_json["errors"][0]["code"],
            captures["v2_ping_unauthorized"]["body"]["errors"][0]["code"]
        );

        auth_server.stop().await;
        backend.stop().await;
        Ok::<(), AppError>(())
    })?
}
