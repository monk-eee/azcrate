//! ACR lists are complete, or an error says that they are not.

mod common;

use azcrate::oci_client::OciClient;
use azcrate::upstream::DEFAULT_HEADER_TIMEOUT;
use azcrate::{ServerOptions, start_server};
use azcrate_oci::oci::{
    MEDIA_TYPE_OCI_EMPTY_CONFIG, MEDIA_TYPE_OCI_MANIFEST, Origin, sha256_digest,
};
use azuniverse_runtime::Shutdown;
use azuniverse_runtime::boot::{BootOptions, block_on_with};
use bytes::Bytes;
use common::ListStyle;
use http::{HeaderMap, Method, StatusCode};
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

// covers: containerregistry ContainerRegistry_GetTags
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

/// Reads every page of a list as an SDK does, by following `Link`. Calls `between` with the
/// last name of each page before it asks for the next one.
async fn read_pages(
    client: &OciClient,
    first_page: &str,
    key: &str,
    mut between: impl AsyncFnMut(&str) -> Result<(), AppError>,
) -> Result<Vec<String>, AppError> {
    let mut names: Vec<String> = Vec::new();
    let mut next = Some(first_page.to_owned());
    let mut pages = 0;
    while let Some(path) = next {
        pages += 1;
        assert!(pages <= 1_000, "{first_page} does not end");
        let (status, headers, body) = client
            .upstream()
            .get_bounded(Method::GET, &path, None)
            .await?;
        let body: Value = serde_json::from_slice(&body)?;
        assert_eq!(status, StatusCode::OK, "{path}: {body}");
        for entry in body[key].as_array().into_iter().flatten() {
            let name = entry.as_str().or_else(|| entry["name"].as_str());
            names.push(name.unwrap_or_default().to_owned());
        }
        next = headers
            .get(http::header::LINK)
            .and_then(|link| link.to_str().ok())
            .and_then(|link| link.strip_prefix('<')?.split_once('>'))
            .map(|(path, _)| path.to_owned());
        if next.is_some()
            && let Some(name) = names.last()
        {
            between(name).await?;
        }
    }
    Ok(names)
}

fn assert_each_once(mut found: Vec<String>, mut expected: Vec<String>, case: &str) {
    found.sort();
    expected.sort();
    assert_eq!(found, expected, "{case}");
}

const CATALOGUE: usize = 2_000;

#[test]
fn a_client_reads_a_large_catalogue_about_once() -> Result<(), AppError> {
    block_on_with(&BootOptions::new("acr-lists-large"), |_| async {
        let backend = common::MockOciBackend::start().await?;
        let expected: Vec<_> = (0..CATALOGUE).map(|n| format!("demo/r{n:05}")).collect();
        backend.add_tags(expected.iter().map(|name| (name.clone(), "1".to_owned())));
        backend.split_lists(100, false);
        let server = start_server(
            ServerOptions::ephemeral_http(backend.origin.clone()),
            Shutdown::new(),
        )
        .await?;
        let client = OciClient::new(server.external_origin.clone(), &[], DEFAULT_HEADER_TIMEOUT)?;
        let _ = backend.take_requests();
        let found = read_pages(
            &client,
            "/acr/v1/_catalog?n=100",
            "repositories",
            async |_| Ok(()),
        )
        .await?;
        let requests = backend.take_requests().len();
        assert_each_once(found, expected, "large catalogue");
        // Each client page may look one upstream page ahead, and the last one checks the start.
        assert!(requests <= 2 * CATALOGUE / 100 + 1, "{requests} requests");
        server.stop().await;
        backend.stop().await;
        Ok::<(), AppError>(())
    })?
}

/// Every way real registries order and continue lists, with names whose order differs by
/// rule, and with the name at the page boundary deleted before the next page.
// covers: containerregistry ContainerRegistry_GetTags
#[test]
fn every_name_is_listed_once_whatever_the_registry_does() -> Result<(), AppError> {
    let repositories = [
        "a", "a-b", "a/b", "a/b/c", "b0", "b/9", "c1", "c-2", "d/a", "zz/a",
    ];
    let tags = [
        "v1", "v10", "v2", "a9", "b8", "c7", "latest", "z0", "z1a", "1z",
    ];
    block_on_with(&BootOptions::new("acr-lists-styles"), |_| async {
        for style in [
            ListStyle::ByName,
            ListStyle::ByPath,
            ListStyle::Unsorted,
            ListStyle::Everything,
            ListStyle::SkipsAfterDeleted,
            ListStyle::OwnTokens,
        ] {
            for (page_size, delete) in
                [(1, false), (3, false), (100, false), (3, true), (100, true)]
            {
                for limit in [1, 2, 4] {
                    // Only tag lists skip names.
                    let catalogue = match style {
                        ListStyle::SkipsAfterDeleted => ListStyle::ByName,
                        style => style,
                    };
                    let case = format!("{style:?} pages of {page_size}, {limit}, {delete}");
                    let backend = common::MockOciBackend::start().await?;
                    backend.add_tags(repositories.map(|r| (r.to_owned(), "1".to_owned())));
                    backend.add_tags(tags.map(|t| ("demo/tags".to_owned(), t.to_owned())));
                    backend.split_lists(page_size, false);
                    backend.list_like(catalogue, style);
                    let server = start_server(
                        ServerOptions::ephemeral_http(backend.origin.clone()),
                        Shutdown::new(),
                    )
                    .await?;
                    let client = OciClient::new(
                        server.external_origin.clone(),
                        &[],
                        DEFAULT_HEADER_TIMEOUT,
                    )?;

                    let found = read_pages(
                        &client,
                        &format!("/acr/v1/demo/tags/_tags?n={limit}"),
                        "tags",
                        async |tag| {
                            if delete {
                                backend.remove("demo/tags", Some(tag));
                            }
                            Ok(())
                        },
                    )
                    .await?;
                    assert_each_once(found, tags.map(str::to_owned).to_vec(), &case);

                    let found = read_pages(
                        &client,
                        &format!("/acr/v1/_catalog?n={limit}"),
                        "repositories",
                        async |repository| {
                            if delete {
                                backend.remove(repository, None);
                            }
                            Ok(())
                        },
                    )
                    .await?;
                    let mut expected = repositories.map(str::to_owned).to_vec();
                    expected.push("demo/tags".to_owned());
                    assert_each_once(found, expected, &case);
                    server.stop().await;
                    backend.stop().await;
                }
            }
        }
        Ok::<(), AppError>(())
    })?
}

/// Two orders fit what is left after the delete, so the order must not be guessed again.
#[test]
fn a_listing_keeps_its_order_when_a_name_is_deleted() -> Result<(), AppError> {
    block_on_with(&BootOptions::new("acr-lists-order"), |_| async {
        let backend = common::MockOciBackend::start().await?;
        let repositories = ["b-a", "b/x", "b-y"];
        backend.add_tags(repositories.map(|r| (r.to_owned(), "1".to_owned())));
        backend.list_like(ListStyle::Unsorted, ListStyle::Unsorted);
        let server = start_server(
            ServerOptions::ephemeral_http(backend.origin.clone()),
            Shutdown::new(),
        )
        .await?;
        let client = OciClient::new(server.external_origin.clone(), &[], DEFAULT_HEADER_TIMEOUT)?;
        for deleted in repositories {
            backend.add_tags(repositories.map(|r| (r.to_owned(), "1".to_owned())));
            let mut first = true;
            let found = read_pages(
                &client,
                "/acr/v1/_catalog?n=1",
                "repositories",
                async |_| {
                    if std::mem::take(&mut first) {
                        backend.remove(deleted, None);
                    }
                    Ok(())
                },
            )
            .await?;
            for name in repositories.iter().filter(|name| **name != deleted) {
                let times = found.iter().filter(|found| found == name).count();
                assert_eq!(times, 1, "{name} after deleting {deleted}: {found:?}");
            }
        }
        server.stop().await;
        backend.stop().await;
        Ok::<(), AppError>(())
    })?
}

#[test]
fn a_push_counts_even_if_its_client_is_gone() -> Result<(), AppError> {
    block_on_with(&BootOptions::new("acr-lists-gone"), |_| async {
        let backend = common::MockOciBackend::start().await?;
        backend.add_tags((0..20).map(|n| ("demo/many".to_owned(), format!("t{n:02}"))));
        let server = start_server(
            ServerOptions::ephemeral_http(backend.origin.clone()),
            Shutdown::new(),
        )
        .await?;
        let client = OciClient::new(server.external_origin.clone(), &[], DEFAULT_HEADER_TIMEOUT)?;
        let (_, all) = get(&client, "/acr/v1/demo/many/_manifests?n=1000").await?;
        let last = all["manifests"].as_array().and_then(|m| m.last()).cloned();
        let digest = last.and_then(|m| m["digest"].as_str().map(ToOwned::to_owned));
        let digest = digest.ok_or_else(|| AppError::new("no manifests"))?;
        let bytes = client.get_manifest("demo/many", &digest, None).await?.bytes;

        let held = backend.hold_pushes();
        let pusher = OciClient::new(server.external_origin.clone(), &[], DEFAULT_HEADER_TIMEOUT)?;
        let mut push =
            Box::pin(pusher.put_manifest("demo/many", "v-pushed", MEDIA_TYPE_OCI_MANIFEST, bytes));
        tokio::select! {
            result = &mut push => return Err(AppError::new(format!("answered: {result:?}"))),
            () = held.arrived.notified() => {}
        }
        // The first page is read while the push is on its way, and the client leaves only
        // after the upstream has stored it.
        let found = manifest_tags(&client, async |next| {
            held.store.notify_one();
            tokio::select! {
                result = &mut push => return Err(AppError::new(format!("answered: {result:?}"))),
                () = held.stored.notified() => {}
            }
            drop(push);
            // Azcrate notices a moment later that the client is gone.
            for _ in 0..100 {
                let (_, page) = get(&client, next).await?;
                if page.to_string().contains("v-pushed") {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            }
            Ok(())
        })
        .await?;
        assert!(found.contains(&"v-pushed".to_owned()), "{found:?}");

        server.stop().await;
        backend.stop().await;
        Ok::<(), AppError>(())
    })?
}

/// Reads the first page of 10 manifests, runs `between` with the path of the next one, and
/// returns the tags on all pages.
async fn manifest_tags(
    client: &OciClient,
    between: impl AsyncFnOnce(&str) -> Result<(), AppError>,
) -> Result<Vec<String>, AppError> {
    let mut tags = Vec::new();
    let mut between = Some(between);
    let mut next = Some("/acr/v1/demo/many/_manifests?n=10".to_owned());
    while let Some(path) = next {
        let (status, headers, body) = client
            .upstream()
            .get_bounded(Method::GET, &path, None)
            .await?;
        assert_eq!(status, StatusCode::OK);
        let body: Value = serde_json::from_slice(&body)?;
        for manifest in body["manifests"].as_array().into_iter().flatten() {
            for tag in manifest["tags"].as_array().into_iter().flatten() {
                tags.push(tag.as_str().unwrap_or_default().to_owned());
            }
        }
        next = headers
            .get(http::header::LINK)
            .and_then(|link| link.to_str().ok())
            .and_then(|link| link.strip_prefix('<')?.split_once('>'))
            .map(|(path, _)| path.to_owned());
        if let Some(between) = between.take() {
            between(next.as_deref().unwrap_or_default()).await?;
        }
    }
    tags.sort();
    Ok(tags)
}

#[test]
fn manifest_lists_look_up_each_tag_once_and_never_show_old_tags() -> Result<(), AppError> {
    const TAGS: usize = 100;
    block_on_with(&BootOptions::new("acr-lists-manifests"), |_| async {
        let backend = common::MockOciBackend::start().await?;
        let many = "demo/many".to_owned();
        let mut expected: Vec<_> = (0..TAGS).map(|n| format!("t{n:03}")).collect();
        backend.add_tags(expected.iter().map(|tag| (many.clone(), tag.clone())));
        let server = start_server(
            ServerOptions::ephemeral_http(backend.origin.clone()),
            Shutdown::new(),
        )
        .await?;
        let client = OciClient::new(server.external_origin.clone(), &[], DEFAULT_HEADER_TIMEOUT)?;
        let _ = backend.take_requests();

        let found = manifest_tags(&client, async |_| Ok(())).await?;
        assert_eq!(found, expected);
        let lookups = backend.take_requests();
        let lookups = lookups.iter().filter(|r| r.starts_with("HEAD ")).count();
        assert_eq!(lookups, TAGS);

        // A tag pushed straight to the upstream is in the next listing.
        backend.add_tags([(many.clone(), "u-direct".to_owned())]);
        expected.push("u-direct".to_owned());
        assert_eq!(manifest_tags(&client, async |_| Ok(())).await?, expected);

        // A push through Azcrate shows up in a listing that has already begun. Move the tag of
        // the last manifest, which is on a later page, to a manifest that sorts after it.
        let (_, page) = get(&client, "/acr/v1/demo/many/_manifests?n=1000").await?;
        let last = page["manifests"].as_array().and_then(|m| m.last()).cloned();
        let last = last.ok_or_else(|| AppError::new("no manifests"))?;
        let (digest, tag) = (last["digest"].as_str(), last["tags"][0].as_str());
        let (Some(digest), Some(tag)) = (digest, tag) else {
            return Err(AppError::new("manifest without a tag"));
        };
        let manifest = client.get_manifest(&many, digest, None).await?;
        let found = manifest_tags(&client, async |_| {
            client
                .put_manifest(
                    &many,
                    "v-pushed",
                    MEDIA_TYPE_OCI_MANIFEST,
                    manifest.bytes.clone(),
                )
                .await?;
            Ok(())
        })
        .await?;
        assert!(found.contains(&"v-pushed".to_owned()), "{found:?}");
        assert!(found.contains(&tag.to_owned()), "{found:?}");

        server.stop().await;
        backend.stop().await;
        Ok::<(), AppError>(())
    })?
}

/// Runs against every registry in `AZCRATE_LIVE_LISTS`, separated by commas.
#[test]
fn live_registries_list_every_name_once() -> Result<(), AppError> {
    let Ok(origins) = std::env::var("AZCRATE_LIVE_LISTS") else {
        return Ok(());
    };
    const TAGS: usize = 150;
    block_on_with(&BootOptions::new("acr-lists-live"), |_| async move {
        for origin in origins.split(',') {
            let origin = Origin::parse(origin)?;
            let mut options = ServerOptions::ephemeral_http(origin);
            options.allow_upstream_deletes = true;
            let server = start_server(options, Shutdown::new()).await?;
            let client =
                OciClient::new(server.external_origin.clone(), &[], DEFAULT_HEADER_TIMEOUT)?;
            let prefix = format!("lists-{}", std::process::id());
            let config = Bytes::from_static(b"{}");
            let push = async |repository: &str, tag: &str| {
                client
                    .push_blob_if_missing(repository, config.clone())
                    .await?;
                let manifest = format!(
                    r#"{{"schemaVersion":2,"mediaType":"{MEDIA_TYPE_OCI_MANIFEST}","config":{{"mediaType":"{MEDIA_TYPE_OCI_EMPTY_CONFIG}","digest":"{}","size":2}},"layers":[],"annotations":{{"tag":"{repository}:{tag}"}}}}"#,
                    sha256_digest(&config)
                );
                client
                    .put_manifest(
                        repository,
                        tag,
                        MEDIA_TYPE_OCI_MANIFEST,
                        Bytes::from(manifest),
                    )
                    .await
            };

            let repository = format!("{prefix}/tags");
            let mut tags = Vec::new();
            for n in 0..TAGS {
                // Neither pushed nor stored in sorted order.
                let tag = format!("{}-{n}", ["v", "a", "Z", "m_x"][n % 4]);
                push(&repository, &tag).await?;
                tags.push(tag);
            }
            let first_page = format!("/acr/v1/{repository}/_tags?n=20");
            let found = read_pages(&client, &first_page, "tags", async |_| Ok(())).await?;
            assert_each_once(found, tags.clone(), "live tags");
            let found = read_pages(&client, &first_page, "tags", async |tag| {
                let digest = client.resolve_manifest_digest(&repository, tag).await?;
                let digest = digest.ok_or_else(|| AppError::new("tag is already gone"))?;
                let response = client
                    .upstream()
                    .send_streaming(
                        Method::DELETE,
                        &format!("/v2/{repository}/manifests/{digest}"),
                        HeaderMap::new(),
                        axum::body::Body::empty(),
                    )
                    .await?;
                assert_eq!(response.status(), StatusCode::ACCEPTED);
                Ok(())
            })
            .await?;
            assert_each_once(found, tags, "live tags with deletes");

            let mut repositories = vec![repository];
            for name in ["a", "a-b", "a/b", "a/b/c", "b0", "b/9"] {
                let name = format!("{prefix}/{name}");
                push(&name, "1").await?;
                repositories.push(name);
            }
            for limit in [1, 2, 100] {
                let mut found = read_pages(
                    &client,
                    &format!("/acr/v1/_catalog?n={limit}"),
                    "repositories",
                    async |_| Ok(()),
                )
                .await?;
                found.retain(|name| name.starts_with(&prefix));
                assert_each_once(found, repositories.clone(), "live catalogue");
            }
            server.stop().await;
        }
        Ok::<(), AppError>(())
    })?
}

// covers: containerregistry ContainerRegistry_GetTags
// covers: containerregistry ContainerRegistry_GetTagProperties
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
