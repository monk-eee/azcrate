//! Bounded TOML artifact seeding backed by `azuniverse-seed` and [`OciClient`].
//!
//! Validates fixture containment (symlink-safe under the seed directory) and
//! exact SHA-256 bytes before upload, uploads blobs, publishes the OCI artifact
//! manifest, resolves the tag back to verify digest equality, and refuses to
//! overwrite a conflicting pinned tag unless `replace = true`.

use crate::oci_client::{OciClient, OciClientError};
use azcrate_oci::seed::{
    ArtifactSeed, EMPTY_CONFIG_BYTES, SeedItemStatus, SeedManifest, SeedReceipt,
    SeedValidationError, build_oci_artifact_manifest, verify_fixture_bytes,
};
use azuniverse_seed::{
    DEFAULT_MAX_SEED_FILE_BYTES, PayloadLimits, PayloadReader, PayloadSource, load_seed_file,
};
use bytes::Bytes;
use std::path::{Path, PathBuf};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum SeedRunError {
    #[error("failed to load seed file '{path}': {detail}")]
    LoadFile { path: String, detail: String },
    #[error("seed validation failed for {repo}:{tag}: {source}")]
    Validation {
        repo: String,
        tag: String,
        #[source]
        source: SeedValidationError,
    },
    #[error("failed to read bounded seed payload '{file}': {detail}")]
    Payload { file: String, detail: String },
    #[error(
        "conflicting pinned tag {repo}:{tag}: existing digest {existing} differs from new digest {new}; set replace = true to overwrite"
    )]
    ConflictingPinnedTag {
        repo: String,
        tag: String,
        existing: String,
        new: String,
    },
    #[error(
        "resolved digest mismatch after seeding {repo}:{tag}: expected {expected}, resolved {actual:?}"
    )]
    VerificationFailed {
        repo: String,
        tag: String,
        expected: String,
        actual: Option<String>,
    },
    #[error("OCI registry error while seeding {repo}:{tag}: {source}")]
    Registry {
        repo: String,
        tag: String,
        #[source]
        source: OciClientError,
    },
}

/// Loads a bounded TOML seed file via `azuniverse-seed` and applies every `[[artifact]]`.
pub async fn apply_seed_file(
    client: &OciClient,
    seed_path: &Path,
) -> Result<Vec<SeedReceipt>, SeedRunError> {
    let manifest: SeedManifest =
        load_seed_file(seed_path, DEFAULT_MAX_SEED_FILE_BYTES).map_err(|e| {
            SeedRunError::LoadFile {
                path: seed_path.display().to_string(),
                detail: e.to_string(),
            }
        })?;

    let root_dir = seed_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .map_or_else(|| PathBuf::from("."), Path::to_path_buf);

    let mut reader = PayloadReader::new(root_dir, PayloadLimits::default());

    let mut receipts = Vec::with_capacity(manifest.artifact.len());
    for spec in &manifest.artifact {
        let receipt = apply_artifact(client, &mut reader, spec).await?;
        receipts.push(receipt);
    }
    Ok(receipts)
}

/// Validates, uploads, publishes, and verifies one synthetic artifact entry.
pub async fn apply_artifact(
    client: &OciClient,
    reader: &mut PayloadReader,
    spec: &ArtifactSeed,
) -> Result<SeedReceipt, SeedRunError> {
    spec.validate().map_err(|source| SeedRunError::Validation {
        repo: spec.repository.clone(),
        tag: spec.tag.clone(),
        source,
    })?;

    let bytes = reader
        .read(PayloadSource::File(spec.file.clone()))
        .map_err(|e| SeedRunError::Payload {
            file: spec.file.clone(),
            detail: e.to_string(),
        })?;

    let file_sha256 =
        verify_fixture_bytes(&bytes, &spec.sha256).map_err(|source| SeedRunError::Validation {
            repo: spec.repository.clone(),
            tag: spec.tag.clone(),
            source,
        })?;

    let file_title = Path::new(&spec.file)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("artifact.bin");

    let built = build_oci_artifact_manifest(
        &bytes,
        &spec.media_type,
        spec.artifact_type.as_deref(),
        file_title,
    );

    // Check existing pinned tag: identical digest is an idempotent no-op; conflicting digest
    // is rejected unless explicit replacement was requested.
    let existing = client
        .resolve_manifest_digest(&spec.repository, &spec.tag)
        .await
        .map_err(|source| SeedRunError::Registry {
            repo: spec.repository.clone(),
            tag: spec.tag.clone(),
            source,
        })?;

    let status = match existing {
        Some(ref existing_digest) if existing_digest == &built.manifest_digest => {
            return Ok(SeedReceipt {
                repository: spec.repository.clone(),
                tag: spec.tag.clone(),
                file_sha256,
                blob_digest: built.layer_digest,
                manifest_digest: built.manifest_digest,
                status: SeedItemStatus::Unchanged,
            });
        }
        Some(existing_digest) if !spec.replace => {
            return Err(SeedRunError::ConflictingPinnedTag {
                repo: spec.repository.clone(),
                tag: spec.tag.clone(),
                existing: existing_digest,
                new: built.manifest_digest,
            });
        }
        Some(_) => SeedItemStatus::Replaced,
        None => SeedItemStatus::Uploaded,
    };

    // Upload empty config blob + artifact payload blob, then publish manifest.
    client
        .push_blob_if_missing(&spec.repository, Bytes::from_static(EMPTY_CONFIG_BYTES))
        .await
        .map_err(|source| SeedRunError::Registry {
            repo: spec.repository.clone(),
            tag: spec.tag.clone(),
            source,
        })?;
    client
        .push_blob_if_missing(&spec.repository, Bytes::from(bytes))
        .await
        .map_err(|source| SeedRunError::Registry {
            repo: spec.repository.clone(),
            tag: spec.tag.clone(),
            source,
        })?;
    client
        .put_manifest(
            &spec.repository,
            &spec.tag,
            &built.media_type,
            Bytes::from(built.bytes),
        )
        .await
        .map_err(|source| SeedRunError::Registry {
            repo: spec.repository.clone(),
            tag: spec.tag.clone(),
            source,
        })?;

    // Resolve and verify published digest.
    let resolved = client
        .resolve_manifest_digest(&spec.repository, &spec.tag)
        .await
        .map_err(|source| SeedRunError::Registry {
            repo: spec.repository.clone(),
            tag: spec.tag.clone(),
            source,
        })?;
    if resolved.as_deref() != Some(built.manifest_digest.as_str()) {
        return Err(SeedRunError::VerificationFailed {
            repo: spec.repository.clone(),
            tag: spec.tag.clone(),
            expected: built.manifest_digest,
            actual: resolved,
        });
    }

    Ok(SeedReceipt {
        repository: spec.repository.clone(),
        tag: spec.tag.clone(),
        file_sha256,
        blob_digest: built.layer_digest,
        manifest_digest: built.manifest_digest,
        status,
    })
}
