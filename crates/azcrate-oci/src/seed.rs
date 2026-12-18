//! Bounded TOML artifact seeding schema, pre-upload SHA-256 verification,
//! and canonical OCI 1.1 artifact manifest assembly.

use crate::oci::{
    MEDIA_TYPE_OCI_EMPTY_CONFIG, MEDIA_TYPE_OCI_MANIFEST, is_valid_repository_name,
    is_valid_sha256_hex, is_valid_tag, sha256_digest, sha256_hex,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use thiserror::Error;

/// Top-level TOML seed manifest parsed via `azuniverse_seed::load_seed_file`.
#[derive(Clone, Debug, Default, Deserialize, Serialize, Eq, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct SeedManifest {
    #[serde(default)]
    pub artifact: Vec<ArtifactSeed>,
}

/// One synthetic OCI artifact entry to seed into the local registry.
#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ArtifactSeed {
    pub repository: String,
    pub tag: String,
    pub media_type: String,
    pub file: String,
    pub sha256: String,
    #[serde(default)]
    pub artifact_type: Option<String>,
    #[serde(default)]
    pub replace: bool,
}

/// Distinct evidence recorded for a seeded artifact.
///
/// File SHA-256, blob digest, and manifest digest are different values and are
/// recorded separately.
#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
pub struct SeedReceipt {
    pub repository: String,
    pub tag: String,
    pub file_sha256: String,
    pub blob_digest: String,
    pub manifest_digest: String,
    pub status: SeedItemStatus,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum SeedItemStatus {
    Uploaded,
    Unchanged,
    Replaced,
}

#[derive(Debug, Error, Eq, PartialEq)]
pub enum SeedValidationError {
    #[error("invalid repository name '{0}'")]
    InvalidRepository(String),
    #[error("invalid tag '{0}'")]
    InvalidTag(String),
    #[error("media_type must be non-empty and free of control characters")]
    InvalidMediaType,
    #[error("file path must be non-empty")]
    EmptyFilePath,
    #[error("sha256 must be 64 lowercase hexadecimal digits")]
    InvalidSha256Format,
    #[error("fixture file hash mismatch: expected {expected}, actual {actual}")]
    HashMismatch { expected: String, actual: String },
}

impl ArtifactSeed {
    /// Validates static fields of an artifact seed specification.
    pub fn validate(&self) -> Result<(), SeedValidationError> {
        if !is_valid_repository_name(&self.repository) {
            return Err(SeedValidationError::InvalidRepository(
                self.repository.clone(),
            ));
        }
        if !is_valid_tag(&self.tag) {
            return Err(SeedValidationError::InvalidTag(self.tag.clone()));
        }
        if self.media_type.trim().is_empty()
            || self.media_type.bytes().any(|b| b.is_ascii_control())
        {
            return Err(SeedValidationError::InvalidMediaType);
        }
        if self.file.trim().is_empty() {
            return Err(SeedValidationError::EmptyFilePath);
        }
        if !is_valid_sha256_hex(&self.sha256) {
            return Err(SeedValidationError::InvalidSha256Format);
        }
        Ok(())
    }
}

/// Verifies fixture bytes against the declared 64-hex SHA-256 checksum before upload.
pub fn verify_fixture_bytes(
    bytes: &[u8],
    expected_sha256: &str,
) -> Result<String, SeedValidationError> {
    if !is_valid_sha256_hex(expected_sha256) {
        return Err(SeedValidationError::InvalidSha256Format);
    }
    let actual = sha256_hex(bytes);
    if actual != expected_sha256 {
        return Err(SeedValidationError::HashMismatch {
            expected: expected_sha256.to_owned(),
            actual,
        });
    }
    Ok(actual)
}

/// Canonical empty OCI config blob `{}` (`application/vnd.oci.empty.v1+json`).
pub const EMPTY_CONFIG_BYTES: &[u8] = b"{}";

/// Built OCI 1.1 artifact manifest bytes and its exact content digest.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BuiltArtifactManifest {
    pub media_type: String,
    pub bytes: Vec<u8>,
    pub manifest_digest: String,
    pub config_digest: String,
    pub layer_digest: String,
}

#[derive(Serialize)]
struct OciDescriptor<'a> {
    #[serde(rename = "mediaType")]
    media_type: &'a str,
    digest: &'a str,
    size: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    annotations: Option<BTreeMap<&'a str, &'a str>>,
}

#[derive(Serialize)]
struct OciArtifactManifest<'a> {
    #[serde(rename = "schemaVersion")]
    schema_version: u8,
    #[serde(rename = "mediaType")]
    media_type: &'a str,
    #[serde(rename = "artifactType", skip_serializing_if = "Option::is_none")]
    artifact_type: Option<&'a str>,
    config: OciDescriptor<'a>,
    layers: [OciDescriptor<'a>; 1],
}

/// Constructs a deterministic OCI 1.1 manifest for a single synthetic tool bundle file.
///
/// The resulting manifest is directly pullable by ORAS (`org.opencontainers.image.title`
/// annotation set to the fixture basename).
#[must_use]
pub fn build_oci_artifact_manifest(
    layer_bytes: &[u8],
    layer_media_type: &str,
    artifact_type: Option<&str>,
    file_title: &str,
) -> BuiltArtifactManifest {
    let config_digest = sha256_digest(EMPTY_CONFIG_BYTES);
    let layer_digest = sha256_digest(layer_bytes);
    let mut layer_annotations = BTreeMap::new();
    layer_annotations.insert("org.opencontainers.image.title", file_title);

    let manifest = OciArtifactManifest {
        schema_version: 2,
        media_type: MEDIA_TYPE_OCI_MANIFEST,
        artifact_type,
        config: OciDescriptor {
            media_type: MEDIA_TYPE_OCI_EMPTY_CONFIG,
            digest: &config_digest,
            size: EMPTY_CONFIG_BYTES.len(),
            annotations: None,
        },
        layers: [OciDescriptor {
            media_type: layer_media_type,
            digest: &layer_digest,
            size: layer_bytes.len(),
            annotations: Some(layer_annotations),
        }],
    };

    // Serializing a fixed struct of strings and integers into JSON cannot fail.
    let bytes = serde_json::to_vec(&manifest).unwrap_or_default();
    let manifest_digest = sha256_digest(&bytes);
    BuiltArtifactManifest {
        media_type: MEDIA_TYPE_OCI_MANIFEST.to_owned(),
        bytes,
        manifest_digest,
        config_digest,
        layer_digest,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verifies_fixture_hash_and_keeps_file_and_manifest_digests_distinct()
    -> Result<(), Box<dyn std::error::Error>> {
        let payload = b"synthetic-tool-tar-bytes";
        let file_sha = sha256_hex(payload);
        assert_eq!(verify_fixture_bytes(payload, &file_sha)?, file_sha);
        assert!(matches!(
            verify_fixture_bytes(payload, &"0".repeat(64)),
            Err(SeedValidationError::HashMismatch { .. })
        ));

        let built = build_oci_artifact_manifest(
            payload,
            "application/vnd.example.tool.v1+tar",
            Some("application/vnd.example.tool.v1"),
            "tool.tar",
        );
        assert_eq!(built.layer_digest, format!("sha256:{file_sha}"));
        assert_ne!(built.manifest_digest, built.layer_digest);
        assert!(String::from_utf8(built.bytes)?.contains("org.opencontainers.image.title"));
        Ok(())
    }
}
