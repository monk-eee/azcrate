//! Pure container-engine selection, ownership state validation, and shell-free
//! argument-array builders for `azcrate up` / `azcrate down`.
//!
//! `azcrate serve` never invokes an engine. This module exists solely for the
//! optional local convenience commands (`up` / `down`), which own only the
//! container and volume resources they create and never run global prune.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fmt;
use thiserror::Error;

/// Default digest-pinned CNCF Distribution v3.0.0 multi-arch OCI index verified
/// in the Azcrate control experiment (`Apache-2.0`, linux/amd64 + arm64 + 5 others).
pub const PINNED_DISTRIBUTION_IMAGE: &str = "docker.io/library/registry@sha256:6c5666b861f3505b116bb9aa9b25175e71210414bd010d92035ff64018f9457e";
pub const PINNED_DISTRIBUTION_VERSION: &str = "3.0.0";

pub const LABEL_MANAGED: &str = "io.azcrate.managed";
pub const LABEL_OWNER_ID: &str = "io.azcrate.owner-id";
pub const LABEL_LOCATION_HASH: &str = "io.azcrate.location-hash";

pub const STATE_SCHEMA_VERSION: u32 = 1;
pub const STATE_FILE_NAME: &str = "azcrate-managed.json";

#[derive(Clone, Copy, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(rename_all = "lowercase")]
pub enum EngineKind {
    Podman,
    Docker,
}

impl EngineKind {
    #[must_use]
    pub const fn binary(self) -> &'static str {
        match self {
            Self::Podman => "podman",
            Self::Docker => "docker",
        }
    }
}

impl fmt::Display for EngineKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.binary())
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EnginePreference {
    Auto,
    Podman,
    Docker,
}

/// Returns the ordered list of engines to probe for reachability.
///
/// Explicit engine selection wins. Auto mode probes Podman first, then Docker.
#[must_use]
pub const fn probe_order(pref: EnginePreference) -> &'static [EngineKind] {
    match pref {
        EnginePreference::Auto => &[EngineKind::Podman, EngineKind::Docker],
        EnginePreference::Podman => &[EngineKind::Podman],
        EnginePreference::Docker => &[EngineKind::Docker],
    }
}

/// Persisted ownership receipt recorded in `--location/azcrate-managed.json`.
#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct OwnedState {
    pub schema_version: u32,
    pub owner_id: String,
    pub engine: EngineKind,
    pub context: String,
    pub image_ref: String,
    pub container_id: String,
    pub container_name: String,
    pub volume_name: String,
    pub location_hash: String,
    pub registry_port: u16,
    pub external_backend: bool,
}

#[derive(Debug, Error, Eq, PartialEq)]
pub enum OwnershipError {
    #[error("unsupported managed state schema version {0}")]
    UnsupportedSchema(u32),
    #[error("refusing to manage or clean an external backend not created by azcrate")]
    ExternalBackendNotOwned,
    #[error("refusing to switch engine: recorded '{recorded}', requested '{requested}'")]
    EngineMismatch {
        recorded: EngineKind,
        requested: EngineKind,
    },
    #[error(
        "refusing action across mismatched engine context: recorded '{recorded}', active '{active}'"
    )]
    ContextMismatch { recorded: String, active: String },
    #[error("refusing action: container missing required '{LABEL_MANAGED}=true' label")]
    MissingManagedLabel,
    #[error("refusing action: container owner-id '{actual}' does not match recorded '{expected}'")]
    OwnerIdMismatch { expected: String, actual: String },
    #[error(
        "refusing action: container location hash '{actual}' does not match recorded '{expected}'"
    )]
    LocationMismatch { expected: String, actual: String },
    #[error("image reference must be pinned by @sha256: digest")]
    UnpinnedImage,
}

/// Validates that an image reference is immutably pinned by `@sha256:<64-hex>`.
pub fn validate_pinned_image(image_ref: &str) -> Result<(), OwnershipError> {
    let Some((_, digest)) = image_ref.rsplit_once('@') else {
        return Err(OwnershipError::UnpinnedImage);
    };
    if !crate::oci::is_valid_sha256_digest(digest) {
        return Err(OwnershipError::UnpinnedImage);
    }
    Ok(())
}

/// Verifies strict ownership invariants before `azcrate down` stops or removes any resource.
pub fn verify_owned_container(
    state: &OwnedState,
    active_engine: EngineKind,
    active_context: &str,
    inspected_labels: &BTreeMap<String, String>,
) -> Result<(), OwnershipError> {
    if state.schema_version != STATE_SCHEMA_VERSION {
        return Err(OwnershipError::UnsupportedSchema(state.schema_version));
    }
    if state.external_backend {
        return Err(OwnershipError::ExternalBackendNotOwned);
    }
    if state.engine != active_engine {
        return Err(OwnershipError::EngineMismatch {
            recorded: state.engine,
            requested: active_engine,
        });
    }
    if state.context != active_context {
        return Err(OwnershipError::ContextMismatch {
            recorded: state.context.clone(),
            active: active_context.to_owned(),
        });
    }
    if inspected_labels.get(LABEL_MANAGED).map(String::as_str) != Some("true") {
        return Err(OwnershipError::MissingManagedLabel);
    }
    let actual_owner = inspected_labels
        .get(LABEL_OWNER_ID)
        .map(String::as_str)
        .unwrap_or_default();
    if actual_owner != state.owner_id {
        return Err(OwnershipError::OwnerIdMismatch {
            expected: state.owner_id.clone(),
            actual: actual_owner.to_owned(),
        });
    }
    let actual_loc = inspected_labels
        .get(LABEL_LOCATION_HASH)
        .map(String::as_str)
        .unwrap_or_default();
    if actual_loc != state.location_hash {
        return Err(OwnershipError::LocationMismatch {
            expected: state.location_hash.clone(),
            actual: actual_loc.to_owned(),
        });
    }
    Ok(())
}

/// Parameters for launching an owned local Distribution container via argument arrays.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LaunchSpec {
    pub engine: EngineKind,
    pub owner_id: String,
    pub location_hash: String,
    pub container_name: String,
    pub volume_name: String,
    pub image_ref: String,
    /// Explicit loopback host port, or `0` to request an ephemeral loopback port.
    pub host_port: u16,
}

/// Builds shell-free `run` arguments for Podman or Docker.
///
/// Uses `-p 127.0.0.1::5000` for dynamic ports on both Podman and Docker (Podman
/// rejects `:0:`).
pub fn build_run_args(spec: &LaunchSpec) -> Result<Vec<String>, OwnershipError> {
    validate_pinned_image(&spec.image_ref)?;
    let port_mapping = if spec.host_port == 0 {
        "127.0.0.1::5000".to_owned()
    } else {
        format!("127.0.0.1:{}:5000", spec.host_port)
    };
    Ok(vec![
        "run".to_owned(),
        "-d".to_owned(),
        "--name".to_owned(),
        spec.container_name.clone(),
        "--label".to_owned(),
        format!("{LABEL_MANAGED}=true"),
        "--label".to_owned(),
        format!("{LABEL_OWNER_ID}={}", spec.owner_id),
        "--label".to_owned(),
        format!("{LABEL_LOCATION_HASH}={}", spec.location_hash),
        "-p".to_owned(),
        port_mapping,
        "-e".to_owned(),
        "REGISTRY_STORAGE_DELETE_ENABLED=true".to_owned(),
        "-v".to_owned(),
        format!("{}:/var/lib/registry", spec.volume_name),
        spec.image_ref.clone(),
    ])
}

/// Builds shell-free `volume create` arguments with ownership labels.
#[must_use]
pub fn build_volume_create_args(spec: &LaunchSpec) -> Vec<String> {
    vec![
        "volume".to_owned(),
        "create".to_owned(),
        "--label".to_owned(),
        format!("{LABEL_MANAGED}=true"),
        "--label".to_owned(),
        format!("{LABEL_OWNER_ID}={}", spec.owner_id),
        "--label".to_owned(),
        format!("{LABEL_LOCATION_HASH}={}", spec.location_hash),
        spec.volume_name.clone(),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn auto_probes_podman_then_docker_and_explicit_wins() {
        assert_eq!(
            probe_order(EnginePreference::Auto),
            &[EngineKind::Podman, EngineKind::Docker]
        );
        assert_eq!(probe_order(EnginePreference::Docker), &[EngineKind::Docker]);
        assert_eq!(probe_order(EnginePreference::Podman), &[EngineKind::Podman]);
    }

    #[test]
    fn ownership_verification_rejects_mismatches_and_external_backends() {
        let state = OwnedState {
            schema_version: STATE_SCHEMA_VERSION,
            owner_id: "owner-1".to_owned(),
            engine: EngineKind::Podman,
            context: "podman-machine-default".to_owned(),
            image_ref: PINNED_DISTRIBUTION_IMAGE.to_owned(),
            container_id: "cid-1".to_owned(),
            container_name: "azcrate-reg-1".to_owned(),
            volume_name: "azcrate-vol-1".to_owned(),
            location_hash: "loc-1".to_owned(),
            registry_port: 54321,
            external_backend: false,
        };
        let mut labels = BTreeMap::new();
        labels.insert(LABEL_MANAGED.to_owned(), "true".to_owned());
        labels.insert(LABEL_OWNER_ID.to_owned(), "owner-1".to_owned());
        labels.insert(LABEL_LOCATION_HASH.to_owned(), "loc-1".to_owned());

        assert!(
            verify_owned_container(
                &state,
                EngineKind::Podman,
                "podman-machine-default",
                &labels
            )
            .is_ok()
        );

        // Switching engines is refused.
        assert!(matches!(
            verify_owned_container(
                &state,
                EngineKind::Docker,
                "podman-machine-default",
                &labels
            ),
            Err(OwnershipError::EngineMismatch { .. })
        ));

        // Mismatched context is refused.
        assert!(matches!(
            verify_owned_container(&state, EngineKind::Podman, "other-context", &labels),
            Err(OwnershipError::ContextMismatch { .. })
        ));

        // Wrong owner ID is refused.
        labels.insert(LABEL_OWNER_ID.to_owned(), "someone-else".to_owned());
        assert!(matches!(
            verify_owned_container(
                &state,
                EngineKind::Podman,
                "podman-machine-default",
                &labels
            ),
            Err(OwnershipError::OwnerIdMismatch { .. })
        ));

        // External backend is never owned.
        let mut ext = state;
        ext.external_backend = true;
        assert_eq!(
            verify_owned_container(&ext, EngineKind::Podman, "podman-machine-default", &labels),
            Err(OwnershipError::ExternalBackendNotOwned)
        );
    }

    #[test]
    fn build_run_args_requires_pinned_digest_and_uses_loopback_ephemeral_port()
    -> Result<(), Box<dyn std::error::Error>> {
        let mut spec = LaunchSpec {
            engine: EngineKind::Podman,
            owner_id: "owner-1".to_owned(),
            location_hash: "abc".to_owned(),
            container_name: "azcrate-1".to_owned(),
            volume_name: "azcrate-vol-1".to_owned(),
            image_ref: "registry:3.0.0".to_owned(),
            host_port: 0,
        };
        assert_eq!(build_run_args(&spec), Err(OwnershipError::UnpinnedImage));

        spec.image_ref = PINNED_DISTRIBUTION_IMAGE.to_owned();
        let args = build_run_args(&spec)?;
        assert!(args.contains(&"127.0.0.1::5000".to_owned()));
        assert!(!args.iter().any(|a| a.contains("prune")));
        Ok(())
    }
}
