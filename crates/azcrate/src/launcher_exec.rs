//! Shell-free container engine launcher for `azcrate up` and `azcrate down`.
//!
//! Never invoked by `azcrate serve`. Probes Podman then Docker in `auto` mode
//! for a reachable server (not merely an executable), records ownership metadata
//! in `--location/azcrate-managed.json`, stops only proven owned resources, never
//! switches engines after creating resources, and never runs global `prune`.

use azcrate_oci::launcher::{
    EngineKind, EnginePreference, LaunchSpec, OwnedState, OwnershipError,
    PINNED_DISTRIBUTION_IMAGE, STATE_FILE_NAME, STATE_SCHEMA_VERSION, build_run_args,
    build_volume_create_args, probe_order, validate_pinned_image, verify_owned_container,
};
use azcrate_oci::oci::{Origin, sha256_hex};
use std::collections::BTreeMap;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::process::Command;
use thiserror::Error;
use tracing::warn;
use uuid::Uuid;

#[derive(Debug, Error)]
pub enum LauncherError {
    #[error(
        "no reachable container engine found (probed: {0}); install and start Podman or Docker, or run 'azcrate serve --registry <origin>' against an existing backend"
    )]
    NoReachableEngine(String),
    #[error("state file error at '{path}': {detail}")]
    StateIo { path: String, detail: String },
    #[error("ownership check failed: {0}")]
    Ownership(#[from] OwnershipError),
    #[error("container engine '{engine}' command failed: {detail}")]
    CommandFailed { engine: EngineKind, detail: String },
    #[error(
        "managed state exists for '{recorded}' in '{location}', but engine '{requested}' was requested; run down first or use the recorded engine"
    )]
    ExistingEngineMismatch {
        recorded: EngineKind,
        requested: EngineKind,
        location: String,
    },
}

/// Discovered reachable engine and its active context / socket identity.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SelectedEngine {
    pub kind: EngineKind,
    pub context: String,
}

/// Probes Podman then Docker (or the explicit engine) for a responsive server.
pub fn select_engine(pref: EnginePreference) -> Result<SelectedEngine, LauncherError> {
    let mut tried = Vec::new();
    for &kind in probe_order(pref) {
        tried.push(kind.binary());
        if let Some(context) = probe_server(kind) {
            return Ok(SelectedEngine { kind, context });
        }
    }
    Err(LauncherError::NoReachableEngine(tried.join(", ")))
}

fn probe_server(kind: EngineKind) -> Option<String> {
    let format = match kind {
        EngineKind::Podman => "{{.Host.RemoteSocket.Path}}|{{.Version.Version}}",
        EngineKind::Docker => "{{.Name}}|{{.ServerVersion}}",
    };
    let output = Command::new(kind.binary())
        .args(["info", "--format", format])
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&output.stdout).trim().to_owned();
    if text.is_empty() { None } else { Some(text) }
}

/// Starts or reuses an owned Distribution backend container under `location`.
pub fn start_owned(
    pref: EnginePreference,
    location: &Path,
    image_ref: Option<&str>,
    host_port: u16,
) -> Result<OwnedState, LauncherError> {
    let image = image_ref.unwrap_or(PINNED_DISTRIBUTION_IMAGE);
    validate_pinned_image(image)?;

    std::fs::create_dir_all(location).map_err(|e| LauncherError::StateIo {
        path: location.display().to_string(),
        detail: e.to_string(),
    })?;
    let canonical = std::fs::canonicalize(location).map_err(|e| LauncherError::StateIo {
        path: location.display().to_string(),
        detail: e.to_string(),
    })?;
    let state_path = canonical.join(STATE_FILE_NAME);

    if state_path.exists() {
        let existing = read_state(&state_path)?;
        if let EnginePreference::Podman = pref
            && existing.engine != EngineKind::Podman
        {
            return Err(LauncherError::ExistingEngineMismatch {
                recorded: existing.engine,
                requested: EngineKind::Podman,
                location: canonical.display().to_string(),
            });
        }
        if let EnginePreference::Docker = pref
            && existing.engine != EngineKind::Docker
        {
            return Err(LauncherError::ExistingEngineMismatch {
                recorded: existing.engine,
                requested: EngineKind::Docker,
                location: canonical.display().to_string(),
            });
        }
        // Verify recorded engine is reachable; reuse running container or recreate on retained volume.
        let active_ctx = probe_server(existing.engine)
            .ok_or_else(|| LauncherError::NoReachableEngine(existing.engine.binary().to_owned()))?;
        if let Ok(labels) = inspect_container_labels(existing.engine, &existing.container_id) {
            verify_owned_container(&existing, existing.engine, &active_ctx, &labels)?;
            let _ = run_engine_cmd(existing.engine, &["start", &existing.container_id]);
            return Ok(existing);
        }
        // Container was previously stopped/removed without --clean; verify volume ownership
        // before launching a new container attached to the retained persistent volume.
        let vol_labels = inspect_volume_labels(existing.engine, &existing.volume_name)?;
        verify_owned_container(&existing, existing.engine, &active_ctx, &vol_labels)?;
        let spec = LaunchSpec {
            engine: existing.engine,
            owner_id: existing.owner_id.clone(),
            location_hash: existing.location_hash.clone(),
            container_name: existing.container_name.clone(),
            volume_name: existing.volume_name.clone(),
            image_ref: existing.image_ref.clone(),
            host_port,
        };
        let run_args = build_run_args(&spec)?;
        let run_refs: Vec<&str> = run_args.iter().map(String::as_str).collect();
        let cid = run_engine_cmd(existing.engine, &run_refs)?
            .trim()
            .to_owned();
        let port_out = run_engine_cmd(existing.engine, &["port", &cid, "5000/tcp"])?;
        let registry_port =
            parse_mapped_port(&port_out).ok_or_else(|| LauncherError::CommandFailed {
                engine: existing.engine,
                detail: format!("could not parse mapped registry port from '{port_out}'"),
            })?;
        let updated = OwnedState {
            container_id: cid,
            registry_port,
            ..existing
        };
        write_state(&state_path, &updated)?;
        return Ok(updated);
    }

    let selected = select_engine(pref)?;
    let owner_id = Uuid::new_v4().to_string();
    let short_id = &owner_id[..8];
    let location_hash = sha256_hex(canonical.to_string_lossy().as_bytes());
    let spec = LaunchSpec {
        engine: selected.kind,
        owner_id: owner_id.clone(),
        location_hash: location_hash.clone(),
        container_name: format!("azcrate-reg-{short_id}"),
        volume_name: format!("azcrate-vol-{short_id}"),
        image_ref: image.to_owned(),
        host_port,
    };

    let vol_args = build_volume_create_args(&spec);
    let vol_refs: Vec<&str> = vol_args.iter().map(String::as_str).collect();
    run_engine_cmd(selected.kind, &vol_refs)?;

    let run_args = build_run_args(&spec)?;
    let run_refs: Vec<&str> = run_args.iter().map(String::as_str).collect();
    let cid = match run_engine_cmd(selected.kind, &run_refs) {
        Ok(out) => out.trim().to_owned(),
        Err(err) => {
            // Partial launch cleanup: remove the freshly created empty volume only.
            let _ = run_engine_cmd(selected.kind, &["volume", "rm", &spec.volume_name]);
            return Err(err);
        }
    };

    let port_out = run_engine_cmd(selected.kind, &["port", &cid, "5000/tcp"])?;
    let registry_port =
        parse_mapped_port(&port_out).ok_or_else(|| LauncherError::CommandFailed {
            engine: selected.kind,
            detail: format!("could not parse mapped registry port from '{port_out}'"),
        })?;

    let state = OwnedState {
        schema_version: STATE_SCHEMA_VERSION,
        owner_id,
        engine: selected.kind,
        context: selected.context,
        image_ref: image.to_owned(),
        container_id: cid,
        container_name: spec.container_name,
        volume_name: spec.volume_name,
        location_hash,
        registry_port,
        external_backend: false,
    };
    write_state(&state_path, &state)?;
    Ok(state)
}

/// Whether `registry` is the backend that `azcrate up` created and recorded under `location`.
///
/// Reads the ownership record only; `azcrate serve` never calls a container engine.
#[must_use]
pub fn owns_backend(location: &Path, registry: &Origin) -> bool {
    let state_path = location.join(STATE_FILE_NAME);
    if !state_path.exists() {
        return false;
    }
    match read_state(&state_path) {
        Ok(state) => {
            !state.external_backend
                && state.registry_port != 0
                && registry.scheme() == "http"
                && registry.effective_port() == state.registry_port
                && (registry.host() == "localhost"
                    || registry
                        .host()
                        .parse::<Ipv4Addr>()
                        .is_ok_and(|ip| ip.is_loopback()))
        }
        Err(err) => {
            warn!(error = %err, "ignoring unreadable azcrate up record; treating the registry as external");
            false
        }
    }
}

/// Stops and removes only the proven owned container for `location`.
///
/// Retains the persistent data volume unless `clean == true`. Refuses mismatched
/// ownership labels, engine, or context, and handles repeated cleanup cleanly.
pub fn stop_owned(location: &Path, clean: bool) -> Result<bool, LauncherError> {
    let canonical = match std::fs::canonicalize(location) {
        Ok(p) => p,
        Err(_) => return Ok(false),
    };
    let state_path = canonical.join(STATE_FILE_NAME);
    if !state_path.exists() {
        return Ok(false);
    }

    let state = read_state(&state_path)?;
    if state.external_backend {
        return Err(LauncherError::Ownership(
            OwnershipError::ExternalBackendNotOwned,
        ));
    }
    let active_ctx = probe_server(state.engine)
        .ok_or_else(|| LauncherError::NoReachableEngine(state.engine.binary().to_owned()))?;

    // If the container still exists, strictly verify ownership labels before touching it.
    if let Ok(labels) = inspect_container_labels(state.engine, &state.container_id) {
        verify_owned_container(&state, state.engine, &active_ctx, &labels)?;
        let _ = run_engine_cmd(state.engine, &["rm", "-f", &state.container_id]);
    }

    if clean {
        let _ = run_engine_cmd(state.engine, &["volume", "rm", &state.volume_name]);
        let _ = std::fs::remove_file(&state_path);
    } else if inspect_container_labels(state.engine, &state.container_id).is_err() {
        // Another registry may take this port later; it must not be mistaken for ours.
        let stopped = OwnedState {
            registry_port: 0,
            ..state
        };
        write_state(&state_path, &stopped)?;
    }
    Ok(true)
}

fn inspect_volume_labels(
    engine: EngineKind,
    volume_name: &str,
) -> Result<BTreeMap<String, String>, LauncherError> {
    let out = run_engine_cmd(
        engine,
        &[
            "volume",
            "inspect",
            "--format",
            "{{json .Labels}}",
            volume_name,
        ],
    )?;
    let trimmed = out.trim();
    if trimmed == "null" || trimmed.is_empty() {
        return Ok(BTreeMap::new());
    }
    serde_json::from_str::<BTreeMap<String, String>>(trimmed).map_err(|e| {
        LauncherError::CommandFailed {
            engine,
            detail: format!("failed to parse volume labels JSON: {e}"),
        }
    })
}

fn inspect_container_labels(
    engine: EngineKind,
    container_id: &str,
) -> Result<BTreeMap<String, String>, LauncherError> {
    let out = run_engine_cmd(
        engine,
        &[
            "inspect",
            "--format",
            "{{json .Config.Labels}}",
            container_id,
        ],
    )?;
    let trimmed = out.trim();
    if trimmed == "null" || trimmed.is_empty() {
        return Ok(BTreeMap::new());
    }
    serde_json::from_str::<BTreeMap<String, String>>(trimmed).map_err(|e| {
        LauncherError::CommandFailed {
            engine,
            detail: format!("failed to parse container labels JSON: {e}"),
        }
    })
}

fn run_engine_cmd(engine: EngineKind, args: &[&str]) -> Result<String, LauncherError> {
    let output = Command::new(engine.binary())
        .args(args)
        .output()
        .map_err(|e| LauncherError::CommandFailed {
            engine,
            detail: e.to_string(),
        })?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_owned();
        return Err(LauncherError::CommandFailed {
            engine,
            detail: stderr,
        });
    }
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

fn parse_mapped_port(output: &str) -> Option<u16> {
    for line in output.lines() {
        if let Some((_, port_str)) = line.trim().rsplit_once(':')
            && let Ok(port) = port_str.trim().parse::<u16>()
        {
            return Some(port);
        }
    }
    None
}

fn read_state(path: &PathBuf) -> Result<OwnedState, LauncherError> {
    let bytes = std::fs::read(path).map_err(|e| LauncherError::StateIo {
        path: path.display().to_string(),
        detail: e.to_string(),
    })?;
    serde_json::from_slice(&bytes).map_err(|e| LauncherError::StateIo {
        path: path.display().to_string(),
        detail: e.to_string(),
    })
}

fn write_state(path: &Path, state: &OwnedState) -> Result<(), LauncherError> {
    let json = serde_json::to_vec_pretty(state).map_err(|e| LauncherError::StateIo {
        path: path.display().to_string(),
        detail: e.to_string(),
    })?;
    std::fs::write(path, json).map_err(|e| LauncherError::StateIo {
        path: path.display().to_string(),
        detail: e.to_string(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use ohno::AppError;

    #[test]
    fn only_the_recorded_loopback_backend_is_owned() -> Result<(), AppError> {
        let dir = tempfile::TempDir::new()?;
        let origin = |raw: &str| Origin::parse(raw);
        assert!(!owns_backend(dir.path(), &origin("http://127.0.0.1:5000")?));

        let path = dir.path().join(STATE_FILE_NAME);
        let mut state = OwnedState {
            schema_version: STATE_SCHEMA_VERSION,
            owner_id: "owner".to_owned(),
            engine: EngineKind::Podman,
            context: "ctx".to_owned(),
            image_ref: PINNED_DISTRIBUTION_IMAGE.to_owned(),
            container_id: "container".to_owned(),
            container_name: "name".to_owned(),
            volume_name: "volume".to_owned(),
            location_hash: "hash".to_owned(),
            registry_port: 5000,
            external_backend: false,
        };
        write_state(&path, &state)?;
        for owned in ["http://127.0.0.1:5000", "http://localhost:5000"] {
            assert!(owns_backend(dir.path(), &origin(owned)?), "{owned}");
        }
        for other in [
            "http://127.0.0.1:5001",
            "https://127.0.0.1:5000",
            "http://192.0.2.10:5000",
            "http://distribution:5000",
        ] {
            assert!(!owns_backend(dir.path(), &origin(other)?), "{other}");
        }

        state.external_backend = true;
        write_state(&path, &state)?;
        assert!(!owns_backend(dir.path(), &origin("http://127.0.0.1:5000")?));
        std::fs::write(&path, "not json")?;
        assert!(!owns_backend(dir.path(), &origin("http://127.0.0.1:5000")?));
        Ok(())
    }
}
