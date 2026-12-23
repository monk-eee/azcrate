//! Canonical Azcrate conformance manifest (`azcrate conformance export`).

use azcrate_oci::launcher::{PINNED_DISTRIBUTION_IMAGE, PINNED_DISTRIBUTION_VERSION};
use azuniverse_runtime::ConformanceFormat;
use serde::Serialize;

#[derive(Serialize)]
struct ConformanceManifest {
    product: &'static str,
    version: &'static str,
    default_ports: PortAssignment,
    pinned_backend: BackendPin,
    capabilities: Vec<Capability>,
    explicit_non_goals: Vec<&'static str>,
}

#[derive(Serialize)]
struct PortAssignment {
    registry: u16,
    admin: u16,
}

#[derive(Serialize)]
struct BackendPin {
    name: &'static str,
    version: &'static str,
    image: &'static str,
    license: &'static str,
}

#[derive(Serialize)]
struct Capability {
    area: &'static str,
    contract: &'static str,
    status: &'static str,
}

/// Renders the Azcrate conformance manifest as JSON or Markdown.
#[must_use]
pub fn render(format: ConformanceFormat) -> String {
    let manifest = ConformanceManifest {
        product: "azcrate",
        version: env!("CARGO_PKG_VERSION"),
        default_ports: PortAssignment {
            registry: crate::DEFAULT_PORT,
            admin: crate::DEFAULT_ADMIN_PORT,
        },
        pinned_backend: BackendPin {
            name: "CNCF Distribution",
            version: PINNED_DISTRIBUTION_VERSION,
            image: PINNED_DISTRIBUTION_IMAGE,
            license: "Apache-2.0",
        },
        capabilities: vec![
            Capability {
                area: "OCI Distribution v2",
                contract: "/v2/, manifests HEAD/GET/PUT, blobs HEAD/GET/Range (206/416), monolithic & chunked uploads, tags/list, Link & Location rewriting",
                status: "supported",
            },
            Capability {
                area: "OCI content deletion",
                contract: "DELETE manifests, tags and blobs with --allow-upstream-deletes or an 'azcrate up' backend; otherwise 405 and never forwarded",
                status: "supported",
            },
            Capability {
                area: "Streaming transport",
                contract: "Zero full-layer buffering between Axum and Hyper; 256 MiB layer transfer stays below 64 MiB RSS delta",
                status: "supported",
            },
            Capability {
                area: "ACR data plane",
                contract: "GET /acr/v1/_catalog, /_tags, /_tags/{ref}, /_manifests, /_manifests/{digest} with pagination and explicit 501 for unsupported ops",
                status: "supported",
            },
            Capability {
                area: "Deterministic faults",
                contract: "Opt-in loopback /faults rules for 429/Retry-After, 503, and mid-stream download interruption with clean digest recovery",
                status: "supported",
            },
            Capability {
                area: "Local identity",
                contract: "Opt-in Basic and Azguard/JWKS bearer authorization with reader/writer RBAC and TestClock expiration",
                status: "supported",
            },
            Capability {
                area: "Bounded seeding",
                contract: "TOML [[artifact]] seeding via azuniverse-seed with SHA-256 verification, idempotency, and pinned-tag conflict protection",
                status: "supported",
            },
        ],
        explicit_non_goals: vec![
            "No custom blob or manifest storage engine in Azcrate",
            "No engine socket access in 'azcrate serve'",
            "No 'az acr login', ARM, registry provisioning, tasks, replication, signing, scanning, or cloud federation",
            "No fabricated Azure timestamps or writable changeableAttributes from bare OCI metadata",
        ],
    };

    match format {
        ConformanceFormat::Json => {
            serde_json::to_string_pretty(&manifest).unwrap_or_else(|_| "{}".to_owned())
        }
        ConformanceFormat::Markdown => {
            use std::fmt::Write as _;
            let mut out = String::new();
            let _ = writeln!(
                out,
                "# Azcrate Conformance Manifest (`v{}`)\n",
                manifest.version
            );
            let _ = writeln!(
                out,
                "- Default ports: `{}` (registry data), `{}` (admin)",
                manifest.default_ports.registry, manifest.default_ports.admin
            );
            let _ = writeln!(
                out,
                "- Pinned backend: {} `{}` (`{}` | `{}`)\n",
                manifest.pinned_backend.name,
                manifest.pinned_backend.version,
                manifest.pinned_backend.image,
                manifest.pinned_backend.license
            );
            let _ = writeln!(out, "## Capabilities\n");
            let _ = writeln!(out, "| Area | Contract | Status |");
            let _ = writeln!(out, "| --- | --- | --- |");
            for cap in &manifest.capabilities {
                let _ = writeln!(out, "| {} | {} | {} |", cap.area, cap.contract, cap.status);
            }
            let _ = writeln!(out, "\n## Explicit Non-Goals\n");
            for item in &manifest.explicit_non_goals {
                let _ = writeln!(out, "- {item}");
            }
            out
        }
    }
}
