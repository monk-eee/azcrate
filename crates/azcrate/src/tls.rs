//! TLS identity loading over `azuniverse-tls`.

use azuniverse_runtime::{create_private_temp_dir, prepare_data_dir, write_public_file};
use azuniverse_tls::{CA_BUNDLE_NAME, PreparedTls, Settings, TlsError};
use ohno::{AppError, IntoAppError as _};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::SystemTime;
use tempfile::TempDir;
use tokio_rustls::TlsAcceptor;

/// Prepared ring-backed TLS acceptor and optional generated local CA certificate PEM.
pub struct TlsBundle {
    pub acceptor: TlsAcceptor,
    pub ca_certificate_pem: Option<String>,
    pub ca_pem_path: Option<PathBuf>,
    /// Names the certificate covers: `--tls-host` values and those in a supplied certificate.
    pub names: Vec<String>,
    pub(crate) _temp_dir: Option<TempDir>,
}

/// Synchronously prepares TLS identities via `azuniverse-tls`.
///
/// Must be called off async executor threads (e.g., inside `spawn_blocking`).
pub fn prepare_tls(
    settings: &Settings,
    data_dir: Option<&Path>,
    bind_ip: IpAddr,
    extra_hosts: &[String],
    now: SystemTime,
) -> Result<TlsBundle, AppError> {
    let (dir_path, temp_dir) = match data_dir {
        Some(dir) => {
            prepare_data_dir(dir)
                .into_app_err("failed to create Azcrate data directory for TLS")?;
            (dir.to_path_buf(), None)
        }
        None => {
            let tmp = create_private_temp_dir("azcrate-")
                .into_app_err("failed to create ephemeral TLS directory")?;
            let canonical = std::fs::canonicalize(tmp.path())
                .into_app_err("failed to canonicalize ephemeral TLS directory")?;
            (canonical, Some(tmp))
        }
    };

    let mut names = settings
        .certificate_names()
        .into_app_err("failed to read the names in the TLS certificate")?;
    names.extend_from_slice(extra_hosts);

    let bind_str = bind_ip.to_string();
    let mut sans: Vec<&str> = Vec::with_capacity(extra_hosts.len() + 3);
    sans.push(bind_str.as_str());
    sans.push("localhost");
    sans.push("azcrate");
    for h in extra_hosts {
        sans.push(h.as_str());
    }

    let PreparedTls {
        mut config,
        ca_certificate_pem,
    } = settings
        .build(&dir_path, &sans, now)
        .map_err(|error| match error {
            // Azcrate 0.1.5 and earlier dated the authority with the test clock.
            TlsError::InvalidTime => AppError::new(format!(
                "the local certificate authority in {} has the wrong date or has expired. To \
                 fix this, delete that file, start azcrate again and trust the new certificate",
                dir_path.join(CA_BUNDLE_NAME).display()
            )),
            error => AppError::new(error),
        })
        .into_app_err("failed to prepare TLS identity via azuniverse-tls")?;
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];

    let ca_pem_path = if let Some(pem) = &ca_certificate_pem {
        let path = dir_path.join("azcrate-ca.pem");
        write_public_file(&path, pem.as_bytes()).into_app_err("failed to write azcrate-ca.pem")?;
        Some(path)
    } else {
        None
    };

    Ok(TlsBundle {
        acceptor: TlsAcceptor::from(Arc::new(config)),
        ca_certificate_pem,
        ca_pem_path,
        names,
        _temp_dir: temp_dir,
    })
}
