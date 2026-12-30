//! Azcrate: local Azure Container Registry (ACR) and OCI Distribution facade
//! built on [Azuniverse](https://github.com/monk-eee/azuniverse) and `arty`.

pub mod access;
pub mod acr_handler;
pub mod cli;
pub mod conformance;
pub mod host_reg;
pub mod launcher_exec;
pub mod manifest_listings;
pub mod metrics;
pub mod oci_client;
pub mod registry;
pub mod request_guard;
pub mod seed_runner;
pub mod tls;
pub mod upstream;

use crate::access::{AccessPolicy, admin_extension_routes};
use crate::host_reg::HostRegistration;
use crate::manifest_listings::ManifestListings;
use crate::metrics::RegistryMetrics;
use crate::oci_client::OciClient;
use crate::registry::{DEFAULT_MAX_CONCURRENT_REQUESTS, ProxyState, dispatch};
use crate::request_guard::RequestGuard;
use crate::seed_runner::apply_seed_file;
use crate::tls::prepare_tls;
use crate::upstream::{DEFAULT_HEADER_TIMEOUT, UpstreamClient};
use axum::Router;
use azcrate_oci::oci::Origin;
use azcrate_oci::seed::SeedReceipt;
use azuniverse_clock::{Clock, SystemClock, TestClock};
use azuniverse_faults::Faults;
use azuniverse_runtime::exec::{spawn, spawn_blocking};
use azuniverse_runtime::{
    Admin, AdminAccess, AdminAuth, AdminToken, AllowedHost, HealthRegistry, HealthStatus,
    Readiness, Shutdown, TlsListener, WebOrigin, bind_admin, serve_admin, serve_arty,
};
use azuniverse_tls::Settings as TlsSettings;
use ohno::{AppError, IntoAppError as _};
use serde_json::{Map, Value, json};
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, SystemTime};
use tokio::net::TcpListener;
use tokio::sync::Semaphore;
use tracing::{info, warn};

/// Default Azcrate registry data listener port (Azuniverse `10060` port block).
pub const DEFAULT_PORT: u16 = 10060;
/// Default Azcrate loopback admin listener port (distinct from data port).
pub const DEFAULT_ADMIN_PORT: u16 = 10061;

/// Configuration for running an Azcrate server instance.
pub struct ServerOptions {
    /// Fixed private upstream OCI registry origin (e.g. `http://127.0.0.1:5000`).
    pub registry_origin: Origin,
    /// Optional CA PEM bundle(s) for verifying HTTPS connections to the private backend.
    pub backend_ca_certs: Vec<PathBuf>,
    /// Data listener bind IP (loopback by default).
    pub bind: IpAddr,
    /// Data listener port (`0` selects an ephemeral port).
    pub port: u16,
    /// Distinct admin listener address (`0` port selects an ephemeral port).
    pub admin_addr: SocketAddr,
    /// Optional owned state directory for TLS CA output.
    pub location: Option<PathBuf>,
    /// External origin advertised in rewritten `Location` and `Link` headers.
    /// Defaults to the bound scheme + bind host + actual bound port.
    pub external_origin: Option<Origin>,
    /// TLS settings for the data listener. `None` is only permitted with explicit dev opt-in.
    pub tls: Option<TlsSettings>,
    /// Extra SAN hostnames added when generating a local CA leaf certificate.
    pub tls_hosts: Vec<String>,
    /// Extra host names the data listener answers to.
    pub allow_hosts: Vec<AllowedHost>,
    /// Exact origins of web pages that may call the data listener.
    pub allow_origins: Vec<WebOrigin>,
    /// Who may call the admin listener.
    pub admin_access: AdminAccess,
    /// The bearer token every admin route except `/healthz` and `/readyz` needs. `serve`
    /// passes the one from `RuntimeConfig::load_admin_token`; `None` generates a fresh
    /// token for this server, which [`RunningServer::admin_token`] returns.
    pub admin_auth: Option<AdminAuth>,
    /// Pass requests that remove stored content on to `registry_origin` (off by default).
    pub allow_upstream_deletes: bool,
    /// Optional TOML seed file applied before marking `/readyz` ready.
    pub seed_file: Option<PathBuf>,
    /// Optional access policy (`AccessPolicy::Anonymous` by default).
    pub access: AccessPolicy,
    /// Optional opt-in fault engine.
    pub faults: Option<Arc<Faults>>,
    /// Clock used for token validation and request timestamps.
    pub clock: Arc<dyn Clock>,
    /// Optional `TestClock` exposed on `/clock/*` admin routes.
    pub test_clock: Option<Arc<TestClock>>,
    /// Maximum requests waiting for a response at once; more get `503`. Unlimited by default.
    pub max_concurrent_requests: usize,
    /// How long an upstream request may go without progress before its response starts.
    pub header_timeout: Duration,
    /// Optional loopback `azuniverse` host admin URL (`AZUNIVERSE_ADMIN_URL`) for opt-in discovery registration.
    pub host_admin_url: Option<String>,
    /// The host's admin token (`AZUNIVERSE_ADMIN_TOKEN` or `AZUNIVERSE_ADMIN_TOKEN_FILE`),
    /// sent when registering with `host_admin_url`.
    pub host_admin_token: Option<AdminToken>,
}

impl ServerOptions {
    /// Constructs default isolated HTTP test options against `registry_origin` on ephemeral loopback ports.
    #[must_use]
    pub fn ephemeral_http(registry_origin: Origin) -> Self {
        Self {
            registry_origin,
            backend_ca_certs: Vec::new(),
            bind: IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
            port: 0,
            admin_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
            location: None,
            external_origin: None,
            tls: None,
            tls_hosts: Vec::new(),
            allow_hosts: Vec::new(),
            allow_origins: Vec::new(),
            admin_access: AdminAccess::new(),
            admin_auth: None,
            allow_upstream_deletes: false,
            seed_file: None,
            access: AccessPolicy::Anonymous,
            faults: None,
            clock: Arc::new(SystemClock),
            test_clock: None,
            max_concurrent_requests: DEFAULT_MAX_CONCURRENT_REQUESTS,
            header_timeout: DEFAULT_HEADER_TIMEOUT,
            host_admin_url: None,
            host_admin_token: None,
        }
    }
}

/// Handle to a running Azcrate server (data + distinct admin listeners) for tests and embedding.
pub struct RunningServer {
    pub data_addr: SocketAddr,
    pub admin_addr: SocketAddr,
    pub external_origin: Origin,
    pub ca_certificate_pem: Option<String>,
    pub ca_pem_path: Option<PathBuf>,
    pub seed_receipts: Vec<SeedReceipt>,
    pub metrics: Arc<RegistryMetrics>,
    pub readiness: Readiness,
    pub shutdown: Shutdown,
    // Kept for the server's lifetime: a generated in-memory token lives in a folder it owns.
    admin_auth: AdminAuth,
    host_registration: Option<HostRegistration>,
    data_task: azuniverse_runtime::anyspawn::JoinHandle<()>,
    admin_task: azuniverse_runtime::anyspawn::JoinHandle<()>,
    probe_task: azuniverse_runtime::anyspawn::JoinHandle<()>,
}

impl RunningServer {
    /// The bearer token the admin listener requires, for a client in the same process.
    #[must_use]
    pub fn admin_token(&self) -> &AdminToken {
        self.admin_auth.token()
    }

    /// Signals graceful shutdown, deregisters from any supervising `azuniverse` host,
    /// and awaits drain of both listeners.
    pub async fn stop(self) {
        if let Some(reg) = &self.host_registration {
            reg.deregister().await;
        }
        self.shutdown.trigger();
        let _ = self.data_task.await;
        let _ = self.admin_task.await;
        let _ = self.probe_task.await;
    }
}

/// Starts the Azcrate data and admin listeners on `arty` workers, validates initial
/// backend connectivity, applies any required seed file, and marks `/readyz` ready.
pub async fn start_server(
    options: ServerOptions,
    shutdown: Shutdown,
) -> Result<RunningServer, AppError> {
    let ca_refs: Vec<&std::path::Path> = options
        .backend_ca_certs
        .iter()
        .map(PathBuf::as_path)
        .collect();
    let upstream = UpstreamClient::new(
        options.registry_origin.clone(),
        &ca_refs,
        options.header_timeout,
    )
    .into_app_err("failed to initialize upstream OCI client")?;

    // Bind distinct data and admin TCP sockets before starting tasks.
    let data_tcp = TcpListener::bind(SocketAddr::new(options.bind, options.port))
        .await
        .into_app_err("failed to bind Azcrate data listener")?;
    let data_addr = data_tcp
        .local_addr()
        .into_app_err("failed to query bound Azcrate data address")?;

    let admin_tcp = bind_admin(options.admin_addr)
        .await
        .into_app_err("failed to bind Azcrate admin listener")?;
    let admin_addr = admin_tcp
        .local_addr()
        .into_app_err("failed to query bound Azcrate admin address")?;

    if data_addr == admin_addr {
        return Err(AppError::new(
            "Azcrate data and admin listeners must use distinct addresses",
        ));
    }

    // Prepare TLS off async executor threads when HTTPS is enabled.
    let tls_bundle = if let Some(tls_settings) = options.tls {
        let location = options.location.clone();
        let bind = options.bind;
        let hosts = options.tls_hosts.clone();
        // Clients check the certificate with the real time, whatever the test clock says.
        let now = SystemTime::now();
        let bundle = spawn_blocking(move || {
            prepare_tls(&tls_settings, location.as_deref(), bind, &hosts, now)
        })
        .await
        .into_app_err("TLS preparation task cancelled")??;
        Some(bundle)
    } else {
        None
    };

    let scheme = if tls_bundle.is_some() {
        "https"
    } else {
        "http"
    };
    let external_origin = match options.external_origin {
        Some(origin) => origin,
        None => {
            let host = match data_addr.ip() {
                IpAddr::V6(v6) => format!("[{v6}]"),
                IpAddr::V4(v4) => v4.to_string(),
            };
            Origin::parse(&format!("{scheme}://{host}:{}", data_addr.port()))
                .into_app_err("failed to derive external origin")?
        }
    };
    let guard = RequestGuard::new(
        scheme,
        &external_origin,
        tls_bundle
            .as_ref()
            .map_or(options.tls_hosts.as_slice(), |tls| tls.names.as_slice()),
        options.allow_hosts,
        options.allow_origins,
    )?;

    let metrics = Arc::new(RegistryMetrics::new());
    let backend_healthy = Arc::new(AtomicBool::new(false));
    let seed_complete = Arc::new(AtomicBool::new(options.seed_file.is_none()));
    let receipts_slot: Arc<RwLock<Vec<SeedReceipt>>> = Arc::new(RwLock::new(Vec::new()));

    // Perform initial backend probe and optional seeding before marking /readyz ready.
    let initial_probe = upstream.check_backend().await;
    let initial_ok = initial_probe.as_ref().is_ok_and(|p| p.is_ready());
    backend_healthy.store(initial_ok, Ordering::SeqCst);

    let mut seed_receipts = Vec::new();
    if let Some(seed_path) = &options.seed_file {
        if !initial_ok {
            return Err(AppError::new(
                "cannot apply --seed because upstream OCI registry backend is unreachable",
            ));
        }
        let seed_client = OciClient::new(
            options.registry_origin.clone(),
            &ca_refs,
            options.header_timeout,
        )
        .into_app_err("failed to build OCI seed client")?;
        seed_receipts = apply_seed_file(&seed_client, seed_path)
            .await
            .into_app_err("failed to apply artifact seed manifest")?;
        if let Ok(mut guard) = receipts_slot.write() {
            guard.clone_from(&seed_receipts);
        }
        seed_complete.store(true, Ordering::SeqCst);
    }

    // Liveness checks only the Azcrate process; Readiness tracks upstream connectivity
    // AND required seed completion.
    let readiness = Readiness::new();
    readiness.set_ready(initial_ok && seed_complete.load(Ordering::SeqCst));

    let health_registry = HealthRegistry::new();
    health_registry.register_bound("azcrate");

    let status_metrics = Arc::clone(&metrics);
    let status_origin = external_origin.to_string();
    let status_receipts = Arc::clone(&receipts_slot);
    let status_backend = Arc::clone(&backend_healthy);
    let status_seeded = Arc::clone(&seed_complete);
    let status_fields = Arc::new(move || {
        let mut map = Map::new();
        map.insert("data_url".to_owned(), Value::String(status_origin.clone()));
        map.insert(
            "backend_reachable".to_owned(),
            json!(status_backend.load(Ordering::SeqCst)),
        );
        map.insert(
            "seed_complete".to_owned(),
            json!(status_seeded.load(Ordering::SeqCst)),
        );
        map.insert(
            "requests_total".to_owned(),
            json!(status_metrics.total_requests()),
        );
        map.insert(
            "errors_total".to_owned(),
            json!(status_metrics.total_errors()),
        );
        map.insert("bytes_in".to_owned(), json!(status_metrics.bytes_in()));
        map.insert("bytes_out".to_owned(), json!(status_metrics.bytes_out()));
        if let Ok(r) = status_receipts.read() {
            map.insert("seeded_artifacts".to_owned(), json!(*r));
        }
        map
    });

    let ext_routes = admin_extension_routes(
        options.faults.clone(),
        options.test_clock.clone(),
        Arc::clone(&metrics),
    );
    let admin_auth = match options.admin_auth {
        Some(auth) => auth,
        None => AdminAuth::new(
            "azcrate",
            AdminToken::generate().into_app_err("failed to generate an admin token")?,
        ),
    };
    let admin = Admin::new("azcrate", env!("CARGO_PKG_VERSION"), admin_auth.clone())
        .with_access(options.admin_access)
        .with_readiness(readiness.clone())
        .with_health(health_registry)
        .with_clock(Arc::clone(&options.clock))
        .with_metrics(metrics.into_renderer())
        .with_status_fields(status_fields)
        .with_routes(ext_routes);

    let proxy_state = Arc::new(ProxyState {
        upstream: upstream.clone(),
        external_origin: external_origin.clone(),
        guard,
        allow_upstream_deletes: options.allow_upstream_deletes,
        access: options.access,
        faults: options.faults,
        clock: Arc::clone(&options.clock),
        metrics: Arc::clone(&metrics),
        manifest_listings: ManifestListings::default(),
        concurrency: Arc::new(Semaphore::new(
            options
                .max_concurrent_requests
                .clamp(1, Semaphore::MAX_PERMITS),
        )),
    });
    let data_router = Router::new().fallback(dispatch).with_state(proxy_state);

    let admin_shutdown = shutdown.clone();
    let admin_task = spawn(async move {
        let _ = serve_admin(admin_tcp, admin, admin_shutdown).await;
    });

    let (ca_certificate_pem, ca_pem_path, data_task) = match tls_bundle {
        Some(bundle) => {
            let ca_pem = bundle.ca_certificate_pem;
            let ca_path = bundle.ca_pem_path;
            let listener = TlsListener::new(data_tcp, bundle.acceptor);
            let sd = shutdown.clone();
            let task = spawn(async move {
                let _keep_dir = bundle._temp_dir;
                serve_arty(listener, data_router, sd).await;
            });
            (ca_pem, ca_path, task)
        }
        None => {
            let task = spawn(serve_arty(data_tcp, data_router, shutdown.clone()));
            (None, None, task)
        }
    };

    // Background upstream readiness probe (keeps /readyz accurate without touching /healthz).
    let probe_shutdown = shutdown.clone();
    let probe_readiness = readiness.clone();
    let probe_task = spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_millis(500));
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tokio::select! {
                () = probe_shutdown.wait() => break,
                _ = interval.tick() => {
                    let ok = upstream.check_backend().await.is_ok_and(|p| p.is_ready());
                    let prev = backend_healthy.swap(ok, Ordering::SeqCst);
                    probe_readiness.set_ready(ok && seed_complete.load(Ordering::SeqCst));
                    if prev && !ok {
                        warn!("upstream OCI registry backend became unreachable");
                    } else if !prev && ok {
                        info!("upstream OCI registry backend is reachable");
                    }
                }
            }
        }
    });

    let host_registration = match options.host_admin_url.as_deref() {
        Some(url) if !url.trim().is_empty() => {
            HostRegistration::register(
                url,
                options.host_admin_token,
                admin_auth.token().clone(),
                admin_addr,
                &external_origin,
                data_addr.port(),
            )
            .await
        }
        _ => None,
    };

    info!(
        data_url = %external_origin,
        admin_addr = %admin_addr,
        "azcrate facade listening"
    );

    Ok(RunningServer {
        data_addr,
        admin_addr,
        external_origin,
        ca_certificate_pem,
        ca_pem_path,
        seed_receipts,
        metrics,
        readiness,
        shutdown,
        admin_auth,
        host_registration,
        data_task,
        admin_task,
        probe_task,
    })
}

/// Checks if a backend is healthy (`/v2/` probe).
pub async fn check_backend(origin: Origin, ca_certs: &[PathBuf]) -> Result<HealthStatus, AppError> {
    let refs: Vec<&std::path::Path> = ca_certs.iter().map(PathBuf::as_path).collect();
    let client = UpstreamClient::new(origin, &refs, DEFAULT_HEADER_TIMEOUT)
        .into_app_err("failed to build upstream probe client")?;
    match client.check_backend().await {
        Ok(probe) if probe.is_ready() => Ok(HealthStatus::Healthy),
        Ok(_) | Err(_) => Ok(HealthStatus::Unhealthy),
    }
}
