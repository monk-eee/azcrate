//! `azcrate` command-line interface built directly on `azuniverse-runtime`.

use crate::access::{AccessPolicy, BasicCredential, BearerValidator};
use crate::conformance;
use crate::host_reg;
use crate::launcher_exec::{start_owned, stop_owned};
use crate::oci_client::OciClient;
use crate::registry::ALLOW_UPSTREAM_DELETES_ENV;
use crate::request_guard::{ALLOW_HOST_ENV, ALLOW_ORIGIN_ENV};
use crate::seed_runner::apply_seed_file;
use crate::upstream::DEFAULT_HEADER_TIMEOUT;
use crate::{DEFAULT_ADMIN_PORT, DEFAULT_PORT, ServerOptions, start_server};
use azcrate_oci::access::RegistryRole;
use azcrate_oci::launcher::EnginePreference;
use azcrate_oci::oci::Origin;
use azuniverse_clock::{Clock, SystemClock, TestClock};
use azuniverse_faults::Faults;
use azuniverse_identity::{
    JwksCache, KeySet, RemoteJwksOptions, RemoteJwksValidator, ValidationMode, Validator,
    ValidatorConfig,
};
use azuniverse_runtime::boot::{BootOptions, block_on_with, disable_seismograph_recording};
use azuniverse_runtime::{
    AdminAccessArgs, AdminAuth, AdminTokenSource, AllowedHost, ConformanceCommand, RuntimeArgs,
    RuntimeDefaults, Shutdown, WebOrigin, admin_get, init_logging, print_error, shutdown_on_signal,
    validate_bind_safety,
};
use clap::{Args, Parser, Subcommand, ValueEnum};
use ohno::{AppError, IntoAppError as _};
use std::io::Write as _;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

/// Environment variable holding extra admin host names, separated by commas.
const ALLOW_ADMIN_HOST_ENV: &str = "AZCRATE_ALLOW_ADMIN_HOST";

#[derive(Parser, Debug)]
#[command(
    name = "azcrate",
    version,
    about = "Local Azure Container Registry (ACR) and OCI compatibility facade built on Azuniverse",
    // Without this, `--help` shows the flattened `RuntimeArgs` doc comment as the description.
    long_about = None
)]
struct Cli {
    #[command(flatten)]
    runtime: RuntimeArgs,

    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand, Debug)]
enum Command {
    /// Serve the Azcrate OCI/ACR facade against one fixed private OCI registry backend.
    Serve(Box<ServeCmd>),
    /// Start an owned pinned Distribution backend container (optional local convenience).
    Up(UpCmd),
    /// Stop and remove only the owned backend container recorded under `--location`.
    Down(DownCmd),
    /// Apply a bounded TOML artifact seed manifest directly against an OCI registry origin.
    Seed(SeedCmd),
    /// Query a running Azcrate instance via its admin endpoint.
    Status(StatusCmd),
    /// Export the canonical Azcrate conformance manifest (`json` or `markdown`).
    Conformance {
        #[command(subcommand)]
        command: ConformanceCommand,
    },
}

#[derive(Args, Debug)]
struct StatusCmd {
    /// Query `/readyz` instead of `/status` and exit non-zero unless ready (for distroless healthchecks).
    #[arg(long)]
    ready: bool,
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum EngineArg {
    Auto,
    Podman,
    Docker,
}

impl From<EngineArg> for EnginePreference {
    fn from(value: EngineArg) -> Self {
        match value {
            EngineArg::Auto => Self::Auto,
            EngineArg::Podman => Self::Podman,
            EngineArg::Docker => Self::Docker,
        }
    }
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum AuthArg {
    Off,
    Basic,
    Jwks,
}

#[derive(Args, Debug)]
struct ServeCmd {
    /// Fixed private upstream OCI registry origin (e.g. `http://127.0.0.1:5000`).
    #[arg(long, value_name = "ORIGIN")]
    registry: String,
    /// Optional CA PEM file(s) used to verify HTTPS connections to the upstream registry.
    #[arg(long = "registry-ca", value_name = "PATH")]
    registry_ca: Vec<PathBuf>,
    /// Data listener port (`0` picks an ephemeral port; distinct from `--admin-port`).
    #[arg(long, default_value_t = DEFAULT_PORT)]
    port: u16,
    /// Explicit external origin advertised in rewritten `Location` and `Link` headers.
    #[arg(long, value_name = "ORIGIN")]
    external_origin: Option<String>,
    /// Explicitly allow private HTTP on the data listener instead of defaulting to trusted HTTPS.
    #[arg(long)]
    allow_insecure_http: bool,
    /// Extra host name for the generated certificate (repeatable). The registry also answers to it.
    /// A wildcard covers one label, so `*.com` would trust every name directly under `.com`. Use
    /// names you control.
    #[arg(long = "tls-host", value_name = "HOST")]
    tls_hosts: Vec<String>,
    /// Extra host name the registry listener answers to, without a port (repeatable; also
    /// `AZCRATE_ALLOW_HOST`, comma-separated). Local, private and certificate names need no setting.
    #[arg(long = "allow-host", value_name = "NAME")]
    allow_hosts: Vec<AllowedHost>,
    /// Accept registry requests from a web page at this exact origin, such as
    /// `http://localhost:8080` (repeatable; also `AZCRATE_ALLOW_ORIGIN`, comma-separated). The
    /// browser shows the page the replies only if the upstream registry sends CORS headers.
    #[arg(long = "allow-origin", value_name = "ORIGIN")]
    allow_origins: Vec<WebOrigin>,
    #[command(flatten)]
    admin_access: AdminAccessArgs,
    /// Pass deletes on to the upstream registry (also `AZCRATE_ALLOW_UPSTREAM_DELETES=true`).
    /// Deletes can't be undone, so only use this for a registry that is yours to change.
    #[arg(long)]
    allow_upstream_deletes: bool,
    /// PEM server certificate chain path (must be paired with `--tls-key`).
    #[arg(long, value_name = "PATH")]
    tls_cert: Option<PathBuf>,
    /// PEM private key path (must be paired with `--tls-key`).
    #[arg(long, value_name = "PATH")]
    tls_key: Option<PathBuf>,
    /// PKCS#12 (.pfx/.p12) server identity bundle path.
    #[arg(long, value_name = "PATH")]
    tls_pfx: Option<PathBuf>,
    /// Password for `--tls-pfx`.
    #[arg(long, value_name = "PASSWORD")]
    tls_pfx_password: Option<String>,
    /// Authentication mode (`off` anonymous baseline, `basic`, or `jwks` for local Azguard tokens).
    #[arg(long, value_enum, default_value_t = AuthArg::Off)]
    auth: AuthArg,
    /// Local Basic reader credential (`user:pass`, repeatable).
    #[arg(long = "basic-reader", value_name = "USER:PASS")]
    basic_readers: Vec<String>,
    /// Local Basic writer credential (`user:pass`, repeatable).
    #[arg(long = "basic-writer", value_name = "USER:PASS")]
    basic_writers: Vec<String>,
    /// Local JWKS JSON file path for `--auth jwks`.
    #[arg(long = "jwks-file", value_name = "PATH", conflicts_with = "jwks_url")]
    jwks_file: Option<PathBuf>,
    /// Live remote JWKS URL for `--auth jwks` (auto-refreshes across Azguard key rotations).
    #[arg(long = "jwks-url", value_name = "URL", conflicts_with = "jwks_file")]
    jwks_url: Option<String>,
    /// Accepted JWT issuer(s) for `--auth jwks` (repeatable).
    #[arg(long = "issuer", value_name = "ISSUER")]
    issuers: Vec<String>,
    /// Accepted JWT audience(s) for `--auth jwks` (repeatable).
    #[arg(long = "audience", value_name = "AUDIENCE")]
    audiences: Vec<String>,
    /// Answer `503` when more than this many requests wait for a response at once. No limit
    /// unless set.
    #[arg(long, value_name = "REQUESTS")]
    max_concurrent: Option<usize>,
    /// Seconds without progress before an upstream request fails with `504`. Time spent
    /// sending an upload does not count while data keeps moving.
    #[arg(long, default_value_t = 30)]
    upstream_timeout_secs: u64,
    /// Gracefully stop when standard input closes.
    #[arg(long)]
    shutdown_on_stdin_eof: bool,
}

#[derive(Args, Debug)]
struct UpCmd {
    /// Container engine selection (`auto` probes Podman then Docker).
    #[arg(long, value_enum, default_value_t = EngineArg::Auto)]
    engine: EngineArg,
    /// Digest-pinned Distribution registry image reference (`repo@sha256:...`).
    #[arg(long, value_name = "IMAGE@SHA256")]
    registry_image: Option<String>,
    /// Loopback host port mapped to the private backend (`0` selects an ephemeral port).
    #[arg(long, default_value_t = 0)]
    backend_port: u16,
}

#[derive(Args, Debug)]
struct DownCmd {
    /// Also delete the owned persistent registry volume and state file.
    #[arg(long)]
    clean: bool,
}

#[derive(Args, Debug)]
struct SeedCmd {
    /// Target OCI registry origin (e.g. `http://127.0.0.1:5000` or `https://127.0.0.1:10060`).
    #[arg(long, value_name = "ORIGIN")]
    registry: String,
    /// Bounded TOML artifact seed manifest path.
    #[arg(long, value_name = "PATH")]
    file: PathBuf,
    /// Optional CA PEM file(s) for trusting HTTPS connections to `--registry`.
    #[arg(long = "ca-cert", value_name = "PATH")]
    ca_certs: Vec<PathBuf>,
}

/// CLI entrypoint called from `main.rs`.
pub fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            print_error(format_args!("error: {err}"));
            ExitCode::FAILURE
        }
    }
}

fn run() -> Result<(), AppError> {
    let cli = Cli::parse();
    let defaults = RuntimeDefaults {
        product: "azcrate",
        admin_port: DEFAULT_ADMIN_PORT,
        location: PathBuf::from("./data"),
    };
    let runtime = cli
        .runtime
        .resolve(&defaults)
        .into_app_err("invalid Azcrate runtime flags")?;

    match cli.command {
        Command::Serve(cmd) => run_serve(runtime, *cmd),
        Command::Up(cmd) => {
            let location = runtime
                .location
                .ok_or_else(|| AppError::new("azcrate up requires a persistent --location"))?;
            let state = start_owned(
                cmd.engine.into(),
                &location,
                cmd.registry_image.as_deref(),
                cmd.backend_port,
            )
            .into_app_err("failed to start owned registry backend")?;
            println!(
                "azcrate backend ready: engine={} container={} origin=http://127.0.0.1:{} owner_id={}",
                state.engine, state.container_name, state.registry_port, state.owner_id
            );
            println!(
                "\nStart Azcrate in front of it:\n\n  azcrate serve --registry http://127.0.0.1:{} --location \"{}\" --allow-upstream-deletes\n\n\
                 --allow-upstream-deletes lets clients delete images from this registry. Leave it out to keep them.",
                state.registry_port,
                location.display()
            );
            Ok(())
        }
        Command::Down(cmd) => {
            let location = runtime
                .location
                .ok_or_else(|| AppError::new("azcrate down requires --location"))?;
            let stopped = stop_owned(&location, cmd.clean)
                .into_app_err("failed to stop owned registry backend")?;
            if stopped {
                println!("azcrate owned backend stopped (clean={})", cmd.clean);
            } else {
                println!(
                    "no owned azcrate backend state found at {}",
                    location.display()
                );
            }
            Ok(())
        }
        Command::Seed(cmd) => {
            let origin = Origin::parse(&cmd.registry).into_app_err("invalid --registry origin")?;
            let boot = BootOptions::new("azcrate-seed");
            block_on_with(&boot, |_| async move {
                let ca_refs: Vec<&std::path::Path> =
                    cmd.ca_certs.iter().map(PathBuf::as_path).collect();
                let client = OciClient::new(origin, &ca_refs, DEFAULT_HEADER_TIMEOUT)
                    .into_app_err("failed to create OCI seed client")?;
                let receipts = apply_seed_file(&client, &cmd.file)
                    .await
                    .into_app_err("artifact seeding failed")?;
                let json = serde_json::to_string_pretty(&receipts)
                    .into_app_err("failed to serialize seed receipts")?;
                println!("{json}");
                Ok::<(), AppError>(())
            })
            .into_app_err("seed runtime failed")?
        }
        Command::Status(cmd) => {
            let resp = if cmd.ready {
                admin_get(&runtime.admin_url(), "/readyz")
            } else {
                runtime
                    .admin_client()
                    .into_app_err("failed to read the Azcrate admin token")?
                    .get("/status")
            }
            .into_app_err("failed to query Azcrate admin endpoint")?;
            if resp.status == 401 {
                return Err(AppError::new(
                    "the Azcrate admin API refused the request (HTTP 401): pass the same \
                     --location as serve, or set AZCRATE_ADMIN_TOKEN or AZCRATE_ADMIN_TOKEN_FILE \
                     (or --admin-token-file) to the server's admin token",
                ));
            }
            if cmd.ready && resp.status != 200 {
                return Err(AppError::new(format!(
                    "azcrate is not ready (HTTP {}): {}",
                    resp.status, resp.body
                )));
            }
            println!("{}", resp.body);
            Ok(())
        }
        Command::Conformance { command } => {
            let ConformanceCommand::Export { format } = command;
            println!("{}", conformance::render(format));
            Ok(())
        }
    }
}

fn run_serve(runtime: azuniverse_runtime::RuntimeConfig, cmd: ServeCmd) -> Result<(), AppError> {
    validate_bind_safety(
        &[runtime.bind, runtime.admin_addr.ip()],
        runtime.test_clock.is_enabled(),
        runtime.fault_injection,
    )
    .into_app_err("unsafe bind configuration")?;

    init_logging(&runtime.log).map_err(|error| {
        AppError::new(match &runtime.log.file {
            Some(path) => format!("--log-file {}: {error}", path.display()),
            None => error.to_string(),
        })
    })?;
    if !runtime.seismograph_monitor {
        disable_seismograph_recording();
    }

    let registry_origin =
        Origin::parse(&cmd.registry).into_app_err("invalid --registry backend origin")?;
    let external_origin = cmd
        .external_origin
        .as_deref()
        .map(Origin::parse)
        .transpose()
        .into_app_err("invalid --external-origin")?;

    let (clock, test_clock): (Arc<dyn Clock>, Option<Arc<TestClock>>) =
        if let Some(tc) = runtime.test_clock.to_clock() {
            let tc = Arc::new(tc);
            (tc.clone(), Some(tc))
        } else {
            (Arc::new(SystemClock), None)
        };

    let faults = runtime
        .fault_injection
        .then(|| Arc::new(Faults::new(runtime.fault_seed.unwrap_or(0))));

    // Validate --jwks-url eagerly so CLI errors surface before spawning listeners.
    let jwks_url = cmd.jwks_url.as_deref().map(parse_jwks_url).transpose()?;

    // Default to trusted HTTPS via azuniverse-tls unless --allow-insecure-http is explicitly set.
    let tls = if cmd.allow_insecure_http {
        if cmd.tls_cert.is_some() || cmd.tls_key.is_some() || cmd.tls_pfx.is_some() {
            return Err(AppError::new(
                "--allow-insecure-http cannot be combined with TLS certificate flags",
            ));
        }
        None
    } else {
        let has_explicit_tls =
            cmd.tls_cert.is_some() || cmd.tls_key.is_some() || cmd.tls_pfx.is_some();
        azuniverse_tls::Settings::resolve(
            azuniverse_tls::TlsOptions {
                cert: cmd.tls_cert.clone(),
                key: cmd.tls_key.clone(),
                pfx: cmd.tls_pfx.clone(),
                pfx_password: cmd.tls_pfx_password.clone(),
                generate: (!has_explicit_tls).then_some(true),
            },
            azuniverse_tls::TlsOptions::default(),
        )
        .into_app_err("invalid TLS configuration")?
    };

    let mut allow_hosts = cmd.allow_hosts.clone();
    allow_hosts.extend(env_list(ALLOW_HOST_ENV)?);
    let mut allow_origins = cmd.allow_origins.clone();
    allow_origins.extend(env_list(ALLOW_ORIGIN_ENV)?);
    let admin_access = cmd
        .admin_access
        .clone()
        .resolve(None)
        .into_app_err("invalid --allow-admin-host")?
        .allow_hosts(env_list::<AllowedHost>(ALLOW_ADMIN_HOST_ENV)?);
    let allow_upstream_deletes = cmd.allow_upstream_deletes || upstream_deletes_from_env()?;

    let host_admin_url = std::env::var(host_reg::ADMIN_URL_ENV).ok();
    let host_admin_token = host_reg::host_admin_token(
        std::env::var(host_reg::ADMIN_TOKEN_ENV).ok().as_deref(),
        std::env::var(host_reg::ADMIN_TOKEN_FILE_ENV)
            .ok()
            .as_deref(),
    )
    .map_err(AppError::new)?;
    let admin_auth = runtime
        .load_admin_token()
        .into_app_err("failed to load the Azcrate admin token")?;
    let token_source = admin_token_source(&admin_auth, &runtime.admin_token);
    let data_scheme = if tls.is_some() { "https" } else { "http" };
    let admin_notice = runtime.clone();

    let boot = BootOptions::new("azcrate");
    block_on_with(&boot, |_| async move {
        let access = build_access_policy(
            &cmd,
            jwks_url,
            runtime.bind.is_loopback(),
            Arc::clone(&clock),
        )?;

        let shutdown = Shutdown::new();
        let sig_shutdown = shutdown.clone();
        let stdin_eof = cmd.shutdown_on_stdin_eof;
        let _sig_task = azuniverse_runtime::exec::spawn(async move {
            let _ = shutdown_on_signal(sig_shutdown, stdin_eof).await;
        });

        let options = ServerOptions {
            registry_origin,
            backend_ca_certs: cmd.registry_ca,
            bind: runtime.bind,
            port: cmd.port,
            admin_addr: runtime.admin_addr,
            location: runtime.location,
            external_origin,
            tls,
            tls_hosts: cmd.tls_hosts,
            allow_hosts,
            allow_origins,
            admin_access,
            admin_auth: Some(admin_auth),
            allow_upstream_deletes,
            seed_file: runtime.seed,
            access,
            faults,
            clock,
            test_clock,
            max_concurrent_requests: cmd
                .max_concurrent
                .unwrap_or(crate::registry::DEFAULT_MAX_CONCURRENT_REQUESTS),
            header_timeout: Duration::from_secs(cmd.upstream_timeout_secs.max(1)),
            host_admin_url,
            host_admin_token,
        };

        let server = start_server(options, shutdown.clone()).await?;
        admin_notice.log_admin_address(server.admin_addr);
        announce_listeners(
            data_scheme,
            server.data_addr,
            server.admin_addr,
            &token_source,
        );
        shutdown.wait().await;
        server.stop().await;
        Ok::<(), AppError>(())
    })
    .into_app_err("Azcrate runtime exited with error")?
}

/// Says where the admin token is, never the token itself.
fn admin_token_source(auth: &AdminAuth, source: &AdminTokenSource) -> String {
    match (auth.file(), source) {
        (Some(path), _) => format!(
            "azcrate admin token file: {}",
            std::path::absolute(path)
                .unwrap_or_else(|_| path.to_owned())
                .display()
        ),
        (None, AdminTokenSource::Variable { name, .. }) => {
            format!("azcrate admin token variable: {name}")
        }
        (None, _) => "azcrate admin token variable: AZCRATE_ADMIN_TOKEN".to_owned(),
    }
}

/// The URL a client on this machine uses: an unspecified address becomes loopback.
fn local_url(scheme: &str, addr: SocketAddr) -> String {
    let ip = match addr.ip() {
        IpAddr::V4(ip) if ip.is_unspecified() => IpAddr::V4(Ipv4Addr::LOCALHOST),
        IpAddr::V6(ip) if ip.is_unspecified() => IpAddr::V6(Ipv6Addr::LOCALHOST),
        ip => ip,
    };
    format!("{scheme}://{}", SocketAddr::new(ip, addr.port()))
}

/// Prints the bound listeners and where the admin token is, once both listeners are bound.
fn announce_listeners(data_scheme: &str, data: SocketAddr, admin: SocketAddr, token_source: &str) {
    // Scripts read these lines to find ephemeral ports. One may close standard output once it
    // has what it needs, which must not end the server as `println!` would.
    let mut out = std::io::stdout().lock();
    let _ = writeln!(out, "azcrate data plane: {}", local_url(data_scheme, data));
    let _ = writeln!(out, "azcrate admin: {}", local_url("http", admin));
    let _ = writeln!(out, "{token_source}");
    let _ = out.flush();
}

fn upstream_deletes_from_env() -> Result<bool, AppError> {
    match std::env::var(ALLOW_UPSTREAM_DELETES_ENV) {
        Ok(value) if value.is_empty() || value == "false" => Ok(false),
        Ok(value) if value == "true" => Ok(true),
        Err(std::env::VarError::NotPresent) => Ok(false),
        Ok(_) | Err(_) => Err(AppError::new(format!(
            "{ALLOW_UPSTREAM_DELETES_ENV} must be true or false"
        ))),
    }
}

/// Reads a comma-separated list; blank entries are ignored and invalid ones are errors.
fn env_list<T>(name: &str) -> Result<Vec<T>, AppError>
where
    T: std::str::FromStr<Err: std::fmt::Display>,
{
    let value = match std::env::var(name) {
        Ok(value) => value,
        Err(std::env::VarError::NotPresent) => return Ok(Vec::new()),
        Err(err) => return Err(AppError::new(format!("{name}: {err}"))),
    };
    value
        .split(',')
        .map(str::trim)
        .filter(|item| !item.is_empty())
        .map(|item| {
            item.parse()
                .map_err(|err| AppError::new(format!("{name} value '{item}': {err}")))
        })
        .collect()
}

/// Validates `--jwks-url`: requires `https://` unless pointing at loopback (`localhost`, `127.0.0.1`, `[::1]`).
fn parse_jwks_url(raw: &str) -> Result<azuniverse_http::Uri, AppError> {
    let uri = raw
        .parse::<http::Uri>()
        .into_app_err("--jwks-url is not a valid URL")?;
    let scheme = uri
        .scheme_str()
        .ok_or_else(|| AppError::new("--jwks-url must include http:// or https://"))?;
    let host = uri
        .host()
        .ok_or_else(|| AppError::new("--jwks-url must include a host"))?;
    let is_loopback = host.eq_ignore_ascii_case("localhost")
        || host
            .trim_matches(|c| c == '[' || c == ']')
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback());
    match scheme {
        "https" => {}
        "http" if is_loopback => {}
        "http" => {
            return Err(AppError::new(
                "--jwks-url must use https:// unless it points at loopback",
            ));
        }
        _ => {
            return Err(AppError::new("--jwks-url must include http:// or https://"));
        }
    }
    azuniverse_http::Uri::try_from(raw).into_app_err("--jwks-url is not a valid URL")
}

fn build_access_policy(
    cmd: &ServeCmd,
    jwks_url: Option<azuniverse_http::Uri>,
    loopback: bool,
    clock: Arc<dyn Clock>,
) -> Result<AccessPolicy, AppError> {
    if !matches!(cmd.auth, AuthArg::Jwks) && (cmd.jwks_file.is_some() || jwks_url.is_some()) {
        return Err(AppError::new(
            "--jwks-file and --jwks-url require --auth jwks",
        ));
    }

    if matches!(cmd.auth, AuthArg::Off)
        && cmd.basic_readers.is_empty()
        && cmd.basic_writers.is_empty()
    {
        return Ok(AccessPolicy::Anonymous);
    }

    let mut basic_users = Vec::new();
    for pair in &cmd.basic_readers {
        let (u, p) = pair
            .split_once(':')
            .ok_or_else(|| AppError::new("--basic-reader must have USER:PASS format"))?;
        basic_users.push(BasicCredential::new(u, p, RegistryRole::Reader));
    }
    for pair in &cmd.basic_writers {
        let (u, p) = pair
            .split_once(':')
            .ok_or_else(|| AppError::new("--basic-writer must have USER:PASS format"))?;
        basic_users.push(BasicCredential::new(u, p, RegistryRole::Writer));
    }

    let bearer_validator = match cmd.auth {
        AuthArg::Off => None,
        AuthArg::Basic => {
            if basic_users.is_empty() {
                return Err(AppError::new(
                    "--auth basic requires at least one --basic-reader or --basic-writer",
                ));
            }
            None
        }
        AuthArg::Jwks => {
            let cfg = ValidatorConfig {
                mode: ValidationMode::Jwks,
                issuers: cmd.issuers.clone(),
                audiences: cmd.audiences.clone(),
                ..ValidatorConfig::default()
            };
            cfg.check(loopback)
                .into_app_err("invalid JWKS validator configuration")?;

            if let Some(uri) = jwks_url {
                let remote_opts = RemoteJwksOptions::default();
                let http_clock = tick::Clock::new_tokio();
                let client = azuniverse_http::client(&http_clock, remote_opts.attempt_timeout)
                    .into_app_err("failed to build outbound HTTP client for --jwks-url")?;
                let cache = Arc::new(
                    JwksCache::new(client, uri, http_clock, remote_opts)
                        .into_app_err("failed to configure --jwks-url cache")?,
                );
                let remote = RemoteJwksValidator::new(cfg, cache, clock)
                    .into_app_err("failed to initialize remote JWKS validator")?;
                Some(BearerValidator::Remote(Arc::new(remote)))
            } else {
                let jwks_path = cmd.jwks_file.as_ref().ok_or_else(|| {
                    AppError::new("--auth jwks requires --jwks-file <PATH> or --jwks-url <URL>")
                })?;
                let jwks_json = std::fs::read_to_string(jwks_path)
                    .into_app_err("failed to read --jwks-file")?;
                let keyset = KeySet::from_jwks(jwks_json.as_bytes())
                    .into_app_err("invalid JWKS JSON in --jwks-file")?;
                let validator = Validator::new(cfg, keyset, clock)
                    .into_app_err("failed to initialize JWKS validator")?;
                Some(BearerValidator::Static(Arc::new(validator)))
            }
        }
    };

    Ok(AccessPolicy::Enforced {
        basic_users,
        bearer_validator,
        realm: "azcrate".to_owned(),
    })
}
