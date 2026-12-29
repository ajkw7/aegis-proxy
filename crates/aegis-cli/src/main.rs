use aegis_config::{ConnectionLimitsConfig, ListenersConfig, ProxyConfig, load_config_from_path};
use aegis_gateway::{ClusterSnapshot, translate};
use aegis_proxy::ProxyRuntime;
use anyhow::Result;
use clap::{Parser, Subcommand, ValueEnum};
use std::path::PathBuf;
use tracing::{info, warn};

#[derive(Parser)]
#[command(
    name = "aegis-proxy",
    version,
    about = "L7 reverse proxy & traffic manager (HTTP/2, HTTP/3, mTLS, Peak-EWMA, Little's Law, distributed rate limiting, circuit breaking, traffic shadowing)"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Run the reverse proxy with zero-downtime config and TLS hot-reload.
    Run {
        #[arg(short, long, default_value = "aegis.toml")]
        config: PathBuf,
    },
    /// Validate a TOML or JSON configuration file without starting listeners.
    Validate {
        #[arg(short, long, default_value = "aegis.toml")]
        config: PathBuf,
    },
    /// Write an annotated starter configuration file.
    InitConfig {
        #[arg(short, long, default_value = "aegis.toml")]
        output: PathBuf,
    },
    /// Compile a Kubernetes Gateway API JSON manifest bundle into an Aegis config.
    RenderGateway {
        /// Path to a JSON manifest bundle (array, Kubernetes List, or structured object).
        #[arg(short, long)]
        manifests: PathBuf,
        /// Optional base Aegis TOML/JSON config to merge translated clusters and routes into.
        #[arg(short, long)]
        base_config: Option<PathBuf>,
        /// GatewayClass spec.controllerName to claim.
        #[arg(long, default_value = "aegis.io/gateway-controller")]
        controller_name: String,
        /// Output serialization format.
        #[arg(short, long, value_enum, default_value = "toml")]
        format: RenderFormat,
    },
}

#[derive(Clone, Copy, ValueEnum)]
enum RenderFormat {
    Toml,
    Json,
}

const STARTER_CONFIG: &str = r#"# Aegis L7 Reverse Proxy & Traffic Manager configuration
node_id = "aegis-node-1"

[listeners]
http_addr = "127.0.0.1:8080"
# https_addr = "127.0.0.1:8443"
# http3_addr = "127.0.0.1:8443"
admin_addr = "127.0.0.1:9090"
# admin_token = "admin-secret" # required unless admin_addr is loopback
drain_timeout_ms = 15000

# [tls]
# cert_path = "certs/server.pem"
# key_path = "certs/server.key"
# client_auth = "required" # off | optional | required
# client_ca_path = "certs/client-ca.pem"
# forward_client_cert_headers = true

[rate_limit.backend]
type = "local"
# Distributed built-in peer sync:
# type = "peer_sync"
# peers = ["http://10.0.0.2:9090"]
# sync_interval_ms = 25
# window_ms = 1000
# auth_token = "shared-secret"
# Or Redis Lua GCRA:
# type = "redis"
# url = "redis://127.0.0.1:6379"
# key_prefix = "aegis:rl:"
# fail_open = true

[[clusters]]
name = "api-primary"
lb_policy = "peak_ewma"
ewma_decay_ms = 10000
endpoints = [
    { url = "http://127.0.0.1:3001", weight = 1 },
    { url = "http://127.0.0.1:3002", weight = 1 },
]

[clusters.circuit_breaker]
failure_rate_threshold = 0.5
consecutive_failures = 5
min_requests = 10
window_secs = 30
open_duration_ms = 10000
half_open_max_probes = 3
half_open_success_threshold = 2
max_ejection_percent = 100

[clusters.concurrency_limit]
initial_limit = 32
min_limit = 4
max_limit = 512
window_ms = 500
min_rtt_reset_windows = 20
smoothing = 0.35
tolerance = 2.0
backoff_ratio = 0.8

[[routes]]
name = "api"
path_match = { type = "prefix", value = "/api" }
backends = [{ cluster = "api-primary", weight = 1 }]

[routes.rate_limit]
requests_per_second = 100.0
burst = 25
key_by = { type = "client_ip" }
"#;

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    let cli = Cli::parse();
    match cli.command {
        Command::Validate { config } => {
            let cfg = load_config_from_path(&config)?;
            println!(
                "valid config: node_id={}, clusters={}, routes={}",
                cfg.node_id,
                cfg.clusters.len(),
                cfg.routes.len()
            );
        }
        Command::InitConfig { output } => {
            std::fs::write(&output, STARTER_CONFIG)?;
            println!("wrote starter config to {}", output.display());
        }
        Command::RenderGateway {
            manifests,
            base_config,
            controller_name,
            format,
        } => {
            let rendered = render_gateway_bundle(
                &manifests,
                base_config.as_deref(),
                &controller_name,
                format,
            )?;
            println!("{rendered}");
        }
        Command::Run { config } => {
            let cfg = load_config_from_path(&config)?;
            let runtime = ProxyRuntime::start(cfg, Some(config)).await?;
            info!(
                http = ?runtime.bound_addrs.http,
                https = ?runtime.bound_addrs.https,
                http3 = ?runtime.bound_addrs.http3,
                admin = ?runtime.bound_addrs.admin,
                "aegis-proxy ready"
            );

            shutdown_signal().await?;
            info!("shutdown signal received; draining connections");
            runtime.trigger_shutdown();
            tokio::select! {
                () = runtime.wait_stopped() => info!("drained"),
                res = shutdown_signal() => {
                    res?;
                    warn!("second shutdown signal received; exiting without draining");
                }
            }
        }
    }
    Ok(())
}

fn render_gateway_bundle(
    manifests_path: &std::path::Path,
    base_config_path: Option<&std::path::Path>,
    controller_name: &str,
    format: RenderFormat,
) -> Result<String> {
    let raw = std::fs::read_to_string(manifests_path)?;
    let snapshot = ClusterSnapshot::from_manifest_json(&raw)?;
    let base = match base_config_path {
        Some(path) => load_config_from_path(path)?,
        None => default_render_base_config(),
    };
    let output = translate(&snapshot, &base, controller_name, None);
    for diag in &output.diagnostics {
        eprintln!("warning: {diag}");
    }
    if !output.overlay.certificates.is_empty() {
        eprintln!(
            "warning: certificates from Secrets are not part of the rendered config; clients get the one of its [tls] section"
        );
    }
    output.proxy_config.validate()?;
    match format {
        RenderFormat::Toml => Ok(toml::to_string_pretty(&output.proxy_config)?),
        RenderFormat::Json => Ok(serde_json::to_string_pretty(&output.proxy_config)?),
    }
}

fn default_render_base_config() -> ProxyConfig {
    ProxyConfig {
        node_id: "aegis-node-1".to_string(),
        listeners: ListenersConfig {
            http_addr: Some("0.0.0.0:8080".to_string()),
            https_addr: None,
            http3_addr: None,
            admin_addr: Some("127.0.0.1:9090".to_string()),
            admin_token: None,
            alt_svc_port: None,
            drain_timeout_ms: 15_000,
            max_body_bytes: 10 * 1024 * 1024,
            limits: ConnectionLimitsConfig::default(),
            trusted_proxies: Vec::new(),
        },
        tls: None,
        spiffe: None,
        rate_limit: None,
        gateway: None,
        clusters: Vec::new(),
        routes: Vec::new(),
        wasm_filters: Vec::new(),
    }
}

/// Ctrl+C, or SIGTERM as sent by service managers and container runtimes.
#[cfg(unix)]
async fn shutdown_signal() -> std::io::Result<()> {
    use tokio::signal::unix::{SignalKind, signal};
    let mut term = signal(SignalKind::terminate())?;
    tokio::select! {
        res = tokio::signal::ctrl_c() => res,
        _ = term.recv() => Ok(()),
    }
}

#[cfg(not(unix))]
async fn shutdown_signal() -> std::io::Result<()> {
    tokio::signal::ctrl_c().await
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    #[test]
    fn starter_config_is_valid() {
        aegis_config::parse_config_str(super::STARTER_CONFIG, false).unwrap();
    }

    #[test]
    fn shipped_gateway_bundle_renders_valid_toml_and_json() {
        let bundle_path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../examples/gateway-api/bundle.json");
        let toml_out = super::render_gateway_bundle(
            &bundle_path,
            None,
            "aegis.io/gateway-controller",
            super::RenderFormat::Toml,
        )
        .unwrap();
        let parsed_toml = aegis_config::parse_config_str(&toml_out, false).unwrap();
        assert_eq!(parsed_toml.clusters.len(), 2);
        assert_eq!(parsed_toml.routes.len(), 1);

        let json_out = super::render_gateway_bundle(
            &bundle_path,
            None,
            "aegis.io/gateway-controller",
            super::RenderFormat::Json,
        )
        .unwrap();
        let parsed_json = aegis_config::parse_config_str(&json_out, true).unwrap();
        assert_eq!(parsed_json.clusters.len(), 2);
        assert_eq!(parsed_json.routes.len(), 1);
    }
}
