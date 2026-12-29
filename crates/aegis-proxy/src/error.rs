use aegis_config::ConfigError;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum ProxyError {
    #[error(transparent)]
    Config(#[from] ConfigError),
    #[error("TLS error: {0}")]
    Tls(String),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("upstream error: {0}")]
    Upstream(String),
    #[error("runtime error: {0}")]
    Runtime(String),
    #[error("WASM filter error: {0}")]
    Wasm(#[from] aegis_wasm::WasmError),
    #[error("Gateway API error: {0}")]
    Gateway(#[from] aegis_gateway::GatewayError),
}
