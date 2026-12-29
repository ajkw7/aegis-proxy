use thiserror::Error;

#[derive(Debug, Error)]
pub enum GatewayError {
    #[error("gateway configuration error: {0}")]
    Config(String),
    #[error("TLS configuration error: {0}")]
    Tls(String),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("HTTP error: {0}")]
    Http(String),
    #[error("Kubernetes API returned status {status} for {path}: {body}")]
    ApiStatus {
        status: u16,
        path: String,
        body: String,
    },
    #[error("JSON serialization/deserialization error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("invalid base64 data: {0}")]
    Base64(String),
    #[error("watch frame exceeded maximum allowed size of {0} bytes")]
    WatchFrameTooLarge(usize),
    #[error("manifest bundle error: {0}")]
    Bundle(String),
}
