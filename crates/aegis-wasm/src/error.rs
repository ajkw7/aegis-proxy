use thiserror::Error;

#[derive(Debug, Error)]
pub enum WasmError {
    #[error("failed to read WASM filter '{name}' from {path}: {source}")]
    Io {
        name: String,
        path: String,
        source: std::io::Error,
    },
    #[error("failed to compile WASM filter '{name}': {message}")]
    Compile { name: String, message: String },
    #[error("invalid WASM filter component '{name}': {message}")]
    InvalidModule { name: String, message: String },
    #[error("unknown WASM filter '{0}'")]
    UnknownFilter(String),
    #[error("WASM filter '{name}' execution failed: {message}")]
    Execution { name: String, message: String },
    #[error("WASM filter '{name}' protocol violation: {message}")]
    Protocol { name: String, message: String },
}
