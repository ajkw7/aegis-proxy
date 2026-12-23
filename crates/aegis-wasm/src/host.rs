use crate::bindings::aegis::filter::host::{self, FilterError, LogLevel};
use crate::bindings::exports::aegis::filter::hooks::LocalResponse as GuestLocalResponse;
use crate::error::WasmError;
use bytes::Bytes;
use http::header::{HeaderName, HeaderValue};
use http::{HeaderMap, StatusCode};
use tracing::{debug, error, info, warn};
use wasmtime::ResourceLimiter;
use wasmtime::component::Linker;
use wasmtime_wasi::{ResourceTable, WasiCtx, WasiCtxBuilder, WasiCtxView, WasiView};

pub const MAX_HEADER_NAME_BYTES: usize = 256;
pub const MAX_HEADER_VALUE_BYTES: usize = 8192;
pub const MAX_PATH_BYTES: usize = 8192;
pub const MAX_LOCAL_BODY_BYTES: usize = 65_536;
pub const MAX_LOG_BYTES: usize = 1024;
pub const MAX_HEADER_MUTATIONS: usize = 64;
pub const MAX_TABLE_ELEMENTS: usize = 65_536;

const BLOCKED_HEADERS: [&str; 7] = [
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "proxy-connection",
    "transfer-encoding",
    "upgrade",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HookPhase {
    RequestHeaders,
    ResponseHeaders,
}

#[derive(Debug, Clone)]
pub struct LocalResponse {
    pub status: StatusCode,
    pub body: Bytes,
    pub headers: Vec<(HeaderName, HeaderValue)>,
}

#[derive(Debug, Clone)]
pub enum FilterAction {
    Continue,
    ShortCircuit(LocalResponse),
}

/// Bounds what one instance of a filter may allocate, over all of its memories and tables.
///
/// `wasmtime::StoreLimits` would apply its sizes to each memory and table on its own.
pub struct FilterLimits {
    max_memory_bytes: usize,
    memory_bytes: usize,
    table_elements: usize,
}

impl FilterLimits {
    pub fn new(max_memory_bytes: usize) -> Self {
        Self {
            max_memory_bytes,
            memory_bytes: 0,
            table_elements: 0,
        }
    }
}

/// The new total, if this growth is within both limits.
fn grown_total(
    total: usize,
    limit: usize,
    current: usize,
    desired: usize,
    maximum: Option<usize>,
) -> Option<usize> {
    if maximum.is_some_and(|max| desired > max) {
        return None;
    }
    total
        .checked_add(desired.saturating_sub(current))
        .filter(|new| *new <= limit)
}

// A growth that is allowed here but then fails stays counted. `memory_grow_failed` is no place to
// undo that: it is also called for growths that were never counted.
impl ResourceLimiter for FilterLimits {
    fn memory_growing(
        &mut self,
        current: usize,
        desired: usize,
        maximum: Option<usize>,
    ) -> wasmtime::Result<bool> {
        let total = grown_total(
            self.memory_bytes,
            self.max_memory_bytes,
            current,
            desired,
            maximum,
        );
        self.memory_bytes = total.unwrap_or(self.memory_bytes);
        Ok(total.is_some())
    }

    fn table_growing(
        &mut self,
        current: usize,
        desired: usize,
        maximum: Option<usize>,
    ) -> wasmtime::Result<bool> {
        let total = grown_total(
            self.table_elements,
            MAX_TABLE_ELEMENTS,
            current,
            desired,
            maximum,
        );
        self.table_elements = total.unwrap_or(self.table_elements);
        Ok(total.is_some())
    }

    // Components with WASI Preview 2 adapters create multiple internal core instances/tables.
    fn instances(&self) -> usize {
        32
    }

    fn tables(&self) -> usize {
        32
    }

    fn memories(&self) -> usize {
        4
    }
}

pub struct HostState {
    pub phase: HookPhase,
    pub method: String,
    pub path: String,
    pub status: u16,
    pub headers: HeaderMap,
    pub config_json: String,
    pub mutations: usize,
    pub limits: FilterLimits,
    wasi: WasiCtx,
    table: ResourceTable,
}

impl HostState {
    pub fn new(
        phase: HookPhase,
        method: String,
        path: String,
        status: u16,
        headers: HeaderMap,
        config_json: String,
        limits: FilterLimits,
    ) -> Self {
        Self {
            phase,
            method,
            path,
            status,
            headers,
            config_json,
            mutations: 0,
            limits,
            // Strictly sandboxed WASI Preview 2 context: no env, args, stdio, fs, or network.
            wasi: WasiCtxBuilder::new().build(),
            table: ResourceTable::new(),
        }
    }

    fn take_mutation_slot(&mut self) -> Result<(), FilterError> {
        if self.mutations >= MAX_HEADER_MUTATIONS {
            return Err(FilterError::MutationLimitExceeded);
        }
        self.mutations += 1;
        Ok(())
    }
}

impl WasiView for HostState {
    fn ctx(&mut self) -> WasiCtxView<'_> {
        WasiCtxView {
            ctx: &mut self.wasi,
            table: &mut self.table,
        }
    }
}

pub fn register_host_interfaces(linker: &mut Linker<HostState>) -> Result<(), wasmtime::Error> {
    wasmtime_wasi::p2::add_to_linker_async(linker)?;
    host::add_to_linker::<HostState, wasmtime::component::HasSelf<HostState>>(linker, |state| {
        state
    })?;
    Ok(())
}

impl host::Host for HostState {
    fn get_method(&mut self) -> String {
        self.method.clone()
    }

    fn get_path(&mut self) -> String {
        self.path.clone()
    }

    fn set_path(&mut self, path: String) -> Result<(), FilterError> {
        if self.phase != HookPhase::RequestHeaders {
            return Err(FilterError::InvalidPhase);
        }
        if path.len() > MAX_PATH_BYTES || !path.starts_with('/') {
            return Err(FilterError::InvalidArgument);
        }
        self.take_mutation_slot()?;
        self.path = path;
        Ok(())
    }

    fn get_status(&mut self) -> Option<u16> {
        match self.phase {
            HookPhase::RequestHeaders => None,
            HookPhase::ResponseHeaders => Some(self.status),
        }
    }

    fn set_status(&mut self, code: u16) -> Result<(), FilterError> {
        if self.phase != HookPhase::ResponseHeaders {
            return Err(FilterError::InvalidPhase);
        }
        if !(100..=599).contains(&code) || StatusCode::from_u16(code).is_err() {
            return Err(FilterError::InvalidArgument);
        }
        self.take_mutation_slot()?;
        self.status = code;
        Ok(())
    }

    fn get_header(&mut self, name: String) -> Option<String> {
        if name.len() > MAX_HEADER_NAME_BYTES {
            return None;
        }
        let header_name = HeaderName::from_bytes(name.as_bytes()).ok()?;
        self.headers
            .get(&header_name)
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned)
    }

    fn set_header(&mut self, name: String, value: String) -> Result<(), FilterError> {
        let (header_name, header_value) = parse_header_pair(&name, &value)?;
        if is_blocked_header(&header_name) {
            return Err(FilterError::BlockedHeader);
        }
        self.take_mutation_slot()?;
        self.headers.insert(header_name, header_value);
        Ok(())
    }

    fn remove_header(&mut self, name: String) -> Result<(), FilterError> {
        let header_name = parse_header_name(&name)?;
        if is_blocked_header(&header_name) {
            return Err(FilterError::BlockedHeader);
        }
        self.take_mutation_slot()?;
        self.headers.remove(&header_name);
        Ok(())
    }

    fn get_config(&mut self) -> String {
        self.config_json.clone()
    }

    fn log(&mut self, level: LogLevel, message: String) {
        let msg = truncate_utf8(&message, MAX_LOG_BYTES);
        match level {
            LogLevel::Debug => debug!(target: "aegis_wasm::guest", "{msg}"),
            LogLevel::Info => info!(target: "aegis_wasm::guest", "{msg}"),
            LogLevel::Warn => warn!(target: "aegis_wasm::guest", "{msg}"),
            LogLevel::Error => error!(target: "aegis_wasm::guest", "{msg}"),
        }
    }
}

pub(crate) fn validate_local_response(
    name: &str,
    raw: GuestLocalResponse,
) -> Result<LocalResponse, WasmError> {
    if !(100..=599).contains(&raw.status) {
        return Err(WasmError::Protocol {
            name: name.to_string(),
            message: format!("invalid local response status {}", raw.status),
        });
    }
    let status = StatusCode::from_u16(raw.status).map_err(|_| WasmError::Protocol {
        name: name.to_string(),
        message: format!("invalid local response status {}", raw.status),
    })?;
    if raw.body.len() > MAX_LOCAL_BODY_BYTES {
        return Err(WasmError::Protocol {
            name: name.to_string(),
            message: format!(
                "local response body size {} exceeds limit {MAX_LOCAL_BODY_BYTES}",
                raw.body.len()
            ),
        });
    }
    if raw.headers.len() > MAX_HEADER_MUTATIONS {
        return Err(WasmError::Protocol {
            name: name.to_string(),
            message: format!(
                "local response header count {} exceeds limit {MAX_HEADER_MUTATIONS}",
                raw.headers.len()
            ),
        });
    }
    let mut headers = Vec::with_capacity(raw.headers.len());
    for (k, v) in raw.headers {
        let (header_name, header_value) =
            parse_header_pair(&k, &v).map_err(|_| WasmError::Protocol {
                name: name.to_string(),
                message: format!("invalid local response header '{k}'"),
            })?;
        if is_blocked_header(&header_name) {
            return Err(WasmError::Protocol {
                name: name.to_string(),
                message: format!("blocked hop-by-hop header '{k}' in local response"),
            });
        }
        headers.push((header_name, header_value));
    }
    Ok(LocalResponse {
        status,
        body: Bytes::from(raw.body),
        headers,
    })
}

fn is_blocked_header(name: &HeaderName) -> bool {
    BLOCKED_HEADERS.contains(&name.as_str())
}

fn parse_header_name(name: &str) -> Result<HeaderName, FilterError> {
    if name.len() > MAX_HEADER_NAME_BYTES {
        return Err(FilterError::InvalidArgument);
    }
    HeaderName::from_bytes(name.as_bytes()).map_err(|_| FilterError::InvalidArgument)
}

fn parse_header_pair(name: &str, value: &str) -> Result<(HeaderName, HeaderValue), FilterError> {
    let header_name = parse_header_name(name)?;
    if value.len() > MAX_HEADER_VALUE_BYTES {
        return Err(FilterError::InvalidArgument);
    }
    let header_value =
        HeaderValue::from_bytes(value.as_bytes()).map_err(|_| FilterError::InvalidArgument)?;
    Ok((header_name, header_value))
}

fn truncate_utf8(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}
