use crate::bindings::exports::aegis::filter::hooks::RequestAction;
use crate::bindings::{ProxyFilter, ProxyFilterPre};
use crate::error::WasmError;
use crate::host::{
    FilterAction, FilterLimits, HookPhase, HostState, register_host_interfaces,
    validate_local_response,
};
use aegis_config::WasmFilterConfig;
use http::{HeaderMap, Method, StatusCode};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tracing::warn;
use wasmtime::component::{Component, Linker};
use wasmtime::{Config, Engine, Store};

/// How long one hook of one filter may take, instantiation included. Fuel does not run down
/// while a guest waits, as in a sleep.
pub const HOOK_TIMEOUT: Duration = Duration::from_secs(1);

/// Fuel after which a busy guest lets other tasks run, and `HOOK_TIMEOUT` is checked.
const FUEL_YIELD_INTERVAL: u64 = 100_000;

struct CompiledFilter {
    name: String,
    fail_open: bool,
    max_fuel: u64,
    max_memory_bytes: usize,
    config_json: Arc<str>,
    pre: ProxyFilterPre<HostState>,
}

#[derive(Debug, Default, Clone, Copy)]
pub struct FilterExecutionStats {
    pub invocations: u64,
    pub errors: u64,
    pub short_circuits: u64,
}

pub struct RequestFilterOutcome {
    pub action: FilterAction,
    pub stats: FilterExecutionStats,
}

pub struct ResponseFilterOutcome {
    pub stats: FilterExecutionStats,
}

pub struct WasmFilterRegistry {
    engine: Engine,
    filters: HashMap<String, Arc<CompiledFilter>>,
}

impl WasmFilterRegistry {
    pub fn empty() -> Result<Self, WasmError> {
        Self::compile(&[], None)
    }

    pub fn compile(
        configs: &[WasmFilterConfig],
        base_dir: Option<&Path>,
    ) -> Result<Self, WasmError> {
        let (engine, linker) = build_engine_and_linker()?;
        let mut filters = HashMap::with_capacity(configs.len());
        for cfg in configs {
            let resolved = resolve_filter_path(&cfg.path, base_dir);
            let bytes = std::fs::read(&resolved).map_err(|source| WasmError::Io {
                name: cfg.name.clone(),
                path: resolved.display().to_string(),
                source,
            })?;
            let compiled = compile_component(&engine, &linker, cfg, &bytes)?;
            filters.insert(cfg.name.clone(), Arc::new(compiled));
        }
        Ok(Self { engine, filters })
    }

    pub fn compile_from_bytes(entries: &[(WasmFilterConfig, &[u8])]) -> Result<Self, WasmError> {
        let (engine, linker) = build_engine_and_linker()?;
        let mut filters = HashMap::with_capacity(entries.len());
        for (cfg, bytes) in entries {
            let compiled = compile_component(&engine, &linker, cfg, bytes)?;
            filters.insert(cfg.name.clone(), Arc::new(compiled));
        }
        Ok(Self { engine, filters })
    }

    pub fn is_empty(&self) -> bool {
        self.filters.is_empty()
    }

    pub async fn run_request_headers(
        &self,
        filter_names: &[String],
        method: &Method,
        path_and_query: &mut String,
        headers: &mut HeaderMap,
    ) -> Result<RequestFilterOutcome, WasmError> {
        let mut stats = FilterExecutionStats::default();
        for name in filter_names {
            let filter = self
                .filters
                .get(name)
                .ok_or_else(|| WasmError::UnknownFilter(name.clone()))?;
            stats.invocations += 1;
            let state = HostState::new(
                HookPhase::RequestHeaders,
                method.as_str().to_string(),
                path_and_query.clone(),
                0,
                headers.clone(),
                filter.config_json.to_string(),
                FilterLimits::new(filter.max_memory_bytes),
            );
            match self.invoke_request_hook(filter, state).await {
                Ok((RequestAction::Continue, out)) => {
                    *path_and_query = out.path;
                    *headers = out.headers;
                }
                Ok((RequestAction::ShortCircuit(raw), _)) => {
                    match validate_local_response(&filter.name, raw) {
                        Ok(local) => {
                            stats.short_circuits += 1;
                            return Ok(RequestFilterOutcome {
                                action: FilterAction::ShortCircuit(local),
                                stats,
                            });
                        }
                        Err(err) => {
                            handle_filter_error(filter, &mut stats, err, "request")?;
                        }
                    }
                }
                Err(err) => {
                    handle_filter_error(filter, &mut stats, err, "request")?;
                }
            }
        }
        Ok(RequestFilterOutcome {
            action: FilterAction::Continue,
            stats,
        })
    }

    pub async fn run_response_headers(
        &self,
        filter_names: &[String],
        method: &Method,
        path_and_query: &str,
        status: &mut StatusCode,
        headers: &mut HeaderMap,
    ) -> Result<ResponseFilterOutcome, WasmError> {
        let mut stats = FilterExecutionStats::default();
        for name in filter_names.iter().rev() {
            let filter = self
                .filters
                .get(name)
                .ok_or_else(|| WasmError::UnknownFilter(name.clone()))?;
            stats.invocations += 1;
            let state = HostState::new(
                HookPhase::ResponseHeaders,
                method.as_str().to_string(),
                path_and_query.to_string(),
                status.as_u16(),
                headers.clone(),
                filter.config_json.to_string(),
                FilterLimits::new(filter.max_memory_bytes),
            );
            match self.invoke_response_hook(filter, state).await {
                Ok(out) => {
                    if let Ok(updated) = StatusCode::from_u16(out.status) {
                        *status = updated;
                    }
                    *headers = out.headers;
                }
                Err(err) => {
                    handle_filter_error(filter, &mut stats, err, "response")?;
                }
            }
        }
        Ok(ResponseFilterOutcome { stats })
    }

    async fn invoke_request_hook(
        &self,
        filter: &CompiledFilter,
        state: HostState,
    ) -> Result<(RequestAction, HostState), WasmError> {
        run_hook(filter, async {
            let (mut store, bindings) = instantiate(&self.engine, filter, state).await?;
            let action = bindings
                .aegis_filter_hooks()
                .call_on_request_headers(&mut store)
                .await?;
            Ok((action, store.into_data()))
        })
        .await
    }

    async fn invoke_response_hook(
        &self,
        filter: &CompiledFilter,
        state: HostState,
    ) -> Result<HostState, WasmError> {
        run_hook(filter, async {
            let (mut store, bindings) = instantiate(&self.engine, filter, state).await?;
            bindings
                .aegis_filter_hooks()
                .call_on_response_headers(&mut store)
                .await?;
            Ok(store.into_data())
        })
        .await
    }
}

async fn run_hook<T>(
    filter: &CompiledFilter,
    hook: impl Future<Output = Result<T, wasmtime::Error>>,
) -> Result<T, WasmError> {
    let message = match tokio::time::timeout(HOOK_TIMEOUT, hook).await {
        Ok(Ok(out)) => return Ok(out),
        Ok(Err(err)) => err.to_string(),
        Err(_) => timeout_message(),
    };
    Err(WasmError::Execution {
        name: filter.name.clone(),
        message,
    })
}

fn timeout_message() -> String {
    format!("timed out after {HOOK_TIMEOUT:?}")
}

fn build_engine_and_linker() -> Result<(Engine, Linker<HostState>), WasmError> {
    let mut engine_cfg = Config::new();
    engine_cfg.consume_fuel(true);
    engine_cfg.wasm_component_model(true);
    let engine = Engine::new(&engine_cfg).map_err(|e| WasmError::Compile {
        name: "<engine>".to_string(),
        message: e.to_string(),
    })?;
    let mut linker = Linker::new(&engine);
    register_host_interfaces(&mut linker).map_err(|e| WasmError::Compile {
        name: "<linker>".to_string(),
        message: e.to_string(),
    })?;
    Ok((engine, linker))
}

fn handle_filter_error(
    filter: &CompiledFilter,
    stats: &mut FilterExecutionStats,
    err: WasmError,
    phase: &str,
) -> Result<(), WasmError> {
    stats.errors += 1;
    if !filter.fail_open {
        return Err(err);
    }
    warn!(filter = %filter.name, error = %err, "fail-open WASM {phase} filter error");
    Ok(())
}

/// Creates a component instance within the filter's limits, which its start function counts towards.
async fn instantiate(
    engine: &Engine,
    filter: &CompiledFilter,
    state: HostState,
) -> Result<(Store<HostState>, ProxyFilter), wasmtime::Error> {
    let mut store = Store::new(engine, state);
    store.limiter(|s| &mut s.limits);
    store.set_fuel(filter.max_fuel)?;
    store.fuel_async_yield_interval(Some(FUEL_YIELD_INTERVAL))?;
    let bindings = filter.pre.instantiate_async(&mut store).await?;
    Ok((store, bindings))
}

/// Instantiates a filter once, from sync code that may itself run on a runtime. Blocking on a
/// future is not allowed there, hence the thread.
fn check_instantiation(
    engine: &Engine,
    filter: &CompiledFilter,
    state: HostState,
) -> Result<(), String> {
    let check = || {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .map_err(|e| e.to_string())?;
        runtime.block_on(async {
            match tokio::time::timeout(HOOK_TIMEOUT, instantiate(engine, filter, state)).await {
                Ok(Ok(_)) => Ok(()),
                Ok(Err(err)) => Err(format!("{err:#}")),
                Err(_) => Err(timeout_message()),
            }
        })
    };
    std::thread::scope(|scope| {
        std::thread::Builder::new()
            .name("wasm-filter-check".to_string())
            .spawn_scoped(scope, check)
            .map_err(|e| e.to_string())?
            .join()
            .unwrap_or_else(|_| Err("instantiation panicked".to_string()))
    })
}

fn resolve_filter_path(path: &Path, base_dir: Option<&Path>) -> PathBuf {
    if path.is_relative()
        && let Some(dir) = base_dir
    {
        return dir.join(path);
    }
    path.to_path_buf()
}

fn compile_component(
    engine: &Engine,
    linker: &Linker<HostState>,
    cfg: &WasmFilterConfig,
    bytes: &[u8],
) -> Result<CompiledFilter, WasmError> {
    let component = Component::new(engine, bytes).map_err(|e| WasmError::Compile {
        name: cfg.name.clone(),
        message: format!("{e:#}"),
    })?;
    let instance_pre =
        linker
            .instantiate_pre(&component)
            .map_err(|e| WasmError::InvalidModule {
                name: cfg.name.clone(),
                message: format!("component failed to link: {e:#}"),
            })?;
    let pre = ProxyFilterPre::new(instance_pre).map_err(|e| WasmError::InvalidModule {
        name: cfg.name.clone(),
        message: format!("component does not satisfy aegis:filter/proxy-filter world: {e:#}"),
    })?;
    let config_json = serde_json::to_string(&cfg.config).map_err(|e| WasmError::Compile {
        name: cfg.name.clone(),
        message: format!("failed to serialize filter config: {e}"),
    })?;
    let filter = CompiledFilter {
        name: cfg.name.clone(),
        fail_open: cfg.fail_open,
        max_fuel: cfg.max_fuel,
        max_memory_bytes: cfg.max_memory_bytes,
        config_json: Arc::from(config_json),
        pre,
    };
    // Initial memory size and start-function traps only show here, and would fail every request.
    let state = HostState::new(
        HookPhase::RequestHeaders,
        Method::GET.as_str().to_string(),
        "/".to_string(),
        StatusCode::OK.as_u16(),
        HeaderMap::new(),
        filter.config_json.to_string(),
        FilterLimits::new(filter.max_memory_bytes),
    );
    check_instantiation(engine, &filter, state).map_err(|e| WasmError::InvalidModule {
        name: cfg.name.clone(),
        message: format!("component cannot be instantiated: {e}"),
    })?;
    Ok(filter)
}
