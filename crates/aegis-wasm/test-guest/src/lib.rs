wit_bindgen::generate!({
    path: "../wit/filter.wit",
    world: "proxy-filter",
});

use aegis::filter::host::{self, FilterError, LogLevel};
use exports::aegis::filter::hooks::{Guest, LocalResponse, RequestAction};
use std::time::{Duration, SystemTime};

struct TestFilter;

impl Guest for TestFilter {
    fn on_request_headers() -> RequestAction {
        let cfg = host::get_config();
        let mode = json_string_field(&cfg, "mode").unwrap_or("noop");
        match mode {
            "mutate_headers" => run_mutate_headers(),
            "rewrite_path" => run_rewrite_path(&cfg),
            "short_circuit" => RequestAction::ShortCircuit(LocalResponse {
                status: 401,
                headers: vec![("x-denied-by".to_string(), "aegis-wasm".to_string())],
                body: b"unauthorized".to_vec(),
            }),
            "invalid_status" => RequestAction::ShortCircuit(LocalResponse {
                status: 99,
                headers: Vec::new(),
                body: Vec::new(),
            }),
            "invalid_header" => RequestAction::ShortCircuit(LocalResponse {
                status: 403,
                headers: vec![("connection".to_string(), "close".to_string())],
                body: b"bad".to_vec(),
            }),
            "oversized_body" => RequestAction::ShortCircuit(LocalResponse {
                status: 500,
                headers: Vec::new(),
                body: vec![0u8; 70_000],
            }),
            "wasi_p2" => run_wasi_p2(),
            "print" => {
                println!("hello from stdout");
                eprintln!("hello from stderr");
                let _ = host::set_header("x-printed", "1");
                RequestAction::Continue
            }
            "sleep" => {
                std::thread::sleep(sleep_time(&cfg));
                let _ = host::set_header("x-slept", "1");
                RequestAction::Continue
            }
            "spin" => run_spin(),
            "grow_memory" => run_grow_memory(),
            "proxy_rewrite" => {
                let _ = host::set_header("x-from-wasm", "hello");
                let _ = host::set_path("/v2/ok");
                RequestAction::Continue
            }
            "proxy_auth" => RequestAction::ShortCircuit(LocalResponse {
                status: 401,
                headers: Vec::new(),
                body: b"denied".to_vec(),
            }),
            "version_v1" => {
                let _ = host::set_header("x-from-wasm", "v1");
                RequestAction::Continue
            }
            "version_v2" => {
                let _ = host::set_header("x-from-wasm", "v2");
                RequestAction::Continue
            }
            _ => RequestAction::Continue,
        }
    }

    fn on_response_headers() {
        let cfg = host::get_config();
        let mode = json_string_field(&cfg, "mode").unwrap_or("noop");
        match mode {
            "order_b" => {
                let _ = host::set_header("x-order", "b");
            }
            "order_a" => {
                if host::set_path("/nope") != Err(FilterError::InvalidPhase) {
                    return;
                }
                let _ = host::set_status(201);
                if host::get_header("x-order").as_deref() == Some("b") {
                    let _ = host::set_header("x-order", "b-then-a");
                }
            }
            "proxy_rewrite" => {
                let _ = host::set_header("x-wasm-resp", "yes");
            }
            "sleep_response" => {
                std::thread::sleep(sleep_time(&cfg));
                let _ = host::set_header("x-slept", "1");
            }
            _ => {}
        }
    }
}

fn sleep_time(cfg: &str) -> Duration {
    let ms = json_string_field(cfg, "sleep_ms").and_then(|v| v.parse().ok());
    Duration::from_millis(ms.unwrap_or(60_000))
}

fn run_mutate_headers() -> RequestAction {
    assert_eq!(host::set_header("x-wasm-tag", "injected"), Ok(()));
    assert_eq!(host::remove_header("x-drop-me"), Ok(()));
    assert_eq!(
        host::set_header("connection", "keep-alive"),
        Err(FilterError::BlockedHeader)
    );
    assert_eq!(
        host::remove_header("connection"),
        Err(FilterError::BlockedHeader)
    );
    RequestAction::Continue
}

fn run_rewrite_path(cfg: &str) -> RequestAction {
    assert_eq!(host::get_status(), None);
    assert_eq!(host::set_path("bad"), Err(FilterError::InvalidArgument));
    assert_eq!(host::set_header("x-cfg", cfg), Ok(()));
    assert_eq!(host::set_path("/rewritten?ok=1"), Ok(()));
    RequestAction::Continue
}

fn run_wasi_p2() -> RequestAction {
    let _now = SystemTime::now();
    host::log(LogLevel::Info, "hello from wasip2");
    let _ = host::set_header("x-wasi-ok", "1");
    RequestAction::Continue
}

fn run_spin() -> RequestAction {
    let mut i = 0u64;
    loop {
        i = i.wrapping_add(1);
        std::hint::black_box(i);
    }
}

fn run_grow_memory() -> RequestAction {
    let mut buf = vec![0u8; 8 * 1024 * 1024];
    buf[0] = 1;
    std::hint::black_box(buf);
    RequestAction::Continue
}

fn json_string_field<'a>(json: &'a str, key: &str) -> Option<&'a str> {
    let needle = format!("\"{key}\":\"");
    let start = json.find(&needle)? + needle.len();
    let rest = &json[start..];
    let end = rest.find('"')?;
    Some(&rest[..end])
}

export!(TestFilter);
