#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use aegis_config::WasmFilterConfig;
use aegis_wasm::{FilterAction, HOOK_TIMEOUT, WasmError, WasmFilterRegistry};
use http::header::{HeaderName, HeaderValue};
use http::{HeaderMap, Method, StatusCode};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::OnceLock;
use std::time::{Duration, Instant};

const DEFAULT_FUEL: u64 = 5_000_000;
const DEFAULT_MEM: usize = 4 * 1024 * 1024;

fn guest_component_bytes() -> &'static [u8] {
    static BYTES: OnceLock<Vec<u8>> = OnceLock::new();
    BYTES.get_or_init(|| {
        let crate_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
        let manifest = crate_dir.join("test-guest").join("Cargo.toml");
        let output = Command::new(env!("CARGO"))
            .args([
                "build",
                "--locked",
                "--manifest-path",
                manifest.to_str().unwrap(),
                "--target",
                "wasm32-wasip2",
                "--release",
            ])
            .output()
            .expect("failed to invoke cargo for test-guest");
        assert!(
            output.status.success(),
            "test-guest build failed:\nstdout:\n{}\nstderr:\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        let wasm_path = crate_dir
            .join("test-guest")
            .join("target")
            .join("wasm32-wasip2")
            .join("release")
            .join("aegis_wasm_test_guest.wasm");
        std::fs::read(&wasm_path).expect("failed to read compiled test-guest component")
    })
}

fn filter_cfg(
    name: &str,
    mode: &str,
    fail_open: bool,
    max_fuel: u64,
    max_memory_bytes: usize,
) -> WasmFilterConfig {
    let mut config = HashMap::new();
    config.insert("mode".to_string(), mode.to_string());
    WasmFilterConfig {
        name: name.to_string(),
        path: PathBuf::from("aegis_wasm_test_guest.wasm"),
        fail_open,
        max_fuel,
        max_memory_bytes,
        config,
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn request_header_mutation_and_hop_by_hop_rejection() {
    let reg = WasmFilterRegistry::compile_from_bytes(&[(
        filter_cfg("hdr", "mutate_headers", false, DEFAULT_FUEL, DEFAULT_MEM),
        guest_component_bytes(),
    )])
    .unwrap();
    let mut path = "/hello".to_string();
    let mut headers = HeaderMap::new();
    headers.insert(
        HeaderName::from_static("x-drop-me"),
        HeaderValue::from_static("bye"),
    );

    let outcome = reg
        .run_request_headers(&["hdr".to_string()], &Method::GET, &mut path, &mut headers)
        .await
        .unwrap();
    assert!(matches!(outcome.action, FilterAction::Continue));
    assert_eq!(headers.get("x-wasm-tag").unwrap(), "injected");
    assert!(headers.get("x-drop-me").is_none());
    assert!(headers.get("connection").is_none());
    assert_eq!(outcome.stats.invocations, 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn path_rewrite_and_config_read() {
    let mut cfg = filter_cfg("rw", "rewrite_path", false, DEFAULT_FUEL, DEFAULT_MEM);
    cfg.config.insert("env".to_string(), "staging".to_string());
    let reg = WasmFilterRegistry::compile_from_bytes(&[(cfg, guest_component_bytes())]).unwrap();

    let mut path = "/orig".to_string();
    let mut headers = HeaderMap::new();
    let outcome = reg
        .run_request_headers(&["rw".to_string()], &Method::GET, &mut path, &mut headers)
        .await
        .unwrap();
    assert!(matches!(outcome.action, FilterAction::Continue));
    assert_eq!(path, "/rewritten?ok=1");
    let raw_cfg = headers.get("x-cfg").unwrap().to_str().unwrap();
    let parsed: serde_json::Value = serde_json::from_str(raw_cfg).unwrap();
    assert_eq!(parsed["env"], "staging");
    assert_eq!(parsed["mode"], "rewrite_path");
}

#[tokio::test(flavor = "multi_thread")]
async fn short_circuit_local_response_with_headers() {
    let reg = WasmFilterRegistry::compile_from_bytes(&[(
        filter_cfg("auth", "short_circuit", false, DEFAULT_FUEL, DEFAULT_MEM),
        guest_component_bytes(),
    )])
    .unwrap();
    let mut path = "/secret".to_string();
    let mut headers = HeaderMap::new();

    let outcome = reg
        .run_request_headers(&["auth".to_string()], &Method::GET, &mut path, &mut headers)
        .await
        .unwrap();
    assert_eq!(outcome.stats.short_circuits, 1);
    match outcome.action {
        FilterAction::ShortCircuit(resp) => {
            assert_eq!(resp.status, StatusCode::UNAUTHORIZED);
            assert_eq!(&resp.body[..], b"unauthorized");
            assert_eq!(resp.headers.len(), 1);
            assert_eq!(resp.headers[0].0.as_str(), "x-denied-by");
            assert_eq!(resp.headers[0].1.to_str().unwrap(), "aegis-wasm");
        }
        FilterAction::Continue => panic!("expected short-circuit response"),
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn invalid_local_response_is_rejected_or_failed_open() {
    for mode in ["invalid_status", "invalid_header", "oversized_body"] {
        let reg_closed = WasmFilterRegistry::compile_from_bytes(&[(
            filter_cfg(mode, mode, false, DEFAULT_FUEL, DEFAULT_MEM),
            guest_component_bytes(),
        )])
        .unwrap();
        let mut path = "/".to_string();
        let mut headers = HeaderMap::new();
        let err = reg_closed
            .run_request_headers(&[mode.to_string()], &Method::GET, &mut path, &mut headers)
            .await
            .err()
            .unwrap_or_else(|| panic!("{mode} must fail when fail_open is false"));
        assert!(matches!(err, WasmError::Protocol { .. }), "{mode}: {err}");

        let reg_open = WasmFilterRegistry::compile_from_bytes(&[(
            filter_cfg(mode, mode, true, DEFAULT_FUEL, DEFAULT_MEM),
            guest_component_bytes(),
        )])
        .unwrap();
        let outcome = reg_open
            .run_request_headers(&[mode.to_string()], &Method::GET, &mut path, &mut headers)
            .await
            .unwrap();
        assert!(matches!(outcome.action, FilterAction::Continue));
        assert_eq!(outcome.stats.errors, 1);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn response_hooks_run_in_reverse_order_and_mutate_status() {
    let reg = WasmFilterRegistry::compile_from_bytes(&[
        (
            filter_cfg("a", "order_a", false, DEFAULT_FUEL, DEFAULT_MEM),
            guest_component_bytes(),
        ),
        (
            filter_cfg("b", "order_b", false, DEFAULT_FUEL, DEFAULT_MEM),
            guest_component_bytes(),
        ),
    ])
    .unwrap();

    let mut status = StatusCode::OK;
    let mut headers = HeaderMap::new();
    let outcome = reg
        .run_response_headers(
            &["a".to_string(), "b".to_string()],
            &Method::GET,
            "/",
            &mut status,
            &mut headers,
        )
        .await
        .unwrap();
    assert_eq!(outcome.stats.invocations, 2);
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(headers.get("x-order").unwrap(), "b-then-a");
}

#[tokio::test(flavor = "multi_thread")]
async fn wasi_preview2_clock_and_host_logging_work() {
    let reg = WasmFilterRegistry::compile_from_bytes(&[(
        filter_cfg("wasi", "wasi_p2", false, DEFAULT_FUEL, DEFAULT_MEM),
        guest_component_bytes(),
    )])
    .unwrap();
    let mut path = "/".to_string();
    let mut headers = HeaderMap::new();
    let outcome = reg
        .run_request_headers(&["wasi".to_string()], &Method::GET, &mut path, &mut headers)
        .await
        .unwrap();
    assert!(matches!(outcome.action, FilterAction::Continue));
    assert_eq!(headers.get("x-wasi-ok").unwrap(), "1");
}

#[tokio::test(flavor = "multi_thread")]
async fn fuel_exhaustion_respects_fail_open() {
    let reg_closed = WasmFilterRegistry::compile_from_bytes(&[(
        filter_cfg("spin", "spin", false, 500_000, DEFAULT_MEM),
        guest_component_bytes(),
    )])
    .unwrap();
    let mut path = "/".to_string();
    let mut headers = HeaderMap::new();
    let err = reg_closed
        .run_request_headers(&["spin".to_string()], &Method::GET, &mut path, &mut headers)
        .await
        .err()
        .expect("fail-closed must error");
    assert!(matches!(err, WasmError::Execution { .. }));

    let reg_open = WasmFilterRegistry::compile_from_bytes(&[(
        filter_cfg("spin", "spin", true, 500_000, DEFAULT_MEM),
        guest_component_bytes(),
    )])
    .unwrap();
    let outcome = reg_open
        .run_request_headers(&["spin".to_string()], &Method::GET, &mut path, &mut headers)
        .await
        .unwrap();
    assert!(matches!(outcome.action, FilterAction::Continue));
    assert_eq!(outcome.stats.errors, 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn memory_limit_blocks_unbounded_grow() {
    let reg = WasmFilterRegistry::compile_from_bytes(&[(
        filter_cfg("mem", "grow_memory", false, DEFAULT_FUEL, 2 * 1024 * 1024),
        guest_component_bytes(),
    )])
    .unwrap();
    let mut path = "/".to_string();
    let mut headers = HeaderMap::new();
    let err = reg
        .run_request_headers(&["mem".to_string()], &Method::GET, &mut path, &mut headers)
        .await
        .err()
        .expect("memory limit must fail");
    assert!(matches!(err, WasmError::Execution { .. }));
}

#[test]
fn invalid_modules_and_components_are_rejected_at_compile_time() {
    let core_module = br#"(module (memory (export "memory") 1) (func (export "on_request_headers") (result i32) (i32.const 0)))"#;
    let err = WasmFilterRegistry::compile_from_bytes(&[(
        filter_cfg("core", "noop", false, DEFAULT_FUEL, DEFAULT_MEM),
        core_module,
    )])
    .err()
    .expect("core module must be rejected");
    assert!(matches!(err, WasmError::Compile { .. }), "{err}");

    let empty_component = br#"(component)"#;
    let err = WasmFilterRegistry::compile_from_bytes(&[(
        filter_cfg("empty", "noop", false, DEFAULT_FUEL, DEFAULT_MEM),
        empty_component,
    )])
    .err()
    .expect("empty component must fail");
    assert!(matches!(err, WasmError::InvalidModule { .. }), "{err}");
}

/// A filter that does nothing, with this in its core module.
fn hooks_component(core: &str) -> Vec<u8> {
    include_str!("noop.wat")
        .replace(";; core", core)
        .into_bytes()
}

/// Loads a component with `max_memory_bytes` of 1 MiB, which are 16 pages.
fn load_with_16_pages(core: &str) -> Result<WasmFilterRegistry, WasmError> {
    let cfg = filter_cfg("limits", "noop", false, 100_000, 16 * 65_536);
    WasmFilterRegistry::compile_from_bytes(&[(cfg, &hooks_component(core))])
}

#[test]
fn memory_limit_covers_all_memories_together() {
    // One more page is in every such component.
    load_with_16_pages("(memory 7) (memory 8)").unwrap();
    // `memory.grow` returns -1 when refused, which `unreachable` then turns into an error.
    let grow = |a: u32, b: u32| {
        format!(
            "(memory $a 1) (memory $b 1)
             (func $grow
                (if (i32.eq (memory.grow $a (i32.const {a})) (i32.const -1)) (then unreachable))
                (if (i32.eq (memory.grow $b (i32.const {b})) (i32.const -1)) (then unreachable)))
             (start $grow)"
        )
    };
    load_with_16_pages(&grow(6, 7)).unwrap();

    for core in ["(memory 8) (memory 8)", &grow(7, 7)] {
        let err = load_with_16_pages(core).err().expect("17 pages must fail");
        assert!(
            err.to_string().contains("cannot be instantiated"),
            "{core}: {err}"
        );
    }
}

#[test]
fn table_elements_are_limited_over_all_tables() {
    load_with_16_pages("(table 30000 funcref) (table 30000 funcref)").unwrap();
    let err = load_with_16_pages("(table 40000 funcref) (table 40000 funcref)")
        .err()
        .expect("too many table elements must fail");
    assert!(err.to_string().contains("cannot be instantiated"), "{err}");
}

#[test]
fn endless_start_function_is_rejected_at_load() {
    let err = load_with_16_pages("(func $s (loop (br 0))) (start $s)")
        .err()
        .expect("endless start must fail");
    assert!(err.to_string().contains("cannot be instantiated"), "{err}");
}

#[tokio::test(flavor = "multi_thread")]
async fn guest_may_print_and_sleep_on_a_runtime() {
    for (mode, header) in [("print", "x-printed"), ("sleep", "x-slept")] {
        let mut cfg = filter_cfg(mode, mode, false, DEFAULT_FUEL, DEFAULT_MEM);
        cfg.config.insert("sleep_ms".to_string(), "20".to_string());
        let reg =
            WasmFilterRegistry::compile_from_bytes(&[(cfg, guest_component_bytes())]).unwrap();
        // Spawned, as in the proxy, which needs the future to be `Send`.
        let headers = tokio::spawn(async move {
            let mut path = "/".to_string();
            let mut headers = HeaderMap::new();
            reg.run_request_headers(&[mode.to_string()], &Method::GET, &mut path, &mut headers)
                .await
                .unwrap();
            headers
        })
        .await
        .unwrap();
        assert_eq!(headers.get(header).unwrap(), "1");
    }
}

fn assert_timed_out(err: &WasmError, started: Instant) {
    assert!(matches!(err, WasmError::Execution { .. }), "{err}");
    assert!(err.to_string().contains("timed out"), "{err}");
    assert_prompt(started);
}

fn assert_prompt(started: Instant) {
    let elapsed = started.elapsed();
    assert!(elapsed >= HOOK_TIMEOUT, "{elapsed:?}");
    assert!(
        elapsed < HOOK_TIMEOUT + Duration::from_secs(5),
        "{elapsed:?}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn waiting_or_busy_hooks_time_out_and_respect_fail_open() {
    // Too much fuel for `spin` to run out of it in time.
    for mode in ["sleep", "spin"] {
        for fail_open in [false, true] {
            let cfg = filter_cfg(mode, mode, fail_open, u64::MAX, DEFAULT_MEM);
            let reg =
                WasmFilterRegistry::compile_from_bytes(&[(cfg, guest_component_bytes())]).unwrap();
            let mut path = "/".to_string();
            let mut headers = HeaderMap::new();
            let started = Instant::now();
            let result = reg
                .run_request_headers(&[mode.to_string()], &Method::GET, &mut path, &mut headers)
                .await;
            if fail_open {
                let outcome = result.unwrap();
                assert!(matches!(outcome.action, FilterAction::Continue));
                assert_eq!(outcome.stats.errors, 1);
                assert_prompt(started);
            } else {
                assert_timed_out(&result.err().expect("fail-closed must error"), started);
            }
            assert!(headers.is_empty());
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn response_hook_times_out_and_respects_fail_open() {
    for fail_open in [false, true] {
        let cfg = filter_cfg("s", "sleep_response", fail_open, DEFAULT_FUEL, DEFAULT_MEM);
        let reg =
            WasmFilterRegistry::compile_from_bytes(&[(cfg, guest_component_bytes())]).unwrap();
        let mut status = StatusCode::OK;
        let mut headers = HeaderMap::new();
        let started = Instant::now();
        let result = reg
            .run_response_headers(
                &["s".to_string()],
                &Method::GET,
                "/",
                &mut status,
                &mut headers,
            )
            .await;
        if fail_open {
            assert_eq!(result.unwrap().stats.errors, 1);
            assert_prompt(started);
        } else {
            assert_timed_out(&result.err().expect("fail-closed must error"), started);
        }
        assert!(headers.is_empty());
    }
}

/// The worker must stay free for other tasks while a guest computes or waits.
#[tokio::test(flavor = "current_thread")]
async fn hooks_do_not_block_the_worker() {
    for mode in ["sleep", "spin"] {
        let cfg = filter_cfg(mode, mode, false, u64::MAX, DEFAULT_MEM);
        let reg =
            WasmFilterRegistry::compile_from_bytes(&[(cfg, guest_component_bytes())]).unwrap();
        let names = [mode.to_string()];
        let mut path = "/".to_string();
        let mut headers = HeaderMap::new();
        tokio::select! {
            biased;
            _ = reg.run_request_headers(&names, &Method::GET, &mut path, &mut headers) => {
                panic!("{mode} kept the only worker until its timeout")
            }
            () = tokio::time::sleep(HOOK_TIMEOUT / 10) => {}
        }
    }
}

#[test]
fn components_that_cannot_be_instantiated_are_rejected_at_load() {
    let unknown_import = br#"
        (component
            (import "env:missing/fn" (func $f))
        )
    "#;
    // 200 pages are 12.5 MiB.
    let too_much_memory = br#"
        (component
            (core module $m (memory 200))
            (core instance $i (instantiate $m))
        )
    "#;
    let endless_start = br#"
        (component
            (core module $m
                (func $s (loop (br 0)))
                (start $s)
            )
            (core instance $i (instantiate $m))
        )
    "#;
    for (what, wat) in [
        ("import", unknown_import.as_slice()),
        ("memory", too_much_memory.as_slice()),
        ("start", endless_start.as_slice()),
    ] {
        for fail_open in [false, true] {
            let cfg = filter_cfg(what, "noop", fail_open, 100_000, 4 * 1024 * 1024);
            let err = WasmFilterRegistry::compile_from_bytes(&[(cfg, wat)])
                .err()
                .unwrap_or_else(|| panic!("{what} must fail"));
            assert!(
                matches!(
                    err,
                    WasmError::InvalidModule { .. } | WasmError::Compile { .. }
                ),
                "{what}: {err}"
            );
        }
    }
}
