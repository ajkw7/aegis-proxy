#![allow(
    unsafe_code,
    clippy::all,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic
)]

wasmtime::component::bindgen!({
    path: "wit/filter.wit",
    world: "proxy-filter",
    exports: { default: async },
});
