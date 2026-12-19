# Aegis Proxy

Rust L7 reverse proxy on `tokio`, `hyper`, `rustls` (`ring`), `quinn`, and `h3`.

Supports HTTP/1.1, HTTP/2 (`h2c`/TLS), and HTTP/3 (QUIC), downstream/upstream mTLS, live config and TLS reload via `ArcSwap`, Peak-EWMA/P2C load balancing, adaptive concurrency limiting, local/peer-sync/Redis GCRA rate limiting, circuit breaking, traffic shadowing, and `/healthz`, `/readyz`, `/metrics`, `/admin/*` endpoints.

```bash
cargo run -p aegis-cli -- validate --config examples/aegis.toml
cargo run -p aegis-cli -- init-config --output my-aegis.toml
cargo run -p aegis-cli -- run --config my-aegis.toml
```

```bash
cargo check --workspace --all-targets
cargo clippy --workspace --all-targets
cargo test --workspace
```
