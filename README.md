# Aegis Proxy

Rust L7 reverse proxy on `tokio`, `hyper`, `rustls` (`ring`), `quinn`, and `h3`.

Supports HTTP/1.1, HTTP/2 (`h2c`/TLS), and HTTP/3 (QUIC), downstream/upstream mTLS, live config and TLS reload via `ArcSwap`, Peak-EWMA/P2C load balancing, adaptive concurrency limiting, local/peer-sync/Redis GCRA rate limiting, circuit breaking, traffic shadowing, streamed bodies (server-sent events, gRPC with trailers, WebSockets), and `/healthz`, `/readyz`, `/metrics`, `/admin/*` endpoints.

## Quick start

```bash
cargo run -p aegis-cli -- validate --config examples/aegis.toml
cargo run -p aegis-cli -- init-config --output my-aegis.toml
cargo run -p aegis-cli -- run --config my-aegis.toml
```

## Configuration and reload

Unknown config fields are an error, at startup and on reload. A reload that fails for any reason, including a certificate that does not belong to its key, leaves the running config in force. Certificates are also reloaded when a symlink on the way to them changes, as certbot and Kubernetes secrets do it. The files watched are those the active config refers to: the config itself, the listener's certificate, key and client CA, the clusters' `tls` files and the WASM modules.

A reload that changes `client_auth` or the client CA applies to every new connection, resumed TLS sessions included. Connections that are already open are checked against the new rules with the certificate they presented. Those that would not be accepted any more get no new requests, and requests in progress, WebSockets included, have `drain_timeout_ms` to finish. The others stay open. Other reloads leave TLS sessions valid. Concurrency limits keep counting the requests that were open before a reload. New `max_body_bytes` and `[listeners.limits]` values apply to new connections and requests; connections over a lowered `max_connections` stay open. Changed listener addresses need a restart, and the log says so.

## Rate limiting

Each key may use `burst` requests at once and gets them back at `requests_per_second`. `x-ratelimit-limit` is the burst.

- `peer_sync`: nodes send each other their counts every `sync_interval_ms`, so together they keep to one rate, but requests that arrive at several nodes at the same moment can exceed it until the counts have arrived. The excess is paid back afterwards. A new `node_id` keeps the counts, while a new `window_ms` starts counting from zero; change it on all peers, because nodes with different windows ignore each other's counts. Peers can be `http://` or `https://`; `https://` uses public CAs by default, or the node's SPIFFE X.509-SVID and trust bundles when `rate_limit.backend.spiffe = true` (with optional `allowed_spiffe_ids` / `allowed_trust_domains`). The log says when a peer cannot be reached.
- `redis`: `fail_open` decides about requests when Redis cannot be asked. It gets 500 ms to connect and 250 ms to answer. After a failure it is tried again after a second, by one request, and the others do not wait for it.

## Admin API

On a loopback `admin_addr` no setup is needed, but without a token requests from web pages (any request with an `Origin` header, or whose `Host` is not `localhost` or a loopback address) are refused. On any other address the proxy refuses to start without `listeners.admin_token`, and `peer_sync` also needs its own, different `rate_limit.backend.auth_token`. When a token is set, send it as `Authorization: Bearer <token>`; `/healthz` and `/readyz` stay open. `/admin/config` hides secrets, so its output cannot be loaded back as a config.

## Limits and timeouts

Client connections are bounded by `[listeners.limits]` (`max_connections` 10000, `header_read_timeout_ms` 30000, which also closes idle keep-alive connections and ends responses that the client stops accepting, for each HTTP/2 and HTTP/3 stream on its own and whether or not the client sends pings, `body_read_timeout_ms` 60000, `tls_handshake_timeout_ms` 10000, `stream_idle_timeout_ms` 300000). Upstream responses are bounded per cluster by `request_timeout_ms`, body included, and `max_response_bytes` (64 MiB). The body and request timeouts only count time spent waiting for the client or the upstream respectively, so neither pays for the other's slowness. A `GET`, `HEAD`, `DELETE` or `OPTIONS` request that leaves open whether it has a body is only passed on once its first data or its end has arrived.

## Streaming

Request and response bodies are passed on as they arrive. A limit that is hit after the response has started can only cut the connection or stream; it never makes a broken body look complete. Bodies are held in memory only for:

- Retries: on routes with `retries`, the request body (up to `max_body_bytes`) of requests that may be retried is read completely before it is sent. Such routes cannot carry client-streaming gRPC.
- Small responses: up to 64 KiB, if announced by `Content-Length`. If one breaks off or takes too long, it can still be retried or answered with 502 or 504. Longer responses and those of unknown length are not retried once they have started.
- Shadowing: a copy of the request body, up to `shadow.max_body_bytes`, is taken as it passes. The shadow request is sent once the body is complete.

Responses of type `text/event-stream` or `application/grpc*`, and WebSockets, have no limit on their size or total duration. They end when nothing has moved in either direction for `stream_idle_timeout_ms`. Request bodies always count towards `max_body_bytes`, and until a gRPC upstream has sent its response header, the request falls under the ordinary timeouts. Raise these limits for long client streams.

A stream, or an upload in progress, holds its slot in `concurrency_limit` until it ends, so leave room for them in the limits of such routes. The latency that adjusts the limit is the time to the response header, for the attempt that was answered. Refused, failed and timed out requests and 5xx answers do not count.

gRPC needs HTTP/2 to the upstream: `http2_prior_knowledge = true`, or `https` with an upstream that offers it. WebSocket handshakes (HTTP/1.1 only, on both sides) are the only upgrades passed on. An open WebSocket counts towards `max_connections`, is not shadowed, and is closed at the end of a drain.

## Paths

Paths with a `.` or `..` segment are answered with 400, because the upstream could resolve them to a path that no route allows. This includes `%2e`, `%2f`, `%5c` and `\` spellings and segments with parameters (`..;x`). All other paths are matched and forwarded as they were sent.

## Client addresses

`X-Forwarded-For`, `Forwarded` and `X-Real-IP` from clients are dropped, and upstreams get an `X-Forwarded-For` with the address of the connection. Behind a load balancer or CDN, list its addresses or CIDR ranges in `listeners.trusted_proxies`. Its headers are then kept, along with `X-Forwarded-Proto` (`http` or `https`) and `X-Forwarded-Host` if each is valid and sent once; otherwise, and for all other peers, these two describe the client's connection to this proxy. Also, the last `X-Forwarded-For` address that is not a trusted proxy is the client used by `client_ip` rate limits.

`X-Client-Cert-Subject`, `-CN`, `-Fingerprint` and `-Spiffe-Id` from clients are dropped before routing and, with `tls.forward_client_cert_headers`, set from the verified client certificate, so routes can match on them.

## SPIFFE / SPIRE workload identity

Aegis can verify X.509-SVID URI SANs (`spiffe://<trust-domain>/<path>`) on both downstream and upstream mTLS connections, and stream live SVID and trust-bundle rotations from the SPIFFE Workload API (`FetchX509SVID`):

- Configure `[spiffe]` with `workload_api_socket` (`unix:///...` on Unix or `tcp://host:port`; falls back to `SPIFFE_ENDPOINT_SOCKET`), optional `svid_hint`, `startup_timeout_ms`, and `reconnect_backoff_ms`.
- Set `spiffe = true` on `[tls]` or `[clusters.tls]` instead of static PEM paths. Trust bundles are keyed strictly by trust domain to prevent cross-domain spoofing, and rotated bundles rebuild TCP/QUIC `ServerConfig`s so resumed TLS sessions cannot bypass revoked roots.
- Enforce authorization with `allowed_spiffe_ids` and/or `allowed_trust_domains` (also usable with static CAs). Route rate limits support `key_by = { type = "spiffe_id" }`.
- Prometheus counters: `aegis_spiffe_rotations_total` and `aegis_spiffe_errors_total`.

## Kubernetes Gateway API v1 controller

With a `[gateway]` section, Aegis runs a controller (`crates/aegis-gateway`) that watches `GatewayClass`, `Gateway`, `HTTPRoute`, `ReferenceGrant` (`v1beta1`/`v1`), `Service`, `EndpointSlice` and `Namespace` resources, adds what they ask for to the running config, and publishes the result in their `/status`.

- Settings: `enabled` (default `true`), `controller_name` (default `"aegis.io/gateway-controller"`), `api_server_url` (defaults to in-cluster `https://$KUBERNETES_SERVICE_HOST:$KUBERNETES_SERVICE_PORT`), `bearer_token` or `bearer_token_path` (defaults to `/var/run/secrets/kubernetes.io/serviceaccount/token`, re-read on requests for ServiceAccount token rotation), `ca_cert_path` (defaults to in-cluster `ca.crt`), `insecure_skip_tls_verify`, `watch_namespaces` (empty = cluster-wide), `resync_interval_ms` (default `30000`), `connect_timeout_ms` (default `5000`), `update_status` (default `true`), and `status_address`. Changes to this section need a restart, and the log says so.
- Permissions: `get`, `list` and `watch` on the resources above, `get` on the Secrets that listeners refer to, and `patch` on the status of `gatewayclasses`, `gateways` and `httproutes`. Secrets are not watched but read again every `resync_interval_ms`, so a renewed certificate takes up to that long.
- The clusters and routes of the config file and those from the cluster are kept apart and used together. Either side can change at any time without affecting the other, and a change that does not lead to a valid config leaves the last good one in force. If that happens to a change in the cluster, the status says so and the controller tries again.
- Entries of other controllers in the status of an `HTTPRoute` are kept.
- To see the config that a JSON bundle of resources leads to, as TOML or JSON and without the certificates of its Secrets:

```bash
cargo run -p aegis-cli -- render-gateway --manifests examples/gateway-api/bundle.json --format toml
```

- Prometheus counters: `aegis_gateway_reconciles_total` and `aegis_gateway_reconcile_errors_total`.

### Supported

- Listeners: `HTTP`, and `HTTPS` with `mode: Terminate`. Routes of an HTTP listener are only served without TLS and those of an HTTPS listener only over TLS (HTTP/3 included). The certificate is chosen by the SNI host among the listeners' host names, the most specific first, before the one of `[tls]`. The proxy listens on the addresses in `[listeners]`: an HTTP listener needs `http_addr`, and an HTTPS listener needs `https_addr` or `http3_addr` and a `[tls]` section. A listener without its address is reported as `PortUnavailable`. `allowedRoutes` and `parentRefs` with `sectionName` and `port` are followed.
- Matches: paths (`Exact`, `PathPrefix` by path element, `RegularExpression`), method, headers and query parameters (`Exact`, or `RegularExpression` for the whole value). A regular expression for a path may match anywhere in it unless it is anchored with `^` and `$`.
- Filters of a rule, each type once: `RequestHeaderModifier`, `ResponseHeaderModifier`, `URLRewrite`, `RequestRedirect`, and `RequestMirror`.
- `backendRefs` to Services, by weight, and `timeouts`. `request` includes all retries.
- `retry`: `attempts` are those after the first. Only idempotent requests are retried.
- `ReferenceGrant` for `backendRefs`, `RequestMirror` and `certificateRefs` in other namespaces.

A rule whose backends cannot be used keeps its requests and answers them with 500, or with 503 if a Service has no ready endpoints. If only some backends cannot be used, that applies to their share of the weights.

### Not supported

What is not supported is not ignored: the log has a warning, and the resource has a status such as `Accepted=False` with the reason `UnsupportedValue`, or `PartiallyInvalid` if other rules of the route are served.

- Other filters (`ExtensionRef`, `CORS`, ...), and header modifiers for headers that the proxy manages itself (`Host`, `Forwarded`, `X-Forwarded-*`, `X-Real-IP`, `X-Client-Cert-*`, `Content-Length` and connection headers): the rule answers with 500. Use `URLRewrite` to change the host.
- Filters of a single `backendRef`: the requests for this backend are answered with 500.
- Other conditions in a match, and invalid ones: the match is not served, so its requests can reach other rules that match them.
- Other listener protocols (`TLS`, `TCP`, `UDP`), `mode: Passthrough`, and validation of client certificates by a listener: the listener is not programmed. A `[tls]` section with `client_auth` applies to all listeners.
- Different ports for listeners of the same protocol: they are served as one, on the address in `[listeners]`. This is only logged.

These have no entry in the log or status:

- `GRPCRoute`, `TLSRoute`, `TCPRoute`, `UDPRoute`, and `sessionPersistence` are not read.
- A request can use a route of any listener of its protocol that fits its host, also if a listener with a more specific host name exists. Conflicts between listeners are not reported.
- A timeout of `0s` does not switch timeouts off; the proxy's own remain in force.

### In config files

Routes in a config file can use the same features: `client_tls` (`true` or `false` to serve only requests with or without TLS), `header_matches` and `query_matches` (lists of `name`, `value` and `regex`), `rewrite_path`, `request_headers_remove`, `request_headers_append`, `response_headers_remove`, `response_headers_append`, `redirect` (`scheme`, `hostname`, `port`, `status`), `status_backends` (shares of requests to answer with an error `status`, by `weight` next to `backends`), and `total_timeout_ms`. Headers are removed first, then set (`*_headers_add`), then appended.

## Upstreams

`circuit_breaker.max_ejection_percent` limits how many of a cluster's endpoints can be cut off at once, rounded down: with 50, a cluster of three loses at most one, and a single endpoint is never cut off. The upstream `tls.sni` replaces the endpoint's host name both in the TLS handshake and in the certificate check.

## WASM L7 filters

Routes can run sandboxed WebAssembly Component Model (WASI Preview 2) filters powered by `wasmtime` and `wasmtime-wasi` on request headers and response headers without buffering streamed bodies:

- Define filters under top-level `[[wasm_filters]]` with `name`, `path` (`.wasm` or `.wat` component, resolved relative to the config file), optional `fail_open` (default `false`), `max_fuel` (default `1000000`), `max_memory_bytes` (default `4194304`, allowed `65536..=268435456`, the total over all memories of an instance), and `config` (string map exposed as JSON via `get-config`, redacted in `/admin/config`).
- Attach them to routes with `wasm_filters = ["filter-a", "filter-b"]`. Request hooks run in order before rate limiting; response hooks run in reverse order (skipped for WebSocket `101` upgrades).
- Components implement the WIT contract in [`crates/aegis-wasm/wit/filter.wit`](crates/aegis-wasm/wit/filter.wit) (package `aegis:filter@0.1.0`, world `proxy-filter`), exporting `hooks` (`on-request-headers: func() -> request-action` and `on-response-headers: func()`) and importing `host` (`get-method`, `get-path`, `set-path`, `get-status`, `set-status`, `get-header`, `set-header`, `remove-header`, `get-config`, and `log`).
- Build Rust guest filters with `wit-bindgen` targeting `wasm32-wasip2`. The host provides a strictly sandboxed WASI Preview 2 context (no inherited env, args, stdio, preopened directories, or network). Hop-by-hop headers cannot be modified, and buffer sizes/header counts/mutation counts are strictly bounded.
- Each hook call of each filter has 1 second of wall-clock time, instantiation included, on top of `max_fuel`, which does not run down while a guest waits (e.g. sleeps). A timeout is a filter error like any other: it answers with 500, or skips the filter with `fail_open = true`.
- Changes to referenced `.wasm`/`.wat` files trigger an automatic reload via `ArcSwap`; a broken component fails the reload and leaves the active filters running. Each component is linked and instantiated once when loaded, so missing world exports, unknown imports, or too much initial memory count as broken, also with `fail_open`.
- Prometheus counters: `aegis_wasm_filter_invocations_total`, `aegis_wasm_filter_short_circuits_total`, and `aegis_wasm_filter_errors_total`.

## Shutdown

Ctrl+C or SIGTERM starts a drain: new connections are refused, `/readyz` returns 503, and open requests (HTTP/3 included) get up to `listeners.drain_timeout_ms` to finish. A second signal exits at once.

## Benchmarks

Head-to-head HTTP/1.1 keep-alive throughput and latency results (plus the reproducible `aegis-proxy` vs Pingora vs Envoy harness in `benchmarks/` and `.github/workflows/benchmarks.yml`) are in [BENCHMARKS.md](BENCHMARKS.md).

## Testing

```bash
cargo check --workspace --all-targets
cargo clippy --workspace --all-targets
cargo test --workspace
```

The concurrency limiter and the circuit breaker also have model tests, `loom_concurrency` and `shuttle_traffic`, which are empty without their flag: `RUSTFLAGS="--cfg loom" cargo test -p aegis-traffic --test loom_concurrency`, and `--cfg shuttle` for the other.

CI (`.github/workflows/ci.yml`) runs the formatter check, clippy and all of these tests, `cargo deny` and `cargo vet`. It is started by hand.

## License

Apache-2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
