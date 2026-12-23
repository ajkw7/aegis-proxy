#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BIN_DIR="${BIN_DIR:-$ROOT_DIR/target/release}"
AEGIS_PROXY="$BIN_DIR/aegis-proxy"
AEGIS_BENCH="$BIN_DIR/aegis-bench"
PINGORA_BIN="${PINGORA_BIN:-$ROOT_DIR/benchmarks/pingora-proxy/target/release/pingora-proxy}"

REQUESTS="${REQUESTS:-20000}"
CONCURRENCY="${CONCURRENCY:-32}"
WARMUP="${WARMUP:-1000}"

UPSTREAM_ADDR="127.0.0.1:18081"
AEGIS_URL="http://127.0.0.1:18080/"
UPSTREAM_URL="http://127.0.0.1:18081/"
ENVOY_URL="http://127.0.0.1:18082/"
PINGORA_URL="http://127.0.0.1:18083/"

PIDS=()

cleanup() {
  for pid in "${PIDS[@]:-}"; do
    if kill -0 "$pid" 2>/dev/null; then
      kill "$pid" 2>/dev/null || true
      wait "$pid" 2>/dev/null || true
    fi
  done
}
trap cleanup EXIT INT TERM

wait_for_port() {
  local host="$1"
  local port="$2"
  local attempts=50
  for ((i = 0; i < attempts; i++)); do
    if (echo >"/dev/tcp/${host}/${port}") >/dev/null 2>&1; then
      return 0
    fi
    sleep 0.1
  done
  echo "Timed out waiting for ${host}:${port}" >&2
  return 1
}

if [[ ! -x "$AEGIS_BENCH" ]]; then
  echo "Missing $AEGIS_BENCH; build with: cargo build --release -p aegis-cli --bin aegis-proxy --bin aegis-bench" >&2
  exit 1
fi
if [[ ! -x "$AEGIS_PROXY" ]]; then
  echo "Missing $AEGIS_PROXY; build with: cargo build --release -p aegis-cli --bin aegis-proxy --bin aegis-bench" >&2
  exit 1
fi

echo "| Target | Requests | Concurrency | RPS | p50 (ms) | p95 (ms) | p99 (ms) | Errors |"
echo "| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |"

"$AEGIS_BENCH" --serve-upstream "$UPSTREAM_ADDR" >/dev/null 2>&1 &
PIDS+=("$!")
wait_for_port 127.0.0.1 18081

"$AEGIS_BENCH" \
  --label "direct-upstream" \
  --target "$UPSTREAM_URL" \
  --concurrency "$CONCURRENCY" \
  --requests "$REQUESTS" \
  --warmup "$WARMUP" \
  --format markdown

"$AEGIS_PROXY" run --config "$ROOT_DIR/benchmarks/aegis-bench.toml" >/dev/null 2>&1 &
AEGIS_PID=$!
PIDS+=("$AEGIS_PID")
wait_for_port 127.0.0.1 18080

"$AEGIS_BENCH" \
  --label "aegis-proxy" \
  --target "$AEGIS_URL" \
  --concurrency "$CONCURRENCY" \
  --requests "$REQUESTS" \
  --warmup "$WARMUP" \
  --format markdown

kill "$AEGIS_PID" 2>/dev/null || true
wait "$AEGIS_PID" 2>/dev/null || true

if command -v envoy >/dev/null 2>&1; then
  envoy -c "$ROOT_DIR/benchmarks/envoy-bench.yaml" --log-level error >/dev/null 2>&1 &
  ENVOY_PID=$!
  PIDS+=("$ENVOY_PID")
  if wait_for_port 127.0.0.1 18082; then
    "$AEGIS_BENCH" \
      --label "envoy" \
      --target "$ENVOY_URL" \
      --concurrency "$CONCURRENCY" \
      --requests "$REQUESTS" \
      --warmup "$WARMUP" \
      --format markdown
  fi
  kill "$ENVOY_PID" 2>/dev/null || true
  wait "$ENVOY_PID" 2>/dev/null || true
else
  echo "| envoy | - | - | skipped (not installed) | - | - | - | - |"
fi

if [[ -x "$PINGORA_BIN" ]]; then
  "$PINGORA_BIN" >/dev/null 2>&1 &
  PINGORA_PID=$!
  PIDS+=("$PINGORA_PID")
  if wait_for_port 127.0.0.1 18083; then
    "$AEGIS_BENCH" \
      --label "pingora-proxy" \
      --target "$PINGORA_URL" \
      --concurrency "$CONCURRENCY" \
      --requests "$REQUESTS" \
      --warmup "$WARMUP" \
      --format markdown
  fi
  kill "$PINGORA_PID" 2>/dev/null || true
  wait "$PINGORA_PID" 2>/dev/null || true
else
  echo "| pingora-proxy | - | - | skipped (not built) | - | - | - | - |"
fi
