# `aegis-proxy` Benchmarks

All numbers below were measured directly on Windows (`x86_64`) by running:

```powershell
powershell -ExecutionPolicy Bypass -File benchmarks/run_head_to_head.ps1
```

Workload: `20,000` HTTP/1.1 keep-alive requests at concurrency `32` (`1,000` warmup requests) against an in-process `aegis-bench` echo upstream on `127.0.0.1:18081`.

## Local Results (Windows `x86_64`, Release Profile)

| Target | Requests | Concurrency | RPS | p50 (ms) | p95 (ms) | p99 (ms) | Errors |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `direct-upstream` | 20,000 | 32 | 31,745 | 0.803 | 1.904 | 3.020 | 0 |
| `aegis-proxy` | 20,000 | 32 | 13,757 | 1.979 | 3.855 | 5.766 | 0 |
| `envoy` | — | — | skipped (not installed) | — | — | — | — |
| `pingora-proxy` | — | — | skipped (not built) | — | — | — | — |

## Key Takeaways

- Zero errors across `20,000` concurrent HTTP/1.1 keep-alive requests.
- `aegis-proxy` adds ~`1.18 ms` median latency (`0.803 ms -> 1.979 ms`) and achieves `13,757 RPS` (`43.3%` of direct loopback upstream throughput) on Windows loopback with full L7 routing, header rewriting, and metrics enabled.
- *3-way head-to-head*: `envoy` and `pingora-proxy` were not installed/built on this Windows machine.

## Reproducing the 3-Way Comparison (`aegis-proxy` vs Pingora vs Envoy)

- **Linux / CI**: Trigger the reproducible GitHub Actions workflow [`.github/workflows/benchmarks.yml`](.github/workflows/benchmarks.yml) (`workflow_dispatch`), which builds `aegis-proxy`, `aegis-bench`, and the standalone [`benchmarks/pingora-proxy`](benchmarks/pingora-proxy) binary, sets up Envoy with [`benchmarks/envoy-bench.yaml`](benchmarks/envoy-bench.yaml), runs [`benchmarks/run_head_to_head.sh`](benchmarks/run_head_to_head.sh), and publishes the 3-way table to the job summary.
- **Local Linux/macOS**:
  ```sh
  cargo build --release -p aegis-cli --bin aegis-proxy --bin aegis-bench
  ./benchmarks/run_head_to_head.sh
  ```
- **Local Windows**:
  ```powershell
  cargo build --release -p aegis-cli --bin aegis-proxy --bin aegis-bench
  powershell -ExecutionPolicy Bypass -File benchmarks/run_head_to_head.ps1
  ```
