use anyhow::{Context, Result, anyhow, bail, ensure};
use bytes::Bytes;
use clap::{Parser, ValueEnum};
use http::{Request, Response, StatusCode, header};
use http_body_util::{BodyExt, Empty, Full};
use hyper::body::Incoming;
use hyper::client::conn::http1 as client_http1;
use hyper::server::conn::http1 as server_http1;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Instant;
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinSet;

const MAX_CONCURRENCY: usize = 4096;
const MAX_REQUESTS: usize = 10_000_000;
const OK_BODY: Bytes = Bytes::from_static(b"ok");

#[derive(Clone, Copy, Debug, ValueEnum)]
enum OutputFormat {
    Markdown,
    Plain,
}

#[derive(Parser, Debug)]
#[command(
    name = "aegis-bench",
    about = "HTTP/1.1 keep-alive load generator and echo upstream"
)]
struct Cli {
    /// Run a minimal HTTP/1.1 echo upstream returning `200 OK` with body `ok`.
    #[arg(long)]
    serve_upstream: Option<SocketAddr>,

    /// Target URL to benchmark (e.g. `http://127.0.0.1:18080`).
    #[arg(long)]
    target: Option<String>,

    /// Label shown in benchmark output.
    #[arg(long, default_value = "target")]
    label: String,

    /// Number of concurrent HTTP/1.1 keep-alive worker connections.
    #[arg(long, default_value_t = 32)]
    concurrency: usize,

    /// Total measured requests across all workers.
    #[arg(long, default_value_t = 20_000)]
    requests: usize,

    /// Total warmup requests excluded from measurements.
    #[arg(long, default_value_t = 1_000)]
    warmup: usize,

    /// Output format.
    #[arg(long, value_enum, default_value_t = OutputFormat::Markdown)]
    format: OutputFormat,
}

#[derive(Clone, Debug)]
struct Target {
    connect_addr: String,
    host_header: String,
    path: String,
}

#[derive(Debug)]
struct WorkerResult {
    latencies_us: Vec<u64>,
    errors: u64,
}

#[derive(Debug)]
struct BenchSummary {
    label: String,
    requests: usize,
    concurrency: usize,
    rps: f64,
    p50_ms: f64,
    p95_ms: f64,
    p99_ms: f64,
    errors: u64,
}

fn parse_target(raw: &str) -> Result<Target> {
    let rest = raw
        .strip_prefix("http://")
        .ok_or_else(|| anyhow!("unsupported URL scheme (expected http://): {raw}"))?;
    let (authority, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    };
    ensure!(!authority.is_empty(), "target URL is missing host: {raw}");
    let connect_addr = if authority.contains(':') {
        authority.to_owned()
    } else {
        format!("{authority}:80")
    };
    Ok(Target {
        connect_addr,
        host_header: authority.to_owned(),
        path: path.to_owned(),
    })
}

fn slice_for_worker(total: usize, workers: usize, index: usize) -> usize {
    if workers == 0 {
        return 0;
    }
    let base = total / workers;
    let rem = total % workers;
    base + usize::from(index < rem)
}

async fn handle_upstream(_req: Request<Incoming>) -> Result<Response<Full<Bytes>>, Infallible> {
    let mut resp = Response::new(Full::new(OK_BODY));
    *resp.status_mut() = StatusCode::OK;
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        header::HeaderValue::from_static("text/plain"),
    );
    resp.headers_mut().insert(
        header::CONTENT_LENGTH,
        header::HeaderValue::from_static("2"),
    );
    Ok(resp)
}

async fn run_upstream(addr: SocketAddr) -> Result<()> {
    let listener = TcpListener::bind(addr)
        .await
        .with_context(|| format!("failed to bind upstream on {addr}"))?;
    let shutdown = tokio::signal::ctrl_c();
    tokio::pin!(shutdown);

    loop {
        tokio::select! {
            _ = &mut shutdown => break,
            accepted = listener.accept() => {
                let (stream, _) = match accepted {
                    Ok(pair) => pair,
                    Err(_) => continue,
                };
                let _ = stream.set_nodelay(true);
                tokio::spawn(async move {
                    let io = TokioIo::new(stream);
                    let _ = server_http1::Builder::new()
                        .keep_alive(true)
                        .serve_connection(io, service_fn(handle_upstream))
                        .await;
                });
            }
        }
    }
    Ok(())
}

async fn connect_http1(target: &Target) -> Result<client_http1::SendRequest<Empty<Bytes>>> {
    let stream = TcpStream::connect(&target.connect_addr)
        .await
        .with_context(|| format!("failed to connect to {}", target.connect_addr))?;
    let _ = stream.set_nodelay(true);
    let io = TokioIo::new(stream);
    let (sender, conn) = client_http1::handshake(io)
        .await
        .context("HTTP/1.1 handshake failed")?;
    tokio::spawn(async move {
        let _ = conn.await;
    });
    Ok(sender)
}

async fn send_once(
    sender: &mut client_http1::SendRequest<Empty<Bytes>>,
    target: &Target,
) -> Result<()> {
    let req = Request::builder()
        .method("GET")
        .uri(&target.path)
        .header(header::HOST, &target.host_header)
        .body(Empty::<Bytes>::new())
        .context("failed to build request")?;
    let resp = sender
        .send_request(req)
        .await
        .context("send_request failed")?;
    let status = resp.status();
    let _ = resp
        .into_body()
        .collect()
        .await
        .context("body read failed")?;
    ensure!(status.is_success(), "non-2xx status: {status}");
    Ok(())
}

async fn run_worker(
    target: Arc<Target>,
    warmup_count: usize,
    measure_count: usize,
) -> WorkerResult {
    let mut sender: Option<client_http1::SendRequest<Empty<Bytes>>> = None;

    for _ in 0..warmup_count {
        if sender.is_none() {
            sender = connect_http1(&target).await.ok();
        }
        if let Some(ref mut s) = sender
            && send_once(s, &target).await.is_err()
        {
            sender = None;
        }
    }

    let mut latencies_us = Vec::with_capacity(measure_count);
    let mut errors: u64 = 0;

    for _ in 0..measure_count {
        let start = Instant::now();
        if sender.is_none() {
            sender = connect_http1(&target).await.ok();
        }
        let ok = match sender {
            Some(ref mut s) => match send_once(s, &target).await {
                Ok(()) => true,
                Err(_) => {
                    sender = None;
                    false
                }
            },
            None => false,
        };
        let elapsed_us = u64::try_from(start.elapsed().as_micros()).unwrap_or(u64::MAX);
        if ok {
            latencies_us.push(elapsed_us);
        } else {
            errors = errors.saturating_add(1);
        }
    }

    WorkerResult {
        latencies_us,
        errors,
    }
}

fn percentile_ms(sorted_us: &[u64], pct: f64) -> f64 {
    if sorted_us.is_empty() {
        return 0.0;
    }
    let len = sorted_us.len();
    let raw_idx = ((pct / 100.0) * (len.saturating_sub(1) as f64)).round();
    let idx = if raw_idx.is_finite() && raw_idx >= 0.0 {
        (raw_idx as usize).min(len - 1)
    } else {
        0
    };
    (sorted_us[idx] as f64) / 1_000.0
}

fn print_summary(summary: &BenchSummary, format: OutputFormat) {
    match format {
        OutputFormat::Markdown => {
            println!(
                "| {} | {} | {} | {:.0} | {:.3} | {:.3} | {:.3} | {} |",
                summary.label,
                summary.requests,
                summary.concurrency,
                summary.rps,
                summary.p50_ms,
                summary.p95_ms,
                summary.p99_ms,
                summary.errors,
            );
        }
        OutputFormat::Plain => {
            println!(
                "{}: requests={} concurrency={} rps={:.0} p50={:.3}ms p95={:.3}ms p99={:.3}ms errors={}",
                summary.label,
                summary.requests,
                summary.concurrency,
                summary.rps,
                summary.p50_ms,
                summary.p95_ms,
                summary.p99_ms,
                summary.errors,
            );
        }
    }
}

async fn run_benchmark(cli: &Cli, raw_target: &str) -> Result<BenchSummary> {
    ensure!(
        cli.concurrency > 0 && cli.concurrency <= MAX_CONCURRENCY,
        "concurrency must be in 1..={MAX_CONCURRENCY}"
    );
    ensure!(
        cli.requests > 0 && cli.requests <= MAX_REQUESTS,
        "requests must be in 1..={MAX_REQUESTS}"
    );
    let target = Arc::new(parse_target(raw_target)?);

    let mut set = JoinSet::new();
    let started = Instant::now();
    for idx in 0..cli.concurrency {
        let warm = slice_for_worker(cli.warmup, cli.concurrency, idx);
        let reqs = slice_for_worker(cli.requests, cli.concurrency, idx);
        let tgt = Arc::clone(&target);
        set.spawn(async move { run_worker(tgt, warm, reqs).await });
    }

    let mut all_latencies = Vec::with_capacity(cli.requests);
    let mut errors: u64 = 0;
    while let Some(joined) = set.join_next().await {
        let res = joined.context("worker task failed")?;
        errors = errors.saturating_add(res.errors);
        all_latencies.extend(res.latencies_us);
    }
    let elapsed_secs = started.elapsed().as_secs_f64().max(f64::MIN_POSITIVE);
    all_latencies.sort_unstable();

    let completed = all_latencies.len();
    Ok(BenchSummary {
        label: cli.label.clone(),
        requests: cli.requests,
        concurrency: cli.concurrency,
        rps: (completed as f64) / elapsed_secs,
        p50_ms: percentile_ms(&all_latencies, 50.0),
        p95_ms: percentile_ms(&all_latencies, 95.0),
        p99_ms: percentile_ms(&all_latencies, 99.0),
        errors,
    })
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    if let Some(addr) = cli.serve_upstream {
        return run_upstream(addr).await;
    }
    let Some(ref target) = cli.target else {
        bail!("either --serve-upstream <addr> or --target <url> is required");
    };
    let summary = run_benchmark(&cli, target).await?;
    print_summary(&summary, cli.format);
    Ok(())
}
