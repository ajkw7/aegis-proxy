//! Bodies that are passed on while they are still being sent.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use aegis_config::parse_config_str;
use aegis_proxy::ProxyRuntime;
use bytes::{Buf, Bytes};
use common::{MockBackend, TestCerts, get_json, h3_request, make_tls_client_config, wait_until};
use futures_util::{StreamExt, stream};
use h3::error::Code;
use http::{HeaderMap, HeaderValue, Method, Request, Response, StatusCode};
use http_body_util::combinators::UnsyncBoxBody;
use http_body_util::{BodyExt, Empty, StreamBody};
use hyper::body::{Frame, Incoming};
use hyper_util::client::legacy::Client;
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use quinn::crypto::rustls::QuicClientConfig;
use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;
use tokio::time::{sleep, timeout};

const SOON: Duration = Duration::from_secs(5);

/// Backend that leaves each connection to `serve`.
async fn tcp_backend<F: Future<Output = ()> + Send + 'static>(
    serve: impl Fn(TcpStream) -> F + Send + 'static,
) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            tokio::spawn(serve(stream));
        }
    });
    format!("http://{addr}")
}

/// Reads until the data ends with `end`, and fails if that takes too long.
async fn read_until(stream: &mut TcpStream, end: &str) -> String {
    let mut out = Vec::new();
    let read = async {
        while !out.ends_with(end.as_bytes()) {
            match stream.read_u8().await {
                Ok(b) => out.push(b),
                Err(_) => return false,
            }
        }
        true
    };
    let ok = timeout(SOON, read).await;
    let out = String::from_utf8_lossy(&out).into_owned();
    assert!(
        matches!(ok, Ok(true)),
        "expected {end:?} ({ok:?}) after {out:?}"
    );
    out
}

/// Reads what is left, and fails if the connection stays open.
async fn read_to_close(stream: &mut TcpStream) -> String {
    let mut out = Vec::new();
    let _ = timeout(SOON, stream.read_to_end(&mut out))
        .await
        .expect("the connection was left open");
    String::from_utf8_lossy(&out).into_owned()
}

async fn proxy(backend: &str, listeners: &str, cluster: &str, route: &str) -> Arc<ProxyRuntime> {
    let toml = format!(
        r#"
[listeners]
http_addr = "127.0.0.1:0"
admin_addr = "127.0.0.1:0"
{listeners}
[[clusters]]
name = "c"
endpoints = [{{ url = "{backend}" }}]
{cluster}
[[routes]]
name = "r"
backends = [{{ cluster = "c" }}]
{route}
"#
    );
    ProxyRuntime::start(parse_config_str(&toml, false).unwrap(), None)
        .await
        .unwrap()
}

async fn connect(rt: &ProxyRuntime, request: &str) -> TcpStream {
    let mut stream = TcpStream::connect(rt.bound_addrs.http.unwrap())
        .await
        .unwrap();
    stream.write_all(request.as_bytes()).await.unwrap();
    stream
}

async fn stats(rt: &ProxyRuntime) -> serde_json::Value {
    get_json(&format!(
        "http://{}/admin/stats",
        rt.bound_addrs.admin.unwrap()
    ))
    .await
}

const GET: &str = "GET / HTTP/1.1\r\nhost: x\r\n\r\n";
const SSE: &str =
    "HTTP/1.1 200 OK\r\ncontent-type: text/event-stream\r\ntransfer-encoding: chunked\r\n\r\n";
const CHUNKED: &str = "HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n";
const UPLOAD: &str = "POST / HTTP/1.1\r\nhost: x\r\ntransfer-encoding: chunked\r\n\r\n";
const OK: &str = "HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok";
const SHORT_LIMITS: &str = "limits = { header_read_timeout_ms = 300, body_read_timeout_ms = 600 }";

#[tokio::test]
async fn events_arrive_one_by_one_and_outlast_the_request_timeout() {
    let (left_tx, mut left) = mpsc::channel(1);
    let backend = tcp_backend(move |mut s| {
        let left_tx = left_tx.clone();
        async move {
            read_until(&mut s, "\r\n\r\n").await;
            s.write_all(SSE.as_bytes()).await.unwrap();
            for n in 0..3 {
                s.write_all(format!("9\r\ndata: {n}\n\n\r\n").as_bytes())
                    .await
                    .unwrap();
                sleep(Duration::from_millis(700)).await;
            }
            read_to_close(&mut s).await;
            left_tx.send(()).await.unwrap();
        }
    })
    .await;
    let rt = proxy(&backend, SHORT_LIMITS, "request_timeout_ms = 300", "").await;

    let mut client = connect(&rt, GET).await;
    let start = Instant::now();
    let head = read_until(&mut client, "data: 0\n\n\r\n").await;
    assert!(head.starts_with("HTTP/1.1 200"), "{head}");
    assert!(
        start.elapsed() < Duration::from_millis(600),
        "{:?}",
        start.elapsed()
    );
    read_until(&mut client, "data: 1\n\n\r\n").await;
    read_until(&mut client, "data: 2\n\n\r\n").await;

    drop(client);
    timeout(SOON, left.recv())
        .await
        .expect("the upstream is told that the client left");
    rt.trigger_shutdown();
}

#[tokio::test]
async fn silent_streams_end_at_the_idle_timeout() {
    let backend = tcp_backend(|mut s| async move {
        read_until(&mut s, "\r\n\r\n").await;
        s.write_all(format!("{SSE}3\r\n:hi\r\n").as_bytes())
            .await
            .unwrap();
        read_to_close(&mut s).await;
    })
    .await;
    let rt = proxy(
        &backend,
        "limits = { stream_idle_timeout_ms = 500 }",
        "",
        "",
    )
    .await;
    let start = Instant::now();
    let resp = read_to_close(&mut connect(&rt, GET).await).await;
    assert!(
        resp.ends_with(":hi\r\n"),
        "an unfinished response must not look complete: {resp}"
    );
    assert!(
        start.elapsed() >= Duration::from_millis(500),
        "{:?}",
        start.elapsed()
    );
    rt.trigger_shutdown();
}

#[tokio::test]
async fn ordinary_streams_keep_their_time_and_size_limits() {
    let backend = tcp_backend(|mut s| async move {
        let head = read_until(&mut s, "\r\n\r\n").await;
        let chunk = format!("190\r\n{}\r\n", "x".repeat(0x190));
        s.write_all(format!("{CHUNKED}{chunk}").as_bytes())
            .await
            .unwrap();
        if head.starts_with("GET /big") {
            for _ in 0..5 {
                if s.write_all(chunk.as_bytes()).await.is_err() {
                    return;
                }
            }
        }
        read_to_close(&mut s).await;
    })
    .await;
    let cluster = "request_timeout_ms = 400\nmax_response_bytes = 1000";
    let rt = proxy(&backend, "", cluster, "").await;

    for (path, max_len) in [("/stall", 0x190), ("/big", 1000)] {
        let mut client = connect(&rt, &format!("GET {path} HTTP/1.1\r\nhost: x\r\n\r\n")).await;
        let resp = read_to_close(&mut client).await;
        assert!(resp.starts_with("HTTP/1.1 200"), "{resp}");
        assert!(
            !resp.ends_with("0\r\n\r\n"),
            "{path} must not look complete"
        );
        assert!(resp.matches('x').count() <= max_len + 20, "{path}: {resp}");
    }
    // Only the stall counts against the endpoint.
    let ep = stats(&rt).await["clusters"]["c"]["endpoints"][0].take();
    assert_eq!(
        (&ep["total_requests"], &ep["total_errors"]),
        (&2.into(), &1.into())
    );
    assert_eq!(ep["in_flight"], 0);
    rt.trigger_shutdown();
}

#[tokio::test]
async fn slow_readers_do_not_use_up_the_upstreams_time() {
    const LEN: usize = 24 * 1024 * 1024;
    let backend = tcp_backend(|mut s| async move {
        read_until(&mut s, "\r\n\r\n").await;
        let head = format!("HTTP/1.1 200 OK\r\ncontent-length: {LEN}\r\n\r\n");
        s.write_all(head.as_bytes()).await.unwrap();
        let block = vec![b'x'; 64 * 1024];
        for _ in 0..LEN / block.len() {
            s.write_all(&block).await.unwrap();
        }
        read_to_close(&mut s).await;
    })
    .await;
    let rt = proxy(&backend, "", "request_timeout_ms = 1000", "").await;
    let mut client = connect(&rt, GET).await;
    let (mut total, mut buf) = (0, vec![0u8; 512 * 1024]);
    let start = Instant::now();
    while total < LEN {
        let n = client.read(&mut buf).await.unwrap();
        assert!(n > 0, "cut after {total} bytes");
        total += n;
        if start.elapsed() < Duration::from_millis(2500) {
            sleep(Duration::from_millis(50)).await;
        }
    }
    rt.trigger_shutdown();
}

#[tokio::test]
async fn uploads_are_passed_on_while_they_are_sent() {
    let (seen_tx, mut seen) = mpsc::channel(8);
    let backend = tcp_backend(move |mut s| {
        let seen_tx = seen_tx.clone();
        async move {
            read_until(&mut s, "first\r\n").await;
            seen_tx.send("first").await.unwrap();
            let rest = read_until(&mut s, "0\r\n\r\n").await;
            assert!(rest.contains("last"), "{rest}");
            s.write_all(OK.as_bytes()).await.unwrap();
        }
    })
    .await;
    // The pause is the client's, so it does not count as upstream time.
    let rt = proxy(&backend, "", "request_timeout_ms = 300", "").await;
    let mut client = connect(&rt, &format!("{UPLOAD}5\r\nfirst\r\n")).await;
    assert_eq!(timeout(SOON, seen.recv()).await.unwrap(), Some("first"));
    sleep(Duration::from_millis(800)).await;
    client.write_all(b"4\r\nlast\r\n0\r\n\r\n").await.unwrap();
    let resp = read_until(&mut client, "ok").await;
    assert!(resp.starts_with("HTTP/1.1 200"), "{resp}");
    rt.trigger_shutdown();
}

#[tokio::test]
async fn broken_uploads_never_look_complete_to_the_upstream() {
    let (got_tx, mut got) = mpsc::channel(8);
    let backend = tcp_backend(move |mut s| {
        let got_tx = got_tx.clone();
        async move {
            got_tx.send(read_to_close(&mut s).await).await.unwrap();
        }
    })
    .await;
    let rt = proxy(
        &backend,
        &format!("max_body_bytes = 1000\n{SHORT_LIMITS}"),
        "",
        "",
    )
    .await;
    let chunk = format!("190\r\n{}\r\n", "x".repeat(0x190));

    let mut too_large = connect(&rt, &format!("{UPLOAD}{}", chunk.repeat(3))).await;
    let resp = read_to_close(&mut too_large).await;
    assert!(resp.starts_with("HTTP/1.1 413"), "{resp}");

    // Announced, so refused before the upstream hears of it.
    let announced = "POST / HTTP/1.1\r\nhost: x\r\ncontent-length: 1001\r\n\r\n";
    let resp = read_to_close(&mut connect(&rt, announced).await).await;
    assert!(resp.starts_with("HTTP/1.1 413"), "{resp}");

    let mut unfinished = connect(&rt, &format!("{UPLOAD}{chunk}")).await;
    let resp = read_to_close(&mut unfinished).await;
    assert!(resp.starts_with("HTTP/1.1 408"), "{resp}");

    let gone = connect(&rt, &format!("{UPLOAD}{chunk}")).await;
    sleep(Duration::from_millis(200)).await;
    drop(gone);

    for what in ["too large", "unfinished", "client gone"] {
        let raw = timeout(SOON, got.recv()).await.expect(what).unwrap();
        assert!(
            raw.contains("xxx") && !raw.ends_with("0\r\n\r\n"),
            "{what}: {raw}"
        );
    }
    // None of this was the endpoint's fault.
    wait_until("all requests are over", async || {
        stats(&rt).await["clusters"]["c"]["endpoints"][0]["in_flight"] == 0
    })
    .await;
    assert_eq!(
        stats(&rt).await["clusters"]["c"]["endpoints"][0]["total_errors"],
        0
    );
    rt.trigger_shutdown();
}

#[tokio::test]
async fn retries_resend_the_whole_body() {
    let (got_tx, mut got) = mpsc::channel(8);
    let attempts = Arc::new(std::sync::atomic::AtomicU32::new(0));
    let backend = tcp_backend(move |mut s| {
        let (got_tx, attempts) = (got_tx.clone(), Arc::clone(&attempts));
        async move {
            read_until(&mut s, "\r\n\r\n").await;
            got_tx.send(read_until(&mut s, "body").await).await.unwrap();
            let answer = match attempts.fetch_add(1, std::sync::atomic::Ordering::SeqCst) {
                0 => "HTTP/1.1 503 No\r\ncontent-length: 0\r\nconnection: close\r\n\r\n",
                // A small response that breaks off can still be retried.
                1 => "HTTP/1.1 200 OK\r\ncontent-length: 9\r\nconnection: close\r\n\r\npart",
                _ => OK,
            };
            s.write_all(answer.as_bytes()).await.unwrap();
        }
    })
    .await;
    let retries = "retries = { max_attempts = 3 }";
    let rt = proxy(&backend, "", "", retries).await;
    let request = "PUT / HTTP/1.1\r\nhost: x\r\ncontent-length: 8\r\n\r\n";
    let mut client = connect(&rt, request).await;
    sleep(Duration::from_millis(100)).await;
    client.write_all(b"the body").await.unwrap();
    let resp = read_until(&mut client, "ok").await;
    assert!(resp.starts_with("HTTP/1.1 200"), "{resp}");
    for _ in 0..3 {
        assert_eq!(got.recv().await.unwrap(), "the body");
    }
    rt.trigger_shutdown();
}

#[tokio::test]
async fn streamed_uploads_are_shadowed_once_complete() {
    let primary = tcp_backend(|mut s| async move {
        read_until(&mut s, "0\r\n\r\n").await;
        s.write_all(OK.as_bytes()).await.unwrap();
    })
    .await;
    let (got_tx, mut got) = mpsc::channel(8);
    let shadow = tcp_backend(move |mut s| {
        let got_tx = got_tx.clone();
        async move {
            let head = read_until(&mut s, "\r\n\r\n").await;
            assert!(head.contains("content-length: 9"), "{head}");
            got_tx.send(read_until(&mut s, "last").await).await.unwrap();
            s.write_all(OK.as_bytes()).await.unwrap();
        }
    })
    .await;
    let route = format!(
        "shadow = {{ cluster = \"s\", percentage = 100.0, max_body_bytes = 9 }}\n\
         [[clusters]]\nname = \"s\"\nendpoints = [{{ url = \"{shadow}\" }}]"
    );
    let rt = proxy(&primary, "", "", &route).await;
    // One byte too many, then a body that fits.
    for first in ["6\r\nfirst!\r\n", "5\r\nfirst\r\n"] {
        let mut client = connect(&rt, &format!("{UPLOAD}{first}")).await;
        sleep(Duration::from_millis(50)).await;
        client.write_all(b"4\r\nlast\r\n0\r\n\r\n").await.unwrap();
        read_until(&mut client, "ok").await;
    }
    assert_eq!(
        timeout(SOON, got.recv()).await.unwrap().unwrap(),
        "firstlast"
    );
    assert!(got.try_recv().is_err());
    rt.trigger_shutdown();
}

#[tokio::test]
async fn a_concurrency_slot_is_held_until_the_stream_ends() {
    let backend = tcp_backend(|mut s| async move {
        let head = read_until(&mut s, "\r\n\r\n").await;
        if head.starts_with("GET /events") {
            s.write_all(SSE.as_bytes()).await.unwrap();
            read_to_close(&mut s).await;
        } else {
            s.write_all(OK.as_bytes()).await.unwrap();
        }
    })
    .await;
    let limit = "concurrency_limit = { initial_limit = 1, min_limit = 1, max_limit = 1 }";
    let rt = proxy(&backend, "", "", limit).await;
    let status = async || {
        let mut client = connect(&rt, GET).await;
        read_until(&mut client, "\r\n\r\n").await[9..12].to_string()
    };
    let mut events = connect(&rt, "GET /events HTTP/1.1\r\nhost: x\r\n\r\n").await;
    read_until(&mut events, "\r\n\r\n").await;
    assert_eq!(status().await, "503");
    drop(events);
    wait_until("the slot is free again", async || status().await == "200").await;
    rt.trigger_shutdown();
}

#[tokio::test]
async fn head_responses_keep_their_content_length() {
    let backend = tcp_backend(|mut s| async move {
        read_until(&mut s, "\r\n\r\n").await;
        s.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 1234\r\n\r\n")
            .await
            .unwrap();
        read_to_close(&mut s).await;
    })
    .await;
    let rt = proxy(&backend, "", "", "").await;
    let mut client = connect(&rt, "HEAD / HTTP/1.1\r\nhost: x\r\n\r\n").await;
    let head = read_until(&mut client, "\r\n\r\n").await;
    assert!(head.contains("content-length: 1234\r\n"), "{head}");
    rt.trigger_shutdown();
}

type TestBody = UnsyncBoxBody<Bytes, Infallible>;

/// Sends one message back for each that arrives, then a status in the trailers.
async fn grpc_echo(req: Request<Incoming>) -> Result<Response<TestBody>, Infallible> {
    assert_eq!(req.headers()["te"], "trailers");
    let echo = req.into_body().into_data_stream().filter_map(|data| async {
        let data = data.expect("the request body is intact");
        // HTTP/2 can end a stream with an empty frame.
        (!data.is_empty()).then(|| Ok(Frame::data([b"echo ", &data[..]].concat().into())))
    });
    let mut trailers = HeaderMap::new();
    trailers.insert("grpc-status", HeaderValue::from_static("0"));
    trailers.insert("x-forwarded-for", HeaderValue::from_static("1.2.3.4"));
    let end = stream::once(std::future::ready(Ok(Frame::trailers(trailers))));
    let mut resp = Response::new(StreamBody::new(echo.chain(end)).boxed_unsync());
    resp.headers_mut()
        .insert("content-type", HeaderValue::from_static("application/grpc"));
    Ok(resp)
}

async fn grpc_backend() -> String {
    tcp_backend(|s| async move {
        let _ = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
            .serve_connection(TokioIo::new(s), hyper::service::service_fn(grpc_echo))
            .await;
    })
    .await
}

const H2C: &str = "http2_prior_knowledge = true\nrequest_timeout_ms = 300";

#[tokio::test]
async fn grpc_calls_stream_both_ways_and_end_with_trailers() {
    let backend = grpc_backend().await;
    let rt = proxy(&backend, SHORT_LIMITS, H2C, "").await;
    let client: Client<_, TestBody> = Client::builder(TokioExecutor::new())
        .http2_only(true)
        .build_http();
    let (tx, rx) = mpsc::channel::<Bytes>(1);
    let messages = stream::unfold(rx, |mut rx| async {
        rx.recv().await.map(|data| (Ok(Frame::data(data)), rx))
    });
    let req = Request::post(format!(
        "http://{}/svc/Method",
        rt.bound_addrs.http.unwrap()
    ))
    .header("content-type", "application/grpc")
    .header("te", "trailers")
    .body(StreamBody::new(messages).boxed_unsync())
    .unwrap();
    let resp = timeout(SOON, client.request(req)).await.unwrap().unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let mut body = resp.into_body();
    for message in ["one", "two", "three"] {
        // Together longer than any of the timeouts for ordinary exchanges.
        sleep(Duration::from_millis(500)).await;
        tx.send(Bytes::from(message)).await.unwrap();
        let frame = timeout(SOON, body.frame()).await.unwrap().unwrap().unwrap();
        assert_eq!(frame.into_data().unwrap(), format!("echo {message}"));
    }
    drop(tx);
    let frame = timeout(SOON, body.frame()).await.unwrap().unwrap().unwrap();
    let trailers = frame.into_trailers().unwrap();
    assert_eq!(trailers["grpc-status"], "0");
    assert!(!trailers.contains_key("x-forwarded-for"));
    rt.trigger_shutdown();
}

#[tokio::test]
async fn http3_streams_both_ways_and_reports_broken_responses() {
    let certs = TestCerts::generate();
    let tls = format!(
        "http3_addr = \"127.0.0.1:0\"\n[tls]\ncert_path = '{}'\nkey_path = '{}'",
        certs.server_cert.display(),
        certs.server_key.display()
    );
    let grpc = proxy(&grpc_backend().await, &tls, H2C, "").await;
    let broken = tcp_backend(|mut s| async move {
        read_until(&mut s, "\r\n\r\n").await;
        s.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 8\r\n\r\npart")
            .await
            .unwrap();
    })
    .await;
    let broken = proxy(&broken, &tls, "", "").await;

    let tls_cfg = make_tls_client_config(&certs.ca_cert, None, vec![b"h3".to_vec()]);
    let crypto = QuicClientConfig::try_from(tls_cfg).unwrap();
    let mut endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    endpoint.set_default_client_config(quinn::ClientConfig::new(Arc::new(crypto)));
    let open = async |addr: SocketAddr| {
        let conn = endpoint.connect(addr, "localhost").unwrap().await.unwrap();
        let (mut driver, send) = h3::client::new(h3_quinn::Connection::new(conn))
            .await
            .unwrap();
        tokio::spawn(async move { std::future::poll_fn(|cx| driver.poll_close(cx)).await });
        send
    };
    let request = || {
        Request::post("https://localhost/svc/Method")
            .header("te", "trailers")
            .body(())
            .unwrap()
    };

    let mut client = open(grpc.bound_addrs.http3.unwrap()).await;
    let mut call = client.send_request(request()).await.unwrap();
    let resp = timeout(SOON, call.recv_response()).await.unwrap().unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    for message in ["one", "two"] {
        call.send_data(Bytes::from(message)).await.unwrap();
        let mut data = timeout(SOON, call.recv_data())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(
            data.copy_to_bytes(data.remaining()),
            format!("echo {message}")
        );
    }
    call.finish().await.unwrap();
    assert!(
        timeout(SOON, call.recv_data())
            .await
            .unwrap()
            .unwrap()
            .is_none()
    );
    let trailers = call.recv_trailers().await.unwrap().unwrap();
    assert_eq!(trailers["grpc-status"], "0");

    let mut client = open(broken.bound_addrs.http3.unwrap()).await;
    let mut call = client.send_request(request()).await.unwrap();
    call.finish().await.unwrap();
    let response = call.recv_response().await.unwrap();
    assert_eq!(
        response.status(),
        StatusCode::BAD_GATEWAY,
        "a truncated fixed-length response must not look complete"
    );
    grpc.trigger_shutdown();
    broken.trigger_shutdown();
}

fn upgrade_request(protocol: &str) -> String {
    format!(
        "GET /ws HTTP/1.1\r\nhost: x\r\nconnection: keep-alive, Upgrade\r\nupgrade: {protocol}\r\n\
         sec-websocket-key: dGhlIHNhbXBsZSBub25jZQ==\r\nsec-websocket-version: 13\r\n\r\n"
    )
}

/// Switches protocols if asked to, and then echoes in upper case.
async fn websocket_backend() -> String {
    tcp_backend(|mut s| async move {
        let head = read_until(&mut s, "\r\n\r\n").await.to_ascii_lowercase();
        if !(head.contains("upgrade: websocket\r\n") && head.contains("connection: upgrade\r\n")) {
            s.write_all(OK.as_bytes()).await.unwrap();
            return;
        }
        assert!(head.contains("sec-websocket-key: "), "{head}");
        s.write_all(
            b"HTTP/1.1 101 Switching Protocols\r\nconnection: Upgrade\r\nupgrade: websocket\r\n\
              sec-websocket-accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n",
        )
        .await
        .unwrap();
        let mut buf = [0u8; 1024];
        while let Ok(n @ 1..) = s.read(&mut buf).await {
            if s.write_all(&buf[..n].to_ascii_uppercase()).await.is_err() {
                return;
            }
        }
    })
    .await
}

#[tokio::test]
async fn websockets_are_tunnelled_and_keep_their_connection_slot() {
    let backend = websocket_backend().await;
    let limits = "limits = { max_connections = 1, header_read_timeout_ms = 300, stream_idle_timeout_ms = 1200 }";
    let rt = proxy(&backend, limits, "request_timeout_ms = 300", "").await;
    let mut ws = connect(&rt, &upgrade_request("websocket")).await;
    let head = read_until(&mut ws, "\r\n\r\n").await.to_ascii_lowercase();
    assert!(head.starts_with("http/1.1 101"), "{head}");
    assert!(head.contains("upgrade: websocket\r\n") && head.contains("connection: upgrade\r\n"));
    assert!(head.contains("sec-websocket-accept: "), "{head}");
    for (sent, echoed) in [("abc", "ABC"), ("def", "DEF"), ("ghi", "GHI")] {
        ws.write_all(sent.as_bytes()).await.unwrap();
        read_until(&mut ws, echoed).await;
        sleep(Duration::from_millis(600)).await;
    }
    assert_eq!(
        read_to_close(&mut connect(&rt, GET).await).await,
        "",
        "over the limit"
    );

    // Nobody says anything any more.
    assert_eq!(read_to_close(&mut ws).await, "");
    wait_until("the slot is free again", async || {
        let mut s = TcpStream::connect(rt.bound_addrs.http.unwrap())
            .await
            .unwrap();
        s.write_all(GET.as_bytes()).await.unwrap();
        let mut buf = [0u8; 12];
        s.read_exact(&mut buf).await.is_ok() && buf.ends_with(b"200")
    })
    .await;
    rt.trigger_shutdown();
}

#[tokio::test]
async fn only_websocket_upgrades_are_passed_on() {
    let rt = proxy(&websocket_backend().await, "", "", "").await;
    for protocol in ["h2c", "websocket, h2c"] {
        let mut client = connect(&rt, &upgrade_request(protocol)).await;
        let head = read_until(&mut client, "\r\n\r\n").await;
        assert!(head.starts_with("HTTP/1.1 200"), "{protocol}: {head}");
    }
    rt.trigger_shutdown();
}

#[tokio::test]
async fn shutdown_waits_for_websockets_until_the_drain_timeout() {
    let rt = proxy(&websocket_backend().await, "drain_timeout_ms = 600", "", "").await;
    let mut ws = connect(&rt, &upgrade_request("websocket")).await;
    read_until(&mut ws, "\r\n\r\n").await;
    rt.trigger_shutdown();
    sleep(Duration::from_millis(200)).await;
    ws.write_all(b"abc").await.unwrap();
    read_until(&mut ws, "ABC").await;
    assert_eq!(read_to_close(&mut ws).await, "");
    timeout(SOON, rt.wait_stopped()).await.unwrap();
}

#[tokio::test]
async fn answers_without_the_upstream_reach_clients_that_are_still_sending() {
    let backend = tcp_backend(|_| async {}).await;
    let rt = proxy(
        &backend,
        "",
        "",
        "path_match = { type = \"exact\", value = \"/other\" }",
    )
    .await;
    let request = "POST / HTTP/1.1\r\nhost: x\r\ncontent-length: 4000000\r\n\r\n";
    let mut client = connect(&rt, request).await;
    for _ in 0..40 {
        client.write_all(&[b'x'; 100_000]).await.unwrap();
        sleep(Duration::from_millis(2)).await;
    }
    let head = read_until(&mut client, "no matching route").await;
    assert!(head.starts_with("HTTP/1.1 404"), "{head}");
    // The body was read, so the connection can be used again.
    client.write_all(GET.as_bytes()).await.unwrap();
    read_until(&mut client, "no matching route").await;
    rt.trigger_shutdown();
}

#[tokio::test]
async fn unused_bodies_of_empty_requests_need_no_wait() {
    let rt = proxy(
        &tcp_backend(|_| async {}).await,
        "",
        "",
        "hosts = [\"other\"]",
    )
    .await;
    let client: Client<_, Empty<Bytes>> = Client::builder(TokioExecutor::new()).build_http();
    let uri = format!("http://{}/", rt.bound_addrs.http.unwrap())
        .parse()
        .unwrap();
    let resp = timeout(SOON, client.get(uri)).await.unwrap().unwrap();
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    rt.trigger_shutdown();
}

fn http3_listener(certs: &TestCerts) -> String {
    format!(
        "http3_addr = \"127.0.0.1:0\"\n[tls]\ncert_path = '{}'\nkey_path = '{}'",
        certs.server_cert.display(),
        certs.server_key.display()
    )
}

type H3Client = h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>;

/// A client that keeps its connection alive with pings.
async fn h3_client(rt: &ProxyRuntime, certs: &TestCerts) -> (quinn::Connection, H3Client) {
    h3_client_with(rt, certs, quinn::TransportConfig::default()).await
}

async fn h3_client_with(
    rt: &ProxyRuntime,
    certs: &TestCerts,
    mut transport: quinn::TransportConfig,
) -> (quinn::Connection, H3Client) {
    let tls = make_tls_client_config(&certs.ca_cert, None, vec![b"h3".to_vec()]);
    let mut config = quinn::ClientConfig::new(Arc::new(QuicClientConfig::try_from(tls).unwrap()));
    transport.keep_alive_interval(Some(Duration::from_millis(50)));
    config.transport_config(Arc::new(transport));
    let mut endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    endpoint.set_default_client_config(config);
    let addr = rt.bound_addrs.http3.unwrap();
    let conn = endpoint.connect(addr, "localhost").unwrap().await.unwrap();
    let (mut driver, send) = h3::client::new(h3_quinn::Connection::new(conn.clone()))
        .await
        .unwrap();
    tokio::spawn(async move { std::future::poll_fn(|cx| driver.poll_close(cx)).await });
    (conn, send)
}

/// A client that keeps its connection alive with pings.
async fn h2_client(
    rt: &ProxyRuntime,
) -> (
    hyper::client::conn::http2::SendRequest<TestBody>,
    tokio::task::JoinHandle<hyper::Result<()>>,
) {
    let tcp = TcpStream::connect(rt.bound_addrs.http.unwrap())
        .await
        .unwrap();
    let (send, conn) = hyper::client::conn::http2::Builder::new(TokioExecutor::new())
        .timer(TokioTimer::new())
        .keep_alive_interval(Duration::from_millis(50))
        .keep_alive_while_idle(true)
        .handshake(TokioIo::new(tcp))
        .await
        .unwrap();
    (send, tokio::spawn(conn))
}

/// `/events` is silent for a while before it sends one, all else is an endless download.
async fn slow_or_endless_backend() -> String {
    tcp_backend(|mut s| async move {
        if read_until(&mut s, "\r\n\r\n")
            .await
            .starts_with("GET /events")
        {
            s.write_all(SSE.as_bytes()).await.unwrap();
            sleep(Duration::from_millis(1_200)).await;
            s.write_all(b"3\r\nend\r\n0\r\n\r\n").await.unwrap();
        } else {
            s.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 50000000\r\n\r\n")
                .await
                .unwrap();
            while s.write_all(&[0; 65_536]).await.is_ok() {}
        }
    })
    .await
}

const NO_STALLS: &str = "limits = { header_read_timeout_ms = 300 }";

#[tokio::test]
async fn http2_pings_do_not_keep_a_stalled_client_connected() {
    let backend = slow_or_endless_backend().await;
    let rt = proxy(&backend, NO_STALLS, "", "").await;
    let request = |path: &str| {
        let body = Empty::<Bytes>::new().boxed_unsync();
        Request::get(format!("http://x{path}")).body(body).unwrap()
    };

    // The upstream being silent is not the client's fault.
    let (mut send, _conn) = h2_client(&rt).await;
    let resp = send.send_request(request("/events")).await.unwrap();
    assert_eq!(resp.into_body().collect().await.unwrap().to_bytes(), "end");

    // Neither is a slow connection that makes progress.
    let (mut send, _conn) = h2_client(&rt).await;
    let mut resp = send.send_request(request("/download")).await.unwrap();
    let start = Instant::now();
    while start.elapsed() < Duration::from_millis(1_200) {
        resp.body_mut().frame().await.unwrap().unwrap();
        sleep(Duration::from_millis(5)).await;
    }

    let (mut send, conn) = h2_client(&rt).await;
    let unread = send.send_request(request("/download")).await.unwrap();
    assert_eq!(unread.status(), StatusCode::OK);
    let _ = timeout(SOON, conn)
        .await
        .expect("the stalled connection was left open");
    drop((resp, unread));
    rt.trigger_shutdown();
}

#[tokio::test]
async fn a_stalled_http2_stream_ends_while_the_others_go_on() {
    let backend = slow_or_endless_backend().await;
    let rt = proxy(&backend, NO_STALLS, "", "").await;
    let (mut send, _conn) = h2_client(&rt).await;
    let mut download = async || {
        let body = Empty::<Bytes>::new().boxed_unsync();
        let request = Request::get("http://x/download").body(body).unwrap();
        send.send_request(request).await.unwrap().into_body()
    };
    let mut stalled = download().await;
    let mut moving = download().await;
    let start = Instant::now();
    while start.elapsed() < Duration::from_millis(1_200) {
        moving.frame().await.unwrap().unwrap();
        sleep(Duration::from_millis(5)).await;
    }

    // What had arrived before may still be read, but then comes the reset.
    let end = async {
        loop {
            match stalled.frame().await {
                Some(Ok(_)) => {}
                end => return end,
            }
        }
    };
    let end = timeout(SOON, end).await.expect("the stream was left open");
    assert!(matches!(end, Some(Err(_))), "it looks complete: {end:?}");
    for _ in 0..200 {
        moving.frame().await.unwrap().unwrap();
    }
    rt.trigger_shutdown();
}

#[tokio::test]
async fn http3_pings_do_not_keep_an_idle_or_stalled_client_connected() {
    let certs = TestCerts::generate();
    let backend = slow_or_endless_backend().await;
    // Longer than QUIC takes to notice a lost packet.
    let limit = "limits = { header_read_timeout_ms = 1000 }";
    let listeners = format!("{limit}\n{}", http3_listener(&certs));
    let rt = proxy(&backend, &listeners, "", "").await;
    let request = |path: &str| {
        let uri = format!("https://localhost{path}");
        Request::get(uri).body(()).unwrap()
    };

    let (idle, _send) = h3_client(&rt, &certs).await;
    timeout(SOON, idle.closed())
        .await
        .expect("the idle connection was left open");

    let (_conn, mut send) = h3_client(&rt, &certs).await;
    let mut call = send.send_request(request("/events")).await.unwrap();
    call.finish().await.unwrap();
    call.recv_response().await.unwrap();
    let mut data = call.recv_data().await.unwrap().unwrap();
    assert_eq!(data.copy_to_bytes(data.remaining()), "end");

    let (_slow, mut send) = h3_client(&rt, &certs).await;
    let mut call = send.send_request(request("/download")).await.unwrap();
    call.finish().await.unwrap();
    call.recv_response().await.unwrap();
    let start = Instant::now();
    while start.elapsed() < Duration::from_millis(2_000) {
        let mut received = 0;
        while received < 65_536 {
            received += call.recv_data().await.unwrap().unwrap().remaining();
        }
        sleep(Duration::from_millis(5)).await;
    }

    let (stalled, mut send) = h3_client(&rt, &certs).await;
    let mut unread = send.send_request(request("/download")).await.unwrap();
    unread.finish().await.unwrap();
    assert_eq!(unread.recv_response().await.unwrap().status(), 200);
    timeout(SOON, stalled.closed())
        .await
        .expect("the stalled connection was left open");
    rt.trigger_shutdown();
}

#[tokio::test]
async fn slow_http3_downloads_that_make_progress_are_not_cut() {
    const PIECE: usize = 8 * 1024;
    let certs = TestCerts::generate();
    let backend = slow_or_endless_backend().await;
    let limit = "limits = { header_read_timeout_ms = 1000 }";
    let listeners = format!("{limit}\n{}", http3_listener(&certs));
    let rt = proxy(&backend, &listeners, "", "").await;
    // With a small window, the client's pace is also that of the proxy.
    let mut transport = quinn::TransportConfig::default();
    transport.stream_receive_window((2 * PIECE as u32).into());
    let (_conn, mut send) = h3_client_with(&rt, &certs, transport).await;
    let request = Request::get("https://localhost/download").body(()).unwrap();
    let mut call = send.send_request(request).await.unwrap();
    call.finish().await.unwrap();
    call.recv_response().await.unwrap();

    // About 80 KB within the limit, which is less than the proxy may get from the upstream
    // at once.
    let start = Instant::now();
    let (mut total, mut due) = (0, 0);
    while start.elapsed() < Duration::from_secs(5) {
        due += PIECE;
        while total < due {
            match timeout(SOON, call.recv_data()).await.unwrap() {
                Ok(Some(data)) => total += data.remaining(),
                end => panic!(
                    "cut after {total} bytes and {:?}: {:?}",
                    start.elapsed(),
                    end.err()
                ),
            }
        }
        sleep(Duration::from_millis(100)).await;
    }
    rt.trigger_shutdown();
}

#[tokio::test]
async fn cancelled_http3_requests_end_their_upstream_work() {
    let certs = TestCerts::generate();
    let (seen_tx, mut seen) = mpsc::channel(8);
    let backend = tcp_backend(move |mut s| {
        let seen = seen_tx.clone();
        async move {
            let head = read_until(&mut s, "\r\n\r\n").await;
            if head.starts_with("GET /events") {
                s.write_all(SSE.as_bytes()).await.unwrap();
            }
            seen.send("request").await.unwrap();
            read_to_close(&mut s).await;
            seen.send("closed").await.unwrap();
        }
    })
    .await;
    let limit = "concurrency_limit = { initial_limit = 1, min_limit = 1, max_limit = 1 }";
    let rt = proxy(&backend, &http3_listener(&certs), "", limit).await;
    let mut next = async || timeout(SOON, seen.recv()).await.unwrap().unwrap();
    let (conn, mut send) = h3_client(&rt, &certs).await;
    // Before the response, after its header, and with the upload still going on.
    for (method, path) in [
        (Method::GET, "/"),
        (Method::GET, "/events"),
        (Method::POST, "/"),
    ] {
        let request = Request::builder()
            .method(method.clone())
            .uri(format!("https://localhost{path}"))
            .body(())
            .unwrap();
        let mut call = send.send_request(request).await.unwrap();
        if method == Method::GET {
            call.finish().await.unwrap();
        }
        assert_eq!(next().await, "request", "{method} {path}");
        if path == "/events" {
            call.recv_response().await.unwrap();
        }
        call.stop_sending(Code::H3_REQUEST_CANCELLED);
        if method == Method::POST {
            call.stop_stream(Code::H3_REQUEST_CANCELLED);
        }
        assert_eq!(next().await, "closed", "{method} {path}");
        wait_until("the slot is free again", async || {
            stats(&rt).await["route_concurrency"]["r"]["in_flight"] == 0
        })
        .await;
    }
    assert!(conn.close_reason().is_none());
    rt.trigger_shutdown();
}

#[tokio::test]
async fn requests_are_shadowed_whatever_the_http_version() {
    let certs = TestCerts::generate();
    let (primary, shadow) = (MockBackend::new("primary"), MockBackend::new("shadow"));
    let route = format!(
        "shadow = {{ cluster = \"s\", percentage = 100.0 }}\n\
         [[clusters]]\nname = \"s\"\nendpoints = [{{ url = \"{}\" }}]",
        shadow.start_http().await
    );
    let primary_url = primary.start_http().await;
    let rt = proxy(&primary_url, &http3_listener(&certs), "", &route).await;
    let shadowed = async |what: &str, body: &str| {
        wait_until(what, async || !shadow.captured.lock().await.is_empty()).await;
        let copy = shadow.captured.lock().await.remove(0);
        assert_eq!(copy.body, body, "{what}");
    };

    let port = rt.bound_addrs.http3.unwrap().port();
    let length = vec![("content-length", "5")];
    for (what, method, headers, body) in [
        ("HTTP/3 GET", Method::GET, vec![], ""),
        ("HTTP/3 POST", Method::POST, vec![], "hello"),
        ("empty HTTP/3 POST", Method::POST, vec![], ""),
        ("HTTP/3 POST with length", Method::POST, length, "hello"),
    ] {
        let data = Bytes::from(body);
        let (status, ..) = h3_request(port, &certs.ca_cert, None, method, "/", headers, data)
            .await
            .unwrap();
        assert_eq!(status, StatusCode::OK);
        shadowed(what, body).await;
    }

    // The end of the stream comes in a frame of its own.
    let (mut send, _conn) = h2_client(&rt).await;
    let body = StreamBody::new(stream::unfold(0, |n| async move {
        if n > 0 {
            sleep(Duration::from_millis(100)).await;
            return None;
        }
        Some((Ok(Frame::data(Bytes::from("hello"))), n + 1))
    }));
    let req = Request::post("http://x/")
        .header("content-length", "5")
        .body(body.boxed_unsync())
        .unwrap();
    assert_eq!(send.send_request(req).await.unwrap().status(), 200);
    shadowed("HTTP/2 POST with length", "hello").await;
    rt.trigger_shutdown();
}

#[tokio::test]
async fn get_bodies_of_unknown_length_arrive_and_missing_ones_stay_missing() {
    let certs = TestCerts::generate();
    let backend = MockBackend::new("b");
    let url = backend.start_http().await;
    let rt = proxy(&url, &http3_listener(&certs), "", "").await;
    let port = rt.bound_addrs.http3.unwrap().port();
    let received = async |what: &str, body: &str| {
        let req = backend.captured.lock().await.pop().unwrap();
        assert_eq!(req.body, body, "{what}");
        let framing = |(name, _): &&(String, String)| {
            matches!(name.as_str(), "content-length" | "transfer-encoding")
        };
        let framing = req.headers.iter().filter(framing).count();
        assert_eq!(framing, usize::from(!body.is_empty()), "{what}");
    };

    for method in ["GET", "HEAD", "DELETE"] {
        for (chunks, body) in [("5\r\nquery\r\n0\r\n\r\n", "query"), ("0\r\n\r\n", "")] {
            let head = format!("{method} / HTTP/1.1\r\nhost: x\r\ntransfer-encoding: chunked");
            let mut client = connect(&rt, &format!("{head}\r\n\r\n{chunks}")).await;
            let response = read_until(&mut client, "\r\n\r\n").await;
            assert!(response.starts_with("HTTP/1.1 200"), "{response}");
            received(&format!("chunked {method}"), body).await;
        }
    }
    for body in ["", "query"] {
        let (mut send, _conn) = h2_client(&rt).await;
        let frames = [body].into_iter().filter(|b| !b.is_empty());
        let frames: Vec<_> = frames.map(|b| Ok(Frame::data(Bytes::from(b)))).collect();
        let req = Request::get("http://x/")
            .body(StreamBody::new(stream::iter(frames)).boxed_unsync())
            .unwrap();
        assert_eq!(send.send_request(req).await.unwrap().status(), 200);
        received("HTTP/2 GET", body).await;

        let data = Bytes::from(body);
        let (status, ..) = h3_request(port, &certs.ca_cert, None, Method::GET, "/", vec![], data)
            .await
            .unwrap();
        assert_eq!(status, StatusCode::OK);
        received("HTTP/3 GET", body).await;
    }
    rt.trigger_shutdown();
}

#[tokio::test]
async fn reloads_do_not_forget_open_streams() {
    let backend = tcp_backend(|mut s| async move {
        let head = read_until(&mut s, "\r\n\r\n").await;
        if head.starts_with("GET /events") {
            s.write_all(SSE.as_bytes()).await.unwrap();
            read_to_close(&mut s).await;
        } else {
            s.write_all(OK.as_bytes()).await.unwrap();
        }
    })
    .await;
    let limit = "concurrency_limit = { initial_limit = 1, min_limit = 1, max_limit = 1 }";
    let rt = proxy(&backend, "", limit, limit).await;
    let status = async || {
        let mut client = connect(&rt, GET).await;
        read_until(&mut client, "\r\n\r\n").await[9..12].to_string()
    };
    let in_flight = async || {
        let stats = stats(&rt).await;
        [
            stats["clusters"]["c"]["endpoints"][0]["in_flight"].clone(),
            stats["clusters"]["c"]["concurrency"]["in_flight"].clone(),
            stats["route_concurrency"]["r"]["in_flight"].clone(),
        ]
    };
    let mut events = connect(&rt, "GET /events HTTP/1.1\r\nhost: x\r\n\r\n").await;
    read_until(&mut events, "\r\n\r\n").await;
    for _ in 0..2 {
        let config = rt.state.load().config.clone();
        rt.reload_config(config).await.unwrap();
        assert_eq!(in_flight().await, [1, 1, 1]);
        assert_eq!(status().await, "503");
    }
    drop(events);
    wait_until("nothing is in flight", async || {
        in_flight().await == [0, 0, 0]
    })
    .await;
    assert_eq!(status().await, "200");
    rt.trigger_shutdown();
}

#[tokio::test]
async fn over_long_paths_do_not_count_against_endpoints() {
    let breaker = "circuit_breaker = { consecutive_failures = 1 }";
    let (primary, shadow) = (MockBackend::new("primary"), MockBackend::new("shadow"));
    let shadow_url = shadow.start_http().await;
    let rt = proxy(
        &primary.start_http().await,
        "",
        &format!(
            "{breaker}\n[[clusters]]\nname = \"s\"\n{breaker}\n\
             endpoints = [{{ url = \"{shadow_url}/{}\" }}]",
            "p".repeat(100)
        ),
        "retries = { max_attempts = 3 }\nshadow = { cluster = \"s\", percentage = 100.0 }",
    )
    .await;
    let status = async |path_len: usize| {
        let path = "a".repeat(path_len - 1);
        let request = format!("GET /{path} HTTP/1.1\r\nhost: x\r\nconnection: close\r\n\r\n");
        read_to_close(&mut connect(&rt, &request).await).await[9..12].to_string()
    };
    // Too long for either endpoint, then only for the one of the shadow cluster.
    assert_eq!(status(65_530).await, "414");
    assert_eq!(status(65_480).await, "200");
    let shadow_errors = async || {
        rt.metrics
            .shadow_errors_total
            .load(std::sync::atomic::Ordering::Relaxed)
    };
    wait_until("the shadow request has failed", async || {
        shadow_errors().await == 1
    })
    .await;
    assert_eq!(status(10).await, "200");
    wait_until("a normal request is mirrored", async || {
        shadow.hits.load(std::sync::atomic::Ordering::Relaxed) == 1
    })
    .await;
    assert_eq!(primary.hits.load(std::sync::atomic::Ordering::Relaxed), 2);
    rt.trigger_shutdown();
}

#[tokio::test]
async fn split_http2_cookies_arrive_as_one_field() {
    let backend = MockBackend::new("b");
    let rt = proxy(&backend.start_http().await, "", "", "").await;
    let (mut send, _conn) = h2_client(&rt).await;
    let req = Request::get("http://x/")
        .header("cookie", "a=1")
        .header("cookie", "session=2")
        .body(Empty::new().boxed_unsync())
        .unwrap();
    assert_eq!(send.send_request(req).await.unwrap().status(), 200);
    let seen = backend.captured.lock().await;
    let cookies: Vec<&str> = seen[0]
        .headers
        .iter()
        .filter(|(k, _)| k == "cookie")
        .map(|(_, v)| v.as_str())
        .collect();
    assert_eq!(cookies, ["a=1; session=2"]);
    rt.trigger_shutdown();
}

#[tokio::test]
async fn certificate_headers_cannot_be_sent_as_trailers() {
    let (got_tx, mut got) = mpsc::channel(1);
    let backend = tcp_backend(move |mut s| {
        let got_tx = got_tx.clone();
        async move {
            read_until(&mut s, "\r\n\r\n").await;
            let request = read_until(&mut s, "\r\n\r\n").await;
            s.write_all(OK.as_bytes()).await.unwrap();
            got_tx.send(request).await.unwrap();
        }
    })
    .await;
    let rt = proxy(&backend, "", "", "").await;
    let names = ["subject", "cn", "fingerprint", "spiffe-id"].map(|n| format!("x-client-cert-{n}"));
    let trailers: String = names.iter().map(|n| format!("{n}: forged\r\n")).collect();
    let request = format!(
        "POST / HTTP/1.1\r\nhost: x\r\ntransfer-encoding: chunked\r\ntrailer: {}, x-end\r\n\r\n\
         2\r\nhi\r\n0\r\n{trailers}x-end: 1\r\n\r\n",
        names.join(", ")
    );
    let _client = connect(&rt, &request).await;
    let seen = timeout(SOON, got.recv()).await.unwrap().unwrap();
    assert!(
        seen.contains("x-end: 1") && !seen.contains("forged"),
        "{seen}"
    );
    rt.trigger_shutdown();
}

#[tokio::test]
async fn reloads_change_the_limits_for_clients() {
    let backend = tcp_backend(|mut s| async move {
        read_until(&mut s, "zz").await;
        s.write_all(OK.as_bytes()).await.unwrap();
    })
    .await;
    let rt = proxy(&backend, "", "", "").await;
    let status = async |rt: &ProxyRuntime| {
        let post =
            "POST / HTTP/1.1\r\nhost: x\r\nconnection: close\r\ncontent-length: 9\r\n\r\nxxxxxxxzz";
        read_to_close(&mut connect(rt, post).await).await[9..12].to_string()
    };
    assert_eq!(status(&rt).await, "200");
    let keep_alive = "POST / HTTP/1.1\r\nhost: x\r\ncontent-length: 9\r\n\r\nxxxxxxxzz";
    let mut open = connect(&rt, keep_alive).await;
    read_until(&mut open, "ok").await;
    let mut config = rt.state.load().config.clone();
    config.listeners.max_body_bytes = 5;
    config.listeners.limits.header_read_timeout_ms = 300;
    rt.reload_config(config.clone()).await.unwrap();
    assert_eq!(status(&rt).await, "413");
    assert_eq!(read_to_close(&mut connect(&rt, "").await).await, "");

    config.listeners.limits.max_connections = 1;
    rt.reload_config(config).await.unwrap();
    assert_eq!(
        read_to_close(&mut connect(&rt, GET).await).await,
        "",
        "over the limit"
    );
    // Open since before the reload.
    open.write_all(keep_alive.as_bytes()).await.unwrap();
    let head = read_until(&mut open, "\r\n\r\n").await;
    assert!(head.starts_with("HTTP/1.1 413"), "{head}");
    rt.trigger_shutdown();
}
