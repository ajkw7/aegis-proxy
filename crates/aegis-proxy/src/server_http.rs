use crate::pipeline::{HttpProtocol, ProxyEngine, RequestContext};
use crate::tls::{ClientCertIdentity, extract_client_identity};
use bytes::Bytes;
use http::{Request, Response, StatusCode};
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder as AutoBuilder;
use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;
use tokio_util::sync::CancellationToken;
use tracing::{debug, warn};

pub async fn bind_and_serve_http(
    addr: &str,
    engine: Arc<ProxyEngine>,
    max_body_bytes: usize,
    cancel: CancellationToken,
) -> Result<SocketAddr, std::io::Error> {
    let listener = TcpListener::bind(addr).await?;
    let local_addr = listener.local_addr()?;

    tokio::spawn(async move {
        loop {
            let accept_res = tokio::select! {
                () = cancel.cancelled() => return,
                res = listener.accept() => res,
            };
            let (stream, peer_addr) = match accept_res {
                Ok(pair) => pair,
                Err(err) => {
                    warn!(error = %err, "HTTP accept error");
                    continue;
                }
            };
            let _ = stream.set_nodelay(true);
            let engine = Arc::clone(&engine);
            let cancel_conn = cancel.clone();

            tokio::spawn(async move {
                let metrics_conn = Arc::clone(&engine.metrics);
                metrics_conn.active_connections.fetch_add(1, Ordering::Relaxed);
                let io = TokioIo::new(stream);
                let svc = service_fn(move |req: Request<Incoming>| {
                    let engine = Arc::clone(&engine);
                    async move {
                        let proto = if req.version() == http::Version::HTTP_2 {
                            HttpProtocol::Http2
                        } else {
                            HttpProtocol::Http1
                        };
                        let ctx = RequestContext {
                            protocol: proto,
                            client_addr: peer_addr,
                            client_cert: None,
                        };
                        Ok::<Response<Full<Bytes>>, Infallible>(
                            handle_hyper_request(engine, req, ctx, max_body_bytes).await,
                        )
                    }
                });

                let builder = AutoBuilder::new(TokioExecutor::new());
                let conn = builder.serve_connection_with_upgrades(io, svc);
                tokio::pin!(conn);
                tokio::select! {
                    res = &mut conn => {
                        if let Err(err) = res {
                            debug!(error = %err, "HTTP connection closed with error");
                        }
                    }
                    () = cancel_conn.cancelled() => {
                        conn.as_mut().graceful_shutdown();
                        let _ = conn.await;
                    }
                }
                metrics_conn.active_connections.fetch_sub(1, Ordering::Relaxed);
            });
        }
    });

    Ok(local_addr)
}

pub async fn bind_and_serve_https(
    addr: &str,
    tls_config: Arc<rustls::ServerConfig>,
    engine: Arc<ProxyEngine>,
    max_body_bytes: usize,
    cancel: CancellationToken,
) -> Result<SocketAddr, std::io::Error> {
    let listener = TcpListener::bind(addr).await?;
    let local_addr = listener.local_addr()?;
    let acceptor = TlsAcceptor::from(tls_config);

    tokio::spawn(async move {
        loop {
            let accept_res = tokio::select! {
                () = cancel.cancelled() => return,
                res = listener.accept() => res,
            };
            let (stream, peer_addr) = match accept_res {
                Ok(pair) => pair,
                Err(err) => {
                    warn!(error = %err, "HTTPS accept error");
                    continue;
                }
            };
            let _ = stream.set_nodelay(true);
            let acceptor = acceptor.clone();
            let engine = Arc::clone(&engine);
            let cancel_conn = cancel.clone();

            tokio::spawn(async move {
                let tls_stream = match acceptor.accept(stream).await {
                    Ok(s) => s,
                    Err(err) => {
                        debug!(peer = %peer_addr, error = %err, "TLS handshake failed");
                        return;
                    }
                };

                let (_, server_conn) = tls_stream.get_ref();
                let protocol = if server_conn.alpn_protocol() == Some(b"h2") {
                    HttpProtocol::Http2
                } else {
                    HttpProtocol::Http1
                };
                let client_cert: Option<ClientCertIdentity> = server_conn
                    .peer_certificates()
                    .and_then(extract_client_identity);

                let metrics_conn = Arc::clone(&engine.metrics);
                metrics_conn.active_connections.fetch_add(1, Ordering::Relaxed);

                let io = TokioIo::new(tls_stream);
                let svc = service_fn(move |req: Request<Incoming>| {
                    let engine = Arc::clone(&engine);
                    let cert = client_cert.clone();
                    async move {
                        let ctx = RequestContext {
                            protocol,
                            client_addr: peer_addr,
                            client_cert: cert,
                        };
                        Ok::<Response<Full<Bytes>>, Infallible>(
                            handle_hyper_request(engine, req, ctx, max_body_bytes).await,
                        )
                    }
                });

                let builder = AutoBuilder::new(TokioExecutor::new());
                let conn = builder.serve_connection_with_upgrades(io, svc);
                tokio::pin!(conn);
                tokio::select! {
                    res = &mut conn => {
                        if let Err(err) = res {
                            debug!(error = %err, "HTTPS connection closed with error");
                        }
                    }
                    () = cancel_conn.cancelled() => {
                        conn.as_mut().graceful_shutdown();
                        let _ = conn.await;
                    }
                }
                metrics_conn.active_connections.fetch_sub(1, Ordering::Relaxed);
            });
        }
    });

    Ok(local_addr)
}

async fn handle_hyper_request(
    engine: Arc<ProxyEngine>,
    req: Request<Incoming>,
    ctx: RequestContext,
    max_body_bytes: usize,
) -> Response<Full<Bytes>> {
    let (parts, incoming) = req.into_parts();
    let collected = match Limited::new(incoming, max_body_bytes).collect().await {
        Ok(c) => c.to_bytes(),
        Err(_) => {
            return Response::builder()
                .status(StatusCode::PAYLOAD_TOO_LARGE)
                .body(Full::new(Bytes::from_static(b"request body too large")))
                .unwrap_or_else(|_| Response::new(Full::new(Bytes::new())));
        }
    };
    let buffered = Request::from_parts(parts, collected);
    let resp = engine.handle_request(buffered, ctx).await;
    let (r_parts, r_body) = resp.into_parts();
    Response::from_parts(r_parts, Full::new(r_body))
}
