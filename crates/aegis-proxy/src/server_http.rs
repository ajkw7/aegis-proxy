use crate::connection::{ClientConnection, ServerContext, TrackedIo, drive_connection};
use crate::pipeline::{HttpProtocol, ProxyEngine, RequestContext};
use crate::stall::{StreamExecutor, watch};
use crate::tls::{ClientCertIdentity, DynamicTlsManager, extract_client_identity};
use http::Request;
use http_body_util::BodyExt;
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use hyper_util::server::conn::auto::Builder as AutoBuilder;
use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::net::TcpListener;
use tokio::time::timeout;
use tokio_rustls::LazyConfigAcceptor;
use tracing::{debug, warn};

pub async fn bind_and_serve_http(
    addr: &str,
    engine: Arc<ProxyEngine>,
    ctx: ServerContext,
) -> Result<SocketAddr, std::io::Error> {
    let listener = TcpListener::bind(addr).await?;
    let local_addr = listener.local_addr()?;

    ctx.tasks.clone().spawn(async move {
        loop {
            let accept_res = tokio::select! {
                () = ctx.drain.cancelled() => return,
                res = listener.accept() => res,
            };
            let (stream, peer_addr) = match accept_res {
                Ok(pair) => pair,
                Err(err) => {
                    warn!(error = %err, "HTTP accept error");
                    ctx.after_accept_error(&err).await;
                    continue;
                }
            };
            let Some(slot) = ctx.try_slot() else {
                continue;
            };
            let _ = stream.set_nodelay(true);
            let engine = Arc::clone(&engine);
            let conn_ctx = ctx.clone();

            ctx.tasks.spawn(async move {
                let conn =
                    ClientConnection::new(conn_ctx.clone(), slot, Arc::clone(&engine.metrics));
                let activity = Arc::clone(&conn.activity);
                let io = TokioIo::new(TrackedIo::http(stream, Arc::clone(&activity)));
                let svc = service_fn(move |req: Request<Incoming>| {
                    let engine = Arc::clone(&engine);
                    let connection = conn.clone();
                    let active = conn.begin_request();
                    async move {
                        let _active = active;
                        let proto = if req.version() == http::Version::HTTP_2 {
                            HttpProtocol::Http2
                        } else {
                            HttpProtocol::Http1
                        };
                        let ctx = RequestContext {
                            protocol: proto,
                            tls: false,
                            client_addr: peer_addr,
                            client_cert: None,
                            connection,
                        };
                        let req = req.map(|body| body.map_err(Into::into).boxed_unsync());
                        Ok::<_, Infallible>(watch(engine.handle_request(req, ctx).await))
                    }
                });

                let builder = AutoBuilder::new(StreamExecutor(conn_ctx.clone()));
                let http = builder.serve_connection_with_upgrades(io, svc);
                drive_connection(http, &activity, &conn_ctx).await;
            });
        }
    });

    Ok(local_addr)
}

pub async fn bind_and_serve_https(
    addr: &str,
    tls: Arc<DynamicTlsManager>,
    engine: Arc<ProxyEngine>,
    ctx: ServerContext,
) -> Result<SocketAddr, std::io::Error> {
    let listener = TcpListener::bind(addr).await?;
    let local_addr = listener.local_addr()?;

    ctx.tasks.clone().spawn(async move {
        loop {
            let accept_res = tokio::select! {
                () = ctx.drain.cancelled() => return,
                res = listener.accept() => res,
            };
            let (stream, peer_addr) = match accept_res {
                Ok(pair) => pair,
                Err(err) => {
                    warn!(error = %err, "HTTPS accept error");
                    ctx.after_accept_error(&err).await;
                    continue;
                }
            };
            let Some(slot) = ctx.try_slot() else {
                continue;
            };
            let _ = stream.set_nodelay(true);
            let tls = Arc::clone(&tls);
            let engine = Arc::clone(&engine);
            let conn_ctx = ctx.for_connection();

            ctx.tasks.spawn(async move {
                let client_auth = tls.watch_client_auth();
                let accept = async {
                    let hello = LazyConfigAcceptor::new(Default::default(), stream).await?;
                    // Not before the client asks to resume a session, which a reload may
                    // have ruled out in the meantime.
                    hello.into_stream(tls.tcp_server_config()).await
                };
                let handshake = tokio::select! {
                    res = timeout(conn_ctx.limits().tls_handshake_timeout, accept) => res,
                    () = conn_ctx.drain.cancelled() => return,
                };
                let tls_stream = match handshake {
                    Ok(Ok(s)) => s,
                    Ok(Err(err)) => {
                        debug!(peer = %peer_addr, error = %err, "TLS handshake failed");
                        return;
                    }
                    Err(_) => {
                        debug!(peer = %peer_addr, "TLS handshake timed out");
                        return;
                    }
                };

                let (_, server_conn) = tls_stream.get_ref();
                let protocol = if server_conn.alpn_protocol() == Some(b"h2") {
                    HttpProtocol::Http2
                } else {
                    HttpProtocol::Http1
                };
                let certs = server_conn.peer_certificates().map(<[_]>::to_vec);
                let client_cert: Option<ClientCertIdentity> =
                    certs.as_deref().and_then(extract_client_identity);

                let conn =
                    ClientConnection::new(conn_ctx.clone(), slot, Arc::clone(&engine.metrics));
                conn.end_once(client_auth.refuses(certs));
                let activity = Arc::clone(&conn.activity);
                let io = TokioIo::new(TrackedIo::http(tls_stream, Arc::clone(&activity)));
                let svc = service_fn(move |req: Request<Incoming>| {
                    let engine = Arc::clone(&engine);
                    let cert = client_cert.clone();
                    let connection = conn.clone();
                    let active = conn.begin_request();
                    async move {
                        let _active = active;
                        let ctx = RequestContext {
                            protocol,
                            tls: true,
                            client_addr: peer_addr,
                            client_cert: cert,
                            connection,
                        };
                        let req = req.map(|body| body.map_err(Into::into).boxed_unsync());
                        Ok::<_, Infallible>(watch(engine.handle_request(req, ctx).await))
                    }
                });

                let builder = AutoBuilder::new(StreamExecutor(conn_ctx.clone()));
                let http = builder.serve_connection_with_upgrades(io, svc);
                drive_connection(http, &activity, &conn_ctx).await;
            });
        }
    });

    Ok(local_addr)
}
