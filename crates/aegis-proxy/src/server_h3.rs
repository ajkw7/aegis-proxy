use crate::body::BodyError;
use crate::connection::{Activity, ClientConnection, ServerContext};
use crate::error::ProxyError;
use crate::pipeline::{HttpProtocol, ProxyEngine, RequestContext};
use crate::quic;
use crate::stall::MAX_PIECE;
use crate::tls::{ClientCertIdentity, DynamicTlsManager, extract_client_identity};
use bytes::{Buf, Bytes};
use h3::error::{Code, StreamError};
use h3::server::RequestStream;
use http::{HeaderMap, Response, header};
use http_body_util::BodyExt;
use hyper::body::{Body, Frame, SizeHint};
use rustls::pki_types::CertificateDer;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, ready};
use std::time::Duration;
use tokio::time::timeout;
use tokio_util::task::TaskTracker;
use tracing::debug;

/// How long a drained connection waits for the client to receive the last response:
/// closing a QUIC connection discards data that has not been acknowledged.
const CLOSE_LINGER: Duration = Duration::from_secs(1);

pub async fn bind_and_serve_http3(
    addr: &str,
    tls: Arc<DynamicTlsManager>,
    engine: Arc<ProxyEngine>,
    ctx: ServerContext,
) -> Result<(SocketAddr, quinn::Endpoint), ProxyError> {
    let bind_addr: SocketAddr = addr
        .parse()
        .map_err(|e| ProxyError::Runtime(format!("invalid http3_addr '{addr}': {e}")))?;
    let endpoint = quinn::Endpoint::server(tls.build_quic_server_config()?, bind_addr)?;
    let local_addr = endpoint.local_addr()?;
    let accept_endpoint = endpoint.clone();

    ctx.tasks.clone().spawn(async move {
        loop {
            let incoming = tokio::select! {
                () = ctx.drain.cancelled() => {
                    accept_endpoint.set_server_config(None);
                    return;
                }
                inc = accept_endpoint.accept() => match inc {
                    Some(i) => i,
                    None => return,
                },
            };

            let Some(slot) = ctx.try_slot() else {
                incoming.refuse();
                continue;
            };
            let engine = Arc::clone(&engine);
            let ctx_conn = ctx.for_connection();
            let client_auth = tls.watch_client_auth();
            ctx.tasks.spawn(async move {
                let handshake = tokio::select! {
                    res = timeout(ctx_conn.limits().tls_handshake_timeout, incoming.into_future()) => res,
                    () = ctx_conn.drain.cancelled() => return,
                };
                let quic_conn = match handshake {
                    Ok(Ok(c)) => c,
                    Ok(Err(err)) => {
                        debug!(error = %err, "QUIC handshake failed");
                        return;
                    }
                    Err(_) => {
                        debug!("QUIC handshake timed out");
                        return;
                    }
                };

                let peer_addr = quic_conn.remote_address();
                let certs = quic_conn
                    .peer_identity()
                    .and_then(|id| id.downcast::<Vec<CertificateDer<'static>>>().ok())
                    .map(|certs| *certs);
                let client_cert: Option<ClientCertIdentity> =
                    certs.as_deref().and_then(extract_client_identity);

                let idle_limit = ctx_conn.limits().header_read_timeout;
                let (quic, last_accepted) = quic::Connection::new(quic_conn.clone());
                let setup = timeout(idle_limit, h3::server::Connection::new(quic)).await;
                let mut h3_conn = match setup {
                    Ok(Ok(c)) => c,
                    Ok(Err(err)) => {
                        debug!(peer = %peer_addr, error = %err, "HTTP/3 connection setup failed");
                        return;
                    }
                    Err(_) => {
                        debug!(peer = %peer_addr, "HTTP/3 connection setup timed out");
                        return;
                    }
                };

                let conn =
                    ClientConnection::new(ctx_conn.clone(), slot, Arc::clone(&engine.metrics));
                conn.end_once(client_auth.refuses(certs));

                let must_end = async {
                    tokio::select! {
                        () = ctx_conn.drain.cancelled() => {}
                        () = idle_for(idle_limit, &quic_conn, &conn.activity) => {}
                    }
                };
                tokio::pin!(must_end);

                let streams = TaskTracker::new();
                loop {
                    let accepted = tokio::select! {
                        res = h3_conn.accept() => res,
                        () = &mut must_end, if !streams.is_closed() => {
                            // Tell the client to open no more requests, then finish the rest.
                            // A stalled client may leave no room for the message.
                            if let Ok(Err(_)) = timeout(CLOSE_LINGER, h3_conn.shutdown(0)).await {
                                break;
                            }
                            streams.close();
                            continue;
                        }
                        () = streams.wait() => {
                            let _ = timeout(CLOSE_LINGER, quic_conn.closed()).await;
                            break;
                        }
                        () = ctx_conn.abort.cancelled() => break,
                    };
                    match accepted {
                        Ok(Some(resolver)) => {
                            let engine = Arc::clone(&engine);
                            let ctx = RequestContext {
                                protocol: HttpProtocol::Http3,
                                tls: true,
                                client_addr: peer_addr,
                                client_cert: client_cert.clone(),
                                connection: conn.clone(),
                            };
                            let quic_conn = quic_conn.clone();
                            let cancelled = last_accepted.take();
                            streams.spawn(async move {
                                // The client can leave while the upstream has nothing to say.
                                let served = tokio::select! {
                                    res = handle_h3_stream(engine, resolver, ctx) => res,
                                    err = quic_conn.closed() => Err(err.to_string()),
                                    () = cancelled => Err("cancelled by the client".to_string()),
                                };
                                if let Err(err) = served {
                                    debug!(peer = %peer_addr, error = %err, "HTTP/3 stream error");
                                }
                            });
                        }
                        Ok(None) => break,
                        Err(err) => {
                            debug!(peer = %peer_addr, error = %err, "HTTP/3 accept error");
                            break;
                        }
                    }
                }
            });
        }
    });

    Ok((local_addr, endpoint))
}

/// Completes once the connection has waited for its client for `limit`. Response data on
/// its way to the client counts as activity, but not what answers the client's pings.
async fn idle_for(limit: Duration, conn: &quinn::Connection, activity: &Activity) {
    let mut sent = conn.stats().frame_tx.stream;
    loop {
        tokio::select! {
            () = activity.idle_for(limit) => return,
            () = tokio::time::sleep(limit / 10) => {
                let now = conn.stats().frame_tx.stream;
                if now != sent {
                    sent = now;
                    activity.touch();
                }
            }
        }
    }
}

async fn handle_h3_stream(
    engine: Arc<ProxyEngine>,
    resolver: h3::server::RequestResolver<quic::Connection, Bytes>,
    ctx: RequestContext,
) -> Result<(), String> {
    // Also the time a client may take to accept more response data.
    let stall_limit = ctx.connection.server.limits().header_read_timeout;
    let (req_head, stream) = timeout(stall_limit, resolver.resolve_request())
        .await
        .map_err(|_| "request header timed out".to_string())?
        .map_err(|e| format!("resolve_request: {e}"))?;
    let active = ctx.connection.begin_request();
    let (mut send, recv) = stream.split();

    let body = H3RequestBody::new(recv, req_head.headers());
    let resp = engine
        .handle_request(req_head.map(|()| body.boxed_unsync()), ctx)
        .await;
    drop(active);
    let (resp_parts, mut resp_body) = resp.into_parts();

    let sent = async {
        within(
            stall_limit,
            send.send_response(Response::from_parts(resp_parts, ())),
        )
        .await?;
        while let Some(frame) = resp_body.frame().await {
            let frame = frame.map_err(|e| e.to_string())?;
            match frame.into_data() {
                Ok(mut data) => {
                    while !data.is_empty() {
                        let piece = data.split_to(data.len().min(MAX_PIECE));
                        within(stall_limit, send.send_data(piece)).await?;
                    }
                }
                Err(frame) => {
                    if let Ok(trailers) = frame.into_trailers() {
                        within(stall_limit, send.send_trailers(trailers)).await?;
                    }
                }
            }
        }
        within(stall_limit, send.finish()).await
    }
    .await;
    if sent.is_err() {
        // Without a reset, the client would take what it got for the complete response.
        send.stop_stream(Code::H3_INTERNAL_ERROR);
    }
    sent
}

async fn within(
    limit: Duration,
    step: impl Future<Output = Result<(), StreamError>>,
) -> Result<(), String> {
    match timeout(limit, step).await {
        Ok(res) => res.map_err(|e| e.to_string()),
        Err(_) => Err("client does not accept the response".to_string()),
    }
}

/// The request body of an HTTP/3 stream.
struct H3RequestBody {
    recv: RequestStream<quic::RecvStream, Bytes>,
    /// Bytes still to come according to `content-length`.
    announced: Option<u64>,
    data_done: bool,
    done: bool,
}

impl H3RequestBody {
    fn new(recv: RequestStream<quic::RecvStream, Bytes>, headers: &HeaderMap) -> Self {
        let announced = headers
            .get(header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.parse().ok());
        Self {
            recv,
            announced,
            data_done: false,
            done: false,
        }
    }
}

impl Body for H3RequestBody {
    type Data = Bytes;
    type Error = BodyError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BodyError>>> {
        let failed = |err: StreamError| BodyError::Http3(err.to_string());
        let mismatch = || BodyError::Http3("body does not match content-length".to_string());
        if self.done {
            return Poll::Ready(None);
        }
        if !self.data_done {
            if let Some(mut chunk) = ready!(self.recv.poll_recv_data(cx)).map_err(failed)? {
                let data = chunk.copy_to_bytes(chunk.remaining());
                if let Some(left) = self.announced {
                    let Some(left) = left.checked_sub(data.len() as u64) else {
                        return Poll::Ready(Some(Err(mismatch())));
                    };
                    self.announced = Some(left);
                }
                return Poll::Ready(Some(Ok(Frame::data(data))));
            }
            self.data_done = true;
            if self.announced.is_some_and(|left| left > 0) {
                return Poll::Ready(Some(Err(mismatch())));
            }
        }
        let trailers = ready!(self.recv.poll_recv_trailers(cx)).map_err(failed)?;
        self.done = true;
        Poll::Ready(trailers.map(|t| Ok(Frame::trailers(t))))
    }

    fn is_end_stream(&self) -> bool {
        self.done
    }

    fn size_hint(&self) -> SizeHint {
        self.announced
            .map_or_else(SizeHint::default, SizeHint::with_exact)
    }
}

impl Drop for H3RequestBody {
    fn drop(&mut self) {
        if !self.done {
            self.recv.stop_sending(Code::H3_NO_ERROR);
        }
    }
}
