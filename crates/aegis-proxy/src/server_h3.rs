use crate::error::ProxyError;
use crate::pipeline::{HttpProtocol, ProxyEngine, RequestContext};
use crate::tls::{ClientCertIdentity, extract_client_identity};
use bytes::{Buf, Bytes, BytesMut};
use http::{Request, Response, StatusCode};
use rustls::pki_types::CertificateDer;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use tokio_util::sync::CancellationToken;
use tracing::{debug, warn};

pub async fn bind_and_serve_http3(
    addr: &str,
    quic_server_config: quinn::ServerConfig,
    engine: Arc<ProxyEngine>,
    max_body_bytes: usize,
    cancel: CancellationToken,
) -> Result<(SocketAddr, quinn::Endpoint), ProxyError> {
    let bind_addr: SocketAddr = addr
        .parse()
        .map_err(|e| ProxyError::Runtime(format!("invalid http3_addr '{addr}': {e}")))?;
    let endpoint = quinn::Endpoint::server(quic_server_config, bind_addr)?;
    let local_addr = endpoint.local_addr()?;
    let accept_endpoint = endpoint.clone();

    tokio::spawn(async move {
        loop {
            let incoming = tokio::select! {
                () = cancel.cancelled() => {
                    accept_endpoint.close(0u32.into(), b"shutdown");
                    return;
                }
                inc = accept_endpoint.accept() => match inc {
                    Some(i) => i,
                    None => return,
                },
            };

            let engine = Arc::clone(&engine);
            tokio::spawn(async move {
                let quic_conn = match incoming.await {
                    Ok(c) => c,
                    Err(err) => {
                        debug!(error = %err, "QUIC handshake failed");
                        return;
                    }
                };

                let peer_addr = quic_conn.remote_address();
                let client_cert: Option<ClientCertIdentity> = quic_conn
                    .peer_identity()
                    .and_then(|id| id.downcast::<Vec<CertificateDer<'static>>>().ok())
                    .and_then(|certs| extract_client_identity(&certs));

                let mut h3_conn =
                    match h3::server::Connection::new(h3_quinn::Connection::new(quic_conn)).await {
                        Ok(c) => c,
                        Err(err) => {
                            debug!(peer = %peer_addr, error = %err, "HTTP/3 connection setup failed");
                            return;
                        }
                    };

                let metrics_conn = Arc::clone(&engine.metrics);
                metrics_conn.active_connections.fetch_add(1, Ordering::Relaxed);

                loop {
                    match h3_conn.accept().await {
                        Ok(Some(resolver)) => {
                            let engine = Arc::clone(&engine);
                            let cert = client_cert.clone();
                            tokio::spawn(async move {
                                if let Err(err) = handle_h3_stream(
                                    engine,
                                    resolver,
                                    peer_addr,
                                    cert,
                                    max_body_bytes,
                                )
                                .await
                                {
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

                metrics_conn.active_connections.fetch_sub(1, Ordering::Relaxed);
            });
        }
    });

    Ok((local_addr, endpoint))
}

async fn handle_h3_stream(
    engine: Arc<ProxyEngine>,
    resolver: h3::server::RequestResolver<h3_quinn::Connection, Bytes>,
    peer_addr: SocketAddr,
    client_cert: Option<ClientCertIdentity>,
    max_body_bytes: usize,
) -> Result<(), String> {
    let (req_head, mut stream) = resolver
        .resolve_request()
        .await
        .map_err(|e| format!("resolve_request: {e}"))?;

    let mut body_buf = BytesMut::new();
    while let Some(mut chunk) = stream
        .recv_data()
        .await
        .map_err(|e| format!("recv_data: {e}"))?
    {
        if body_buf.len() + chunk.remaining() > max_body_bytes {
            let too_large = Response::builder()
                .status(StatusCode::PAYLOAD_TOO_LARGE)
                .body(())
                .map_err(|e| e.to_string())?;
            let _ = stream.send_response(too_large).await;
            let _ = stream.send_data(Bytes::from_static(b"request body too large")).await;
            let _ = stream.finish().await;
            return Ok(());
        }
        body_buf.extend_from_slice(chunk.chunk());
        chunk.advance(chunk.remaining());
    }

    let (parts, ()) = req_head.into_parts();
    let req = Request::from_parts(parts, body_buf.freeze());
    let ctx = RequestContext {
        protocol: HttpProtocol::Http3,
        client_addr: peer_addr,
        client_cert,
    };

    let resp = engine.handle_request(req, ctx).await;
    let (resp_parts, resp_body) = resp.into_parts();
    let resp_head = Response::from_parts(resp_parts, ());

    stream
        .send_response(resp_head)
        .await
        .map_err(|e| format!("send_response: {e}"))?;
    if !resp_body.is_empty()
        && let Err(e) = stream.send_data(resp_body).await
    {
        warn!(error = %e, "HTTP/3 send_data failed");
        return Err(format!("send_data: {e}"));
    }
    stream
        .finish()
        .await
        .map_err(|e| format!("finish: {e}"))?;
    Ok(())
}
