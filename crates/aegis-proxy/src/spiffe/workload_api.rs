use super::{
    SpiffeSnapshot, build_certified_key_from_der, extract_spiffe_id_from_der, split_der_certs,
};
use crate::error::ProxyError;
use aegis_config::{SpiffeConfig, validate_trust_domain};
use aegis_traffic::MetricsRegistry;
use arc_swap::ArcSwap;
use bytes::Bytes;
use http::{Request, header};
use http_body_util::{BodyExt, Full};
use hyper_util::rt::{TokioExecutor, TokioIo};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use std::collections::HashMap;
#[cfg(unix)]
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;
use tokio::sync::watch;
use tokio_util::sync::CancellationToken;
use tracing::{info, warn};

const WORKLOAD_API_PATH: &str = "/SpiffeWorkloadAPI/FetchX509SVID";
const MAX_GRPC_FRAME_BYTES: usize = 16 * 1024 * 1024;
const MAX_PROTO_FIELDS: usize = 1024;
const MAX_RECONNECT_BACKOFF: Duration = Duration::from_secs(30);

/// Parsed SPIFFE Workload API endpoint address.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WorkloadApiEndpoint {
    Tcp(String),
    #[cfg(unix)]
    Unix(PathBuf),
}

impl WorkloadApiEndpoint {
    pub fn resolve(configured: Option<&str>) -> Result<Self, ProxyError> {
        let raw = match configured {
            Some(s) => s.to_string(),
            None => std::env::var("SPIFFE_ENDPOINT_SOCKET").map_err(|_| {
                ProxyError::Tls(
                    "spiffe.workload_api_socket is unset and SPIFFE_ENDPOINT_SOCKET is not set"
                        .to_string(),
                )
            })?,
        };
        Self::parse(&raw)
    }

    pub fn parse(raw: &str) -> Result<Self, ProxyError> {
        if let Some(addr) = raw.strip_prefix("tcp://") {
            if addr.trim().is_empty() {
                return Err(ProxyError::Tls(
                    "empty tcp:// Workload API address".to_string(),
                ));
            }
            return Ok(Self::Tcp(addr.to_string()));
        }
        if let Some(path) = raw.strip_prefix("unix://") {
            if path.trim().is_empty() {
                return Err(ProxyError::Tls(
                    "empty unix:// Workload API socket path".to_string(),
                ));
            }
            #[cfg(unix)]
            {
                return Ok(Self::Unix(PathBuf::from(path)));
            }
            #[cfg(not(unix))]
            {
                let _ = path;
                return Err(ProxyError::Tls(
                    "unix:// SPIFFE Workload API sockets are only supported on Unix; use tcp://host:port on this platform"
                        .to_string(),
                ));
            }
        }
        Err(ProxyError::Tls(format!(
            "unsupported SPIFFE Workload API endpoint '{raw}'; expected unix:// or tcp://"
        )))
    }
}

/// Decoded `X509SVID` protobuf message from the SPIFFE Workload API.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RawX509Svid {
    pub spiffe_id: String,
    pub x509_svid: Vec<u8>,
    pub x509_svid_key: Vec<u8>,
    pub bundle: Vec<u8>,
    pub hint: String,
}

/// Decoded `federated_bundles` map entry.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RawFederatedBundle {
    /// The key as sent: a SPIFFE ID such as `spiffe://example.org`, or only `example.org`.
    pub trust_domain: String,
    pub bundle: Vec<u8>,
}

/// Decoded `X509SVIDResponse` protobuf message.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RawX509SvidResponse {
    pub svids: Vec<RawX509Svid>,
    pub federated_bundles: Vec<RawFederatedBundle>,
}

/// Live credential source backed by the SPIFFE Workload API (`FetchX509SVID`).
pub struct SpiffeSource {
    current: Arc<ArcSwap<SpiffeSnapshot>>,
    _generation: watch::Sender<u64>,
}

impl SpiffeSource {
    pub fn snapshot(&self) -> Arc<SpiffeSnapshot> {
        self.current.load_full()
    }

    pub fn snapshot_arc(&self) -> Arc<ArcSwap<SpiffeSnapshot>> {
        Arc::clone(&self.current)
    }

    /// Connects to the Workload API, waits for the initial valid SVID snapshot,
    /// and spawns a background task that streams rotations and reconnects with backoff.
    pub async fn connect_and_start(
        cfg: &SpiffeConfig,
        metrics: Arc<MetricsRegistry>,
        shutdown: CancellationToken,
    ) -> Result<(Arc<Self>, watch::Receiver<u64>), ProxyError> {
        let endpoint = WorkloadApiEndpoint::resolve(cfg.workload_api_socket.as_deref())?;
        let hint = cfg.svid_hint.clone();
        let startup_timeout = Duration::from_millis(cfg.startup_timeout_ms);
        let base_backoff = Duration::from_millis(cfg.reconnect_backoff_ms);

        let (initial_tx, initial_rx) = tokio::sync::oneshot::channel();
        let (gen_tx, gen_rx) = watch::channel(0u64);
        let current_slot: Arc<parking_lot::Mutex<Option<Arc<ArcSwap<SpiffeSnapshot>>>>> =
            Arc::new(parking_lot::Mutex::new(None));

        let slot_for_task = Arc::clone(&current_slot);
        let gen_tx_task = gen_tx.clone();
        let metrics_task = Arc::clone(&metrics);
        let shutdown_task = shutdown.clone();
        tokio::spawn(async move {
            run_workload_api_loop(
                endpoint,
                hint,
                base_backoff,
                initial_tx,
                slot_for_task,
                gen_tx_task,
                metrics_task,
                shutdown_task,
            )
            .await;
        });

        let first = tokio::time::timeout(startup_timeout, initial_rx)
            .await
            .map_err(|_| {
                ProxyError::Tls(format!(
                    "timed out after {}ms waiting for initial SPIFFE X.509-SVID",
                    cfg.startup_timeout_ms
                ))
            })?
            .map_err(|_| {
                ProxyError::Tls(
                    "SPIFFE Workload API task exited before delivering SVID".to_string(),
                )
            })?;

        let source = Arc::new(Self {
            current: first,
            _generation: gen_tx,
        });
        Ok((source, gen_rx))
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_workload_api_loop(
    endpoint: WorkloadApiEndpoint,
    hint: Option<String>,
    base_backoff: Duration,
    initial_tx: tokio::sync::oneshot::Sender<Arc<ArcSwap<SpiffeSnapshot>>>,
    slot: Arc<parking_lot::Mutex<Option<Arc<ArcSwap<SpiffeSnapshot>>>>>,
    gen_tx: watch::Sender<u64>,
    metrics: Arc<MetricsRegistry>,
    shutdown: CancellationToken,
) {
    let mut initial_tx = Some(initial_tx);
    let mut backoff = base_backoff.max(Duration::from_millis(50));
    let mut gen_num = 0u64;

    loop {
        if shutdown.is_cancelled() {
            return;
        }
        let outcome = stream_svids(&endpoint, hint.as_deref(), &shutdown, |snapshot| {
            backoff = base_backoff.max(Duration::from_millis(50));
            if let Some(tx) = initial_tx.take() {
                let arc = Arc::new(ArcSwap::from_pointee(snapshot));
                *slot.lock() = Some(Arc::clone(&arc));
                let _ = tx.send(arc);
                info!("initial SPIFFE X.509-SVID loaded from Workload API");
                return;
            }
            if let Some(active) = slot.lock().as_ref() {
                info!(spiffe_id = %snapshot.spiffe_id.as_str(), "SPIFFE X.509-SVID rotated");
                active.store(Arc::new(snapshot));
                gen_num += 1;
                metrics
                    .spiffe_rotations_total
                    .fetch_add(1, Ordering::Relaxed);
                let _ = gen_tx.send(gen_num);
            }
        })
        .await;

        if shutdown.is_cancelled() {
            return;
        }
        if let Err(err) = outcome {
            metrics.spiffe_errors_total.fetch_add(1, Ordering::Relaxed);
            warn!(error = %err, backoff_ms = backoff.as_millis() as u64, "SPIFFE Workload API stream error; reconnecting");
        } else {
            metrics.spiffe_errors_total.fetch_add(1, Ordering::Relaxed);
            warn!(
                backoff_ms = backoff.as_millis() as u64,
                "SPIFFE Workload API stream ended; reconnecting"
            );
        }

        tokio::select! {
            () = shutdown.cancelled() => return,
            () = tokio::time::sleep(backoff) => {}
        }
        backoff = backoff.saturating_mul(2).min(MAX_RECONNECT_BACKOFF);
    }
}

async fn stream_svids<F>(
    endpoint: &WorkloadApiEndpoint,
    hint: Option<&str>,
    shutdown: &CancellationToken,
    mut on_snapshot: F,
) -> Result<(), ProxyError>
where
    F: FnMut(SpiffeSnapshot),
{
    match endpoint {
        WorkloadApiEndpoint::Tcp(addr) => {
            let stream = TcpStream::connect(addr)
                .await
                .map_err(|e| ProxyError::Tls(format!("connect to SPIFFE endpoint {addr}: {e}")))?;
            consume_grpc_stream(stream, hint, shutdown, &mut on_snapshot).await
        }
        #[cfg(unix)]
        WorkloadApiEndpoint::Unix(path) => {
            let stream = tokio::net::UnixStream::connect(path).await.map_err(|e| {
                ProxyError::Tls(format!("connect to SPIFFE socket {}: {e}", path.display()))
            })?;
            consume_grpc_stream(stream, hint, shutdown, &mut on_snapshot).await
        }
    }
}

async fn consume_grpc_stream<S, F>(
    stream: S,
    hint: Option<&str>,
    shutdown: &CancellationToken,
    on_snapshot: &mut F,
) -> Result<(), ProxyError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    F: FnMut(SpiffeSnapshot),
{
    let (mut sender, conn) =
        hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(stream))
            .await
            .map_err(|e| ProxyError::Tls(format!("SPIFFE Workload API HTTP/2 handshake: {e}")))?;

    let conn_task = tokio::spawn(async move {
        if let Err(err) = conn.await {
            warn!(error = %err, "SPIFFE Workload API HTTP/2 connection closed");
        }
    });

    let req = Request::builder()
        .method("POST")
        .uri(format!("http://localhost{WORKLOAD_API_PATH}"))
        .header(header::CONTENT_TYPE, "application/grpc")
        .header(header::TE, "trailers")
        .header("workload.spiffe.io", "true")
        .body(Full::new(Bytes::from_static(&[0u8, 0, 0, 0, 0])))
        .map_err(|e| ProxyError::Tls(format!("build Workload API request: {e}")))?;

    let resp = sender
        .send_request(req)
        .await
        .map_err(|e| ProxyError::Tls(format!("send FetchX509SVID request: {e}")))?;

    let mut body = resp.into_body();
    let mut pending = Vec::new();
    loop {
        let next = tokio::select! {
            () = shutdown.cancelled() => {
                conn_task.abort();
                return Ok(());
            }
            frame = body.frame() => frame,
        };
        let Some(frame_res) = next else {
            break;
        };
        let frame = frame_res
            .map_err(|e| ProxyError::Tls(format!("read FetchX509SVID stream frame: {e}")))?;
        let Some(data) = frame.data_ref() else {
            // Trailers or metadata frame; continue until EOF.
            continue;
        };
        if pending.len().saturating_add(data.len()) > MAX_GRPC_FRAME_BYTES {
            return Err(ProxyError::Tls(
                "SPIFFE Workload API response exceeded maximum frame size".to_string(),
            ));
        }
        pending.extend_from_slice(data);

        while let Some(payload) = try_take_grpc_frame(&mut pending)? {
            let decoded = decode_x509_svid_response(&payload)
                .map_err(|e| ProxyError::Tls(format!("decode X509SVIDResponse: {e}")))?;
            let snapshot = build_snapshot_from_response(&decoded, hint)?;
            on_snapshot(snapshot);
        }
    }
    conn_task.abort();
    Ok(())
}

fn try_take_grpc_frame(buf: &mut Vec<u8>) -> Result<Option<Vec<u8>>, ProxyError> {
    if buf.len() < 5 {
        return Ok(None);
    }
    let compressed = buf[0];
    if compressed != 0 {
        return Err(ProxyError::Tls(format!(
            "unsupported gRPC compression flag {compressed} from Workload API"
        )));
    }
    let len = u32::from_be_bytes([buf[1], buf[2], buf[3], buf[4]]) as usize;
    if len > MAX_GRPC_FRAME_BYTES {
        return Err(ProxyError::Tls(
            "gRPC frame from Workload API exceeds maximum allowed size".to_string(),
        ));
    }
    let total = 5usize.saturating_add(len);
    if buf.len() < total {
        return Ok(None);
    }
    let payload = buf[5..total].to_vec();
    buf.drain(..total);
    Ok(Some(payload))
}

fn build_snapshot_from_response(
    resp: &RawX509SvidResponse,
    hint: Option<&str>,
) -> Result<SpiffeSnapshot, ProxyError> {
    let selected = match hint {
        Some(h) => resp
            .svids
            .iter()
            .find(|s| s.hint == h || s.spiffe_id == h)
            .ok_or_else(|| {
                ProxyError::Tls(format!(
                    "no X.509-SVID matching hint '{h}' in Workload API response"
                ))
            })?,
        None => resp
            .svids
            .first()
            .ok_or_else(|| ProxyError::Tls("Workload API returned zero X.509-SVIDs".to_string()))?,
    };

    let cert_chain = split_der_certs(&selected.x509_svid)
        .map_err(|e| ProxyError::Tls(format!("invalid SVID cert chain DER: {e}")))?;
    let spiffe_id = extract_spiffe_id_from_der(cert_chain[0].as_ref())
        .map_err(|e| ProxyError::Tls(format!("invalid SVID leaf certificate: {e}")))?;

    if !selected.spiffe_id.is_empty() && selected.spiffe_id != spiffe_id.as_str() {
        return Err(ProxyError::Tls(format!(
            "Workload API spiffe_id '{}' does not match leaf cert SAN '{}'",
            selected.spiffe_id,
            spiffe_id.as_str()
        )));
    }

    let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(selected.x509_svid_key.clone()));
    let certified_key = Arc::new(build_certified_key_from_der(cert_chain, key_der)?);

    let mut bundles: HashMap<String, Vec<CertificateDer<'static>>> = HashMap::new();
    let mut own_bundle = split_der_certs(&selected.bundle)
        .map_err(|e| ProxyError::Tls(format!("invalid SVID trust bundle DER: {e}")))?;
    own_bundle.sort_by(|a, b| a.as_ref().cmp(b.as_ref()));
    bundles.insert(spiffe_id.trust_domain().to_string(), own_bundle);

    for fed in &resp.federated_bundles {
        if fed.trust_domain.is_empty() || fed.bundle.is_empty() {
            continue;
        }
        // The specification has the SPIFFE ID of the trust domain here; accept the bare name too.
        let trust_domain = fed
            .trust_domain
            .strip_prefix("spiffe://")
            .unwrap_or(&fed.trust_domain);
        if let Err(err) = validate_trust_domain(trust_domain) {
            warn!(error = %err, "ignoring a federated SPIFFE bundle");
            continue;
        }
        // The node's own bundle comes with its SVID.
        if trust_domain == spiffe_id.trust_domain() {
            continue;
        }
        let mut fed_certs = split_der_certs(&fed.bundle)
            .map_err(|e| ProxyError::Tls(format!("invalid federated bundle DER: {e}")))?;
        fed_certs.sort_by(|a, b| a.as_ref().cmp(b.as_ref()));
        bundles.insert(trust_domain.to_string(), fed_certs);
    }

    Ok(SpiffeSnapshot {
        spiffe_id,
        certified_key,
        bundles,
    })
}

/// Decodes a protobuf-encoded `X509SVIDResponse` iteratively without recursion.
pub fn decode_x509_svid_response(buf: &[u8]) -> Result<RawX509SvidResponse, String> {
    let mut out = RawX509SvidResponse::default();
    let mut pos = 0usize;
    let mut fields = 0usize;
    while pos < buf.len() {
        fields += 1;
        if fields > MAX_PROTO_FIELDS {
            return Err("too many protobuf fields in X509SVIDResponse".to_string());
        }
        let (field_num, wire_type) = read_tag(buf, &mut pos)?;
        match (field_num, wire_type) {
            (1, 2) => {
                let data = read_len_delimited(buf, &mut pos)?;
                out.svids.push(decode_x509_svid(data)?);
            }
            (3, 2) => {
                let data = read_len_delimited(buf, &mut pos)?;
                out.federated_bundles.push(decode_federated_bundle(data)?);
            }
            _ => skip_field(buf, &mut pos, wire_type)?,
        }
    }
    Ok(out)
}

fn decode_x509_svid(buf: &[u8]) -> Result<RawX509Svid, String> {
    let mut out = RawX509Svid::default();
    let mut pos = 0usize;
    let mut fields = 0usize;
    while pos < buf.len() {
        fields += 1;
        if fields > MAX_PROTO_FIELDS {
            return Err("too many protobuf fields in X509SVID".to_string());
        }
        let (field_num, wire_type) = read_tag(buf, &mut pos)?;
        match (field_num, wire_type) {
            (1, 2) => out.spiffe_id = read_string(buf, &mut pos)?,
            (2, 2) => out.x509_svid = read_len_delimited(buf, &mut pos)?.to_vec(),
            (3, 2) => out.x509_svid_key = read_len_delimited(buf, &mut pos)?.to_vec(),
            (4, 2) => out.bundle = read_len_delimited(buf, &mut pos)?.to_vec(),
            (5, 2) => out.hint = read_string(buf, &mut pos)?,
            _ => skip_field(buf, &mut pos, wire_type)?,
        }
    }
    Ok(out)
}

fn decode_federated_bundle(buf: &[u8]) -> Result<RawFederatedBundle, String> {
    let mut out = RawFederatedBundle::default();
    let mut pos = 0usize;
    let mut fields = 0usize;
    while pos < buf.len() {
        fields += 1;
        if fields > MAX_PROTO_FIELDS {
            return Err("too many protobuf fields in federated_bundles entry".to_string());
        }
        let (field_num, wire_type) = read_tag(buf, &mut pos)?;
        match (field_num, wire_type) {
            (1, 2) => out.trust_domain = read_string(buf, &mut pos)?,
            (2, 2) => out.bundle = read_len_delimited(buf, &mut pos)?.to_vec(),
            _ => skip_field(buf, &mut pos, wire_type)?,
        }
    }
    Ok(out)
}

fn read_varint(buf: &[u8], pos: &mut usize) -> Result<u64, String> {
    let mut result = 0u64;
    let mut shift = 0u32;
    for _ in 0..10 {
        if *pos >= buf.len() {
            return Err("truncated protobuf varint".to_string());
        }
        let byte = buf[*pos];
        *pos += 1;
        result |= ((byte & 0x7f) as u64) << shift;
        if (byte & 0x80) == 0 {
            return Ok(result);
        }
        shift += 7;
    }
    Err("protobuf varint exceeded 10 bytes".to_string())
}

fn read_tag(buf: &[u8], pos: &mut usize) -> Result<(u32, u8), String> {
    let tag = read_varint(buf, pos)?;
    let field_num = (tag >> 3) as u32;
    let wire_type = (tag & 0x07) as u8;
    if field_num == 0 {
        return Err("invalid protobuf field number 0".to_string());
    }
    Ok((field_num, wire_type))
}

fn read_len_delimited<'a>(buf: &'a [u8], pos: &mut usize) -> Result<&'a [u8], String> {
    let len = read_varint(buf, pos)? as usize;
    let end = pos
        .checked_add(len)
        .ok_or_else(|| "protobuf length overflow".to_string())?;
    if end > buf.len() {
        return Err("truncated protobuf length-delimited field".to_string());
    }
    let slice = &buf[*pos..end];
    *pos = end;
    Ok(slice)
}

fn read_string(buf: &[u8], pos: &mut usize) -> Result<String, String> {
    let bytes = read_len_delimited(buf, pos)?;
    std::str::from_utf8(bytes)
        .map(ToOwned::to_owned)
        .map_err(|e| format!("invalid UTF-8 in protobuf string: {e}"))
}

fn skip_field(buf: &[u8], pos: &mut usize, wire_type: u8) -> Result<(), String> {
    match wire_type {
        0 => {
            let _ = read_varint(buf, pos)?;
            Ok(())
        }
        1 => {
            *pos = pos
                .checked_add(8)
                .filter(|&end| end <= buf.len())
                .ok_or_else(|| "truncated protobuf 64-bit field".to_string())?;
            Ok(())
        }
        2 => {
            let _ = read_len_delimited(buf, pos)?;
            Ok(())
        }
        5 => {
            *pos = pos
                .checked_add(4)
                .filter(|&end| end <= buf.len())
                .ok_or_else(|| "truncated protobuf 32-bit field".to_string())?;
            Ok(())
        }
        _ => Err(format!("unsupported protobuf wire type {wire_type}")),
    }
}

/// Encodes an `X509SVIDResponse` in protobuf wire format (used by tests and mocks).
pub fn encode_x509_svid_response(resp: &RawX509SvidResponse) -> Vec<u8> {
    let mut out = Vec::new();
    for svid in &resp.svids {
        let mut inner = Vec::new();
        write_bytes_field(&mut inner, 1, svid.spiffe_id.as_bytes());
        write_bytes_field(&mut inner, 2, &svid.x509_svid);
        write_bytes_field(&mut inner, 3, &svid.x509_svid_key);
        write_bytes_field(&mut inner, 4, &svid.bundle);
        if !svid.hint.is_empty() {
            write_bytes_field(&mut inner, 5, svid.hint.as_bytes());
        }
        write_bytes_field(&mut out, 1, &inner);
    }
    for fed in &resp.federated_bundles {
        let mut entry = Vec::new();
        write_bytes_field(&mut entry, 1, fed.trust_domain.as_bytes());
        write_bytes_field(&mut entry, 2, &fed.bundle);
        write_bytes_field(&mut out, 3, &entry);
    }
    out
}

fn write_varint(out: &mut Vec<u8>, mut value: u64) {
    loop {
        let byte = (value & 0x7f) as u8;
        value >>= 7;
        if value == 0 {
            out.push(byte);
            return;
        }
        out.push(byte | 0x80);
    }
}

fn write_bytes_field(out: &mut Vec<u8>, field_num: u32, data: &[u8]) {
    write_varint(out, ((field_num as u64) << 3) | 2);
    write_varint(out, data.len() as u64);
    out.extend_from_slice(data);
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn protobuf_round_trip_and_unknown_field_skip() {
        let orig = RawX509SvidResponse {
            svids: vec![RawX509Svid {
                spiffe_id: "spiffe://example.org/ns/default/sa/web".to_string(),
                x509_svid: vec![0x30, 0x01, 0x02],
                x509_svid_key: vec![0x30, 0x03, 0x04],
                bundle: vec![0x30, 0x05, 0x06],
                hint: "primary".to_string(),
            }],
            federated_bundles: vec![RawFederatedBundle {
                trust_domain: "partner.org".to_string(),
                bundle: vec![0x30, 0x07, 0x08],
            }],
        };
        let mut encoded = encode_x509_svid_response(&orig);
        // Append unknown varint field 9 (wire type 0) = 42.
        write_varint(&mut encoded, 9 << 3);
        write_varint(&mut encoded, 42);
        let decoded = decode_x509_svid_response(&encoded).unwrap();
        assert_eq!(decoded, orig);
    }

    #[test]
    fn endpoint_parser_validates_schemes() {
        assert_eq!(
            WorkloadApiEndpoint::parse("tcp://127.0.0.1:8081").unwrap(),
            WorkloadApiEndpoint::Tcp("127.0.0.1:8081".to_string())
        );
        assert!(WorkloadApiEndpoint::parse("http://127.0.0.1:8081").is_err());
        assert!(WorkloadApiEndpoint::parse("tcp://").is_err());
    }
}
