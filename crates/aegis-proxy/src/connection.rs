use aegis_config::ConnectionLimitsConfig;
use aegis_traffic::MetricsRegistry;
use hyper_util::server::graceful::GracefulConnection;
use parking_lot::Mutex;
use std::fmt::Display;
use std::io::{self, IoSlice};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll, ready};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;
use tracing::{debug, warn};

/// Time an idle connection gets to finish its closing handshake.
const IDLE_CLOSE_GRACE: Duration = Duration::from_secs(1);

/// What every client-facing listener needs to serve and drain its connections.
#[derive(Clone)]
pub struct ServerContext {
    pub max_body_bytes: usize,
    pub header_read_timeout: Duration,
    pub body_read_timeout: Duration,
    pub tls_handshake_timeout: Duration,
    pub stream_idle_timeout: Duration,
    /// Connection slots, shared by all client-facing listeners.
    slots: Arc<Semaphore>,
    last_refusal_logged: Arc<Mutex<Option<Instant>>>,
    /// Accept loops and connections, so that shutdown can wait for them.
    pub tasks: TaskTracker,
    /// Stop accepting and finish the requests in progress.
    pub drain: CancellationToken,
    /// Drop whatever is still running.
    pub abort: CancellationToken,
}

impl ServerContext {
    pub fn new(
        max_body_bytes: usize,
        limits: &ConnectionLimitsConfig,
        drain: CancellationToken,
    ) -> Self {
        Self {
            max_body_bytes,
            header_read_timeout: Duration::from_millis(limits.header_read_timeout_ms),
            body_read_timeout: Duration::from_millis(limits.body_read_timeout_ms),
            tls_handshake_timeout: Duration::from_millis(limits.tls_handshake_timeout_ms),
            stream_idle_timeout: Duration::from_millis(limits.stream_idle_timeout_ms),
            slots: Arc::new(Semaphore::new(
                limits.max_connections.min(Semaphore::MAX_PERMITS),
            )),
            last_refusal_logged: Arc::new(Mutex::new(None)),
            tasks: TaskTracker::new(),
            drain,
            abort: CancellationToken::new(),
        }
    }

    /// Slot for a new connection, or `None` when the limit is reached.
    pub(crate) fn try_slot(&self) -> Option<OwnedSemaphorePermit> {
        let slot = Arc::clone(&self.slots).try_acquire_owned().ok();
        if slot.is_none() {
            // At most one line per second, so that a flood does not fill the log.
            let mut last = self.last_refusal_logged.lock();
            if last.is_none_or(|t| t.elapsed() >= Duration::from_secs(1)) {
                *last = Some(Instant::now());
                warn!("refusing connections: max_connections reached");
            }
        }
        slot
    }
}

/// An open client connection, as seen by the requests on it.
///
/// Its slot is taken until the last clone is gone, because an upgraded connection
/// outlives the HTTP server's part in it.
#[derive(Clone)]
pub struct ClientConnection {
    pub server: ServerContext,
    pub(crate) activity: Arc<Activity>,
    _open: Arc<OpenConnection>,
}

struct OpenConnection {
    metrics: Arc<MetricsRegistry>,
    _slot: OwnedSemaphorePermit,
}

impl Drop for OpenConnection {
    fn drop(&mut self) {
        self.metrics
            .active_connections
            .fetch_sub(1, Ordering::Relaxed);
    }
}

impl ClientConnection {
    pub(crate) fn new(
        server: ServerContext,
        slot: OwnedSemaphorePermit,
        metrics: Arc<MetricsRegistry>,
    ) -> Self {
        metrics.active_connections.fetch_add(1, Ordering::Relaxed);
        Self {
            server,
            activity: Activity::new(),
            _open: Arc::new(OpenConnection {
                metrics,
                _slot: slot,
            }),
        }
    }

    pub(crate) fn begin_request(&self) -> ActiveRequest {
        self.activity.begin_request()
    }
}

/// Tracks whether a connection is waiting for its client: no request is being
/// handled and no response data is moving.
pub(crate) struct Activity {
    last: Mutex<Instant>,
    in_flight: AtomicUsize,
}

pub(crate) struct ActiveRequest(Arc<Activity>);

impl Drop for ActiveRequest {
    fn drop(&mut self) {
        self.0.touch();
        self.0.in_flight.fetch_sub(1, Ordering::AcqRel);
    }
}

impl Activity {
    pub(crate) fn new() -> Arc<Self> {
        Arc::new(Self {
            last: Mutex::new(Instant::now()),
            in_flight: AtomicUsize::new(0),
        })
    }

    pub(crate) fn begin_request(self: &Arc<Self>) -> ActiveRequest {
        self.in_flight.fetch_add(1, Ordering::AcqRel);
        ActiveRequest(Arc::clone(self))
    }

    pub(crate) fn touch(&self) {
        *self.last.lock() = Instant::now();
    }

    /// Completes once the connection has waited for its client for `limit`.
    pub(crate) async fn idle_for(&self, limit: Duration) {
        loop {
            let deadline = if self.in_flight.load(Ordering::Acquire) > 0 {
                Instant::now() + limit
            } else {
                *self.last.lock() + limit
            };
            if deadline <= Instant::now() {
                return;
            }
            tokio::time::sleep_until(deadline).await;
        }
    }
}

/// Counts written bytes as activity, so slow downloads are not mistaken for idle
/// connections. Received bytes do not count: a client could trickle them forever. Nor do
/// answers to HTTP/2 pings and settings, which a client can ask for without end.
pub(crate) struct TrackedIo<S> {
    inner: S,
    activity: Arc<Activity>,
    written: Written,
}

/// How to tell what the written bytes are.
enum Written {
    /// The client has sent this much of what every HTTP/2 connection begins with. Nothing
    /// is written before all of it has arrived.
    Unknown(usize),
    /// Every byte is part of a message.
    Messages,
    Http2(FrameScanner),
}

const HTTP2_PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

impl Written {
    fn client_sent(&mut self, bytes: &[u8]) {
        let Self::Unknown(seen) = self else {
            return;
        };
        let rest = &HTTP2_PREFACE[*seen..];
        let n = rest.len().min(bytes.len());
        if rest[..n] != bytes[..n] {
            *self = Self::Messages;
        } else if n == rest.len() {
            *self = Self::Http2(FrameScanner::default());
        } else {
            *seen += n;
        }
    }

    /// Whether the next written bytes belong to a message.
    fn carries_message(&mut self, bytes: &[u8]) -> bool {
        match self {
            Self::Unknown(_) | Self::Messages => true,
            Self::Http2(scanner) => scanner.scan(bytes),
        }
    }
}

/// Follows the frames in a stream of HTTP/2 bytes.
#[derive(Default)]
struct FrameScanner {
    header: [u8; 9],
    header_len: usize,
    payload_left: usize,
}

impl FrameScanner {
    /// Whether any of these bytes belong to a DATA, HEADERS or CONTINUATION frame.
    fn scan(&mut self, mut bytes: &[u8]) -> bool {
        let mut found = false;
        while !bytes.is_empty() {
            if self.payload_left == 0 {
                let n = (self.header.len() - self.header_len).min(bytes.len());
                self.header[self.header_len..][..n].copy_from_slice(&bytes[..n]);
                self.header_len += n;
                bytes = &bytes[n..];
                if self.header_len < self.header.len() {
                    break;
                }
                self.header_len = 0;
                let [a, b, c, ..] = self.header;
                self.payload_left = u32::from_be_bytes([0, a, b, c]) as usize;
                found |= self.in_message();
            } else {
                let n = self.payload_left.min(bytes.len());
                self.payload_left -= n;
                bytes = &bytes[n..];
                found |= self.in_message();
            }
        }
        found
    }

    fn in_message(&self) -> bool {
        matches!(self.header[3], 0x0 | 0x1 | 0x9)
    }
}

impl<S> TrackedIo<S> {
    /// For a connection on which a client is about to speak HTTP.
    pub(crate) fn http(inner: S, activity: Arc<Activity>) -> Self {
        Self {
            inner,
            activity,
            written: Written::Unknown(0),
        }
    }

    /// For a connection that carries another protocol.
    pub(crate) fn tunnel(inner: S, activity: Arc<Activity>) -> Self {
        Self {
            inner,
            activity,
            written: Written::Messages,
        }
    }

    fn wrote(&mut self, bytes: &[u8]) {
        if self.written.carries_message(bytes) {
            self.activity.touch();
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for TrackedIo<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        ready!(Pin::new(&mut self.inner).poll_read(cx, buf))?;
        self.written.client_sent(&buf.filled()[before..]);
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for TrackedIo<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let n = ready!(Pin::new(&mut self.inner).poll_write(cx, buf))?;
        self.wrote(&buf[..n]);
        Poll::Ready(Ok(n))
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let n = ready!(Pin::new(&mut self.inner).poll_write_vectored(cx, bufs))?;
        let mut left = n;
        for buf in bufs {
            let part = left.min(buf.len());
            self.wrote(&buf[..part]);
            left -= part;
        }
        Poll::Ready(Ok(n))
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// Runs a connection until it ends by itself, its client stays silent for the
/// header timeout, or shutdown ends it.
pub(crate) async fn drive_connection<C>(conn: C, activity: &Activity, ctx: &ServerContext)
where
    C: GracefulConnection,
    C::Error: Display,
{
    tokio::pin!(conn);
    let mut idle_limit = ctx.header_read_timeout;
    let mut res = tokio::select! {
        res = &mut conn => Some(res),
        () = ctx.drain.cancelled() => None,
        () = activity.idle_for(idle_limit) => {
            activity.touch();
            idle_limit = IDLE_CLOSE_GRACE;
            None
        }
    };
    if res.is_none() {
        conn.as_mut().graceful_shutdown();
        res = tokio::select! {
            res = &mut conn => Some(res),
            () = ctx.abort.cancelled() => None,
            () = activity.idle_for(idle_limit) => None,
        };
    }
    if let Some(Err(err)) = res {
        debug!(error = %err, "connection closed with error");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn frame(kind: u8, len: usize) -> Vec<u8> {
        let mut bytes = vec![0, 0, len as u8, kind, 0, 0, 0, 0, 1];
        bytes.resize(9 + len, 0);
        bytes
    }

    #[test]
    fn only_message_frames_count_as_http2_progress() {
        let [data, headers, settings, ping] =
            [(0, 20), (1, 5), (4, 0), (6, 8)].map(|(k, n)| frame(k, n));
        // However the bytes are cut into writes.
        for size in 1..60 {
            let mut scanner = FrameScanner::default();
            let mut scan = |bytes: &[u8]| {
                let found: Vec<bool> = bytes.chunks(size).map(|c| scanner.scan(c)).collect();
                found.contains(&true)
            };
            assert!(!scan(&[&settings[..], &ping].concat()));
            assert!(scan(&[&ping[..], &data].concat()));
            assert!(!scan(&ping));
            assert!(scan(&headers));
            assert!(!scan(&settings));
        }
    }

    #[test]
    fn http2_is_recognised_by_its_preface() {
        for size in 1..30 {
            let mut written = Written::Unknown(0);
            for part in [HTTP2_PREFACE, &frame(4, 0)].concat().chunks(size) {
                written.client_sent(part);
            }
            assert!(!written.carries_message(&frame(6, 8)));
        }
        let mut written = Written::Unknown(0);
        written.client_sent(b"P");
        written.client_sent(b"OST / HTTP/1.1\r\n");
        assert!(written.carries_message(&frame(6, 8)));
    }
}
