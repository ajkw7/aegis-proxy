use aegis_config::ConnectionLimitsConfig;
use aegis_traffic::MetricsRegistry;
use arc_swap::ArcSwap;
use hyper_util::server::graceful::GracefulConnection;
use parking_lot::Mutex;
use std::fmt::Display;
use std::io::{self, IoSlice};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::task::{Context, Poll, ready};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;
use tracing::{debug, warn};

/// Time an idle connection gets to finish its closing handshake.
const IDLE_CLOSE_GRACE: Duration = Duration::from_secs(1);

/// Pause after an accept error that would only repeat itself at once.
const ACCEPT_PAUSE: Duration = Duration::from_millis(100);

/// Protection against slow or excessive clients.
pub struct ServerLimits {
    pub max_body_bytes: usize,
    pub max_connections: usize,
    pub header_read_timeout: Duration,
    pub body_read_timeout: Duration,
    pub tls_handshake_timeout: Duration,
    pub stream_idle_timeout: Duration,
    pub drain_timeout: Duration,
}

impl ServerLimits {
    fn new(max_body_bytes: usize, drain_timeout_ms: u64, limits: &ConnectionLimitsConfig) -> Self {
        Self {
            max_body_bytes,
            max_connections: limits.max_connections,
            header_read_timeout: Duration::from_millis(limits.header_read_timeout_ms),
            body_read_timeout: Duration::from_millis(limits.body_read_timeout_ms),
            tls_handshake_timeout: Duration::from_millis(limits.tls_handshake_timeout_ms),
            stream_idle_timeout: Duration::from_millis(limits.stream_idle_timeout_ms),
            drain_timeout: Duration::from_millis(drain_timeout_ms),
        }
    }
}

/// What every client-facing listener needs to serve and drain its connections.
#[derive(Clone)]
pub struct ServerContext {
    /// Shared by all clones, so that a reload reaches the listeners and open connections.
    limits: Arc<ArcSwap<ServerLimits>>,
    /// Open connections of all client-facing listeners.
    open: Arc<AtomicUsize>,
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
        drain_timeout_ms: u64,
        limits: &ConnectionLimitsConfig,
        drain: CancellationToken,
    ) -> Self {
        Self {
            limits: Arc::new(ArcSwap::from_pointee(ServerLimits::new(
                max_body_bytes,
                drain_timeout_ms,
                limits,
            ))),
            open: Arc::new(AtomicUsize::new(0)),
            last_refusal_logged: Arc::new(Mutex::new(None)),
            tasks: TaskTracker::new(),
            drain,
            abort: CancellationToken::new(),
        }
    }

    /// The same for a single connection, which can then also be ended alone.
    pub(crate) fn for_connection(&self) -> Self {
        Self {
            drain: self.drain.child_token(),
            abort: self.abort.child_token(),
            ..self.clone()
        }
    }

    /// The limits in force now.
    pub fn limits(&self) -> Arc<ServerLimits> {
        self.limits.load_full()
    }

    /// Open connections are kept, even if there are more than the new limit allows.
    pub(crate) fn set_limits(
        &self,
        max_body_bytes: usize,
        drain_timeout_ms: u64,
        limits: &ConnectionLimitsConfig,
    ) {
        let limits = ServerLimits::new(max_body_bytes, drain_timeout_ms, limits);
        self.limits.store(Arc::new(limits));
    }

    /// Without a pause, running out of file descriptors or memory would make an accept loop
    /// spin: the waiting connection stays in the queue and fails again at once.
    pub(crate) async fn after_accept_error(&self, err: &io::Error) {
        if is_resource_exhaustion(err) {
            tokio::select! {
                () = self.drain.cancelled() => {}
                () = tokio::time::sleep(ACCEPT_PAUSE) => {}
            }
        }
    }

    /// Slot for a new connection, or `None` when the limit is reached.
    pub(crate) fn try_slot(&self) -> Option<ConnectionSlot> {
        let max = self.limits.load().max_connections;
        let mut open = self.open.load(Ordering::Acquire);
        let slot = loop {
            if open >= max {
                break None;
            }
            match self.open.compare_exchange_weak(
                open,
                open + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => break Some(ConnectionSlot(Arc::clone(&self.open))),
                Err(now) => open = now,
            }
        };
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

/// Whether the system has run out of file descriptors, buffers or memory.
fn is_resource_exhaustion(err: &io::Error) -> bool {
    // `ErrorKind` has no names for most of these.
    let codes: &[i32] = if cfg!(windows) {
        &[10024, 10055] // WSAEMFILE, WSAENOBUFS
    } else if cfg!(any(target_os = "linux", target_os = "android")) {
        &[23, 24, 12, 105] // ENFILE, EMFILE, ENOMEM, ENOBUFS
    } else {
        &[23, 24, 12, 55] // The same on macOS and the BSDs
    };
    err.raw_os_error().is_some_and(|code| codes.contains(&code))
}

/// Counts as an open connection until it is dropped.
pub(crate) struct ConnectionSlot(Arc<AtomicUsize>);

impl Drop for ConnectionSlot {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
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
    open: Arc<OpenConnection>,
}

struct OpenConnection {
    metrics: Arc<MetricsRegistry>,
    _slot: ConnectionSlot,
    /// The client's certificate is no longer acceptable.
    refused: AtomicBool,
    closed: CancellationToken,
}

impl Drop for OpenConnection {
    fn drop(&mut self) {
        self.closed.cancel();
        self.metrics
            .active_connections
            .fetch_sub(1, Ordering::Relaxed);
    }
}

impl ClientConnection {
    pub(crate) fn new(
        server: ServerContext,
        slot: ConnectionSlot,
        metrics: Arc<MetricsRegistry>,
    ) -> Self {
        metrics.active_connections.fetch_add(1, Ordering::Relaxed);
        Self {
            server,
            activity: Activity::new(),
            open: Arc::new(OpenConnection {
                metrics,
                _slot: slot,
                refused: AtomicBool::new(false),
                closed: CancellationToken::new(),
            }),
        }
    }

    /// Ends the connection once `refused` completes. Requests in progress, WebSockets
    /// included, get as much time to finish as they do on shutdown. New ones get none.
    ///
    /// The server context must be the connection's own, see `ServerContext::for_connection`.
    pub(crate) fn end_once(&self, refused: impl Future<Output = ()> + Send + 'static) {
        let server = self.server.clone();
        let closed = self.open.closed.clone();
        let open = Arc::downgrade(&self.open);
        self.server.tasks.spawn(async move {
            tokio::select! {
                () = closed.cancelled() => return,
                () = refused => {}
            }
            if let Some(open) = open.upgrade() {
                open.refused.store(true, Ordering::Release);
            }
            debug!("closing a connection: its client certificate is no longer accepted");
            server.drain.cancel();
            tokio::select! {
                () = closed.cancelled() => {}
                () = tokio::time::sleep(server.limits().drain_timeout) => server.abort.cancel(),
            }
        });
    }

    /// Whether requests that arrive now must be refused. The client may still send some,
    /// until it has learned that the connection is closing.
    pub(crate) fn is_refused(&self) -> bool {
        self.open.refused.load(Ordering::Acquire)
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
    let mut idle_limit = ctx.limits().header_read_timeout;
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

    #[tokio::test(start_paused = true)]
    async fn accept_loops_pause_only_when_the_system_is_out_of_resources() {
        let ctx = ServerContext::new(1, 0, &Default::default(), CancellationToken::new());
        let too_many_files = io::Error::from_raw_os_error(if cfg!(windows) { 10024 } else { 24 });
        let paused = async |err: &io::Error| {
            let start = Instant::now();
            ctx.after_accept_error(err).await;
            start.elapsed()
        };
        let aborted = io::ErrorKind::ConnectionAborted.into();
        assert_eq!(paused(&aborted).await, Duration::ZERO);
        assert_eq!(paused(&too_many_files).await, ACCEPT_PAUSE);
        ctx.drain.cancel();
        assert_eq!(paused(&too_many_files).await, Duration::ZERO);
    }

    #[test]
    fn the_connection_limit_can_change_while_connections_are_open() {
        let limits = |max_connections| ConnectionLimitsConfig {
            max_connections,
            ..Default::default()
        };
        let ctx = ServerContext::new(1, 0, &limits(2), CancellationToken::new());
        let first = ctx.try_slot();
        let second = ctx.try_slot();
        assert!(first.is_some() && second.is_some() && ctx.try_slot().is_none());
        ctx.set_limits(1, 0, &limits(1));
        drop(first);
        assert!(ctx.try_slot().is_none(), "one is still open");
        drop(second);
        let slot = ctx.try_slot();
        assert!(slot.is_some() && ctx.try_slot().is_none());
        ctx.set_limits(1, 0, &limits(2));
        assert!(ctx.try_slot().is_some());
    }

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
