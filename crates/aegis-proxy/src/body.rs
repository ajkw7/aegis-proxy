//! Bodies on their way through the proxy.
//!
//! Bodies are passed on frame by frame, so an unread frame holds back the sender instead
//! of filling memory. The limits that used to apply to a complete buffered body are
//! enforced here while it moves.

use crate::connection::{ActiveRequest, ClientConnection};
use aegis_traffic::{ConcurrencyPermit, SelectedEndpoint};
use bytes::{Bytes, BytesMut};
use http::HeaderMap;
use http_body_util::combinators::UnsyncBoxBody;
use http_body_util::{BodyExt, Full};
use hyper::body::{Body, Frame, Incoming, SizeHint};
use parking_lot::Mutex;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, ready};
use std::time::Duration;
use thiserror::Error;
use tokio::sync::oneshot;
use tokio::time::{Instant, Sleep};

pub type ProxyBody = UnsyncBoxBody<Bytes, BodyError>;

/// Fields that must not arrive after a body: they frame or route the message, or are
/// vouched for by this proxy, which only checks them in the header.
const FORBIDDEN_TRAILERS: [&str; 23] = [
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "proxy-connection",
    "transfer-encoding",
    "upgrade",
    "te",
    "trailer",
    "host",
    "content-length",
    "content-encoding",
    "content-type",
    "authorization",
    "x-forwarded-for",
    "x-forwarded-proto",
    "x-forwarded-host",
    "forwarded",
    "x-real-ip",
    "x-client-cert-subject",
    "x-client-cert-cn",
    "x-client-cert-fingerprint",
    "x-client-cert-spiffe-id",
];

pub fn full(data: Bytes) -> ProxyBody {
    Full::new(data)
        .map_err(|never| match never {})
        .boxed_unsync()
}

/// A body held in memory, which can be sent more than once.
#[derive(Debug, Clone, Default)]
pub struct Buffered {
    pub data: Bytes,
    pub trailers: Option<HeaderMap>,
}

impl Buffered {
    pub async fn read<B>(body: B) -> Result<Self, B::Error>
    where
        B: Body<Data = Bytes>,
    {
        let collected = body.collect().await?;
        let trailers = collected.trailers().cloned();
        Ok(Self {
            data: collected.to_bytes(),
            trailers,
        })
    }

    pub fn to_body(&self) -> ProxyBody {
        match self.trailers.clone() {
            Some(trailers) => Full::new(self.data.clone())
                .with_trailers(std::future::ready(Some(Ok(trailers))))
                .map_err(|never| match never {})
                .boxed_unsync(),
            None => full(self.data.clone()),
        }
    }
}

/// A body whose first frame has been read already.
struct PeekedBody {
    first: Option<Frame<Bytes>>,
    rest: ProxyBody,
}

impl Body for PeekedBody {
    type Data = Bytes;
    type Error = BodyError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BodyError>>> {
        match self.first.take() {
            Some(frame) => Poll::Ready(Some(Ok(frame))),
            None => Pin::new(&mut self.rest).poll_frame(cx),
        }
    }

    fn is_end_stream(&self) -> bool {
        self.first.is_none() && self.rest.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        let first = self.first.as_ref().and_then(Frame::data_ref);
        let first = first.map_or(0, |data| data.len() as u64);
        let rest = self.rest.size_hint();
        let mut hint = SizeHint::new();
        hint.set_lower(rest.lower() + first);
        if let Some(upper) = rest.upper() {
            hint.set_upper(upper + first);
        }
        hint
    }
}

/// Waits for the start of a body, to find out whether there is one. `None` if not.
pub async fn peek(mut body: ProxyBody) -> Result<Option<ProxyBody>, BodyError> {
    while let Some(frame) = body.frame().await {
        let frame = frame?;
        if frame.data_ref().is_some_and(Bytes::is_empty) {
            continue;
        }
        let peeked = PeekedBody {
            first: Some(frame),
            rest: body,
        };
        return Ok(Some(peeked.boxed_unsync()));
    }
    Ok(None)
}

/// Why a request body could not be passed on. Always the client's doing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum RequestBodyError {
    #[error("request body too large")]
    TooLarge,
    #[error("request body timed out")]
    TimedOut,
    #[error("request body could not be read")]
    Read,
}

/// Why a response body could not be passed on.
#[derive(Debug, Error)]
pub enum ResponseBodyError {
    #[error("upstream response exceeds max_response_bytes")]
    TooLarge,
    #[error("upstream request timed out")]
    TimedOut,
    #[error("upstream body error: {0}")]
    Read(String),
}

/// Any reason why a body ended early.
#[derive(Debug, Error)]
pub enum BodyError {
    #[error(transparent)]
    Request(#[from] RequestBodyError),
    #[error(transparent)]
    Response(#[from] ResponseBodyError),
    #[error(transparent)]
    Http(#[from] hyper::Error),
    #[error("{0}")]
    Http3(String),
}

/// What the two directions of one upstream attempt know about each other.
///
/// Time spent waiting for the client is kept apart, so that neither side is held
/// responsible for the slowness of the other.
pub struct Exchange {
    started: Instant,
    state: Mutex<ExchangeState>,
}

struct ExchangeState {
    client_wait: Duration,
    client_wait_since: Option<Instant>,
    failure: Option<RequestBodyError>,
    last_frame: Instant,
    idle_limit: Option<Duration>,
}

impl Exchange {
    pub fn new() -> Arc<Self> {
        let now = Instant::now();
        Arc::new(Self {
            started: now,
            state: Mutex::new(ExchangeState {
                client_wait: Duration::ZERO,
                client_wait_since: None,
                failure: None,
                last_frame: now,
                idle_limit: None,
            }),
        })
    }

    /// Total time spent waiting for the client to send its request body.
    pub fn client_wait(&self) -> Duration {
        let st = self.state.lock();
        st.client_wait + st.client_wait_since.map_or(Duration::ZERO, |t| t.elapsed())
    }

    /// Time since the start that the upstream has to answer for.
    pub fn upstream_time(&self) -> Duration {
        self.started.elapsed().saturating_sub(self.client_wait())
    }

    fn set_client_waiting(&self, waiting: bool) {
        let mut st = self.state.lock();
        if waiting {
            st.client_wait_since.get_or_insert_with(Instant::now);
        } else if let Some(since) = st.client_wait_since.take() {
            st.client_wait += since.elapsed();
        }
    }

    /// Why the request body failed, if it did.
    pub fn failure(&self) -> Option<RequestBodyError> {
        self.state.lock().failure
    }

    /// From now on only silence in both directions ends the exchange, not its duration.
    pub fn make_long_lived(&self, idle_limit: Duration) {
        let mut st = self.state.lock();
        st.idle_limit = Some(idle_limit);
        st.last_frame = Instant::now();
    }

    fn touch(&self) {
        self.state.lock().last_frame = Instant::now();
    }

    /// How much longer a long-lived exchange may stay silent.
    fn idle_left(&self) -> Option<Duration> {
        let st = self.state.lock();
        st.idle_limit
            .map(|limit| limit.saturating_sub(st.last_frame.elapsed()))
    }
}

/// Completes once `left` returns zero, which may go down more slowly than time passes.
fn poll_time_left(
    timer: &mut Option<Pin<Box<Sleep>>>,
    cx: &mut Context<'_>,
    left: impl Fn() -> Duration,
) -> Poll<()> {
    loop {
        let left = left();
        if left.is_zero() {
            return Poll::Ready(());
        }
        let deadline = Instant::now() + recheck_after(left);
        let timer = timer.get_or_insert_with(|| Box::pin(tokio::time::sleep_until(deadline)));
        timer.as_mut().reset(deadline);
        ready!(timer.as_mut().poll(cx));
    }
}

/// When to look again at a remaining time that can stand still.
pub(crate) fn recheck_after(left: Duration) -> Duration {
    left.clamp(Duration::from_millis(5), Duration::from_secs(3600))
}

/// Collects what passes through a request body, for the shadow request.
struct BodyCopy {
    data: BytesMut,
    /// Length of the whole body, if known. A sender that stops reading there never sees
    /// the end of the stream.
    announced: Option<u64>,
    limit: usize,
    done: oneshot::Sender<Buffered>,
}

/// A request body on its way upstream.
pub struct RequestBody {
    inner: ProxyBody,
    exchange: Arc<Exchange>,
    max_bytes: usize,
    received: usize,
    read_timeout: Duration,
    timer: Option<Pin<Box<Sleep>>>,
    copy: Option<BodyCopy>,
}

impl RequestBody {
    /// `read_timeout` limits the total time spent waiting for the client.
    pub fn new(
        inner: ProxyBody,
        exchange: Arc<Exchange>,
        max_bytes: usize,
        read_timeout: Duration,
    ) -> Self {
        Self {
            inner,
            exchange,
            max_bytes,
            received: 0,
            read_timeout,
            timer: None,
            copy: None,
        }
    }

    /// Delivers a copy once the whole body has passed. Bodies over `limit` are not copied,
    /// and the sender is dropped for those and for unfinished ones.
    pub fn copy_to(&mut self, limit: usize, done: oneshot::Sender<Buffered>) {
        self.copy = Some(BodyCopy {
            data: BytesMut::new(),
            announced: self.inner.size_hint().exact(),
            limit,
            done,
        });
    }

    /// Reads and drops the body, within the same limits.
    pub async fn discard(mut self) -> Result<(), RequestBodyError> {
        while let Some(frame) = self.frame().await {
            frame?;
        }
        Ok(())
    }

    fn fail(
        &mut self,
        error: RequestBodyError,
    ) -> Poll<Option<Result<Frame<Bytes>, RequestBodyError>>> {
        self.exchange.set_client_waiting(false);
        self.exchange.state.lock().failure = Some(error);
        self.copy = None;
        Poll::Ready(Some(Err(error)))
    }

    fn finish_copy(&mut self, trailers: Option<HeaderMap>) {
        if let Some(copy) = self.copy.take() {
            let _ = copy.done.send(Buffered {
                data: copy.data.freeze(),
                trailers,
            });
        }
    }
}

impl Body for RequestBody {
    type Data = Bytes;
    type Error = RequestBodyError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, RequestBodyError>>> {
        let this = &mut *self;
        let Poll::Ready(frame) = Pin::new(&mut this.inner).poll_frame(cx) else {
            this.exchange.set_client_waiting(true);
            let (exchange, limit) = (&this.exchange, this.read_timeout);
            ready!(poll_time_left(&mut this.timer, cx, || {
                exchange
                    .idle_left()
                    .unwrap_or_else(|| limit.saturating_sub(exchange.client_wait()))
            }));
            return this.fail(RequestBodyError::TimedOut);
        };
        this.exchange.set_client_waiting(false);
        this.exchange.touch();
        let mut frame = match frame {
            Some(Ok(frame)) => frame,
            Some(Err(_)) => return this.fail(RequestBodyError::Read),
            None => {
                this.finish_copy(None);
                return Poll::Ready(None);
            }
        };
        if let Some(data) = frame.data_ref() {
            this.received = this.received.saturating_add(data.len());
            if this.received > this.max_bytes {
                return this.fail(RequestBodyError::TooLarge);
            }
            match &mut this.copy {
                Some(copy) if this.received <= copy.limit => copy.data.extend_from_slice(data),
                _ => this.copy = None,
            }
            let announced = this.copy.as_ref().and_then(|copy| copy.announced);
            // Then this may be the last call.
            if this.inner.is_end_stream() || announced == Some(this.received as u64) {
                this.finish_copy(None);
            }
        } else if let Some(trailers) = frame.trailers_mut() {
            strip_trailers(trailers);
            let trailers = trailers.clone();
            this.finish_copy(Some(trailers));
        }
        Poll::Ready(Some(Ok(frame)))
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

impl Drop for RequestBody {
    fn drop(&mut self) {
        self.exchange.set_client_waiting(false);
    }
}

fn strip_trailers(trailers: &mut HeaderMap) {
    for name in FORBIDDEN_TRAILERS {
        trailers.remove(name);
    }
}

/// What a request occupies upstream, held until its response is complete.
pub struct UpstreamLease {
    pub selected: SelectedEndpoint,
    /// Reported for the endpoint unless the body fails.
    pub success: bool,
    pub permits: [Option<ConcurrencyPermit>; 2],
}

/// A response body on its way to the client.
pub struct ResponseBody {
    inner: Incoming,
    exchange: Arc<Exchange>,
    /// Upstream time left, not counting the current wait.
    time_left: Duration,
    /// Upstream time at which the current wait began.
    waiting_since: Option<Duration>,
    max_bytes: usize,
    received: usize,
    timer: Option<Pin<Box<Sleep>>>,
    lease: Option<UpstreamLease>,
    client: Option<ClientConnection>,
    /// Keeps the client's connection from counting as idle while the upstream is silent.
    active: Option<ActiveRequest>,
}

impl ResponseBody {
    /// `timeout` limits the upstream time of the exchange, including the time before the
    /// response; it and `max_bytes` do not apply to long-lived exchanges.
    pub fn new(
        inner: Incoming,
        exchange: Arc<Exchange>,
        timeout: Duration,
        max_bytes: usize,
    ) -> Self {
        Self {
            inner,
            time_left: timeout.saturating_sub(exchange.upstream_time()),
            exchange,
            waiting_since: None,
            max_bytes,
            received: 0,
            timer: None,
            lease: None,
            client: None,
            active: None,
        }
    }

    pub fn stream_to(mut self, client: ClientConnection, lease: UpstreamLease) -> Self {
        self.client = Some(client);
        self.lease = Some(lease);
        if self.inner.is_end_stream() {
            self.release(true);
        }
        self
    }

    /// Ends the use of the upstream. An endpoint is not blamed for a client's failure.
    fn release(&mut self, complete: bool) {
        self.active = None;
        if let Some(mut lease) = self.lease.take()
            && (complete || self.exchange.failure().is_none())
        {
            lease.selected.record_outcome(complete && lease.success);
        }
    }

    fn fail(
        &mut self,
        error: ResponseBodyError,
    ) -> Poll<Option<Result<Frame<Bytes>, ResponseBodyError>>> {
        // An endpoint that sends too much still works.
        self.release(matches!(error, ResponseBodyError::TooLarge));
        Poll::Ready(Some(Err(error)))
    }
}

impl Body for ResponseBody {
    type Data = Bytes;
    type Error = ResponseBodyError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, ResponseBodyError>>> {
        let this = &mut *self;
        let Poll::Ready(frame) = Pin::new(&mut this.inner).poll_frame(cx) else {
            if this.active.is_none() {
                this.active = this.client.as_ref().map(ClientConnection::begin_request);
            }
            let exchange = &this.exchange;
            let since = *this
                .waiting_since
                .get_or_insert_with(|| exchange.upstream_time());
            let time_left = this.time_left;
            ready!(poll_time_left(&mut this.timer, cx, || {
                exchange.idle_left().unwrap_or_else(|| {
                    time_left.saturating_sub(exchange.upstream_time().saturating_sub(since))
                })
            }));
            return this.fail(ResponseBodyError::TimedOut);
        };
        this.active = None;
        if let Some(since) = this.waiting_since.take() {
            let waited = this.exchange.upstream_time().saturating_sub(since);
            this.time_left = this.time_left.saturating_sub(waited);
        }
        this.exchange.touch();
        let mut frame = match frame {
            Some(Ok(frame)) => frame,
            Some(Err(err)) => return this.fail(ResponseBodyError::Read(err.to_string())),
            None => {
                this.release(true);
                return Poll::Ready(None);
            }
        };
        if let Some(data) = frame.data_ref() {
            this.received = this.received.saturating_add(data.len());
            if this.received > this.max_bytes && this.exchange.idle_left().is_none() {
                return this.fail(ResponseBodyError::TooLarge);
            }
        } else if let Some(trailers) = frame.trailers_mut() {
            strip_trailers(trailers);
        }
        if this.inner.is_end_stream() {
            this.release(true);
        }
        Poll::Ready(Some(Ok(frame)))
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

impl Drop for ResponseBody {
    fn drop(&mut self) {
        // The client left early; as far as it got, the endpoint did well.
        self.release(true);
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use futures_util::stream;
    use http::HeaderValue;
    use http_body_util::StreamBody;

    const WAIT: Duration = Duration::from_secs(10);

    fn data(text: &'static str) -> Frame<Bytes> {
        Frame::data(Bytes::from_static(text.as_bytes()))
    }

    /// A client that sends one byte per `pause`, `count` times.
    fn trickle(count: usize, pause: Duration) -> ProxyBody {
        let frames = stream::unfold(0, move |n| async move {
            if n == count {
                return None;
            }
            tokio::time::sleep(pause).await;
            Some((Ok(data("x")), n + 1))
        });
        StreamBody::new(Box::pin(frames)).boxed_unsync()
    }

    #[tokio::test(start_paused = true)]
    async fn trickled_request_bodies_time_out() {
        let read = |count, exchange| {
            let body = trickle(count, Duration::from_secs(3));
            Buffered::read(RequestBody::new(body, exchange, 1_000, WAIT))
        };
        assert_eq!(read(3, Exchange::new()).await.unwrap().data, "xxx");
        let exchange = Exchange::new();
        let start = Instant::now();
        let err = read(100, Arc::clone(&exchange)).await.unwrap_err();
        assert_eq!(err, RequestBodyError::TimedOut);
        assert_eq!(exchange.failure(), Some(RequestBodyError::TimedOut));
        assert!(
            start.elapsed() < WAIT + Duration::from_secs(1),
            "{:?}",
            start.elapsed()
        );

        // A long-lived exchange only ends when it falls silent.
        let exchange = Exchange::new();
        exchange.make_long_lived(Duration::from_secs(4));
        assert_eq!(read(100, exchange).await.unwrap().data.len(), 100);
        let exchange = Exchange::new();
        exchange.make_long_lived(Duration::from_secs(2));
        assert_eq!(
            read(100, exchange).await.unwrap_err(),
            RequestBodyError::TimedOut
        );
    }

    #[tokio::test(start_paused = true)]
    async fn waiting_for_the_client_is_not_upstream_time() {
        let exchange = Exchange::new();
        let body = trickle(3, Duration::from_secs(2));
        let mut body = RequestBody::new(body, Arc::clone(&exchange), 1_000, WAIT);
        while body.frame().await.is_some() {
            // The upstream takes its time to accept each byte.
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
        assert_eq!(exchange.client_wait().as_secs(), 6);
        assert_eq!(exchange.upstream_time().as_secs(), 3);
    }

    #[tokio::test]
    async fn copies_are_only_delivered_complete_and_within_the_limit() {
        let run = async |limit, take: usize| {
            let frames = [data("abc"), data("def")].map(Ok);
            let inner = StreamBody::new(stream::iter(frames)).boxed_unsync();
            let mut body = RequestBody::new(inner, Exchange::new(), 1_000, WAIT);
            let (tx, rx) = oneshot::channel();
            body.copy_to(limit, tx);
            for _ in 0..take {
                let _ = body.frame().await;
            }
            drop(body);
            rx.await.ok().map(|copy| copy.data)
        };
        assert_eq!(run(6, 3).await.unwrap(), "abcdef");
        assert!(run(5, 3).await.is_none());
        assert!(run(6, 1).await.is_none());
    }

    #[tokio::test]
    async fn copies_are_complete_once_the_announced_length_has_passed() {
        let inner = SizedBody(full("abc".into())).boxed_unsync();
        let mut body = RequestBody::new(inner, Exchange::new(), 1_000, WAIT);
        let (tx, mut rx) = oneshot::channel();
        body.copy_to(10, tx);
        assert!(body.frame().await.is_some());
        assert_eq!(rx.try_recv().unwrap().data, "abc");
    }

    /// Like an HTTP/3 body: the end of the stream is only known after another read.
    struct SizedBody(ProxyBody);

    impl Body for SizedBody {
        type Data = Bytes;
        type Error = BodyError;

        fn poll_frame(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
        ) -> Poll<Option<Result<Frame<Bytes>, BodyError>>> {
            Pin::new(&mut self.0).poll_frame(cx)
        }

        fn size_hint(&self) -> SizeHint {
            self.0.size_hint()
        }
    }

    #[tokio::test]
    async fn trailers_cannot_carry_forwarding_or_identity_fields() {
        let mut trailers = HeaderMap::new();
        for name in [
            "grpc-status",
            "x-client-cert-cn",
            "x-forwarded-for",
            "content-length",
        ] {
            trailers.insert(name, HeaderValue::from_static("0"));
        }
        let frames = [data("abc"), Frame::trailers(trailers)].map(Ok);
        let inner = StreamBody::new(stream::iter(frames)).boxed_unsync();
        let body = RequestBody::new(inner, Exchange::new(), 1_000, WAIT);
        let buffered = Buffered::read(body).await.unwrap();
        let resent = Buffered::read(buffered.to_body()).await.unwrap();
        assert_eq!(resent.data, "abc");
        let names: Vec<_> = resent.trailers.as_ref().unwrap().keys().collect();
        assert_eq!(names, ["grpc-status"]);
    }
}
