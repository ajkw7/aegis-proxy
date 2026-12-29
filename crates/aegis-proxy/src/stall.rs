//! Finds HTTP/2 streams whose client does not accept the response.
//!
//! `drive_connection` only notices when a whole connection stands still. Here each stream
//! has its own time limit, so that other streams cannot keep a stalled one alive, along
//! with the upstream connection behind it.

use crate::body::{BodyError, ProxyBody};
use crate::connection::ServerContext;
use bytes::Bytes;
use http::Response;
use http_body_util::BodyExt;
use hyper::body::{Body, Frame, SizeHint};
use hyper::rt::Executor;
use parking_lot::Mutex;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, ready};
use std::time::Duration;
use tokio::time::Instant;
use tracing::debug;

/// The most that is handed to the HTTP/2 or HTTP/3 layer at once. It takes more only when it
/// has sent the last piece, so a slow client must accept this much within the limit.
pub(crate) const MAX_PIECE: usize = 16 * 1024;

tokio::task_local! {
    static STREAM: Arc<ClientWait>;
}

/// Since when a response has been waiting for its client.
#[derive(Default)]
struct ClientWait(Mutex<Option<Instant>>);

impl ClientWait {
    fn set(&self, waiting: bool) {
        *self.0.lock() = waiting.then(Instant::now);
    }

    /// Completes once the response has been waiting for `limit`.
    async fn exceeds(&self, limit: Duration) {
        loop {
            let since = *self.0.lock();
            let deadline = since.unwrap_or_else(Instant::now) + limit;
            if deadline <= Instant::now() {
                return;
            }
            tokio::time::sleep_until(deadline).await;
        }
    }
}

/// Runs the streams of HTTP/2 connections, and drops those that stall. The client then
/// gets a reset for that stream, and the others go on.
#[derive(Clone)]
pub(crate) struct StreamExecutor(pub ServerContext);

impl<F> Executor<F> for StreamExecutor
where
    F: Future + Send + 'static,
    F::Output: Send + 'static,
{
    fn execute(&self, stream: F) {
        let limit = self.0.limits().header_read_timeout;
        let wait = Arc::new(ClientWait::default());
        tokio::spawn(STREAM.scope(Arc::clone(&wait), async move {
            tokio::select! {
                biased;
                _ = stream => {}
                () = wait.exceeds(limit) => debug!("HTTP/2 stream stalled by its client"),
            }
        }));
    }
}

/// Lets the stream that this runs in notice when its client stops accepting `resp`.
/// Changes nothing on HTTP/1, where the stream is the connection.
pub(crate) fn watch(resp: Response<ProxyBody>) -> Response<ProxyBody> {
    let Ok(wait) = STREAM.try_with(Arc::clone) else {
        return resp;
    };
    wait.set(true);
    resp.map(|inner| {
        let left = Bytes::new();
        WatchedBody { inner, left, wait }.boxed_unsync()
    })
}

struct WatchedBody {
    inner: ProxyBody,
    /// What is left of the last frame.
    left: Bytes,
    wait: Arc<ClientWait>,
}

impl Body for WatchedBody {
    type Data = Bytes;
    type Error = BodyError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BodyError>>> {
        // The client has accepted what came before.
        self.wait.set(false);
        if self.left.is_empty() {
            match ready!(Pin::new(&mut self.inner).poll_frame(cx)) {
                Some(Ok(frame)) => match frame.into_data() {
                    Ok(data) => self.left = data,
                    Err(other) => return Poll::Ready(Some(Ok(other))),
                },
                end => return Poll::Ready(end),
            }
        }
        self.wait.set(true);
        let n = self.left.len().min(MAX_PIECE);
        Poll::Ready(Some(Ok(Frame::data(self.left.split_to(n)))))
    }

    fn is_end_stream(&self) -> bool {
        self.left.is_empty() && self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        let left = self.left.len() as u64;
        let rest = self.inner.size_hint();
        let mut hint = SizeHint::new();
        hint.set_lower(rest.lower() + left);
        if let Some(upper) = rest.upper() {
            hint.set_upper(upper + left);
        }
        hint
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::body::full;

    #[tokio::test]
    async fn watched_bodies_arrive_whole_and_in_pieces() {
        let data: Bytes = (0..40_000u32).map(|n| n as u8).collect();
        let wait = Arc::new(ClientWait::default());
        let resp = STREAM.sync_scope(Arc::clone(&wait), || {
            watch(Response::new(full(data.clone())))
        });
        let mut body = resp.into_body();
        let mut got = Vec::new();
        while !body.is_end_stream() {
            let left = (data.len() - got.len()) as u64;
            assert_eq!(body.size_hint().exact(), Some(left));
            let piece = body.frame().await.unwrap().unwrap().into_data().unwrap();
            assert!(!piece.is_empty() && piece.len() <= MAX_PIECE);
            assert!(wait.0.lock().is_some());
            got.extend_from_slice(&piece);
        }
        assert_eq!(got, data);
        assert!(body.frame().await.is_none() && wait.0.lock().is_none());
    }

    #[tokio::test(start_paused = true)]
    async fn only_time_spent_on_the_client_counts() {
        const LIMIT: Duration = Duration::from_secs(10);
        let wait = ClientWait::default();
        let exceeds = async |time| {
            tokio::time::timeout(time, wait.exceeds(LIMIT))
                .await
                .is_ok()
        };
        assert!(!exceeds(LIMIT * 5).await);
        wait.set(true);
        assert!(!exceeds(LIMIT / 2).await);
        assert!(exceeds(LIMIT).await);
        wait.set(true);
        assert!(!exceeds(LIMIT / 2).await);
    }
}
