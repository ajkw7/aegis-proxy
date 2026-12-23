//! HTTP/3 over `quinn`, for the server side.
//!
//! Differs from `h3_quinn` in that a stream tells when its client has cancelled it, also
//! while nothing is being sent, and that it can be stopped while a read is pending.

use bytes::{Buf, Bytes};
use h3::error::Code;
use h3::quic::{self, ConnectionErrorIncoming, StreamErrorIncoming, StreamId, WriteBuf};
use parking_lot::Mutex;
use quinn::{ConnectionError, ReadError, VarInt, WriteError};
use std::pin::{Pin, pin};
use std::sync::Arc;
use std::task::{Context, Poll, ready};

type Opening<T> = Pin<Box<dyn Future<Output = Result<T, ConnectionError>> + Send + Sync>>;
type StreamPair = (quinn::SendStream, quinn::RecvStream);
/// Completes when the client does not want the response any more.
pub(crate) type Cancelled = Pin<Box<dyn Future<Output = ()> + Send + Sync>>;

/// Hands over the cancellation of the request that was accepted last.
#[derive(Clone, Default)]
pub(crate) struct LastAccepted(Arc<Mutex<Option<Cancelled>>>);

impl LastAccepted {
    pub(crate) fn take(&self) -> Cancelled {
        let last = self.0.lock().take();
        last.unwrap_or_else(|| Box::pin(std::future::pending()))
    }
}

pub(crate) struct Connection {
    conn: quinn::Connection,
    accepting_bi: Option<Opening<StreamPair>>,
    accepting_uni: Option<Opening<quinn::RecvStream>>,
    opener: OpenStreams,
    last_accepted: LastAccepted,
}

impl Connection {
    pub(crate) fn new(conn: quinn::Connection) -> (Self, LastAccepted) {
        let last_accepted = LastAccepted::default();
        let this = Self {
            opener: OpenStreams::new(conn.clone()),
            conn,
            accepting_bi: None,
            accepting_uni: None,
            last_accepted: last_accepted.clone(),
        };
        (this, last_accepted)
    }
}

/// Polls the future in `slot`, which is started if there is none.
fn poll_slot<T>(
    slot: &mut Option<Opening<T>>,
    cx: &mut Context<'_>,
    start: impl FnOnce() -> Opening<T>,
) -> Poll<Result<T, ConnectionErrorIncoming>> {
    let res = ready!(slot.get_or_insert_with(start).as_mut().poll(cx));
    *slot = None;
    Poll::Ready(res.map_err(connection_error))
}

impl<B: Buf> quic::Connection<B> for Connection {
    type RecvStream = RecvStream;
    type OpenStreams = OpenStreams;

    fn poll_accept_recv(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<RecvStream, ConnectionErrorIncoming>> {
        let conn = &self.conn;
        let recv = ready!(poll_slot(&mut self.accepting_uni, cx, || {
            let conn = conn.clone();
            Box::pin(async move { conn.accept_uni().await })
        }))?;
        Poll::Ready(Ok(RecvStream(recv)))
    }

    fn poll_accept_bidi(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<BidiStream<B>, ConnectionErrorIncoming>> {
        let conn = &self.conn;
        let pair = ready!(poll_slot(&mut self.accepting_bi, cx, || {
            let conn = conn.clone();
            Box::pin(async move { conn.accept_bi().await })
        }))?;
        let stopped = pair.0.stopped();
        *self.last_accepted.0.lock() = Some(Box::pin(async move {
            // `None` means that the client has received the whole response.
            if let Ok(None) = stopped.await {
                std::future::pending::<()>().await;
            }
        }));
        Poll::Ready(Ok(BidiStream::new(pair)))
    }

    fn opener(&self) -> OpenStreams {
        OpenStreams::new(self.conn.clone())
    }
}

impl<B: Buf> quic::OpenStreams<B> for Connection {
    type BidiStream = BidiStream<B>;
    type SendStream = SendStream<B>;

    fn poll_open_bidi(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<BidiStream<B>, StreamErrorIncoming>> {
        self.opener.poll_open_bidi(cx)
    }

    fn poll_open_send(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<SendStream<B>, StreamErrorIncoming>> {
        self.opener.poll_open_send(cx)
    }

    fn close(&mut self, code: Code, reason: &[u8]) {
        quic::OpenStreams::<B>::close(&mut self.opener, code, reason);
    }
}

pub(crate) struct OpenStreams {
    conn: quinn::Connection,
    opening_bi: Option<Opening<StreamPair>>,
    opening_uni: Option<Opening<quinn::SendStream>>,
}

impl OpenStreams {
    fn new(conn: quinn::Connection) -> Self {
        Self {
            conn,
            opening_bi: None,
            opening_uni: None,
        }
    }
}

impl<B: Buf> quic::OpenStreams<B> for OpenStreams {
    type BidiStream = BidiStream<B>;
    type SendStream = SendStream<B>;

    fn poll_open_bidi(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<BidiStream<B>, StreamErrorIncoming>> {
        let conn = &self.conn;
        let pair = ready!(poll_slot(&mut self.opening_bi, cx, || {
            let conn = conn.clone();
            Box::pin(async move { conn.open_bi().await })
        }))
        .map_err(
            |connection_error| StreamErrorIncoming::ConnectionErrorIncoming { connection_error },
        )?;
        Poll::Ready(Ok(BidiStream::new(pair)))
    }

    fn poll_open_send(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<SendStream<B>, StreamErrorIncoming>> {
        let conn = &self.conn;
        let send = ready!(poll_slot(&mut self.opening_uni, cx, || {
            let conn = conn.clone();
            Box::pin(async move { conn.open_uni().await })
        }))
        .map_err(
            |connection_error| StreamErrorIncoming::ConnectionErrorIncoming { connection_error },
        )?;
        Poll::Ready(Ok(SendStream::new(send)))
    }

    fn close(&mut self, code: Code, reason: &[u8]) {
        self.conn.close(varint(code.value()), reason);
    }
}

pub(crate) struct BidiStream<B: Buf> {
    send: SendStream<B>,
    recv: RecvStream,
}

impl<B: Buf> BidiStream<B> {
    fn new((send, recv): StreamPair) -> Self {
        Self {
            send: SendStream::new(send),
            recv: RecvStream(recv),
        }
    }
}

impl<B: Buf> quic::BidiStream<B> for BidiStream<B> {
    type SendStream = SendStream<B>;
    type RecvStream = RecvStream;

    fn split(self) -> (SendStream<B>, RecvStream) {
        (self.send, self.recv)
    }
}

impl<B: Buf> quic::RecvStream for BidiStream<B> {
    type Buf = Bytes;

    fn poll_data(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Option<Bytes>, StreamErrorIncoming>> {
        self.recv.poll_data(cx)
    }

    fn stop_sending(&mut self, error_code: u64) {
        self.recv.stop_sending(error_code);
    }

    fn recv_id(&self) -> StreamId {
        self.recv.recv_id()
    }
}

impl<B: Buf> quic::SendStream<B> for BidiStream<B> {
    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), StreamErrorIncoming>> {
        self.send.poll_ready(cx)
    }

    fn send_data<T: Into<WriteBuf<B>>>(&mut self, data: T) -> Result<(), StreamErrorIncoming> {
        self.send.send_data(data)
    }

    fn poll_finish(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), StreamErrorIncoming>> {
        self.send.poll_finish(cx)
    }

    fn reset(&mut self, reset_code: u64) {
        self.send.reset(reset_code);
    }

    fn send_id(&self) -> StreamId {
        self.send.send_id()
    }
}

pub(crate) struct RecvStream(quinn::RecvStream);

impl quic::RecvStream for RecvStream {
    type Buf = Bytes;

    fn poll_data(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Option<Bytes>, StreamErrorIncoming>> {
        // Cancel-safe, so the future need not be kept while it is pending.
        let chunk = ready!(pin!(self.0.read_chunk(usize::MAX, true)).poll(cx));
        Poll::Ready(match chunk {
            Ok(chunk) => Ok(chunk.map(|c| c.bytes)),
            Err(ReadError::Reset(code)) => Err(StreamErrorIncoming::StreamTerminated {
                error_code: code.into_inner(),
            }),
            Err(ReadError::ConnectionLost(err)) => {
                Err(StreamErrorIncoming::ConnectionErrorIncoming {
                    connection_error: connection_error(err),
                })
            }
            Err(err) => Err(StreamErrorIncoming::Unknown(Box::new(err))),
        })
    }

    fn stop_sending(&mut self, error_code: u64) {
        // Fails if the stream has ended already.
        let _ = self.0.stop(varint(error_code));
    }

    fn recv_id(&self) -> StreamId {
        stream_id(self.0.id())
    }
}

pub(crate) struct SendStream<B: Buf> {
    stream: quinn::SendStream,
    writing: Option<WriteBuf<B>>,
}

impl<B: Buf> SendStream<B> {
    fn new(stream: quinn::SendStream) -> Self {
        Self {
            stream,
            writing: None,
        }
    }
}

impl<B: Buf> quic::SendStream<B> for SendStream<B> {
    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), StreamErrorIncoming>> {
        if let Some(data) = &mut self.writing {
            while data.has_remaining() {
                let written = ready!(Pin::new(&mut self.stream).poll_write(cx, data.chunk()))
                    .map_err(write_error)?;
                data.advance(written);
            }
        }
        self.writing = None;
        Poll::Ready(Ok(()))
    }

    fn send_data<T: Into<WriteBuf<B>>>(&mut self, data: T) -> Result<(), StreamErrorIncoming> {
        if self.writing.is_some() {
            return Err(StreamErrorIncoming::ConnectionErrorIncoming {
                connection_error: ConnectionErrorIncoming::InternalError(
                    "data sent before the stream was ready".to_string(),
                ),
            });
        }
        self.writing = Some(data.into());
        Ok(())
    }

    fn poll_finish(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), StreamErrorIncoming>> {
        Poll::Ready(
            self.stream
                .finish()
                .map_err(|e| StreamErrorIncoming::Unknown(Box::new(e))),
        )
    }

    fn reset(&mut self, reset_code: u64) {
        // Fails if the stream has ended already.
        let _ = self.stream.reset(varint(reset_code));
    }

    fn send_id(&self) -> StreamId {
        stream_id(self.stream.id())
    }
}

fn varint(value: u64) -> VarInt {
    VarInt::from_u64(value).unwrap_or(VarInt::MAX)
}

fn stream_id(id: quinn::StreamId) -> StreamId {
    let id = u64::from(VarInt::from(id));
    // Both allow the same range, so this never fails.
    StreamId::try_from(id).unwrap_or_else(|_| unreachable!("{id} is a valid stream ID"))
}

fn connection_error(err: ConnectionError) -> ConnectionErrorIncoming {
    match err {
        ConnectionError::ApplicationClosed(close) => ConnectionErrorIncoming::ApplicationClose {
            error_code: close.error_code.into(),
        },
        ConnectionError::TimedOut => ConnectionErrorIncoming::Timeout,
        err => ConnectionErrorIncoming::Undefined(Arc::new(err)),
    }
}

fn write_error(err: WriteError) -> StreamErrorIncoming {
    match err {
        WriteError::Stopped(code) => StreamErrorIncoming::StreamTerminated {
            error_code: code.into_inner(),
        },
        WriteError::ConnectionLost(err) => StreamErrorIncoming::ConnectionErrorIncoming {
            connection_error: connection_error(err),
        },
        err => StreamErrorIncoming::Unknown(Box::new(err)),
    }
}
