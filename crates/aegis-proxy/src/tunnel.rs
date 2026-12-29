//! WebSocket connections after their handshake.

use crate::body::UpstreamLease;
use crate::connection::{Activity, ClientConnection, TrackedIo};
use hyper::upgrade::OnUpgrade;
use hyper_util::rt::TokioIo;
use std::sync::Arc;
use tokio::io::copy_bidirectional;
use tokio::time::timeout;
use tracing::debug;

/// Passes bytes both ways until both sides are done, neither has accepted any data for
/// the stream idle timeout, or shutdown ends it.
pub(crate) async fn run(
    client: OnUpgrade,
    upstream: OnUpgrade,
    connection: ClientConnection,
    lease: UpstreamLease,
) {
    let server = &connection.server;
    let limits = server.limits();
    let both = async { tokio::try_join!(client, upstream) };
    let (client, upstream) = match timeout(limits.header_read_timeout, both).await {
        Ok(Ok(pair)) => pair,
        Ok(Err(err)) => {
            debug!(error = %err, "WebSocket upgrade failed");
            return;
        }
        Err(_) => {
            debug!("WebSocket upgrade timed out");
            return;
        }
    };
    let activity = Activity::new();
    let mut client = TrackedIo::tunnel(TokioIo::new(client), Arc::clone(&activity));
    let mut upstream = TrackedIo::tunnel(TokioIo::new(upstream), Arc::clone(&activity));
    tokio::select! {
        res = copy_bidirectional(&mut client, &mut upstream) => {
            if let Err(err) = res {
                debug!(error = %err, "WebSocket connection ended with error");
            }
        }
        () = activity.idle_for(limits.stream_idle_timeout) => debug!("WebSocket connection was idle"),
        () = server.abort.cancelled() => {}
    }
    drop(lease);
}
