use async_trait::async_trait;
use pingora_core::prelude::*;
use pingora_proxy::{http_proxy_service, ProxyHttp, Session};

struct BenchProxy;

#[async_trait]
impl ProxyHttp for BenchProxy {
    type CTX = ();

    fn new_ctx(&self) -> Self::CTX {}

    async fn upstream_peer(
        &self,
        _session: &mut Session,
        _ctx: &mut Self::CTX,
    ) -> Result<Box<HttpPeer>> {
        let peer = HttpPeer::new("127.0.0.1:18081", false, String::new());
        Ok(Box::new(peer))
    }
}

fn main() {
    let mut server = match Server::new(None) {
        Ok(s) => s,
        Err(err) => {
            eprintln!("failed to create pingora server: {err}");
            std::process::exit(1);
        }
    };
    server.bootstrap();

    let mut svc = http_proxy_service(&server.configuration, BenchProxy);
    // Pingora defaults to one thread per service; aegis-proxy (Tokio) uses one per core.
    svc.threads = std::thread::available_parallelism().ok().map(|n| n.get());
    svc.add_tcp("127.0.0.1:18083");
    server.add_service(svc);
    server.run_forever();
}
