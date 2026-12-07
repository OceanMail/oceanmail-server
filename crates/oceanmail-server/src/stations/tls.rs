//! TLS listener for the Station API. Yields completed TLS 1.3 connections
//! together with the SHA-256 of the client certificate, if one was presented
//! and chained to the Station CA.

use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use axum::serve::Listener;
use sha2::{Digest, Sha256};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Semaphore, mpsc};
use tokio_rustls::TlsAcceptor;
use tokio_rustls::server::TlsStream;

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_PENDING_HANDSHAKES: usize = 64;

/// Who is on the other end of a Station-listener connection.
#[derive(Clone, Copy, Debug)]
pub struct StationPeer {
    pub addr: SocketAddr,
    /// SHA-256 of the verified client certificate; `None` if none was sent.
    pub cert_sha256: Option<[u8; 32]>,
}

pub struct StationTlsListener {
    rx: mpsc::Receiver<(TlsStream<TcpStream>, StationPeer)>,
    local: SocketAddr,
}

impl StationTlsListener {
    pub async fn bind(address: SocketAddr, config: Arc<rustls::ServerConfig>) -> io::Result<Self> {
        let tcp = TcpListener::bind(address).await?;
        let local = tcp.local_addr()?;
        let acceptor = TlsAcceptor::from(config);
        let (tx, rx) = mpsc::channel(MAX_PENDING_HANDSHAKES);
        let permits = Arc::new(Semaphore::new(MAX_PENDING_HANDSHAKES));
        tokio::spawn(async move {
            loop {
                let Ok(permit) = permits.clone().acquire_owned().await else {
                    return;
                };
                let (stream, addr) = match tcp.accept().await {
                    Ok(pair) => pair,
                    Err(_) => {
                        tokio::time::sleep(Duration::from_millis(50)).await;
                        continue;
                    }
                };
                let acceptor = acceptor.clone();
                let tx = tx.clone();
                tokio::spawn(async move {
                    let _permit = permit;
                    if let Ok(Ok(tls)) =
                        tokio::time::timeout(HANDSHAKE_TIMEOUT, acceptor.accept(stream)).await
                    {
                        let cert_sha256 = tls
                            .get_ref()
                            .1
                            .peer_certificates()
                            .and_then(|c| c.first())
                            .map(|c| Sha256::digest(c.as_ref()).into());
                        let _ = tx.send((tls, StationPeer { addr, cert_sha256 })).await;
                    }
                });
            }
        });
        Ok(Self { rx, local })
    }
}

impl Listener for StationTlsListener {
    type Io = TlsStream<TcpStream>;
    type Addr = StationPeer;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        match self.rx.recv().await {
            Some(pair) => pair,
            None => std::future::pending().await,
        }
    }

    fn local_addr(&self) -> io::Result<Self::Addr> {
        Ok(StationPeer {
            addr: self.local,
            cert_sha256: None,
        })
    }
}

impl axum::extract::connect_info::Connected<axum::serve::IncomingStream<'_, StationTlsListener>>
    for StationPeer
{
    fn connect_info(stream: axum::serve::IncomingStream<'_, StationTlsListener>) -> Self {
        *stream.remote_addr()
    }
}
