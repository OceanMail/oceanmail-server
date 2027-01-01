//! In-process fakes for the mailcow-facing code (server #43): an IMAP server
//! with a Dovecot master-user login, an SMTP submission sink and an HTTP stub
//! for the provisioning API. Each listens on a loopback port of its own, keeps
//! what it saw for the test to assert on, and stops when its handle is dropped.
//!
//! They are deliberately small and plaintext: enough protocol for the
//! Server's own clients, not a conformance target. A test file uses them with
//! `mod support;` and only the parts it needs.

#![allow(dead_code)]

pub mod http;
pub mod imap;
pub mod omail;
pub mod smtp;
pub mod station;

use std::future::Future;
use std::net::SocketAddr;

use tokio::net::{TcpListener, TcpStream};
use tokio::task::{JoinHandle, JoinSet};

/// Stops the fake when dropped: aborts its accept loop, whose `JoinSet` of
/// connection tasks is dropped (and so aborted) with it. The HTTP fake is
/// the exception for open connections; see `http.rs`.
pub struct Running(JoinHandle<()>);

impl Drop for Running {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Binds a loopback port and runs `conn` for each accepted connection.
pub async fn listen<F, Fut>(conn: F) -> (SocketAddr, Running)
where
    F: Fn(TcpStream) -> Fut + Send + 'static,
    Fut: Future<Output = ()> + Send + 'static,
{
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        let mut conns = JoinSet::new();
        loop {
            while conns.try_join_next().is_some() {}
            let Ok((stream, _)) = listener.accept().await else {
                return;
            };
            conns.spawn(conn(stream));
        }
    });
    (addr, Running(task))
}
