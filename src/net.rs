//! Kernel-aware TCP socket tuning (`#![forbid(unsafe_code)]`) for low-latency WebSocket/SSE relay.
//!
//! Enables `TCP_NODELAY` (eliminates 40 ms Nagle + Delayed-ACK stalls on WebRTC signaling & chat
//! fan-out), `TCP_KEEPALIVE`, and Linux `TCP_USER_TIMEOUT` (reaps dead half-open mobile sockets).

use socket2::{Domain, Protocol, SockRef, Socket, TcpKeepalive, Type};
use std::{io, net::SocketAddr, time::Duration};
use tokio::net::{TcpListener, TcpStream};

const LISTEN_BACKLOG: i32 = 1024;
const KEEPALIVE_IDLE: Duration = Duration::from_secs(60);
const KEEPALIVE_INTERVAL: Duration = Duration::from_secs(10);
#[cfg(any(target_os = "linux", target_os = "android"))]
const TCP_USER_TIMEOUT_SECS: Duration = Duration::from_secs(30);

/// Wraps a `tokio::net::TcpListener` to apply low-latency socket options on every accepted socket.
pub struct TunedTcpListener {
    inner: TcpListener,
}

impl TunedTcpListener {
    /// Binds a non-blocking TCP listener with `SO_REUSEADDR` and a `1024` listen backlog.
    pub fn bind(addr: SocketAddr) -> io::Result<Self> {
        let domain = if addr.is_ipv6() {
            Domain::IPV6
        } else {
            Domain::IPV4
        };
        let sock = Socket::new(domain, Type::STREAM, Some(Protocol::TCP))?;
        let _ = sock.set_reuse_address(true);
        if addr.is_ipv6() {
            let _ = sock.set_only_v6(false);
        }
        sock.set_nonblocking(true)?;
        sock.bind(&addr.into())?;
        sock.listen(LISTEN_BACKLOG)?;

        let std_listener: std::net::TcpListener = sock.into();
        let inner = TcpListener::from_std(std_listener)?;
        Ok(Self { inner })
    }

    #[inline]
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner.local_addr()
    }
}

/// Applies `TCP_NODELAY`, `TCP_KEEPALIVE`, and Linux `TCP_USER_TIMEOUT` to an accepted socket.
#[inline]
fn tune_accepted_stream(stream: &TcpStream) {
    let sock = SockRef::from(stream);
    let _ = sock.set_tcp_nodelay(true);
    let keepalive = TcpKeepalive::new()
        .with_time(KEEPALIVE_IDLE)
        .with_interval(KEEPALIVE_INTERVAL);
    let _ = sock.set_tcp_keepalive(&keepalive);
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        let _ = sock.set_tcp_user_timeout(Some(TCP_USER_TIMEOUT_SECS));
    }
}

impl axum::serve::Listener for TunedTcpListener {
    type Io = TcpStream;
    type Addr = SocketAddr;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        loop {
            match self.inner.accept().await {
                Ok((stream, addr)) => {
                    tune_accepted_stream(&stream);
                    return (stream, addr);
                }
                Err(e) => {
                    // Brief backoff on transient EMFILE/ENFILE accept errors.
                    if matches!(
                        e.kind(),
                        io::ErrorKind::ConnectionReset
                            | io::ErrorKind::ConnectionAborted
                            | io::ErrorKind::BrokenPipe
                    ) {
                        continue;
                    }
                    tokio::time::sleep(Duration::from_millis(25)).await;
                }
            }
        }
    }

    fn local_addr(&self) -> io::Result<Self::Addr> {
        self.inner.local_addr()
    }
}

/// Newtype wrapper around `SocketAddr` implementing `axum::extract::connect_info::Connected`
/// for [`TunedTcpListener`].
#[derive(Debug, Clone, Copy)]
pub struct PeerAddr(pub SocketAddr);

impl axum::extract::connect_info::Connected<axum::serve::IncomingStream<'_, TunedTcpListener>>
    for PeerAddr
{
    fn connect_info(stream: axum::serve::IncomingStream<'_, TunedTcpListener>) -> Self {
        Self(*stream.remote_addr())
    }
}
