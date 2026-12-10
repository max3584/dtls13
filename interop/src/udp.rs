//! The server on a UDP socket of the loopback, in its own thread, for
//! peers that need real sockets (webrtc-rs `dtls`). The [`Loss`] applies
//! at the server's socket, which is what a dropping relay in front of it
//! would do.

use std::io::ErrorKind;
use std::net::{SocketAddr, UdpSocket};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use crate::{Dir, Loss, Observed, Server, ServerOptions};

/// A running server.
pub struct UdpServer {
    /// Where it listens.
    pub addr: SocketAddr,
    stop: Arc<AtomicBool>,
    thread: JoinHandle<(Observed, Loss)>,
}

/// What the server did, and the network's drops.
#[derive(Debug)]
pub struct UdpOutcome {
    /// What the server did.
    pub server: Observed,
    /// The datagrams dropped (to the server, to the client).
    pub dropped: (usize, usize),
}

impl UdpServer {
    /// Starts a server with these options behind this network.
    pub fn spawn(options: &ServerOptions, mut loss: Loss) -> Self {
        let socket = UdpSocket::bind("127.0.0.1:0").expect("bind");
        let addr = socket.local_addr().expect("address");
        let stop = Arc::new(AtomicBool::new(false));
        let mut server = Server::new(options);
        let stopping = stop.clone();
        let thread = std::thread::spawn(move || {
            let mut buf = vec![0u8; 65536];
            let mut stop_at: Option<Instant> = None;
            loop {
                let now = Instant::now();
                if stop_at.is_none() && stopping.load(Ordering::SeqCst) {
                    // a moment for the client's close_notify
                    stop_at = Some(now + Duration::from_secs(2));
                }
                if let Some(t) = stop_at
                    && (now >= t || server.obs.peer_closed() || server.is_closed())
                {
                    break;
                }
                let wait = server
                    .next_timeout()
                    .map_or(Duration::from_millis(20), |t| {
                        t.saturating_duration_since(now)
                            .clamp(Duration::from_millis(1), Duration::from_millis(20))
                    });
                socket.set_read_timeout(Some(wait)).expect("timeout");
                let sends = match socket.recv_from(&mut buf) {
                    Ok((n, peer)) => {
                        if loss.deliver(Dir::ToServer, &buf[..n]) {
                            server
                                .handle(Instant::now(), peer, &mut buf[..n])
                                .into_iter()
                                .map(|d| (peer, d))
                                .collect()
                        } else {
                            Vec::new()
                        }
                    }
                    Err(e)
                        if matches!(
                            e.kind(),
                            ErrorKind::WouldBlock
                                | ErrorKind::TimedOut
                                | ErrorKind::ConnectionRefused
                                | ErrorKind::ConnectionReset
                        ) =>
                    {
                        Vec::new()
                    }
                    Err(e) => panic!("recv: {e}"),
                };
                let mut sends = sends;
                if let Some(peer) = server.peer() {
                    sends.extend(server.poll(Instant::now()).into_iter().map(|d| (peer, d)));
                }
                for (peer, d) in sends {
                    if loss.deliver(Dir::ToClient, &d) {
                        let _ = socket.send_to(&d, peer);
                    }
                }
            }
            (server.obs, loss)
        });
        Self { addr, stop, thread }
    }

    /// Stops the server (after the client's close_notify, or 2 s) and
    /// returns what it did.
    pub fn finish(self) -> UdpOutcome {
        self.stop.store(true, Ordering::SeqCst);
        let (server, loss) = self.thread.join().expect("the server thread");
        UdpOutcome {
            server,
            dropped: (loss.dropped_to_server, loss.dropped_to_client),
        }
    }
}
