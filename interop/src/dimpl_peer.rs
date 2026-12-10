//! dimpl as the client, in memory, on a virtual clock.
//!
//! dimpl is sans-I/O like our server, so the two exchange datagrams through
//! two queues; when nothing is in flight the clock jumps to the earlier
//! timer of the two. A case runs: the handshake, [`PING`] from the client,
//! the server's echo and [`GREETING`], then a close_notify from the client
//! (or from the server with [`DimplCase::server_closes`]).

use std::collections::VecDeque;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use dimpl::{Config, Dtls, DtlsCertificate, Output, ProtocolVersion, SrtpProfile};

use crate::{ClientKey, Dir, GREETING, Loss, Observed, PING, Server, ServerOptions};

/// How dimpl starts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    /// `Dtls::new_12`: DTLS 1.2 only.
    Dtls12,
    /// `Dtls::new_auto`: a ClientHello for DTLS 1.3 and 1.2.
    Auto,
}

/// One case.
pub struct DimplCase {
    /// dimpl's configuration.
    pub config: Config,
    /// How dimpl starts.
    pub mode: Mode,
    /// dimpl's certificate (it needs one; it sends it only when the
    /// server asks).
    pub client_key: ClientKey,
    /// The server.
    pub server: ServerOptions,
    /// The network.
    pub loss: Loss,
    /// The server sends the close_notify instead of the client.
    pub server_closes: bool,
    /// Give up after this much virtual time.
    pub limit: Duration,
    /// More application data the client sends after [`PING`], each in one
    /// record whatever its length (MTU or not); the case waits for each
    /// to arrive and come back.
    pub extra: Vec<Vec<u8>>,
}

impl DimplCase {
    /// A case with dimpl's default configuration in DTLS 1.2 mode and the
    /// server's defaults.
    pub fn new(server: ServerOptions) -> Self {
        Self {
            config: Config::default(),
            mode: Mode::Dtls12,
            client_key: ClientKey::P256,
            server,
            loss: Loss::none(),
            server_closes: false,
            limit: Duration::from_secs(120),
            extra: Vec::new(),
        }
    }
}

/// What happened.
#[derive(Debug)]
pub struct DimplOutcome {
    /// dimpl reported `Connected`.
    pub connected: bool,
    /// dimpl's fatal error, if any.
    pub error: Option<String>,
    /// The application data dimpl received.
    pub received: Vec<Vec<u8>>,
    /// The server's certificate as dimpl saw it.
    pub peer_cert: Option<Vec<u8>>,
    /// DTLS-SRTP keying material (only if use_srtp was negotiated).
    pub keying_material: Option<(Vec<u8>, SrtpProfile)>,
    /// The version dimpl ended with.
    pub version: Option<ProtocolVersion>,
    /// dimpl received the server's close_notify.
    pub close_notify: bool,
    /// The virtual time the case took.
    pub elapsed: Duration,
    /// The datagrams the network dropped (to the server, to the client).
    pub dropped: (usize, usize),
    /// What the server did.
    pub server: Observed,
}

impl DimplOutcome {
    /// The handshake completed on both sides, the data went both ways and
    /// the connection was closed.
    pub fn assert_ok(&self) {
        assert!(self.error.is_none(), "dimpl failed: {self:#?}");
        assert!(self.connected, "{self:#?}");
        assert!(self.server.complete(), "{self:#?}");
        assert!(
            self.received.iter().any(|d| d == PING),
            "no echo: {self:#?}"
        );
        assert!(
            self.received.iter().any(|d| d == GREETING),
            "no greeting: {self:#?}"
        );
        assert!(self.server.received.iter().any(|d| d == PING), "{self:#?}");
    }
}

/// The client's address as the server sees it.
const CLIENT: &str = "192.0.2.1:40000";

/// Runs a case.
pub fn run(case: DimplCase) -> DimplOutcome {
    let DimplCase {
        config,
        mode,
        client_key,
        server: options,
        mut loss,
        server_closes,
        limit,
        extra,
    } = case;
    let addr: SocketAddr = CLIENT.parse().expect("address");
    let start = Instant::now();
    let mut now = start;
    let cert = DtlsCertificate {
        certificate: client_key.cert(),
        private_key: client_key.key(),
    };
    let config = Arc::new(config);
    let mut client = match mode {
        Mode::Dtls12 => Dtls::new_12(config, cert, now),
        Mode::Auto => Dtls::new_auto(config, cert, now),
    };
    client.set_active(true);
    let mut server = Server::new(&options);

    let mut out = DimplOutcome {
        connected: false,
        error: None,
        received: Vec::new(),
        peer_cert: None,
        keying_material: None,
        version: None,
        close_notify: false,
        elapsed: Duration::ZERO,
        dropped: (0, 0),
        server: Observed::default(),
    };
    let mut to_server: VecDeque<Vec<u8>> = VecDeque::new();
    let mut to_client: VecDeque<Vec<u8>> = VecDeque::new();
    let mut client_timer;
    let mut buf = vec![0u8; 4096];
    let (mut pinged, mut closing) = (false, false);
    let fail = |out: &mut DimplOutcome, e: dimpl::Error| out.error = Some(format!("{e:?}"));

    'run: for _ in 0..1_000_000 {
        // drain dimpl until its timer
        loop {
            match client.poll_output(&mut buf) {
                Output::Packet(p) => {
                    if loss.deliver(Dir::ToServer, p) {
                        to_server.push_back(p.to_vec());
                    }
                }
                Output::BufferTooSmall { needed } => buf.resize(needed, 0),
                Output::Timeout(t) => {
                    client_timer = t;
                    break;
                }
                Output::Connected => out.connected = true,
                Output::PeerCert(c) => out.peer_cert = Some(c.to_vec()),
                Output::KeyingMaterial(k, p) => out.keying_material = Some((k.to_vec(), p)),
                Output::ApplicationData(d) => out.received.push(d.to_vec()),
                Output::CloseNotify => out.close_notify = true,
                _ => {}
            }
        }
        if out.connected && !pinged {
            pinged = true;
            if let Err(e) = client.send_application_data(PING) {
                fail(&mut out, e);
                break;
            }
            for d in &extra {
                if let Err(e) = client.send_application_data(d) {
                    fail(&mut out, e);
                    break 'run;
                }
            }
            continue;
        }
        let done = out.received.iter().any(|d| d == PING)
            && out.received.iter().any(|d| d == GREETING)
            && server.obs.received.iter().any(|d| d == PING)
            && extra
                .iter()
                .all(|e| out.received.contains(e) && server.obs.received.contains(e));
        if done && !closing {
            closing = true;
            if server_closes {
                for d in server.close(now) {
                    to_client.push_back(d);
                }
            } else if let Err(e) = client.close() {
                fail(&mut out, e);
                break;
            }
            continue;
        }
        if closing
            && to_server.is_empty()
            && to_client.is_empty()
            && (server.obs.peer_closed() || out.close_notify)
        {
            break;
        }
        if let Some(mut d) = to_server.pop_front() {
            for r in server.handle(now, addr, &mut d) {
                if loss.deliver(Dir::ToClient, &r) {
                    to_client.push_back(r);
                }
            }
            continue;
        }
        let polled = server.poll(now);
        if !polled.is_empty() {
            for r in polled {
                if loss.deliver(Dir::ToClient, &r) {
                    to_client.push_back(r);
                }
            }
            continue;
        }
        if let Some(d) = to_client.pop_front() {
            if let Err(e) = client.handle_timeout(now) {
                fail(&mut out, e);
                break;
            }
            if let Err(e) = client.handle_packet(&d) {
                fail(&mut out, e);
                break;
            }
            continue;
        }
        if server.obs.failed.is_some() || (closing && server.is_closed()) {
            // nothing in flight and nothing more will come
            break;
        }
        // nothing in flight: time passes
        let next = [Some(client_timer), server.next_timeout()]
            .into_iter()
            .flatten()
            .min()
            .expect("a timer");
        if next > start + limit {
            out.error = Some(format!("no progress for {limit:?} (virtual)"));
            break 'run;
        }
        now = now.max(next);
        if let Err(e) = client.handle_timeout(now) {
            fail(&mut out, e);
            break;
        }
    }
    // the server's last words (an alert after a failure)
    let _ = server.poll(now);
    out.version = client.protocol_version();
    out.elapsed = now - start;
    out.dropped = (loss.dropped_to_server, loss.dropped_to_client);
    out.server = server.obs;
    out
}
