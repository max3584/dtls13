//! dimpl as the DTLS 1.3, DTLS 1.2 or either-version server and our
//! client (`dtls13::client`, M13), in memory, on a virtual clock (the
//! mirror of `dimpl_peer`). A case runs:
//! the handshake (dimpl's stateless cookie HelloRetryRequest by default),
//! [`PING`] from the client, dimpl's echo and [`GREETING`], then a
//! close_notify from the client.

use std::collections::VecDeque;
use std::sync::Arc;
use std::time::{Duration, Instant};

use dimpl::{Config, Dtls, DtlsCertificate, Output};
use dtls13::cert::WebPkiServerVerifier;
use dtls13::cert::pki_types::{CertificateDer, ServerName};
use dtls13::client::{ClientConfig, ClientConfigBuilder, ClientConnection, Error, Event};
use dtls13::crypto::PrivateKeyDer;

use crate::{ClientKey, Dir, GREETING, Loss, PING, ServerKey, fixture};

/// Which dimpl server.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ServerMode {
    /// `Dtls::new_13`.
    Dtls13,
    /// `Dtls::new_12`: DTLS 1.2 only.
    Dtls12,
    /// `Dtls::new_auto`: DTLS 1.3 or 1.2, as the ClientHello offers.
    Auto,
}

/// One case.
pub struct DimplServerCase {
    /// Which dimpl server.
    pub mode: ServerMode,
    /// dimpl's configuration (its defaults ask for a client certificate:
    /// [`DimplServerCase::new`] turns that off).
    pub config: Config,
    /// dimpl's certificate (the leaf only: dimpl sends no chain).
    pub key: ServerKey,
    /// Our client's configuration, from the default one.
    pub client: fn(ClientConfigBuilder) -> ClientConfigBuilder,
    /// Our client's certificate, if any.
    pub client_key: Option<ClientKey>,
    /// The network.
    pub loss: Loss,
    /// Give up after this much virtual time.
    pub limit: Duration,
    /// More application data after [`PING`].
    pub extra: Vec<Vec<u8>>,
}

impl DimplServerCase {
    /// dimpl's defaults but no client certificate, a P-256 key, our
    /// client's defaults.
    pub fn new() -> Self {
        Self {
            mode: ServerMode::Dtls13,
            config: Config::builder()
                .require_client_certificate(false)
                .build()
                .expect("dimpl config"),
            key: ServerKey::P256,
            client: |b| b,
            client_key: None,
            loss: Loss::none(),
            limit: Duration::from_secs(120),
            extra: Vec::new(),
        }
    }
}

impl Default for DimplServerCase {
    fn default() -> Self {
        Self::new()
    }
}

/// What happened.
#[derive(Debug)]
pub struct DimplServerOutcome {
    /// Our client's events.
    pub events: Vec<Event>,
    /// Our client's statistics.
    pub stats: dtls13::client::Stats,
    /// The version our client ended with.
    pub version: Option<dtls13::codec::DtlsVersion>,
    /// What our client negotiated.
    pub negotiated: Option<dtls13::client::Negotiated>,
    /// The application data our client received.
    pub received: Vec<Vec<u8>>,
    /// dimpl reported `Connected`.
    pub dimpl_connected: bool,
    /// dimpl's fatal error, if any.
    pub dimpl_error: Option<String>,
    /// The application data dimpl received.
    pub dimpl_received: Vec<Vec<u8>>,
    /// Our client's certificate as dimpl saw it.
    pub dimpl_peer_cert: Option<Vec<u8>>,
    /// dimpl received our close_notify.
    pub close_notify: bool,
    /// The version dimpl ended with.
    pub dimpl_version: Option<dimpl::ProtocolVersion>,
    /// The virtual time the case took.
    pub elapsed: Duration,
    /// The datagrams the network dropped (to the server, to the client).
    pub dropped: (usize, usize),
}

impl DimplServerOutcome {
    /// The handshake completed on both sides, the data went both ways and
    /// the client's close_notify arrived.
    pub fn assert_ok(&self) {
        assert!(self.failure().is_none(), "{self:#?}");
        assert!(self.dimpl_error.is_none(), "{self:#?}");
        assert!(self.events.contains(&Event::HandshakeComplete), "{self:#?}");
        assert!(self.dimpl_connected, "{self:#?}");
        assert!(self.received.iter().any(|d| d == PING), "{self:#?}");
        assert!(self.received.iter().any(|d| d == GREETING), "{self:#?}");
        assert!(self.dimpl_received.iter().any(|d| d == PING), "{self:#?}");
        assert!(self.close_notify, "{self:#?}");
    }

    /// Our client's failure, if any.
    pub fn failure(&self) -> Option<&Error> {
        self.events.iter().find_map(|e| match e {
            Event::Failed(e) => Some(e),
            _ => None,
        })
    }
}

/// Our client's configuration: the fixture roots (and `inter-p384` as a
/// trust anchor, since dimpl sends its leaf alone).
pub fn client_builder() -> ClientConfigBuilder {
    let roots = ["root-p256", "inter-p384", "root-ed25519"]
        .iter()
        .map(|r| CertificateDer::from(fixture(&format!("{r}.der"))))
        .collect();
    let provider = dtls13::crypto::aws_lc_rs::provider();
    let verifier = WebPkiServerVerifier::builder(roots, provider)
        .build()
        .expect("verifier");
    // the fixtures are valid from 2026 to 2126: the real clock will do
    ClientConfig::builder().with_server_cert_verifier(Arc::new(verifier))
}

/// Our client's certificate, with its root.
pub fn client_cert(key: ClientKey) -> Arc<dtls13::cert::CertifiedKey> {
    let provider = dtls13::crypto::aws_lc_rs::provider();
    let chain = vec![
        CertificateDer::from(key.cert()),
        CertificateDer::from(fixture(match key {
            ClientKey::P256 => "root-p256.der",
            ClientKey::Ed25519 => "root-ed25519.der",
        })),
    ];
    Arc::new(
        dtls13::cert::CertifiedKey::from_der(chain, PrivateKeyDer::Pkcs8(&key.key()), &*provider)
            .expect("client key"),
    )
}

/// Runs a case.
pub fn run(case: DimplServerCase) -> DimplServerOutcome {
    let DimplServerCase {
        mode,
        config,
        key,
        client,
        client_key,
        mut loss,
        limit,
        extra,
    } = case;
    let start = Instant::now();
    let mut now = start;
    let mut builder = client(client_builder());
    if let Some(k) = client_key {
        builder = builder.with_client_cert(client_cert(k));
    }
    let config_c = Arc::new(builder.build().expect("client config"));
    let mut c = ClientConnection::new(
        config_c,
        ServerName::try_from("localhost").expect("name"),
        now,
    )
    .expect("client");
    let cert = DtlsCertificate {
        certificate: key.chain().remove(0),
        private_key: key.key(),
    };
    let mut server = match mode {
        ServerMode::Dtls13 => Dtls::new_13(Arc::new(config), cert, now),
        ServerMode::Dtls12 => Dtls::new_12(Arc::new(config), cert, now),
        ServerMode::Auto => Dtls::new_auto(Arc::new(config), cert, now),
    };

    let mut out = DimplServerOutcome {
        events: Vec::new(),
        stats: Default::default(),
        negotiated: None,
        version: None,
        received: Vec::new(),
        dimpl_connected: false,
        dimpl_error: None,
        dimpl_received: Vec::new(),
        dimpl_peer_cert: None,
        close_notify: false,
        dimpl_version: None,
        elapsed: Duration::ZERO,
        dropped: (0, 0),
    };
    let mut to_server: VecDeque<Vec<u8>> = VecDeque::new();
    let mut to_client: VecDeque<Vec<u8>> = VecDeque::new();
    let mut server_timer;
    let mut buf = vec![0u8; 4096];
    let mut cbuf = vec![0u8; dtls13::client::MAX_RECORD_LEN];
    let (mut pinged, mut greeted, mut closing) = (false, false, false);

    'run: for _ in 0..1_000_000 {
        // our client's output
        while let Some(n) = c.poll_transmit(now, &mut cbuf) {
            let d = &cbuf[..n];
            if loss.deliver(Dir::ToServer, d) {
                to_server.push_back(d.to_vec());
            }
        }
        while let Some(e) = c.poll_event() {
            out.events.push(e);
        }
        if out.failure().is_some() {
            break;
        }
        // dimpl's output, until its timer
        loop {
            match server.poll_output(&mut buf) {
                Output::Packet(p) => {
                    if loss.deliver(Dir::ToClient, p) {
                        to_client.push_back(p.to_vec());
                    }
                }
                Output::BufferTooSmall { needed } => buf.resize(needed, 0),
                Output::Timeout(t) => {
                    server_timer = t;
                    break;
                }
                Output::Connected => out.dimpl_connected = true,
                Output::PeerCert(cert) => out.dimpl_peer_cert = Some(cert.to_vec()),
                Output::ApplicationData(d) => {
                    let d = d.to_vec();
                    if let Err(e) = server.send_application_data(&d) {
                        out.dimpl_error = Some(format!("{e:?}"));
                        break 'run;
                    }
                    // the greeting again if it was dropped: sent right after
                    // dimpl's last flight, it reaches a DTLS 1.2 client that
                    // lost that flight before its handshake completed, and
                    // is dropped there (application data is not taken before
                    // the server's Finished)
                    if d == PING
                        && !out.received.iter().any(|r| r == GREETING)
                        && let Err(e) = server.send_application_data(GREETING)
                    {
                        out.dimpl_error = Some(format!("{e:?}"));
                        break 'run;
                    }
                    out.dimpl_received.push(d);
                }
                Output::CloseNotify => out.close_notify = true,
                _ => {}
            }
        }
        if out.dimpl_connected && !greeted {
            greeted = true;
            if let Err(e) = server.send_application_data(GREETING) {
                out.dimpl_error = Some(format!("{e:?}"));
                break;
            }
            continue;
        }
        if out.events.contains(&Event::HandshakeComplete) && !pinged {
            pinged = true;
            for d in std::iter::once(PING.to_vec()).chain(extra.iter().cloned()) {
                // the final flight first (data before the Finished is
                // dropped, RFC 9147 §5.8.1)
                while let Some(n) = c.poll_transmit(now, &mut cbuf) {
                    let p = &cbuf[..n];
                    if loss.deliver(Dir::ToServer, p) {
                        to_server.push_back(p.to_vec());
                    }
                }
                match c.send(now, &d, &mut cbuf) {
                    Ok(n) => to_server.push_back(cbuf[..n].to_vec()),
                    Err(_) => break 'run,
                }
            }
            continue;
        }
        let done = out.received.iter().any(|d| d == PING)
            && out.received.iter().any(|d| d == GREETING)
            && extra.iter().all(|e| out.received.contains(e));
        if done && !closing {
            closing = true;
            c.close(now);
            continue;
        }
        if closing && to_server.is_empty() && to_client.is_empty() && out.close_notify {
            break;
        }
        if let Some(d) = to_server.pop_front() {
            if let Err(e) = server.handle_timeout(now) {
                out.dimpl_error = Some(format!("{e:?}"));
                break;
            }
            if let Err(e) = server.handle_packet(&d) {
                // dimpl drops what it cannot use; a fatal error ends it
                out.dimpl_error = Some(format!("{e:?}"));
                if server.is_closed() {
                    break;
                }
                out.dimpl_error = None;
            }
            continue;
        }
        if let Some(mut d) = to_client.pop_front() {
            let got: Vec<Vec<u8>> = c.handle_datagram(now, &mut d).map(<[u8]>::to_vec).collect();
            out.received.extend(got);
            continue;
        }
        if closing && (c.is_closed() || server.is_closed()) && out.close_notify {
            break;
        }
        // nothing in flight: time passes
        let next = [Some(server_timer), c.poll_timeout()]
            .into_iter()
            .flatten()
            .min()
            .expect("a timer");
        if next > start + limit {
            out.dimpl_error = Some(format!("no progress for {limit:?} (virtual)"));
            break 'run;
        }
        now = now.max(next);
        if c.poll_timeout().is_some_and(|t| t <= now) {
            c.handle_timeout(now);
        }
        if let Err(e) = server.handle_timeout(now) {
            out.dimpl_error = Some(format!("{e:?}"));
            break;
        }
    }
    while let Some(e) = c.poll_event() {
        out.events.push(e);
    }
    out.stats = c.stats();
    out.negotiated = c.negotiated();
    out.version = Some(c.version());
    out.dimpl_version = server.protocol_version();
    out.elapsed = now - start;
    out.dropped = (loss.dropped_to_server, loss.dropped_to_client);
    out
}
