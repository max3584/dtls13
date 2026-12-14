//! The library's `ClientConnection` (M13) in the shape of the test
//! harnesses (`PeerClient`): it records events and received data, so the
//! in-memory `Pair` and the simulator drive it like the test clients.
#![allow(dead_code)]

use std::sync::Arc;
use std::time::Instant;

use dtls13::cert::WebPkiServerVerifier;
use dtls13::cert::pki_types::ServerName;
use dtls13::client::{ClientConfig, ClientConfigBuilder, ClientConnection};
use dtls13::server::{Error, Event};

use super::{FixedTime, NOW_UNIX, PeerClient, cert, provider};

/// `DEFAULT_GROUPS` with the `mlkem` feature, whatever the features (the
/// tests also run without it).
pub const ALL_GROUPS: &[dtls13::codec::NamedGroup] = &[
    dtls13::codec::NamedGroup::X25519_MLKEM768,
    dtls13::codec::NamedGroup::X25519,
    dtls13::codec::NamedGroup::SECP256R1,
    dtls13::codec::NamedGroup::SECP384R1,
];

/// A client configuration builder that trusts the fixture roots, with a
/// fixed clock and [`ALL_GROUPS`].
pub fn real_builder() -> ClientConfigBuilder {
    let roots = ["root-p256", "root-p384", "root-ed25519", "names-root"]
        .iter()
        .map(|r| cert(r))
        .collect();
    let verifier = WebPkiServerVerifier::builder(roots, provider())
        .build()
        .unwrap();
    ClientConfig::builder()
        .with_server_cert_verifier(Arc::new(verifier))
        .with_time_provider(Arc::new(FixedTime(NOW_UNIX)))
        .with_groups(ALL_GROUPS)
}

/// A server key with its whole chain (the intermediate of `server-p384`
/// too, which `server_key` leaves out: the test clients never checked
/// chains).
pub fn full_key(name: &str) -> Arc<dtls13::cert::CertifiedKey> {
    let mut chain = vec![cert(name)];
    match name {
        "server-p384" => chain.extend([cert("inter-p384"), cert("root-p384")]),
        "server-ed25519" => chain.push(cert("root-ed25519")),
        n if n.starts_with("names-") => chain.push(cert("names-root")),
        _ => chain.push(cert("root-p256")),
    }
    let key = super::fixture(&format!("{name}.key.der"));
    Arc::new(
        dtls13::cert::CertifiedKey::from_der(
            chain,
            dtls13::crypto::PrivateKeyDer::Pkcs8(&key),
            &*provider(),
        )
        .unwrap(),
    )
}

/// A server configuration builder with a whole chain, a fixed clock and
/// [`ALL_GROUPS`].
pub fn full_server(name: &str) -> dtls13::server::ServerConfigBuilder {
    dtls13::server::ServerConfig::builder()
        .with_single_cert(full_key(name))
        .with_time_provider(Arc::new(FixedTime(NOW_UNIX)))
        .with_groups(ALL_GROUPS)
}

/// The P-256 server with [`ALL_GROUPS`].
pub fn hybrid_server() -> Arc<dtls13::server::ServerConfig> {
    Arc::new(full_server("server-p256").build().unwrap())
}

pub fn real_config() -> Arc<ClientConfig> {
    Arc::new(real_builder().build().unwrap())
}

pub fn dns(name: &str) -> ServerName<'static> {
    ServerName::try_from(name.to_owned()).unwrap()
}

/// The real client with what the harnesses need.
pub struct RealClient {
    pub conn: ClientConnection,
    pub events: Vec<Event>,
    pub received: Vec<Vec<u8>>,
    pub now: Instant,
}

impl RealClient {
    pub fn new(config: Arc<ClientConfig>, name: &str, now: Instant) -> Self {
        Self::for_name(config, dns(name), now)
    }

    pub fn for_name(config: Arc<ClientConfig>, name: ServerName<'static>, now: Instant) -> Self {
        Self {
            conn: ClientConnection::new(config, name, now).unwrap(),
            events: Vec::new(),
            received: Vec::new(),
            now,
        }
    }

    fn drain(&mut self) {
        while let Some(e) = self.conn.poll_event() {
            self.events.push(e);
        }
    }

    pub fn complete(&self) -> bool {
        self.events.contains(&Event::HandshakeComplete)
    }

    pub fn failure(&self) -> Option<&Error> {
        self.events.iter().find_map(|e| match e {
            Event::Failed(err) => Some(err),
            _ => None,
        })
    }
}

impl PeerClient for RealClient {
    fn poll_transmit(&mut self, now: Instant, out: &mut [u8]) -> Option<usize> {
        self.now = now;
        let r = self.conn.poll_transmit(now, out);
        self.drain();
        r
    }
    fn handle_datagram(&mut self, now: Instant, d: &mut [u8]) {
        self.now = now;
        let got: Vec<Vec<u8>> = self
            .conn
            .handle_datagram(now, d)
            .map(<[u8]>::to_vec)
            .collect();
        self.received.extend(got);
        self.drain();
    }
    fn poll_timeout(&self) -> Option<Instant> {
        self.conn.poll_timeout()
    }
    fn handle_timeout(&mut self, now: Instant) {
        self.now = now;
        self.conn.handle_timeout(now);
        self.drain();
    }
    fn is_done(&self) -> bool {
        self.complete() && !self.conn.is_closed()
    }
    fn is_failed(&self) -> bool {
        self.failure().is_some()
    }
    fn send(&mut self, data: &[u8], out: &mut [u8]) -> Option<usize> {
        let now = self.now;
        self.conn.send(now, data, out).ok()
    }
    fn received(&self) -> &[Vec<u8>] {
        &self.received
    }
    fn describe(&self) -> String {
        format!("{:?} events {:?}", self.conn, self.events)
    }
}
