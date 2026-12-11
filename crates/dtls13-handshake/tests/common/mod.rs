//! Shared helpers of the handshake tests: the certificate fixtures of
//! dtls13-cert, configurations, the test client and the simulator
//! endpoints.
#![allow(dead_code)]

pub mod client;
pub mod client12;
pub mod interop;
pub mod real_client;
pub mod server13;

use std::collections::{BTreeMap, VecDeque};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use dtls13_cert::CertifiedKey;
use dtls13_cert::pki_types::CertificateDer;
use dtls13_cookie::{ClientAddress, CookieConfig, CookieKeys, CookieSecret};
use dtls13_crypto::{CryptoProvider, PrivateKeyDer};
use dtls13_handshake::{
    Accept, Acceptor, CookiePolicy, DropReason, Event, Route, ServerConfig, ServerConfigBuilder,
    ServerConnection, TimeProvider,
};
use dtls13_sim::{Endpoint, SimClock};

#[allow(unused_imports)]
pub use client::{ClientConfig, ClientState, Misbehave, TestClient};
#[allow(unused_imports)]
pub use client12::{Client12Config, Client12State, Misbehave12, TestClient12};

/// What the harnesses need of a test client, DTLS 1.3 or DTLS 1.2.
pub trait PeerClient {
    fn poll_transmit(&mut self, now: Instant, out: &mut [u8]) -> Option<usize>;
    fn handle_datagram(&mut self, now: Instant, d: &mut [u8]);
    fn poll_timeout(&self) -> Option<Instant>;
    fn handle_timeout(&mut self, now: Instant);
    /// The handshake is complete on the client's side.
    fn is_done(&self) -> bool;
    fn is_failed(&self) -> bool;
    /// Seals application data, once connected.
    fn send(&mut self, data: &[u8], out: &mut [u8]) -> Option<usize>;
    fn received(&self) -> &[Vec<u8>];
    fn describe(&self) -> String;
}

impl PeerClient for TestClient {
    fn poll_transmit(&mut self, now: Instant, out: &mut [u8]) -> Option<usize> {
        TestClient::poll_transmit(self, now, out)
    }
    fn handle_datagram(&mut self, now: Instant, d: &mut [u8]) {
        TestClient::handle_datagram(self, now, d)
    }
    fn poll_timeout(&self) -> Option<Instant> {
        TestClient::poll_timeout(self)
    }
    fn handle_timeout(&mut self, now: Instant) {
        TestClient::handle_timeout(self, now)
    }
    fn is_done(&self) -> bool {
        TestClient::is_done(self)
    }
    fn is_failed(&self) -> bool {
        TestClient::is_failed(self)
    }
    fn send(&mut self, data: &[u8], out: &mut [u8]) -> Option<usize> {
        TestClient::send(self, data, out)
    }
    fn received(&self) -> &[Vec<u8>] {
        &self.received
    }
    fn describe(&self) -> String {
        format!("{:?}", self.state)
    }
}

impl PeerClient for TestClient12 {
    fn poll_transmit(&mut self, now: Instant, out: &mut [u8]) -> Option<usize> {
        TestClient12::poll_transmit(self, now, out)
    }
    fn handle_datagram(&mut self, now: Instant, d: &mut [u8]) {
        TestClient12::handle_datagram(self, now, d)
    }
    fn poll_timeout(&self) -> Option<Instant> {
        TestClient12::poll_timeout(self)
    }
    fn handle_timeout(&mut self, now: Instant) {
        TestClient12::handle_timeout(self, now)
    }
    fn is_done(&self) -> bool {
        TestClient12::is_done(self)
    }
    fn is_failed(&self) -> bool {
        TestClient12::is_failed(self)
    }
    fn send(&mut self, data: &[u8], out: &mut [u8]) -> Option<usize> {
        TestClient12::send(self, data, out)
    }
    fn received(&self) -> &[Vec<u8>] {
        &self.received
    }
    fn describe(&self) -> String {
        format!("{:?}", self.state)
    }
}

/// The bytes of a fixture of dtls13-cert (`tests/fixtures/`, made by its
/// `generate.sh`).
pub fn fixture(name: &str) -> Vec<u8> {
    let path = format!(
        "{}/../dtls13-cert/tests/fixtures/{name}",
        env!("CARGO_MANIFEST_DIR")
    );
    std::fs::read(&path).unwrap_or_else(|e| panic!("{path}: {e}"))
}

pub fn cert(name: &str) -> CertificateDer<'static> {
    CertificateDer::from(fixture(&format!("{name}.der")))
}

pub fn provider() -> Arc<dyn CryptoProvider> {
    dtls13_crypto::aws_lc_rs::provider()
}

/// A server key of the fixtures with its root: `server-p256`,
/// `server-p384`, `server-ed25519`.
pub fn server_key(name: &str) -> Arc<CertifiedKey> {
    let root = match name {
        "server-p384" => "root-p384",
        "server-ed25519" => "root-ed25519",
        n if n.starts_with("names-") => "names-root",
        _ => "root-p256",
    };
    let chain = vec![cert(name), cert(root)];
    let key = fixture(&format!("{name}.key.der"));
    Arc::new(CertifiedKey::from_der(chain, PrivateKeyDer::Pkcs8(&key), &*provider()).unwrap())
}

/// 2027-01-01T00:00:00Z.
pub const NOW_UNIX: Duration = Duration::from_secs(1_798_761_600);

/// A wall clock at a fixed time.
#[derive(Debug, Clone, Copy)]
pub struct FixedTime(pub Duration);

impl TimeProvider for FixedTime {
    fn now(&self) -> Duration {
        self.0
    }
}

/// A wall clock that follows the simulator.
#[derive(Debug, Clone)]
pub struct SimTime(pub SimClock);

impl TimeProvider for SimTime {
    fn now(&self) -> Duration {
        self.0.unix_time()
    }
}

/// A server configuration builder with the P-256 key and a fixed clock.
pub fn server_builder(key: &str) -> ServerConfigBuilder {
    ServerConfig::builder()
        .with_single_cert(server_key(key))
        .with_time_provider(Arc::new(FixedTime(NOW_UNIX)))
}

pub fn server_config() -> Arc<ServerConfig> {
    Arc::new(server_builder("server-p256").build().unwrap())
}

/// Cookie keys from a fixed secret.
pub fn cookie_keys() -> CookieKeys {
    CookieKeys::with_secret(
        provider(),
        CookieConfig::default(),
        &CookieSecret::from_bytes([7; 32]),
        1,
    )
    .unwrap()
}

pub fn acceptor(config: Arc<ServerConfig>) -> Acceptor {
    Acceptor::with_config(config, CookiePolicy::Always(cookie_keys()))
        .with_time_provider(Arc::new(FixedTime(NOW_UNIX)))
}

/// The address of simulated endpoint `i`.
pub fn addr(i: usize) -> ClientAddress {
    let a: SocketAddr = format!("192.0.2.{}:{}", 10 + i, 40000 + i).parse().unwrap();
    ClientAddress::from(a)
}

pub fn client_address() -> ClientAddress {
    addr(1)
}

// ------------------------------------------------------------------ in memory

/// One client against one acceptor, in memory, with a perfect network:
/// every datagram is delivered in order. For the rule tests.
pub struct Pair<C: PeerClient = TestClient> {
    pub acceptor: Acceptor,
    pub client: C,
    pub conn: Option<Box<ServerConnection>>,
    pub now: Instant,
    pub events: Vec<Event>,
    pub server_received: Vec<Vec<u8>>,
    pub replies: Vec<Vec<u8>>,
    pub drops: Vec<DropReason>,
    /// ClientHello fragments the acceptor kept in its pool.
    pub pending: usize,
    /// ACKs the acceptor sent for pending hellos (PoolTuning::ack_requests).
    pub acks: Vec<Vec<u8>>,
    pub peer: ClientAddress,
}

impl Pair {
    pub fn new(config: Arc<ServerConfig>, client: ClientConfig) -> Self {
        Self::with_acceptor(acceptor(config), client)
    }

    pub fn with_acceptor(acceptor: Acceptor, client: ClientConfig) -> Self {
        Pair::with_client(acceptor, TestClient::new(provider(), client))
    }
}

impl Pair<TestClient12> {
    /// A DTLS 1.2 client against `config`.
    pub fn new12(config: Arc<ServerConfig>, client: Client12Config) -> Self {
        Pair::with_client(acceptor(config), TestClient12::new(provider(), client))
    }
}

impl<C: PeerClient> Pair<C> {
    pub fn with_client(acceptor: Acceptor, client: C) -> Self {
        Self {
            acceptor,
            client,
            conn: None,
            now: Instant::now(),
            events: Vec::new(),
            server_received: Vec::new(),
            replies: Vec::new(),
            drops: Vec::new(),
            pending: 0,
            acks: Vec::new(),
            peer: client_address(),
        }
    }

    /// Delivers one datagram from the client to the server side.
    pub fn deliver(&mut self, mut d: Vec<u8>) {
        let now = self.now;
        let route = Acceptor::route(&d, self.conn.as_deref());
        if route == Route::Connection {
            let conn = self.conn.as_mut().unwrap();
            let got: Vec<Vec<u8>> = conn
                .handle_datagram(now, &mut d)
                .map(<[u8]>::to_vec)
                .collect();
            self.server_received.extend(got);
        } else {
            let mut out = vec![0u8; 2048];
            // RFC 9147 §5.11: a ClientHello for an address with a connection
            // must prove the address before it can replace that connection
            let r = if route == Route::AcceptRequiringCookie {
                self.acceptor
                    .accept_requiring_cookie(now, &self.peer, &d, &mut out)
            } else {
                self.acceptor.accept(now, &self.peer, &d, &mut out)
            };
            match r {
                Accept::Reply(n) => {
                    out.truncate(n);
                    self.replies.push(out);
                }
                Accept::New { conn, hello } => {
                    if route == Route::Accept || hello.may_replace_existing() {
                        self.conn = Some(conn);
                    }
                }
                Accept::Pending => self.pending += 1,
                Accept::PendingAck(n) => {
                    self.pending += 1;
                    out.truncate(n);
                    self.acks.push(out);
                }
                Accept::Drop(r) => self.drops.push(r),
                _ => {}
            }
        }
        if let Some(c) = &mut self.conn {
            while let Some(e) = c.poll_event() {
                self.events.push(e);
            }
        }
    }

    /// Datagrams the server side sends now (replies first).
    pub fn server_output(&mut self) -> Vec<Vec<u8>> {
        let mut v: Vec<Vec<u8>> = core::mem::take(&mut self.acks);
        v.append(&mut self.replies);
        if let Some(c) = &mut self.conn {
            let mut out = vec![0u8; 2048];
            while let Some(n) = c.poll_transmit(self.now, &mut out) {
                v.push(out[..n].to_vec());
            }
            while let Some(e) = c.poll_event() {
                self.events.push(e);
            }
        }
        v
    }

    pub fn client_output(&mut self) -> Vec<Vec<u8>> {
        let mut v = Vec::new();
        // room for a client with a large MTU (the client limits itself)
        let mut out = vec![0u8; 16384];
        while let Some(n) = self.client.poll_transmit(self.now, &mut out) {
            v.push(out[..n].to_vec());
        }
        v
    }

    /// Exchanges datagrams until neither side sends anything.
    pub fn run(&mut self) {
        for _ in 0..100 {
            let c = self.client_output();
            let c_empty = c.is_empty();
            for d in c {
                self.deliver(d);
            }
            let s = self.server_output();
            let s_empty = s.is_empty();
            for mut d in s {
                self.client.handle_datagram(self.now, &mut d);
            }
            if c_empty && s_empty {
                return;
            }
        }
        panic!("no quiescence");
    }

    /// Moves time forward and fires the timers.
    pub fn advance(&mut self, d: Duration) {
        self.now += d;
        if let Some(c) = &mut self.conn
            && c.poll_timeout().is_some_and(|t| t <= self.now)
        {
            c.handle_timeout(self.now);
        }
        if self.client.poll_timeout().is_some_and(|t| t <= self.now) {
            self.client.handle_timeout(self.now);
        }
    }

    pub fn conn(&mut self) -> &mut ServerConnection {
        self.conn.as_mut().expect("no connection")
    }

    pub fn complete(&mut self) -> bool {
        self.events.contains(&Event::HandshakeComplete)
    }

    pub fn failed(&self) -> Option<&dtls13_handshake::Error> {
        self.events.iter().find_map(|e| match e {
            Event::Failed(err) => Some(err),
            _ => None,
        })
    }
}

impl Pair {
    /// Runs until the client has the server's flight and its own final
    /// flight is ready; the final flight is returned, not delivered.
    pub fn until_final_flight(&mut self) -> Vec<Vec<u8>> {
        for _ in 0..3 {
            for d in self.client_output() {
                self.deliver(d);
            }
            for mut d in self.server_output() {
                self.client.handle_datagram(self.now, &mut d);
            }
            if self.client.state == ClientState::WaitAck {
                return self.client_output();
            }
        }
        panic!("client {:?}, server {:?}", self.client.state, self.events);
    }

    /// Delivers what the server sends to the client.
    pub fn server_to_client(&mut self) -> usize {
        let out = self.server_output();
        let n = out.len();
        for mut d in out {
            self.client.handle_datagram(self.now, &mut d);
        }
        n
    }
}

/// A complete handshake in memory; panics if it does not complete.
pub fn connected(config: Arc<ServerConfig>, client: ClientConfig) -> Pair {
    let mut p = Pair::new(config, client);
    p.run();
    assert!(
        p.complete(),
        "events {:?}, client {:?}",
        p.events,
        p.client.state
    );
    assert!(p.client.is_done(), "client {:?}", p.client.state);
    p
}

/// A complete DTLS 1.2 handshake in memory; panics if it does not complete.
pub fn connected12(config: Arc<ServerConfig>, client: Client12Config) -> Pair<TestClient12> {
    let mut p = Pair::new12(config, client);
    p.run();
    assert!(
        p.complete(),
        "events {:?}, client {:?}",
        p.events,
        p.client.state
    );
    assert!(p.client.is_done(), "client {:?}", p.client.state);
    p
}

// ------------------------------------------------------------------ simulator

/// The server side as a simulator endpoint: an acceptor and the
/// connections, keyed by the client's endpoint index, routed as
/// docs/DESIGN.md §4.3 and RFC 9147 §5.11 describe.
pub struct ServerEndpoint {
    pub acceptor: Acceptor,
    pub conns: BTreeMap<usize, Box<ServerConnection>>,
    replies: VecDeque<(usize, Vec<u8>)>,
    pub events: BTreeMap<usize, Vec<Event>>,
    pub received: BTreeMap<usize, Vec<Vec<u8>>>,
    pub drops: Vec<DropReason>,
    /// ClientHello fragments the acceptor kept in its pool.
    pub pending: usize,
    /// Connections the acceptor made, and with which route.
    pub made: Vec<(usize, Route)>,
    /// Echo every application datagram back.
    pub echo: bool,
    /// Datagrams sent per endpoint before its handshake completed.
    pub sent_before_validation: BTreeMap<usize, usize>,
    pub received_bytes: BTreeMap<usize, usize>,
    pub mtu: Option<usize>,
}

impl ServerEndpoint {
    pub fn new(acceptor: Acceptor) -> Self {
        Self {
            acceptor,
            conns: BTreeMap::new(),
            replies: VecDeque::new(),
            events: BTreeMap::new(),
            received: BTreeMap::new(),
            drops: Vec::new(),
            pending: 0,
            made: Vec::new(),
            echo: false,
            sent_before_validation: BTreeMap::new(),
            received_bytes: BTreeMap::new(),
            mtu: None,
        }
    }

    fn drain_events(&mut self, from: usize) {
        if let Some(c) = self.conns.get_mut(&from) {
            let log = self.events.entry(from).or_default();
            while let Some(e) = c.poll_event() {
                log.push(e);
            }
        }
    }

    pub fn complete(&self, i: usize) -> bool {
        self.events
            .get(&i)
            .is_some_and(|v| v.contains(&Event::HandshakeComplete))
    }

    pub fn failure(&self, i: usize) -> Option<&dtls13_handshake::Error> {
        self.events.get(&i)?.iter().find_map(|e| match e {
            Event::Failed(err) => Some(err),
            _ => None,
        })
    }
}

impl Endpoint for ServerEndpoint {
    fn handle_datagram(&mut self, now: Instant, from: usize, d: &mut [u8]) {
        *self.received_bytes.entry(from).or_default() += d.len();
        let route = Acceptor::route(d, self.conns.get(&from).map(|c| &**c));
        if route == Route::Connection {
            let echo = self.echo;
            let c = self.conns.get_mut(&from).unwrap();
            let got: Vec<Vec<u8>> = c.handle_datagram(now, d).map(<[u8]>::to_vec).collect();
            for g in &got {
                if echo {
                    // any record (application data is not limited by the MTU)
                    let mut out = vec![0u8; dtls13_handshake::MAX_RECORD_LEN];
                    if let Ok(n) = c.send(now, g, &mut out) {
                        out.truncate(n);
                        self.replies.push_back((from, out));
                    }
                }
            }
            self.received.entry(from).or_default().extend(got);
        } else {
            let mut out = vec![0u8; 2048];
            // RFC 9147 §5.11: an address with a connection must prove itself
            // (a cookie) before a new association replaces the old one
            let existing = route == Route::AcceptRequiringCookie;
            let r = if existing {
                self.acceptor
                    .accept_requiring_cookie(now, &addr(from), d, &mut out)
            } else {
                self.acceptor.accept(now, &addr(from), d, &mut out)
            };
            match r {
                Accept::Reply(n) => {
                    out.truncate(n);
                    self.replies.push_back((from, out));
                }
                Accept::New { mut conn, hello } => {
                    self.made.push((from, route));
                    if let Some(m) = self.mtu {
                        conn.set_mtu(m);
                    }
                    // a new association replaces the old one only once its
                    // address is validated (always so here, through
                    // accept_requiring_cookie)
                    if !existing || hello.may_replace_existing() {
                        self.conns.insert(from, conn);
                    }
                }
                Accept::Pending => self.pending += 1,
                Accept::Drop(r) => self.drops.push(r),
                _ => {}
            }
        }
        self.drain_events(from);
    }

    fn poll_transmit(&mut self, now: Instant, out: &mut [u8]) -> Option<(usize, usize)> {
        if let Some((to, d)) = self.replies.pop_front() {
            out[..d.len()].copy_from_slice(&d);
            return Some((d.len(), to));
        }
        let keys: Vec<usize> = self.conns.keys().copied().collect();
        for k in keys {
            let c = self.conns.get_mut(&k).unwrap();
            if let Some(n) = c.poll_transmit(now, out) {
                if c.is_handshaking() {
                    *self.sent_before_validation.entry(k).or_default() += n;
                }
                self.drain_events(k);
                return Some((n, k));
            }
            self.drain_events(k);
        }
        None
    }

    fn poll_timeout(&self) -> Option<Instant> {
        self.conns.values().filter_map(|c| c.poll_timeout()).min()
    }

    fn handle_timeout(&mut self, now: Instant) {
        let keys: Vec<usize> = self.conns.keys().copied().collect();
        for k in keys {
            let c = self.conns.get_mut(&k).unwrap();
            if c.poll_timeout().is_some_and(|t| t <= now) {
                c.handle_timeout(now);
            }
            self.drain_events(k);
        }
    }
}

/// A test client as a simulator endpoint, talking to endpoint `server`.
pub struct ClientEndpoint<C: PeerClient = TestClient> {
    pub client: C,
    pub server: usize,
    /// Application datagrams to send once connected.
    pub to_send: VecDeque<Vec<u8>>,
}

impl<C: PeerClient> ClientEndpoint<C> {
    pub fn new(client: C, server: usize) -> Self {
        Self {
            client,
            server,
            to_send: VecDeque::new(),
        }
    }
}

impl<C: PeerClient> Endpoint for ClientEndpoint<C> {
    fn handle_datagram(&mut self, now: Instant, _from: usize, d: &mut [u8]) {
        self.client.handle_datagram(now, d);
    }

    fn poll_transmit(&mut self, now: Instant, out: &mut [u8]) -> Option<(usize, usize)> {
        if let Some(n) = self.client.poll_transmit(now, out) {
            return Some((n, self.server));
        }
        if self.client.is_done()
            && let Some(d) = self.to_send.pop_front()
        {
            if let Some(n) = self.client.send(&d, out) {
                return Some((n, self.server));
            }
            self.to_send.push_front(d);
        }
        None
    }

    fn poll_timeout(&self) -> Option<Instant> {
        self.client.poll_timeout()
    }

    fn handle_timeout(&mut self, now: Instant) {
        self.client.handle_timeout(now);
    }
}

// ------------------------------------------------------------------ parsing

/// The unprotected records of a datagram: content type, epoch, sequence
/// number and fragment.
pub fn plain_records(d: &[u8]) -> Vec<(dtls13_codec::ContentType, u16, u64, Vec<u8>)> {
    dtls13_codec::records(d)
        .filter_map(|r| match r.ok()? {
            dtls13_codec::RawRecord::Plaintext(p) => Some((
                p.content_type,
                p.epoch,
                p.sequence_number,
                p.fragment.to_vec(),
            )),
            _ => None,
        })
        .collect()
}

/// The alert of a datagram holding one unprotected alert record.
pub fn plain_alert(d: &[u8]) -> Option<dtls13_codec::AlertDescription> {
    use dtls13_codec::Decode;
    let recs = plain_records(d);
    let (ct, _, _, body) = recs.first()?;
    if *ct != dtls13_codec::ContentType::ALERT {
        return None;
    }
    Some(dtls13_codec::Alert::decode_exact(body).ok()?.description)
}

/// The first handshake fragment of a datagram's first unprotected record:
/// record sequence number, message_seq, msg_type and body (if complete).
pub fn plain_handshake(d: &[u8]) -> Option<(u64, u16, dtls13_codec::HandshakeType, Vec<u8>)> {
    let recs = plain_records(d);
    let (ct, _, seq, body) = recs.first()?;
    if *ct != dtls13_codec::ContentType::HANDSHAKE {
        return None;
    }
    let f = dtls13_codec::handshake_fragments(body).next()?.ok()?;
    Some((*seq, f.message_seq, f.msg_type, f.fragment.to_vec()))
}

/// The first datagram a fresh client sends (its ClientHello1).
pub fn client_hello1(config: ClientConfig) -> (TestClient, Vec<u8>) {
    let mut c = TestClient::new(provider(), config);
    let mut out = vec![0u8; 4096];
    let n = c.poll_transmit(Instant::now(), &mut out).unwrap();
    out.truncate(n);
    (c, out)
}
