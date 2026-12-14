//! `Acceptor::validate` and `ValidatedHello::build`: the cheap, stateless
//! part of accepting a client (the cookie, the parsing, the negotiation)
//! apart from the expensive part (the key exchange, the signature, the
//! connection), so that an embedder's admission checks come before any
//! public-key operation. A provider that counts its key exchanges and
//! signatures shows that none happens before `build`.
//!
//! That `validate` + `build` gives the same datagrams as `accept`, byte
//! for byte, is shown by replaying every OpenSSL recording through them
//! (`recorded.rs`).

mod common;

use std::cell::Cell;
use std::sync::Arc;
use std::time::{Duration, Instant};

use common::*;
use dtls13::cert::CertifiedKey;
use dtls13::codec::{DtlsVersion, NamedGroup, SignatureScheme};
use dtls13::crypto::{
    CryptoError, CryptoProvider, Hash, HashAlgorithm, Hkdf, Hmac, Kem, KemAlgorithm, KxAccepted,
    KxError, KxGroup, KxPending, PrivateKeyDer, SignatureVerifier, SigningKey, Tls12Suite,
    Tls13Suite,
};
use dtls13::server::{Accept, Acceptor, CookiePolicy, Event, ServerConfig, ValidatedHello};

thread_local! {
    /// Key exchanges (server side) and signatures made on this thread.
    static KX: Cell<usize> = const { Cell::new(0) };
    static SIGN: Cell<usize> = const { Cell::new(0) };
}

fn expensive() -> (usize, usize) {
    (KX.with(Cell::get), SIGN.with(Cell::get))
}

#[derive(Debug)]
struct CountingGroup(&'static dyn KxGroup);

impl KxGroup for CountingGroup {
    fn name(&self) -> NamedGroup {
        self.0.name()
    }
    fn accept(&self, client_share: &[u8]) -> Result<KxAccepted, KxError> {
        KX.with(|c| c.set(c.get() + 1));
        self.0.accept(client_share)
    }
    fn start(&self) -> Result<Box<dyn KxPending>, CryptoError> {
        KX.with(|c| c.set(c.get() + 1));
        self.0.start()
    }
}

#[derive(Debug)]
struct CountingSigner(Arc<dyn SigningKey>);

impl SigningKey for CountingSigner {
    fn scheme(&self) -> SignatureScheme {
        self.0.scheme()
    }
    fn public_key(&self) -> &[u8] {
        self.0.public_key()
    }
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, CryptoError> {
        SIGN.with(|c| c.set(c.get() + 1));
        self.0.sign(message)
    }
}

/// aws-lc-rs with counting key exchange groups.
#[derive(Debug)]
struct Counting {
    inner: Arc<dyn CryptoProvider>,
    groups: Vec<&'static dyn KxGroup>,
}

impl Counting {
    fn new() -> Arc<Self> {
        let inner = provider();
        let groups = inner
            .kx_groups()
            .iter()
            .map(|g| &*Box::leak(Box::new(CountingGroup(*g))) as &'static dyn KxGroup)
            .collect();
        Arc::new(Self { inner, groups })
    }
}

impl CryptoProvider for Counting {
    fn tls13_cipher_suites(&self) -> &[&'static Tls13Suite] {
        self.inner.tls13_cipher_suites()
    }
    fn tls12_cipher_suites(&self) -> &[&'static Tls12Suite] {
        self.inner.tls12_cipher_suites()
    }
    fn kx_groups(&self) -> &[&'static dyn KxGroup] {
        &self.groups
    }
    fn kem(&self, alg: KemAlgorithm) -> Option<&'static dyn Kem> {
        self.inner.kem(alg)
    }
    fn hash(&self, alg: HashAlgorithm) -> Option<&'static dyn Hash> {
        self.inner.hash(alg)
    }
    fn hmac(&self, alg: HashAlgorithm) -> Option<&'static dyn Hmac> {
        self.inner.hmac(alg)
    }
    fn hkdf(&self, alg: HashAlgorithm) -> Option<&'static dyn Hkdf> {
        self.inner.hkdf(alg)
    }
    fn signature_verifier(&self) -> &dyn SignatureVerifier {
        self.inner.signature_verifier()
    }
    fn load_signing_key(&self, key: PrivateKeyDer<'_>) -> Result<Arc<dyn SigningKey>, CryptoError> {
        self.inner.load_signing_key(key)
    }
    fn fill_random(&self, out: &mut [u8]) -> Result<(), CryptoError> {
        self.inner.fill_random(out)
    }
    fn ct_eq(&self, a: &[u8], b: &[u8]) -> bool {
        self.inner.ct_eq(a, b)
    }
}

/// A server whose key exchanges and signatures are counted; with the
/// hybrid group first when `hybrid` (an ML-KEM encapsulation per
/// connection).
fn counted_config(hybrid: bool) -> Arc<ServerConfig> {
    let der = fixture("server-p256.key.der");
    let inner = provider()
        .load_signing_key(PrivateKeyDer::Pkcs8(&der))
        .unwrap();
    let key = CertifiedKey::new(
        vec![cert("server-p256"), cert("root-p256")],
        Arc::new(CountingSigner(inner)),
    )
    .unwrap();
    let mut b = ServerConfig::builder_with_provider(Counting::new())
        .with_single_cert(Arc::new(key))
        .with_time_provider(Arc::new(FixedTime(NOW_UNIX)));
    if hybrid {
        b = b.with_groups(&[
            NamedGroup::X25519_MLKEM768,
            NamedGroup::X25519,
            NamedGroup::SECP256R1,
        ]);
    }
    Arc::new(b.build().unwrap())
}

fn validated(r: Accept) -> Box<ValidatedHello> {
    match r {
        Accept::Validated(v) => v,
        other => panic!("{other:?}"),
    }
}

/// A DTLS 1.3 client's ClientHello2 for `a` (after its HelloRetryRequest,
/// asked for through `validate`).
fn client_hello2(a: &mut Acceptor, config: ClientConfig) -> (TestClient, Vec<u8>) {
    let now = Instant::now();
    let (mut c, ch1) = client_hello1(config);
    let mut out = vec![0u8; 4096];
    let Accept::Reply(n) = a.validate(now, &client_address(), &ch1, &mut out) else {
        panic!("no HelloRetryRequest")
    };
    c.handle_datagram(now, &mut out[..n]);
    let mut d = vec![0u8; 4096];
    let len = c.poll_transmit(now, &mut d).unwrap();
    d.truncate(len);
    (c, d)
}

/// Completes the handshake of `client` with the connection built from `v`.
fn finish<C: PeerClient>(acceptor: Acceptor, client: C, v: Box<ValidatedHello>, at: Instant) {
    let mut out = vec![0u8; 4096];
    let validated = v.hello().clone();
    let Accept::New { conn, hello } = v.build(at, &mut out) else {
        panic!("not built")
    };
    assert_eq!(hello, validated);
    let mut p = Pair::with_client(acceptor, client);
    p.now = at;
    p.conn = Some(conn);
    p.run();
    assert!(
        p.events.contains(&Event::HandshakeComplete),
        "{:?}",
        p.events
    );
    assert!(p.client.is_done());
}

#[test]
fn no_key_exchange_or_signature_before_build() {
    for hybrid in [false, true] {
        let mut a = acceptor(counted_config(hybrid));
        let mut cfg = ClientConfig::new();
        if hybrid {
            cfg.groups.insert(0, NamedGroup::X25519_MLKEM768);
            // ClientHello2 in one datagram (the pool's paths: below)
            cfg.mtu = 9000;
        }
        let (c, ch2) = client_hello2(&mut a, cfg);
        let before = expensive();
        let mut out = vec![0u8; 4096];
        let v = validated(a.validate(Instant::now(), &client_address(), &ch2, &mut out));
        assert_eq!(expensive(), before, "validate did public-key work");
        assert_eq!(v.version(), DtlsVersion::Dtls13);
        assert!(v.hello().may_replace_existing());
        assert_eq!(v.peer(), &client_address());
        assert_eq!(Some(v.client_random()), Acceptor::client_hello_random(&ch2));
        assert!(v.memory_usage() > ch2.len() / 2);
        // the build does it: one key exchange, one CertificateVerify
        let before = expensive();
        finish(a, c, v, Instant::now() + Duration::from_millis(5));
        let after = expensive();
        assert_eq!(after.0 - before.0, 1, "key exchanges");
        assert_eq!(after.1 - before.1, 1, "signatures");
    }
}

#[test]
fn resent_client_hello2s_cost_no_public_key_work() {
    // the case that motivated the split: a host with one valid cookie
    // resends its ClientHello2 for the cookie's lifetime; refused by the
    // embedder's admission check, each costs a cookie check and a parse
    let mut a = acceptor(counted_config(true));
    let mut cfg = ClientConfig::new();
    cfg.groups.insert(0, NamedGroup::X25519_MLKEM768);
    cfg.mtu = 9000;
    let (_, ch2) = client_hello2(&mut a, cfg);
    let before = expensive();
    let mut out = vec![0u8; 4096];
    for _ in 0..200 {
        let v = validated(a.validate(Instant::now(), &client_address(), &ch2, &mut out));
        drop(v); // refused: nothing sent, nothing kept
    }
    assert_eq!(expensive(), before);
    // accept, for comparison, does the work every time
    for _ in 0..3 {
        assert!(matches!(
            a.accept(Instant::now(), &client_address(), &ch2, &mut out),
            Accept::New { .. }
        ));
    }
    assert_eq!(expensive().0 - before.0, 3);
}

#[test]
fn requiring_cookie_and_when_needed() {
    // validate_requiring_cookie: a ClientHello1 gets its HelloRetryRequest
    // even under WhenNeeded, and the hello that follows is validated
    let config = counted_config(false);
    let mut a = Acceptor::with_config(config.clone(), CookiePolicy::WhenNeeded(cookie_keys()))
        .with_time_provider(Arc::new(FixedTime(NOW_UNIX)));
    let (_, ch1) = client_hello1(ClientConfig::new());
    let mut out = vec![0u8; 4096];
    let now = Instant::now();
    assert!(matches!(
        a.validate_requiring_cookie(now, &client_address(), &ch1, &mut out),
        Accept::Reply(_)
    ));
    // validate under WhenNeeded: an acceptable share and a small flight
    // need no cookie; the hello is not validated, and still no key
    // exchange happened
    // (padded, RFC 7685, so that three times it holds the flight twice)
    let mut cfg = ClientConfig::new();
    cfg.extra_extensions = vec![(21, vec![0; 1400])];
    cfg.mtu = 9000;
    let (c, ch1) = client_hello1(cfg);
    let before = expensive();
    let v = validated(a.validate(now, &client_address(), &ch1, &mut out));
    assert_eq!(expensive(), before);
    assert!(!v.hello().may_replace_existing());
    finish(a, c, v, now);
}

#[test]
fn a_validated_hello_can_go_to_another_thread() {
    fn send<T: Send + 'static>(_: &T) {}
    let mut a = acceptor(counted_config(false));
    let (c, ch2) = client_hello2(&mut a, ClientConfig::new());
    let mut out = vec![0u8; 4096];
    let v = validated(a.validate(Instant::now(), &client_address(), &ch2, &mut out));
    send(&v);
    // built in another thread, some time later
    let v = std::thread::spawn(move || {
        let mut out = vec![0u8; 4096];
        let r = v.build(Instant::now() + Duration::from_millis(50), &mut out);
        assert!(matches!(r, Accept::New { .. }));
    });
    v.join().unwrap();
    drop(c);
}

#[test]
fn every_other_answer_is_the_same_as_accept() {
    // the HelloRetryRequest, an invalid cookie's alert, drops: the same
    // bytes from validate as from accept
    let config = server_config();
    let mut a = acceptor(config.clone());
    let mut b = acceptor(config);
    let now = Instant::now();
    let (_, ch1) = client_hello1(ClientConfig::new());
    let (mut x, mut y) = (vec![0u8; 4096], vec![0u8; 4096]);
    let (Accept::Reply(n), Accept::Reply(m)) = (
        a.accept(now, &client_address(), &ch1, &mut x),
        b.validate(now, &client_address(), &ch1, &mut y),
    ) else {
        panic!()
    };
    assert_eq!(x[..n], y[..m]);
    // ClientHello2 from another address: illegal_parameter
    let (_, ch2) = client_hello2(&mut a, ClientConfig::new());
    let (Accept::Reply(n), Accept::Reply(m)) = (
        a.accept(now, &addr(7), &ch2, &mut x),
        b.validate(now, &addr(7), &ch2, &mut y),
    ) else {
        panic!()
    };
    assert_eq!(x[..n], y[..m]);
    for junk in [&b""[..], &[0x16, 0xfe, 0xfd][..]] {
        assert!(matches!(
            b.validate(now, &client_address(), junk, &mut y),
            Accept::Drop(_)
        ));
    }
}

#[test]
fn fragmented_hellos_through_the_pool() {
    // a hybrid ClientHello on a small MTU comes in fragments: Pending
    // until whole, as from accept, then the HelloRetryRequest; its
    // ClientHello2, in fragments too, ends in a ValidatedHello
    let config = counted_config(true);
    let mut a = acceptor(config);
    let mut cfg = ClientConfig::new();
    cfg.groups.insert(0, NamedGroup::X25519_MLKEM768);
    cfg.key_shares = vec![NamedGroup::X25519_MLKEM768];
    cfg.mtu = 600;
    let mut c = TestClient::new(provider(), cfg);
    let now = Instant::now();
    let mut out = vec![0u8; 4096];
    let mut d = vec![0u8; 4096];
    let mut pending = 0;
    let mut v = None;
    for _ in 0..3 {
        while let Some(n) = c.poll_transmit(now, &mut d) {
            match a.validate(now, &client_address(), &d[..n], &mut out) {
                Accept::Pending => pending += 1,
                Accept::PendingAck(_) => pending += 1,
                Accept::Reply(m) => c.handle_datagram(now, &mut out[..m]),
                Accept::Validated(h) => v = Some(h),
                other => panic!("{other:?}"),
            }
        }
        if v.is_some() {
            break;
        }
    }
    assert!(pending >= 2, "{pending}");
    let v = v.expect("no ValidatedHello");
    let before = expensive();
    finish(a, c, v, now);
    assert_eq!(expensive().0 - before.0, 1);
}

#[cfg(feature = "dtls12")]
#[test]
fn dtls12_through_the_hello_verify_request() {
    let mut a = acceptor(counted_config(false));
    let mut c = TestClient12::new(provider(), Client12Config::new());
    let now = Instant::now();
    let mut d = vec![0u8; 4096];
    let mut out = vec![0u8; 4096];
    let n = c.poll_transmit(now, &mut d).unwrap();
    let Accept::Reply(m) = a.validate(now, &client_address(), &d[..n], &mut out) else {
        panic!("no HelloVerifyRequest")
    };
    c.handle_datagram(now, &mut out[..m]);
    let n = c.poll_transmit(now, &mut d).unwrap();
    let before = expensive();
    let v = validated(a.validate(now, &client_address(), &d[..n], &mut out));
    assert_eq!(expensive(), before);
    assert_eq!(v.version(), DtlsVersion::Dtls12);
    assert!(v.hello().may_replace_existing());
    // the ServerKeyExchange: one key pair, one signature
    let before = expensive();
    finish(a, c, v, now);
    let after = expensive();
    assert_eq!((after.0 - before.0, after.1 - before.1), (1, 1));
}

#[test]
fn pending_hellos_tell_their_retransmissions_and_their_age() {
    let mut a = acceptor(counted_config(false));
    let (_, ch2) = client_hello2(&mut a, ClientConfig::new());
    let mut out = vec![0u8; 4096];
    let at = Instant::now();
    let v = validated(a.validate(at, &client_address(), &ch2, &mut out));
    assert_eq!(v.validated_at(), at);
    assert!(v.is_retransmission(&ch2));
    // another client's hello (another random) is not
    let (_, other) = client_hello1(ClientConfig::new());
    assert!(!v.is_retransmission(&other));
    assert!(!v.is_retransmission(b"junk"));
    // the rule for another hello from the same address: only a validated
    // one replaces the pending one, and validate_requiring_cookie gives no
    // other kind
    let mut b = Acceptor::with_config(
        counted_config(false),
        CookiePolicy::WhenNeeded(cookie_keys()),
    )
    .with_time_provider(Arc::new(FixedTime(NOW_UNIX)));
    let mut cfg = ClientConfig::new();
    cfg.extra_extensions = vec![(21, vec![0; 1400])];
    cfg.mtu = 9000;
    let (_, spoofed) = client_hello1(cfg);
    let unvalidated = validated(b.validate(at, &client_address(), &spoofed, &mut out));
    assert!(!unvalidated.hello().may_replace_existing());
    assert!(matches!(
        b.validate_requiring_cookie(at, &client_address(), &spoofed, &mut out),
        Accept::Reply(_)
    ));
}
