// Drives a dimpl 0.9.0 client against a dimpl server in memory and records,
// for each run: every datagram, the ECDHE shared secret (through a key
// exchange wrapper around dimpl's own RustCrypto groups), the application
// data sent each way, and the DTLS-SRTP keying material dimpl exports.
//
// The output lets `dtls13::keys` derive the whole key schedule from the
// recorded handshake and check it against dimpl: decrypting every protected
// record, verifying both Finished messages, following KeyUpdates and
// reproducing the exported keying material.
use std::fmt::Write as _;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use dimpl::CryptoError;
use dimpl::crypto::{ActiveKeyExchange, Buf, SupportedKxGroup, rust_crypto};
use dimpl::crypto::{Dtls12CipherSuite, Dtls13CipherSuite, NamedGroup};
use dimpl::{Config, Dtls, DtlsCertificate, Output};

static SECRETS: Mutex<Vec<Vec<u8>>> = Mutex::new(Vec::new());

#[derive(Debug)]
struct LoggingKx(&'static dyn SupportedKxGroup);

#[derive(Debug)]
struct LoggingActive(Box<dyn ActiveKeyExchange>);

impl SupportedKxGroup for LoggingKx {
    fn name(&self) -> NamedGroup {
        self.0.name()
    }
    fn start_exchange(&self, buf: Buf) -> Result<Box<dyn ActiveKeyExchange>, CryptoError> {
        Ok(Box::new(LoggingActive(self.0.start_exchange(buf)?)))
    }
}

impl ActiveKeyExchange for LoggingActive {
    fn pub_key(&self) -> &[u8] {
        self.0.pub_key()
    }
    fn complete(self: Box<Self>, peer_pub: &[u8], out: &mut Buf) -> Result<(), CryptoError> {
        self.0.complete(peer_pub, out)?;
        SECRETS.lock().unwrap().push(out.to_vec());
        Ok(())
    }
    fn group(&self) -> NamedGroup {
        self.0.group()
    }
}

fn provider() -> dimpl::crypto::CryptoProvider {
    let mut p = rust_crypto::default_provider();
    let wrapped: Vec<&'static dyn SupportedKxGroup> = p
        .kx_groups
        .iter()
        .map(|g| &*Box::leak(Box::new(LoggingKx(*g))) as &'static dyn SupportedKxGroup)
        .collect();
    p.kx_groups = Box::leak(wrapped.into_boxed_slice());
    p
}

fn cert() -> DtlsCertificate {
    DtlsCertificate {
        certificate: std::fs::read("cert.der").unwrap(),
        private_key: std::fs::read("key.der").unwrap(),
    }
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

#[derive(Default)]
struct Side {
    km: Option<(Vec<u8>, String)>,
    app: Vec<Vec<u8>>,
}

fn drain(d: &mut Dtls, out: &mut Vec<Vec<u8>>, side: &mut Side) {
    let mut buf = vec![0u8; 8192];
    loop {
        match d.poll_output(&mut buf) {
            Output::Packet(p) => out.push(p.to_vec()),
            Output::Timeout(_) => break,
            Output::KeyingMaterial(km, profile) => side.km = Some((km.to_vec(), profile.to_string())),
            Output::ApplicationData(a) => side.app.push(a.to_vec()),
            _ => {}
        }
    }
}

struct Run {
    log: Vec<(&'static str, Vec<u8>)>,
    client: Side,
    server: Side,
}

fn pump(c: &mut Dtls, s: &mut Dtls, run: &mut Run) {
    for _ in 0..8 {
        let mut to_s = Vec::new();
        drain(c, &mut to_s, &mut run.client);
        let mut to_c = Vec::new();
        for p in to_s {
            run.log.push(("c2s", p.clone()));
            s.handle_packet(&p).unwrap();
        }
        drain(s, &mut to_c, &mut run.server);
        for p in to_c {
            run.log.push(("s2c", p.clone()));
            c.handle_packet(&p).unwrap();
        }
    }
}

fn run(name: &str, title: &str, mut c: Dtls, mut s: Dtls, app_msgs: usize) {
    SECRETS.lock().unwrap().clear();
    let now = Instant::now();
    c.set_active(true);
    c.handle_timeout(now).unwrap();
    s.handle_timeout(now).unwrap();
    let mut r = Run { log: Vec::new(), client: Side::default(), server: Side::default() };
    pump(&mut c, &mut s, &mut r);
    let mut sent_c = Vec::new();
    let mut sent_s = Vec::new();
    for i in 0..app_msgs {
        let m = format!("client to server, message {i}").into_bytes();
        c.send_application_data(&m).unwrap();
        sent_c.push(m);
        pump(&mut c, &mut s, &mut r);
        let m = format!("server to client, message {i}").into_bytes();
        s.send_application_data(&m).unwrap();
        sent_s.push(m);
        pump(&mut c, &mut s, &mut r);
        // let the ACK timers fire
        let t = now + Duration::from_millis(100 * (i as u64 + 1));
        c.handle_timeout(t).unwrap();
        s.handle_timeout(t).unwrap();
        pump(&mut c, &mut s, &mut r);
    }
    assert_eq!(r.server.app, sent_c, "{name}: server did not receive everything");
    assert_eq!(r.client.app, sent_s, "{name}: client did not receive everything");
    let secrets = SECRETS.lock().unwrap().clone();
    assert!(secrets.len() >= 2, "{name}: {} secrets", secrets.len());
    let ss = secrets.last().unwrap().clone();
    assert!(secrets.iter().rev().take(2).all(|s| *s == ss), "{name}: sides disagree");
    let (km, profile) = r.client.km.clone().expect("client keying material");
    assert_eq!(r.server.km.as_ref().unwrap().0, km, "{name}: keying material differs");

    let mut o = String::new();
    writeln!(o, "# {title}").unwrap();
    writeln!(o, "# Recorded with tools/dimpl_keys.rs: a dimpl 0.9.0 client against a dimpl 0.9.0").unwrap();
    writeln!(o, "# server in memory (RustCrypto provider), with the ECDHE shared secret taken").unwrap();
    writeln!(o, "# from a wrapper around dimpl's own key exchange. Every value below was").unwrap();
    writeln!(o, "# produced by dimpl; nothing was computed by dtls13.").unwrap();
    writeln!(o, "#").unwrap();
    writeln!(o, "# shared_secret: the ECDHE shared secret both sides computed").unwrap();
    writeln!(o, "# srtp_profile, keying_material: what dimpl exported for DTLS-SRTP").unwrap();
    writeln!(o, "#   (label EXTRACTOR-dtls_srtp, no context)").unwrap();
    writeln!(o, "# app_c2s, app_s2c: application data plaintexts, in order").unwrap();
    writeln!(o, "# datagram: every datagram in order, with its direction").unwrap();
    writeln!(o).unwrap();
    writeln!(o, "shared_secret = {}", hex(&ss)).unwrap();
    writeln!(o, "srtp_profile = {profile}").unwrap();
    writeln!(o, "keying_material = {}", hex(&km)).unwrap();
    writeln!(o).unwrap();
    for m in &sent_c {
        writeln!(o, "app_c2s = {}", hex(m)).unwrap();
    }
    writeln!(o).unwrap();
    for m in &sent_s {
        writeln!(o, "app_s2c = {}", hex(m)).unwrap();
    }
    for (dir, d) in &r.log {
        writeln!(o).unwrap();
        writeln!(o, "dir = {dir}").unwrap();
        writeln!(o, "datagram = {}", hex(d)).unwrap();
    }
    std::fs::write(format!("out/{name}.txt"), o).unwrap();
    println!("{name}: {} datagrams, {} secrets", r.log.len(), secrets.len());
}

fn main() {
    std::fs::create_dir_all("out").unwrap();
    let now = Instant::now();
    for (tag, suite) in [
        ("aes128", Dtls13CipherSuite::AES_128_GCM_SHA256),
        ("aes256", Dtls13CipherSuite::AES_256_GCM_SHA384),
        ("chacha20", Dtls13CipherSuite::CHACHA20_POLY1305_SHA256),
    ] {
        let cfg = Arc::new(
            Config::builder()
                .with_crypto_provider(provider())
                .dtls13_cipher_suites(&[suite])
                .kx_groups(&[NamedGroup::X25519])
                // a KeyUpdate after every 3 protected records sent
                .aead_encryption_limit(3)
                .build()
                .unwrap(),
        );
        run(
            &format!("dimpl-0.9.0_dtls13_{tag}"),
            &format!("DTLS 1.3, {suite:?}, X25519, HelloRetryRequest with a cookie, KeyUpdates"),
            Dtls::new_13(cfg.clone(), cert(), now),
            Dtls::new_13(cfg, cert(), now),
            6,
        );
    }
    for (tag, suite) in [
        ("aes128", Dtls12CipherSuite::ECDHE_ECDSA_AES128_GCM_SHA256),
        ("aes256", Dtls12CipherSuite::ECDHE_ECDSA_AES256_GCM_SHA384),
        ("chacha20", Dtls12CipherSuite::ECDHE_ECDSA_CHACHA20_POLY1305_SHA256),
    ] {
        let cfg = Arc::new(
            Config::builder()
                .with_crypto_provider(provider())
                .dtls12_cipher_suites(&[suite])
                .kx_groups(&[NamedGroup::X25519])
                .build()
                .unwrap(),
        );
        run(
            &format!("dimpl-0.9.0_dtls12_{tag}"),
            &format!("DTLS 1.2, {suite:?}, X25519, HelloVerifyRequest"),
            Dtls::new_12(cfg.clone(), cert(), now),
            Dtls::new_12(cfg, cert(), now),
            2,
        );
    }
}
