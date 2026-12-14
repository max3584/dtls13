//! The DTLS 1.2 server and the test DTLS 1.2 client over the deterministic
//! network simulator (`dtls13-sim`, docs/DESIGN.md §9.2): loss,
//! duplication, reordering, a changing path MTU and forged unprotected
//! datagrams (which during a DTLS 1.2 handshake can mimic every message the
//! client sends before its Finished), over many seeds, half with a client
//! certificate.
//!
//! `SIM_SEED=<n>` runs one seed, `SIM_DTLS12_SEEDS=<n>` sets how many seeds
//! run (default 500).

// the DTLS 1.2 server is behind the `dtls12` feature (on by default)
#![cfg(feature = "dtls12")]

mod common;

use std::sync::Arc;
use std::time::Duration;

use common::*;
use dtls13::cert::{CertifiedKey, WebPkiClientVerifier};
use dtls13::codec::{ContentType, DtlsVersion, HandshakeFragment, HandshakeType, NamedGroup};
use dtls13::crypto::PrivateKeyDer;
use dtls13::fragment::TimerConfig;
use dtls13::server::{Acceptor, CookiePolicy, ServerConfig};
use dtls13_sim::{Endpoint, LinkConfig, Rng, Sim};

const SERVER: usize = 0;

#[derive(Clone, Debug)]
struct Scenario {
    loss: f64,
    duplicate: f64,
    jitter: Duration,
    mtu_changes: bool,
    forge: bool,
    mtu: usize,
    client_auth: bool,
    group: NamedGroup,
}

impl Scenario {
    fn from_seed(seed: u64) -> Self {
        let mut r = Rng::new(seed ^ 0x12_5eed);
        Self {
            loss: [0.0, 0.1, 0.3, 0.5][r.below(4) as usize],
            duplicate: [0.0, 0.1, 0.3][r.below(3) as usize],
            jitter: Duration::from_millis([0, 20, 300][r.below(3) as usize]),
            mtu_changes: r.chance(0.3),
            forge: r.chance(0.5),
            mtu: [1200, 600, 300][r.below(3) as usize],
            client_auth: r.chance(0.5),
            group: [
                NamedGroup::X25519,
                NamedGroup::SECP256R1,
                NamedGroup::SECP384R1,
            ][r.below(3) as usize],
        }
    }
}

fn patient_timer() -> TimerConfig {
    let mut t = TimerConfig::default();
    t.max = Duration::from_secs(4);
    t.max_retransmissions = 40;
    t
}

fn server_for(sim: &Sim, sc: &Scenario, key: &str) -> ServerEndpoint {
    let mut b = ServerConfig::builder()
        .with_single_cert(server_key(key))
        .with_groups(&[sc.group])
        .with_time_provider(Arc::new(SimTime(sim.clock())))
        .with_mtu(sc.mtu)
        .with_timer(patient_timer())
        .with_handshake_timeout(Duration::from_secs(600));
    if sc.client_auth {
        let roots = vec![cert("root-p256"), cert("root-ed25519")];
        b = b.with_client_cert_verifier(Arc::new(
            WebPkiClientVerifier::builder(roots, provider())
                .build()
                .unwrap(),
        ));
    }
    let acceptor = Acceptor::with_config(
        Arc::new(b.build().unwrap()),
        CookiePolicy::Always(cookie_keys()),
    )
    .with_time_provider(Arc::new(SimTime(sim.clock())));
    let mut s = ServerEndpoint::new(acceptor);
    s.echo = true;
    s
}

fn client_for(sc: &Scenario) -> ClientEndpoint<TestClient12> {
    let mut cfg = Client12Config::new();
    cfg.timer = patient_timer();
    cfg.mtu = sc.mtu;
    cfg.expect_sentinel = Some(true);
    if sc.client_auth {
        let key = fixture("client-ed25519.key.der");
        cfg.client_cert = Some(Arc::new(
            CertifiedKey::from_der(
                vec![cert("client-ed25519")],
                PrivateKeyDer::Pkcs8(&key),
                &*provider(),
            )
            .unwrap(),
        ));
    }
    ClientEndpoint::new(TestClient12::new(provider(), cfg), SERVER)
}

/// Forged unprotected datagrams towards the server: fragments of every
/// message of the client's flight (Certificate, ClientKeyExchange,
/// CertificateVerify, Finished) at the message_seq it uses, complete or
/// not; ChangeCipherSpec; alerts; garbage in epoch 1; ClientHello
/// fragments of other lengths. None of them may end the connection or keep
/// the handshake from completing.
fn forgeries(
    rng: &mut Rng,
    _at: Duration,
    _from: usize,
    to: usize,
    _d: &[u8],
) -> Vec<(Duration, Vec<u8>)> {
    if to != SERVER || !rng.chance(0.4) {
        return Vec::new();
    }
    let mut out = Vec::new();
    for _ in 0..rng.range_inclusive(1, 3) {
        let delay = rng.duration_up_to(Duration::from_millis(50));
        let mut body = vec![0u8; rng.range_inclusive(0, 120) as usize];
        rng.fill(&mut body);
        let d = match rng.below(5) {
            0 => {
                let t = [
                    HandshakeType::CERTIFICATE,
                    HandshakeType::CLIENT_KEY_EXCHANGE,
                    HandshakeType::CERTIFICATE_VERIFY,
                    HandshakeType::FINISHED,
                ][rng.below(4) as usize];
                // the client's flight starts at message_seq 2
                let seq = 2 + rng.below(4) as u16;
                let complete = rng.chance(0.5);
                let len = if complete {
                    body.len() as u32
                } else {
                    body.len() as u32 + rng.below(100) as u32
                };
                let off = rng.below(u64::from(len - body.len() as u32 + 1)) as u32;
                let f = HandshakeFragment {
                    msg_type: t,
                    length: len,
                    message_seq: seq,
                    fragment_offset: off,
                    fragment: &body,
                };
                let f = dtls13::codec::Encode::encode_to_vec(&f).unwrap();
                client12::forged_plaintext(ContentType::HANDSHAKE, rng.below(50), &f)
            }
            1 => client12::forged_plaintext(ContentType::CHANGE_CIPHER_SPEC, rng.below(50), &[1]),
            2 => {
                let desc = rng.below(256) as u8;
                client12::forged_plaintext(ContentType::ALERT, rng.below(50), &[2, desc])
            }
            3 => {
                // a ClientHello fragment of a hello of another length
                let len = 4000 + body.len() as u32;
                let f = HandshakeFragment {
                    msg_type: HandshakeType::CLIENT_HELLO,
                    length: len,
                    message_seq: rng.below(2) as u16,
                    fragment_offset: 0,
                    fragment: &body,
                };
                let f = dtls13::codec::Encode::encode_to_vec(&f).unwrap();
                client12::forged_plaintext(ContentType::HANDSHAKE, rng.below(50), &f)
            }
            _ => {
                // a DTLS 1.2 record of epoch 1 with garbage
                let ct = [22u8, 23, 21][rng.below(3) as usize];
                let mut d = vec![ct, 0xfe, 0xfd, 0, 1, 0, 0, 0, 0, 0, rng.below(50) as u8];
                d.extend((body.len() as u16 + 24).to_be_bytes());
                d.extend(&body);
                d.extend([0u8; 24]);
                d
            }
        };
        out.push((delay, d));
    }
    out
}

fn run_seed(seed: u64, key: &str) -> Result<(Duration, u64), String> {
    let sc = Scenario::from_seed(seed);
    let mut sim = Sim::new(seed, 2);
    let mut link = LinkConfig::default()
        .with_loss(sc.loss)
        .with_duplicate(sc.duplicate)
        .with_delay(Duration::from_millis(10))
        .with_jitter(sc.jitter);
    if sc.mtu_changes {
        link = link
            .with_mtu(1200)
            .with_mtu_change(Duration::from_millis(500), Some(480))
            .with_mtu_change(Duration::from_secs(3), Some(900));
    }
    sim.set_links(0, 1, link);
    if sc.forge {
        sim.set_interceptor(Box::new(forgeries));
    }
    let mut server = server_for(&sim, &sc, key);
    let mut client = client_for(&sc);
    let limit = Duration::from_secs(600);
    let mut last_mtu = None;
    let mut pinged_at = None;
    loop {
        if sim.elapsed() > limit {
            return Err(format!(
                "{sc:?}: time limit; client {:?}, server {:?}",
                client.client.state, server.events
            ));
        }
        let mtu = sim.link(SERVER, 1).mtu_at(sim.elapsed());
        if mtu != last_mtu {
            last_mtu = mtu;
            let m = mtu.unwrap_or(sc.mtu).min(sc.mtu);
            client.client.config.mtu = m;
            server.mtu = Some(m);
            for c in server.conns.values_mut() {
                c.set_mtu(m);
            }
        }
        if let Some(e) = server.failure(1) {
            return Err(format!(
                "{sc:?}: server failed {e:?}; client {:?}",
                client.client.state
            ));
        }
        if client.client.is_failed() {
            return Err(format!("{sc:?}: client failed {:?}", client.client.state));
        }
        if server.complete(1) && client.client.is_done() {
            if !client.client.received.is_empty() {
                break;
            }
            if pinged_at.is_none_or(|t: Duration| sim.elapsed() >= t + Duration::from_millis(200)) {
                pinged_at = Some(sim.elapsed());
                client.to_send.push_back(b"ping".to_vec());
            }
        }
        let mut eps: [&mut dyn Endpoint; 2] = [&mut server, &mut client];
        if !sim.step(&mut eps) {
            let t = sim.elapsed() + Duration::from_millis(100);
            sim.advance_to(t);
        }
    }
    assert_eq!(client.client.received[0], b"ping");
    let conn = &server.conns[&1];
    assert_eq!(conn.negotiated().version, DtlsVersion::Dtls12);
    assert_eq!(conn.negotiated().group, sc.group);
    assert_eq!(conn.peer_certificates().is_some(), sc.client_auth);
    assert_eq!(server.conns.len(), 1);
    Ok((sim.elapsed(), sim.trace().digest()))
}

fn seeds() -> Vec<u64> {
    match std::env::var("SIM_SEED") {
        Ok(s) => vec![s.parse().unwrap()],
        Err(_) => {
            let n: u64 = std::env::var("SIM_DTLS12_SEEDS")
                .ok()
                .and_then(|s| s.parse().ok())
                .unwrap_or(500);
            (0..n).collect()
        }
    }
}

#[test]
fn dtls12_handshakes_complete_over_bad_networks() {
    let seeds = seeds();
    let mut failures = Vec::new();
    for &seed in &seeds {
        if let Err(e) = run_seed(seed, "server-p256") {
            failures.push(format!("seed {seed}: {e}"));
        }
    }
    assert!(
        failures.is_empty(),
        "{} of {} failed:\n{}",
        failures.len(),
        seeds.len(),
        failures.join("\n")
    );
}

#[test]
fn a_dtls12_seed_replays_exactly() {
    // Ed25519 signatures have one length, so the trace is the same twice
    for seed in [1, 8, 42, 77] {
        let a = run_seed(seed, "server-ed25519").unwrap();
        let b = run_seed(seed, "server-ed25519").unwrap();
        assert_eq!(a, b, "seed {seed}");
    }
}
