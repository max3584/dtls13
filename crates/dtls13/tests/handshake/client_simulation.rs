//! The library's client against the library's server over the
//! deterministic network simulator (`dtls13-sim`): loss, duplication,
//! reordering, a changing path MTU, and forged unprotected datagrams in
//! both directions. Towards the client the forgeries are what a blind
//! attacker who knows the addresses can send: ServerHellos and
//! HelloRetryRequests of its own (whole or in fragments), handshake
//! fragments of every type, alerts, ACKs and garbage. None of them may end
//! or stall the handshake (docs/DESIGN.md §3.12, "As implemented (M13)").
//! A third of the seeds run DTLS 1.2 (a DTLS 1.2-only server): their
//! forger also sends HelloVerifyRequests, DTLS 1.2 ServerHellos and pieces
//! of the rest of flight 4 (Certificate, ServerKeyExchange,
//! CertificateRequest, ServerHelloDone).
//! Half the forging seeds have an adaptive forger, which times its forged
//! ServerHellos and HelloRetryRequests around each genuine one (racing it
//! and filling the gap before its next records). Every run completes and
//! echoes data; a share of them also updates keys both ways under loss.
//!
//! Half the forging seeds add a steady trickle of ServerHello pieces of
//! new lengths (about 100 a second).
//!
//! `SIM_SEED=<n>` runs one seed, `SIM_CLIENT_SEEDS=<n>` sets how many
//! (default 300).

mod common;

use std::sync::Arc;
use std::time::{Duration, Instant};

use common::real_client::*;
use common::*;
use dtls13::codec::{
    CipherSuite, ContentType, DtlsVersion, Encode, Extension, Extensions, HandshakeFragment,
    HandshakeType, KeyShareEntry, NamedGroup, ProtocolVersion, ServerHello,
};
use dtls13::fragment::TimerConfig;
use dtls13::server::{Acceptor, CookiePolicy, Error, Event, KeyUpdateDirection, ServerConfig};
use dtls13_sim::{Endpoint, LinkConfig, Rng, Sim};

const SERVER: usize = 0;
const CLIENT: usize = 1;

#[derive(Clone, Debug)]
struct Scenario {
    loss: f64,
    duplicate: f64,
    jitter: Duration,
    mtu_changes: bool,
    forge: bool,
    /// The forger reacts to the timing of the genuine datagrams.
    adaptive: bool,
    mtu: usize,
    hybrid: bool,
    key_updates: bool,
    /// On top of the forgeries, a steady trickle of ServerHello pieces,
    /// each claiming a new length (the re-review of the M13 pull request).
    trickle: bool,
    /// A DTLS 1.2-only server.
    dtls12: bool,
}

impl Scenario {
    fn from_seed(seed: u64) -> Self {
        let mut r = Rng::new(seed ^ 0xc11e);
        let hybrid = r.chance(0.5);
        let mtu = [1200, 600, 300][r.below(3) as usize];
        let mut loss = [0.0, 0.1, 0.3, 0.5][r.below(4) as usize];
        if hybrid && mtu < 1200 && loss >= 0.5 {
            // see simulation.rs: a hello in many fragments at 50 % loss
            // rarely arrives whole, with any stack
            loss = 0.3;
        }
        let mut sc = Self {
            loss,
            duplicate: [0.0, 0.1, 0.3][r.below(3) as usize],
            jitter: Duration::from_millis([0, 20, 300][r.below(3) as usize]),
            mtu_changes: r.chance(0.3),
            forge: r.chance(0.5),
            adaptive: r.chance(0.5),
            mtu,
            hybrid,
            key_updates: r.chance(0.3),
            trickle: r.chance(0.5),
            dtls12: r.chance(0.33) && cfg!(feature = "dtls12"),
        };
        if sc.dtls12 && sc.hybrid {
            // the DTLS 1.2 server answers a hello in fragments (the hybrid
            // share) only once a retransmission of it arrives whole, for
            // ClientHello1 and ClientHello2 (`DropReason::RetryBuffered`):
            // with six fragments (MTU 300) a third lost rarely leaves one
            sc.loss = sc.loss.min(if sc.mtu < 1200 { 0.1 } else { 0.3 });
        }
        sc
    }
}

fn patient_timer() -> TimerConfig {
    let mut t = TimerConfig::default();
    t.max = Duration::from_secs(4);
    t.max_retransmissions = 40;
    t
}

fn server(sim: &Sim, sc: &Scenario) -> ServerEndpoint {
    let mtu = sc.mtu;
    let builder = ServerConfig::builder()
        .with_single_cert(full_key("server-p384"))
        .with_groups(&[
            NamedGroup::X25519_MLKEM768,
            NamedGroup::X25519,
            NamedGroup::SECP256R1,
        ])
        .with_time_provider(Arc::new(SimTime(sim.clock())))
        .with_mtu(mtu)
        .with_timer(patient_timer())
        .with_handshake_timeout(Duration::from_secs(600));
    // the default versions otherwise (DTLS 1.3, and 1.2 with the feature)
    let builder = if sc.dtls12 {
        builder.with_versions(&[DtlsVersion::Dtls12])
    } else {
        builder
    };
    let config = Arc::new(builder.build().unwrap());
    let acceptor = Acceptor::with_config(config, CookiePolicy::Always(cookie_keys()))
        .with_time_provider(Arc::new(SimTime(sim.clock())));
    let mut s = ServerEndpoint::new(acceptor);
    s.echo = true;
    s
}

fn client(sim: &Sim, sc: &Scenario, now: Instant) -> ClientEndpoint<RealClient> {
    let mut groups = if sc.hybrid {
        vec![NamedGroup::X25519_MLKEM768, NamedGroup::X25519]
    } else {
        vec![NamedGroup::X25519, NamedGroup::SECP256R1]
    };
    if sc.dtls12 {
        // RFC 8422 §5.1: the curve of the server's ECDSA certificate
        groups.push(NamedGroup::SECP384R1);
    }
    let config = Arc::new(
        real_builder()
            .with_groups(&groups)
            .with_mtu(sc.mtu)
            .with_timer(patient_timer())
            .with_handshake_timeout(Duration::from_secs(600))
            .with_time_provider(Arc::new(SimTime(sim.clock())))
            .build()
            .unwrap(),
    );
    ClientEndpoint::new(RealClient::new(config, "localhost", now), SERVER)
}

/// An unprotected record with one handshake fragment.
fn record(t: HandshakeType, seq: u16, len: u32, off: u32, body: &[u8], rseq: u64) -> Vec<u8> {
    let f = HandshakeFragment {
        msg_type: t,
        length: len,
        message_seq: seq,
        fragment_offset: off,
        fragment: body,
    }
    .encode_to_vec()
    .unwrap();
    let mut buf = vec![0u8; f.len() + 13];
    let n = common::client::plaintext(ContentType::HANDSHAKE, rseq, &f, &mut buf);
    buf.truncate(n);
    buf
}

/// A forged ServerHello or HelloRetryRequest body: X25519 or the hybrid
/// group with a share of the forger's own.
fn forged_hello(rng: &mut Rng) -> Vec<u8> {
    let suite = [
        CipherSuite::TLS_AES_128_GCM_SHA256,
        CipherSuite::TLS_AES_256_GCM_SHA384,
    ][rng.below(2) as usize];
    if rng.chance(0.3) {
        let mut cookie = vec![0u8; rng.range_inclusive(1, 80) as usize];
        rng.fill(&mut cookie);
        return ServerHello {
            legacy_version: ProtocolVersion::DTLS1_2,
            random: dtls13::codec::HELLO_RETRY_REQUEST_RANDOM,
            legacy_session_id_echo: &[],
            cipher_suite: suite,
            legacy_compression_method: 0,
            extensions: Some(Extensions::new(&[
                Extension::SelectedVersion(ProtocolVersion::DTLS1_3),
                Extension::Cookie(&cookie),
            ])),
        }
        .encode_to_vec()
        .unwrap();
    }
    let group = [NamedGroup::X25519, NamedGroup::X25519_MLKEM768][rng.below(2) as usize];
    let mut share = vec![0u8; group.server_share_len().unwrap_or(32)];
    rng.fill(&mut share);
    let mut random = [0u8; 32];
    rng.fill(&mut random);
    ServerHello {
        legacy_version: ProtocolVersion::DTLS1_2,
        random,
        legacy_session_id_echo: &[],
        cipher_suite: suite,
        legacy_compression_method: 0,
        extensions: Some(Extensions::new(&[
            Extension::SelectedVersion(ProtocolVersion::DTLS1_3),
            Extension::KeyShareServer(KeyShareEntry {
                group,
                key_exchange: &share,
            }),
        ])),
    }
    .encode_to_vec()
    .unwrap()
}

/// Forged unprotected datagrams, both ways.
fn forgeries(
    rng: &mut Rng,
    _at: Duration,
    _from: usize,
    to: usize,
    _d: &[u8],
) -> Vec<(Duration, Vec<u8>)> {
    if !rng.chance(0.4) {
        return Vec::new();
    }
    let mut out = Vec::new();
    for _ in 0..rng.range_inclusive(1, 3) {
        let delay = rng.duration_up_to(Duration::from_millis(50));
        let mut body = vec![0u8; rng.range_inclusive(0, 200) as usize];
        rng.fill(&mut body);
        let rseq = rng.below(50);
        let d = match rng.below(6) {
            // the forger's own ServerHello or HelloRetryRequest, at
            // message_seq 0 or 1, whole or a piece of it
            0 | 1 if to == CLIENT => {
                let hello = forged_hello(rng);
                let seq = rng.below(2) as u16;
                if rng.chance(0.5) {
                    record(
                        HandshakeType::SERVER_HELLO,
                        seq,
                        hello.len() as u32,
                        0,
                        &hello,
                        rseq,
                    )
                } else {
                    // a piece of a forged message, claiming another length
                    // than the genuine ServerHello's (the genuine length is
                    // the residual risk of every unprotected message in
                    // fragments, docs/DESIGN.md §3.8 and §7.2: a forged
                    // piece that fills a missing range spoils that copy,
                    // and only a copy without forged pieces completes)
                    let cut = rng.below(hello.len() as u64) as usize;
                    let end = (cut + rng.range_inclusive(1, 300) as usize).min(hello.len());
                    let length = hello.len() as u32 + 1 + rng.below(3000) as u32;
                    record(
                        HandshakeType::SERVER_HELLO,
                        seq,
                        length,
                        cut as u32,
                        &hello[cut..end],
                        rseq,
                    )
                }
            }
            2 => {
                let t = [
                    HandshakeType::FINISHED,
                    HandshakeType::CERTIFICATE,
                    HandshakeType::ENCRYPTED_EXTENSIONS,
                    HandshakeType::SERVER_HELLO,
                    HandshakeType::KEY_UPDATE,
                ][rng.below(5) as usize];
                let seq = rng.below(6) as u16;
                let len = body.len() as u32 + rng.below(100) as u32;
                let off = rng.below(u64::from(len - body.len() as u32 + 1)) as u32;
                record(t, seq, len, off, &body, rseq)
            }
            3 => {
                let mut buf = vec![0u8; 15];
                let desc = rng.below(256) as u8;
                common::client::plaintext(ContentType::ALERT, rseq, &[2, desc], &mut buf);
                buf
            }
            4 => {
                let mut ack = vec![0u8, 16];
                ack.extend((0..16).map(|_| rng.below(4) as u8));
                let mut buf = vec![0u8; ack.len() + 13];
                let n = common::client::plaintext(ContentType::ACK, rseq, &ack, &mut buf);
                buf.truncate(n);
                buf
            }
            _ => {
                // a unified header of epoch 2 or 3 with garbage
                let mut d = vec![0x2c | rng.below(4) as u8, 0, rng.below(256) as u8];
                d.extend((body.len() as u16 + 20).to_be_bytes());
                d.extend(&body);
                d.extend([0u8; 20]);
                d
            }
        };
        out.push((delay, d));
    }
    out
}

/// A forged DTLS 1.2 ServerHello body: a random of the forger's own (it
/// cannot know the server's, which the ServerKeyExchange signs), the
/// extensions the client asks for.
fn forged_hello12(rng: &mut Rng) -> Vec<u8> {
    let mut random = [0u8; 32];
    rng.fill(&mut random);
    ServerHello {
        legacy_version: ProtocolVersion::DTLS1_2,
        random,
        legacy_session_id_echo: &[],
        cipher_suite: CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
        legacy_compression_method: 0,
        extensions: Some(Extensions::new(&[
            Extension::RenegotiationInfo(&[]),
            Extension::ExtendedMasterSecret,
            Extension::EcPointFormats(&[0]),
        ])),
    }
    .encode_to_vec()
    .unwrap()
}

/// DTLS 1.2 forgeries towards the client: HelloVerifyRequests, ServerHellos
/// at message_seq 0 and 1, and whole or partial messages of the rest of
/// flight 4 with random bytes (the forger cannot sign). `adaptive`: behind
/// each of the server's ServerHello datagrams, at once.
fn forgeries12(rng: &mut Rng, to: usize, d: &[u8], adaptive: bool) -> Vec<(Duration, Vec<u8>)> {
    if to != CLIENT {
        return Vec::new();
    }
    let count = if adaptive && hello_kinds(d).1 {
        rng.range_inclusive(1, 6)
    } else if rng.chance(0.3) {
        rng.range_inclusive(1, 2)
    } else {
        0
    };
    let mut out = Vec::new();
    for _ in 0..count {
        let delay = if adaptive {
            Duration::from_micros(rng.below(12_000))
        } else {
            rng.duration_up_to(Duration::from_millis(50))
        };
        let rseq = rng.below(50);
        let d = match rng.below(4) {
            0 => {
                let mut cookie = vec![0u8; rng.range_inclusive(1, 32) as usize];
                rng.fill(&mut cookie);
                let hvr = dtls13::codec::HelloVerifyRequest {
                    server_version: ProtocolVersion::DTLS1_0,
                    cookie: &cookie,
                }
                .encode_to_vec()
                .unwrap();
                record(
                    HandshakeType::HELLO_VERIFY_REQUEST,
                    0,
                    hvr.len() as u32,
                    0,
                    &hvr,
                    rseq,
                )
            }
            1 => {
                let sh = forged_hello12(rng);
                let seq = rng.below(2) as u16;
                record(
                    HandshakeType::SERVER_HELLO,
                    seq,
                    sh.len() as u32,
                    0,
                    &sh,
                    rseq,
                )
            }
            _ => {
                let t = [
                    HandshakeType::CERTIFICATE,
                    HandshakeType::SERVER_KEY_EXCHANGE,
                    HandshakeType::CERTIFICATE_REQUEST,
                    HandshakeType::SERVER_HELLO_DONE,
                ][rng.below(4) as usize];
                let seq = rng.range_inclusive(1, 5) as u16;
                let mut body = vec![0u8; rng.below(150) as usize];
                rng.fill(&mut body);
                if t == HandshakeType::SERVER_HELLO_DONE {
                    body.clear();
                }
                let len = body.len() as u32 + rng.below(50) as u32;
                let off = rng.below(u64::from(len - body.len() as u32 + 1)) as u32;
                record(t, seq, len, off, &body, rseq)
            }
        };
        out.push((delay, d));
    }
    out
}

/// A steady trickle towards the client: behind every datagram, five
/// ServerHello pieces 10 ms apart, each at message_seq 0 or 1 and claiming
/// a length of its own (about 100 pieces a second while the handshake
/// runs): with a table that refused newcomers while it was fresh, the
/// genuine ServerHello in pieces never found a place.
fn trickle_of_pieces(rng: &mut Rng, to: usize) -> Vec<(Duration, Vec<u8>)> {
    if to != CLIENT {
        return Vec::new();
    }
    (0..5u64)
        .map(|i| {
            let mut body = vec![0u8; 100];
            rng.fill(&mut body);
            let length = 200 + rng.below(3000) as u32;
            let seq = rng.below(2) as u16;
            (
                Duration::from_millis(10 * i),
                record(
                    HandshakeType::SERVER_HELLO,
                    seq,
                    length,
                    0,
                    &body,
                    rng.below(50),
                ),
            )
        })
        .collect()
}

/// Whether an epoch-0 handshake datagram carries a ClientHello piece, and
/// a ServerHello or HelloRetryRequest piece.
fn hello_kinds(d: &[u8]) -> (bool, bool) {
    let mut kinds = (false, false);
    for (ct, epoch, _, frag) in plain_records(d) {
        if ct != ContentType::HANDSHAKE || epoch != 0 {
            continue;
        }
        for f in dtls13::codec::handshake_fragments(&frag).flatten() {
            if f.msg_type == HandshakeType::CLIENT_HELLO {
                kinds.0 = true;
            }
            if f.msg_type == HandshakeType::SERVER_HELLO {
                kinds.1 = true;
            }
        }
    }
    kinds
}

/// A forger that sees when the genuine datagrams go (not what they hold:
/// it knows neither the key shares nor any key) and answers at once.
/// Behind every datagram of the server's that carries a ServerHello or
/// HelloRetryRequest piece it sends one to six forged ServerHellos and
/// HelloRetryRequests (whole, at message_seq 0 and 1, of the hybrid and
/// classical groups) timed from just before it to just after it: they
/// skip the link's 10 ms, so some race ahead of the genuine message and
/// some fall into the gap before its next records. On top, the random
/// forgeries of [`forgeries`].
fn adaptive_forgeries(
    rng: &mut Rng,
    at: Duration,
    from: usize,
    to: usize,
    d: &[u8],
) -> Vec<(Duration, Vec<u8>)> {
    let mut out = forgeries(rng, at, from, to, d);
    if to == CLIENT && hello_kinds(d).1 {
        for _ in 0..rng.range_inclusive(1, 6) {
            let hello = forged_hello(rng);
            let seq = rng.below(2) as u16;
            out.push((
                Duration::from_micros(rng.below(12_000)),
                record(
                    HandshakeType::SERVER_HELLO,
                    seq,
                    hello.len() as u32,
                    0,
                    &hello,
                    rng.below(50),
                ),
            ));
        }
    }
    out
}

fn run_seed(seed: u64) -> Result<Duration, String> {
    let sc = Scenario::from_seed(seed);
    let mut sim = Sim::with_unix_start(seed, 2, NOW_UNIX);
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
    sim.set_links(SERVER, CLIENT, link);
    let (adaptive, trickle, dtls12) = (sc.adaptive, sc.trickle, sc.dtls12);
    if sc.forge {
        sim.set_interceptor(Box::new(move |r, at, f, t, d| {
            let mut out = if adaptive {
                adaptive_forgeries(r, at, f, t, d)
            } else {
                forgeries(r, at, f, t, d)
            };
            if dtls12 {
                out.extend(forgeries12(r, t, d, adaptive));
            }
            if trickle {
                out.extend(trickle_of_pieces(r, t));
            }
            out
        }));
    }
    let mut server = server(&sim, &sc);
    let mut client = client(&sim, &sc, sim.now());
    let limit = Duration::from_secs(900);
    let mut restarts = 0;
    let mut last_mtu = None;
    let mut pinged_at = None;
    // DTLS 1.2 has no KeyUpdate
    let mut updates_left = if sc.key_updates && !sc.dtls12 { 4 } else { 0 };
    let mut updated_at: Option<Duration> = None;
    loop {
        if sim.elapsed() > limit {
            return Err(format!(
                "{sc:?}: time limit; client {}, server {:?}",
                client.client.describe(),
                server.events
            ));
        }
        let mtu = sim.link(SERVER, CLIENT).mtu_at(sim.elapsed());
        if mtu != last_mtu {
            last_mtu = mtu;
            let m = mtu.unwrap_or(sc.mtu).min(sc.mtu);
            client.client.conn.set_mtu(m);
            server.mtu = Some(m);
            for c in server.conns.values_mut() {
                c.set_mtu(m);
            }
        }
        if let Some(e) = server.failure(CLIENT) {
            return Err(format!(
                "{sc:?}: server failed {e:?}; client {}",
                client.client.describe()
            ));
        }
        if let Some(e) = client.client.failure().cloned() {
            // a ClientHello2 whose cookie expired during a long run of
            // losses gets illegal_parameter, unprotected, which the client
            // reports when it gives up; the application starts again
            // (RFC 9147 §5.1)
            let expired = e
                == Error::AlertReceived(dtls13::codec::AlertDescription::ILLEGAL_PARAMETER)
                && !server.complete(CLIENT);
            if expired && restarts < 2 {
                restarts += 1;
                client = self::client(&sim, &sc, sim.now());
                continue;
            }
            return Err(format!(
                "{sc:?}: client failed {e:?} at {:?}: {}; server made {:?}, drops {:?}, events {:?}, stats {:?}",
                sim.elapsed(),
                client.client.describe(),
                server.made,
                server.drops,
                server.events,
                server.conns.values().map(|c| c.stats()).collect::<Vec<_>>()
            ));
        }
        let done = server.complete(CLIENT) && client.client.is_done();
        if done && updates_left > 0 {
            // KeyUpdates, alternately, once the previous one settled
            let ready = updated_at.is_none_or(|t| sim.elapsed() >= t + Duration::from_secs(20));
            if ready {
                let now = sim.now();
                let ok = if updates_left % 2 == 0 {
                    client
                        .client
                        .conn
                        .key_update(now, updates_left == 4)
                        .is_ok()
                } else {
                    server
                        .conns
                        .get_mut(&CLIENT)
                        .unwrap()
                        .key_update(now, updates_left == 3)
                        .is_ok()
                };
                if ok {
                    updates_left -= 1;
                    updated_at = Some(sim.elapsed());
                }
            }
        }
        if done && updates_left == 0 {
            let settled = updated_at.is_none_or(|t| sim.elapsed() >= t + Duration::from_secs(20));
            if !client.client.received.is_empty() && settled {
                break;
            }
            if pinged_at.is_none_or(|t: Duration| sim.elapsed() >= t + Duration::from_millis(200)) {
                pinged_at = Some(sim.elapsed());
                client.client.received.clear();
                client.to_send.push_back(b"ping".to_vec());
            }
        }
        let mut eps: [&mut dyn Endpoint; 2] = [&mut server, &mut client];
        if !sim.step(&mut eps) {
            let t = sim.elapsed() + Duration::from_millis(100);
            sim.advance_to(t);
        }
    }
    let version = client.client.conn.version();
    let want = if sc.dtls12 {
        DtlsVersion::Dtls12
    } else {
        DtlsVersion::Dtls13
    };
    if version != want {
        return Err(format!("{sc:?}: negotiated {version:?}"));
    }
    if sc.key_updates && !sc.dtls12 {
        let sent = client
            .client
            .events
            .iter()
            .filter(|e| {
                matches!(
                    e,
                    Event::KeyUpdated {
                        direction: KeyUpdateDirection::Sending,
                        ..
                    }
                )
            })
            .count();
        if sent < 2 {
            return Err(format!(
                "{sc:?}: {sent} client key updates: {:?}",
                client.client.events
            ));
        }
    }
    if sc.hybrid && !sc.dtls12 {
        let g = client.client.conn.negotiated().unwrap().group;
        if g != NamedGroup::X25519_MLKEM768 {
            return Err(format!("{sc:?}: negotiated {g:?}"));
        }
    }
    Ok(sim.elapsed())
}

#[test]
fn client_handshakes_complete_over_bad_networks_and_forgeries() {
    let seeds: Vec<u64> = match std::env::var("SIM_SEED") {
        Ok(s) => vec![s.parse().unwrap()],
        Err(_) => {
            let n: u64 = std::env::var("SIM_CLIENT_SEEDS")
                .ok()
                .and_then(|s| s.parse().ok())
                .unwrap_or(300);
            (0..n).collect()
        }
    };
    let mut failures = Vec::new();
    for &seed in &seeds {
        if let Err(e) = run_seed(seed) {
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
