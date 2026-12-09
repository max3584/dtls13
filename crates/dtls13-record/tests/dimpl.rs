//! Known answers from dimpl 0.9.0 (MIT / Apache-2.0), an independent DTLS
//! 1.3 and 1.2 implementation.
//!
//! The captures are dtls13-keys' `tests/vectors/dimpl-0.9.0_*.txt`
//! (handshakes between a dimpl client and a dimpl server, with the ECDHE
//! shared secret; see that directory's README). From the shared secret and
//! the recorded datagrams, the keys come from dtls13-keys, and then every
//! datagram goes through a receiving record layer per direction:
//!
//! - every protected record must open (DTLS 1.3: the epoch from two bits,
//!   the record number mask, the sequence number from 8 or 16 bits, the
//!   padding; DTLS 1.2: the explicit nonce and the additional data), with
//!   no record refused, and the application data must be what dimpl sent;
//! - every record is sealed again by a sending layer with the same keys,
//!   sequence number, header form and padding, and must come out byte for
//!   byte as dimpl sent it (AEAD and mask are deterministic).

mod common;

use std::collections::{HashMap, HashSet};

use common::*;
use dtls13_codec::{
    ClientHello, ContentType, Decode, HandshakeType, ServerHello, handshake_fragments,
};
use dtls13_crypto::{HashOutput, SharedSecret, Tls13Suite};
use dtls13_keys::*;
use dtls13_record::*;

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
enum Dir {
    C2s,
    S2c,
}

const DIRS: [Dir; 2] = [Dir::C2s, Dir::S2c];

struct Capture {
    shared: SharedSecret,
    app: HashMap<Dir, Vec<Vec<u8>>>,
    datagrams: Vec<(Dir, Vec<u8>)>,
}

/// The `name = value` blocks of a vector file of dtls13-keys.
fn blocks(name: &str) -> Vec<Vec<(String, String)>> {
    let path = format!(
        "{}/../dtls13-keys/tests/vectors/{name}",
        env!("CARGO_MANIFEST_DIR")
    );
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path}: {e}"));
    text.split("\n\n")
        .map(|b| {
            b.lines()
                .filter(|l| !l.starts_with('#'))
                .filter_map(|l| l.split_once(" ="))
                .map(|(k, v)| (k.trim().to_string(), v.trim().to_string()))
                .collect::<Vec<_>>()
        })
        .filter(|b| !b.is_empty())
        .collect()
}

fn capture(name: &str) -> Capture {
    let b = blocks(name);
    let get = |blk: &[(String, String)], k: &str| -> Vec<Vec<u8>> {
        blk.iter()
            .filter(|(n, _)| n == k)
            .map(|(_, v)| hex(v))
            .collect()
    };
    let mut app = HashMap::new();
    app.insert(Dir::C2s, get(&b[1], "app_c2s"));
    app.insert(Dir::S2c, get(&b[2], "app_s2c"));
    let datagrams = b[3..]
        .iter()
        .map(|blk| {
            let dir = match blk[0].1.as_str() {
                "c2s" => Dir::C2s,
                "s2c" => Dir::S2c,
                d => panic!("{d}"),
            };
            (dir, get(blk, "datagram").remove(0))
        })
        .collect();
    Capture {
        shared: SharedSecret::new(&get(&b[0], "shared_secret")[0]).unwrap(),
        app,
        datagrams,
    }
}

/// A message being reassembled: its type, its bytes, which bytes arrived.
type Partial = (HandshakeType, Vec<u8>, Vec<bool>);

/// Reassembles handshake messages per direction; each message_seq is
/// delivered once.
#[derive(Default)]
struct Reassembly {
    done: HashSet<(Dir, u16)>,
    partial: HashMap<(Dir, u16), Partial>,
}

impl Reassembly {
    fn push(&mut self, dir: Dir, body: &[u8]) -> Vec<(HandshakeType, u16, Vec<u8>)> {
        let mut out = Vec::new();
        for f in handshake_fragments(body) {
            let f = f.unwrap();
            let key = (dir, f.message_seq);
            if self.done.contains(&key) {
                continue;
            }
            let len = f.length as usize;
            let e = self
                .partial
                .entry(key)
                .or_insert_with(|| (f.msg_type, vec![0; len], vec![false; len]));
            let at = f.fragment_offset as usize;
            e.1[at..at + f.fragment.len()].copy_from_slice(f.fragment);
            e.2[at..at + f.fragment.len()].fill(true);
            if e.2.iter().all(|&b| b) {
                let (t, body, _) = self.partial.remove(&key).unwrap();
                self.done.insert(key);
                out.push((t, f.message_seq, body));
            }
        }
        out
    }
}

/// Seals `opened` again with `tx` and compares with the original bytes.
/// Returns whether a comparison was possible (sequence numbers only move
/// forward, and old write epochs are dropped).
fn reseal13(tx: &mut RecordLayer13, original: &[u8], o: &Opened, content: &[u8]) -> bool {
    if tx.advance_write_seq(o.epoch, o.seq).is_err() {
        return false;
    }
    let mut out = vec![0u8; original.len() + 64];
    let sealed = if o.epoch == 0 {
        tx.seal_plaintext(o.content_type, content, &mut out)
    } else {
        let first = original[0];
        let mut opts = SealOptions::default().with_padding(o.padding);
        if first & 0x08 == 0 {
            opts = opts.with_short_sequence();
        }
        if first & 0x04 == 0 {
            opts = opts.without_length();
        }
        tx.seal(o.epoch, o.content_type, content, &opts, &mut out)
    };
    let s = sealed.unwrap();
    assert_eq!((s.epoch, s.seq), (o.epoch, o.seq));
    assert_eq!(
        to_hex(&out[..s.len]),
        to_hex(original),
        "resealed record {}/{}",
        o.epoch,
        o.seq
    );
    true
}

fn check_dtls13(name: &str) {
    let cap = capture(name);
    let mut reassembly = Reassembly::default();
    let mut hello: Vec<(HandshakeType, Vec<u8>)> = Vec::new();
    let mut transcript: Option<Transcript> = None;
    let mut schedule: Option<HandshakeSchedule> = None;
    let mut suite: Option<&'static Tls13Suite> = None;
    let mut rx: HashMap<Dir, RecordLayer13> = HashMap::new();
    let mut tx: HashMap<Dir, RecordLayer13> = HashMap::new();
    let mut app_secret: HashMap<Dir, TrafficSecret> = HashMap::new();
    let mut app_seen: HashMap<Dir, Vec<Vec<u8>>> = HashMap::new();
    let (mut protected, mut plain, mut resealed) = (0, 0, 0);
    let mut short_seq = 0;
    let mut max_epoch: HashMap<Dir, u64> = HashMap::new();
    // epoch 0 needs no keys; any suite will do until the ServerHello
    let placeholder = suite13(0x1301);
    for d in DIRS {
        rx.insert(
            d,
            RecordLayer13::new(placeholder, RecordConfig::default()).unwrap(),
        );
        tx.insert(
            d,
            RecordLayer13::new(placeholder, RecordConfig::default()).unwrap(),
        );
    }

    for (dir, datagram) in &cap.datagrams {
        let dir = *dir;
        let original = datagram.clone();
        let mut buf = datagram.clone();
        let mut cursor = DatagramCursor::new();
        while let Some(r) = rx.get_mut(&dir).unwrap().open_next(&mut buf, &mut cursor) {
            let o = r.unwrap_or_else(|e| panic!("{name}: a {dir:?} record was refused: {e}"));
            let content = buf[o.plaintext.clone()].to_vec();
            let rec = &original[o.record.clone()];
            if o.epoch == 0 {
                plain += 1;
            } else {
                protected += 1;
                short_seq += usize::from(rec[0] & 0x08 == 0);
                let m = max_epoch.entry(dir).or_default();
                *m = (*m).max(o.epoch);
            }
            if reseal13(tx.get_mut(&dir).unwrap(), rec, &o, &content) {
                resealed += 1;
            }
            match o.content_type {
                ContentType::HANDSHAKE => {}
                ContentType::APPLICATION_DATA => {
                    assert!(o.epoch >= 3);
                    app_seen.entry(dir).or_default().push(content);
                    continue;
                }
                ContentType::ACK | ContentType::ALERT => continue,
                other => panic!("{name}: {other:?}"),
            }
            for (msg_type, _, body) in reassembly.push(dir, &content) {
                let Some(t) = transcript.as_mut() else {
                    hello.push((msg_type, body.clone()));
                    if msg_type != HandshakeType::SERVER_HELLO {
                        continue;
                    }
                    let sh = ServerHello::decode_exact(&body).unwrap();
                    if sh.is_hello_retry_request() {
                        continue;
                    }
                    let s = suite13(sh.cipher_suite.0);
                    suite = Some(s);
                    let mut t = Transcript::new(s);
                    t.add(HandshakeType::CLIENT_HELLO, &hello[0].1).unwrap();
                    t.add_hello_retry_request(&hello[1].1).unwrap();
                    for (ty, b) in &hello[2..] {
                        t.add(*ty, b).unwrap();
                    }
                    let (sched, hs) = KeySchedule::new(s, LabelPrefix::DTLS13)
                        .unwrap()
                        .into_handshake(&cap.shared, &t.current())
                        .unwrap();
                    // the real suite from here on, keeping the epoch 0
                    // sequence numbers of the sending layers
                    for (d, mut secret) in [(Dir::C2s, hs.client), (Dir::S2c, hs.server)] {
                        let mut r = RecordLayer13::new(s, RecordConfig::default()).unwrap();
                        r.install_read(secret.read_keys().unwrap()).unwrap();
                        rx.insert(d, r);
                        let mut w = RecordLayer13::new(s, RecordConfig::default()).unwrap();
                        let next0 = tx[&d].write_usage(0).map_or(0, |u| u.sealed);
                        w.advance_write_seq(0, next0).unwrap();
                        w.install_write(secret.write_keys().unwrap()).unwrap();
                        tx.insert(d, w);
                    }
                    schedule = Some(sched);
                    transcript = Some(t);
                    continue;
                };
                match msg_type {
                    HandshakeType::FINISHED => {
                        t.add(msg_type, &body).unwrap();
                        if dir == Dir::S2c {
                            let (app, _) = schedule
                                .take()
                                .unwrap()
                                .into_application(&t.current())
                                .unwrap();
                            for (d, mut secret) in [(Dir::C2s, app.client), (Dir::S2c, app.server)]
                            {
                                tx.get_mut(&d)
                                    .unwrap()
                                    .install_write(secret.write_keys().unwrap())
                                    .unwrap();
                                app_secret.insert(d, secret);
                            }
                            // the client reads the server's epoch 3 now
                            // (epoch 2 is in use); the server reads the
                            // client's epoch 3 only once the client's
                            // epoch 2 is in use, that is at its Finished
                            let r = rx.get_mut(&Dir::S2c).unwrap();
                            r.install_read(app_secret[&Dir::S2c].read_keys().unwrap())
                                .unwrap();
                            let early = rx.get_mut(&Dir::C2s).unwrap();
                            let e = early.install_read(app_secret[&Dir::C2s].read_keys().unwrap());
                            assert_eq!(
                                e,
                                Err(RecordError::Misuse(dtls13_record::Misuse::TooManyEpochs))
                            );
                        } else {
                            rx.get_mut(&Dir::C2s)
                                .unwrap()
                                .install_read(app_secret[&Dir::C2s].read_keys().unwrap())
                                .unwrap();
                        }
                    }
                    HandshakeType::KEY_UPDATE => {
                        // the sender's next records are in the next epoch
                        // (RFC 9147 §8)
                        let r = rx.get_mut(&dir).unwrap();
                        let current = app_secret.remove(&dir).unwrap();
                        if current.epoch() > o.epoch {
                            // a second KeyUpdate in the same epoch, before
                            // the first was used (dimpl does that, see the
                            // vectors' README): the layer refuses a second
                            // waiting epoch
                            assert!(r.has_waiting_read_epoch());
                            let copy = TrafficSecret::dangerous_from_secret(
                                current.suite(),
                                current.prefix(),
                                current.dangerous_secret().clone(),
                                current.epoch(),
                            )
                            .unwrap();
                            let beyond = copy.into_next().unwrap().read_keys().unwrap();
                            assert_eq!(
                                r.install_read(beyond),
                                Err(RecordError::Misuse(dtls13_record::Misuse::TooManyEpochs)),
                                "{name}"
                            );
                            app_secret.insert(dir, current);
                            continue;
                        }
                        let mut next = current.into_next().unwrap();
                        r.install_read(next.read_keys().unwrap()).unwrap();
                        tx.get_mut(&dir)
                            .unwrap()
                            .install_write(next.write_keys().unwrap())
                            .unwrap();
                        app_secret.insert(dir, next);
                    }
                    _ => t.add(msg_type, &body).unwrap(),
                }
            }
        }
        assert_eq!(cursor.offset(), datagram.len(), "{name}: whole datagram");
    }
    assert!(suite.is_some());
    assert!(protected > 10, "{name}: {protected} protected records");
    assert_eq!(resealed, protected + plain, "{name}: every record resealed");
    for d in DIRS {
        assert_eq!(
            app_seen.get(&d).cloned().unwrap_or_default(),
            cap.app[&d],
            "{name}: {d:?} data"
        );
    }
    assert!(
        max_epoch[&Dir::C2s] >= 5 && max_epoch[&Dir::S2c] >= 6,
        "{name}: {max_epoch:?}"
    );
    eprintln!(
        "{name}: {protected} protected and {plain} plaintext records opened and resealed ({short_seq} with 8-bit sequence numbers)"
    );
}

#[test]
fn dtls13_aes_128_gcm() {
    check_dtls13("dimpl-0.9.0_dtls13_aes128.txt");
}

#[test]
fn dtls13_aes_256_gcm_sha384() {
    check_dtls13("dimpl-0.9.0_dtls13_aes256.txt");
}

#[test]
fn dtls13_chacha20_poly1305() {
    check_dtls13("dimpl-0.9.0_dtls13_chacha20.txt");
}

fn check_dtls12(name: &str) {
    let cap = capture(name);
    let mut reassembly = Reassembly::default();
    let mut buffered: Vec<(Side, HandshakeType, u16, Vec<u8>)> = Vec::new();
    let mut transcript: Option<Transcript12> = None;
    let mut randoms = ([0u8; 32], [0u8; 32]);
    let mut suite: Option<&'static dtls13_crypto::Tls12Suite> = None;
    // the client's layer opens s2c and seals c2s; the server's the reverse
    let mut layers: Option<(RecordLayer12, RecordLayer12)> = None;
    let mut app_seen: HashMap<Dir, Vec<Vec<u8>>> = HashMap::new();
    let (mut protected, mut resealed, mut other_nonce) = (0, 0, 0);
    let fresh = || RecordLayer12::new(suite12(0xc02b), RecordConfig::default()).unwrap();
    let (mut client0, mut server0) = (fresh(), fresh());

    for (dir, datagram) in &cap.datagrams {
        let dir = *dir;
        let original = datagram.clone();
        let mut buf = datagram.clone();
        let mut cursor = DatagramCursor::new();
        loop {
            let (client, server) = match layers.as_mut() {
                Some((c, s)) => (c, s),
                None => (&mut client0, &mut server0),
            };
            let (reader, writer) = match dir {
                Dir::C2s => (server, client),
                Dir::S2c => (client, server),
            };
            let Some(r) = reader.open_next(&mut buf, &mut cursor) else {
                break;
            };
            let o = r.unwrap_or_else(|e| panic!("{name}: a {dir:?} record was refused: {e}"));
            let content = buf[o.plaintext.clone()].to_vec();
            let rec = &original[o.record.clone()];
            if o.content_type == ContentType::CHANGE_CIPHER_SPEC {
                continue;
            }
            if o.epoch == 1 {
                protected += 1;
                // reseal: the explicit nonce is ours (epoch || seq); dimpl
                // may choose another (RFC 5288 §3 allows any unique value)
                let explicit = writer.suite().explicit_nonce_len();
                let theirs = &rec[13..13 + explicit];
                let ours = ((1u64 << 48) | o.seq).to_be_bytes();
                if explicit == 0 || theirs == ours {
                    if writer.advance_write_seq(1, o.seq).is_ok() {
                        let mut out = vec![0u8; rec.len() + 32];
                        let s = writer.seal(o.content_type, &content, &mut out).unwrap();
                        assert_eq!(
                            to_hex(&out[..s.len]),
                            to_hex(rec),
                            "{name}: resealed {}",
                            o.seq
                        );
                        resealed += 1;
                    }
                } else {
                    other_nonce += 1;
                }
            }
            match o.content_type {
                ContentType::HANDSHAKE => {}
                ContentType::APPLICATION_DATA => {
                    assert_eq!(o.epoch, 1);
                    app_seen.entry(dir).or_default().push(content);
                    continue;
                }
                ContentType::ALERT => continue,
                other => panic!("{name}: {other:?}"),
            }
            for (msg_type, seq, body) in reassembly.push(dir, &content) {
                let sender = if dir == Dir::C2s {
                    Side::Client
                } else {
                    Side::Server
                };
                if msg_type == HandshakeType::HELLO_VERIFY_REQUEST {
                    buffered.clear();
                    continue;
                }
                let Some(t) = transcript.as_mut() else {
                    buffered.push((sender, msg_type, seq, body.clone()));
                    if msg_type != HandshakeType::SERVER_HELLO {
                        continue;
                    }
                    let ch = ClientHello::decode_exact(&buffered[0].3).unwrap();
                    let sh = ServerHello::decode_exact(&body).unwrap();
                    randoms = (ch.random, sh.random);
                    let s = suite12(sh.cipher_suite.0);
                    suite = Some(s);
                    let mut t = Transcript12::new(s);
                    for (from, ty, q, b) in buffered.drain(..) {
                        t.add(from, ty, q, &b).unwrap();
                    }
                    transcript = Some(t);
                    continue;
                };
                t.add(sender, msg_type, seq, &body).unwrap();
                if msg_type == HandshakeType::CLIENT_KEY_EXCHANGE {
                    // RFC 7627 §3: the session hash through the
                    // ClientKeyExchange; the keys are needed for the next
                    // record of this same datagram (the Finished)
                    let hash: HashOutput = t.current();
                    let s = suite.unwrap();
                    let (cr, sr) = &randoms;
                    let mut c = RecordLayer12::new(s, RecordConfig::default()).unwrap();
                    let mut v = RecordLayer12::new(s, RecordConfig::default()).unwrap();
                    for (layer, side) in [(&mut c, Side::Client), (&mut v, Side::Server)] {
                        let mut ms = MasterSecret12::extended(s, &cap.shared, &hash).unwrap();
                        layer
                            .install_keys(ms.key_block(side, cr, sr).unwrap())
                            .unwrap();
                    }
                    layers = Some((c, v));
                }
            }
        }
        assert_eq!(cursor.offset(), datagram.len(), "{name}: whole datagram");
    }
    assert!(protected >= 4, "{name}: {protected}");
    assert_eq!(resealed + other_nonce, protected, "{name}");
    if suite.unwrap().explicit_nonce_len() == 0 {
        assert_eq!(resealed, protected, "{name}: every record resealed");
    } else {
        // dimpl draws its AES-GCM explicit nonces at random (RFC 5288 §3
        // allows any value used once), so its records open only if the
        // layer takes the nonce from the record, which this checks; they
        // cannot be resealed with this layer's epoch || seq
        assert_eq!(other_nonce, protected, "{name}");
    }
    for d in DIRS {
        assert_eq!(
            app_seen.get(&d).cloned().unwrap_or_default(),
            cap.app[&d],
            "{name}: {d:?} data"
        );
    }
    eprintln!(
        "{name}: {protected} protected records opened, {resealed} resealed ({other_nonce} with another explicit nonce)"
    );
}

#[test]
fn dtls12_aes_128_gcm() {
    check_dtls12("dimpl-0.9.0_dtls12_aes128.txt");
}

#[test]
fn dtls12_aes_256_gcm_sha384() {
    check_dtls12("dimpl-0.9.0_dtls12_aes256.txt");
}

#[test]
fn dtls12_chacha20_poly1305() {
    check_dtls12("dimpl-0.9.0_dtls12_chacha20.txt");
}
