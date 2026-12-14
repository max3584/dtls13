//! Cross-check against dimpl 0.9.0 (MIT / Apache-2.0), an independent DTLS
//! 1.3 and 1.2 implementation.
//!
//! tests/vectors/dimpl-0.9.0_*.txt are handshakes between a dimpl client
//! and a dimpl server, recorded by tests/vectors/tools/dimpl_keys.rs with
//! the ECDHE shared secret, the application data and the DTLS-SRTP keying
//! material dimpl exported. From the shared secret and the recorded
//! messages alone, this crate's key schedule must:
//!
//! - decrypt every protected record (DTLS 1.3: record number decryption
//!   with `sn_key`, then the AEAD; DTLS 1.2: the key block's keys),
//! - verify both Finished messages,
//! - follow every KeyUpdate dimpl made (DTLS 1.3),
//! - recover the application data, and
//! - reproduce dimpl's exported keying material.

mod common;

use std::collections::{HashMap, HashSet};

use common::*;
use dtls13::codec::{
    ClientHello, ContentType, Decode, ExtensionType, HandshakeType, InnerPlaintext, RawRecord,
    ServerHello, UnifiedRecord, handshake_fragments, records as datagram_records,
};
use dtls13::crypto::{SN_SAMPLE_LEN, SharedSecret, TAG_LEN, Tls13Suite};
use dtls13::keys::*;

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
enum Dir {
    C2s,
    S2c,
}

struct Capture {
    shared: SharedSecret,
    keying_material: Vec<u8>,
    app: HashMap<Dir, Vec<Vec<u8>>>,
    datagrams: Vec<(Dir, Vec<u8>)>,
}

fn capture(name: &str) -> Capture {
    let recs = records(name);
    let head = &recs[0];
    let mut app = HashMap::new();
    app.insert(
        Dir::C2s,
        recs[1].all("app_c2s").iter().map(|h| hex(h)).collect(),
    );
    app.insert(
        Dir::S2c,
        recs[2].all("app_s2c").iter().map(|h| hex(h)).collect(),
    );
    let datagrams = recs[3..]
        .iter()
        .map(|r| {
            let dir = match r.str("dir") {
                "c2s" => Dir::C2s,
                "s2c" => Dir::S2c,
                d => panic!("{d}"),
            };
            (dir, r.hex("datagram"))
        })
        .collect();
    Capture {
        shared: SharedSecret::new(&head.hex("shared_secret")).unwrap(),
        keying_material: head.hex("keying_material"),
        app,
        datagrams,
    }
}

/// A message being reassembled: its type, its bytes, which bytes arrived.
type Partial = (HandshakeType, Vec<u8>, Vec<bool>);

/// Reassembles handshake messages per direction; each message_seq is
/// delivered once (retransmissions are dropped).
#[derive(Default)]
struct Reassembly {
    done: HashSet<(Dir, u16)>,
    partial: HashMap<(Dir, u16), Partial>,
}

impl Reassembly {
    fn push(&mut self, dir: Dir, record_body: &[u8]) -> Vec<(HandshakeType, u16, Vec<u8>)> {
        let mut out = Vec::new();
        for f in handshake_fragments(record_body) {
            let f = f.unwrap();
            let key = (dir, f.message_seq);
            if self.done.contains(&key) {
                continue;
            }
            let len = f.length as usize;
            let entry = self
                .partial
                .entry(key)
                .or_insert_with(|| (f.msg_type, vec![0; len], vec![false; len]));
            let at = f.fragment_offset as usize;
            entry.1[at..at + f.fragment.len()].copy_from_slice(f.fragment);
            entry.2[at..at + f.fragment.len()].fill(true);
            if entry.2.iter().all(|&b| b) {
                let (t, body, _) = self.partial.remove(&key).unwrap();
                self.done.insert(key);
                out.push((t, f.message_seq, body));
            }
        }
        out
    }
}

/// The read keys of one direction, by epoch, and the application traffic
/// secret of the newest epoch.
#[derive(Default)]
struct Epochs {
    keys: Vec<ReadKeys>,
    newest: Option<TrafficSecret>,
}

impl Epochs {
    fn install(&mut self, secret: TrafficSecret) {
        self.keys.push(secret.read_keys().unwrap());
        if !secret.is_handshake() {
            self.newest = Some(secret);
        }
    }

    /// Decrypts a DTLS 1.3 record: the record number with the sn_key mask
    /// (RFC 9147 §4.2.3), then the AEAD with the header as additional data
    /// (§4).
    ///
    /// The header carries the low two bits of the epoch, and in DTLS 1.3
    /// the epoch says which key generation protects a record (epoch 3 + N
    /// after N updates, RFC 9147 §6.1). A record that no known epoch
    /// decrypts is in the next one: derive it with `into_next` (RFC 8446
    /// §7.2). Records of older epochs still decrypt (§8).
    fn open(&mut self, rec: &UnifiedRecord<'_>) -> Option<(u64, u64, ContentType, Vec<u8>)> {
        if let Some(opened) = self.open_known(rec) {
            return Some(opened);
        }
        let next = self.newest.take()?.into_next().unwrap();
        assert_eq!(
            next.epoch() & 3,
            u64::from(rec.header.epoch_low),
            "epochs skipped"
        );
        self.install(next);
        self.open_known(rec)
    }

    fn open_known(&self, rec: &UnifiedRecord<'_>) -> Option<(u64, u64, ContentType, Vec<u8>)> {
        let epoch_low = u64::from(rec.header.epoch_low);
        let sample: &[u8; SN_SAMPLE_LEN] = rec.body[..SN_SAMPLE_LEN].try_into().unwrap();
        // newest first; with two bits, epochs 2 and 6 look the same
        for keys in self.keys.iter().rev() {
            if keys.epoch() & 3 != epoch_low {
                continue;
            }
            let mask = keys.sn_mask.mask(sample).unwrap();
            let mut header = rec.header;
            header.sequence = if header.sequence_16bit {
                header.sequence ^ u16::from_be_bytes(mask)
            } else {
                header.sequence ^ u16::from(mask[0])
            };
            // the captures are short: no sequence number reaches 2^8
            let seq = u64::from(header.sequence);
            let mut aad = [0u8; 8];
            let aad = header.aad(rec.body.len(), &mut aad).unwrap();
            let mut buf = rec.body.to_vec();
            if let Ok(pt) = keys.aead.open_in_place(seq, aad, &mut buf) {
                let inner = InnerPlaintext::decode(pt).unwrap();
                return Some((
                    keys.epoch(),
                    seq,
                    inner.content_type,
                    inner.content.to_vec(),
                ));
            }
        }
        None
    }
}

fn check_dtls13(name: &str) {
    let cap = capture(name);
    let provider = provider();
    let mut reassembly = Reassembly::default();
    // messages before the ServerHello, until the suite is known
    let mut hello: Vec<(HandshakeType, Vec<u8>)> = Vec::new();
    let mut transcript: Option<Transcript> = None;
    let mut suite: Option<&'static Tls13Suite> = None;
    let mut schedule: Option<HandshakeSchedule> = None;
    let mut handshake: Option<TrafficSecrets> = None;
    let mut exporter: Option<Exporter> = None;
    let mut read: HashMap<Dir, Epochs> = HashMap::new();
    let mut app_seen: HashMap<Dir, Vec<Vec<u8>>> = HashMap::new();
    let mut finished = HashSet::new();
    let mut key_updates: HashMap<Dir, u64> = HashMap::new();
    let mut max_epoch: HashMap<Dir, u64> = HashMap::new();
    let mut protected = 0;

    for (dir, datagram) in &cap.datagrams {
        let dir = *dir;
        for rec in datagram_records(datagram) {
            let (epoch, content_type, content) = match rec.unwrap() {
                RawRecord::Plaintext(p) => {
                    assert_eq!(p.epoch, 0, "{name}: DTLSPlaintext only in epoch 0");
                    (0, p.content_type, p.fragment.to_vec())
                }
                RawRecord::Unified(u) => {
                    protected += 1;
                    let (epoch, _seq, ct, content) = read
                        .get_mut(&dir)
                        .and_then(|e| e.open(&u))
                        .unwrap_or_else(|| panic!("{name}: a {dir:?} record did not decrypt"));
                    let m = max_epoch.entry(dir).or_default();
                    *m = (*m).max(epoch);
                    (epoch, ct, content)
                }
                other => panic!("{name}: {other:?}"),
            };
            match content_type {
                ContentType::HANDSHAKE => {}
                ContentType::APPLICATION_DATA => {
                    assert!(epoch >= 3, "{name}: application data in epoch {epoch}");
                    app_seen.entry(dir).or_default().push(content);
                    continue;
                }
                ContentType::ACK | ContentType::ALERT => continue,
                other => panic!("{name}: content type {other:?}"),
            }
            for (msg_type, _seq, body) in reassembly.push(dir, &content) {
                let Some(t) = transcript.as_mut() else {
                    // epoch 0: ClientHello1, HelloRetryRequest, ClientHello2, ServerHello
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
                    let types: Vec<_> = hello.iter().map(|(t, _)| *t).collect();
                    assert_eq!(
                        types,
                        [
                            HandshakeType::CLIENT_HELLO,
                            HandshakeType::SERVER_HELLO,
                            HandshakeType::CLIENT_HELLO,
                            HandshakeType::SERVER_HELLO
                        ],
                        "{name}: expected a HelloRetryRequest"
                    );
                    // stateful: message_hash replaces ClientHello1
                    let mut t = Transcript::new(s);
                    t.add(HandshakeType::CLIENT_HELLO, &hello[0].1).unwrap();
                    let ch1_hash = t.client_hello1_hash().unwrap();
                    t.add_hello_retry_request(&hello[1].1).unwrap();
                    // stateless: rebuilt from Hash(ClientHello1) and the
                    // HelloRetryRequest
                    let restored = ClientHello1Hash::new(s, ch1_hash.as_bytes()).unwrap();
                    let mut st = Transcript::after_hello_retry(s, &restored, &hello[1].1).unwrap();
                    for (ty, b) in &hello[2..] {
                        t.add(*ty, b).unwrap();
                        st.add(*ty, b).unwrap();
                    }
                    assert_eq!(t.current(), st.current(), "{name}: stateless transcript");
                    let (sched, hs) = KeySchedule::new(s, LabelPrefix::DTLS13)
                        .unwrap()
                        .into_handshake(&cap.shared, &t.current())
                        .unwrap();
                    read.entry(Dir::C2s)
                        .or_default()
                        .keys
                        .push(hs.client.read_keys().unwrap());
                    read.entry(Dir::S2c)
                        .or_default()
                        .keys
                        .push(hs.server.read_keys().unwrap());
                    schedule = Some(sched);
                    handshake = Some(hs);
                    transcript = Some(t);
                    continue;
                };
                let hs = handshake.as_ref().unwrap();
                match msg_type {
                    HandshakeType::FINISHED => {
                        assert_eq!(epoch, 2, "{name}");
                        let secret = match dir {
                            Dir::S2c => &hs.server,
                            Dir::C2s => &hs.client,
                        };
                        secret
                            .verify_finished(provider, &t.current(), &body)
                            .unwrap_or_else(|e| panic!("{name}: {dir:?} Finished: {e}"));
                        // a changed byte does not verify
                        let mut bad = body.clone();
                        bad[0] ^= 1;
                        assert_eq!(
                            secret.verify_finished(provider, &t.current(), &bad),
                            Err(KeyError::BadFinished)
                        );
                        finished.insert(dir);
                        t.add(msg_type, &body).unwrap();
                        if dir == Dir::S2c {
                            let (app, exp) = schedule
                                .take()
                                .unwrap()
                                .into_application(&t.current())
                                .unwrap();
                            read.get_mut(&Dir::C2s).unwrap().install(app.client);
                            read.get_mut(&Dir::S2c).unwrap().install(app.server);
                            exporter = Some(exp);
                        }
                    }
                    HandshakeType::KEY_UPDATE => {
                        // update_requested or update_not_requested (RFC
                        // 8446 §4.6.3). The sender's next records are in
                        // the next epoch, which `Epochs::open` derives.
                        assert!(epoch >= 3, "{name}: KeyUpdate in epoch {epoch}");
                        assert!(body == [0] || body == [1], "{name}: {body:?}");
                        *key_updates.entry(dir).or_default() += 1;
                    }
                    HandshakeType::ENCRYPTED_EXTENSIONS
                    | HandshakeType::CERTIFICATE_REQUEST
                    | HandshakeType::CERTIFICATE
                    | HandshakeType::CERTIFICATE_VERIFY => {
                        assert_eq!(epoch, 2, "{name}");
                        t.add(msg_type, &body).unwrap();
                    }
                    other => panic!("{name}: unexpected {other:?}"),
                }
            }
        }
    }
    assert!(suite.is_some(), "{name}: no ServerHello");
    assert_eq!(finished.len(), 2, "{name}: both Finished verified");
    assert!(protected > 10, "{name}: only {protected} protected records");
    for dir in [Dir::C2s, Dir::S2c] {
        assert_eq!(
            app_seen.get(&dir).cloned().unwrap_or_default(),
            cap.app[&dir],
            "{name}: {dir:?} application data"
        );
        // dimpl was configured to update its keys after 3 records: both
        // directions updated: the client's records reach epoch 5, the
        // server's epoch 6
        assert!(
            key_updates.get(&dir).copied().unwrap_or(0) >= 2,
            "{name}: KeyUpdates {dir:?}"
        );
        let want = if dir == Dir::C2s { 5 } else { 6 };
        assert!(
            max_epoch[&dir] >= want,
            "{name}: {dir:?} reached epoch {}",
            max_epoch[&dir]
        );
    }
    let mut km = vec![0u8; cap.keying_material.len()];
    exporter
        .unwrap()
        .export(b"EXTRACTOR-dtls_srtp", b"", &mut km)
        .unwrap();
    assert_eq!(km, cap.keying_material, "{name}: DTLS-SRTP keying material");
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

fn has_ems(ext: Option<dtls13::codec::Extensions<'_>>) -> bool {
    ext.is_some_and(|e| e.get(ExtensionType::EXTENDED_MASTER_SECRET).is_some())
}

fn check_dtls12(name: &str) {
    let cap = capture(name);
    let provider = provider();
    let mut reassembly = Reassembly::default();
    let mut buffered: Vec<(Side, HandshakeType, u16, Vec<u8>)> = Vec::new();
    let mut transcript: Option<Transcript12> = None;
    let mut randoms: ([u8; 32], [u8; 32]) = ([0; 32], [0; 32]);
    let mut suite: Option<&'static dtls13::crypto::Tls12Suite> = None;
    let mut master: Option<MasterSecret12> = None;
    let mut keys: Option<Tls12Keys> = None;
    let mut app_seen: HashMap<Dir, Vec<Vec<u8>>> = HashMap::new();
    let mut finished = HashSet::new();
    let mut protected = 0;

    for (dir, datagram) in &cap.datagrams {
        let dir = *dir;
        for rec in datagram_records(datagram) {
            let RawRecord::Plaintext(p) = rec.unwrap() else {
                panic!("{name}: not a DTLS 1.2 record")
            };
            if p.content_type == ContentType::CHANGE_CIPHER_SPEC {
                continue;
            }
            let content = if p.epoch == 0 {
                p.fragment.to_vec()
            } else {
                assert_eq!(p.epoch, 1, "{name}");
                protected += 1;
                let ms = master.as_ref().unwrap();
                let explicit = ms.suite().explicit_nonce_len();
                let (nonce, ciphertext) = p.fragment.split_at(explicit);
                // AES-GCM: the explicit nonce (RFC 5288 §3); ChaCha20:
                // epoch || seq (RFC 7905 §2)
                let seq = if explicit == 8 {
                    u64::from_be_bytes(nonce.try_into().unwrap())
                } else {
                    (u64::from(p.epoch) << 48) | p.sequence_number
                };
                // RFC 5246 §6.2.3.3 with the DTLS seq_num (RFC 6347 §4.1.2.1)
                let mut aad = Vec::new();
                aad.extend_from_slice(&p.epoch.to_be_bytes());
                aad.extend_from_slice(&p.sequence_number.to_be_bytes()[2..]);
                aad.push(p.content_type.0);
                aad.extend_from_slice(&p.version.0.to_be_bytes());
                aad.extend_from_slice(&((ciphertext.len() - TAG_LEN) as u16).to_be_bytes());
                let keys = keys.as_ref().unwrap();
                let mut buf = ciphertext.to_vec();
                // the capture is read as the client: its write key opens
                // the client's records, its read key the server's
                match dir {
                    Dir::C2s => keys.write.open_in_place(seq, &aad, &mut buf),
                    Dir::S2c => keys.read.open_in_place(seq, &aad, &mut buf),
                }
                .ok()
                .map(|p| p.to_vec())
                .unwrap_or_else(|| panic!("{name}: a {dir:?} record did not decrypt"))
            };
            match p.content_type {
                ContentType::HANDSHAKE => {}
                ContentType::APPLICATION_DATA => {
                    assert_eq!(p.epoch, 1);
                    app_seen.entry(dir).or_default().push(content);
                    continue;
                }
                ContentType::ALERT => continue,
                other => panic!("{name}: content type {other:?}"),
            }
            for (msg_type, seq, body) in reassembly.push(dir, &content) {
                let sender = if dir == Dir::C2s {
                    Side::Client
                } else {
                    Side::Server
                };
                if msg_type == HandshakeType::HELLO_VERIFY_REQUEST {
                    // RFC 6347 §4.2.6: ClientHello1 and the
                    // HelloVerifyRequest are not in the transcript
                    assert_eq!(buffered.len(), 1, "{name}");
                    assert!(
                        Transcript12::new(suite12(0xc02b))
                            .add(Side::Server, msg_type, seq, &body)
                            .is_err()
                    );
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
                    assert!(has_ems(Some(ch.extensions())), "{name}: no EMS offered");
                    assert!(has_ems(sh.extensions), "{name}: no EMS accepted");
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
                match msg_type {
                    HandshakeType::FINISHED => {
                        let ms = master.as_ref().unwrap();
                        let side = sender;
                        ms.verify_finished(provider, side, &t.current(), &body)
                            .unwrap_or_else(|e| panic!("{name}: {side:?} Finished: {e}"));
                        finished.insert(dir);
                        t.add(sender, msg_type, seq, &body).unwrap();
                    }
                    HandshakeType::CLIENT_KEY_EXCHANGE => {
                        t.add(sender, msg_type, seq, &body).unwrap();
                        // RFC 7627 §3: session_hash through the
                        // ClientKeyExchange
                        let session_hash = t.current();
                        let mut ms =
                            MasterSecret12::extended(suite.unwrap(), &cap.shared, &session_hash)
                                .unwrap();
                        let (cr, sr) = &randoms;
                        keys = Some(ms.key_block(Side::Client, cr, sr).unwrap());
                        master = Some(ms);
                    }
                    _ => t.add(sender, msg_type, seq, &body).unwrap(),
                }
            }
        }
    }
    assert_eq!(finished.len(), 2, "{name}: both Finished verified");
    assert!(protected >= 4, "{name}: only {protected} protected records");
    for dir in [Dir::C2s, Dir::S2c] {
        assert_eq!(
            app_seen.get(&dir).cloned().unwrap_or_default(),
            cap.app[&dir],
            "{name}: {dir:?} application data"
        );
    }
    let (cr, sr) = &randoms;
    let mut km = vec![0u8; cap.keying_material.len()];
    master
        .unwrap()
        .export(b"EXTRACTOR-dtls_srtp", cr, sr, None, &mut km)
        .unwrap();
    assert_eq!(km, cap.keying_material, "{name}: DTLS-SRTP keying material");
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
