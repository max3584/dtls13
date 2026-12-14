//! Fixed keys and sealed records for the record layer targets. The keys
//! come from the key schedule run on constant inputs, so every run (and
//! every input) gets the same ones, without the dangerous features.
#![allow(dead_code)]

use std::collections::HashMap;
use std::sync::OnceLock;

use dtls13::codec::ContentType;
use dtls13::crypto::aws_lc_rs::{
    TLS12_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, TLS13_AES_128_GCM_SHA256,
};
use dtls13::crypto::{HashOutput, SharedSecret};
use dtls13::keys::{KeySchedule, LabelPrefix, MasterSecret12, ReadKeys, Side, TrafficSecret};
use dtls13::record::{RecordConfig, RecordLayer12, RecordLayer13, SealOptions};

/// What the sealer made: (epoch, seq) -> (content type, payload).
pub type Known = HashMap<(u64, u64), (ContentType, Vec<u8>)>;

pub struct Fixture {
    pub sealed13: Vec<Vec<u8>>,
    pub known13: Known,
    pub sealed12: Vec<Vec<u8>>,
    pub known12: Known,
}

/// The client's application traffic secret of epoch 3.
pub fn secret3() -> TrafficSecret {
    let suite = &TLS13_AES_128_GCM_SHA256;
    let shared = SharedSecret::new(&[7; 32]).unwrap();
    let (schedule, _) = KeySchedule::new(suite, LabelPrefix::DTLS13)
        .unwrap()
        .into_handshake(&shared, &HashOutput::new(&[1; 32]).unwrap())
        .unwrap();
    let (app, _) = schedule
        .into_application(&HashOutput::new(&[2; 32]).unwrap())
        .unwrap();
    app.into_write_read(Side::Client).0
}

/// The epochs the DTLS 1.3 sealer uses: 3 to 6.
pub const EPOCHS13: [u64; 4] = [3, 4, 5, 6];

/// The read keys of epochs 3 to 6, in order.
pub fn read_keys13() -> Vec<ReadKeys> {
    let mut out = Vec::new();
    let mut s = secret3();
    for i in 0..EPOCHS13.len() {
        out.push(s.read_keys().unwrap());
        if i + 1 < EPOCHS13.len() {
            s = s.into_next().unwrap();
        }
    }
    out
}

/// A DTLS 1.3 reader with the keys of epoch 3 (one waiting epoch at most:
/// the next can come in once a record of epoch 3 has opened).
pub fn reader13() -> RecordLayer13 {
    reader13_with(RecordConfig::default())
}

pub fn reader13_with(config: RecordConfig) -> RecordLayer13 {
    let mut l = RecordLayer13::new(&TLS13_AES_128_GCM_SHA256, config).unwrap();
    l.install_read(secret3().read_keys().unwrap()).unwrap();
    l
}

/// The DTLS 1.3 sealer's records: 8 per epoch, epochs 3 to 6, with the
/// keys installed one epoch after the other (two write epochs kept).
fn seal13_all() -> (Vec<Vec<u8>>, Known) {
    let mut l = RecordLayer13::new(&TLS13_AES_128_GCM_SHA256, RecordConfig::default()).unwrap();
    let mut s = secret3();
    let (mut sealed, mut known) = (Vec::new(), Known::new());
    for (k, &epoch) in EPOCHS13.iter().enumerate() {
        if k > 0 {
            s = s.into_next().unwrap();
        }
        l.install_write(s.write_keys().unwrap()).unwrap();
        for j in 0..8usize {
            let i = k * 8 + j;
            let payload = format!("record {i} ").repeat(i % 4 + 1).into_bytes();
            let ct = TYPES[i % 4];
            let mut out = vec![0u8; payload.len() + 64];
            let r = l.seal(epoch, ct, &payload, &options(i), &mut out).unwrap();
            sealed.push(out[..r.len].to_vec());
            known.insert((r.epoch, r.seq), (ct, payload));
        }
    }
    (sealed, known)
}

/// A DTLS 1.3 writer with the keys of epochs 3 and 4.
pub fn writer13() -> RecordLayer13 {
    let mut l = RecordLayer13::new(&TLS13_AES_128_GCM_SHA256, RecordConfig::default()).unwrap();
    let mut s3 = secret3();
    l.install_write(s3.write_keys().unwrap()).unwrap();
    let mut s4 = s3.into_next().unwrap();
    l.install_write(s4.write_keys().unwrap()).unwrap();
    l
}

fn layer12(side: Side) -> RecordLayer12 {
    let suite = &TLS12_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256;
    let mut l = RecordLayer12::new(suite, RecordConfig::default()).unwrap();
    let mut ms = MasterSecret12::extended(
        suite,
        &SharedSecret::new(&[9; 32]).unwrap(),
        &HashOutput::new(&[3; 32]).unwrap(),
    )
    .unwrap();
    l.install_keys(ms.key_block(side, &[1; 32], &[2; 32]).unwrap())
        .unwrap();
    l
}

/// The client's DTLS 1.2 layer (seals) and the server's (opens the
/// client's records).
pub fn writer12() -> RecordLayer12 {
    layer12(Side::Client)
}

pub fn reader12() -> RecordLayer12 {
    layer12(Side::Server)
}

pub const TYPES: [ContentType; 4] = [
    ContentType::APPLICATION_DATA,
    ContentType::HANDSHAKE,
    ContentType::ALERT,
    ContentType::ACK,
];

pub fn options(i: usize) -> SealOptions {
    let mut o = SealOptions::default().with_padding(i % 5);
    if i % 2 == 1 {
        o = o.with_short_sequence();
    }
    if i % 3 == 2 {
        o = o.without_length();
    }
    o
}

pub fn fixture() -> &'static Fixture {
    static F: OnceLock<Fixture> = OnceLock::new();
    F.get_or_init(|| {
        let (sealed13, known13) = seal13_all();
        let (mut sealed12, mut known12) = (Vec::new(), Known::new());
        let mut w = writer12();
        for i in 0..16usize {
            let payload = format!("dtls 1.2 record {i}").into_bytes();
            let ct = TYPES[i % 3];
            let mut out = vec![0u8; payload.len() + 64];
            let s = w.seal(ct, &payload, &mut out).unwrap();
            sealed12.push(out[..s.len].to_vec());
            known12.insert((s.epoch, s.seq), (ct, payload));
        }
        Fixture {
            sealed13,
            known13,
            sealed12,
            known12,
        }
    })
}
