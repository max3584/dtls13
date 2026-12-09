//! Fixed keys and sealed records for the record layer targets. The keys
//! come from the key schedule run on constant inputs, so every run (and
//! every input) gets the same ones, without the dangerous features.
#![allow(dead_code)]

use std::collections::HashMap;
use std::sync::OnceLock;

use dtls13_codec::ContentType;
use dtls13_crypto::aws_lc_rs::{
    TLS12_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, TLS13_AES_128_GCM_SHA256,
};
use dtls13_crypto::{HashOutput, SharedSecret};
use dtls13_keys::{KeySchedule, LabelPrefix, MasterSecret12, Side, TrafficSecret};
use dtls13_record::{RecordConfig, RecordLayer12, RecordLayer13, SealOptions};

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

/// A DTLS 1.3 reader with the keys of epochs 3 and 4.
pub fn reader13() -> RecordLayer13 {
    let mut l = RecordLayer13::new(&TLS13_AES_128_GCM_SHA256, RecordConfig::default()).unwrap();
    let s3 = secret3();
    l.install_read(s3.read_keys().unwrap()).unwrap();
    let s4 = s3.into_next().unwrap();
    l.install_read(s4.read_keys().unwrap()).unwrap();
    l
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
        let (mut sealed13, mut known13) = (Vec::new(), Known::new());
        let mut w = writer13();
        for i in 0..24usize {
            let epoch = if i < 16 { 3 } else { 4 };
            let payload = format!("record {i} ").repeat(i % 4 + 1).into_bytes();
            let ct = TYPES[i % 4];
            let mut out = vec![0u8; payload.len() + 64];
            let s = w.seal(epoch, ct, &payload, &options(i), &mut out).unwrap();
            sealed13.push(out[..s.len].to_vec());
            known13.insert((s.epoch, s.seq), (ct, payload));
        }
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
