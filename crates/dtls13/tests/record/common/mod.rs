//! Helpers shared by the integration tests.
#![allow(dead_code)]

use dtls13::codec::{CipherSuite, ContentType};
use dtls13::crypto::aws_lc_rs::PROVIDER;
use dtls13::crypto::{CryptoProvider, HashOutput, Secret, SharedSecret, Tls12Suite, Tls13Suite};
use dtls13::keys::{KeySchedule, LabelPrefix, MasterSecret12, Side, TrafficSecret};
use dtls13::record::*;

pub const SUITES13: [u16; 3] = [0x1301, 0x1302, 0x1303];
pub const SUITES12: [u16; 3] = [0xc02b, 0xc02c, 0xcca9];

pub fn suite13(code: u16) -> &'static Tls13Suite {
    PROVIDER.tls13_suite(CipherSuite(code)).unwrap()
}

pub fn suite12(code: u16) -> &'static Tls12Suite {
    PROVIDER.tls12_suite(CipherSuite(code)).unwrap()
}

/// Parses hex (whitespace allowed).
pub fn hex(s: &str) -> Vec<u8> {
    let s: String = s.split_whitespace().collect();
    assert!(s.len().is_multiple_of(2), "odd hex: {s}");
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

pub fn to_hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// The client's handshake (epoch 2) or first application (epoch 3)
/// traffic secret of a schedule run on fixed inputs: the same `seed` gives
/// the same secret every time, without the dangerous features.
pub fn client_secret(suite: &'static Tls13Suite, seed: u8, application: bool) -> TrafficSecret {
    let hash_len = suite.hash().algorithm().output_len();
    let shared = SharedSecret::new(&[seed; 32]).unwrap();
    let (schedule, hs) = KeySchedule::new(suite, LabelPrefix::DTLS13)
        .unwrap()
        .into_handshake(&shared, &HashOutput::new(&vec![1; hash_len]).unwrap())
        .unwrap();
    if !application {
        return hs.into_write_read(Side::Client).0;
    }
    let (app, _) = schedule
        .into_application(&HashOutput::new(&vec![2; hash_len]).unwrap())
        .unwrap();
    app.into_write_read(Side::Client).0
}

/// A secret of any epoch (dangerous-keylog), for epochs the schedule
/// cannot reach in a test.
pub fn secret_at(suite: &'static Tls13Suite, epoch: u64) -> TrafficSecret {
    let hash_len = suite.hash().algorithm().output_len();
    TrafficSecret::dangerous_from_secret(
        suite,
        LabelPrefix::DTLS13,
        Secret::new(&vec![0x5a; hash_len]).unwrap(),
        epoch,
    )
    .unwrap()
}

/// A sender and a receiver sharing one direction's keys, epoch after
/// epoch.
pub struct Link13 {
    pub suite: &'static Tls13Suite,
    pub tx: RecordLayer13,
    pub rx: RecordLayer13,
    pub secret: Option<TrafficSecret>,
}

impl Link13 {
    /// Both sides with the keys of `secret`'s epoch installed.
    pub fn with_secret(
        suite: &'static Tls13Suite,
        mut secret: TrafficSecret,
        tx_config: RecordConfig,
        rx_config: RecordConfig,
    ) -> Self {
        let mut tx = RecordLayer13::new(suite, tx_config).unwrap();
        let mut rx = RecordLayer13::new(suite, rx_config).unwrap();
        tx.install_write(secret.write_keys().unwrap()).unwrap();
        rx.install_read(secret.read_keys().unwrap()).unwrap();
        Self {
            suite,
            tx,
            rx,
            secret: Some(secret),
        }
    }

    /// Application keys (epoch 3) with the default configuration.
    pub fn new(code: u16) -> Self {
        let suite = suite13(code);
        Self::with_secret(
            suite,
            client_secret(suite, 7, true),
            RecordConfig::default(),
            RecordConfig::default(),
        )
    }

    pub fn epoch(&self) -> u64 {
        self.secret.as_ref().unwrap().epoch()
    }

    /// The next epoch's secret (a KeyUpdate), its keys installed on the
    /// sending side only.
    pub fn next_write(&mut self) -> u64 {
        let mut next = self.secret.take().unwrap().into_next().unwrap();
        self.tx.install_write(next.write_keys().unwrap()).unwrap();
        let e = next.epoch();
        self.secret = Some(next);
        e
    }

    /// Installs the current epoch's read keys on the receiving side.
    pub fn install_rx(&mut self) -> Result<(), RecordError> {
        let keys = self.secret.as_ref().unwrap().read_keys().unwrap();
        self.rx.install_read(keys)
    }

    /// Seals one record of the current write epoch.
    pub fn seal(&mut self, ct: ContentType, payload: &[u8], opts: &SealOptions) -> Vec<u8> {
        let epoch = self.tx.current_write_epoch().unwrap();
        seal13(&mut self.tx, epoch, ct, payload, opts)
    }
}

pub fn seal13(
    layer: &mut RecordLayer13,
    epoch: u64,
    ct: ContentType,
    payload: &[u8],
    opts: &SealOptions,
) -> Vec<u8> {
    let mut out = vec![0u8; payload.len() + 64 + opts.padding];
    let s = layer.seal(epoch, ct, payload, opts, &mut out).unwrap();
    assert_eq!(s.epoch, epoch);
    out.truncate(s.len);
    out
}

/// Every record of a datagram, opened: (result, plaintext bytes).
pub fn open13(
    layer: &mut RecordLayer13,
    datagram: &[u8],
) -> Vec<Result<(Opened, Vec<u8>), RecordError>> {
    let mut buf = datagram.to_vec();
    let mut cursor = DatagramCursor::new();
    let mut out = Vec::new();
    while let Some(r) = layer.open_next(&mut buf, &mut cursor) {
        out.push(r.map(|o| {
            let pt = buf[o.plaintext.clone()].to_vec();
            (o, pt)
        }));
    }
    out
}

pub fn open12(
    layer: &mut RecordLayer12,
    datagram: &[u8],
) -> Vec<Result<(Opened, Vec<u8>), RecordError>> {
    let mut buf = datagram.to_vec();
    let mut cursor = DatagramCursor::new();
    let mut out = Vec::new();
    while let Some(r) = layer.open_next(&mut buf, &mut cursor) {
        out.push(r.map(|o| {
            let pt = buf[o.plaintext.clone()].to_vec();
            (o, pt)
        }));
    }
    out
}

/// Opens a datagram that must hold exactly one record.
pub fn open13_one(
    layer: &mut RecordLayer13,
    datagram: &[u8],
) -> Result<(Opened, Vec<u8>), RecordError> {
    let mut v = open13(layer, datagram);
    assert_eq!(v.len(), 1, "one record expected");
    v.pop().unwrap()
}

pub fn open12_one(
    layer: &mut RecordLayer12,
    datagram: &[u8],
) -> Result<(Opened, Vec<u8>), RecordError> {
    let mut v = open12(layer, datagram);
    assert_eq!(v.len(), 1, "one record expected");
    v.pop().unwrap()
}

/// A DTLS 1.2 client layer (sending) and a server layer (receiving the
/// client's records), from one master secret derived twice.
pub fn pair12(
    code: u16,
    client: RecordConfig,
    server: RecordConfig,
) -> (RecordLayer12, RecordLayer12) {
    let suite = suite12(code);
    let hash_len = suite.hash().algorithm().output_len();
    let shared = SharedSecret::new(&[9; 32]).unwrap();
    let hash = HashOutput::new(&vec![3; hash_len]).unwrap();
    let (cr, sr) = ([1u8; 32], [2u8; 32]);
    let mut c = RecordLayer12::new(suite, client).unwrap();
    let mut s = RecordLayer12::new(suite, server).unwrap();
    let mut m = MasterSecret12::extended(suite, &shared, &hash).unwrap();
    c.install_keys(m.key_block(Side::Client, &cr, &sr).unwrap())
        .unwrap();
    let mut m = MasterSecret12::extended(suite, &shared, &hash).unwrap();
    s.install_keys(m.key_block(Side::Server, &cr, &sr).unwrap())
        .unwrap();
    (c, s)
}

pub fn seal12(layer: &mut RecordLayer12, ct: ContentType, payload: &[u8]) -> Vec<u8> {
    let mut out = vec![0u8; payload.len() + 64];
    let s = layer.seal(ct, payload, &mut out).unwrap();
    out.truncate(s.len);
    out
}

pub fn discard(r: &Result<(Opened, Vec<u8>), RecordError>) -> Option<Discard> {
    match r {
        Err(RecordError::Discarded(d)) => Some(*d),
        _ => None,
    }
}

/// Whether `text` looks like it prints raw bytes at all: a run of 16 or
/// more hex digits, or 4 or more numbers in a comma-separated list (the
/// detector of `dtls13::crypto`'s conformance suite and `dtls13::keys`' tests).
pub fn shows_bytes(text: &str) -> bool {
    let mut hex_run = 0usize;
    for c in text.chars() {
        hex_run = if c.is_ascii_hexdigit() {
            hex_run + 1
        } else {
            0
        };
        if hex_run >= 16 {
            return true;
        }
    }
    let mut numbers = 0usize;
    for part in text.split(',') {
        let t = part.trim().trim_start_matches('[').trim_end_matches(']');
        numbers = if !t.is_empty() && t.parse::<u16>().is_ok() {
            numbers + 1
        } else {
            0
        };
        if numbers >= 4 {
            return true;
        }
    }
    false
}

/// Whether `text` shows any of `secret`: the hex of any 4 consecutive bytes
/// (lower or upper case), or any 3 consecutive bytes as a decimal list.
pub fn shows_secret(text: &str, secret: &[u8]) -> bool {
    let lower = text.to_lowercase();
    let hex_leak = secret.windows(4).any(|w| lower.contains(&to_hex(w)));
    let dec_leak = secret.windows(3).any(|w| {
        let d: Vec<String> = w.iter().map(|b| b.to_string()).collect();
        text.contains(&d.join(", ")) || text.contains(&d.join(","))
    });
    hex_leak || dec_leak
}
