//! Helpers shared by the integration tests.
#![allow(dead_code)]

use dtls13::codec::CipherSuite;
use dtls13::crypto::aws_lc_rs::PROVIDER;
use dtls13::crypto::{AeadKey, CryptoProvider, HashOutput, TAG_LEN, Tls12Suite, Tls13Suite};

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

/// One record of a vector file: `name = value` lines, with the last `#`
/// comment line before it.
#[derive(Debug, Clone)]
pub struct Record {
    pub comment: String,
    pub fields: Vec<(String, String)>,
}

impl Record {
    pub fn get(&self, name: &str) -> Option<&str> {
        self.fields
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
    }

    pub fn str(&self, name: &str) -> &str {
        self.get(name)
            .unwrap_or_else(|| panic!("{}: no field {name}", self.comment))
    }

    pub fn hex(&self, name: &str) -> Vec<u8> {
        hex(self.str(name))
    }

    pub fn all(&self, name: &str) -> Vec<&str> {
        self.fields
            .iter()
            .filter(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
            .collect()
    }
}

/// Reads a vector file from tests/vectors: records separated by blank lines.
pub fn records(name: &str) -> Vec<Record> {
    let path = format!("{}/tests/keys/vectors/{name}", env!("CARGO_MANIFEST_DIR"));
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path}: {e}"));
    let mut out = Vec::new();
    let mut comment = String::new();
    let mut fields = Vec::new();
    for line in text.lines().chain(std::iter::once("")) {
        let line = line.trim_end();
        if line.is_empty() {
            if !fields.is_empty() {
                out.push(Record {
                    comment: std::mem::take(&mut comment),
                    fields: std::mem::take(&mut fields),
                });
            }
        } else if let Some(c) = line.strip_prefix('#') {
            comment = c.trim().to_string();
        } else {
            let (k, v) = line
                .split_once(" =")
                .unwrap_or_else(|| panic!("{path}: bad line {line}"));
            fields.push((k.trim().to_string(), v.trim().to_string()));
        }
    }
    out
}

pub fn provider() -> &'static dyn CryptoProvider {
    &PROVIDER
}

pub fn suite13(code: u16) -> &'static Tls13Suite {
    PROVIDER.tls13_suite(CipherSuite(code)).unwrap()
}

pub fn suite12(code: u16) -> &'static Tls12Suite {
    PROVIDER.tls12_suite(CipherSuite(code)).unwrap()
}

pub fn code(s: &str) -> u16 {
    u16::from_str_radix(s, 16).unwrap()
}

pub fn hash_output(b: &[u8]) -> HashOutput {
    HashOutput::new(b).unwrap()
}

/// Seals `plaintext` with `key` at `seq` and returns ciphertext and tag.
pub fn seal(key: &dyn AeadKey, seq: u64, aad: &[u8], plaintext: &[u8]) -> Vec<u8> {
    let mut buf = plaintext.to_vec();
    buf.resize(plaintext.len() + TAG_LEN, 0);
    let n = key
        .seal_in_place(seq, aad, &mut buf, plaintext.len())
        .unwrap();
    buf.truncate(n);
    buf
}

/// Opens ciphertext and tag, or `None` if authentication fails.
pub fn open(key: &dyn AeadKey, seq: u64, aad: &[u8], ciphertext: &[u8]) -> Option<Vec<u8>> {
    let mut buf = ciphertext.to_vec();
    key.open_in_place(seq, aad, &mut buf)
        .ok()
        .map(|p| p.to_vec())
}

/// Whether `text` looks like it prints raw bytes at all: a run of 16 or
/// more hex digits, or 4 or more numbers in a comma-separated list (the
/// detector of `dtls13::crypto`'s conformance suite).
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
