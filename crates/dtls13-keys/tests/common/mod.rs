//! Helpers shared by the integration tests.
#![allow(dead_code)]

use dtls13_codec::CipherSuite;
use dtls13_crypto::aws_lc_rs::PROVIDER;
use dtls13_crypto::{AeadKey, CryptoProvider, HashOutput, TAG_LEN, Tls12Suite, Tls13Suite};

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
    let path = format!("{}/tests/vectors/{name}", env!("CARGO_MANIFEST_DIR"));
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
