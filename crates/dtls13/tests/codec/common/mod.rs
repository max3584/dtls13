//! Helpers shared by the integration tests.
#![allow(dead_code)]

use dtls13::codec::{Decode, DecodeErrorKind, Encode};

/// Parses whitespace-separated hex.
pub fn hex(s: &str) -> Vec<u8> {
    let s: String = s.split_whitespace().collect();
    assert!(s.len().is_multiple_of(2), "odd hex");
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

/// Reads a file from tests/vectors.
pub fn vector(name: &str) -> Vec<u8> {
    let path = format!("{}/tests/codec/vectors/{name}", env!("CARGO_MANIFEST_DIR"));
    let data = std::fs::read(&path).unwrap_or_else(|e| panic!("{path}: {e}"));
    if name.ends_with(".hex") {
        hex(std::str::from_utf8(&data).unwrap())
    } else {
        data
    }
}

/// Decodes `bytes` exactly, re-encodes, and checks the bytes are the same.
pub fn roundtrip<'a, T: Decode<'a> + Encode + PartialEq + core::fmt::Debug>(bytes: &'a [u8]) -> T {
    let v = T::decode_exact(bytes).unwrap_or_else(|e| panic!("decode: {e}"));
    assert_eq!(v.encode_to_vec().unwrap(), bytes, "re-encoding differs");
    assert_eq!(v.encoded_len().unwrap(), bytes.len());
    v
}

/// Every strict prefix of a valid encoding fails with `Truncated`, except
/// the prefix lengths in `ok_at` (where an optional trailing part may end).
pub fn truncations<'a, T: Decode<'a> + core::fmt::Debug>(bytes: &'a [u8], ok_at: &[usize]) {
    T::decode_exact(bytes).expect("the full input must decode");
    for n in 0..bytes.len() {
        let r = T::decode_exact(&bytes[..n]);
        if ok_at.contains(&n) {
            assert!(r.is_ok(), "prefix {n} should decode: {r:?}");
        } else {
            let e = r.expect_err(&format!("prefix of {n} bytes decoded"));
            assert_eq!(e.kind, DecodeErrorKind::Truncated, "prefix {n}: {e}");
            assert!(
                e.offset <= n,
                "prefix {n}: offset {} past the input",
                e.offset
            );
        }
    }
}

/// The input with one extra zero byte.
pub fn plus_one(bytes: &[u8]) -> Vec<u8> {
    let mut v = bytes.to_vec();
    v.push(0);
    v
}

/// Errors that carry a [`DecodeErrorKind`].
pub trait Kind: core::fmt::Display {
    fn kind(&self) -> DecodeErrorKind;
}

impl Kind for dtls13::codec::DecodeError {
    fn kind(&self) -> DecodeErrorKind {
        self.kind
    }
}

impl Kind for dtls13::codec::RecordError {
    fn kind(&self) -> DecodeErrorKind {
        self.kind
    }
}

/// Asserts that `r` failed with `kind`.
pub fn fails<T: core::fmt::Debug, E: Kind>(r: Result<T, E>, kind: DecodeErrorKind) {
    match r {
        Ok(v) => panic!("expected {kind:?}, decoded {v:?}"),
        Err(e) => assert_eq!(e.kind(), kind, "{e}"),
    }
}

/// Strips the 4-byte TLS 1.3 handshake header of an RFC 8448 message and
/// checks its type and length.
pub fn tls_body(msg: &[u8], msg_type: u8) -> &[u8] {
    assert_eq!(msg[0], msg_type);
    let len = u32::from_be_bytes([0, msg[1], msg[2], msg[3]]) as usize;
    assert_eq!(len, msg.len() - 4);
    &msg[4..]
}
