//! Helpers shared by the integration tests.
#![allow(dead_code)]

use dtls13_codec::{HandshakeFragment, HandshakeType};

/// A fragment of `body` (the whole message), `[offset, offset + len)`.
pub fn piece(
    msg_type: HandshakeType,
    seq: u16,
    body: &[u8],
    offset: usize,
    len: usize,
) -> HandshakeFragment<'_> {
    HandshakeFragment {
        msg_type,
        length: body.len() as u32,
        message_seq: seq,
        fragment_offset: offset as u32,
        fragment: &body[offset..offset + len],
    }
}

/// `len` bytes that differ from message to message.
pub fn body(len: usize, seed: u8) -> Vec<u8> {
    (0..len)
        .map(|i| (i as u8).wrapping_mul(31).wrapping_add(seed).rotate_left(3))
        .collect()
}

/// A small deterministic generator (xorshift64*), for simulations that
/// must replay from a seed.
#[derive(Clone, Debug)]
pub struct Rng(u64);

impl Rng {
    pub fn new(seed: u64) -> Self {
        Self(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1)
    }

    pub fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    /// Uniform in `0..n` (`n > 0`).
    pub fn below(&mut self, n: u64) -> u64 {
        self.next_u64() % n
    }

    /// True with probability `percent / 100`.
    pub fn chance(&mut self, percent: u64) -> bool {
        self.below(100) < percent
    }

    pub fn shuffle<T>(&mut self, v: &mut [T]) {
        for i in (1..v.len()).rev() {
            let j = self.below(i as u64 + 1) as usize;
            v.swap(i, j);
        }
    }
}

/// A file from dtls13-codec's test vectors (see the README there).
pub fn codec_vector(name: &str) -> Vec<u8> {
    let path = format!(
        "{}/../dtls13-codec/tests/vectors/{name}",
        env!("CARGO_MANIFEST_DIR")
    );
    std::fs::read(&path).unwrap_or_else(|e| panic!("{path}: {e}"))
}
