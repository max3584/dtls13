//! Cookies into `CookieKeys::verify_dtls13` and `verify_dtls12`
//! (docs/DESIGN.md §9.3): arbitrary bytes from arbitrary addresses at
//! arbitrary times must never verify, and a genuine cookie, changed by an
//! arbitrary mask, presented from an arbitrary address at an arbitrary
//! time after some rotations, verifies exactly when nothing changed, the
//! address is the same, its age is within the lifetime and skew, and its
//! key is still held.
//!
//! Input: `mode (1) || mint time (8) || age (2, signed) || rotations (1)
//! || address A (1 + n) || address B (1 + n) || rest`. In the arbitrary
//! mode (`mode & 2`) `rest` is the cookie; otherwise it is split into the
//! state or ClientHello fields and the mask.
#![no_main]

use dtls13::codec::{CipherSuite, NamedGroup, ProtocolVersion};
use dtls13::cookie::{
    ClientAddress, ClientHelloParams, CookieConfig, CookieKeys, CookieSecret, HrrState,
    MAX_DTLS13_COOKIE_LEN, UnixTime,
};
use libfuzzer_sys::fuzz_target;

struct Input<'a>(&'a [u8]);

impl<'a> Input<'a> {
    fn take(&mut self, n: usize) -> &'a [u8] {
        let n = n.min(self.0.len());
        let (a, b) = self.0.split_at(n);
        self.0 = b;
        a
    }
    fn byte(&mut self) -> u8 {
        self.take(1).first().copied().unwrap_or(0)
    }
    fn address(&mut self) -> ClientAddress {
        let kind = self.byte();
        let b = self.take(usize::from(kind & 0x3f).max(1));
        match kind >> 6 {
            0 => {
                let mut ip = [0u8; 4];
                ip.iter_mut().zip(b).for_each(|(d, s)| *d = *s);
                ClientAddress::from((ip.into(), u16::from(kind)))
            }
            1 => {
                let mut ip = [0u8; 16];
                ip.iter_mut().zip(b).for_each(|(d, s)| *d = *s);
                ClientAddress::from((ip.into(), u16::from(kind)))
            }
            // an opaque address of 1 to 63 bytes (the kind byte when the
            // input ran out)
            _ if b.is_empty() => ClientAddress::opaque(&[kind]).unwrap(),
            _ => ClientAddress::opaque(b).unwrap(),
        }
    }
}

fuzz_target!(|data: &[u8]| {
    let mut input = Input(data);
    let mode = input.byte();
    let mut t = [0u8; 8];
    t.copy_from_slice(&{
        let mut b = input.take(8).to_vec();
        b.resize(8, 0);
        b
    });
    // any time up to 2^40 s, so the 2^32 wrap is covered
    let minted_at = UnixTime::from_secs(u64::from_be_bytes(t) % (1 << 40));
    let age = i64::from(i16::from_be_bytes([input.byte(), input.byte()]));
    let rotations = input.byte() % 4;
    let a = input.address();
    let b = input.address();
    let Some(now) = minted_at.as_secs().checked_add_signed(age) else {
        return;
    };
    let now = UnixTime::from_secs(now);

    let config = CookieConfig::default(); // 30 s lifetime, 5 s skew
    let provider = dtls13::crypto::aws_lc_rs::provider();
    let mut keys =
        CookieKeys::with_secret(provider, config, &CookieSecret::from_bytes([0x5a; 32]), 0)
            .unwrap();
    let dtls13 = mode & 1 == 0;

    if mode & 2 != 0 {
        // arbitrary bytes: never accepted
        let cookie = input.0;
        let hello = ClientHelloParams {
            client_version: ProtocolVersion::DTLS1_2,
            random: [0; 32],
            session_id: &[],
            cipher_suites: &[0xc0, 0x2b],
            compression_methods: &[0],
        };
        let e = if dtls13 {
            keys.verify_dtls13(now, &b, cookie).unwrap_err()
        } else {
            keys.verify_dtls12(now, &b, &hello, cookie).unwrap_err()
        };
        assert!(e.is_invalid(), "{e:?}");
        return;
    }

    // a genuine cookie, then a mask
    let fields = input.take(40);
    let mask = input.0;
    let fresh = (-5..=30).contains(&age);
    let held = rotations <= 1;
    let mut cookie = vec![0u8; MAX_DTLS13_COOKIE_LEN];
    if dtls13 {
        let sha384 = fields.first().is_some_and(|x| x & 1 == 1);
        let (suite, hash) = if sha384 {
            (CipherSuite::TLS_AES_256_GCM_SHA384, [0x48u8; 48].as_slice())
        } else {
            (CipherSuite::TLS_AES_128_GCM_SHA256, [0x32u8; 32].as_slice())
        };
        let group = fields
            .get(1..3)
            .filter(|g| g[0] & 0x80 == 0)
            .map(|g| NamedGroup(u16::from_be_bytes([g[0], g[1]])));
        let extra = fields.get(3..).unwrap_or(&[]);
        let state = HrrState {
            cipher_suite: suite,
            selected_group: group,
            client_hello1_hash: hash,
            extra,
        };
        let n = keys
            .mint_dtls13(minted_at, &a, &state, &mut cookie)
            .unwrap();
        cookie.truncate(n);
        let changed = apply(&mut cookie, mask);
        for _ in 0..rotations {
            keys.rotate().unwrap();
        }
        let r = keys.verify_dtls13(now, &b, &cookie);
        if !changed && a == b && fresh && held {
            assert_eq!(r, Ok(state));
        } else {
            assert!(r.unwrap_err().is_invalid());
        }
    } else {
        let mut random = [0u8; 32];
        random.iter_mut().zip(fields).for_each(|(d, s)| *d = *s);
        let suites = fields
            .get(32..)
            .filter(|s| !s.is_empty())
            .unwrap_or(&[0xc0, 0x2b]);
        let hello = ClientHelloParams {
            client_version: ProtocolVersion::DTLS1_2,
            random,
            session_id: &[],
            cipher_suites: suites,
            compression_methods: &[0],
        };
        let n = keys
            .mint_dtls12(minted_at, &a, &hello, &mut cookie)
            .unwrap();
        cookie.truncate(n);
        let changed = apply(&mut cookie, mask);
        for _ in 0..rotations {
            keys.rotate().unwrap();
        }
        let r = keys.verify_dtls12(now, &b, &hello, &cookie);
        if !changed && a == b && fresh && held {
            assert_eq!(r, Ok(()));
        } else {
            assert!(r.unwrap_err().is_invalid());
        }
    }
});

/// XORs `mask` into `cookie` (extra mask bytes past the end are appended)
/// and says whether the cookie changed.
fn apply(cookie: &mut Vec<u8>, mask: &[u8]) -> bool {
    let before = cookie.clone();
    for (i, m) in mask.iter().enumerate() {
        match cookie.get_mut(i) {
            Some(c) => *c ^= m,
            None => cookie.push(*m),
        }
    }
    *cookie != before
}
