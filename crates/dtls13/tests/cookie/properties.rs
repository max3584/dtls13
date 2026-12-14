//! Property tests: round trips for any state and address, and no cookie
//! accepted after any tampering, from any other address, outside its
//! lifetime, or after two rotations.

mod common;

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use common::*;
use dtls13::codec::{CipherSuite, NamedGroup, ProtocolVersion};
use dtls13::cookie::{
    ClientAddress, ClientHelloParams, CookieConfig, CookieError, CookieKeys, HrrState,
    MAX_EXTRA_LEN, UnixTime,
};
use proptest::prelude::*;

fn any_address() -> impl Strategy<Value = ClientAddress> {
    prop_oneof![
        (any::<u32>(), any::<u16>())
            .prop_map(|(ip, port)| ClientAddress::from((IpAddr::V4(Ipv4Addr::from(ip)), port))),
        (any::<u128>(), any::<u16>())
            .prop_map(|(ip, port)| ClientAddress::from((IpAddr::V6(Ipv6Addr::from(ip)), port))),
        proptest::collection::vec(any::<u8>(), 1..=64)
            .prop_map(|b| ClientAddress::opaque(&b).unwrap()),
    ]
}

#[derive(Debug, Clone)]
struct OwnedState {
    suite: CipherSuite,
    group: Option<NamedGroup>,
    hash: Vec<u8>,
    extra: Vec<u8>,
}

impl OwnedState {
    fn borrow(&self) -> HrrState<'_> {
        HrrState {
            cipher_suite: self.suite,
            selected_group: self.group,
            client_hello1_hash: &self.hash,
            extra: &self.extra,
        }
    }
}

fn any_state() -> impl Strategy<Value = OwnedState> {
    (
        prop_oneof![
            Just((CipherSuite::TLS_AES_128_GCM_SHA256, 32)),
            Just((CipherSuite::TLS_AES_256_GCM_SHA384, 48)),
            Just((CipherSuite::TLS_CHACHA20_POLY1305_SHA256, 32)),
        ],
        proptest::option::of(any::<u16>().prop_map(NamedGroup)),
        proptest::collection::vec(any::<u8>(), 48),
        proptest::collection::vec(any::<u8>(), 0..=MAX_EXTRA_LEN),
    )
        .prop_map(|((suite, len), group, mut hash, extra)| {
            hash.truncate(len);
            OwnedState {
                suite,
                group,
                hash,
                extra,
            }
        })
}

#[derive(Debug, Clone)]
struct OwnedHello {
    version: u16,
    random: [u8; 32],
    session_id: Vec<u8>,
    suites: Vec<u8>,
    compression: Vec<u8>,
}

impl OwnedHello {
    fn borrow(&self) -> ClientHelloParams<'_> {
        ClientHelloParams {
            client_version: ProtocolVersion(self.version),
            random: self.random,
            session_id: &self.session_id,
            cipher_suites: &self.suites,
            compression_methods: &self.compression,
        }
    }
}

fn any_hello() -> impl Strategy<Value = OwnedHello> {
    (
        any::<u16>(),
        any::<[u8; 32]>(),
        proptest::collection::vec(any::<u8>(), 0..=32),
        proptest::collection::vec(any::<u8>(), 2..=600),
        proptest::collection::vec(any::<u8>(), 1..=4),
    )
        .prop_map(
            |(version, random, session_id, suites, compression)| OwnedHello {
                version,
                random,
                session_id,
                suites,
                compression,
            },
        )
}

/// Any time from 1970 to well past 2106.
fn any_time() -> impl Strategy<Value = UnixTime> {
    (0u64..1 << 34).prop_map(UnixTime::from_secs)
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    /// A cookie verifies, at its own address and within its lifetime, to
    /// the state it was made with; its length is the advertised one.
    #[test]
    fn dtls13_round_trip(s in any_state(), a in any_address(), now in any_time(), age in 0u64..=30) {
        let keys = keys();
        let c = mint13(&keys, now, &a, &s.borrow());
        prop_assert_eq!(c.len(), s.borrow().cookie_len());
        prop_assert!(c.len() <= dtls13::cookie::MAX_DTLS13_COOKIE_LEN);
        prop_assert_eq!(keys.verify_dtls13(now.saturating_add_secs(age), &a, &c), Ok(s.borrow()));
    }

    /// Any change of any bytes is refused as an invalid cookie.
    #[test]
    fn dtls13_tampering_is_refused(
        s in any_state(),
        a in any_address(),
        edits in proptest::collection::vec((any::<prop::sample::Index>(), 1u8..), 1..4),
    ) {
        let keys = keys();
        let c = mint13(&keys, T0, &a, &s.borrow());
        let mut t = c.clone();
        for (i, x) in &edits {
            t[i.index(c.len())] ^= x;
        }
        if t != c {
            let e = keys.verify_dtls13(T0, &a, &t).unwrap_err();
            prop_assert!(e.is_invalid(), "{:?}", e);
        }
    }

    /// Arbitrary bytes never verify, whatever the address and time.
    #[test]
    fn arbitrary_bytes_never_verify(
        bytes in proptest::collection::vec(any::<u8>(), 0..200),
        a in any_address(),
        now in any_time(),
        h in any_hello(),
    ) {
        let keys = keys();
        prop_assert!(keys.verify_dtls13(now, &a, &bytes).unwrap_err().is_invalid());
        prop_assert!(keys.verify_dtls12(now, &a, &h.borrow(), &bytes).unwrap_err().is_invalid());
    }

    /// A cookie made for one address is refused from any other.
    #[test]
    fn other_addresses_are_refused(s in any_state(), a in any_address(), b in any_address(), h in any_hello()) {
        prop_assume!(a != b);
        let keys = keys();
        let c = mint13(&keys, T0, &a, &s.borrow());
        prop_assert_eq!(keys.verify_dtls13(T0, &b, &c), Err(CookieError::BadTag));
        let c = mint12(&keys, T0, &a, &h.borrow());
        prop_assert_eq!(keys.verify_dtls12(T0, &b, &h.borrow(), &c), Err(CookieError::BadTag));
    }

    /// Exactly the ages from `-max_skew` to `lifetime` are accepted, for
    /// any configuration and any moment (the 2^32 wrap included).
    #[test]
    fn expiry_boundaries(
        lifetime in 1u64..=3600,
        skew in 0u64..=60,
        now in any_time(),
        delta in -70i64..=3610,
    ) {
        let mut config = CookieConfig::default();
        config.lifetime = Duration::from_secs(lifetime);
        config.max_skew = Duration::from_secs(skew);
        config.rotation_period = Duration::from_secs(lifetime + skew);
        let keys = keys_with(config);
        let c13 = mint13(&keys, now, &client(), &state());
        let c12 = mint12(&keys, now, &client(), &hello());
        let Some(at) = now.as_secs().checked_add_signed(delta) else { return Ok(()) };
        let at = UnixTime::from_secs(at);
        let want = if delta < -(skew as i64) {
            Err(CookieError::FromFuture)
        } else if delta > lifetime as i64 {
            Err(CookieError::Expired)
        } else {
            Ok(())
        };
        prop_assert_eq!(keys.verify_dtls13(at, &client(), &c13).map(|_| ()), want);
        prop_assert_eq!(keys.verify_dtls12(at, &client(), &hello(), &c12), want);
    }

    /// After `k` manual rotations a cookie is accepted iff `k <= 1`.
    #[test]
    fn manual_rotation(k in 0usize..5, ids in proptest::collection::vec(any::<u8>(), 5)) {
        let mut keys = keys();
        let c = mint13(&keys, T0, &client(), &state());
        for (n, id) in ids.iter().take(k).enumerate() {
            let id = if *id == keys.current_key_id() { id.wrapping_add(1) } else { *id };
            keys.rotate_to(&secret(n as u8 + 0x40), id).unwrap();
        }
        let r = keys.verify_dtls13(T0, &client(), &c);
        if k <= 1 {
            prop_assert!(r.is_ok());
        } else {
            // the original id may come back with another secret
            prop_assert!(matches!(r, Err(CookieError::UnknownKey | CookieError::BadTag)), "{:?}", r);
        }
    }

    /// On a schedule, a cookie is accepted exactly when it is fresh by its
    /// timestamp, whenever the minter's and the verifier's sets were last
    /// refreshed (review of PR #9: acceptance must not depend on the
    /// cache).
    #[test]
    fn scheduled_rotation(
        period in 35u64..=600,
        now in (1u64 << 20)..(1 << 33),
        delta in -10i64..=40,
        minter_refreshed in -5_000i64..=5_000,
        verifier_refreshed in -5_000i64..=5_000,
    ) {
        let mut config = CookieConfig::default();
        config.rotation_period = Duration::from_secs(period);
        let at_offset = |base: UnixTime, d: i64| UnixTime::from_secs(base.as_secs().checked_add_signed(d).unwrap());
        let now = UnixTime::from_secs(now);
        let minter =
            CookieKeys::with_schedule(provider(), config, &secret(5), at_offset(now, minter_refreshed)).unwrap();
        let c = mint13(&minter, now, &client(), &state());
        let at = at_offset(now, delta);
        let verifier =
            CookieKeys::with_schedule(provider(), config, &secret(5), at_offset(at, verifier_refreshed)).unwrap();
        let r = verifier.verify_dtls13(at, &client(), &c).map(|_| ());
        if (-5..=30).contains(&delta) {
            prop_assert_eq!(r, Ok(()));
        } else {
            prop_assert!(r.unwrap_err().is_invalid());
        }
        // the same cookie from a fresh set
        let fresh = CookieKeys::with_schedule(provider(), config, &secret(5), at).unwrap();
        prop_assert_eq!(fresh.verify_dtls13(at, &client(), &c).map(|_| ()), r);
    }

    /// DTLS 1.2: round trip, and any one changed field is refused.
    #[test]
    fn dtls12_round_trip_and_fields(h in any_hello(), a in any_address(), which in 0usize..5, x in 1u8..) {
        let keys = keys();
        let c = mint12(&keys, T0, &a, &h.borrow());
        prop_assert_eq!(c.len(), dtls13::cookie::DTLS12_COOKIE_LEN);
        prop_assert_eq!(keys.verify_dtls12(T0, &a, &h.borrow(), &c), Ok(()));
        let mut g = h.clone();
        match which {
            0 => g.version ^= u16::from(x),
            1 => g.random[usize::from(x) % 32] ^= x,
            2 => if g.session_id.len() < 32 { g.session_id.push(x) } else { g.session_id.pop(); },
            3 => { let i = usize::from(x) % g.suites.len(); g.suites[i] ^= x }
            _ => g.compression[0] ^= x,
        }
        prop_assert_eq!(keys.verify_dtls12(T0, &a, &g.borrow(), &c), Err(CookieError::BadTag));
    }
}

/// The addresses used above are distinct when their socket addresses are
/// (a sanity check of the strategy).
#[test]
fn socket_addresses_map_one_to_one() {
    let a: SocketAddr = "10.0.0.1:1".parse().unwrap();
    let b: SocketAddr = "10.0.0.1:2".parse().unwrap();
    assert_ne!(ClientAddress::from(a), ClientAddress::from(b));
}
