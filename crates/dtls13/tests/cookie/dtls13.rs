//! DTLS 1.3 HelloRetryRequest cookies, rule by rule. Each test quotes the
//! sentence of RFC 9147 §5.1, RFC 8446 §4.2.2 / §4.4.1 or docs/DESIGN.md
//! §3.9 it checks.

mod common;

use std::sync::Arc;
use std::time::Duration;

use common::*;
use dtls13::codec::{AlertDescription, CipherSuite, NamedGroup};
use dtls13::cookie::{
    CookieConfig, CookieError, CookieKeys, DTLS12_COOKIE_LEN, Disposition, HrrState,
    MAX_DTLS13_COOKIE_LEN, MAX_EXTRA_LEN, MIN_DTLS13_COOKIE_LEN, UnixTime,
};

/// RFC 9147 §5.1: "a stateless server-cookie implementation requires the
/// content or hash of the initial ClientHello (and HelloRetryRequest) to
/// be stored in the cookie ... only the hash value is needed for the
/// handshake to complete, though the complete HelloRetryRequest contents
/// are needed." Every suite, with and without a group, with `extra`.
#[test]
fn the_cookie_gives_back_the_state_for_every_suite() {
    let keys = keys();
    let suites = [
        (CipherSuite::TLS_AES_128_GCM_SHA256, &HASH32[..]),
        (CipherSuite::TLS_AES_256_GCM_SHA384, &HASH48[..]),
        (CipherSuite::TLS_CHACHA20_POLY1305_SHA256, &HASH32[..]),
    ];
    for (suite, hash) in suites {
        for group in [None, Some(NamedGroup::X25519), Some(NamedGroup(0x11ec))] {
            for extra in [&[][..], b"config 7", &[0xee; MAX_EXTRA_LEN]] {
                let s = HrrState {
                    cipher_suite: suite,
                    selected_group: group,
                    client_hello1_hash: hash,
                    extra,
                };
                let c = mint13(&keys, T0, &client(), &s);
                assert_eq!(c.len(), s.cookie_len());
                assert!((MIN_DTLS13_COOKIE_LEN..=MAX_DTLS13_COOKIE_LEN).contains(&c.len()));
                assert_eq!(c[0], keys.current_key_id());
                assert_eq!(keys.verify_dtls13(T0, &client(), &c), Ok(s));
            }
        }
    }
}

/// RFC 8446 §4.2.2: `opaque cookie<1..2^16-1>`. The cookie is never empty
/// and far below the bound.
#[test]
fn cookie_fits_the_extension() {
    const { assert!(MIN_DTLS13_COOKIE_LEN >= 1 && MAX_DTLS13_COOKIE_LEN <= 0xffff) };
    // and below the anti-amplification budget: a HelloRetryRequest with it
    // stays smaller than any ClientHello that carries a key_share
    const { assert!(MAX_DTLS13_COOKIE_LEN < 160) };
}

/// RFC 9147 §5.1: "If a server receives a ClientHello with an invalid
/// cookie, it MUST terminate the handshake with an "illegal_parameter"
/// alert."
#[test]
fn an_invalid_cookie_maps_to_illegal_parameter() {
    let keys = keys();
    let mut c = mint13(&keys, T0, &client(), &state());
    *c.last_mut().unwrap() ^= 1;
    let e = keys.verify_dtls13(T0, &client(), &c).unwrap_err();
    assert_eq!(e, CookieError::BadTag);
    assert_eq!(e.disposition(), Disposition::Invalid);
    assert_eq!(e.alert(), Some(AlertDescription::ILLEGAL_PARAMETER));
}

/// RFC 9147 §5.1: "If the client's apparent IP address is embedded in the
/// cookie, this prevents an attacker from generating an acceptable
/// ClientHello apparently from another user." Bound to the IP address and
/// the port (docs/DESIGN.md §11, Q10).
#[test]
fn bound_to_ip_address_and_port() {
    let keys = keys();
    let c = mint13(&keys, T0, &client(), &state());
    for other in [
        "203.0.113.11:50000",   // other IP
        "203.0.113.10:50001",   // other port
        "[2001:db8::10]:50000", // other family
        "[::ffff:203.0.113.10]:50001",
    ] {
        assert_eq!(
            keys.verify_dtls13(T0, &addr(other), &c),
            Err(CookieError::BadTag),
            "{other}"
        );
    }
    // the same client through a dual-stack socket is the same client
    assert!(
        keys.verify_dtls13(T0, &addr("[::ffff:203.0.113.10]:50000"), &c)
            .is_ok()
    );
    // IPv6 with a port
    let v6 = addr("[2001:db8::10]:443");
    let c6 = mint13(&keys, T0, &v6, &state());
    assert!(keys.verify_dtls13(T0, &v6, &c6).is_ok());
    assert_eq!(
        keys.verify_dtls13(T0, &addr("[2001:db8::10]:444"), &c6),
        Err(CookieError::BadTag)
    );
}

/// RFC 9147 §5.1: "the server can store timestamps in the cookie and
/// reject cookies that were generated outside a certain interval of
/// time." Accepted up to and including `issued + lifetime`, and up to
/// `max_skew` in the future.
#[test]
fn expiry_and_skew_boundaries() {
    let keys = keys(); // 30 s, 5 s
    let c = mint13(&keys, T0, &client(), &state());
    let at = |d: i64| UnixTime::from_secs(T0.as_secs().checked_add_signed(d).unwrap());
    for d in [-5, -1, 0, 1, 29, 30] {
        assert!(keys.verify_dtls13(at(d), &client(), &c).is_ok(), "{d}");
    }
    assert_eq!(
        keys.verify_dtls13(at(31), &client(), &c),
        Err(CookieError::Expired)
    );
    assert_eq!(
        keys.verify_dtls13(at(86_400), &client(), &c),
        Err(CookieError::Expired)
    );
    assert_eq!(
        keys.verify_dtls13(at(-6), &client(), &c),
        Err(CookieError::FromFuture)
    );

    // other settings, and no skew at all
    let mut config = CookieConfig::default();
    config.lifetime = Duration::from_secs(3);
    config.max_skew = Duration::ZERO;
    let keys = keys_with(config);
    let c = mint13(&keys, T0, &client(), &state());
    assert!(keys.verify_dtls13(at(3), &client(), &c).is_ok());
    assert_eq!(
        keys.verify_dtls13(at(4), &client(), &c),
        Err(CookieError::Expired)
    );
    assert!(keys.verify_dtls13(at(0), &client(), &c).is_ok());
    assert_eq!(
        keys.verify_dtls13(at(-1), &client(), &c),
        Err(CookieError::FromFuture)
    );
}

/// The 32-bit timestamp wraps in 2106; ages are computed modulo 2^32, so
/// cookies keep working across the wrap.
#[test]
fn timestamps_wrap_in_2106() {
    let keys = keys();
    let before = UnixTime::from_secs((1 << 32) - 10);
    let c = mint13(&keys, before, &client(), &state());
    assert!(
        keys.verify_dtls13(before.saturating_add_secs(25), &client(), &c)
            .is_ok()
    );
    assert_eq!(
        keys.verify_dtls13(before.saturating_add_secs(31), &client(), &c),
        Err(CookieError::Expired)
    );
}

/// docs/DESIGN.md §9.1: "refused when ... any byte changed (exhaustive
/// single-byte flips)". Every byte, every bit, and two whole-byte changes.
#[test]
fn every_changed_byte_and_bit_is_refused() {
    let keys = keys();
    for s in [
        state(),
        HrrState {
            cipher_suite: CipherSuite::TLS_AES_256_GCM_SHA384,
            selected_group: None,
            client_hello1_hash: &HASH48,
            extra: b"x",
        },
    ] {
        let c = mint13(&keys, T0, &client(), &s);
        for i in 0..c.len() {
            for mask in (0..8).map(|b| 1u8 << b).chain([0xff, 0x80 | 0x01]) {
                let mut t = c.clone();
                t[i] ^= mask;
                let e = keys.verify_dtls13(T0, &client(), &t).unwrap_err();
                assert!(e.is_invalid(), "byte {i} mask {mask:#x}: {e:?}");
            }
        }
    }
}

/// "truncated, extended": every prefix and every extension is refused.
#[test]
fn truncated_and_extended_cookies_are_refused() {
    let keys = keys();
    let c = mint13(&keys, T0, &client(), &state());
    for n in 0..c.len() {
        assert!(keys.verify_dtls13(T0, &client(), &c[..n]).is_err(), "{n}");
    }
    for extra in 1..=8 {
        let mut t = c.clone();
        t.extend(std::iter::repeat_n(0, extra));
        assert_eq!(
            keys.verify_dtls13(T0, &client(), &t),
            Err(CookieError::Malformed)
        );
    }
    let mut huge = c.clone();
    huge.resize(0xffff, 0);
    assert_eq!(
        keys.verify_dtls13(T0, &client(), &huge),
        Err(CookieError::Malformed)
    );
}

/// "a different version": a DTLS 1.2 cookie is not a DTLS 1.3 cookie and
/// the other way round (different layouts, and the tags have different
/// domain labels).
#[test]
fn cookies_of_the_other_version_are_refused() {
    let keys = keys();
    let c12 = mint12(&keys, T0, &client(), &hello());
    assert_eq!(c12.len(), DTLS12_COOKIE_LEN);
    assert_eq!(
        keys.verify_dtls13(T0, &client(), &c12),
        Err(CookieError::Malformed)
    );
    let c13 = mint13(&keys, T0, &client(), &state());
    assert_eq!(
        keys.verify_dtls12(T0, &client(), &hello(), &c13),
        Err(CookieError::Malformed)
    );
}

/// docs/DESIGN.md §9.1: "Determinism: two `CookieKeys` with the same master
/// secret accept each other's cookies; different masters do not."
#[test]
fn same_secret_accepts_and_other_secret_refuses() {
    let a = keys();
    let b = keys();
    let c = mint13(&a, T0, &client(), &state());
    assert_eq!(b.verify_dtls13(T0, &client(), &c), Ok(state()));
    // the same input gives the same cookie (a retransmitted ClientHello1
    // within the same second gets the same HelloRetryRequest)
    assert_eq!(mint13(&b, T0, &client(), &state()), c);

    let other =
        CookieKeys::with_secret(provider(), CookieConfig::default(), &secret(0x22), 1).unwrap();
    assert_eq!(
        other.verify_dtls13(T0, &client(), &c),
        Err(CookieError::BadTag)
    );
    // a random key set
    let random = CookieKeys::new(provider(), CookieConfig::default()).unwrap();
    assert_eq!(random.current_key_id(), 0);
    let mut c0 = c.clone();
    c0[0] = 0; // claim key id 0
    assert_eq!(
        random.verify_dtls13(T0, &client(), &c0),
        Err(CookieError::BadTag)
    );
}

/// A cookie naming a key the set does not hold.
#[test]
fn unknown_key_ids_are_refused() {
    let keys = keys();
    let mut c = mint13(&keys, T0, &client(), &state());
    for id in (0..=255u8).filter(|&i| i != keys.current_key_id()) {
        c[0] = id;
        assert_eq!(
            keys.verify_dtls13(T0, &client(), &c),
            Err(CookieError::UnknownKey)
        );
    }
}

/// docs/DESIGN.md §5.6: "cookie tags are compared with the provider's
/// constant-time comparison (`ct_eq`), never `==`"; §9.1: "checked by a
/// test provider that records calls".
#[test]
fn tags_are_compared_with_ct_eq() {
    let rec = Arc::new(Recording::default());
    let keys =
        CookieKeys::with_secret(rec.clone(), CookieConfig::default(), &secret(1), 5).unwrap();
    let c = mint13(&keys, T0, &client(), &state());
    assert_eq!(rec.calls(), 0, "minting compares nothing");
    keys.verify_dtls13(T0, &client(), &c).unwrap();
    assert_eq!(rec.calls(), 1);
    let mut bad = c.clone();
    *bad.last_mut().unwrap() ^= 0x40;
    assert_eq!(
        keys.verify_dtls13(T0, &client(), &bad),
        Err(CookieError::BadTag)
    );
    assert_eq!(rec.calls(), 2);
    // refused before the MAC: no comparison at all
    let _ = keys.verify_dtls13(T0, &client(), &c[..10]);
    let _ = keys.verify_dtls13(T0.saturating_add_secs(100), &client(), &c);
    assert_eq!(rec.calls(), 2);
    // the same for DTLS 1.2
    let c12 = mint12(&keys, T0, &client(), &hello());
    keys.verify_dtls12(T0, &client(), &hello(), &c12).unwrap();
    assert_eq!(rec.calls(), 3);
}

/// docs/DESIGN.md §3.9: the cookie "MUST carry the cipher suite chosen for
/// the HelloRetryRequest ... the hash means something only for that
/// suite's hash function". Minting refuses a hash of another length, a
/// suite the provider does not have, and an `extra` over the bound.
#[test]
fn minting_checks_its_input() {
    let keys = keys();
    let mut out = [0u8; MAX_DTLS13_COOKIE_LEN];
    let mint = |s: HrrState<'_>, out: &mut [u8]| keys.mint_dtls13(T0, &client(), &s, out);
    let bad_len = |s| {
        assert!(matches!(
            mint(s, &mut [0u8; 200]),
            Err(CookieError::InvalidInput(_))
        ))
    };
    bad_len(HrrState {
        client_hello1_hash: &HASH48,
        ..state()
    });
    bad_len(HrrState {
        cipher_suite: CipherSuite::TLS_AES_256_GCM_SHA384,
        ..state()
    });
    bad_len(HrrState {
        client_hello1_hash: &HASH32[..31],
        ..state()
    });
    bad_len(HrrState {
        client_hello1_hash: &[],
        ..state()
    });
    // TLS_AES_128_CCM_SHA256 (0x1304): not offered by the provider
    bad_len(HrrState {
        cipher_suite: CipherSuite(0x1304),
        ..state()
    });
    bad_len(HrrState {
        extra: &[0; MAX_EXTRA_LEN + 1],
        ..state()
    });
    // the output buffer
    let need = state().cookie_len();
    assert_eq!(
        mint(state(), &mut out[..need - 1]),
        Err(CookieError::BufferTooSmall { needed: need })
    );
    assert_eq!(mint(state(), &mut out[..need]), Ok(need));
    assert_eq!(mint(state(), &mut out), Ok(need));
}

/// Errors carry nothing of the key and say only what failed.
#[test]
fn errors_and_debug_hold_no_secret() {
    let keys =
        CookieKeys::with_secret(provider(), CookieConfig::default(), &secret(0xab), 1).unwrap();
    let dbg = format!("{keys:?}");
    assert!(
        !dbg.contains("171") && !dbg.to_lowercase().contains("ab, ab"),
        "{dbg}"
    );
    assert_eq!(format!("{:?}", secret(0xab)), "CookieSecret(..)");
}
