//! DTLS 1.2 HelloVerifyRequest cookies, rule by rule (RFC 6347 §4.2.1).

mod common;

use common::*;
use dtls13::codec::{CipherSuite, ClientHello, List, ProtocolVersion};
use dtls13::cookie::{ClientHelloParams, CookieError, DTLS12_COOKIE_LEN, Disposition, UnixTime};

/// RFC 6347 §4.2.1: `opaque cookie<0..2^8-1>`; "This specification
/// increases the cookie size limit to 255 bytes for greater future
/// flexibility. The limit remains 32 for previous versions of DTLS."
#[test]
fn cookie_is_21_bytes() {
    let keys = keys();
    let c = mint12(&keys, T0, &client(), &hello());
    assert_eq!(c.len(), DTLS12_COOKIE_LEN);
    const { assert!(DTLS12_COOKIE_LEN <= 32) };
    assert_eq!(c[0], keys.current_key_id());
    assert_eq!(&c[1..5], (T0.as_secs() as u32).to_be_bytes());
    assert_eq!(keys.verify_dtls12(T0, &client(), &hello(), &c), Ok(()));
    let mut small = [0u8; DTLS12_COOKIE_LEN - 1];
    assert_eq!(
        keys.mint_dtls12(T0, &client(), &hello(), &mut small),
        Err(CookieError::BufferTooSmall {
            needed: DTLS12_COOKIE_LEN
        })
    );
}

/// RFC 6347 §4.2.1: "When responding to a HelloVerifyRequest, the client
/// MUST use the same parameter values (version, random, session_id,
/// cipher_suites, compression_method) as it did in the original
/// ClientHello. The server SHOULD use those values to generate its cookie
/// and verify that they are correct upon cookie receipt."
#[test]
fn bound_to_each_client_hello_parameter() {
    let keys = keys();
    let c = mint12(&keys, T0, &client(), &hello());
    let suites_reordered = [0xc0, 0x2c, 0xc0, 0x2b, 0xcc, 0xa9];
    let suites_fewer = [0xc0, 0x2b, 0xc0, 0x2c];
    let mut random = hello().random;
    random[31] ^= 1;
    let changed = [
        ClientHelloParams {
            client_version: ProtocolVersion::DTLS1_0,
            ..hello()
        },
        ClientHelloParams { random, ..hello() },
        ClientHelloParams {
            session_id: &[1],
            ..hello()
        },
        ClientHelloParams {
            cipher_suites: &suites_reordered,
            ..hello()
        },
        ClientHelloParams {
            cipher_suites: &suites_fewer,
            ..hello()
        },
        ClientHelloParams {
            compression_methods: &[0, 1],
            ..hello()
        },
        ClientHelloParams {
            compression_methods: &[],
            ..hello()
        },
    ];
    for h in changed {
        assert_eq!(
            keys.verify_dtls12(T0, &client(), &h, &c),
            Err(CookieError::BadTag),
            "{h:?}"
        );
    }
    // fields that move between length-prefixed parts do not collide:
    // a session id byte moved into the cipher suites
    let a = ClientHelloParams {
        session_id: &[0xc0],
        cipher_suites: &[0x2b, 0xc0],
        ..hello()
    };
    let b = ClientHelloParams {
        session_id: &[],
        cipher_suites: &[0xc0, 0x2b, 0xc0],
        ..hello()
    };
    let ca = mint12(&keys, T0, &client(), &a);
    assert_eq!(
        keys.verify_dtls12(T0, &client(), &b, &ca),
        Err(CookieError::BadTag)
    );
}

/// RFC 6347 §4.2.1: `Cookie = HMAC(Secret, Client-IP, Client-Parameters)`;
/// bound to the port too (docs/DESIGN.md §11, Q10).
#[test]
fn bound_to_ip_address_and_port() {
    let keys = keys();
    let c = mint12(&keys, T0, &client(), &hello());
    for other in [
        "203.0.113.11:50000",
        "203.0.113.10:50001",
        "[2001:db8::1]:50000",
    ] {
        assert_eq!(
            keys.verify_dtls12(T0, &addr(other), &hello(), &c),
            Err(CookieError::BadTag)
        );
    }
}

/// RFC 6347 §4.2.1: "If a server receives a ClientHello with an invalid
/// cookie, it SHOULD treat it the same as a ClientHello with no cookie."
/// Every rejection is `Disposition::Invalid`; the caller sends a new
/// HelloVerifyRequest. The empty cookie of a first ClientHello is one of
/// them.
#[test]
fn invalid_cookies_are_treated_like_no_cookie() {
    let keys = keys();
    let c = mint12(&keys, T0, &client(), &hello());
    let mut cases: Vec<(Vec<u8>, UnixTime)> = vec![
        (Vec::new(), T0),
        (c[..20].to_vec(), T0),
        ([&c[..], &[0]].concat(), T0),
        (c.clone(), T0.saturating_add_secs(31)),
        (c.clone(), T0.saturating_sub_secs(6)),
    ];
    let mut other_key = c.clone();
    other_key[0] ^= 0x80;
    cases.push((other_key, T0));
    for (cookie, now) in cases {
        let e = keys
            .verify_dtls12(now, &client(), &hello(), &cookie)
            .unwrap_err();
        assert_eq!(e.disposition(), Disposition::Invalid, "{e:?}");
    }
}

/// Expiry and skew, as for DTLS 1.3.
#[test]
fn expiry_and_skew_boundaries() {
    let keys = keys();
    let c = mint12(&keys, T0, &client(), &hello());
    let v = |now| keys.verify_dtls12(now, &client(), &hello(), &c);
    assert_eq!(v(T0.saturating_add_secs(30)), Ok(()));
    assert_eq!(v(T0.saturating_add_secs(31)), Err(CookieError::Expired));
    assert_eq!(v(T0.saturating_sub_secs(5)), Ok(()));
    assert_eq!(v(T0.saturating_sub_secs(6)), Err(CookieError::FromFuture));
}

/// Exhaustive single-byte and single-bit changes.
#[test]
fn every_changed_byte_and_bit_is_refused() {
    let keys = keys();
    let c = mint12(&keys, T0, &client(), &hello());
    for i in 0..c.len() {
        for mask in (0..8).map(|b| 1u8 << b).chain([0xff]) {
            let mut t = c.clone();
            t[i] ^= mask;
            let e = keys.verify_dtls12(T0, &client(), &hello(), &t).unwrap_err();
            assert!(e.is_invalid(), "byte {i} mask {mask:#x}: {e:?}");
        }
    }
}

/// A ClientHello with a long cipher suite list (the tag input no longer
/// fits the stack buffer) is bound the same way.
#[test]
fn long_cipher_suite_lists() {
    let keys = keys();
    let long: Vec<u8> = (0..2000u16).flat_map(|i| i.to_be_bytes()).collect();
    let h = ClientHelloParams {
        cipher_suites: &long,
        ..hello()
    };
    let c = mint12(&keys, T0, &client(), &h);
    assert_eq!(keys.verify_dtls12(T0, &client(), &h, &c), Ok(()));
    let mut changed = long.clone();
    changed[3999] ^= 1;
    let h2 = ClientHelloParams {
        cipher_suites: &changed,
        ..hello()
    };
    assert_eq!(
        keys.verify_dtls12(T0, &client(), &h2, &c),
        Err(CookieError::BadTag)
    );
    // the largest list a length prefix allows
    let max = vec![0x13; 0xfffe];
    let h = ClientHelloParams {
        cipher_suites: &max,
        ..hello()
    };
    let c = mint12(&keys, T0, &client(), &h);
    assert_eq!(keys.verify_dtls12(T0, &client(), &h, &c), Ok(()));
}

/// Fields longer than their length prefix cannot come from a decoded
/// ClientHello; they are refused as a local error, not as an invalid
/// cookie.
#[test]
fn out_of_range_fields_are_refused() {
    let keys = keys();
    let c = mint12(&keys, T0, &client(), &hello());
    let long_cs = vec![0u8; 0x10000];
    for h in [
        ClientHelloParams {
            session_id: &[0; 33],
            ..hello()
        },
        ClientHelloParams {
            cipher_suites: &long_cs,
            ..hello()
        },
        ClientHelloParams {
            compression_methods: &[0; 256],
            ..hello()
        },
    ] {
        let e = keys.verify_dtls12(T0, &client(), &h, &c).unwrap_err();
        assert!(matches!(e, CookieError::InvalidInput(_)), "{e:?}");
        assert_eq!(e.disposition(), Disposition::Refused);
        assert!(matches!(
            keys.mint_dtls12(T0, &client(), &h, &mut [0u8; 64]),
            Err(CookieError::InvalidInput(_))
        ));
    }
}

/// `ClientHelloParams::from_client_hello` takes a decoded ClientHello;
/// one built from items (no wire bytes for its suites) gives `None`.
#[test]
fn params_from_a_client_hello() {
    let suites = [CipherSuite(0xc02b)];
    let built = ClientHello {
        legacy_version: ProtocolVersion::DTLS1_2,
        random: [1; 32],
        legacy_session_id: &[],
        cookie: &[],
        cipher_suites: List::from_items(&suites),
        compression_methods: &[0],
        extensions: None,
    };
    assert_eq!(ClientHelloParams::from_client_hello(&built), None);
}
