//! Key rotation: by hand and on a schedule. RFC 9147 §5.1: "The server can
//! defend against this attack by changing the secret value frequently,
//! thus invalidating those cookies. If the server wishes to allow
//! legitimate clients to handshake through the transition ..., the server
//! can have a limited window during which it accepts both secrets.
//! [RFC7296] suggests adding a key identifier to cookies to detect this
//! case. ... It is RECOMMENDED that servers implement a key rotation scheme
//! that allows the server to manage keys with overlapping lifetimes."

mod common;

use std::sync::Arc;
use std::time::Duration;

use common::*;
use dtls13::cookie::{CookieConfig, CookieError, CookieKeys, CookieSecret, UnixTime};
use dtls13::crypto::CryptoError;

const PERIOD: u64 = 3600;

/// The start of generation `g` of the default schedule.
fn gen_start(g: u64) -> UnixTime {
    UnixTime::from_secs(g * PERIOD)
}

fn scheduled(seed: u8, now: UnixTime) -> CookieKeys {
    CookieKeys::with_schedule(provider(), CookieConfig::default(), &secret(seed), now).unwrap()
}

/// By hand: after one rotation the previous key's cookies still verify
/// (the overlap window); after a second they do not.
#[test]
fn manual_rotation_keeps_the_previous_key() {
    let mut keys = keys();
    assert!(!keys.is_scheduled());
    let c13 = mint13(&keys, T0, &client(), &state());
    let c12 = mint12(&keys, T0, &client(), &hello());
    keys.rotate_to(&secret(0x22), 2).unwrap();
    assert_eq!(keys.current_key_id(), 2);
    assert_eq!(keys.accepted_key_ids().collect::<Vec<_>>(), [2, 1]);
    assert!(keys.verify_dtls13(T0, &client(), &c13).is_ok());
    assert!(keys.verify_dtls12(T0, &client(), &hello(), &c12).is_ok());
    // new cookies use the new key
    let n13 = mint13(&keys, T0, &client(), &state());
    assert_eq!(n13[0], 2);
    // previous-key cookies still expire with their lifetime
    let late = T0.saturating_add_secs(31);
    assert_eq!(
        keys.verify_dtls13(late, &client(), &c13),
        Err(CookieError::Expired)
    );

    keys.rotate_to(&secret(0x33), 3).unwrap();
    assert_eq!(
        keys.verify_dtls13(T0, &client(), &c13),
        Err(CookieError::UnknownKey)
    );
    assert_eq!(
        keys.verify_dtls12(T0, &client(), &hello(), &c12),
        Err(CookieError::UnknownKey)
    );
    assert!(keys.verify_dtls13(T0, &client(), &n13).is_ok());
}

/// `retire_previous` ends the overlap early.
#[test]
fn retire_previous() {
    let mut keys = keys();
    let c = mint13(&keys, T0, &client(), &state());
    keys.rotate().unwrap();
    assert_eq!(keys.current_key_id(), 2);
    keys.retire_previous();
    assert_eq!(keys.accepted_key_ids().collect::<Vec<_>>(), [2]);
    assert_eq!(
        keys.verify_dtls13(T0, &client(), &c),
        Err(CookieError::UnknownKey)
    );
}

/// A reused id would make two keys indistinguishable; a rotated id wraps.
#[test]
fn key_ids_must_differ() {
    let mut keys =
        CookieKeys::with_secret(provider(), CookieConfig::default(), &secret(1), 255).unwrap();
    assert!(matches!(
        keys.rotate_to(&secret(2), 255),
        Err(CookieError::Misuse(_))
    ));
    keys.rotate().unwrap();
    assert_eq!(keys.current_key_id(), 0);
    // the previous id may come back after it was dropped
    keys.rotate_to(&secret(3), 255).unwrap();
    assert_eq!(keys.accepted_key_ids().collect::<Vec<_>>(), [255, 0]);
}

/// A rotation to the same secret under another id: the old cookies are
/// refused under the new id (the id is part of the tag).
#[test]
fn the_key_id_is_authenticated() {
    let mut keys = keys();
    let mut c = mint13(&keys, T0, &client(), &state());
    keys.rotate_to(&secret(0x11), 9).unwrap(); // same secret as id 1
    c[0] = 9;
    assert_eq!(
        keys.verify_dtls13(T0, &client(), &c),
        Err(CookieError::BadTag)
    );
}

/// On a schedule, every instance with the same seed derives the same keys
/// (docs/DESIGN.md §3.9: "Every thread and every instance derives the same
/// key with no coordination").
#[test]
fn instances_with_one_seed_accept_each_others_cookies() {
    let now = gen_start(500_000).saturating_add_secs(1234);
    let a = scheduled(7, now);
    let b = scheduled(7, now);
    assert!(a.is_scheduled());
    assert_eq!(a.current_key_id(), (500_000u64 & 0xff) as u8);
    let c = mint13(&a, now, &client(), &state());
    assert!(b.verify_dtls13(now, &client(), &c).is_ok());
    let c12 = mint12(&b, now, &client(), &hello());
    assert!(a.verify_dtls12(now, &client(), &hello(), &c12).is_ok());
    // another seed derives other keys under the same ids
    let other = scheduled(8, now);
    assert_eq!(other.current_key_id(), a.current_key_id());
    assert_eq!(
        other.verify_dtls13(now, &client(), &c),
        Err(CookieError::BadTag)
    );
    // scheduled keys are not rotated by hand
    let mut a = a;
    assert!(matches!(a.rotate(), Err(CookieError::Misuse(_))));
    assert!(matches!(
        a.rotate_to(&secret(1), 0),
        Err(CookieError::Misuse(_))
    ));
}

/// Across a period boundary: a cookie minted just before it verifies
/// just after it (the previous generation), and a cookie from an instance
/// whose clock is already past it verifies on one that is not (the next
/// generation), within the skew.
#[test]
fn cookies_cross_a_period_boundary() {
    let g = 480_000;
    let before = gen_start(g + 1).saturating_sub_secs(2);
    let after = gen_start(g + 1).saturating_add_secs(3);
    let mut a = scheduled(1, before);
    let c = mint13(&a, before, &client(), &state());
    assert_eq!(a.refresh(after), Ok(true));
    assert_eq!(a.current_key_id(), ((g + 1) & 0xff) as u8);
    assert!(a.verify_dtls13(after, &client(), &c).is_ok());

    // b's clock is 4 s ahead and already in g + 1; a is still in g
    let a = scheduled(1, before);
    let b_now = before.saturating_add_secs(4);
    let b = scheduled(1, b_now);
    assert_ne!(a.current_key_id(), b.current_key_id());
    let c = mint13(&b, b_now, &client(), &state());
    assert!(a.verify_dtls13(before, &client(), &c).is_ok());
}

/// A cookie two generations old is refused by its age (the key would be
/// derived on demand, but the timestamp is far too old).
#[test]
fn two_generations_old_is_refused() {
    let g = 470_000;
    let mut keys = scheduled(1, gen_start(g));
    let c = mint13(&keys, gen_start(g), &client(), &state());
    keys.refresh(gen_start(g + 1)).unwrap();
    keys.refresh(gen_start(g + 2)).unwrap();
    assert_eq!(
        keys.verify_dtls13(gen_start(g + 2), &client(), &c),
        Err(CookieError::Expired)
    );
}

/// Review of PR #9: a verifier last refreshed more than a period ago (it
/// caches generations `g - 1 ..= g + 1`) gets a cookie from an instance
/// whose clock is 3 s ahead and already in `g + 2`. The key is derived for
/// the call; the legitimate client is accepted.
#[test]
fn a_stale_verifier_accepts_a_cookie_from_an_instance_ahead() {
    let g = 440_000;
    let b = gen_start(g + 2); // a period boundary
    let verifier = scheduled(6, b.saturating_sub_secs(PERIOD + 1)); // caches g - 1 ..= g + 1
    let minted_at = b.saturating_add_secs(1); // 3 s ahead of the verifier
    let minter = scheduled(6, minted_at);
    let c = mint13(&minter, minted_at, &client(), &state());
    assert_eq!(c[0], ((g + 2) & 0xff) as u8);
    let now = b.saturating_sub_secs(2);
    assert_eq!(verifier.verify_dtls13(now, &client(), &c), Ok(state()));
    let c12 = mint12(&minter, minted_at, &client(), &hello());
    assert!(
        verifier
            .verify_dtls12(now, &client(), &hello(), &c12)
            .is_ok()
    );
    // past the skew it is refused by its age, not by its key
    let early = minted_at.saturating_sub_secs(6);
    assert_eq!(
        verifier.verify_dtls13(early, &client(), &c),
        Err(CookieError::FromFuture)
    );
}

/// Review of PR #9: a minter that never refreshed mints with the key of
/// the generation of `now`, not with its stale cached key.
#[test]
fn a_stale_minter_uses_the_generation_of_now() {
    let g = 430_000;
    let minter = scheduled(2, gen_start(g));
    let now = gen_start(g + 5).saturating_add_secs(10);
    let c = mint13(&minter, now, &client(), &state());
    assert_eq!(c[0], ((g + 5) & 0xff) as u8);
    let fresh = scheduled(2, now);
    assert_eq!(fresh.verify_dtls13(now, &client(), &c), Ok(state()));
    // and the stale minter verifies its own cookie
    assert_eq!(minter.verify_dtls13(now, &client(), &c), Ok(state()));
    // the cached current key is not the one used
    assert_eq!(minter.current_key_id(), (g & 0xff) as u8);
}

/// On a schedule the key id must be the id of the generation the cookie
/// was issued in; another id is refused before any tag is computed.
#[test]
fn a_scheduled_key_id_must_match_the_issue_time() {
    let g = 420_000;
    let keys = scheduled(3, gen_start(g).saturating_add_secs(100));
    let t = gen_start(g).saturating_add_secs(100);
    let mut c = mint13(&keys, t, &client(), &state());
    for id in [c[0].wrapping_sub(1), c[0].wrapping_add(1), c[0] ^ 0x80] {
        c[0] = id;
        assert_eq!(
            keys.verify_dtls13(t, &client(), &c),
            Err(CookieError::UnknownKey)
        );
    }
}

/// `refresh` is cheap and does nothing inside a period; it rebuilds the
/// set after a jump (forwards or backwards); generation 0 has no previous
/// key.
#[test]
fn refresh_steps_and_jumps() {
    let g = 460_000;
    let mut keys = scheduled(3, gen_start(g));
    assert_eq!(
        keys.refresh(gen_start(g).saturating_add_secs(PERIOD - 1)),
        Ok(false)
    );
    assert_eq!(keys.refresh(gen_start(g + 1)), Ok(true));
    let ids = |k: &CookieKeys| k.accepted_key_ids().collect::<Vec<_>>();
    let low = |g: u64| (g & 0xff) as u8;
    assert_eq!(ids(&keys), [low(g + 1), low(g), low(g + 2)]);
    assert_eq!(keys.refresh(gen_start(g + 100)), Ok(true));
    assert_eq!(ids(&keys), [low(g + 100), low(g + 99), low(g + 101)]);
    // a set stepped there and a set built there hold the same keys
    let fresh = scheduled(3, gen_start(g + 100));
    let c = mint13(&fresh, gen_start(g + 100), &client(), &state());
    assert!(
        keys.verify_dtls13(gen_start(g + 100), &client(), &c)
            .is_ok()
    );
    assert_eq!(keys.refresh(gen_start(g + 50)), Ok(true));
    assert_eq!(ids(&keys), [low(g + 50), low(g + 49), low(g + 51)]);

    let mut zero = scheduled(3, UnixTime::from_secs(10));
    assert_eq!(ids(&zero), [0, 1]);
    assert_eq!(zero.refresh(gen_start(1)), Ok(true));
    assert_eq!(ids(&zero), [1, 0, 2]);
    // manual keys never change on refresh
    let mut manual = keys_with(CookieConfig::default());
    assert_eq!(manual.refresh(gen_start(g + 7)), Ok(false));
    // the end of time works
    let end = scheduled(3, UnixTime::from_secs(u64::MAX));
    assert_eq!(end.accepted_key_ids().count(), 3);
}

/// After a step, the next key is the one a fresh set derives.
#[test]
fn stepping_matches_deriving() {
    let g = 450_000;
    let mut stepped = scheduled(9, gen_start(g));
    for k in 1..=5 {
        stepped.refresh(gen_start(g + k)).unwrap();
        let now = gen_start(g + k).saturating_add_secs(7);
        let fresh = scheduled(9, now);
        for minter in [&stepped, &fresh] {
            let c = mint13(minter, now, &client(), &state());
            assert!(stepped.verify_dtls13(now, &client(), &c).is_ok());
            assert!(fresh.verify_dtls13(now, &client(), &c).is_ok());
        }
    }
}

/// A short period: rotation every `lifetime + skew` seconds.
#[test]
fn a_short_schedule() {
    let mut config = CookieConfig::default();
    config.lifetime = Duration::from_secs(10);
    config.max_skew = Duration::from_secs(2);
    config.rotation_period = Duration::from_secs(12);
    let t = UnixTime::from_secs(1_200_000_011); // a period starts at 1_200_000_000
    let seed = secret(4);
    let mut keys = CookieKeys::with_schedule(provider(), config, &seed, t).unwrap();
    let c = mint13(&keys, t, &client(), &state());
    for d in 0..=10 {
        let now = t.saturating_add_secs(d);
        keys.refresh(now).unwrap();
        assert!(keys.verify_dtls13(now, &client(), &c).is_ok(), "{d}");
    }
    let now = t.saturating_add_secs(11);
    keys.refresh(now).unwrap();
    assert_eq!(
        keys.verify_dtls13(now, &client(), &c),
        Err(CookieError::Expired)
    );
}

/// Configuration and provider errors.
#[test]
fn construction_errors() {
    let mut bad = CookieConfig::default();
    bad.rotation_period = Duration::from_secs(10);
    assert_eq!(
        CookieKeys::with_secret(provider(), bad, &secret(1), 0).err(),
        Some(CookieError::InvalidConfig("rotation_period"))
    );
    assert_eq!(
        CookieKeys::with_schedule(provider(), bad, &secret(1), T0).err(),
        Some(CookieError::InvalidConfig("rotation_period"))
    );
    let unsupported = Some(CookieError::Crypto(CryptoError::UnsupportedAlgorithm));
    let no_hmac = Arc::new(Recording {
        no_hmac: true,
        ..Recording::default()
    });
    assert_eq!(
        CookieKeys::with_secret(no_hmac, CookieConfig::default(), &secret(1), 0).err(),
        unsupported
    );
    let no_hkdf = Arc::new(Recording {
        no_hkdf: true,
        ..Recording::default()
    });
    assert!(
        CookieKeys::with_secret(no_hkdf.clone(), CookieConfig::default(), &secret(1), 0).is_ok()
    );
    assert_eq!(
        CookieKeys::with_schedule(no_hkdf, CookieConfig::default(), &secret(1), T0).err(),
        unsupported
    );
    let no_random = Arc::new(Recording {
        no_random: true,
        ..Recording::default()
    });
    assert_eq!(
        CookieKeys::new(no_random.clone(), CookieConfig::default()).err(),
        Some(CookieError::Crypto(CryptoError::RandomFailed))
    );
    assert_eq!(
        CookieSecret::generate(&*no_random).err(),
        Some(CookieError::Crypto(CryptoError::RandomFailed))
    );
    // a failed rotation changes nothing
    let mut keys =
        CookieKeys::with_secret(no_random, CookieConfig::default(), &secret(1), 4).unwrap();
    let c = mint13(&keys, T0, &client(), &state());
    assert_eq!(
        keys.rotate(),
        Err(CookieError::Crypto(CryptoError::RandomFailed))
    );
    assert_eq!(keys.current_key_id(), 4);
    assert!(keys.verify_dtls13(T0, &client(), &c).is_ok());
    // secrets from slices
    assert!(CookieSecret::from_slice(&[0; 31]).is_err());
    assert!(CookieSecret::from_slice(&[0; 33]).is_err());
    let s = CookieSecret::from_slice(&[0x11; 32]).unwrap();
    let k = CookieKeys::with_secret(provider(), CookieConfig::default(), &s, 1).unwrap();
    assert!(
        k.verify_dtls13(
            T0,
            &client(),
            &mint13(&keys_with(CookieConfig::default()), T0, &client(), &state())
        )
        .is_ok()
    );
}

/// Two random key sets do not accept each other's cookies.
#[test]
fn random_keys_differ() {
    let a = CookieKeys::new(provider(), CookieConfig::default()).unwrap();
    let b = CookieKeys::new(provider(), CookieConfig::default()).unwrap();
    let c = mint13(&a, T0, &client(), &state());
    assert!(a.verify_dtls13(T0, &client(), &c).is_ok());
    assert_eq!(b.verify_dtls13(T0, &client(), &c), Err(CookieError::BadTag));
}

/// One key set shared by several receive loops (`Arc<CookieKeys>`), as in
/// docs/DESIGN.md §4.3.
#[test]
fn shared_between_threads() {
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<CookieKeys>();
    let keys = Arc::new(keys());
    let handles: Vec<_> = (0..4u16)
        .map(|i| {
            let keys = keys.clone();
            std::thread::spawn(move || {
                let who = addr(&format!("192.0.2.1:{}", 1000 + i));
                for _ in 0..50 {
                    let c = mint13(&keys, T0, &who, &state());
                    assert!(keys.verify_dtls13(T0, &who, &c).is_ok());
                }
            })
        })
        .collect();
    for h in handles {
        h.join().unwrap();
    }
}
