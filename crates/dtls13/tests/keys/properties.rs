//! Property tests at the edges: output lengths, label and context bounds,
//! KeyUpdate chains, the PRF stream, and the transcripts against a model
//! that encodes the messages by hand.

mod common;

use common::*;
use dtls13::codec::{HELLO_RETRY_REQUEST_RANDOM, HandshakeType};
use dtls13::crypto::aws_lc_rs::{
    HKDF_SHA256, HKDF_SHA384, HMAC_SHA256, HMAC_SHA384, SHA256,
    TLS12_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, TLS13_AES_128_GCM_SHA256, TLS13_AES_256_GCM_SHA384,
    TLS13_CHACHA20_POLY1305_SHA256,
};
use dtls13::crypto::{Hash, Hkdf, Hmac, Secret, Tls13Suite};
use dtls13::keys::*;
use proptest::prelude::*;

const P: LabelPrefix = LabelPrefix::DTLS13;

fn hkdf(sha384: bool) -> &'static dyn Hkdf {
    if sha384 { &HKDF_SHA384 } else { &HKDF_SHA256 }
}

fn suite13(i: usize) -> &'static Tls13Suite {
    [
        &TLS13_AES_128_GCM_SHA256,
        &TLS13_AES_256_GCM_SHA384,
        &TLS13_CHACHA20_POLY1305_SHA256,
    ][i % 3]
}

/// The HkdfLabel bytes of RFC 8446 §7.1, written out independently of the
/// crate.
fn model_info(prefix: &[u8], label: &[u8], context: &[u8], len: usize) -> Vec<u8> {
    let mut info = (len as u16).to_be_bytes().to_vec();
    info.push((prefix.len() + label.len()) as u8);
    info.extend_from_slice(prefix);
    info.extend_from_slice(label);
    info.push(context.len() as u8);
    info.extend_from_slice(context);
    info
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    /// The output is exactly as long as requested, at the edges (0, 1, the
    /// hash length and one either side, 255 * HashLen and one below) and
    /// anywhere up to 255 * HashLen, and equals HKDF-Expand with a
    /// hand-built HkdfLabel.
    #[test]
    fn expand_label_length_and_model(
        sha384: bool,
        len_seed in any::<prop::sample::Index>(),
        label in prop::collection::vec(any::<u8>(), 1..=249),
        context in prop::collection::vec(any::<u8>(), 0..=255),
        prk in prop::collection::vec(any::<u8>(), 48..=64),
    ) {
        let hkdf = hkdf(sha384);
        let hash_len = hkdf.hash().output_len();
        let lens = [0, 1, hash_len - 1, hash_len, hash_len + 1, 2 * hash_len,
                    255 * hash_len - 1, 255 * hash_len, len_seed.index(255 * hash_len + 1)];
        let len = lens[len_seed.index(lens.len())];
        let prk = Secret::new(&prk).unwrap();
        let mut out = vec![0xaa; len];
        hkdf_expand_label(hkdf, P, &prk, &label, &context, &mut out).unwrap();
        prop_assert_eq!(out.len(), len);
        let mut model = vec![0u8; len];
        let info = model_info(b"dtls13", &label, &context, len);
        hkdf.expand(&prk, &[&info], &mut model).unwrap();
        prop_assert_eq!(out, model);
    }

    /// Past 255 * HashLen every length is refused, with the numbers.
    #[test]
    fn expand_label_too_long(sha384: bool, extra in 1usize..2000) {
        let hkdf = hkdf(sha384);
        let max = 255 * hkdf.hash().output_len();
        let mut out = vec![0u8; max + extra];
        prop_assert_eq!(
            hkdf_expand_label(hkdf, P, &Secret::new(&[1; 48]).unwrap(), b"k", b"", &mut out),
            Err(KeyError::OutputTooLong { max, requested: max + extra })
        );
    }

    /// A label is accepted exactly when it has 1 to 249 bytes and the
    /// context at most 255.
    #[test]
    fn label_and_context_bounds(label_len in 0usize..400, context_len in 0usize..400) {
        let mut out = [0u8; 8];
        let r = hkdf_expand_label(
            &HKDF_SHA256, P, &Secret::new(&[1; 32]).unwrap(),
            &vec![b'l'; label_len], &vec![0; context_len], &mut out,
        );
        match r {
            Ok(()) => prop_assert!((1..=249).contains(&label_len) && context_len <= 255),
            Err(KeyError::InvalidLabel { len }) => {
                prop_assert_eq!(len, label_len);
                prop_assert!(label_len == 0 || label_len > 249);
            }
            Err(KeyError::ContextTooLong { len }) => {
                prop_assert_eq!(len, context_len);
                prop_assert!((1..=249).contains(&label_len) && context_len > 255);
            }
            Err(e) => prop_assert!(false, "{e}"),
        }
    }

    /// The length is bound into the output: a shorter output is not a
    /// prefix of a longer one (unlike the TLS 1.2 PRF), and the two
    /// prefixes give different outputs.
    #[test]
    fn expand_label_binds_length_and_prefix(len in 16usize..200, more in 1usize..64) {
        let prk = Secret::new(&[9; 32]).unwrap();
        let mut short = vec![0u8; len];
        let mut long = vec![0u8; len + more];
        hkdf_expand_label(&HKDF_SHA256, P, &prk, b"key", b"", &mut short).unwrap();
        hkdf_expand_label(&HKDF_SHA256, P, &prk, b"key", b"", &mut long).unwrap();
        prop_assert_ne!(&short[..], &long[..len]);
        let mut tls = vec![0u8; len];
        hkdf_expand_label(&HKDF_SHA256, LabelPrefix::TLS13, &prk, b"key", b"", &mut tls).unwrap();
        prop_assert_ne!(short, tls);
    }

    /// KeyUpdate chains are deterministic (the same start gives the same
    /// chain), every generation is distinct, the epoch goes up by one each
    /// time, and every generation's keys seal differently.
    #[test]
    fn key_update_chains(
        suite_index in 0usize..3,
        start in prop::collection::vec(any::<u8>(), 48),
        steps in 1usize..16,
    ) {
        let suite = suite13(suite_index);
        let len = suite.hash().algorithm().output_len();
        let start = Secret::new(&start[..len]).unwrap();
        let chain = |s: &Secret| {
            let mut t = TrafficSecret::dangerous_from_secret(suite, P, s.clone(), 3).unwrap();
            let mut out = vec![(t.epoch(), t.dangerous_secret().secret_bytes().to_vec())];
            for _ in 0..steps {
                t = t.into_next().unwrap();
                out.push((t.epoch(), t.dangerous_secret().secret_bytes().to_vec()));
            }
            out
        };
        let a = chain(&start);
        prop_assert_eq!(&a, &chain(&start));
        for (i, (epoch, _)) in a.iter().enumerate() {
            prop_assert_eq!(*epoch, 3 + i as u64);
        }
        let mut seen = std::collections::HashSet::new();
        for (_, s) in &a {
            prop_assert!(seen.insert(s.clone()), "a generation repeated");
        }
        let mut sealed = std::collections::HashSet::new();
        for (epoch, s) in &a {
            let mut t =
                TrafficSecret::dangerous_from_secret(suite, P, Secret::new(s).unwrap(), *epoch)
                    .unwrap();
            let k = t.write_keys().unwrap();
            prop_assert_eq!(k.epoch(), *epoch);
            prop_assert!(sealed.insert(seal(k.aead.as_ref(), 0, b"", b"same plaintext")));
        }
    }

    /// The TLS 1.2 PRF is a stream (P_hash): a shorter output is a prefix of
    /// a longer one, and the length is exactly as requested.
    #[test]
    fn prf_is_a_prefix_stream(
        sha384: bool,
        secret in prop::collection::vec(any::<u8>(), 0..100),
        label in prop::collection::vec(any::<u8>(), 0..40),
        seed in prop::collection::vec(any::<u8>(), 0..100),
        a in 0usize..300,
        b in 0usize..300,
    ) {
        let hmac: &dyn Hmac = if sha384 { &HMAC_SHA384 } else { &HMAC_SHA256 };
        let (short, long) = (a.min(b), a.max(b));
        let mut x = vec![0u8; short];
        let mut y = vec![0u8; long];
        prf_tls12(hmac, &secret, &label, &[&seed], &mut x).unwrap();
        prf_tls12(hmac, &secret, &label, &[&seed], &mut y).unwrap();
        prop_assert_eq!(&x[..], &y[..short]);
        prop_assert_eq!(y.len(), long);
    }

    /// The DTLS 1.3 transcript is the hash of `type || uint24 len || body`
    /// for each message (RFC 9147 §5.2), and the HelloRetryRequest step
    /// equals the stateless restart and the hand-built `message_hash`
    /// (RFC 8446 §4.4.1).
    #[test]
    fn transcript_against_a_model(
        sha384: bool,
        retry: bool,
        filler in prop::collection::vec(any::<u8>(), 0..60),
        bodies in prop::collection::vec(prop::collection::vec(any::<u8>(), 0..300), 1..8),
    ) {
        let suite: &'static Tls13Suite = if sha384 {
            &TLS13_AES_256_GCM_SHA384
        } else {
            &TLS13_AES_128_GCM_SHA256
        };
        let hash = suite.hash();
        let encode = |t: u8, b: &[u8]| {
            let mut m = vec![t];
            m.extend_from_slice(&(b.len() as u32).to_be_bytes()[1..]);
            m.extend_from_slice(b);
            m
        };
        let types = |i: usize| HandshakeType([1u8, 2, 8, 11, 15, 20, 24][i % 7]);
        let mut hrr = vec![0xfe, 0xfd];
        hrr.extend_from_slice(&HELLO_RETRY_REQUEST_RANDOM);
        hrr.extend_from_slice(&filler);
        let mut t = Transcript::new(suite);
        t.add(HandshakeType::CLIENT_HELLO, &bodies[0]).unwrap();
        let mut model = encode(1, &bodies[0]);
        if retry {
            let ch1 = t.client_hello1_hash().unwrap();
            let want = hash.hash(&model);
            prop_assert_eq!(ch1.as_bytes(), want.as_bytes());
            t.add_hello_retry_request(&hrr).unwrap();
            model = encode(254, ch1.as_bytes());
            model.extend_from_slice(&encode(2, &hrr));
            prop_assert_eq!(t.current(), hash.hash(&model));
            let mut stateless = Transcript::after_hello_retry(suite, &ch1, &hrr).unwrap();
            prop_assert_eq!(stateless.current(), t.current());
            for (i, b) in bodies.iter().enumerate().skip(1) {
                stateless.add(types(i), b).unwrap();
            }
            let mut again = Transcript::new(suite);
            again.add(HandshakeType::CLIENT_HELLO, &bodies[0]).unwrap();
            again.add_hello_retry_request(&hrr).unwrap();
            for (i, b) in bodies.iter().enumerate().skip(1) {
                again.add(types(i), b).unwrap();
            }
            prop_assert_eq!(stateless.finish(), again.finish());
        }
        for (i, b) in bodies.iter().enumerate().skip(1) {
            t.add(types(i), b).unwrap();
            model.extend_from_slice(&encode(types(i).0, b));
            prop_assert_eq!(t.current(), hash.hash(&model));
        }
        prop_assert_eq!(t.finish(), hash.hash(&model));
    }

    /// The DTLS 1.2 transcript adds the 12-byte header as if unfragmented
    /// (RFC 6347 §4.2.6), for messages of both senders with increasing
    /// message_seq.
    #[test]
    fn transcript12_against_a_model(
        messages in prop::collection::vec(
            (any::<bool>(), 1u16..100, prop::collection::vec(any::<u8>(), 0..300)), 0..8),
    ) {
        let suite = &TLS12_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256;
        let mut t = Transcript12::new(suite);
        let mut model = Vec::new();
        let mut add = |sender: Side, msg_type: u8, seq: u16, body: &[u8]| {
            t.add(sender, HandshakeType(msg_type), seq, body).unwrap();
            let len = &(body.len() as u32).to_be_bytes()[1..];
            model.push(msg_type);
            model.extend_from_slice(len);
            model.extend_from_slice(&seq.to_be_bytes());
            model.extend_from_slice(&[0, 0, 0]);
            model.extend_from_slice(len);
            model.extend_from_slice(body);
        };
        add(Side::Client, 1, 1, b"ClientHello2");
        let mut seq = [1u16, 0];
        for (client, step, body) in &messages {
            let (sender, i) = if *client { (Side::Client, 0) } else { (Side::Server, 1) };
            seq[i] += step;
            add(sender, 11, seq[i], body);
        }
        prop_assert_eq!(t.finish(), SHA256.hash(&model));
    }

    /// Exactly the right Finished value verifies: it is accepted, and every
    /// change to it (a flipped bit, a byte more or less) and any other
    /// value is refused.
    #[test]
    fn finished_accepts_only_the_value(
        flip in 0usize..256,
        other in prop::collection::vec(any::<u8>(), 0..64),
        transcript in prop::collection::vec(any::<u8>(), 0..64),
    ) {
        let s = TrafficSecret::dangerous_from_secret(
            &TLS13_AES_128_GCM_SHA256, P, Secret::new(&[3; 32]).unwrap(), 2).unwrap();
        let h = SHA256.hash(&transcript);
        let good = s.finished_verify_data(&h).unwrap();
        prop_assert!(s.verify_finished(provider(), &h, good.as_bytes()).is_ok());
        let mut flipped = good.as_bytes().to_vec();
        flipped[flip / 8] ^= 1 << (flip % 8);
        prop_assert_eq!(s.verify_finished(provider(), &h, &flipped), Err(KeyError::BadFinished));
        let mut longer = good.as_bytes().to_vec();
        longer.push(other.first().copied().unwrap_or(0));
        prop_assert_eq!(s.verify_finished(provider(), &h, &longer), Err(KeyError::BadFinished));
        prop_assert_eq!(
            s.verify_finished(provider(), &h, &good.as_bytes()[1..]),
            Err(KeyError::BadFinished)
        );
        if other != good.as_bytes() {
            prop_assert_eq!(s.verify_finished(provider(), &h, &other), Err(KeyError::BadFinished));
        }
    }
}
