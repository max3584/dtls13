//! proptest: the DER reader never panics on arbitrary or mutated input,
//! anything it reads lies inside the input, scheme selection keeps its
//! promises, and signatures verify only over what was signed.

mod common;

use common::*;
use dtls13::cert::{
    CertInfo, Side, select_scheme, tls13_signed_content, usable_for_handshake, verify_signature,
};
use dtls13::codec::{DtlsVersion, SignatureScheme};
use proptest::prelude::*;

fn inside(outer: &[u8], inner: &[u8]) -> bool {
    let (o, i) = (outer.as_ptr() as usize, inner.as_ptr() as usize);
    i >= o && i + inner.len() <= o + outer.len()
}

const FIXTURES: &[&str] = &[
    "server-p256",
    "server-p384",
    "server-ed25519",
    "client-rsa",
    "inter-nc",
    "client-nc-bad",
];

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    #[test]
    fn arbitrary_bytes_never_panic(bytes in proptest::collection::vec(any::<u8>(), 0..600)) {
        if let Ok(info) = CertInfo::parse(&bytes) {
            prop_assert!(inside(&bytes, info.issuer()));
            prop_assert!(inside(&bytes, info.subject()));
            prop_assert!(inside(&bytes, info.public_key()));
        }
    }

    /// Mutations of real certificates: changed bytes, cut and inserted
    /// ranges.
    #[test]
    fn mutated_certificates_never_panic(
        which in 0..FIXTURES.len(),
        edits in proptest::collection::vec((any::<prop::sample::Index>(), any::<u8>(), 0u8..3), 1..8),
    ) {
        let mut der = cert(FIXTURES[which]).to_vec();
        for (at, byte, kind) in edits {
            if der.is_empty() { break; }
            let i = at.index(der.len());
            match kind {
                0 => der[i] = byte,
                1 => { der.remove(i); }
                _ => der.insert(i, byte),
            }
        }
        if let Ok(info) = CertInfo::parse(&der) {
            prop_assert!(inside(&der, info.issuer()));
            prop_assert!(inside(&der, info.public_key()));
        }
    }

    #[test]
    fn selected_scheme_is_common_and_first(
        ours in proptest::collection::vec(any::<u16>().prop_map(SignatureScheme), 0..8),
        peer in proptest::collection::vec(any::<u16>().prop_map(SignatureScheme), 0..8),
        v12 in any::<bool>(),
    ) {
        let version = if v12 { DtlsVersion::Dtls12 } else { DtlsVersion::Dtls13 };
        match select_scheme(version, &ours, &peer) {
            Some(s) => {
                prop_assert!(peer.contains(&s));
                prop_assert!(usable_for_handshake(version, s));
                let first = ours.iter().position(|x| *x == s).unwrap();
                for earlier in &ours[..first] {
                    prop_assert!(!peer.contains(earlier) || !usable_for_handshake(version, *earlier));
                }
            }
            None => {
                for s in &ours {
                    prop_assert!(!peer.contains(s) || !usable_for_handshake(version, *s));
                }
            }
        }
    }

    #[test]
    fn content_layout(hash in proptest::collection::vec(any::<u8>(), 0..64), client in any::<bool>()) {
        let side = if client { Side::Client } else { Side::Server };
        let c = tls13_signed_content(side, &hash);
        prop_assert_eq!(c.len(), 64 + 33 + 1 + hash.len());
        prop_assert!(c[..64].iter().all(|b| *b == 0x20));
        prop_assert_eq!(c[97], 0);
        prop_assert_eq!(&c[98..], hash.as_slice());
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(48))]

    /// A signature over one transcript hash never verifies over another.
    #[test]
    fn signatures_bind_the_transcript(
        a in proptest::collection::vec(any::<u8>(), 32..=48),
        b in proptest::collection::vec(any::<u8>(), 32..=48),
        which in 0usize..3,
    ) {
        let (name, scheme) = [
            ("client-p256", SignatureScheme::ECDSA_SECP256R1_SHA256),
            ("client-p384", SignatureScheme::ECDSA_SECP384R1_SHA384),
            ("client-ed25519", SignatureScheme::ED25519),
        ][which];
        let p = provider();
        let key = signing_key(name);
        let c = cert(name);
        let sig = key.sign(&tls13_signed_content(Side::Client, &a)).unwrap();
        let all = [scheme];
        let ok = verify_signature(p.signature_verifier(), DtlsVersion::Dtls13, &all, &c, scheme,
            &tls13_signed_content(Side::Client, &b), &sig).is_ok();
        prop_assert_eq!(ok, a == b);
    }
}
