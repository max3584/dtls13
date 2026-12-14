//! Untrusted public values into the crypto provider: key shares for every
//! group (server and client side), ML-KEM encapsulation keys, and signature
//! verification with an arbitrary key and signature. Nothing may panic, a
//! refused share must be an illegal_parameter error, and an accepted share
//! must give a server share and secret of the group's lengths.
#![no_main]

use dtls13::codec::{AlertDescription, NamedGroup, SignatureScheme};
use dtls13::crypto::aws_lc_rs::PROVIDER;
use dtls13::crypto::{CryptoProvider, KemAlgorithm, check_encapsulation_key};
use libfuzzer_sys::fuzz_target;

const GROUPS: [NamedGroup; 4] = [
    NamedGroup::X25519,
    NamedGroup::SECP256R1,
    NamedGroup::SECP384R1,
    NamedGroup::X25519_MLKEM768,
];

const SCHEMES: [SignatureScheme; 4] = [
    SignatureScheme::ECDSA_SECP256R1_SHA256,
    SignatureScheme::ECDSA_SECP384R1_SHA384,
    SignatureScheme::ED25519,
    SignatureScheme::RSA_PKCS1_SHA256,
];

fuzz_target!(|data: &[u8]| {
    let Some((&selector, rest)) = data.split_first() else {
        return;
    };
    let group = GROUPS[usize::from(selector & 3)];
    let g = PROVIDER.kx_group(group).unwrap();
    match g.accept(rest) {
        Ok(accepted) => {
            assert_eq!(Some(accepted.share().len()), group.server_share_len());
            assert!(!accepted.secret().is_empty());
        }
        Err(e) => assert_eq!(e.alert(), AlertDescription::ILLEGAL_PARAMETER, "{e:?}"),
    }
    if selector & 4 != 0 {
        if let Err(e) = g.start().unwrap().finish(rest) {
            assert_eq!(e.alert(), AlertDescription::ILLEGAL_PARAMETER, "{e:?}");
        }
    }
    if selector & 8 != 0 {
        // Our FIPS 203 §7.2 check against AWS-LC's own, called directly (the
        // provider's encapsulate runs our check first, so it cannot differ).
        let ours = check_encapsulation_key(KemAlgorithm::MlKem768, rest).is_ok();
        let theirs = aws_lc_rs::kem::EncapsulationKey::new(&aws_lc_rs::kem::ML_KEM_768, rest)
            .is_ok_and(|ek| ek.encapsulate().is_ok());
        assert_eq!(ours, theirs);
        if ours {
            assert!(
                PROVIDER
                    .kem(KemAlgorithm::MlKem768)
                    .unwrap()
                    .encapsulate(rest)
                    .is_ok()
            );
        }
    }
    if selector & 16 != 0 {
        let scheme = SCHEMES[usize::from((selector >> 5) & 3)];
        let split = rest.first().map_or(0, |b| usize::from(*b)).min(rest.len());
        let (key, sig) = rest.split_at(split);
        assert!(
            PROVIDER
                .signature_verifier()
                .verify(scheme, key, b"fuzz", sig)
                .is_err()
        );
    }
});
