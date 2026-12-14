//! `KxPending::agree` keeps the private key: a DTLS 1.2 server completes
//! its one ECDHE key pair with a forged ClientKeyExchange and then with the
//! genuine one (docs/DESIGN.md §3.12, "As implemented (M11)"). The secret
//! is the peer's, every time; `finish` gives the same.

use dtls13::codec::NamedGroup;
use dtls13::crypto::{KxError, aws_lc_rs};

#[test]
fn agree_can_be_called_again_with_another_peer() {
    let p = aws_lc_rs::provider();
    for g in [
        NamedGroup::X25519,
        NamedGroup::SECP256R1,
        NamedGroup::SECP384R1,
        NamedGroup::X25519_MLKEM768,
    ] {
        let group = p.kx_group(g).unwrap();
        let server = group.start().unwrap();
        let a = group.accept(server.share()).unwrap();
        let b = group.accept(server.share()).unwrap();
        let (a_share, a_secret) = a.into_parts();
        let (b_share, b_secret) = b.into_parts();
        // the same key pair meets two peers, in either order, repeatedly
        for _ in 0..2 {
            assert_eq!(
                server.agree(&b_share).unwrap().secret_bytes(),
                b_secret.secret_bytes(),
                "{g:?}"
            );
            assert_eq!(
                server.agree(&a_share).unwrap().secret_bytes(),
                a_secret.secret_bytes(),
                "{g:?}"
            );
        }
        // an invalid value is refused and leaves the key usable
        let bad = vec![0u8; a_share.len() + 1];
        assert!(matches!(
            server.agree(&bad),
            Err(KxError::BadShareLength { .. } | KxError::InvalidPublicKey)
        ));
        assert_eq!(
            server.finish(&a_share).unwrap().secret_bytes(),
            a_secret.secret_bytes()
        );
    }
}
