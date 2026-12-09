//! What a handshake signature covers, which schemes may be used, and the
//! check of a peer's signature.

use dtls13_codec::{DtlsVersion, SignatureScheme};
use dtls13_crypto::{CryptoError, SUPPORTED_SCHEMES, SignatureVerifier};

use crate::error::CertError;
use crate::x509::CertInfo;

/// Which endpoint signs a CertificateVerify. The two use different
/// context strings (RFC 8446 §4.4.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Side {
    /// The client.
    Client,
    /// The server.
    Server,
}

/// The context string of a server's CertificateVerify (RFC 8446 §4.4.3,
/// RFC 9846 §4.5.2): "The context string for a server signature is "TLS
/// 1.3, server CertificateVerify"". DTLS 1.3 uses the TLS 1.3 string
/// unchanged (RFC 9147 §5.9 changes only the key schedule labels).
pub const SERVER_CONTEXT: &[u8] = b"TLS 1.3, server CertificateVerify";

/// The context string of a client's CertificateVerify (RFC 8446 §4.4.3):
/// "The context string for a client signature is "TLS 1.3, client
/// CertificateVerify"".
pub const CLIENT_CONTEXT: &[u8] = b"TLS 1.3, client CertificateVerify";

/// The length of the padding before the context string: "octet 32 (0x20)
/// repeated 64 times" (RFC 8446 §4.4.3).
pub const PAD_LEN: usize = 64;

/// The content a DTLS 1.3 CertificateVerify signs (RFC 8446 §4.4.3): 64
/// bytes of 0x20, the context string of `side`, a 0 byte, and
/// `transcript_hash` = Transcript-Hash(Handshake Context, Certificate).
///
/// "The digital signature is then computed over the concatenation of: A
/// string that consists of octet 32 (0x20) repeated 64 times; The context
/// string; A single 0 byte which serves as the separator; The content to be
/// signed".
pub fn tls13_signed_content(side: Side, transcript_hash: &[u8]) -> Vec<u8> {
    let context = match side {
        Side::Server => SERVER_CONTEXT,
        Side::Client => CLIENT_CONTEXT,
    };
    let mut out = Vec::with_capacity(
        PAD_LEN
            .saturating_add(context.len())
            .saturating_add(1)
            .saturating_add(transcript_hash.len()),
    );
    out.resize(PAD_LEN, 0x20);
    out.extend_from_slice(context);
    out.push(0);
    out.extend_from_slice(transcript_hash);
    out
}

/// The content a DTLS 1.2 ServerKeyExchange signs (RFC 8422 §5.4, RFC 5246
/// §7.4.3): `ClientHello.random + ServerHello.random +
/// ServerKeyExchange.params`, where `params` is the encoded
/// `ServerECDHParams`. ECDSA hashes it with the scheme's hash; Ed25519
/// signs it as it is ("rawdata").
pub fn dtls12_server_key_exchange_content(
    client_random: &[u8; 32],
    server_random: &[u8; 32],
    params: &[u8],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(64usize.saturating_add(params.len()));
    out.extend_from_slice(client_random);
    out.extend_from_slice(server_random);
    out.extend_from_slice(params);
    out
}

// A DTLS 1.2 CertificateVerify signs `handshake_messages` itself (RFC 8422
// §5.8: "computed over handshake messages exchanged so far"; RFC 5246
// §7.4.8), each message in the single-fragment form of RFC 6347 §4.2.6 (the
// form `dtls13_keys::Transcript12` hashes). There is no extra content to
// build: the caller passes those bytes as the message.

/// Whether `scheme` may sign a handshake message (CertificateVerify, or the
/// DTLS 1.2 ServerKeyExchange) in `version`, by the protocol's rules alone.
///
/// - DTLS 1.3 (RFC 8446 §4.4.3): never an RSASSA-PKCS1-v1_5 scheme ("RSA
///   signatures MUST use an RSASSA-PSS algorithm") and never SHA-1 ("The
///   SHA-1 algorithm MUST NOT be used in any signatures of
///   CertificateVerify messages").
/// - DTLS 1.2: never SHA-1 here, though RFC 5246 allowed it (RFC 9325
///   §4.5, for RSA: "SHA-1 or MD5 MUST NOT be used"; RFC 9155 deprecates
///   both), and Ed25519 is allowed (RFC 8422 §5.1.3).
/// - Both: never MD5, SHA-224 or DSA (RFC 8446 §4.2.3: "In particular,
///   MD5 \[SLOTH\], SHA-224, and DSA MUST NOT be used"), so only the hash
///   values SHA-256 (4), SHA-384 (5), SHA-512 (6) and Intrinsic (8, RFC
///   8422 §5.1.3) pass.
pub fn usable_for_handshake(version: DtlsVersion, scheme: SignatureScheme) -> bool {
    let [hash, sig] = scheme.0.to_be_bytes();
    let hash_ok = matches!(hash, 4..=6 | 8);
    // signature byte 2 is DSA (RFC 5246 §7.4.1.4.1)
    if !hash_ok || sig == 2 {
        return false;
    }
    match version {
        DtlsVersion::Dtls12 => true,
        // DTLS 1.3, and its stricter rule for any later version
        _ => !matches!(
            scheme,
            SignatureScheme::RSA_PKCS1_SHA256
                | SignatureScheme::RSA_PKCS1_SHA384
                | SignatureScheme::RSA_PKCS1_SHA512
        ),
    }
}

/// The first scheme of `ours` (in our order of preference) that the peer
/// offered in `peer` and that may sign handshake messages in `version`.
///
/// RFC 8446 §4.2.3: the peer's values "are indicated in descending order of
/// preference"; whose preference wins is the implementation's choice. Like
/// rustls and OpenSSL by default, this takes ours. An empty `peer` (no
/// signature_algorithms) gives `None`: DTLS 1.3 requires the extension
/// (RFC 8446 §4.2.3, missing_extension), and the DTLS 1.2 default
/// `{sha1,ecdsa}` (RFC 5246 §7.4.1.4.1) is SHA-1, which is not used.
pub fn select_scheme(
    version: DtlsVersion,
    ours: &[SignatureScheme],
    peer: &[SignatureScheme],
) -> Option<SignatureScheme> {
    ours.iter()
        .copied()
        .find(|s| peer.contains(s) && usable_for_handshake(version, *s))
}

/// Checks the peer's handshake signature: a CertificateVerify (both
/// versions) or a DTLS 1.2 ServerKeyExchange.
///
/// `message` is what the signature covers: [`tls13_signed_content`] for
/// DTLS 1.3, `handshake_messages` for a DTLS 1.2 CertificateVerify,
/// [`dtls12_server_key_exchange_content`] for a ServerKeyExchange.
/// `offered` is the list we sent (signature_algorithms of the
/// CertificateRequest or the ClientHello). `end_entity` is the first
/// certificate of the peer's chain, already verified.
///
/// The checks, in order:
///
/// 1. `scheme` is in `offered` and usable in `version`
///    ([`usable_for_handshake`]). RFC 8446 §4.4.3: "the signature algorithm
///    used in the signature MUST be one of those present in the
///    supported_signature_algorithms field"; RFC 5246 §7.4.8 likewise.
/// 2. The scheme fits the certificate's key: "the signature algorithm MUST
///    be compatible with the key in the sender's end-entity certificate".
///    The ECDSA schemes name the curve, as in TLS 1.3. (DTLS 1.2 did not
///    bind the curve to the hash, RFC 8446 §4.2.3; the providers here verify
///    only the TLS 1.3 pairs, so a DTLS 1.2 peer with a P-384 key that signs
///    with SHA-256 is refused. docs/DESIGN.md §3.11, "As implemented".)
/// 3. The signature verifies.
///
/// # Errors
///
/// [`CertError::UnsupportedSignatureScheme`] (illegal_parameter) for 1 and
/// 2; [`CertError::BadEncoding`] if `end_entity` cannot be read;
/// [`CertError::BadSignature`] (decrypt_error) for 3.
pub fn verify_signature(
    verifier: &dyn SignatureVerifier,
    version: DtlsVersion,
    offered: &[SignatureScheme],
    end_entity: &[u8],
    scheme: SignatureScheme,
    message: &[u8],
    signature: &[u8],
) -> Result<(), CertError> {
    if !offered.contains(&scheme) || !usable_for_handshake(version, scheme) {
        return Err(CertError::UnsupportedSignatureScheme);
    }
    let info = CertInfo::parse(end_entity)?;
    if info.key_type().signature_scheme() != Some(scheme) || !SUPPORTED_SCHEMES.contains(&scheme) {
        return Err(CertError::UnsupportedSignatureScheme);
    }
    verifier
        .verify(scheme, info.public_key(), message, signature)
        .map_err(|e| match e {
            CryptoError::UnsupportedAlgorithm => CertError::UnsupportedSignatureScheme,
            _ => CertError::BadSignature,
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn content_layout() {
        let c = tls13_signed_content(Side::Client, &[7; 48]);
        assert_eq!(c.len(), 64 + 33 + 1 + 48);
        assert!(c[..64].iter().all(|b| *b == 0x20));
        assert_eq!(&c[64..97], CLIENT_CONTEXT);
        assert_eq!(c[97], 0);
        assert_eq!(&c[98..], &[7; 48]);
        let s = tls13_signed_content(Side::Server, &[]);
        assert_eq!(&s[64..97], SERVER_CONTEXT);
        assert_eq!(s.len(), 98);
    }

    #[test]
    fn server_key_exchange_content() {
        let c = dtls12_server_key_exchange_content(&[1; 32], &[2; 32], &[3, 0, 23]);
        assert_eq!(&c[..32], &[1; 32]);
        assert_eq!(&c[32..64], &[2; 32]);
        assert_eq!(&c[64..], &[3, 0, 23]);
    }
}
