//! Just enough DER to wrap test keys and ECDSA signatures (X.690). Only for
//! building inputs from the vectors; nothing here parses.

/// `id-ecPublicKey` (RFC 5480 §2.1.1).
const OID_EC_PUBLIC_KEY: &[u8] = &[0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
/// `secp256r1` (RFC 5480 §2.1.1.1).
pub(crate) const OID_P256: &[u8] = &[0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
/// `secp384r1` (RFC 5480 §2.1.1.1).
pub(crate) const OID_P384: &[u8] = &[0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x22];
/// `id-Ed25519` (RFC 8410 §3).
const OID_ED25519: &[u8] = &[0x06, 0x03, 0x2b, 0x65, 0x70];

fn push_len(out: &mut Vec<u8>, len: usize) {
    if len < 0x80 {
        out.push(len as u8);
    } else if len < 0x100 {
        out.push(0x81);
        out.push(len as u8);
    } else {
        out.push(0x82);
        out.push((len >> 8) as u8);
        out.push((len & 0xff) as u8);
    }
}

pub(crate) fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(content.len().saturating_add(4));
    out.push(tag);
    push_len(&mut out, content.len());
    out.extend_from_slice(content);
    out
}

fn concat(parts: &[&[u8]]) -> Vec<u8> {
    parts.concat()
}

/// A non-negative INTEGER from big-endian bytes.
fn uint(bytes: &[u8]) -> Vec<u8> {
    let start = bytes.iter().position(|b| *b != 0).unwrap_or(bytes.len());
    let trimmed = bytes.get(start..).unwrap_or(&[]);
    let mut content = Vec::with_capacity(trimmed.len().saturating_add(1));
    match trimmed.first() {
        None => content.push(0),
        Some(b) if b & 0x80 != 0 => content.push(0),
        Some(_) => {}
    }
    content.extend_from_slice(trimmed);
    tlv(0x02, &content)
}

/// `Ecdsa-Sig-Value ::= SEQUENCE { r INTEGER, s INTEGER }` (RFC 3279 §2.2.3),
/// the ECDSA signature form of TLS (RFC 8446 §4.2.3).
pub(crate) fn ecdsa_signature(r: &[u8], s: &[u8]) -> Vec<u8> {
    tlv(0x30, &concat(&[&uint(r), &uint(s)]))
}

/// `ECPrivateKey` (RFC 5915 §3) with the curve and the public key.
fn ec_private_key(d: &[u8], curve: Option<&[u8]>, public: &[u8]) -> Vec<u8> {
    let version = [0x02, 0x01, 0x01];
    let mut bits = vec![0u8];
    bits.extend_from_slice(public);
    let params = curve.map(|c| tlv(0xa0, c)).unwrap_or_default();
    tlv(
        0x30,
        &concat(&[
            &version,
            &tlv(0x04, d),
            &params,
            &tlv(0xa1, &tlv(0x03, &bits)),
        ]),
    )
}

/// A SEC 1 `ECPrivateKey` (RFC 5915) for a NIST curve.
pub(crate) fn sec1(d: &[u8], curve: &[u8], public: &[u8]) -> Vec<u8> {
    ec_private_key(d, Some(curve), public)
}

/// A PKCS #8 `PrivateKeyInfo` (RFC 5208) holding an EC key (RFC 5915 §2).
pub(crate) fn pkcs8_ec(d: &[u8], curve: &[u8], public: &[u8]) -> Vec<u8> {
    let alg = tlv(0x30, &concat(&[OID_EC_PUBLIC_KEY, curve]));
    let key = tlv(0x04, &ec_private_key(d, None, public));
    tlv(0x30, &concat(&[&[0x02, 0x01, 0x00], &alg, &key]))
}

/// A PKCS #8 v1 `PrivateKeyInfo` holding an Ed25519 seed (RFC 8410 §7).
pub(crate) fn pkcs8_ed25519(seed: &[u8]) -> Vec<u8> {
    let alg = tlv(0x30, OID_ED25519);
    let key = tlv(0x04, &tlv(0x04, seed));
    tlv(0x30, &concat(&[&[0x02, 0x01, 0x00], &alg, &key]))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ed25519_pkcs8_matches_rfc8410() {
        // RFC 8410 §10.3 example private key.
        let seed = [
            0xd4, 0xee, 0x72, 0xdb, 0xf9, 0x13, 0x58, 0x4a, 0xd5, 0xb6, 0xd8, 0xf1, 0xf7, 0x69,
            0xf8, 0xad, 0x3a, 0xfe, 0x7c, 0x28, 0xcb, 0xf1, 0xd4, 0xfb, 0xe0, 0x97, 0xa8, 0x8f,
            0x44, 0x75, 0x58, 0x42,
        ];
        let der = pkcs8_ed25519(&seed);
        assert_eq!(
            &der[..16],
            &[
                0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22,
                0x04, 0x20
            ]
        );
        assert_eq!(&der[16..], &seed);
    }

    #[test]
    fn integers() {
        assert_eq!(uint(&[0, 0, 1]), vec![2, 1, 1]);
        assert_eq!(uint(&[0x80]), vec![2, 2, 0, 0x80]);
        assert_eq!(uint(&[0, 0]), vec![2, 1, 0]);
        assert_eq!(tlv(4, &[0; 200])[..3], [4, 0x81, 200]);
        assert_eq!(tlv(4, &[0; 300])[..4], [4, 0x82, 1, 44]);
    }
}
