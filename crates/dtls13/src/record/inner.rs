//! The TLS 1.3 / DTLS 1.3 record payload: TLSInnerPlaintext with padding,
//! sealed and opened with the AEAD (RFC 8446 §5.2 to §5.4, RFC 9147 §4).
//!
//! The framing around it (the header that is the additional data) is the
//! caller's, so the same code runs against the TLS 1.3 records of RFC 8448
//! in this module's tests.

use crate::codec::{ContentType, InnerPlaintext};
use crate::crypto::{AeadKey, TAG_LEN};
use crate::keys::OpenKey;

use crate::record::error::RecordError;

/// Writes `payload || content_type || zeros(padding)` at the start of
/// `buf` and seals it in place with `aead` at `seq`, appending the tag.
/// Returns the ciphertext length (the inner plaintext length plus
/// [`TAG_LEN`]).
///
/// The caller has checked the lengths against the record limits; this
/// checks only that `buf` is large enough.
pub(crate) fn seal_inner(
    aead: &dyn AeadKey,
    seq: u64,
    aad: &[u8],
    content_type: ContentType,
    payload: &[u8],
    padding: usize,
    buf: &mut [u8],
) -> Result<usize, RecordError> {
    if content_type.0 == 0 {
        return Err(RecordError::IllegalContentType(content_type));
    }
    let inner_len = payload
        .len()
        .checked_add(1)
        .and_then(|n| n.checked_add(padding))
        .ok_or(RecordError::PayloadTooLong {
            len: usize::MAX,
            max: usize::MAX,
        })?;
    let total = inner_len
        .checked_add(TAG_LEN)
        .ok_or(RecordError::BufferTooSmall { needed: usize::MAX })?;
    let body = buf
        .get_mut(..total)
        .ok_or(RecordError::BufferTooSmall { needed: total })?;
    let (content, rest) = body.split_at_mut(payload.len());
    content.copy_from_slice(payload);
    let (ty, rest) = rest
        .split_first_mut()
        .ok_or(RecordError::BufferTooSmall { needed: total })?;
    *ty = content_type.0;
    rest.fill(0); // padding, and the room for the tag
    aead.seal_in_place(seq, aad, body, inner_len)
        .map_err(RecordError::Crypto)
}

/// Why a record did not open.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum OpenFailure {
    /// The AEAD refused it.
    Auth,
}

/// The decrypted DTLSInnerPlaintext of a record: where the content ends,
/// the content type, and the padding.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Inner {
    pub(crate) content_len: usize,
    /// `None` when the plaintext is all zeros (RFC 8446 §5.4).
    pub(crate) content_type: Option<ContentType>,
    pub(crate) padding: usize,
}

/// Opens `buf` (ciphertext and tag) in place with `aead` at `seq`, and
/// finds the content type: the last non-zero byte (RFC 8446 §5.4).
///
/// On failure `buf` is zeroed, so no unauthenticated plaintext is left in
/// the caller's datagram.
pub(crate) fn open_inner(
    aead: &OpenKey,
    seq: u64,
    aad: &[u8],
    buf: &mut [u8],
) -> Result<Inner, OpenFailure> {
    let plaintext_len = match aead.open_in_place(seq, aad, buf) {
        Ok(pt) => pt.len(),
        Err(_) => {
            buf.fill(0);
            return Err(OpenFailure::Auth);
        }
    };
    let plaintext = buf.get(..plaintext_len).ok_or(OpenFailure::Auth)?;
    Ok(match InnerPlaintext::decode(plaintext) {
        Ok(inner) => Inner {
            content_len: inner.content.len(),
            content_type: Some(inner.content_type),
            padding: inner.padding,
        },
        Err(_) => Inner {
            content_len: 0,
            content_type: None,
            padding: plaintext_len,
        },
    })
}

// the tests build keys from the RFC 8448 secrets with the aws-lc-rs provider
#[cfg(all(
    test,
    feature = "aws-lc-rs",
    feature = "dangerous-keylog",
    feature = "tls13-prefix"
))]
mod tests {
    //! RFC 8448 §3: every protected TLS 1.3 record of the trace, sealed and
    //! opened with this module (the TLS 5-byte header is the additional
    //! data; DTLS uses the unified header instead, RFC 9147 §4, but the
    //! nonce, the inner plaintext and the AEAD are the same).

    use super::*;
    use crate::crypto::Secret;
    use crate::crypto::aws_lc_rs::TLS13_AES_128_GCM_SHA256;
    use crate::keys::{LabelPrefix, TrafficSecret};

    fn hex(s: &str) -> Vec<u8> {
        let s: String = s.split_whitespace().collect();
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    /// A step of the trace: role, step, fields.
    type Step = (String, String, Vec<(String, String)>);

    /// The "name = value" steps of the RFC 8448 §3 file of `dtls13::keys`.
    fn steps() -> Vec<Step> {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/keys/vectors/rfc8448_s3.txt"
        );
        let text = std::fs::read_to_string(path).unwrap();
        let mut out = Vec::new();
        for block in text.split("\n\n") {
            let mut role = String::new();
            let mut step = String::new();
            let mut fields = Vec::new();
            for line in block.lines() {
                if line.starts_with('#') {
                    continue;
                }
                let Some((k, v)) = line.split_once(" =") else {
                    continue;
                };
                let (k, v) = (k.trim().to_string(), v.trim().to_string());
                match k.as_str() {
                    "role" => role = v,
                    "step" => step = v,
                    _ => fields.push((k, v)),
                }
            }
            if !step.is_empty() {
                out.push((role, step, fields));
            }
        }
        out
    }

    fn field(fields: &[(String, String)], name: &str) -> Vec<u8> {
        hex(&fields.iter().find(|(k, _)| k == name).unwrap().1)
    }

    fn secret(steps: &[Step], label: &str) -> Vec<u8> {
        let (_, _, f) = steps
            .iter()
            .find(|(r, s, _)| r == "server" && s == &format!("derive secret \"{label}\":"))
            .unwrap();
        field(f, "expanded")
    }

    fn traffic(bytes: &[u8], epoch: u64) -> TrafficSecret {
        TrafficSecret::dangerous_from_secret(
            &TLS13_AES_128_GCM_SHA256,
            LabelPrefix::TLS13,
            Secret::new(bytes).unwrap(),
            epoch,
        )
        .unwrap()
    }

    #[test]
    fn rfc8448_section3_records() {
        let s = steps();
        let mut server_hs = traffic(&secret(&s, "tls13 s hs traffic"), 2);
        let mut client_hs = traffic(&secret(&s, "tls13 c hs traffic"), 2);
        let mut server_ap = traffic(&secret(&s, "tls13 s ap traffic"), 3);
        let mut client_ap = traffic(&secret(&s, "tls13 c ap traffic"), 3);
        let keys = [
            (
                server_hs.write_keys().unwrap(),
                server_hs.read_keys().unwrap(),
            ),
            (
                client_hs.write_keys().unwrap(),
                client_hs.read_keys().unwrap(),
            ),
            (
                server_ap.write_keys().unwrap(),
                server_ap.read_keys().unwrap(),
            ),
            (
                client_ap.write_keys().unwrap(),
                client_ap.read_keys().unwrap(),
            ),
        ];
        // (role, step, nth, key index, seq, content type)
        let records = [
            (
                "server",
                "send handshake record:",
                1,
                0,
                0,
                ContentType::HANDSHAKE,
            ),
            (
                "client",
                "send handshake record:",
                1,
                1,
                0,
                ContentType::HANDSHAKE,
            ),
            (
                "server",
                "send handshake record:",
                2,
                2,
                0,
                ContentType::HANDSHAKE,
            ),
            (
                "client",
                "send application_data record:",
                0,
                3,
                0,
                ContentType::APPLICATION_DATA,
            ),
            (
                "server",
                "send application_data record:",
                0,
                2,
                1,
                ContentType::APPLICATION_DATA,
            ),
            ("client", "send alert record:", 0, 3, 1, ContentType::ALERT),
            ("server", "send alert record:", 0, 2, 2, ContentType::ALERT),
        ];
        for (role, step, nth, k, seq, ct) in records {
            let (_, _, f) = s
                .iter()
                .filter(|(r, st, _)| r == role && st == step)
                .nth(nth)
                .unwrap();
            let payload = field(f, "payload");
            let complete = field(f, "complete_record");
            let (header, ciphertext) = complete.split_at(5);
            let (write, read) = &keys[k];
            let mut buf = vec![0u8; payload.len() + 1 + TAG_LEN];
            let n =
                seal_inner(write.aead.as_ref(), seq, header, ct, &payload, 0, &mut buf).unwrap();
            assert_eq!(&buf[..n], ciphertext, "{role} {step} {nth}: sealed bytes");
            let mut buf = ciphertext.to_vec();
            let inner = open_inner(&read.aead, seq, header, &mut buf).unwrap();
            assert_eq!(inner.content_type, Some(ct));
            assert_eq!(inner.padding, 0);
            assert_eq!(&buf[..inner.content_len], payload);
            // the wrong sequence number or header does not open, and
            // leaves nothing behind
            let mut buf = ciphertext.to_vec();
            assert_eq!(
                open_inner(&read.aead, seq + 1, header, &mut buf),
                Err(OpenFailure::Auth)
            );
            assert!(buf.iter().all(|&b| b == 0));
        }
    }

    #[test]
    fn padding_and_all_zero() {
        let s = steps();
        let mut sec = traffic(&secret(&s, "tls13 c ap traffic"), 3);
        let (w, r) = (sec.write_keys().unwrap(), sec.read_keys().unwrap());
        for (seq, padding) in [(0u64, 0usize), (1, 1), (2, 31), (3, 300)] {
            let mut buf = vec![0u8; 5 + 1 + padding + TAG_LEN];
            let n = seal_inner(
                w.aead.as_ref(),
                seq,
                b"aad",
                ContentType::APPLICATION_DATA,
                b"hello",
                padding,
                &mut buf,
            )
            .unwrap();
            assert_eq!(n, buf.len());
            let inner = open_inner(&r.aead, seq, b"aad", &mut buf).unwrap();
            assert_eq!(inner.content_type, Some(ContentType::APPLICATION_DATA));
            assert_eq!(inner.padding, padding);
            assert_eq!(&buf[..inner.content_len], b"hello");
        }
        // all zeros is authentic but has no content type (RFC 8446 §5.4):
        // seal 7 zero bytes directly with the AEAD
        let mut buf = vec![0u8; 7 + TAG_LEN];
        w.aead.seal_in_place(10, b"aad", &mut buf, 7).unwrap();
        let inner = open_inner(&r.aead, 10, b"aad", &mut buf).unwrap();
        assert_eq!(inner.content_type, None);
        // content type 0 is refused when sealing, and a short buffer too
        let mut buf = vec![0u8; 64];
        assert_eq!(
            seal_inner(w.aead.as_ref(), 11, b"", ContentType(0), b"x", 0, &mut buf),
            Err(RecordError::IllegalContentType(ContentType(0)))
        );
        let mut buf = vec![0u8; 1 + 1 + TAG_LEN - 1];
        assert_eq!(
            seal_inner(
                w.aead.as_ref(),
                12,
                b"",
                ContentType::ALERT,
                b"x",
                0,
                &mut buf
            ),
            Err(RecordError::BufferTooSmall { needed: 18 })
        );
    }
}
