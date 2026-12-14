//! HKDF-Expand-Label and Derive-Secret (RFC 8446 §7.1) with the label prefix
//! as a parameter (RFC 9147 §5.9).

use core::fmt;

use crate::crypto::{HashOutput, Hkdf, Secret};

use crate::keys::error::{Input, KeyError};

/// The longest `HkdfLabel.label`, prefix included (`opaque label<7..255>`,
/// RFC 8446 §7.1).
#[cfg(feature = "unstable-internals")]
pub const MAX_LABEL_LEN: usize = 255;

/// The longest `HkdfLabel.context` (`opaque context<0..255>`, RFC 8446
/// §7.1).
#[cfg(feature = "unstable-internals")]
pub const MAX_CONTEXT_LEN: usize = 255;

/// The longest output of any derivation in this crate: the `uint16 length`
/// of `HkdfLabel` (RFC 8446 §7.1). HKDF-Expand allows less still (`255 *
/// HashLen`, RFC 5869 §2.3).
pub const MAX_OUTPUT_LEN: usize = u16::MAX as usize;

/// The prefix of every `HkdfLabel.label`.
///
/// RFC 9147 §5.9: "Section 7.1 of \[TLS13\] specifies that HKDF-Expand-Label
/// uses a label prefix of "tls13 ". For DTLS 1.3, that label SHALL be
/// "dtls13". This ensures key separation between DTLS 1.3 and TLS 1.3.
/// Note that there is no trailing space".
///
/// The type has no public constructor. [`LabelPrefix::DTLS13`] is the only
/// prefix a DTLS connection uses. `LabelPrefix::TLS13` (`"tls13 "`, also six
/// bytes) exists only with the feature `tls13-prefix`, to check this crate
/// against the TLS 1.3 test vectors of RFC 8448; it is not in the default
/// API so that a DTLS connection cannot be built with it by mistake.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct LabelPrefix(&'static [u8]);

impl LabelPrefix {
    /// `"dtls13"`, six bytes with no trailing space: DTLS 1.3 (RFC 9147
    /// §5.9).
    pub const DTLS13: Self = Self(b"dtls13");

    /// `"tls13 "`, six bytes with a trailing space: TLS 1.3 (RFC 8446
    /// §7.1). Only for checking against the RFC 8448 test vectors (feature
    /// `tls13-prefix`); a DTLS connection must never use it.
    #[cfg(any(test, feature = "tls13-prefix"))]
    #[cfg_attr(docsrs, doc(cfg(feature = "tls13-prefix")))]
    pub const TLS13: Self = Self(b"tls13 ");

    /// The prefix bytes.
    #[cfg(any(test, feature = "unstable-internals"))]
    pub const fn as_bytes(self) -> &'static [u8] {
        self.0
    }
}

impl fmt::Debug for LabelPrefix {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "LabelPrefix({:?})", self.0.escape_ascii().to_string())
    }
}

/// Checks the `HkdfLabel` bounds of RFC 8446 §7.1 and returns the encoded
/// length fields: `uint16 length`, the label length with its prefix, and
/// the context length.
fn hkdf_label_header(
    prefix: LabelPrefix,
    label: &[u8],
    context: &[u8],
    out_len: usize,
) -> Result<([u8; 2], u8, u8), KeyError> {
    // `opaque label<7..255>`: the six-byte prefix plus a label of at least
    // one byte.
    let full = prefix.0.len().saturating_add(label.len());
    let label_len = match u8::try_from(full) {
        Ok(n) if !label.is_empty() => n,
        _ => return Err(KeyError::InvalidLabel { len: label.len() }),
    };
    let context_len =
        u8::try_from(context.len()).map_err(|_| KeyError::ContextTooLong { len: context.len() })?;
    let length = u16::try_from(out_len).map_err(|_| KeyError::OutputTooLong {
        max: MAX_OUTPUT_LEN,
        requested: out_len,
    })?;
    Ok((length.to_be_bytes(), label_len, context_len))
}

/// HKDF-Expand-Label (RFC 8446 §7.1) into `out`:
///
/// ```text
/// HKDF-Expand-Label(Secret, Label, Context, Length) =
///     HKDF-Expand(Secret, HkdfLabel, Length)
///
/// struct {
///     uint16 length = Length;
///     opaque label<7..255> = prefix + Label;
///     opaque context<0..255> = Context;
/// } HkdfLabel;
/// ```
///
/// with `prefix` [`LabelPrefix::DTLS13`] in DTLS 1.3 (RFC 9147 §5.9). The
/// output length is `out.len()`.
///
/// # Errors
///
/// - [`KeyError::InvalidLabel`]: `label` is empty, or longer than 249
///   bytes (255 with the prefix).
/// - [`KeyError::ContextTooLong`]: `context` is longer than 255 bytes.
/// - [`KeyError::OutputTooLong`]: `out` is longer than 65535 bytes or than
///   HKDF-Expand allows (`255 * HashLen`).
/// - [`KeyError::InvalidLength`]: `secret` is shorter than the hash length
///   (RFC 5869 §2.3).
pub fn hkdf_expand_label(
    hkdf: &dyn Hkdf,
    prefix: LabelPrefix,
    secret: &Secret,
    label: &[u8],
    context: &[u8],
    out: &mut [u8],
) -> Result<(), KeyError> {
    let (length, label_len, context_len) = hkdf_label_header(prefix, label, context, out.len())?;
    check_prk(hkdf, secret)?;
    let info: [&[u8]; 6] = [
        &length,
        &[label_len],
        prefix.0,
        label,
        &[context_len],
        context,
    ];
    Ok(hkdf.expand(secret, &info, out)?)
}

/// HKDF-Expand-Label to a new [`Secret`] of `len` bytes (a secret of the key
/// schedule, a Finished key).
///
/// # Errors
///
/// As [`hkdf_expand_label`], and [`KeyError::InvalidLength`] when `len` is
/// zero or longer than [`MAX_HASH_LEN`](crate::crypto::MAX_HASH_LEN).
pub fn hkdf_expand_label_secret(
    hkdf: &dyn Hkdf,
    prefix: LabelPrefix,
    secret: &Secret,
    label: &[u8],
    context: &[u8],
    len: usize,
) -> Result<Secret, KeyError> {
    let (length, label_len, context_len) = hkdf_label_header(prefix, label, context, len)?;
    check_prk(hkdf, secret)?;
    if len == 0 || len > crate::crypto::MAX_HASH_LEN {
        return Err(KeyError::length(Input::DerivedSecret, len));
    }
    let info: [&[u8]; 6] = [
        &length,
        &[label_len],
        prefix.0,
        label,
        &[context_len],
        context,
    ];
    Ok(hkdf.expand_secret(secret, &info, len)?)
}

/// Derive-Secret (RFC 8446 §7.1):
///
/// ```text
/// Derive-Secret(Secret, Label, Messages) =
///     HKDF-Expand-Label(Secret, Label, Transcript-Hash(Messages), Hash.length)
/// ```
///
/// `transcript_hash` is `Transcript-Hash(Messages)`, from a
/// [`Transcript`](crate::keys::Transcript) or, for `Messages` empty, the hash of
/// the empty string.
///
/// # Errors
///
/// As [`hkdf_expand_label`], and [`KeyError::InvalidLength`] when
/// `transcript_hash` is not the length of the HKDF's hash (a hash of the
/// wrong function).
pub fn derive_secret(
    hkdf: &dyn Hkdf,
    prefix: LabelPrefix,
    secret: &Secret,
    label: &[u8],
    transcript_hash: &HashOutput,
) -> Result<Secret, KeyError> {
    let hash_len = hkdf.hash().output_len();
    if transcript_hash.len() != hash_len {
        return Err(KeyError::length(
            Input::TranscriptHash,
            transcript_hash.len(),
        ));
    }
    hkdf_expand_label_secret(
        hkdf,
        prefix,
        secret,
        label,
        transcript_hash.as_bytes(),
        hash_len,
    )
}

/// RFC 5869 §2.3: the PRK is at least `HashLen` bytes. The provider checks
/// it too ([`check_expand`](crate::crypto::check_expand)); checking here
/// gives the same error whatever the provider.
fn check_prk(hkdf: &dyn Hkdf, secret: &Secret) -> Result<(), KeyError> {
    if secret.len() < hkdf.hash().output_len() {
        return Err(KeyError::length(Input::Prk, secret.len()));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prefixes_are_six_bytes() {
        assert_eq!(LabelPrefix::DTLS13.as_bytes(), b"dtls13");
        assert_eq!(LabelPrefix::TLS13.as_bytes(), b"tls13 ");
        assert_eq!(LabelPrefix::DTLS13.as_bytes().len(), 6);
        assert_eq!(LabelPrefix::TLS13.as_bytes().len(), 6);
        assert_eq!(
            format!("{:?}", LabelPrefix::DTLS13),
            r#"LabelPrefix("dtls13")"#
        );
    }

    #[test]
    fn header_bounds() {
        let p = LabelPrefix::DTLS13;
        assert_eq!(
            hkdf_label_header(p, b"", b"", 1),
            Err(KeyError::InvalidLabel { len: 0 })
        );
        assert!(hkdf_label_header(p, &[b'a'; 249], b"", 1).is_ok());
        assert_eq!(
            hkdf_label_header(p, &[b'a'; 250], b"", 1),
            Err(KeyError::InvalidLabel { len: 250 })
        );
        assert!(hkdf_label_header(p, b"a", &[0; 255], 1).is_ok());
        assert_eq!(
            hkdf_label_header(p, b"a", &[0; 256], 1),
            Err(KeyError::ContextTooLong { len: 256 })
        );
        assert_eq!(hkdf_label_header(p, b"key", b"", 16), Ok(([0, 16], 9, 0)));
        assert!(hkdf_label_header(p, b"a", b"", 65535).is_ok());
        assert_eq!(
            hkdf_label_header(p, b"a", b"", 65536),
            Err(KeyError::OutputTooLong {
                max: 65535,
                requested: 65536
            })
        );
    }
}
