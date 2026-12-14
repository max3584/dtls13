//! Errors of the certificate crate, sorted by what the caller must do.

use core::fmt;
use std::sync::Arc;

use crate::codec::{AlertDescription, DtlsVersion};
use crate::crypto::CryptoError;

/// What the caller does with a [`CertError`] (the tests check the mapping;
/// the handshake decides by the variant).
#[cfg(any(test, feature = "unstable-internals"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Disposition {
    /// The peer's certificate or signature is not acceptable: end the
    /// handshake with [`CertError::alert`] (RFC 8446 §6.2).
    ///
    /// One exception, for the server only: when
    /// [`ClientCertVerifier::verify_client_cert`](crate::cert::ClientCertVerifier::verify_client_cert)
    /// refuses a client's chain and client authentication is not mandatory,
    /// the server may instead go on with the client unauthenticated (RFC 8446
    /// §4.4.2.4: "if some aspect of the certificate chain was unacceptable
    /// ... the server MAY at its discretion either continue the handshake
    /// (considering the client unauthenticated) or abort the handshake").
    /// An error of a signature check
    /// ([`verify_signature`](crate::cert::verify_signature),
    /// [`ClientCertVerifier::verify_signature`](crate::cert::ClientCertVerifier::verify_signature))
    /// always ends the handshake: RFC 8446 §4.4.3, "If the verification
    /// fails, the receiver MUST terminate the handshake with a
    /// "decrypt_error" alert".
    Fatal,
    /// A local call was refused: a configuration mistake (a key that does
    /// not match its certificate, no trust anchors) or a local failure.
    /// Nothing was sent; fix the configuration.
    Refused,
}

/// A configuration mistake, refused when the configuration is built
/// ([`CertError::Config`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ConfigError {
    /// A certificate chain with no certificate. RFC 8446 §4.4.2: "The
    /// server's certificate_list MUST always be non-empty."
    EmptyChain,
    /// A certificate of the configuration is not DER X.509.
    BadCertificate,
    /// The private key does not belong to the end-entity certificate: its
    /// public key or its algorithm differs.
    KeyMismatch,
    /// The end-entity certificate has a key usage extension without
    /// digitalSignature. RFC 8446 §4.4.2.2: "the digitalSignature bit MUST
    /// be set if the Key Usage extension is present".
    NoDigitalSignature,
    /// The key type is not one this project signs or verifies with: ECDSA
    /// P-256, ECDSA P-384 or Ed25519 (docs/DESIGN.md §2; RSA is a
    /// non-goal).
    UnsupportedKey,
    /// No trust anchor was given to a verifier.
    NoTrustAnchors,
    /// A trust anchor could not be read.
    BadTrustAnchor,
    /// A certificate revocation list could not be read.
    BadRevocationList,
    /// A server name is not a valid DNS name, or the certificate given for
    /// it does not cover it.
    BadServerName,
    /// The same server name was given twice.
    DuplicateServerName,
    /// The certificate message would be longer than its `uint24` length
    /// (RFC 8446 §4.4.2).
    ChainTooLong,
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::EmptyChain => "the certificate chain is empty",
            Self::BadCertificate => "a certificate is not DER X.509",
            Self::KeyMismatch => "the private key does not match the end-entity certificate",
            Self::NoDigitalSignature => {
                "the end-entity certificate's key usage does not allow digitalSignature"
            }
            Self::UnsupportedKey => "the key type is not ECDSA P-256, ECDSA P-384 or Ed25519",
            Self::NoTrustAnchors => "no trust anchors",
            Self::BadTrustAnchor => "a trust anchor could not be read",
            Self::BadRevocationList => "a certificate revocation list could not be read",
            Self::BadServerName => "the server name is invalid or not covered by its certificate",
            Self::DuplicateServerName => "the server name was given twice",
            Self::ChainTooLong => "the certificate chain does not fit a Certificate message",
        })
    }
}

/// An error that is not one of the kinds this crate names, from a
/// user-supplied verifier. Two values are equal when they share the same
/// allocation.
#[derive(Clone, Debug)]
pub struct OtherError(pub Arc<dyn std::error::Error + Send + Sync>);

impl PartialEq for OtherError {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }
}

impl fmt::Display for OtherError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&self.0, f)
    }
}

/// An error of certificate selection or verification.
///
/// Errors about the peer's certificate or signature end the handshake and
/// name the alert of RFC 8446 §6.2 (and RFC 9846 §6.2) through
/// [`CertError::alert`]. Configuration mistakes ([`CertError::Config`])
/// refuse a local call and have no alert. No error carries secret
/// material.
#[derive(Clone, Debug, PartialEq)]
#[non_exhaustive]
pub enum CertError {
    /// The peer's certificate is not valid DER X.509 (or a part this crate
    /// reads is malformed). bad_certificate: "A certificate was corrupt".
    BadEncoding,
    /// The peer sent no certificate where one is required. RFC 8446
    /// §4.4.2.4: "abort the handshake with a "certificate_required"
    /// alert". DTLS 1.2 has no such alert: [`CertError::alert_for`] gives
    /// handshake_failure (RFC 5246 §7.4.6: the server may "respond with a
    /// fatal handshake_failure alert").
    CertificateRequired,
    /// No path from the certificate to a trust anchor. unknown_ca.
    UnknownIssuer,
    /// The certificate (or one of its issuers) expired before the time the
    /// caller passed in. certificate_expired.
    Expired,
    /// The certificate (or one of its issuers) is not valid yet at the time
    /// the caller passed in. certificate_expired ("has expired or is not
    /// currently valid").
    NotValidYet,
    /// A certificate of the chain is revoked by a configured revocation
    /// list. certificate_revoked.
    Revoked,
    /// No configured revocation list covers a certificate of the chain and
    /// the verifier requires one. certificate_unknown.
    UnknownRevocationStatus,
    /// A revocation list that covers the chain has expired and the
    /// verifier enforces expiry. certificate_unknown.
    ExpiredRevocationList,
    /// A signature inside the certificate chain does not verify.
    /// bad_certificate: "contained signatures that did not verify
    /// correctly" (RFC 8446 §6.2).
    BadChainSignature,
    /// A certificate of the chain is signed with an algorithm the verifier
    /// does not support, or one that does not fit the issuer's key.
    /// unsupported_certificate, the default of RFC 8446 §4.4.2.2 ("by
    /// default, "unsupported_certificate"").
    UnsupportedSignatureAlgorithm,
    /// The CertificateVerify (or DTLS 1.2 ServerKeyExchange) signature does
    /// not verify. RFC 8446 §4.4.3: "If the verification fails, the
    /// receiver MUST terminate the handshake with a "decrypt_error"
    /// alert."
    BadSignature,
    /// The CertificateVerify names a scheme that was not offered, that is
    /// not valid for the protocol version, or that does not fit the key
    /// of the end-entity certificate. RFC 8446 §4.4.3: "the signature
    /// algorithm used in the signature MUST be one of those present in the
    /// supported_signature_algorithms field" and "MUST be compatible with
    /// the key". illegal_parameter: "A field in the handshake was
    /// incorrect or inconsistent with other fields".
    UnsupportedSignatureScheme,
    /// The end-entity certificate's key is not of a type this project
    /// accepts (ECDSA P-256, ECDSA P-384, Ed25519; never RSA,
    /// docs/DESIGN.md §2), or the certificate cannot be used at all.
    /// unsupported_certificate: "A certificate was of an unsupported type".
    UnsupportedCertificate,
    /// The certificate's extended key usage does not allow the purpose
    /// (id-kp-clientAuth for a client), or its key usage does not allow
    /// digitalSignature (RFC 5280 §4.2.1.3). unsupported_certificate.
    InvalidPurpose,
    /// The certificate's names are outside the name constraints of an
    /// issuer (RFC 5280 §4.2.1.10). bad_certificate.
    NameConstraintViolation,
    /// The certificate is not valid for the expected name. bad_certificate.
    NotValidForName,
    /// The certificate breaks another X.509 rule (a CA certificate used as
    /// an end entity, a path length constraint, an unknown critical
    /// extension, ...). bad_certificate.
    InvalidCertificate(&'static str),
    /// The verifier accepted the certificate but the application refused
    /// the peer. access_denied: "A valid certificate or PSK was received,
    /// but when access control was applied, the sender decided not to
    /// proceed with negotiation."
    AccessDenied,
    /// Another error, from a user-supplied verifier. certificate_unknown.
    Other(OtherError),
    /// A configuration mistake: a local call is refused.
    Config(ConfigError),
    /// A local signing failure. internal_error.
    Crypto(CryptoError),
}

impl CertError {
    internal! {
        /// What the caller does with the error.
        #[cfg(any(test, feature = "unstable-internals"))]
        pub fn disposition(&self) -> Disposition {
            match self {
                Self::Config(_) => Disposition::Refused,
                _ => Disposition::Fatal,
            }
        }
    }

    /// The alert to send, by RFC 8446 §6.2 (DTLS 1.3). `None` for a
    /// configuration mistake.
    pub fn alert(&self) -> Option<AlertDescription> {
        Some(match self {
            Self::BadEncoding
            | Self::BadChainSignature
            | Self::NameConstraintViolation
            | Self::NotValidForName
            | Self::InvalidCertificate(_) => AlertDescription::BAD_CERTIFICATE,
            Self::CertificateRequired => AlertDescription::CERTIFICATE_REQUIRED,
            Self::UnknownIssuer => AlertDescription::UNKNOWN_CA,
            Self::Expired | Self::NotValidYet => AlertDescription::CERTIFICATE_EXPIRED,
            Self::Revoked => AlertDescription::CERTIFICATE_REVOKED,
            Self::UnknownRevocationStatus | Self::ExpiredRevocationList | Self::Other(_) => {
                AlertDescription::CERTIFICATE_UNKNOWN
            }
            Self::UnsupportedSignatureAlgorithm
            | Self::UnsupportedCertificate
            | Self::InvalidPurpose => AlertDescription::UNSUPPORTED_CERTIFICATE,
            Self::BadSignature => AlertDescription::DECRYPT_ERROR,
            Self::UnsupportedSignatureScheme => AlertDescription::ILLEGAL_PARAMETER,
            Self::AccessDenied => AlertDescription::ACCESS_DENIED,
            Self::Crypto(_) => AlertDescription::INTERNAL_ERROR,
            Self::Config(_) => return None,
        })
    }

    /// The alert for a protocol version: as [`CertError::alert`], except
    /// that DTLS 1.2 has no certificate_required alert (it was added by
    /// TLS 1.3) and uses handshake_failure instead (RFC 5246 §7.4.6).
    pub fn alert_for(&self, version: DtlsVersion) -> Option<AlertDescription> {
        match (self, version) {
            (Self::CertificateRequired, DtlsVersion::Dtls12) => {
                Some(AlertDescription::HANDSHAKE_FAILURE)
            }
            _ => self.alert(),
        }
    }
}

impl fmt::Display for CertError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BadEncoding => f.write_str("the certificate is not valid DER X.509"),
            Self::CertificateRequired => f.write_str("a client certificate is required"),
            Self::UnknownIssuer => f.write_str("the certificate's issuer is not trusted"),
            Self::Expired => f.write_str("the certificate has expired"),
            Self::NotValidYet => f.write_str("the certificate is not valid yet"),
            Self::Revoked => f.write_str("the certificate is revoked"),
            Self::UnknownRevocationStatus => {
                f.write_str("the certificate's revocation status is unknown")
            }
            Self::ExpiredRevocationList => f.write_str("the revocation list has expired"),
            Self::BadChainSignature => {
                f.write_str("a signature in the certificate chain does not verify")
            }
            Self::UnsupportedSignatureAlgorithm => {
                f.write_str("the certificate chain uses an unsupported signature algorithm")
            }
            Self::BadSignature => f.write_str("the handshake signature does not verify"),
            Self::UnsupportedSignatureScheme => {
                f.write_str("the signature scheme was not offered or does not fit the key")
            }
            Self::UnsupportedCertificate => {
                f.write_str("the certificate's key type is not supported")
            }
            Self::InvalidPurpose => {
                f.write_str("the certificate's extended key usage does not allow this use")
            }
            Self::NameConstraintViolation => {
                f.write_str("the certificate violates an issuer's name constraints")
            }
            Self::NotValidForName => f.write_str("the certificate is not valid for the name"),
            Self::InvalidCertificate(why) => write!(f, "invalid certificate: {why}"),
            Self::AccessDenied => f.write_str("the peer's certificate was refused by policy"),
            Self::Other(e) => write!(f, "certificate error: {e}"),
            Self::Config(e) => write!(f, "configuration: {e}"),
            Self::Crypto(e) => write!(f, "signing failed: {e}"),
        }
    }
}

impl std::error::Error for CertError {}

impl From<ConfigError> for CertError {
    fn from(e: ConfigError) -> Self {
        Self::Config(e)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_errors_are_refused_without_alert() {
        let e = CertError::from(ConfigError::KeyMismatch);
        assert_eq!(e.disposition(), Disposition::Refused);
        assert_eq!(e.alert(), None);
        assert_eq!(e.alert_for(DtlsVersion::Dtls12), None);
        assert!(e.to_string().contains("private key"));
    }

    #[test]
    fn other_errors_compare_by_allocation() {
        let a: Arc<dyn std::error::Error + Send + Sync> = Arc::new(fmt::Error);
        let x = CertError::Other(OtherError(a.clone()));
        assert_eq!(x, CertError::Other(OtherError(a)));
        assert_ne!(x, CertError::Other(OtherError(Arc::new(fmt::Error))));
        assert_eq!(x.alert(), Some(AlertDescription::CERTIFICATE_UNKNOWN));
    }
}
