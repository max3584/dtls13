//! The alert and disposition of every `CertError` (docs/DESIGN.md §9.1,
//! "Alert mapping for every CertError"), against RFC 8446 §6.2.

use std::sync::Arc;

use dtls13::cert::{CertError, ConfigError, Disposition, OtherError};
use dtls13::codec::{AlertDescription as A, DtlsVersion};
use dtls13::crypto::CryptoError;

#[test]
fn every_error_has_its_alert() {
    let other: Arc<dyn std::error::Error + Send + Sync> = Arc::new(std::fmt::Error);
    let table = [
        // "bad_certificate: A certificate was corrupt, contained signatures
        // that did not verify correctly, etc."
        (CertError::BadEncoding, A::BAD_CERTIFICATE),
        (CertError::BadChainSignature, A::BAD_CERTIFICATE),
        (CertError::NameConstraintViolation, A::BAD_CERTIFICATE),
        (CertError::NotValidForName, A::BAD_CERTIFICATE),
        (CertError::InvalidCertificate("x"), A::BAD_CERTIFICATE),
        // RFC 8446 §4.4.2.4
        (CertError::CertificateRequired, A::CERTIFICATE_REQUIRED),
        // "unknown_ca: ... the CA certificate could not be located or could
        // not be matched with a known trust anchor"
        (CertError::UnknownIssuer, A::UNKNOWN_CA),
        // "certificate_expired: A certificate has expired or is not
        // currently valid"
        (CertError::Expired, A::CERTIFICATE_EXPIRED),
        (CertError::NotValidYet, A::CERTIFICATE_EXPIRED),
        // "certificate_revoked: A certificate was revoked by its signer"
        (CertError::Revoked, A::CERTIFICATE_REVOKED),
        // "certificate_unknown: Some other (unspecified) issue arose"
        (CertError::UnknownRevocationStatus, A::CERTIFICATE_UNKNOWN),
        (CertError::ExpiredRevocationList, A::CERTIFICATE_UNKNOWN),
        (CertError::Other(OtherError(other)), A::CERTIFICATE_UNKNOWN),
        // "unsupported_certificate: A certificate was of an unsupported type"
        (
            CertError::UnsupportedSignatureAlgorithm,
            A::UNSUPPORTED_CERTIFICATE,
        ),
        (
            CertError::UnsupportedCertificate,
            A::UNSUPPORTED_CERTIFICATE,
        ),
        (CertError::InvalidPurpose, A::UNSUPPORTED_CERTIFICATE),
        // RFC 8446 §4.4.3: "MUST terminate the handshake with a
        // "decrypt_error" alert"
        (CertError::BadSignature, A::DECRYPT_ERROR),
        (CertError::UnsupportedSignatureScheme, A::ILLEGAL_PARAMETER),
        (CertError::AccessDenied, A::ACCESS_DENIED),
        (
            CertError::Crypto(CryptoError::Unspecified),
            A::INTERNAL_ERROR,
        ),
    ];
    for (e, alert) in table {
        assert_eq!(e.alert(), Some(alert), "{e:?}");
        assert_eq!(e.disposition(), Disposition::Fatal, "{e:?}");
        assert!(!e.to_string().is_empty());
        let in12 = if e == CertError::CertificateRequired {
            A::HANDSHAKE_FAILURE
        } else {
            alert
        };
        assert_eq!(e.alert_for(DtlsVersion::Dtls12), Some(in12), "{e:?}");
        assert_eq!(e.alert_for(DtlsVersion::Dtls13), Some(alert), "{e:?}");
    }
}

#[test]
fn configuration_errors_are_refused() {
    for c in [
        ConfigError::EmptyChain,
        ConfigError::BadCertificate,
        ConfigError::KeyMismatch,
        ConfigError::NoDigitalSignature,
        ConfigError::UnsupportedKey,
        ConfigError::NoTrustAnchors,
        ConfigError::BadTrustAnchor,
        ConfigError::BadRevocationList,
        ConfigError::BadServerName,
        ConfigError::DuplicateServerName,
        ConfigError::ChainTooLong,
    ] {
        let e = CertError::from(c);
        assert_eq!(e.disposition(), Disposition::Refused);
        assert_eq!(e.alert(), None);
        assert!(e.to_string().starts_with("configuration: "));
    }
}

#[test]
fn errors_are_send_sync_and_clone() {
    fn check<T: Send + Sync + Clone + std::error::Error + 'static>() {}
    check::<CertError>();
}
