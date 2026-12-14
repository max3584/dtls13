//! Client certificates: whether the server asks for one, and how it is
//! verified.

use core::fmt;

use crate::codec::{DistinguishedName, DtlsVersion, SignatureScheme};
use rustls_pki_types::{CertificateDer, UnixTime};

use crate::cert::error::CertError;

/// The certificate types of a DTLS 1.2 CertificateRequest: `ecdsa_sign(64)`
/// only, which covers ECDSA and EdDSA client keys (RFC 8422 §5.5, §5.6:
/// "The certificate MUST contain an ECDSA- or EdDSA-capable public key").
/// RSA (`rsa_sign(1)`) is not requested (docs/DESIGN.md §2).
pub const DTLS12_CLIENT_CERTIFICATE_TYPES: &[u8] = &[64];

/// A DER `Name` (X.501), owned: one entry of certificate_authorities (RFC
/// 8446 §4.2.4) or of a DTLS 1.2 CertificateRequest (RFC 5246 §7.4.4).
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct DistinguishedNameBuf(Vec<u8>);

impl DistinguishedNameBuf {
    /// Takes the whole DER encoding of a `Name` (a SEQUENCE).
    pub fn new(der: Vec<u8>) -> Self {
        Self(der)
    }

    /// The DER bytes.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// The wire form for the codec.
    pub fn as_codec(&self) -> DistinguishedName<'_> {
        DistinguishedName(&self.0)
    }
}

impl fmt::Debug for DistinguishedNameBuf {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("DistinguishedNameBuf")
            .field(&format_args!("{} bytes", self.0.len()))
            .finish()
    }
}

/// What [`ClientCertVerifier::verify_client_cert`] returns when it accepts
/// a chain. It is a marker, not a proof: any code can make one with
/// [`ClientCertVerified::assertion`], so it says only what the verifier
/// that returned it claims.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct ClientCertVerified;

impl ClientCertVerified {
    /// Says that a chain was verified. For implementations of
    /// [`ClientCertVerifier`].
    pub fn assertion() -> Self {
        Self
    }
}

/// Decides whether and how the server authenticates clients by
/// certificate.
///
/// The handshake layer asks [`offer_client_auth`](Self::offer_client_auth)
/// whether to send a CertificateRequest, sends
/// [`supported_schemes`](Self::supported_schemes) in its
/// signature_algorithms and [`root_hint_subjects`](Self::root_hint_subjects)
/// as certificate_authorities, verifies the chain the client sends with
/// [`verify_client_cert`](Self::verify_client_cert) and its CertificateVerify
/// with [`verify_signature`](Self::verify_signature). An empty Certificate
/// from the client ends the handshake with certificate_required when
/// [`client_auth_mandatory`](Self::client_auth_mandatory) is true (RFC 8446
/// §4.4.2.4); [`CertError::CertificateRequired`] carries that alert. When
/// client authentication is not mandatory, a chain that
/// `verify_client_cert` refuses may leave the client unauthenticated
/// instead of ending the handshake (RFC 8446 §4.4.2.4); an error of
/// `verify_signature` always ends it (RFC 8446 §4.4.3).
pub trait ClientCertVerifier: Send + Sync + fmt::Debug {
    /// Whether to send a CertificateRequest at all.
    fn offer_client_auth(&self) -> bool {
        true
    }

    /// Whether a client without a certificate is refused.
    fn client_auth_mandatory(&self) -> bool;

    /// The CA names to send as certificate_authorities (DTLS 1.3) or in the
    /// CertificateRequest (DTLS 1.2). May be empty.
    fn root_hint_subjects(&self) -> &[DistinguishedNameBuf];

    /// Verifies the client's chain at time `now` (the caller's clock).
    ///
    /// # Errors
    ///
    /// A [`CertError`] naming the alert.
    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        now: UnixTime,
    ) -> Result<ClientCertVerified, CertError>;

    /// Verifies the client's CertificateVerify. `message` is what the
    /// signature covers, built by the handshake (for DTLS 1.3: 64 spaces,
    /// "TLS 1.3, client CertificateVerify", a 0 byte and the transcript
    /// hash, RFC 8446 §4.4.3; for DTLS 1.2: the handshake messages).
    /// [`verify_signature`](crate::cert::verify_signature) does the checks.
    ///
    /// # Errors
    ///
    /// A [`CertError`] naming the alert; see
    /// [`verify_signature`](crate::cert::verify_signature) for the default checks.
    fn verify_signature(
        &self,
        version: DtlsVersion,
        message: &[u8],
        end_entity: &CertificateDer<'_>,
        scheme: SignatureScheme,
        signature: &[u8],
    ) -> Result<(), CertError>;

    /// The schemes to send in the CertificateRequest's signature_algorithms
    /// (DTLS 1.3) or supported_signature_algorithms (DTLS 1.2), in order of
    /// preference.
    fn supported_schemes(&self) -> &[SignatureScheme];
}
