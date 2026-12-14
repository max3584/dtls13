//! Server certificates seen from the client: how the client verifies the
//! server's chain, its name and its CertificateVerify (or DTLS 1.2
//! ServerKeyExchange) signature.

use core::fmt;
use std::sync::Arc;

use crate::codec::{DtlsVersion, SignatureScheme};
use crate::crypto::{CryptoProvider, SUPPORTED_SCHEMES};
use rustls_pki_types::{CertificateDer, ServerName, UnixTime};

use crate::cert::error::CertError;
use crate::cert::signature::verify_signature;
use crate::cert::x509::CertInfo;

/// What [`ServerCertVerifier::verify_server_cert`] returns when it accepts
/// a chain. A marker, not a proof: any code can make one with
/// [`ServerCertVerified::assertion`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct ServerCertVerified;

impl ServerCertVerified {
    /// Says that a chain was verified. For implementations of
    /// [`ServerCertVerifier`].
    pub fn assertion() -> Self {
        Self
    }
}

/// Decides whether the client accepts the server's certificate.
///
/// The client sends [`supported_schemes`](Self::supported_schemes) as its
/// signature_algorithms (RFC 8446 §4.2.3), verifies the chain the server
/// sends with [`verify_server_cert`](Self::verify_server_cert) against the
/// name the client connects to, and the server's proof of its key with
/// [`verify_signature`](Self::verify_signature): the CertificateVerify in
/// DTLS 1.3 (RFC 8446 §4.4.3), the ServerKeyExchange in DTLS 1.2 (RFC 8422
/// §5.4). Any error ends the handshake with the error's alert (RFC 8446
/// §4.4.2.4: "If the server supplies an empty Certificate message, the
/// client MUST abort the handshake with a "decode_error" alert"; a
/// refused chain is the verifier's alert).
pub trait ServerCertVerifier: Send + Sync + fmt::Debug {
    /// Verifies the server's chain at time `now` (the caller's clock) for
    /// `server_name`: a DNS name (also sent as server_name, RFC 6066 §3)
    /// or an IP address (matched against the certificate's IP address
    /// names; never sent, RFC 6066 §3: "Literal IPv4 and IPv6 addresses
    /// are not permitted in "HostName"").
    ///
    /// # Errors
    ///
    /// A [`CertError`] naming the alert.
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        now: UnixTime,
    ) -> Result<ServerCertVerified, CertError>;

    /// Verifies the server's signature: `message` is what it covers, built
    /// by the handshake (for DTLS 1.3 the CertificateVerify content of RFC
    /// 8446 §4.4.3 with "TLS 1.3, server CertificateVerify", for DTLS 1.2
    /// the ServerKeyExchange params of RFC 8422 §5.4).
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

    /// The schemes the client offers in signature_algorithms, in order of
    /// preference. Not empty.
    fn supported_schemes(&self) -> &[SignatureScheme];
}

/// The schemes of [`SUPPORTED_SCHEMES`] the provider verifies.
pub(crate) fn provider_schemes(provider: &dyn CryptoProvider) -> Vec<SignatureScheme> {
    let supported = provider.signature_verifier().supported_schemes();
    SUPPORTED_SCHEMES
        .iter()
        .copied()
        .filter(|s| supported.contains(s))
        .collect()
}

/// Verifiers that skip checks. Only for tests and for networks where the
/// peer is authenticated some other way.
pub mod danger {
    use super::*;

    /// Accepts **any** server certificate whose key is of a supported type
    /// (ECDSA P-256, ECDSA P-384, Ed25519), for any name, at any time, from
    /// any issuer. The server's signature (CertificateVerify,
    /// ServerKeyExchange) is still checked against that certificate, so the
    /// server holds the key of the certificate it sent, but nothing says
    /// whose key that is: an active attacker on the path can impersonate
    /// the server. This is what "skip verification" settings of other
    /// libraries do (webrtc-rs `dtls`'s `insecure_skip_verify`). Use
    /// `WebPkiServerVerifier` (feature `webpki`) wherever possible; with
    /// this one, check the connection's peer certificates yourself (for
    /// example pin the key).
    pub struct AcceptAnyServerCert {
        provider: Arc<dyn CryptoProvider>,
        schemes: Vec<SignatureScheme>,
    }

    impl AcceptAnyServerCert {
        /// A verifier that checks signatures with `provider`.
        pub fn new(provider: Arc<dyn CryptoProvider>) -> Self {
            let schemes = provider_schemes(&*provider);
            Self { provider, schemes }
        }
    }

    impl fmt::Debug for AcceptAnyServerCert {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.debug_struct("AcceptAnyServerCert")
                .field("schemes", &self.schemes)
                .finish_non_exhaustive()
        }
    }

    impl ServerCertVerifier for AcceptAnyServerCert {
        fn verify_server_cert(
            &self,
            end_entity: &CertificateDer<'_>,
            _intermediates: &[CertificateDer<'_>],
            _server_name: &ServerName<'_>,
            _now: UnixTime,
        ) -> Result<ServerCertVerified, CertError> {
            let info = CertInfo::parse(end_entity.as_ref())?;
            match info.key_type().signature_scheme() {
                Some(s) if self.schemes.contains(&s) => Ok(ServerCertVerified::assertion()),
                _ => Err(CertError::UnsupportedCertificate),
            }
        }

        fn verify_signature(
            &self,
            version: DtlsVersion,
            message: &[u8],
            end_entity: &CertificateDer<'_>,
            scheme: SignatureScheme,
            signature: &[u8],
        ) -> Result<(), CertError> {
            verify_signature(
                self.provider.signature_verifier(),
                version,
                &self.schemes,
                end_entity.as_ref(),
                scheme,
                message,
                signature,
            )
        }

        fn supported_schemes(&self) -> &[SignatureScheme] {
            &self.schemes
        }
    }
}
