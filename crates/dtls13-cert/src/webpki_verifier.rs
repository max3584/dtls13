//! The default client certificate verifier, on rustls-webpki.

use core::fmt;
use std::sync::Arc;

use dtls13_codec::{DtlsVersion, SignatureScheme};
use dtls13_crypto::{CryptoProvider, SUPPORTED_SCHEMES};
use rustls_pki_types::{
    AlgorithmIdentifier, CertificateDer, CertificateRevocationListDer, InvalidSignature,
    SignatureVerificationAlgorithm, TrustAnchor, UnixTime, alg_id,
};
use webpki::{
    CertRevocationList, EndEntityCert, ExpirationPolicy, KeyUsage, OwnedCertRevocationList,
    RevocationCheckDepth, RevocationOptionsBuilder, UnknownStatusPolicy,
};

use crate::client::{ClientCertVerified, ClientCertVerifier, DistinguishedNameBuf};
use crate::error::{CertError, ConfigError};
use crate::signature::verify_signature;
use crate::x509::CertInfo;

/// A chain signature algorithm checked by the crypto provider: one TLS 1.3
/// scheme with the X.509 identifiers of its key and its signature.
struct ProviderAlgorithm {
    provider: Arc<dyn CryptoProvider>,
    scheme: SignatureScheme,
    public_key_alg_id: AlgorithmIdentifier,
    signature_alg_id: AlgorithmIdentifier,
}

impl fmt::Debug for ProviderAlgorithm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProviderAlgorithm")
            .field("scheme", &self.scheme)
            .finish_non_exhaustive()
    }
}

impl SignatureVerificationAlgorithm for ProviderAlgorithm {
    fn verify_signature(
        &self,
        public_key: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), InvalidSignature> {
        self.provider
            .signature_verifier()
            .verify(self.scheme, public_key, message, signature)
            .map_err(|_| InvalidSignature)
    }

    fn public_key_alg_id(&self) -> AlgorithmIdentifier {
        self.public_key_alg_id
    }

    fn signature_alg_id(&self) -> AlgorithmIdentifier {
        self.signature_alg_id
    }
}

/// The X.509 identifiers of the schemes the provider can check in a chain:
/// ECDSA P-256 with SHA-256, ECDSA P-384 with SHA-384, Ed25519. An issuer
/// key of another type, or a curve signing with another hash, is not
/// checked by the provider ([`CertError::UnsupportedSignatureAlgorithm`]);
/// [`WebPkiClientVerifierBuilder::with_extra_chain_algorithms`] adds more.
fn provider_algorithms(provider: &Arc<dyn CryptoProvider>) -> Vec<ProviderAlgorithm> {
    let table = [
        (
            SignatureScheme::ECDSA_SECP256R1_SHA256,
            alg_id::ECDSA_P256,
            alg_id::ECDSA_SHA256,
        ),
        (
            SignatureScheme::ECDSA_SECP384R1_SHA384,
            alg_id::ECDSA_P384,
            alg_id::ECDSA_SHA384,
        ),
        (SignatureScheme::ED25519, alg_id::ED25519, alg_id::ED25519),
    ];
    let supported = provider.signature_verifier().supported_schemes();
    table
        .into_iter()
        .filter(|(s, _, _)| supported.contains(s))
        .map(|(scheme, pk, sig)| ProviderAlgorithm {
            provider: provider.clone(),
            scheme,
            public_key_alg_id: pk,
            signature_alg_id: sig,
        })
        .collect()
}

/// Verifies client certificates with rustls-webpki (path building to the
/// trust anchors, validity at the caller's time, extended key usage
/// id-kp-clientAuth, name constraints, basic constraints, optional CRLs),
/// and their CertificateVerify with the crypto provider.
///
/// Client keys must be ECDSA P-256, ECDSA P-384 or Ed25519
/// ([`CertError::UnsupportedCertificate`] otherwise, RSA included:
/// docs/DESIGN.md §2). Chain signatures are checked by the provider for the
/// same three schemes; more can be added for the CAs' signatures only.
pub struct WebPkiClientVerifier {
    roots: Vec<TrustAnchor<'static>>,
    root_subjects: Vec<DistinguishedNameBuf>,
    crls: Vec<CertRevocationList<'static>>,
    revocation_depth: RevocationCheckDepth,
    unknown_status: UnknownStatusPolicy,
    expiration: ExpirationPolicy,
    mandatory: bool,
    offer: bool,
    provider: Arc<dyn CryptoProvider>,
    algorithms: Vec<ProviderAlgorithm>,
    extra_algorithms: &'static [&'static dyn SignatureVerificationAlgorithm],
    schemes: Vec<SignatureScheme>,
}

impl WebPkiClientVerifier {
    /// A builder trusting `roots` (DER certificates; each becomes a trust
    /// anchor), checking signatures with `provider`. By default client
    /// authentication is mandatory, the root subjects are sent as hints,
    /// and there are no CRLs.
    pub fn builder(
        roots: Vec<CertificateDer<'static>>,
        provider: Arc<dyn CryptoProvider>,
    ) -> WebPkiClientVerifierBuilder {
        WebPkiClientVerifierBuilder {
            roots,
            provider,
            crls: Vec::new(),
            mandatory: true,
            offer: true,
            hints: true,
            revocation_depth: RevocationCheckDepth::Chain,
            unknown_status: UnknownStatusPolicy::Deny,
            expiration: ExpirationPolicy::Ignore,
            extra_algorithms: &[],
        }
    }
}

impl fmt::Debug for WebPkiClientVerifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WebPkiClientVerifier")
            .field("roots", &self.roots.len())
            .field("crls", &self.crls.len())
            .field("mandatory", &self.mandatory)
            .field("schemes", &self.schemes)
            .finish_non_exhaustive()
    }
}

/// Builds a [`WebPkiClientVerifier`].
pub struct WebPkiClientVerifierBuilder {
    roots: Vec<CertificateDer<'static>>,
    provider: Arc<dyn CryptoProvider>,
    crls: Vec<CertificateRevocationListDer<'static>>,
    mandatory: bool,
    offer: bool,
    hints: bool,
    revocation_depth: RevocationCheckDepth,
    unknown_status: UnknownStatusPolicy,
    expiration: ExpirationPolicy,
    extra_algorithms: &'static [&'static dyn SignatureVerificationAlgorithm],
}

impl fmt::Debug for WebPkiClientVerifierBuilder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WebPkiClientVerifierBuilder")
            .field("roots", &self.roots.len())
            .field("crls", &self.crls.len())
            .field("mandatory", &self.mandatory)
            .finish_non_exhaustive()
    }
}

impl WebPkiClientVerifierBuilder {
    /// Lets clients without a certificate in (as unauthenticated clients):
    /// [`client_auth_mandatory`](ClientCertVerifier::client_auth_mandatory)
    /// becomes false. A certificate that is sent is still verified; whether
    /// the handshake goes on unauthenticated when the chain is refused is
    /// the handshake layer's choice (RFC 8446 §4.4.2.4). A CertificateVerify
    /// that fails always ends the handshake (RFC 8446 §4.4.3).
    pub fn allow_unauthenticated(mut self) -> Self {
        self.mandatory = false;
        self
    }

    /// Never sends a CertificateRequest (and so never authenticates
    /// clients).
    pub fn never_request(mut self) -> Self {
        self.offer = false;
        self.mandatory = false;
        self
    }

    /// Does not send the root subjects as certificate_authorities.
    pub fn without_root_hints(mut self) -> Self {
        self.hints = false;
        self
    }

    /// Checks revocation against these CRLs (DER, RFC 5280 §5).
    pub fn with_crls(
        mut self,
        crls: impl IntoIterator<Item = CertificateRevocationListDer<'static>>,
    ) -> Self {
        self.crls.extend(crls);
        self
    }

    /// Checks revocation of the end-entity certificate only (by default
    /// every certificate of the chain is checked when CRLs are given).
    pub fn only_check_end_entity_revocation(mut self) -> Self {
        self.revocation_depth = RevocationCheckDepth::EndEntity;
        self
    }

    /// Accepts a certificate that no configured CRL covers (by default, with
    /// CRLs configured, such a certificate is
    /// [`CertError::UnknownRevocationStatus`]).
    pub fn allow_unknown_revocation_status(mut self) -> Self {
        self.unknown_status = UnknownStatusPolicy::Allow;
        self
    }

    /// Refuses a CRL whose nextUpdate has passed
    /// ([`CertError::ExpiredRevocationList`]). Off by default, as in
    /// rustls.
    pub fn enforce_revocation_expiration(mut self) -> Self {
        self.expiration = ExpirationPolicy::Enforce;
        self
    }

    /// More algorithms for the signatures inside the chain (for example a
    /// CA with an RSA key, using rustls-webpki's own `aws_lc_rs` or `ring`
    /// algorithms). The client's own key and its CertificateVerify stay
    /// limited to the provider's schemes.
    pub fn with_extra_chain_algorithms(
        mut self,
        algorithms: &'static [&'static dyn SignatureVerificationAlgorithm],
    ) -> Self {
        self.extra_algorithms = algorithms;
        self
    }

    /// Builds the verifier.
    ///
    /// # Errors
    ///
    /// [`ConfigError::NoTrustAnchors`], [`ConfigError::BadTrustAnchor`],
    /// [`ConfigError::BadRevocationList`].
    pub fn build(self) -> Result<WebPkiClientVerifier, CertError> {
        if self.roots.is_empty() {
            return Err(ConfigError::NoTrustAnchors.into());
        }
        let mut roots = Vec::with_capacity(self.roots.len());
        let mut root_subjects = Vec::new();
        for root in &self.roots {
            let anchor = webpki::anchor_from_trusted_cert(root)
                .map_err(|_| ConfigError::BadTrustAnchor)?
                .to_owned();
            if self.hints {
                let info =
                    CertInfo::parse(root.as_ref()).map_err(|_| ConfigError::BadTrustAnchor)?;
                let dn = DistinguishedNameBuf::new(info.subject().to_vec());
                if !root_subjects.contains(&dn) {
                    root_subjects.push(dn);
                }
            }
            roots.push(anchor);
        }
        let crls = self
            .crls
            .iter()
            .map(|der| {
                OwnedCertRevocationList::from_der(der.as_ref())
                    .map(CertRevocationList::from)
                    .map_err(|_| CertError::from(ConfigError::BadRevocationList))
            })
            .collect::<Result<Vec<_>, _>>()?;
        let algorithms = provider_algorithms(&self.provider);
        let supported = self.provider.signature_verifier().supported_schemes();
        let schemes = SUPPORTED_SCHEMES
            .iter()
            .copied()
            .filter(|s| supported.contains(s))
            .collect();
        Ok(WebPkiClientVerifier {
            roots,
            root_subjects,
            crls,
            revocation_depth: self.revocation_depth,
            unknown_status: self.unknown_status,
            expiration: self.expiration,
            mandatory: self.mandatory,
            offer: self.offer,
            provider: self.provider,
            algorithms,
            extra_algorithms: self.extra_algorithms,
            schemes,
        })
    }
}

/// Maps a rustls-webpki error to the alert-bearing kind.
fn map_webpki_error(e: webpki::Error) -> CertError {
    use webpki::Error as E;
    #[allow(deprecated)]
    match e {
        E::BadDer | E::BadDerTime | E::TrailingData(_) | E::MalformedExtensions => {
            CertError::BadEncoding
        }
        E::CertExpired { .. } => CertError::Expired,
        E::CertNotValidYet { .. } => CertError::NotValidYet,
        E::CertRevoked => CertError::Revoked,
        E::UnknownRevocationStatus => CertError::UnknownRevocationStatus,
        E::CrlExpired { .. } => CertError::ExpiredRevocationList,
        E::UnknownIssuer => CertError::UnknownIssuer,
        E::InvalidSignatureForPublicKey => CertError::BadChainSignature,
        E::UnsupportedSignatureAlgorithm
        | E::UnsupportedSignatureAlgorithmContext(_)
        | E::UnsupportedSignatureAlgorithmForPublicKey
        | E::UnsupportedSignatureAlgorithmForPublicKeyContext(_)
        | E::SignatureAlgorithmMismatch => CertError::UnsupportedSignatureAlgorithm,
        E::RequiredEkuNotFound | E::RequiredEkuNotFoundContext(_) | E::EmptyEkuExtension => {
            CertError::InvalidPurpose
        }
        E::NameConstraintViolation => CertError::NameConstraintViolation,
        E::CertNotValidForName(_) => CertError::NotValidForName,
        E::CaUsedAsEndEntity => CertError::InvalidCertificate("a CA certificate as end entity"),
        E::EndEntityUsedAsCa => CertError::InvalidCertificate("an end-entity certificate as CA"),
        E::PathLenConstraintViolated => {
            CertError::InvalidCertificate("a path length constraint is violated")
        }
        E::UnsupportedCriticalExtension => {
            CertError::InvalidCertificate("an unknown critical extension")
        }
        E::UnsupportedCertVersion => CertError::InvalidCertificate("not an X.509 v3 certificate"),
        E::InvalidCertValidity => CertError::InvalidCertificate("notAfter is before notBefore"),
        E::CertDistrusted => CertError::UnknownIssuer,
        E::MaximumPathBuildCallsExceeded
        | E::MaximumPathDepthExceeded
        | E::MaximumSignatureChecksExceeded
        | E::MaximumNameConstraintComparisonsExceeded => {
            CertError::InvalidCertificate("the chain is too complex to build")
        }
        _ => CertError::InvalidCertificate("rejected by rustls-webpki"),
    }
}

impl ClientCertVerifier for WebPkiClientVerifier {
    fn offer_client_auth(&self) -> bool {
        self.offer
    }

    fn client_auth_mandatory(&self) -> bool {
        self.mandatory
    }

    fn root_hint_subjects(&self) -> &[DistinguishedNameBuf] {
        &self.root_subjects
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        now: UnixTime,
    ) -> Result<ClientCertVerified, CertError> {
        let info = CertInfo::parse(end_entity.as_ref())?;
        let Some(scheme) = info.key_type().signature_scheme() else {
            return Err(CertError::UnsupportedCertificate);
        };
        if !self.schemes.contains(&scheme) {
            return Err(CertError::UnsupportedCertificate);
        }
        // rustls-webpki checks the end entity's extended key usage but not
        // its key usage: a key that may not sign cannot make a
        // CertificateVerify (RFC 5280 §4.2.1.3: digitalSignature "when the
        // subject public key is used for verifying digital signatures")
        if !info.allows_digital_signature() {
            return Err(CertError::InvalidPurpose);
        }
        let ee = EndEntityCert::try_from(end_entity).map_err(map_webpki_error)?;
        let mut algs: Vec<&dyn SignatureVerificationAlgorithm> = Vec::with_capacity(
            self.algorithms
                .len()
                .saturating_add(self.extra_algorithms.len()),
        );
        algs.extend(
            self.algorithms
                .iter()
                .map(|a| a as &dyn SignatureVerificationAlgorithm),
        );
        algs.extend(self.extra_algorithms.iter().copied());
        let crl_refs: Vec<&CertRevocationList<'_>> = self.crls.iter().collect();
        let revocation = if crl_refs.is_empty() {
            None
        } else {
            // fails closed: the builder refuses only an empty list, which
            // is excluded above
            let builder = RevocationOptionsBuilder::new(&crl_refs)
                .map_err(|_| CertError::UnknownRevocationStatus)?;
            Some(
                builder
                    .with_depth(self.revocation_depth)
                    .with_status_policy(self.unknown_status)
                    .with_expiration_policy(self.expiration)
                    .build(),
            )
        };
        ee.verify_for_usage(
            &algs,
            &self.roots,
            intermediates,
            now,
            KeyUsage::client_auth(),
            revocation,
            None,
        )
        .map_err(map_webpki_error)?;
        Ok(ClientCertVerified::assertion())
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
