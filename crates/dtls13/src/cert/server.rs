//! The server's certificate: a chain with its signing key, how well it fits
//! a ClientHello, and resolvers that choose one per ClientHello.

use core::fmt;
use std::collections::HashMap;
use std::sync::Arc;

use crate::codec::{
    Asn1Cert, Certificate, Certificate12, CertificateEntry, DistinguishedName, DtlsVersion, Encode,
    Extensions, List, NamedGroup, SignatureScheme,
};
use crate::crypto::{CryptoProvider, PrivateKeyDer, SUPPORTED_SCHEMES, SigningKey};
use rustls_pki_types::CertificateDer;

use crate::cert::error::{CertError, ConfigError};
use crate::cert::signature::{Side, tls13_signed_content, usable_for_handshake};
use crate::cert::x509::{CertInfo, CertSignatureAlgorithm, KeyType};

/// What the server knows from a ClientHello when it chooses a certificate
/// (RFC 8446 §4.4.2.2).
///
/// The lists are as the client sent them, GREASE (RFC 8701) included; an
/// absent extension is an empty list (or `None` where absence and an empty
/// list differ).
#[derive(Clone, Copy, Debug)]
#[non_exhaustive]
pub struct ClientHelloInfo<'a> {
    /// The negotiated version.
    pub version: DtlsVersion,
    /// The host name of server_name (RFC 6066 §3), if sent.
    pub server_name: Option<&'a str>,
    /// The protocols the client offered in ALPN (RFC 7301 §3.1).
    pub alpn: &'a [&'a [u8]],
    /// signature_algorithms (RFC 8446 §4.2.3): the schemes the client
    /// verifies in CertificateVerify (and in certificates, without
    /// signature_algorithms_cert). Empty when absent.
    pub signature_schemes: &'a [SignatureScheme],
    /// signature_algorithms_cert, if sent: the schemes the client
    /// verifies in certificates.
    pub signature_schemes_cert: Option<&'a [SignatureScheme]>,
    /// supported_groups (RFC 8446 §4.2.7; elliptic_curves in DTLS 1.2, RFC
    /// 8422 §5.1.1), if sent. DTLS 1.2 requires an ECDSA certificate's
    /// curve to be in it (RFC 8422 §5.3).
    pub supported_groups: Option<&'a [NamedGroup]>,
    /// certificate_authorities (RFC 8446 §4.2.4), the CAs the client
    /// trusts. Empty when absent.
    pub certificate_authorities: &'a [DistinguishedName<'a>],
}

impl<'a> ClientHelloInfo<'a> {
    /// A ClientHello of `version` with signature_algorithms
    /// `signature_schemes` and nothing else.
    pub fn new(version: DtlsVersion, signature_schemes: &'a [SignatureScheme]) -> Self {
        Self {
            version,
            server_name: None,
            alpn: &[],
            signature_schemes,
            signature_schemes_cert: None,
            supported_groups: None,
            certificate_authorities: &[],
        }
    }

    /// With server_name.
    pub fn with_server_name(mut self, name: &'a str) -> Self {
        self.server_name = Some(name);
        self
    }

    /// With ALPN.
    pub fn with_alpn(mut self, protocols: &'a [&'a [u8]]) -> Self {
        self.alpn = protocols;
        self
    }

    /// With signature_algorithms_cert.
    pub fn with_signature_schemes_cert(mut self, schemes: &'a [SignatureScheme]) -> Self {
        self.signature_schemes_cert = Some(schemes);
        self
    }

    /// With supported_groups.
    pub fn with_supported_groups(mut self, groups: &'a [NamedGroup]) -> Self {
        self.supported_groups = Some(groups);
        self
    }

    /// With certificate_authorities.
    pub fn with_certificate_authorities(mut self, cas: &'a [DistinguishedName<'a>]) -> Self {
        self.certificate_authorities = cas;
        self
    }

    /// The schemes that apply to certificate signatures:
    /// signature_algorithms_cert if sent, else signature_algorithms (RFC
    /// 8446 §4.2.3: "If no "signature_algorithms_cert" extension is
    /// present, then the "signature_algorithms" extension also applies to
    /// signatures appearing in certificates").
    pub fn cert_schemes(&self) -> &'a [SignatureScheme] {
        self.signature_schemes_cert
            .unwrap_or(self.signature_schemes)
    }
}

/// How well a [`CertifiedKey`] fits a ClientHello, when it fits at all.
/// Larger is better: [`Ord`] compares `chain_advertised` first.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Suitability {
    /// Every certificate signature of the chain uses a scheme the client
    /// advertised for certificates. RFC 8446 §4.4.2.2: "All certificates
    /// provided by the server MUST be signed by a signature algorithm
    /// advertised by the client if it is able to provide such a chain".
    /// When false, the chain is a fallback ("If the server cannot produce
    /// a certificate chain that is signed only via the indicated supported
    /// algorithms, then it SHOULD continue the handshake by sending the
    /// client a certificate chain of its choice").
    pub chain_advertised: bool,
    /// A certificate of the chain was issued by (or is) one of the client's
    /// certificate_authorities. RFC 8446 §4.2.4: they "SHOULD be used by
    /// the receiving endpoint to guide certificate selection".
    pub known_authority: bool,
}

/// A certificate chain with its private key, as the server sends it.
///
/// The Certificate message bodies of both versions are encoded once when
/// the key is built and shared by every connection (docs/DESIGN.md §6).
pub struct CertifiedKey {
    chain: Vec<CertificateDer<'static>>,
    key: Arc<dyn SigningKey>,
    key_type: KeyType,
    /// The signature of every certificate that is validated, with the
    /// issuer's key type when the chain holds the issuer. A self-issued last
    /// certificate is taken for a trust anchor and left out without checking
    /// that it is self-signed (a self-issued key-rollover certificate at the
    /// end of a chain would be left out too); this only affects ranking.
    signatures: Vec<(CertSignatureAlgorithm, Option<KeyType>)>,
    /// The issuer and subject names of every certificate.
    names: Vec<Vec<u8>>,
    body13: Arc<[u8]>,
    body12: Arc<[u8]>,
}

impl CertifiedKey {
    /// A chain (end-entity first, then its issuers) with the key of the
    /// end-entity certificate.
    ///
    /// # Errors
    ///
    /// [`CertError::Config`] with [`ConfigError::EmptyChain`],
    /// [`ConfigError::BadCertificate`] (a certificate is not DER X.509),
    /// [`ConfigError::UnsupportedKey`] (the key is not ECDSA P-256, ECDSA
    /// P-384 or Ed25519), [`ConfigError::KeyMismatch`] (the key's public
    /// key or scheme differs from the certificate's),
    /// [`ConfigError::NoDigitalSignature`] (RFC 8446 §4.4.2.2) or
    /// [`ConfigError::ChainTooLong`].
    pub fn new(
        chain: Vec<CertificateDer<'static>>,
        key: Arc<dyn SigningKey>,
    ) -> Result<Self, CertError> {
        let infos = chain
            .iter()
            .map(|c| CertInfo::parse(c.as_ref()).map_err(|_| ConfigError::BadCertificate))
            .collect::<Result<Vec<_>, _>>()?;
        let ee = infos.first().ok_or(ConfigError::EmptyChain)?;
        let key_type = ee.key_type();
        let Some(scheme) = key_type.signature_scheme() else {
            return Err(ConfigError::UnsupportedKey.into());
        };
        if !SUPPORTED_SCHEMES.contains(&key.scheme()) {
            return Err(ConfigError::UnsupportedKey.into());
        }
        if key.scheme() != scheme || key.public_key() != ee.public_key() {
            return Err(ConfigError::KeyMismatch.into());
        }
        if !ee.allows_digital_signature() {
            return Err(ConfigError::NoDigitalSignature.into());
        }

        let mut signatures = Vec::with_capacity(infos.len());
        for (i, info) in infos.iter().enumerate() {
            let next = i.checked_add(1).and_then(|n| infos.get(n));
            // RFC 8446 §4.2.3: "The signatures on certificates that are
            // self-signed or certificates that are trust anchors are not
            // validated, since they begin a certification path"
            if next.is_none() && info.is_self_issued() {
                continue;
            }
            signatures.push((info.signature_algorithm(), next.map(|n| n.key_type())));
        }
        let names = infos
            .iter()
            .flat_map(|i| [i.issuer().to_vec(), i.subject().to_vec()])
            .collect();

        let entries: Vec<CertificateEntry<'_>> = chain
            .iter()
            .map(|c| CertificateEntry {
                cert_data: c.as_ref(),
                extensions: Extensions::EMPTY,
            })
            .collect();
        let body13 = Certificate {
            certificate_request_context: &[],
            certificate_list: List::from_items(&entries),
        }
        .encode_to_vec()
        .map_err(|_| ConfigError::ChainTooLong)?;
        let asn1: Vec<Asn1Cert<'_>> = chain.iter().map(|c| Asn1Cert(c.as_ref())).collect();
        let body12 = Certificate12 {
            certificate_list: List::from_items(&asn1),
        }
        .encode_to_vec()
        .map_err(|_| ConfigError::ChainTooLong)?;
        drop(entries);
        drop(asn1);
        drop(infos);

        Ok(Self {
            chain,
            key,
            key_type,
            signatures,
            names,
            body13: body13.into(),
            body12: body12.into(),
        })
    }

    /// [`CertifiedKey::new`] with the key loaded from DER by `provider`.
    ///
    /// # Errors
    ///
    /// As [`CertifiedKey::new`]; a key the provider cannot load (an RSA key
    /// among them) is [`ConfigError::UnsupportedKey`].
    pub fn from_der(
        chain: Vec<CertificateDer<'static>>,
        key: PrivateKeyDer<'_>,
        provider: &dyn CryptoProvider,
    ) -> Result<Self, CertError> {
        let key = provider
            .load_signing_key(key)
            .map_err(|_| ConfigError::UnsupportedKey)?;
        Self::new(chain, key)
    }

    /// The chain, end-entity first.
    pub fn chain(&self) -> &[CertificateDer<'static>] {
        &self.chain
    }

    /// The end-entity certificate.
    pub fn end_entity(&self) -> &CertificateDer<'static> {
        // `new` refuses an empty chain, so the index is in range
        #[allow(clippy::indexing_slicing)]
        &self.chain[0]
    }

    /// The signing key.
    pub fn key(&self) -> &Arc<dyn SigningKey> {
        &self.key
    }

    internal! {
        /// The type of the end-entity key.
        #[cfg(feature = "unstable-internals")]
        pub fn key_type(&self) -> KeyType {
            self.key_type
        }
    }

    /// The scheme of every signature this key makes.
    pub fn scheme(&self) -> SignatureScheme {
        self.key.scheme()
    }

    internal! {
        /// The encoded body of the Certificate message (without the handshake
        /// header): for DTLS 1.3 with an empty certificate_request_context and
        /// no extensions per entry (RFC 8446 §4.4.2), for DTLS 1.2 the plain
        /// list (RFC 5246 §7.4.2).
        pub fn certificate_body(&self, version: DtlsVersion) -> &Arc<[u8]> {
            match version {
                DtlsVersion::Dtls12 => &self.body12,
                _ => &self.body13,
            }
        }
    }

    internal! {
        /// How well this key fits `hello`, or `None` if it cannot be used.
        ///
        /// It cannot be used when:
        ///
        /// - the client did not offer the key's scheme in signature_algorithms
        ///   (RFC 8446 §4.4.2.2: the key "MUST be compatible with the selected
        ///   authentication algorithm from the client's "signature_algorithms"
        ///   extension"; RFC 8446 §4.4.3: the CertificateVerify scheme "MUST be
        ///   one offered in the client's "signature_algorithms" extension"),
        ///   or the scheme may not sign handshake messages in the version. This
        ///   holds in DTLS 1.2 too, although its ECDSA values name only the hash:
        ///   the key signs with its own scheme ([`SigningKey`] has one), so a
        ///   P-384 key needs ecdsa_secp384r1_sha384 offered (aws-lc-rs signs
        ///   P-384 only with SHA-384 and P-256 only with SHA-256);
        /// - for DTLS 1.2, the key is ECDSA and its curve is not in the
        ///   client's supported_groups (RFC 8422 §5.3: "If the client has used
        ///   a Supported Elliptic Curves Extension, the public key in the
        ///   server's certificate MUST respect the client's choice of elliptic
        ///   curves");
        /// - the chain is not advertised and uses SHA-1 that the client did not
        ///   advertise (RFC 8446 §4.4.2.2: the fallback chain "MAY do so if the
        ///   client's advertisement permits it, and MUST NOT do so otherwise").
        pub fn suitability(&self, hello: &ClientHelloInfo<'_>) -> Option<Suitability> {
            let scheme = self.scheme();
            if !hello.signature_schemes.contains(&scheme)
                || !usable_for_handshake(hello.version, scheme)
            {
                return None;
            }
            if hello.version == DtlsVersion::Dtls12
                && let (Some(group), Some(groups)) =
                    (self.key_type.named_group(), hello.supported_groups)
                && !groups.contains(&group)
            {
                return None;
            }
            let cert_schemes = hello.cert_schemes();
            // In DTLS 1.2 the ECDSA values name only the hash (RFC 8446 §4.2.3:
            // "the old semantics did not constrain the signing curve"), so the
            // issuer's curve does not matter there.
            let dtls12 = hello.version == DtlsVersion::Dtls12;
            let chain_advertised = self.signatures.iter().all(|(alg, issuer)| {
                alg.scheme(if dtls12 { None } else { *issuer })
                    .is_some_and(|s| cert_schemes.contains(&s))
            });
            if !chain_advertised {
                // each SHA-1 signature needs its own legacy scheme advertised
                let sha1_unadvertised = self.signatures.iter().any(|(alg, _)| {
                    alg.is_sha1() && !alg.scheme(None).is_some_and(|s| cert_schemes.contains(&s))
                });
                if sha1_unadvertised {
                    return None;
                }
            }
            let known_authority = hello
                .certificate_authorities
                .iter()
                .any(|ca| self.names.iter().any(|n| n.as_slice() == ca.0));
            Some(Suitability {
                chain_advertised,
                known_authority,
            })
        }
    }

    /// Signs `message` with the key's scheme.
    ///
    /// # Errors
    ///
    /// [`CertError::Crypto`] (internal_error) when the provider fails.
    pub fn sign(&self, message: &[u8]) -> Result<Vec<u8>, CertError> {
        self.key.sign(message).map_err(CertError::Crypto)
    }

    internal! {
        /// The scheme and signature of a DTLS 1.3 CertificateVerify over
        /// `transcript_hash` = Transcript-Hash(Handshake Context, Certificate)
        /// (RFC 8446 §4.4.3), signed as `side`.
        ///
        /// # Errors
        ///
        /// As [`CertifiedKey::sign`].
        pub fn sign_certificate_verify(
            &self,
            side: Side,
            transcript_hash: &[u8],
        ) -> Result<(SignatureScheme, Vec<u8>), CertError> {
            let content = tls13_signed_content(side, transcript_hash);
            Ok((self.scheme(), self.sign(&content)?))
        }
    }
}

impl fmt::Debug for CertifiedKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CertifiedKey")
            .field("chain_len", &self.chain.len())
            .field("key_type", &self.key_type)
            .field("scheme", &self.scheme())
            .finish_non_exhaustive()
    }
}

/// Chooses the server's certificate and key for a ClientHello.
pub trait ResolvesServerCert: Send + Sync + fmt::Debug {
    /// The key to use, or `None` when no configured key fits (the handshake
    /// then fails with handshake_failure, RFC 8446 §4.1.1; or with
    /// missing_extension when a DTLS 1.3 client sent no
    /// signature_algorithms, §4.2.3).
    fn resolve(&self, hello: &ClientHelloInfo<'_>) -> Option<Arc<CertifiedKey>>;
}

/// The best key of `keys` for `hello`: the one that fits best (the
/// client's signature_algorithms, signature_algorithms_cert, the DTLS 1.2
/// curves, certificate_authorities; RFC 8446 §4.4.2.2, RFC 8422 §5.3), the
/// earliest on a tie (so the order of `keys` is the server's preference).
/// `None` when none fits.
pub fn choose_key<'k>(
    keys: &'k [Arc<CertifiedKey>],
    hello: &ClientHelloInfo<'_>,
) -> Option<&'k Arc<CertifiedKey>> {
    let mut best: Option<(Suitability, &Arc<CertifiedKey>)> = None;
    for key in keys {
        if let Some(s) = key.suitability(hello)
            && best.is_none_or(|(b, _)| s > b)
        {
            best = Some((s, key));
        }
    }
    best.map(|(_, k)| k)
}

/// A resolver for one identity: the same keys whatever the server name. With
/// several keys (an ECDSA and an Ed25519 certificate, say), the one that
/// fits the client best is chosen ([`choose_key`]).
#[derive(Debug)]
pub struct StaticCertResolver {
    keys: Vec<Arc<CertifiedKey>>,
}

impl StaticCertResolver {
    /// A resolver with one key.
    pub fn new(key: Arc<CertifiedKey>) -> Self {
        Self { keys: vec![key] }
    }

    /// A resolver choosing among `keys`, in order of preference.
    ///
    /// # Errors
    ///
    /// [`ConfigError::EmptyChain`] when `keys` is empty.
    pub fn with_keys(keys: Vec<Arc<CertifiedKey>>) -> Result<Self, CertError> {
        if keys.is_empty() {
            return Err(ConfigError::EmptyChain.into());
        }
        Ok(Self { keys })
    }
}

impl ResolvesServerCert for StaticCertResolver {
    fn resolve(&self, hello: &ClientHelloInfo<'_>) -> Option<Arc<CertifiedKey>> {
        choose_key(&self.keys, hello).cloned()
    }
}

/// A resolver by server name (RFC 6066 §3). Names compare without regard to
/// ASCII case ("HostName ... is represented as a byte string using ASCII
/// encoding"; DNS names are case-insensitive) and without a trailing dot.
/// A ClientHello without server_name, or with a name that is not
/// configured, gets the default keys if there are any, and otherwise no
/// key.
#[derive(Debug, Default)]
pub struct SniCertResolver {
    by_name: HashMap<String, Vec<Arc<CertifiedKey>>>,
    default: Vec<Arc<CertifiedKey>>,
}

impl SniCertResolver {
    /// An empty resolver.
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds `keys` (in order of preference) for `name`.
    ///
    /// With the `webpki` feature, every end-entity certificate must be
    /// valid for `name` (its subjectAltName covers it, wildcards included).
    /// Without it the names are not checked against the certificates at
    /// all: any certificate is accepted for any name, and keeping them
    /// consistent is the caller's job.
    ///
    /// # Errors
    ///
    /// [`ConfigError::BadServerName`] when `name` is not a DNS name (an IP
    /// address is not: RFC 6066 §3, "Literal IPv4 and IPv6 addresses are
    /// not permitted in "HostName"") or a certificate does not cover it;
    /// [`ConfigError::DuplicateServerName`]; [`ConfigError::EmptyChain`]
    /// for no keys.
    pub fn add(&mut self, name: &str, keys: Vec<Arc<CertifiedKey>>) -> Result<(), CertError> {
        if keys.is_empty() {
            return Err(ConfigError::EmptyChain.into());
        }
        let normalized = normalize(name);
        let dns = rustls_pki_types::DnsName::try_from(normalized.as_str())
            .map_err(|_| ConfigError::BadServerName)?;
        #[cfg(feature = "webpki")]
        for key in &keys {
            let ee = webpki::EndEntityCert::try_from(key.end_entity())
                .map_err(|_| ConfigError::BadCertificate)?;
            ee.verify_is_valid_for_subject_name(&rustls_pki_types::ServerName::DnsName(
                dns.clone(),
            ))
            .map_err(|_| ConfigError::BadServerName)?;
        }
        #[cfg(not(feature = "webpki"))]
        let _ = dns;
        if self.by_name.contains_key(&normalized) {
            return Err(ConfigError::DuplicateServerName.into());
        }
        self.by_name.insert(normalized, keys);
        Ok(())
    }

    /// Sets the keys for a ClientHello without a configured server name.
    pub fn set_default(&mut self, keys: Vec<Arc<CertifiedKey>>) {
        self.default = keys;
    }
}

fn normalize(name: &str) -> String {
    name.strip_suffix('.').unwrap_or(name).to_ascii_lowercase()
}

impl ResolvesServerCert for SniCertResolver {
    fn resolve(&self, hello: &ClientHelloInfo<'_>) -> Option<Arc<CertifiedKey>> {
        let keys = hello
            .server_name
            .and_then(|n| self.by_name.get(&normalize(n)))
            .unwrap_or(&self.default);
        choose_key(keys, hello).cloned()
    }
}
