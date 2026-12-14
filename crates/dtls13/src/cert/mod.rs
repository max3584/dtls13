//! Certificates for DTLS 1.3 ([RFC 9147]) and DTLS 1.2 ([RFC 6347]): the
//! server's certificate and key, the handshake signatures, and the
//! verification of client certificates. Sans-I/O: the time of a
//! verification is passed in, nothing reads a clock or a file.
//!
//! - [`CertifiedKey`]: a chain with the key of its end-entity certificate
//!   (ECDSA P-256, ECDSA P-384 or Ed25519; never RSA, docs/DESIGN.md §2),
//!   checked to match when it is built, with the Certificate message bodies
//!   of both versions encoded once and shared. [`CertifiedKey::suitability`]
//!   says whether it fits a ClientHello ([`ClientHelloInfo`]):
//!   signature_algorithms, signature_algorithms_cert, the DTLS 1.2 curves,
//!   certificate_authorities (RFC 8446 §4.4.2.2, RFC 8422 §5.3).
//! - [`ResolvesServerCert`] chooses a key per ClientHello;
//!   [`StaticCertResolver`] (one identity) and [`SniCertResolver`] (by
//!   server name) are provided, and [`choose_key`] ranks keys for custom
//!   resolvers.
//! - Signatures: [`tls13_signed_content`] builds what a DTLS 1.3
//!   CertificateVerify signs (64 spaces, the context string, a 0 byte, the
//!   transcript hash; RFC 8446 §4.4.3),
//!   [`dtls12_server_key_exchange_content`] what a DTLS 1.2
//!   ServerKeyExchange signs (RFC 8422 §5.4); [`verify_signature`] checks a
//!   peer's signature against the offered schemes and the certificate's
//!   key; [`select_scheme`] and [`usable_for_handshake`] apply the scheme
//!   rules of each version.
//! - [`ClientCertVerifier`] decides whether to ask for a client certificate
//!   and verifies it; `WebPkiClientVerifier` (feature `webpki`, default)
//!   does so with rustls-webpki: path building to the trust anchors,
//!   validity at the caller's time, id-kp-clientAuth, name and basic
//!   constraints, optional CRLs.
//! - [`ServerCertVerifier`] is the client's side: it verifies the
//!   server's chain for the name the client connects to (a DNS name or an
//!   IP address) and the server's signature; `WebPkiServerVerifier`
//!   (feature `webpki`) does so with rustls-webpki (id-kp-serverAuth).
//!   [`danger::AcceptAnyServerCert`] skips the chain and the name.
//! - [`CertInfo`]: the few certificate fields selection needs (key type,
//!   public key, signature algorithm, issuer, subject, key usage), read
//!   from DER without validation.
//!
//! Errors are [`CertError`]: the peer's problems are
//! [`Disposition::Fatal`] and name their alert (RFC 8446 §6.2),
//! configuration mistakes are [`Disposition::Refused`].
//!
//! # Example
//!
//! A server key, a client certificate verified at a given time, and a
//! DTLS 1.3 CertificateVerify signed and checked.
//!
//! ```
//! # #[cfg(all(feature = "webpki", feature = "aws-lc-rs"))]
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! use std::sync::Arc;
//!
//! use dtls13::cert::{
//!     CertifiedKey, ClientCertVerifier, ClientHelloInfo, ResolvesServerCert, Side,
//!     StaticCertResolver, WebPkiClientVerifier, tls13_signed_content,
//! };
//! use dtls13::codec::{DtlsVersion, SignatureScheme};
//! use dtls13::crypto::PrivateKeyDer;
//! use dtls13::cert::pki_types::{CertificateDer, UnixTime};
//!
//! let fixture = |name: &str| {
//!     std::fs::read(format!("{}/tests/cert/fixtures/{name}", env!("CARGO_MANIFEST_DIR")))
//! };
//! let provider = dtls13::crypto::aws_lc_rs::provider();
//!
//! // the server: an ECDSA P-256 certificate issued by a test root
//! let chain = vec![CertificateDer::from(fixture("server-p256.der")?)];
//! let key = fixture("server-p256.key.der")?;
//! let server = Arc::new(CertifiedKey::from_der(chain, PrivateKeyDer::Pkcs8(&key), &*provider)?);
//! let resolver = StaticCertResolver::new(server);
//! let offered = [SignatureScheme::ED25519, SignatureScheme::ECDSA_SECP256R1_SHA256];
//! let hello = ClientHelloInfo::new(DtlsVersion::Dtls13, &offered).with_server_name("localhost");
//! let chosen = resolver.resolve(&hello).expect("the client accepts ECDSA P-256");
//! let (scheme, _signature) = chosen.sign_certificate_verify(Side::Server, &[1; 32])?;
//! assert_eq!(scheme, SignatureScheme::ECDSA_SECP256R1_SHA256);
//!
//! // a client certificate from the same test PKI, verified on 2027-01-01
//! let roots = vec![CertificateDer::from(fixture("root-p256.der")?)];
//! let verifier = WebPkiClientVerifier::builder(roots, provider.clone()).build()?;
//! let client = CertificateDer::from(fixture("client-p256.der")?);
//! let now = UnixTime::since_unix_epoch(std::time::Duration::from_secs(1_798_761_600));
//! verifier.verify_client_cert(&client, &[], now)?;
//!
//! // the client's CertificateVerify over a transcript hash
//! let client_key = provider.load_signing_key(PrivateKeyDer::Pkcs8(&fixture("client-p256.key.der")?))?;
//! let content = tls13_signed_content(Side::Client, &[2; 32]);
//! let signature = client_key.sign(&content)?;
//! verifier.verify_signature(DtlsVersion::Dtls13, &content, &client, client_key.scheme(), &signature)?;
//! # Ok(()) }
//! # #[cfg(not(all(feature = "webpki", feature = "aws-lc-rs")))]
//! # fn main() {}
//! ```
//!
//! [RFC 9147]: https://www.rfc-editor.org/rfc/rfc9147
//! [RFC 6347]: https://www.rfc-editor.org/rfc/rfc6347

#![forbid(unsafe_code)]
#![deny(missing_docs)]
#![cfg_attr(
    not(test),
    deny(
        clippy::indexing_slicing,
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::arithmetic_side_effects,
        clippy::panic
    )
)]

mod client;
mod error;
mod server;
mod server_verifier;
mod signature;
#[cfg(feature = "webpki")]
mod webpki_verifier;
mod x509;

pub use client::{
    ClientCertVerified, ClientCertVerifier, DTLS12_CLIENT_CERTIFICATE_TYPES, DistinguishedNameBuf,
};
pub use error::{CertError, ConfigError, Disposition, OtherError};
pub use server::{
    CertifiedKey, ClientHelloInfo, ResolvesServerCert, SniCertResolver, StaticCertResolver,
    Suitability, choose_key,
};
pub use server_verifier::{ServerCertVerified, ServerCertVerifier, danger};
pub use signature::{
    CLIENT_CONTEXT, PAD_LEN, SERVER_CONTEXT, Side, dtls12_server_key_exchange_content,
    select_scheme, tls13_signed_content, usable_for_handshake, verify_signature,
};
#[cfg(feature = "webpki")]
#[cfg_attr(docsrs, doc(cfg(feature = "webpki")))]
pub use webpki_verifier::{
    WebPkiClientVerifier, WebPkiClientVerifierBuilder, WebPkiServerVerifier,
    WebPkiServerVerifierBuilder,
};
pub use x509::{CertInfo, CertSignatureAlgorithm, ECDSA_SHA1, KeyType, RSA_PKCS1_SHA1};

/// The certificate types of rustls-pki-types this crate's API uses
/// (`CertificateDer`, `UnixTime`, `CertificateRevocationListDer`, ...),
/// re-exported so that users need not depend on the crate themselves.
pub use rustls_pki_types as pki_types;
