//! The provider trait.

use core::fmt::Debug;
use std::sync::Arc;

use crate::codec::{CipherSuite, NamedGroup};

use crate::crypto::error::CryptoError;
use crate::crypto::hash::{Hash, HashAlgorithm, Hkdf, Hmac};
use crate::crypto::kx::{Kem, KemAlgorithm, KxGroup};
use crate::crypto::sign::{PrivateKeyDer, SignatureVerifier, SigningKey};
use crate::crypto::suite::{Tls12Suite, Tls13Suite};

/// Everything the protocol modules need from a cryptographic library.
///
/// A provider is stateless and shared (`Arc<dyn CryptoProvider>`). The
/// default one is [`aws_lc_rs::PROVIDER`](crate::crypto::aws_lc_rs::PROVIDER) (feature
/// `aws-lc-rs`). Another library plugs in by implementing this trait and
/// passing the [conformance suite](crate#conformance-suite).
///
/// The lists are in the provider's preference order; the handshake applies
/// the configuration's own order on top.
pub trait CryptoProvider: Send + Sync + Debug + 'static {
    /// The TLS 1.3 cipher suites.
    fn tls13_cipher_suites(&self) -> &[&'static Tls13Suite];

    /// The DTLS 1.2 cipher suites.
    fn tls12_cipher_suites(&self) -> &[&'static Tls12Suite];

    /// The key exchange groups.
    fn kx_groups(&self) -> &[&'static dyn KxGroup];

    /// A key encapsulation mechanism on its own (the hybrid groups use it;
    /// the conformance suite tests it directly). The default has none.
    fn kem(&self, alg: KemAlgorithm) -> Option<&'static dyn Kem> {
        let _ = alg;
        None
    }

    /// A hash function.
    fn hash(&self, alg: HashAlgorithm) -> Option<&'static dyn Hash>;

    /// HMAC with a hash function.
    fn hmac(&self, alg: HashAlgorithm) -> Option<&'static dyn Hmac>;

    /// HKDF with a hash function.
    fn hkdf(&self, alg: HashAlgorithm) -> Option<&'static dyn Hkdf>;

    /// The signature verifier.
    fn signature_verifier(&self) -> &dyn SignatureVerifier;

    /// Loads a private key for signing.
    ///
    /// # Errors
    ///
    /// [`CryptoError::BadKey`] for a key that does not parse or is of an
    /// unsupported type.
    fn load_signing_key(&self, key: PrivateKeyDer<'_>) -> Result<Arc<dyn SigningKey>, CryptoError>;

    /// Fills `out` from a cryptographically secure random number generator.
    ///
    /// # Errors
    ///
    /// [`CryptoError::RandomFailed`].
    fn fill_random(&self, out: &mut [u8]) -> Result<(), CryptoError>;

    /// Compares two byte strings in time that depends only on their lengths
    /// (Finished verify_data, cookie tags). Different lengths compare
    /// unequal; lengths are public.
    fn ct_eq(&self, a: &[u8], b: &[u8]) -> bool;

    /// The TLS 1.3 suite with code point `suite`, if the provider has it.
    fn tls13_suite(&self, suite: CipherSuite) -> Option<&'static Tls13Suite> {
        self.tls13_cipher_suites()
            .iter()
            .copied()
            .find(|s| s.suite() == suite)
    }

    /// The DTLS 1.2 suite with code point `suite`, if the provider has it.
    fn tls12_suite(&self, suite: CipherSuite) -> Option<&'static Tls12Suite> {
        self.tls12_cipher_suites()
            .iter()
            .copied()
            .find(|s| s.suite() == suite)
    }

    /// The key exchange group `group`, if the provider has it.
    fn kx_group(&self, group: NamedGroup) -> Option<&'static dyn KxGroup> {
        self.kx_groups().iter().copied().find(|g| g.name() == group)
    }
}
