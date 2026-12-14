//! Key exchange: ECDHE groups, ML-KEM and the X25519MLKEM768 hybrid.

use core::fmt::{self, Debug};

use crate::codec::NamedGroup;

use crate::crypto::error::{CryptoError, KxError};
use crate::crypto::secret::SharedSecret;

/// A named group for the TLS 1.3 `key_share` exchange (RFC 8446 §4.2.8,
/// §7.4) and the DTLS 1.2 ECDHE exchange (RFC 8422 §5.4, §5.7).
pub trait KxGroup: Send + Sync + Debug {
    /// The group's code point.
    fn name(&self) -> NamedGroup;

    /// Server side: takes the client's `key_exchange` value and returns the
    /// server's value and the shared secret.
    ///
    /// Implementations validate everything RFC 8446 §4.2.8.2 and §7.4 and
    /// RFC 10024 §4 require: the exact share length, the uncompressed point
    /// form and curve membership for NIST curves, the all-zero X25519
    /// result, and the ML-KEM encapsulation key check.
    ///
    /// # Errors
    ///
    /// [`KxError::BadShareLength`] and [`KxError::InvalidPublicKey`] for a
    /// bad client share (both `illegal_parameter`); [`KxError::Crypto`] for
    /// a local failure.
    fn accept(&self, client_share: &[u8]) -> Result<KxAccepted, KxError>;

    /// Client side: a fresh key pair whose public value goes into the
    /// ClientHello.
    ///
    /// # Errors
    ///
    /// [`CryptoError`] for a local failure (random generation).
    fn start(&self) -> Result<Box<dyn KxPending>, CryptoError>;
}

/// The client half of a key exchange in progress. Its `Debug` output must
/// not show the private key.
pub trait KxPending: Send + Debug {
    /// The group.
    fn group(&self) -> NamedGroup;

    /// Our `key_exchange` value for the ClientHello.
    fn share(&self) -> &[u8];

    /// Completes the exchange with the server's `key_exchange` value. The
    /// private key is consumed: it is used once.
    ///
    /// # Errors
    ///
    /// As [`KxGroup::accept`], and [`KxError::DecapsulationFailed`] when an
    /// ML-KEM decapsulation fails for a reason other than the length.
    fn finish(self: Box<Self>, server_share: &[u8]) -> Result<SharedSecret, KxError> {
        self.agree(server_share)
    }

    /// Completes the exchange with the peer's `key_exchange` value and
    /// keeps the private key, so that the same key pair can be completed
    /// again with another value.
    ///
    /// A DTLS 1.2 server sends its public value first (ServerKeyExchange,
    /// RFC 8422 §5.4) and takes the client's from a ClientKeyExchange that
    /// arrives unprotected: if that one turns out to be forged, the
    /// client's genuine value must still meet the same key pair
    /// (docs/DESIGN.md §3.12, "As implemented (M11)"). The values are
    /// validated as in [`KxGroup::accept`].
    ///
    /// # Errors
    ///
    /// As [`finish`](Self::finish).
    fn agree(&self, peer_share: &[u8]) -> Result<SharedSecret, KxError>;
}

/// The server's result of a key exchange: its `key_exchange` value and the
/// shared secret.
#[derive(Debug)]
pub struct KxAccepted {
    share: Vec<u8>,
    secret: SharedSecret,
}

impl KxAccepted {
    /// Bundles the server share and the shared secret.
    pub fn new(share: Vec<u8>, secret: SharedSecret) -> Self {
        Self { share, secret }
    }

    /// The server's `key_exchange` value.
    pub fn share(&self) -> &[u8] {
        &self.share
    }

    /// The shared secret.
    pub fn secret(&self) -> &SharedSecret {
        &self.secret
    }

    /// The share and the secret, by value.
    pub fn into_parts(self) -> (Vec<u8>, SharedSecret) {
        (self.share, self.secret)
    }
}

/// Checks the parts of an ECDHE share that do not depend on the provider:
/// the length for the group (RFC 8446 §4.2.8.2; the lengths come from
/// [`NamedGroup::client_share_len`], which is also the server length for
/// these groups) and, for the NIST curves, the uncompressed point form
/// (`legacy_form = 4`, RFC 8446 §4.2.8.2). Curve membership is the
/// provider's job.
///
/// # Errors
///
/// [`KxError::BadShareLength`], or [`KxError::InvalidPublicKey`] for another
/// point form; [`KxError::Crypto`] with
/// [`CryptoError::UnsupportedAlgorithm`] for a group that is not an ECDHE
/// group.
pub fn check_ecdhe_share(group: NamedGroup, share: &[u8]) -> Result<(), KxError> {
    let expected = match group {
        NamedGroup::X25519 | NamedGroup::SECP256R1 | NamedGroup::SECP384R1 => group
            .client_share_len()
            .ok_or(CryptoError::UnsupportedAlgorithm)?,
        _ => return Err(CryptoError::UnsupportedAlgorithm.into()),
    };
    if share.len() != expected {
        return Err(KxError::BadShareLength {
            expected,
            len: share.len(),
        });
    }
    if group != NamedGroup::X25519 && share.first() != Some(&4) {
        return Err(KxError::InvalidPublicKey);
    }
    Ok(())
}

/// Refuses an all-zero X25519 shared secret (RFC 8446 §7.4.2, RFC 7748 §6.1:
/// the result of a small-order public value). The bytes are ORed together,
/// as RFC 7748 §6.1 suggests, so the check takes the same time for every
/// value.
///
/// # Errors
///
/// [`KxError::InvalidPublicKey`] when every byte is zero;
/// [`KxError::Crypto`] with [`CryptoError::InvalidLength`] when the secret
/// is not 32 bytes (a provider bug, not the peer's fault).
pub fn check_x25519_shared_secret(shared: &[u8]) -> Result<(), KxError> {
    if shared.len() != 32 {
        return Err(CryptoError::InvalidLength {
            what: "X25519 shared secret",
            len: shared.len(),
        }
        .into());
    }
    let acc = shared.iter().fold(0u8, |acc, b| acc | b);
    if acc == 0 {
        Err(KxError::InvalidPublicKey)
    } else {
        Ok(())
    }
}

/// The key encapsulation mechanisms.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum KemAlgorithm {
    /// ML-KEM-768 (FIPS 203).
    MlKem768,
}

impl KemAlgorithm {
    /// The encapsulation key length: 384 k + 32 bytes (FIPS 203 §8).
    pub const fn encapsulation_key_len(self) -> usize {
        match self {
            Self::MlKem768 => 1184,
        }
    }

    /// The ciphertext length (FIPS 203 §8).
    pub const fn ciphertext_len(self) -> usize {
        match self {
            Self::MlKem768 => 1088,
        }
    }

    /// The shared secret length: 32 bytes.
    pub const fn shared_secret_len(self) -> usize {
        match self {
            Self::MlKem768 => 32,
        }
    }

    /// The length of the encoded vector `t` in the encapsulation key: 384 k
    /// bytes, followed by the 32-byte seed.
    const fn t_len(self) -> usize {
        match self {
            Self::MlKem768 => 384 * 3,
        }
    }
}

/// The encapsulation key check of FIPS 203 §7.2, which RFC 10024 §4.2
/// requires of the server.
///
/// 1. Type check: the key is `384 k + 32` bytes.
/// 2. Modulus check: every 12-bit coefficient of the encoded vector (the
///    first `384 k` bytes) is below q = 3329, which is the same as
///    `ByteEncode12(ByteDecode12(ek[0:384k])) == ek[0:384k]`.
///
/// The key is public, so the check need not be constant time.
///
/// # Errors
///
/// [`KxError::BadShareLength`] for the type check and
/// [`KxError::InvalidPublicKey`] for the modulus check.
pub fn check_encapsulation_key(alg: KemAlgorithm, ek: &[u8]) -> Result<(), KxError> {
    const Q: u16 = 3329;
    if ek.len() != alg.encapsulation_key_len() {
        return Err(KxError::BadShareLength {
            expected: alg.encapsulation_key_len(),
            len: ek.len(),
        });
    }
    let t = ek.get(..alg.t_len()).ok_or(KxError::InvalidPublicKey)?;
    // ByteDecode12: every 3 bytes hold two little-endian 12-bit values.
    // t is 384 k bytes, a multiple of 3, so no remainder is left over.
    let (groups, _) = t.as_chunks::<3>();
    for &[b0, b1, b2] in groups {
        let c0 = u16::from(b0) | (u16::from(b1 & 0x0f) << 8);
        let c1 = u16::from(b1 >> 4) | (u16::from(b2) << 4);
        if c0 >= Q || c1 >= Q {
            return Err(KxError::InvalidPublicKey);
        }
    }
    Ok(())
}

/// A key encapsulation mechanism (ML-KEM).
pub trait Kem: Send + Sync + Debug {
    /// Which mechanism this is.
    fn algorithm(&self) -> KemAlgorithm;

    /// Encapsulates to the peer's encapsulation key (the server side of a
    /// hybrid group).
    ///
    /// Implementations run [`check_encapsulation_key`] (or an equivalent
    /// check) first.
    ///
    /// # Errors
    ///
    /// [`KxError::BadShareLength`] or [`KxError::InvalidPublicKey`] for a key
    /// that fails the FIPS 203 §7.2 check; [`KxError::Crypto`] for a local
    /// failure.
    fn encapsulate(&self, encapsulation_key: &[u8]) -> Result<Encapsulated, KxError>;

    /// A fresh decapsulation key (the client side).
    ///
    /// # Errors
    ///
    /// [`CryptoError`] for a local failure.
    fn generate(&self) -> Result<Box<dyn KemDecapsulationKey>, CryptoError>;
}

/// An ML-KEM decapsulation key with its encapsulation key. Its `Debug`
/// output must not show the decapsulation key.
pub trait KemDecapsulationKey: Send + Debug {
    /// The encapsulation key to send.
    fn encapsulation_key(&self) -> &[u8];

    /// Decapsulates `ciphertext`.
    ///
    /// ML-KEM uses implicit rejection (FIPS 203 Algorithm 18): a well-formed
    /// but wrong ciphertext gives a pseudorandom secret, not an error, and
    /// the handshake fails later at Finished.
    ///
    /// # Errors
    ///
    /// [`KxError::BadShareLength`] for a ciphertext of the wrong length
    /// (`illegal_parameter`, RFC 10024 §4.2);
    /// [`KxError::DecapsulationFailed`] for any other failure
    /// (`internal_error`).
    fn decapsulate(&self, ciphertext: &[u8]) -> Result<SharedSecret, KxError>;
}

/// The result of an encapsulation: the ciphertext for the peer and the
/// shared secret.
#[derive(Debug)]
pub struct Encapsulated {
    ciphertext: Vec<u8>,
    secret: SharedSecret,
}

impl Encapsulated {
    /// Bundles the ciphertext and the shared secret.
    pub fn new(ciphertext: Vec<u8>, secret: SharedSecret) -> Self {
        Self { ciphertext, secret }
    }

    /// The ciphertext.
    pub fn ciphertext(&self) -> &[u8] {
        &self.ciphertext
    }

    /// The shared secret.
    pub fn secret(&self) -> &SharedSecret {
        &self.secret
    }
}

/// The X25519MLKEM768 hybrid group (RFC 10024), built from any ML-KEM-768
/// [`Kem`] and any X25519 [`KxGroup`].
///
/// The construction lives here, not in a provider, so that every provider
/// gets the same share layout and checks (RFC 10024 §4):
///
/// | | Layout | Length |
/// |---|---|---|
/// | Client share | ML-KEM-768 encapsulation key, then X25519 share | 1184 + 32 = 1216 |
/// | Server share | ML-KEM-768 ciphertext, then X25519 share | 1088 + 32 = 1120 |
/// | Shared secret | ML-KEM shared secret, then X25519 shared secret | 32 + 32 = 64 |
///
/// ML-KEM comes first in all three, unlike the naming convention of RFC 9954
/// (RFC 10024 §4.1 notes the historical reason). The server runs the FIPS
/// 203 §7.2 check ([`check_encapsulation_key`]) before encapsulating, even
/// if the [`Kem`] also does.
pub struct X25519MlKem768 {
    mlkem: &'static dyn Kem,
    x25519: &'static dyn KxGroup,
}

impl X25519MlKem768 {
    /// The hybrid of `mlkem` (which must be ML-KEM-768) and `x25519` (which
    /// must be the X25519 group). A mismatch is reported by every operation
    /// as [`CryptoError::UnsupportedAlgorithm`].
    pub const fn new(mlkem: &'static dyn Kem, x25519: &'static dyn KxGroup) -> Self {
        Self { mlkem, x25519 }
    }

    const KEM: KemAlgorithm = KemAlgorithm::MlKem768;
    const X25519_LEN: usize = 32;

    fn check_parts(&self) -> Result<(), CryptoError> {
        if self.mlkem.algorithm() != Self::KEM || self.x25519.name() != NamedGroup::X25519 {
            return Err(CryptoError::UnsupportedAlgorithm);
        }
        Ok(())
    }

    fn client_len() -> usize {
        Self::KEM
            .encapsulation_key_len()
            .saturating_add(Self::X25519_LEN)
    }

    fn server_len() -> usize {
        Self::KEM.ciphertext_len().saturating_add(Self::X25519_LEN)
    }
}

impl Debug for X25519MlKem768 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("X25519MlKem768")
            .field("mlkem", &self.mlkem)
            .field("x25519", &self.x25519)
            .finish()
    }
}

impl KxGroup for X25519MlKem768 {
    fn name(&self) -> NamedGroup {
        NamedGroup::X25519_MLKEM768
    }

    fn accept(&self, client_share: &[u8]) -> Result<KxAccepted, KxError> {
        self.check_parts()?;
        if client_share.len() != Self::client_len() {
            return Err(KxError::BadShareLength {
                expected: Self::client_len(),
                len: client_share.len(),
            });
        }
        let (ek, x) = client_share
            .split_at_checked(Self::KEM.encapsulation_key_len())
            .ok_or(KxError::InvalidPublicKey)?;
        check_encapsulation_key(Self::KEM, ek)?;
        // Both halves are validated before either secret is used.
        let x = self.x25519.accept(x)?;
        // RFC 10024 §4.3 requires the all-zero check of the X25519 part; it
        // is done here whatever the X25519 group does.
        check_x25519_shared_secret(x.secret().secret_bytes())?;
        let enc = self.mlkem.encapsulate(ek)?;
        if enc.ciphertext().len() != Self::KEM.ciphertext_len()
            || enc.secret().len() != Self::KEM.shared_secret_len()
            || x.share().len() != Self::X25519_LEN
        {
            // A component returned something of the wrong size: a provider
            // bug, not the peer's fault.
            return Err(CryptoError::Unspecified.into());
        }
        let mut share = Vec::with_capacity(Self::server_len());
        share.extend_from_slice(enc.ciphertext());
        share.extend_from_slice(x.share());
        let secret = SharedSecret::concat(enc.secret().secret_bytes(), x.secret().secret_bytes())?;
        Ok(KxAccepted::new(share, secret))
    }

    fn start(&self) -> Result<Box<dyn KxPending>, CryptoError> {
        self.check_parts()?;
        let dk = self.mlkem.generate()?;
        let x = self.x25519.start()?;
        if dk.encapsulation_key().len() != Self::KEM.encapsulation_key_len()
            || x.share().len() != Self::X25519_LEN
        {
            return Err(CryptoError::Unspecified);
        }
        let mut share = Vec::with_capacity(Self::client_len());
        share.extend_from_slice(dk.encapsulation_key());
        share.extend_from_slice(x.share());
        Ok(Box::new(HybridPending { dk, x, share }))
    }
}

struct HybridPending {
    dk: Box<dyn KemDecapsulationKey>,
    x: Box<dyn KxPending>,
    share: Vec<u8>,
}

impl Debug for HybridPending {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HybridPending")
            .field("group", &NamedGroup::X25519_MLKEM768)
            .finish_non_exhaustive()
    }
}

impl KxPending for HybridPending {
    fn group(&self) -> NamedGroup {
        NamedGroup::X25519_MLKEM768
    }

    fn share(&self) -> &[u8] {
        &self.share
    }

    fn agree(&self, server_share: &[u8]) -> Result<SharedSecret, KxError> {
        // RFC 10024 §4.2: the client checks the ciphertext length
        // (illegal_parameter); the X25519 part has a fixed length too.
        let expected = X25519MlKem768::server_len();
        if server_share.len() != expected {
            return Err(KxError::BadShareLength {
                expected,
                len: server_share.len(),
            });
        }
        let (ct, x) = server_share
            .split_at_checked(X25519MlKem768::KEM.ciphertext_len())
            .ok_or(KxError::InvalidPublicKey)?;
        let x_secret = self.x.agree(x)?;
        // RFC 10024 §4.3: the all-zero check, whatever the X25519 group does.
        check_x25519_shared_secret(x_secret.secret_bytes())?;
        let k_secret = self.dk.decapsulate(ct)?;
        if k_secret.len() != X25519MlKem768::KEM.shared_secret_len() {
            // The KEM returned a secret of the wrong size: a provider bug.
            return Err(CryptoError::InvalidLength {
                what: "ML-KEM shared secret",
                len: k_secret.len(),
            }
            .into());
        }
        Ok(SharedSecret::concat(
            k_secret.secret_bytes(),
            x_secret.secret_bytes(),
        )?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ecdhe_share_checks() {
        assert!(check_ecdhe_share(NamedGroup::X25519, &[1; 32]).is_ok());
        assert_eq!(
            check_ecdhe_share(NamedGroup::X25519, &[1; 31]),
            Err(KxError::BadShareLength {
                expected: 32,
                len: 31
            })
        );
        assert_eq!(
            check_ecdhe_share(NamedGroup::X25519, &[1; 33]),
            Err(KxError::BadShareLength {
                expected: 32,
                len: 33
            })
        );
        let mut p256 = [0u8; 65];
        p256[0] = 4;
        assert!(check_ecdhe_share(NamedGroup::SECP256R1, &p256).is_ok());
        for form in [0u8, 2, 3, 6, 7] {
            p256[0] = form;
            assert_eq!(
                check_ecdhe_share(NamedGroup::SECP256R1, &p256),
                Err(KxError::InvalidPublicKey)
            );
        }
        assert!(check_ecdhe_share(NamedGroup::SECP256R1, &[4; 33]).is_err());
        assert!(check_ecdhe_share(NamedGroup::SECP384R1, &[4; 97]).is_ok());
        assert!(check_ecdhe_share(NamedGroup::SECP384R1, &[4; 98]).is_err());
        assert!(check_ecdhe_share(NamedGroup::X25519_MLKEM768, &[4; 1216]).is_err());
        assert!(check_ecdhe_share(NamedGroup(0x0a0a), &[]).is_err());
    }

    #[test]
    fn x25519_zero_check() {
        assert_eq!(
            check_x25519_shared_secret(&[0; 32]),
            Err(KxError::InvalidPublicKey)
        );
        let mut one = [0u8; 32];
        one[31] = 0x80;
        assert!(check_x25519_shared_secret(&one).is_ok());
        for len in [0, 31, 33, 64] {
            assert!(matches!(
                check_x25519_shared_secret(&vec![1; len]),
                Err(KxError::Crypto(CryptoError::InvalidLength { .. }))
            ));
        }
    }

    fn ek_with(c0: u16, c1: u16, at: usize) -> Vec<u8> {
        let mut ek = vec![0u8; 1184];
        let i = at * 3;
        ek[i] = (c0 & 0xff) as u8;
        ek[i + 1] = ((c0 >> 8) as u8) | (((c1 & 0x0f) as u8) << 4);
        ek[i + 2] = (c1 >> 4) as u8;
        ek
    }

    #[test]
    fn encapsulation_key_check_edges() {
        let alg = KemAlgorithm::MlKem768;
        // q - 1 is the largest valid coefficient, q the smallest invalid one,
        // in both positions of a 3-byte group, at the first and last group.
        for at in [0, 383] {
            assert!(check_encapsulation_key(alg, &ek_with(3328, 3328, at)).is_ok());
            assert_eq!(
                check_encapsulation_key(alg, &ek_with(3329, 0, at)),
                Err(KxError::InvalidPublicKey)
            );
            assert_eq!(
                check_encapsulation_key(alg, &ek_with(0, 3329, at)),
                Err(KxError::InvalidPublicKey)
            );
            assert_eq!(
                check_encapsulation_key(alg, &ek_with(4095, 0, at)),
                Err(KxError::InvalidPublicKey)
            );
        }
        // The 32-byte seed after t is not checked.
        let mut ek = vec![0u8; 1184];
        ek[1152..].fill(0xff);
        assert!(check_encapsulation_key(alg, &ek).is_ok());
        assert_eq!(
            check_encapsulation_key(alg, &[0; 1183]),
            Err(KxError::BadShareLength {
                expected: 1184,
                len: 1183
            })
        );
        assert_eq!(
            check_encapsulation_key(alg, &[0; 1185]),
            Err(KxError::BadShareLength {
                expected: 1184,
                len: 1185
            })
        );
        assert!(check_encapsulation_key(alg, &[]).is_err());
    }
}
