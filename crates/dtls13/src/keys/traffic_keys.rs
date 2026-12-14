//! Record protection keys as the record layer receives them: one sealing key
//! per secret, and opening keys that cannot seal.

use core::fmt;

use crate::crypto::{AeadKey, CryptoError, SnMaskKey};

/// An AEAD key that can only open records.
///
/// Read keys may be derived again whenever needed (RFC 9147 §8 keeps old
/// read keys until records under the new ones arrive), so they must not be
/// able to seal: a sealing key derived twice would have two independent
/// sequence number checks ([`SealCounter`](crate::crypto::SealCounter)) and
/// could reuse a nonce.
pub struct OpenKey(Box<dyn AeadKey>);

impl OpenKey {
    pub(crate) fn new(key: Box<dyn AeadKey>) -> Self {
        Self(key)
    }

    /// Checks and decrypts `buf` (ciphertext followed by the tag) in place,
    /// as [`AeadKey::open_in_place`].
    ///
    /// # Errors
    ///
    /// [`CryptoError::OpenFailed`] for every failure.
    pub fn open_in_place<'b>(
        &self,
        seq: u64,
        aad: &[u8],
        buf: &'b mut [u8],
    ) -> Result<&'b mut [u8], CryptoError> {
        self.0.open_in_place(seq, aad, buf)
    }
}

impl fmt::Debug for OpenKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("OpenKey").field(&self.0).finish()
    }
}

/// The keys this endpoint seals one DTLS 1.3 epoch with (RFC 8446 §7.3,
/// RFC 9147 §4.2.3).
///
/// A traffic secret gives them out once
/// ([`TrafficSecret::write_keys`](crate::keys::TrafficSecret::write_keys)): keep
/// this value for the whole epoch, retransmissions included (RFC 9147
/// §4.2.1 sends retransmitted handshake records under the same keys with
/// new sequence numbers), so that one sequence number check guards every
/// nonce of the epoch.
#[derive(Debug)]
#[non_exhaustive]
pub struct WriteKeys {
    /// The AEAD key, holding its IV
    /// ([`NonceMode::xor`](crate::crypto::NonceMode::xor)): seal by 64-bit
    /// record sequence number.
    pub aead: Box<dyn AeadKey>,
    /// The record number mask key from `sn_key` (RFC 9147 §4.2.3).
    pub sn_mask: Box<dyn SnMaskKey>,
    pub(crate) epoch: u64,
}

impl WriteKeys {
    /// The epoch these keys protect. Read-only: the epoch comes from the
    /// traffic secret, so the record layer cannot be told another one.
    pub fn epoch(&self) -> u64 {
        self.epoch
    }
}

/// The keys this endpoint opens one DTLS 1.3 epoch of the peer's records
/// with. They can be derived any number of times and cannot seal.
#[derive(Debug)]
#[non_exhaustive]
pub struct ReadKeys {
    /// The AEAD key, open only.
    pub aead: OpenKey,
    /// The record number mask key from `sn_key` (RFC 9147 §4.2.3).
    pub sn_mask: Box<dyn SnMaskKey>,
    pub(crate) epoch: u64,
}

impl ReadKeys {
    /// The epoch these keys protect (read-only, as for
    /// [`WriteKeys::epoch`]).
    pub fn epoch(&self) -> u64 {
        self.epoch
    }
}
