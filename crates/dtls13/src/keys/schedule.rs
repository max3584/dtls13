//! The TLS 1.3 key schedule (RFC 8446 §7.1 to §7.3, §7.5, §4.4.4) as DTLS
//! 1.3 uses it (RFC 9147 §4.2.3, §5.9, §6.1).

use core::fmt;

use crate::crypto::{
    CryptoProvider, HashOutput, MAX_HASH_LEN, NONCE_LEN, NonceMode, Secret, SharedSecret, Tag,
    Tls13Suite,
};
use zeroize::Zeroizing;

use crate::keys::error::{Input, KeyError, Misuse};
use crate::keys::label::{LabelPrefix, derive_secret, hkdf_expand_label, hkdf_expand_label_secret};
use crate::keys::traffic_keys::{OpenKey, ReadKeys, WriteKeys};

/// The DTLS 1.3 epoch of the handshake traffic keys (RFC 9147 §6.1).
pub const EPOCH_HANDSHAKE: u64 = 2;

/// The DTLS 1.3 epoch of the first application traffic keys (RFC 9147
/// §6.1). Every KeyUpdate adds one.
pub const EPOCH_APPLICATION: u64 = 3;

/// The longest AEAD and `sn_key` key of a supported suite (AES-256,
/// ChaCha20).
const MAX_KEY_LEN: usize = 32;

/// Which end of the connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Side {
    /// The client.
    Client,
    /// The server.
    Server,
}

impl Side {
    /// The other end.
    #[cfg(feature = "unstable-internals")]
    pub const fn peer(self) -> Self {
        match self {
            Self::Client => Self::Server,
            Self::Server => Self::Client,
        }
    }
}

fn check_suite(suite: &Tls13Suite) -> Result<(), KeyError> {
    suite.validate().map_err(|_| KeyError::InvalidSuite)
}

fn hash_len(suite: &Tls13Suite) -> usize {
    suite.hash().algorithm().output_len()
}

fn check_hash(suite: &Tls13Suite, hash: &HashOutput) -> Result<(), KeyError> {
    if hash.len() == hash_len(suite) {
        Ok(())
    } else {
        Err(KeyError::length(Input::TranscriptHash, hash.len()))
    }
}

/// `Hash.length` zero bytes: the IKM of the early secret without a PSK and
/// of the master secret (RFC 8446 §7.1).
fn zeros(suite: &Tls13Suite) -> Result<&'static [u8], KeyError> {
    const ZEROS: [u8; MAX_HASH_LEN] = [0; MAX_HASH_LEN];
    let len = hash_len(suite);
    ZEROS
        .get(..len)
        .ok_or(KeyError::length(Input::TranscriptHash, len))
}

/// `Derive-Secret(secret, "derived", "")`, the salt of the next stage.
fn derived(suite: &Tls13Suite, prefix: LabelPrefix, secret: &Secret) -> Result<Secret, KeyError> {
    let empty = suite.hash().hash(b"");
    derive_secret(suite.hkdf(), prefix, secret, b"derived", &empty)
}

/// The start of the TLS 1.3 key schedule: the early secret (RFC 8446 §7.1).
///
/// PSKs are not supported (docs/DESIGN.md §2), so the early secret is
/// `HKDF-Extract(0, 0^Hash.length)` and no early traffic or binder keys
/// exist. The schedule moves forward only:
///
/// ```text
/// KeySchedule::new                      early secret
///   .into_handshake(ecdhe, CH..SH)      handshake secret -> client/server handshake traffic secrets
///   .into_application(CH..server Fin)   master secret    -> client/server application traffic secrets,
///                                                            exporter master secret
/// ```
///
/// Each step consumes the previous stage, whose secret is wiped. The
/// resumption master secret is not derived: there is no resumption
/// (docs/DESIGN.md §2).
pub struct KeySchedule {
    suite: &'static Tls13Suite,
    prefix: LabelPrefix,
    early_secret: Box<Secret>,
}

impl KeySchedule {
    /// The early secret of `suite`, without a PSK. `prefix` is
    /// [`LabelPrefix::DTLS13`] for DTLS 1.3.
    ///
    /// # Errors
    ///
    /// [`KeyError::InvalidSuite`] when the suite's parts do not match its
    /// code point ([`Tls13Suite::validate`]).
    pub fn new(suite: &'static Tls13Suite, prefix: LabelPrefix) -> Result<Self, KeyError> {
        check_suite(suite)?;
        // RFC 8446 §7.1: "If a given secret is not available, then the
        // 0-value consisting of a string of Hash.length bytes set to zeros
        // is used." A missing salt is the same zero string (RFC 5869 §2.2).
        let early_secret = Box::new(suite.hkdf().extract(None, zeros(suite)?));
        Ok(Self {
            suite,
            prefix,
            early_secret,
        })
    }

    /// The cipher suite.
    #[cfg(feature = "unstable-internals")]
    pub fn suite(&self) -> &'static Tls13Suite {
        self.suite
    }

    /// Mixes in the (EC)DHE shared secret and derives the handshake traffic
    /// secrets (epoch 2):
    ///
    /// ```text
    /// handshake_secret = HKDF-Extract(Derive-Secret(early_secret, "derived", ""), shared)
    /// [sender]_handshake_traffic_secret =
    ///     Derive-Secret(handshake_secret, "[c|s] hs traffic", ClientHello...ServerHello)
    /// ```
    ///
    /// `hello_hash` is the transcript hash through the ServerHello.
    ///
    /// # Errors
    ///
    /// [`KeyError::InvalidLength`] when `hello_hash` is not the suite's
    /// hash length.
    pub fn into_handshake(
        self,
        shared: &SharedSecret,
        hello_hash: &HashOutput,
    ) -> Result<(HandshakeSchedule, TrafficSecrets), KeyError> {
        let Self {
            suite,
            prefix,
            early_secret,
        } = self;
        check_hash(suite, hello_hash)?;
        let hkdf = suite.hkdf();
        let salt = derived(suite, prefix, &early_secret)?;
        drop(early_secret);
        let handshake_secret =
            Box::new(hkdf.extract(Some(salt.secret_bytes()), shared.secret_bytes()));
        drop(salt);
        let secrets = TrafficSecrets {
            client: TrafficSecret::derive(
                suite,
                prefix,
                &handshake_secret,
                b"c hs traffic",
                hello_hash,
                EPOCH_HANDSHAKE,
            )?,
            server: TrafficSecret::derive(
                suite,
                prefix,
                &handshake_secret,
                b"s hs traffic",
                hello_hash,
                EPOCH_HANDSHAKE,
            )?,
        };
        Ok((
            HandshakeSchedule {
                suite,
                prefix,
                handshake_secret,
            },
            secrets,
        ))
    }

    #[cfg(all(test, feature = "aws-lc-rs"))]
    pub(crate) fn early_secret(&self) -> &Secret {
        &self.early_secret
    }
}

impl fmt::Debug for KeySchedule {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KeySchedule")
            .field("suite", &self.suite.suite())
            .field("prefix", &self.prefix)
            .finish_non_exhaustive()
    }
}

/// The handshake stage of the key schedule: holds the handshake secret.
pub struct HandshakeSchedule {
    suite: &'static Tls13Suite,
    prefix: LabelPrefix,
    handshake_secret: Box<Secret>,
}

impl HandshakeSchedule {
    /// Derives the master secret and from it the application traffic
    /// secrets (epoch 3) and the exporter master secret:
    ///
    /// ```text
    /// master_secret = HKDF-Extract(Derive-Secret(handshake_secret, "derived", ""), 0)
    /// [sender]_application_traffic_secret_0 =
    ///     Derive-Secret(master_secret, "[c|s] ap traffic", ClientHello...server Finished)
    /// exporter_master_secret = Derive-Secret(master_secret, "exp master", ClientHello...server Finished)
    /// ```
    ///
    /// `handshake_hash` is the transcript hash through the server's
    /// Finished.
    ///
    /// # Errors
    ///
    /// [`KeyError::InvalidLength`] when `handshake_hash` is not the suite's
    /// hash length.
    pub fn into_application(
        self,
        handshake_hash: &HashOutput,
    ) -> Result<(TrafficSecrets, Exporter), KeyError> {
        let Self {
            suite,
            prefix,
            handshake_secret,
        } = self;
        check_hash(suite, handshake_hash)?;
        let salt = derived(suite, prefix, &handshake_secret)?;
        drop(handshake_secret);
        let master_secret = Box::new(
            suite
                .hkdf()
                .extract(Some(salt.secret_bytes()), zeros(suite)?),
        );
        drop(salt);
        let secrets = TrafficSecrets {
            client: TrafficSecret::derive(
                suite,
                prefix,
                &master_secret,
                b"c ap traffic",
                handshake_hash,
                EPOCH_APPLICATION,
            )?,
            server: TrafficSecret::derive(
                suite,
                prefix,
                &master_secret,
                b"s ap traffic",
                handshake_hash,
                EPOCH_APPLICATION,
            )?,
        };
        let exporter = Exporter {
            suite,
            prefix,
            secret: Box::new(derive_secret(
                suite.hkdf(),
                prefix,
                &master_secret,
                b"exp master",
                handshake_hash,
            )?),
        };
        Ok((secrets, exporter))
    }

    #[cfg(all(test, feature = "aws-lc-rs"))]
    pub(crate) fn handshake_secret(&self) -> &Secret {
        &self.handshake_secret
    }
}

impl fmt::Debug for HandshakeSchedule {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HandshakeSchedule")
            .field("suite", &self.suite.suite())
            .field("prefix", &self.prefix)
            .finish_non_exhaustive()
    }
}

/// The traffic secrets of both directions at one stage.
#[derive(Debug)]
#[non_exhaustive]
pub struct TrafficSecrets {
    /// The client's (`client_*_traffic_secret`): the client writes with it,
    /// the server reads.
    pub client: TrafficSecret,
    /// The server's (`server_*_traffic_secret`).
    pub server: TrafficSecret,
}

impl TrafficSecrets {
    /// The secrets as `(write, read)` for the endpoint `local`.
    pub fn into_write_read(self, local: Side) -> (TrafficSecret, TrafficSecret) {
        match local {
            Side::Client => (self.client, self.server),
            Side::Server => (self.server, self.client),
        }
    }
}

/// A traffic secret of one direction and one epoch: a handshake traffic
/// secret (epoch 2) or an application traffic secret (epoch 3 and later).
///
/// It gives the record protection keys of its epoch, the next application
/// traffic secret after a KeyUpdate ([`TrafficSecret::into_next`]), and, for
/// a handshake traffic secret, the Finished value
/// ([`TrafficSecret::finished_verify_data`]).
///
/// # Keys
///
/// - [`TrafficSecret::write_keys`] gives the sealing keys **once**. The
///   AEAD key refuses a sequence number it has already sealed, but only
///   for itself: a second key object from the same secret would start its
///   check afresh and could reuse a nonce. Keep the [`WriteKeys`] for the
///   whole epoch, retransmissions included.
/// - [`TrafficSecret::read_keys`] gives opening keys as often as needed
///   (the record layer keeps old read keys after a KeyUpdate, RFC 9147
///   §8). They cannot seal.
///
/// Call `write_keys` on the secret this endpoint writes with and
/// `read_keys` on the peer's ([`TrafficSecrets::into_write_read`]).
///
/// The type is not `Clone`, and its bytes cannot be read or injected
/// without the feature `dangerous-keylog`, so each secret gives at most one
/// sealing key.
///
/// Wiped on drop. `Debug` shows the suite, prefix and epoch only.
pub struct TrafficSecret {
    suite: &'static Tls13Suite,
    prefix: LabelPrefix,
    secret: Box<Secret>,
    epoch: u64,
    write_taken: bool,
}

impl TrafficSecret {
    fn derive(
        suite: &'static Tls13Suite,
        prefix: LabelPrefix,
        stage_secret: &Secret,
        label: &[u8],
        transcript_hash: &HashOutput,
        epoch: u64,
    ) -> Result<Self, KeyError> {
        let secret = derive_secret(suite.hkdf(), prefix, stage_secret, label, transcript_hash)?;
        Ok(Self::from_parts(suite, prefix, secret, epoch))
    }

    fn from_parts(
        suite: &'static Tls13Suite,
        prefix: LabelPrefix,
        secret: Secret,
        epoch: u64,
    ) -> Self {
        Self {
            suite,
            prefix,
            secret: Box::new(secret),
            epoch,
            write_taken: false,
        }
    }

    #[cfg(any(all(test, feature = "aws-lc-rs"), feature = "dangerous-keylog"))]
    pub(crate) fn checked(
        suite: &'static Tls13Suite,
        prefix: LabelPrefix,
        secret: Secret,
        epoch: u64,
    ) -> Result<Self, KeyError> {
        check_suite(suite)?;
        if secret.len() != hash_len(suite) {
            return Err(KeyError::length(Input::Secret, secret.len()));
        }
        if epoch < EPOCH_HANDSHAKE {
            return Err(Misuse::EpochBeforeHandshake.into());
        }
        Ok(Self::from_parts(suite, prefix, secret, epoch))
    }

    /// A traffic secret from its bytes, for an epoch: 2 for a handshake
    /// traffic secret, 3 or more for an application traffic secret.
    ///
    /// **Dangerous**: only for tests and for reading key logs. A secret
    /// built this way can be built again, so its sealing keys can exist
    /// twice. A connection gets its secrets from [`KeySchedule`].
    ///
    /// # Errors
    ///
    /// [`KeyError::InvalidSuite`] for a suite whose parts do not match;
    /// [`KeyError::InvalidLength`] when `secret` is not the suite's hash
    /// length; [`Misuse::EpochBeforeHandshake`] for epoch 0 or 1.
    #[cfg(feature = "dangerous-keylog")]
    #[cfg_attr(docsrs, doc(cfg(feature = "dangerous-keylog")))]
    pub fn dangerous_from_secret(
        suite: &'static Tls13Suite,
        prefix: LabelPrefix,
        secret: Secret,
        epoch: u64,
    ) -> Result<Self, KeyError> {
        Self::checked(suite, prefix, secret, epoch)
    }

    /// The secret bytes, for key logging only (the NSS key log format logs
    /// traffic secrets).
    ///
    /// **Dangerous**: whoever has them can derive every key of this epoch
    /// and all later ones.
    #[cfg(feature = "dangerous-keylog")]
    #[cfg_attr(docsrs, doc(cfg(feature = "dangerous-keylog")))]
    pub fn dangerous_secret(&self) -> &Secret {
        &self.secret
    }

    /// The cipher suite.
    #[cfg(feature = "unstable-internals")]
    pub fn suite(&self) -> &'static Tls13Suite {
        self.suite
    }

    /// The label prefix.
    #[cfg(feature = "unstable-internals")]
    pub fn prefix(&self) -> LabelPrefix {
        self.prefix
    }

    /// The DTLS 1.3 epoch whose records this secret protects (RFC 9147
    /// §6.1): 2 for the handshake, 3 for the first application keys, one
    /// more after each KeyUpdate.
    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    /// Whether this is a handshake traffic secret (epoch 2).
    pub fn is_handshake(&self) -> bool {
        self.epoch == EPOCH_HANDSHAKE
    }

    /// The sealing keys of this epoch (RFC 8446 §7.3, RFC 9147 §4.2.3), once:
    ///
    /// ```text
    /// [sender]_write_key = HKDF-Expand-Label(Secret, "key", "", key_length)
    /// [sender]_write_iv  = HKDF-Expand-Label(Secret, "iv", "", iv_length)
    /// [sender]_sn_key    = HKDF-Expand-Label(Secret, "sn", "", key_length)
    /// ```
    ///
    /// The AEAD key holds the IV as [`NonceMode::xor`] (RFC 8446 §5.3; RFC
    /// 9147 §4 passes the 64-bit record sequence number). The key bytes
    /// never leave this call: they are written into wiped buffers and
    /// handed to the provider.
    ///
    /// # Errors
    ///
    /// [`Misuse::WriteKeysTaken`] on the second call (see the type's
    /// documentation); [`KeyError::Crypto`] when the provider refuses a
    /// key.
    pub fn write_keys(&mut self) -> Result<WriteKeys, KeyError> {
        if self.write_taken {
            return Err(Misuse::WriteKeysTaken.into());
        }
        let material = self.key_material()?;
        let aead = self
            .suite
            .aead()
            .new_key(material.key()?, NonceMode::xor(material.iv.as_slice())?)?;
        let sn_mask = self.suite.sn_mask().new_key(material.sn_key()?)?;
        self.write_taken = true;
        Ok(WriteKeys {
            aead,
            sn_mask,
            epoch: self.epoch,
        })
    }

    /// The opening keys of this epoch, derived as for
    /// [`TrafficSecret::write_keys`]. Any number of times: they cannot seal.
    ///
    /// # Errors
    ///
    /// [`KeyError::Crypto`] when the provider refuses a key.
    pub fn read_keys(&self) -> Result<ReadKeys, KeyError> {
        let material = self.key_material()?;
        let aead = self
            .suite
            .aead()
            .new_key(material.key()?, NonceMode::xor(material.iv.as_slice())?)?;
        let sn_mask = self.suite.sn_mask().new_key(material.sn_key()?)?;
        Ok(ReadKeys {
            aead: OpenKey::new(aead),
            sn_mask,
            epoch: self.epoch,
        })
    }

    pub(crate) fn key_material(&self) -> Result<KeyMaterial, KeyError> {
        let hkdf = self.suite.hkdf();
        let mut m = KeyMaterial {
            key: Zeroizing::new([0; MAX_KEY_LEN]),
            key_len: self.suite.aead().id().key_len(),
            iv: Zeroizing::new([0; NONCE_LEN]),
            sn_key: Zeroizing::new([0; MAX_KEY_LEN]),
            sn_key_len: self.suite.sn_mask().id().key_len(),
        };
        let key = m
            .key
            .get_mut(..m.key_len)
            .ok_or(KeyError::length(Input::KeyMaterial, m.key_len))?;
        hkdf_expand_label(hkdf, self.prefix, &self.secret, b"key", b"", key)?;
        hkdf_expand_label(
            hkdf,
            self.prefix,
            &self.secret,
            b"iv",
            b"",
            m.iv.as_mut_slice(),
        )?;
        // RFC 9147 §4.2.3: "[sender]_sn_key = HKDF-Expand-Label(Secret,
        // "sn", "", key_length)"
        let sn_key = m
            .sn_key
            .get_mut(..m.sn_key_len)
            .ok_or(KeyError::length(Input::KeyMaterial, m.sn_key_len))?;
        hkdf_expand_label(hkdf, self.prefix, &self.secret, b"sn", b"", sn_key)?;
        Ok(m)
    }

    /// The application traffic secret of the next epoch, after a KeyUpdate
    /// (RFC 8446 §7.2, RFC 9147 §8):
    ///
    /// ```text
    /// application_traffic_secret_N+1 =
    ///     HKDF-Expand-Label(application_traffic_secret_N, "traffic upd", "", Hash.length)
    /// ```
    ///
    /// Consumes this secret: RFC 8446 §7.2 says to delete the old secret
    /// once the new one is computed. The record layer keeps the old keys
    /// as long as it still needs them (RFC 9147 §8). The new secret's
    /// sealing keys can be taken once again.
    ///
    /// # Errors
    ///
    /// [`Misuse::KeyUpdateOfHandshakeSecret`] for a handshake traffic
    /// secret (KeyUpdate comes after the handshake, RFC 8446 §4.6.3);
    /// [`KeyError::EpochExhausted`] when the epoch would pass `2^64 - 1`
    /// (RFC 9147 §4.2.1: epochs must not wrap).
    pub fn into_next(self) -> Result<Self, KeyError> {
        if self.is_handshake() {
            return Err(Misuse::KeyUpdateOfHandshakeSecret.into());
        }
        let epoch = self.epoch.checked_add(1).ok_or(KeyError::EpochExhausted)?;
        let secret = hkdf_expand_label_secret(
            self.suite.hkdf(),
            self.prefix,
            &self.secret,
            b"traffic upd",
            b"",
            hash_len(self.suite),
        )?;
        Ok(Self::from_parts(self.suite, self.prefix, secret, epoch))
    }

    /// The Finished `verify_data` this side sends (RFC 8446 §4.4.4):
    ///
    /// ```text
    /// finished_key = HKDF-Expand-Label(BaseKey, "finished", "", Hash.length)
    /// verify_data = HMAC(finished_key, Transcript-Hash(Handshake Context, Certificate*, CertificateVerify*))
    /// ```
    ///
    /// with this handshake traffic secret as `BaseKey`.
    ///
    /// # Errors
    ///
    /// [`Misuse::FinishedFromApplicationSecret`] for an application
    /// traffic secret (its Finished would be post-handshake authentication,
    /// which is not supported); [`KeyError::InvalidLength`] when
    /// `transcript_hash` is not the suite's hash length.
    pub fn finished_verify_data(&self, transcript_hash: &HashOutput) -> Result<Tag, KeyError> {
        if !self.is_handshake() {
            return Err(Misuse::FinishedFromApplicationSecret.into());
        }
        check_hash(self.suite, transcript_hash)?;
        let finished_key = hkdf_expand_label_secret(
            self.suite.hkdf(),
            self.prefix,
            &self.secret,
            b"finished",
            b"",
            hash_len(self.suite),
        )?;
        Ok(self
            .suite
            .hmac()
            .with_key(finished_key.secret_bytes())
            .sign(&[transcript_hash.as_bytes()]))
    }

    /// Checks a received Finished `verify_data` against the value computed
    /// from this handshake traffic secret, in constant time
    /// ([`CryptoProvider::ct_eq`]).
    ///
    /// # Errors
    ///
    /// [`KeyError::BadFinished`] (alert `decrypt_error`, RFC 8446 §4.4.4)
    /// when the values differ, including in length; the errors of
    /// [`TrafficSecret::finished_verify_data`].
    pub fn verify_finished(
        &self,
        provider: &dyn CryptoProvider,
        transcript_hash: &HashOutput,
        received: &[u8],
    ) -> Result<(), KeyError> {
        let expected = self.finished_verify_data(transcript_hash)?;
        if provider.ct_eq(expected.as_bytes(), received) {
            Ok(())
        } else {
            Err(KeyError::BadFinished)
        }
    }
}

impl fmt::Debug for TrafficSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TrafficSecret")
            .field("suite", &self.suite.suite())
            .field("prefix", &self.prefix)
            .field("epoch", &self.epoch)
            .finish_non_exhaustive()
    }
}

/// The raw key, IV and `sn_key` of an epoch, in wiped buffers. Only for
/// building the provider's keys and for this crate's tests.
pub(crate) struct KeyMaterial {
    key: Zeroizing<[u8; MAX_KEY_LEN]>,
    key_len: usize,
    pub(crate) iv: Zeroizing<[u8; NONCE_LEN]>,
    sn_key: Zeroizing<[u8; MAX_KEY_LEN]>,
    sn_key_len: usize,
}

impl KeyMaterial {
    pub(crate) fn key(&self) -> Result<&[u8], KeyError> {
        self.key
            .get(..self.key_len)
            .ok_or(KeyError::length(Input::KeyMaterial, self.key_len))
    }

    pub(crate) fn sn_key(&self) -> Result<&[u8], KeyError> {
        self.sn_key
            .get(..self.sn_key_len)
            .ok_or(KeyError::length(Input::KeyMaterial, self.sn_key_len))
    }
}

/// The exporter master secret (RFC 8446 §7.5), for keying material
/// exporters such as DTLS-SRTP (RFC 5764).
///
/// Wiped on drop. `Debug` shows the suite and prefix only. The early
/// exporter does not exist (no 0-RTT).
pub struct Exporter {
    suite: &'static Tls13Suite,
    prefix: LabelPrefix,
    secret: Box<Secret>,
}

impl Exporter {
    /// An exporter from the bytes of an exporter master secret.
    ///
    /// **Dangerous**: only for tests and key logs; a connection gets it
    /// from [`HandshakeSchedule::into_application`].
    ///
    /// # Errors
    ///
    /// [`KeyError::InvalidSuite`] for a suite whose parts do not match;
    /// [`KeyError::InvalidLength`] when `secret` is not the suite's hash
    /// length.
    #[cfg(feature = "dangerous-keylog")]
    #[cfg_attr(docsrs, doc(cfg(feature = "dangerous-keylog")))]
    pub fn dangerous_from_secret(
        suite: &'static Tls13Suite,
        prefix: LabelPrefix,
        secret: Secret,
    ) -> Result<Self, KeyError> {
        check_suite(suite)?;
        if secret.len() != hash_len(suite) {
            return Err(KeyError::length(Input::Secret, secret.len()));
        }
        Ok(Self {
            suite,
            prefix,
            secret: Box::new(secret),
        })
    }

    /// The exporter master secret, for key logging only.
    ///
    /// **Dangerous**: whoever has it can derive every exported key.
    #[cfg(feature = "dangerous-keylog")]
    #[cfg_attr(docsrs, doc(cfg(feature = "dangerous-keylog")))]
    pub fn dangerous_secret(&self) -> &Secret {
        &self.secret
    }

    /// Fills `out` with exported keying material (RFC 8446 §7.5):
    ///
    /// ```text
    /// TLS-Exporter(label, context_value, key_length) =
    ///     HKDF-Expand-Label(Derive-Secret(Secret, label, ""),
    ///                       "exporter", Hash(context_value), key_length)
    /// ```
    ///
    /// No context and an empty context are the same (RFC 8446 §7.5, RFC
    /// 9846 §7.5), so `context` is a plain slice; pass `&[]` for none.
    ///
    /// # Errors
    ///
    /// [`KeyError::InvalidLabel`] for an empty label or one longer than 249
    /// bytes (it is an `HkdfLabel` label); [`KeyError::OutputTooLong`] past
    /// `255 * Hash.length` bytes.
    pub fn export(&self, label: &[u8], context: &[u8], out: &mut [u8]) -> Result<(), KeyError> {
        let hkdf = self.suite.hkdf();
        let hash = self.suite.hash();
        let secret = derive_secret(hkdf, self.prefix, &self.secret, label, &hash.hash(b""))?;
        let context_hash = hash.hash(context);
        hkdf_expand_label(
            hkdf,
            self.prefix,
            &secret,
            b"exporter",
            context_hash.as_bytes(),
            out,
        )
    }
}

impl fmt::Debug for Exporter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Exporter")
            .field("suite", &self.suite.suite())
            .field("prefix", &self.prefix)
            .finish_non_exhaustive()
    }
}

// the tests use the aws-lc-rs provider
#[cfg(all(test, feature = "aws-lc-rs"))]
mod tests {
    use crate::crypto::aws_lc_rs::{TLS13_AES_128_GCM_SHA256, TLS13_AES_256_GCM_SHA384};

    use super::*;

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    /// The stage secrets and raw key material are not public; check them
    /// against RFC 8448 §3 here (the integration tests check everything
    /// that is public).
    #[test]
    fn rfc8448_s3_stage_secrets_and_key_material() {
        let suite = &TLS13_AES_128_GCM_SHA256;
        let ks = KeySchedule::new(suite, LabelPrefix::TLS13).unwrap();
        // RFC 8448 §3, line 216: extract secret "early"
        assert_eq!(
            ks.early_secret().secret_bytes(),
            hex("33ad0a1c607ec03b09e6cd9893680ce210adf300aa1f2660e1b22e10f170f92a")
        );
        // line 262: extract secret "handshake" (IKM is the X25519 secret)
        let shared = SharedSecret::new(&hex(
            "8bd4054fb55b9d63fdfbacf9f04b9f0d35e6d63f537563efd46272900f89492d",
        ))
        .unwrap();
        let hello_hash = HashOutput::new(&hex(
            "860c06edc07858ee8e78f0e7428c58edd6b43f2ca3e6e95f02ed063cf0e1cad8",
        ))
        .unwrap();
        let (hs, secrets) = ks.into_handshake(&shared, &hello_hash).unwrap();
        assert_eq!(
            hs.handshake_secret().secret_bytes(),
            hex("1dc826e93606aa6fdc0aadc12f741b01046aa6b99f691ed221a9f0ca043fbeac")
        );
        // line 360: derive write traffic keys for handshake data
        let m = secrets.server.key_material().unwrap();
        assert_eq!(m.key().unwrap(), hex("3fce516009c21727d0f2e4e86ee403bc"));
        assert_eq!(m.iv.as_slice(), hex("5d313eb2671276ee13000b30"));
        assert_eq!(m.sn_key().unwrap().len(), 16);
        // line 599: derive read traffic keys for handshake data
        let m = secrets.client.key_material().unwrap();
        assert_eq!(m.key().unwrap(), hex("dbfaa693d1762c5b666af5d950258d01"));
        assert_eq!(m.iv.as_slice(), hex("5bd3c71b836e0b76bb73265f"));
    }

    /// The sn_key and the key lengths of a SHA-384 suite, against the
    /// independent derivation in tests/vectors/dtls13_schedule.txt
    /// (tools/derive.py).
    #[test]
    fn dtls13_key_material_against_the_python_vectors() {
        let text = include_str!("../../tests/keys/vectors/dtls13_schedule.txt");
        let rec: Vec<&str> = text
            .split("\n\n")
            .filter(|r| r.contains("suite = 1302"))
            .collect();
        assert_eq!(rec.len(), 1);
        let get = |k: &str| {
            let line = rec[0]
                .lines()
                .find(|l| l.starts_with(&format!("{k} = ")))
                .unwrap();
            hex(line.split(" = ").nth(1).unwrap())
        };
        let suite = &TLS13_AES_256_GCM_SHA384;
        for which in ["c_hs", "s_ap"] {
            let secret = Secret::new(&get(&format!("{which}_traffic"))).unwrap();
            let epoch = if which == "c_hs" { 2 } else { 3 };
            let t = TrafficSecret::checked(suite, LabelPrefix::DTLS13, secret, epoch).unwrap();
            let m = t.key_material().unwrap();
            assert_eq!(m.key().unwrap(), get(&format!("{which}_key")));
            assert_eq!(m.iv.as_slice(), get(&format!("{which}_iv")));
            assert_eq!(m.sn_key().unwrap(), get(&format!("{which}_sn_key")));
            assert_eq!(m.key().unwrap().len(), 32);
        }
    }
}
