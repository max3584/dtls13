//! DTLS 1.2 key derivation: the TLS 1.2 PRF (RFC 5246 §5), the extended
//! master secret (RFC 7627 §4), the key block (RFC 5246 §6.3), Finished
//! (RFC 5246 §7.4.9) and exporters (RFC 5705 §4).

use core::fmt;

use crate::crypto::{
    AeadKey, CryptoProvider, HashOutput, Hmac, Secret, SharedSecret, Tag, Tls12Suite,
};
use zeroize::Zeroizing;

use crate::keys::error::{Input, KeyError, Misuse};
use crate::keys::label::MAX_OUTPUT_LEN;
use crate::keys::schedule::Side;
use crate::keys::traffic_keys::OpenKey;

/// The master secret length (RFC 5246 §8.1).
pub const MASTER_SECRET_LEN: usize = 48;

/// The Finished `verify_data` length of every supported suite (RFC 5246
/// §7.4.9: 12 unless the suite says otherwise; RFC 5289 and RFC 7905 do
/// not).
pub const VERIFY_DATA_LEN: usize = 12;

/// The longest DTLS 1.2 exporter context: its length is a `uint16` (RFC
/// 5705 §4).
#[cfg(feature = "unstable-internals")]
pub const MAX_EXPORTER_CONTEXT_LEN: usize = u16::MAX as usize;

/// The longest key block: two 32-byte keys and two 12-byte IVs, with no MAC
/// keys (AEAD suites, RFC 5246 §6.3).
const MAX_KEY_BLOCK_LEN: usize = 2 * 32 + 2 * 12;

/// The PRF labels the protocol itself uses (RFC 5246 §7.4.9, §8.1, §6.3;
/// RFC 7627 §4). An exporter label equal to one of them is refused: RFC 5705
/// §4 warns that "exporter labels have the potential to collide with
/// existing PRF labels".
const RESERVED_LABELS: [&[u8]; 5] = [
    b"client finished",
    b"server finished",
    b"master secret",
    b"key expansion",
    b"extended master secret",
];

/// The TLS 1.2 PRF (RFC 5246 §5) into `out`:
///
/// ```text
/// PRF(secret, label, seed) = P_<hash>(secret, label + seed)
/// P_hash(secret, seed) = HMAC_hash(secret, A(1) + seed) +
///                        HMAC_hash(secret, A(2) + seed) + ...
/// A(0) = seed, A(i) = HMAC_hash(secret, A(i-1))
/// ```
///
/// `hmac` is the suite's PRF hash (SHA-256 or SHA-384 for the supported
/// suites). `seed` is the concatenation of its parts, which saves joining
/// them in a buffer.
///
/// # Errors
///
/// [`KeyError::OutputTooLong`] when `out` is longer than 65535 bytes. The
/// PRF itself has no limit; this crate bounds every output the same way.
pub fn prf_tls12(
    hmac: &dyn Hmac,
    secret: &[u8],
    label: &[u8],
    seed: &[&[u8]],
    out: &mut [u8],
) -> Result<(), KeyError> {
    if out.len() > MAX_OUTPUT_LEN {
        return Err(KeyError::OutputTooLong {
            max: MAX_OUTPUT_LEN,
            requested: out.len(),
        });
    }
    let block_len = hmac.tag_len();
    if block_len == 0 {
        return Err(KeyError::length(Input::HmacOutput, 0));
    }
    let key = hmac.with_key(secret);
    // The message parts: [A(i)] + label + seed. The slots hold references,
    // not bytes.
    let mut label_seed: Vec<&[u8]> = Vec::with_capacity(seed.len().saturating_add(1));
    label_seed.push(label);
    label_seed.extend_from_slice(seed);
    // A(1) = HMAC(secret, A(0)) with A(0) = label + seed
    let mut a: Tag = key.sign(&label_seed);
    for chunk in out.chunks_mut(block_len) {
        let block = {
            let mut parts: Vec<&[u8]> = Vec::with_capacity(label_seed.len().saturating_add(1));
            parts.push(a.as_bytes());
            parts.extend_from_slice(&label_seed);
            key.sign(&parts)
        };
        let bytes = block
            .as_bytes()
            .get(..chunk.len())
            .ok_or(KeyError::length(Input::HmacOutput, block.len()))?;
        chunk.copy_from_slice(bytes);
        a = key.sign(&[a.as_bytes()]);
    }
    Ok(())
}

fn check_suite(suite: &Tls12Suite) -> Result<(), KeyError> {
    suite.validate().map_err(|_| KeyError::InvalidSuite)
}

fn check_hash(suite: &Tls12Suite, hash: &HashOutput) -> Result<(), KeyError> {
    if hash.len() == suite.hash().algorithm().output_len() {
        Ok(())
    } else {
        Err(KeyError::length(Input::TranscriptHash, hash.len()))
    }
}

/// The DTLS 1.2 master secret ("main secret" in RFC 9846 Appendix D) of a
/// session, with its cipher suite.
///
/// Only the extended master secret (RFC 7627 §4) is derived. The original
/// derivation from the hello randoms (RFC 5246 §8.1) is not offered: RFC
/// 9325 §3.5 says "TLS 1.2 implementations MUST support the
/// extended_master_secret extension", the server requires it
/// (docs/DESIGN.md §2, §5.9; RFC 7627 §5.2 lets a server abort when the
/// client does not offer it), and without it a session is open to the
/// triple handshake attack. See docs/DESIGN.md §3.10.
///
/// Wiped on drop. `Debug` shows the suite only.
pub struct MasterSecret12 {
    suite: &'static Tls12Suite,
    secret: Box<Secret>,
    keys_taken: bool,
}

impl MasterSecret12 {
    /// The extended master secret (RFC 7627 §4):
    ///
    /// ```text
    /// master_secret = PRF(pre_master_secret, "extended master secret", session_hash)[0..47]
    /// ```
    ///
    /// `pre_master` is the (EC)DHE shared secret (RFC 8422 §5.10), and
    /// `session_hash` the hash of the handshake messages from the
    /// ClientHello through the ClientKeyExchange (RFC 7627 §3,
    /// [`Transcript12::current`](crate::keys::Transcript12::current)).
    ///
    /// # Errors
    ///
    /// [`KeyError::InvalidSuite`] for a suite whose parts do not match;
    /// [`KeyError::InvalidLength`] when `session_hash` is not the suite's
    /// hash length.
    pub fn extended(
        suite: &'static Tls12Suite,
        pre_master: &SharedSecret,
        session_hash: &HashOutput,
    ) -> Result<Self, KeyError> {
        check_suite(suite)?;
        check_hash(suite, session_hash)?;
        let mut ms = Zeroizing::new([0u8; MASTER_SECRET_LEN]);
        prf_tls12(
            suite.hmac(),
            pre_master.secret_bytes(),
            b"extended master secret",
            &[session_hash.as_bytes()],
            ms.as_mut_slice(),
        )?;
        Ok(Self {
            suite,
            secret: Box::new(Secret::new(ms.as_slice())?),
            keys_taken: false,
        })
    }

    /// A master secret from its 48 bytes.
    ///
    /// **Dangerous**: only for tests and for reading key logs
    /// (`CLIENT_RANDOM` lines). A master secret built this way can be built
    /// again, so its sealing keys can exist twice. A connection derives it
    /// with [`MasterSecret12::extended`].
    ///
    /// # Errors
    ///
    /// [`KeyError::InvalidSuite`] for a suite whose parts do not match;
    /// [`KeyError::InvalidLength`] when `secret` is not 48 bytes.
    #[cfg(feature = "dangerous-keylog")]
    #[cfg_attr(docsrs, doc(cfg(feature = "dangerous-keylog")))]
    pub fn dangerous_from_secret(
        suite: &'static Tls12Suite,
        secret: Secret,
    ) -> Result<Self, KeyError> {
        check_suite(suite)?;
        if secret.len() != MASTER_SECRET_LEN {
            return Err(KeyError::length(Input::Secret, secret.len()));
        }
        Ok(Self {
            suite,
            secret: Box::new(secret),
            keys_taken: false,
        })
    }

    /// The cipher suite.
    #[cfg(feature = "unstable-internals")]
    pub fn suite(&self) -> &'static Tls12Suite {
        self.suite
    }

    /// The master secret, for key logging only.
    ///
    /// **Dangerous**: whoever has it can derive every key of the session.
    #[cfg(feature = "dangerous-keylog")]
    #[cfg_attr(docsrs, doc(cfg(feature = "dangerous-keylog")))]
    pub fn dangerous_secret(&self) -> &Secret {
        &self.secret
    }

    fn prf(&self, label: &[u8], seed: &[&[u8]], out: &mut [u8]) -> Result<(), KeyError> {
        prf_tls12(
            self.suite.hmac(),
            self.secret.secret_bytes(),
            label,
            seed,
            out,
        )
    }

    /// The record protection keys of the session for the endpoint `local`
    /// (RFC 5246 §6.3), once:
    ///
    /// ```text
    /// key_block = PRF(master_secret, "key expansion", server_random + client_random)
    /// ```
    ///
    /// split into `client_write_key`, `server_write_key`,
    /// `client_write_IV` and `server_write_IV` (the AEAD suites have no MAC
    /// keys). Each key holds its implicit IV as the suite's
    /// [`NonceMode`](crate::crypto::NonceMode): the 4-byte salt for AES-GCM
    /// (RFC 5288 §3), the 12-byte XOR IV for ChaCha20-Poly1305 (RFC 7905
    /// §2). The key bytes never leave this call.
    ///
    /// The sealing key is given out once: a second one would start its
    /// sequence number check afresh and could reuse a nonce. Keep the
    /// [`Tls12Keys`] for the whole session (DTLS 1.2 has no key update).
    ///
    /// # Errors
    ///
    /// [`Misuse::WriteKeysTaken`] on the second call; [`KeyError::Crypto`]
    /// when the provider refuses a key.
    pub fn key_block(
        &mut self,
        local: Side,
        client_random: &[u8; 32],
        server_random: &[u8; 32],
    ) -> Result<Tls12Keys, KeyError> {
        if self.keys_taken {
            return Err(Misuse::WriteKeysTaken.into());
        }
        let key_len = self.suite.aead().id().key_len();
        let iv_len = self.suite.fixed_iv_len();
        let bad = KeyError::length(Input::KeyMaterial, key_len);
        let total = key_len
            .checked_add(iv_len)
            .and_then(|n| n.checked_mul(2))
            .ok_or(bad)?;
        let mut buf = Zeroizing::new([0u8; MAX_KEY_BLOCK_LEN]);
        let block = buf.get_mut(..total).ok_or(bad)?;
        self.prf(b"key expansion", &[server_random, client_random], block)?;
        let (client_key, rest) = block.split_at_checked(key_len).ok_or(bad)?;
        let (server_key, rest) = rest.split_at_checked(key_len).ok_or(bad)?;
        let (client_iv, server_iv) = rest.split_at_checked(iv_len).ok_or(bad)?;
        let aead = self.suite.aead();
        let client = aead.new_key(client_key, self.suite.nonce_mode(client_iv)?)?;
        let server = aead.new_key(server_key, self.suite.nonce_mode(server_iv)?)?;
        let (write, read) = match local {
            Side::Client => (client, server),
            Side::Server => (server, client),
        };
        self.keys_taken = true;
        Ok(Tls12Keys {
            write,
            read: OpenKey::new(read),
        })
    }

    /// The Finished `verify_data` that `sender` sends (RFC 5246 §7.4.9):
    ///
    /// ```text
    /// verify_data = PRF(master_secret, finished_label, Hash(handshake_messages))[0..11]
    /// ```
    ///
    /// with `finished_label` "client finished" or "server finished", and
    /// `handshake_hash` from [`Transcript12`](crate::keys::Transcript12) (every
    /// handshake message before this Finished; RFC 6347 §4.2.6).
    ///
    /// # Errors
    ///
    /// [`KeyError::InvalidLength`] when `handshake_hash` is not the suite's
    /// hash length.
    pub fn finished_verify_data(
        &self,
        sender: Side,
        handshake_hash: &HashOutput,
    ) -> Result<Tag, KeyError> {
        check_hash(self.suite, handshake_hash)?;
        let label: &[u8] = match sender {
            Side::Client => b"client finished",
            Side::Server => b"server finished",
        };
        let mut out = Zeroizing::new([0u8; VERIFY_DATA_LEN]);
        self.prf(label, &[handshake_hash.as_bytes()], out.as_mut_slice())?;
        Ok(Tag::new(out.as_slice())?)
    }

    /// Checks a received Finished `verify_data` from `sender` in constant
    /// time ([`CryptoProvider::ct_eq`]).
    ///
    /// # Errors
    ///
    /// [`KeyError::BadFinished`] (alert `decrypt_error`, RFC 5246 §7.4.9)
    /// when the values differ, including in length; the errors of
    /// [`MasterSecret12::finished_verify_data`].
    pub fn verify_finished(
        &self,
        provider: &dyn CryptoProvider,
        sender: Side,
        handshake_hash: &HashOutput,
        received: &[u8],
    ) -> Result<(), KeyError> {
        let expected = self.finished_verify_data(sender, handshake_hash)?;
        if provider.ct_eq(expected.as_bytes(), received) {
            Ok(())
        } else {
            Err(KeyError::BadFinished)
        }
    }

    /// Fills `out` with exported keying material (RFC 5705 §4):
    ///
    /// ```text
    /// no context: PRF(master_secret, label, client_random + server_random)
    /// context:    PRF(master_secret, label, client_random + server_random
    ///                                       + context_value_length + context_value)
    /// ```
    ///
    /// Unlike TLS 1.3, DTLS 1.2 distinguishes no context (`None`) from an
    /// empty one (`Some(&[])`). DTLS-SRTP uses no context (RFC 5764 §4.2).
    ///
    /// # Errors
    ///
    /// [`KeyError::InvalidLabel`] for an empty label;
    /// [`KeyError::ReservedLabel`] for one of the PRF labels the protocol
    /// uses ("client finished", "server finished", "master secret", "key
    /// expansion", "extended master secret");
    /// [`KeyError::ContextTooLong`] past 65535 bytes;
    /// [`KeyError::OutputTooLong`] past 65535 bytes.
    pub fn export(
        &self,
        label: &[u8],
        client_random: &[u8; 32],
        server_random: &[u8; 32],
        context: Option<&[u8]>,
        out: &mut [u8],
    ) -> Result<(), KeyError> {
        if label.is_empty() {
            return Err(KeyError::InvalidLabel { len: 0 });
        }
        if RESERVED_LABELS.contains(&label) {
            return Err(KeyError::ReservedLabel);
        }
        match context {
            None => self.prf(label, &[client_random, server_random], out),
            Some(context) => {
                let len = u16::try_from(context.len())
                    .map_err(|_| KeyError::ContextTooLong { len: context.len() })?
                    .to_be_bytes();
                self.prf(label, &[client_random, server_random, &len, context], out)
            }
        }
    }
}

impl fmt::Debug for MasterSecret12 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MasterSecret12")
            .field("suite", &self.suite.suite())
            .finish_non_exhaustive()
    }
}

/// The DTLS 1.2 record protection keys of one endpoint, built by the
/// crypto provider from the key block.
#[derive(Debug)]
#[non_exhaustive]
pub struct Tls12Keys {
    /// This endpoint's write key with its write IV: seals by `epoch || seq`
    /// (RFC 5288 §3, RFC 7905 §2).
    pub write: Box<dyn AeadKey>,
    /// The peer's write key, open only.
    pub read: OpenKey,
}
