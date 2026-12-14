//! The DTLS 1.3 record layer (RFC 9147 §4).

use core::fmt;
use core::ops::Range;

use crate::codec::{ContentType, Encode, PlaintextRecord, ProtocolVersion, UnifiedHeader, Writer};
use crate::crypto::{AeadKey, CryptoError, SN_SAMPLE_LEN, SnMaskKey, TAG_LEN, Tls13Suite};
use crate::keys::{OpenKey, ReadKeys, WriteKeys};

#[cfg(feature = "unstable-internals")]
use crate::record::config::ReadUsage;
use crate::record::config::{
    KeyLimits, MAX_CIPHERTEXT_LEN_13, MAX_INNER_PLAINTEXT_LEN, MAX_PLAINTEXT_LEN, MAX_READ_EPOCHS,
    MAX_SEND_EPOCH, MAX_SEQ_48, MAX_WRITE_EPOCHS, MIN_RECORD_SIZE_LIMIT, RecordConfig, SealOptions,
    Sealed, WriteUsage,
};
use crate::record::error::{Discard, Misuse, RecordError};
use crate::record::inner::{OpenFailure, open_inner, seal_inner};
use crate::record::open::{DatagramCursor, Frame, Opened, next_frame};
use crate::record::seq::{SeqLen, reconstruct_epoch, reconstruct_seq};
use crate::record::window::{ReplayCheck, ReplayWindow};

/// The longest unified header without a connection ID: first byte, 16-bit
/// sequence number, length.
const MAX_HEADER_LEN: usize = 5;

/// The first protected epoch this crate supports: 2, the handshake keys.
/// Epoch 1 is 0-RTT (RFC 9147 §6.1), which is not supported
/// (docs/DESIGN.md §2).
const FIRST_EPOCH: u64 = 2;

struct WriteEpoch {
    epoch: u64,
    aead: Box<dyn AeadKey>,
    sn_mask: Box<dyn SnMaskKey>,
    next_seq: u64,
}

struct ReadEpoch {
    epoch: u64,
    aead: OpenKey,
    sn_mask: Box<dyn SnMaskKey>,
    window: ReplayWindow,
    failed: u64,
}

/// The DTLS 1.3 record layer of one connection: seals and opens records,
/// keeps the keys of each epoch, the sequence numbers, the replay windows
/// and the AEAD usage counters (RFC 9147 §4).
///
/// # Keys
///
/// - **Writing**: [`RecordLayer13::install_write`] takes the
///   [`WriteKeys`] of an epoch by value; a traffic secret gives them out
///   once, so this layer is the one owner of the epoch's sealing key and
///   its sequence numbers. It keeps the current epoch and the previous one
///   ([`MAX_WRITE_EPOCHS`]): implementations "MUST send retransmissions of
///   lost messages using the same epoch and keying material as the
///   original transmission" (RFC 9147 §4.2.1), so
///   [`RecordLayer13::seal`] takes the epoch.
/// - **Reading**: [`RecordLayer13::install_read`] takes [`ReadKeys`],
///   epoch after epoch, each epoch once (the next installable epoch only
///   moves forward, even when keys are dropped). The layer keeps at most
///   [`MAX_READ_EPOCHS`] consecutive epochs: the newest one a record
///   deprotected in (in use), the one before it, and the one after it
///   (installed when the peer's KeyUpdate arrives; only one may wait).
///   When a record deprotects in a newer epoch, that epoch is in use and
///   epochs older than the one before it are dropped; RFC 9147 §8:
///   "receivers MUST retain the pre-update keying material until receipt
///   and successful decryption of a message using the new keys". The one
///   before stays for reordered records until
///   [`RecordLayer13::retire_read`] (RFC 9147 §4.2.1 allows keeping it
///   "for up to the default MSL"; the layer has no clock, so the caller's
///   timer decides) or until the next epoch comes into use.
/// - Epoch 1 (0-RTT) is refused: early data is not supported.
///
/// # Opening
///
/// [`RecordLayer13::open_next`] opens the records of a datagram one at a
/// time, in place. For a protected record it: finds the epoch from the two
/// epoch bits ([`reconstruct_epoch`](crate::record::reconstruct_epoch)); rejects
/// less than 16 bytes of ciphertext (RFC 9147 §4.2.3) and lengths past the
/// limits; removes the record number mask; reconstructs the full sequence
/// number ([`reconstruct_seq`](crate::record::reconstruct_seq)); opens the AEAD with
/// the header as additional data (with the sequence number unmasked, RFC
/// 9147 §4); checks and updates the replay window, only now that the record
/// is authentic (§4.5.1); and finds the content type behind the padding.
/// Invalid records are discarded silently (§4.5.2,
/// [`Disposition::Discard`](crate::record::Disposition::Discard)); failures to
/// authenticate are counted per key (§4.5.3). The work per datagram is
/// capped ([`RecordConfig::max_records_per_datagram`],
/// [`RecordConfig::max_failures_per_datagram`]).
///
/// **Unprotected records (DTLSPlaintext, epoch 0) are not authenticated.**
/// They are passed through with their epoch and sequence number, without a
/// replay window (the handshake layer deduplicates them by
/// `message_seq`), until [`RecordLayer13::refuse_unprotected`] is called;
/// see there for when.
///
/// # Failure
///
/// After a [`Disposition::Fatal`](crate::record::Disposition::Fatal) error the
/// layer is spent: every call returns that error, except that an alert can
/// still be sealed (to send the fatal alert, docs/DESIGN.md §5.7).
///
/// # Example
///
/// Keys come from the key schedule and are taken by value: a traffic
/// secret gives its sealing keys once, so the record layer is the one owner
/// of each epoch's sealing key and sequence numbers, and the AEAD key
/// refuses any sequence number twice. Opening keys cannot seal.
///
/// ```
/// # #[cfg(all(feature = "aws-lc-rs", feature = "unstable-internals"))]
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// use dtls13::codec::ContentType;
/// use dtls13::crypto::{aws_lc_rs, HashOutput, SharedSecret};
/// use dtls13::keys::{KeySchedule, LabelPrefix, Side};
/// use dtls13::record::{DatagramCursor, RecordConfig, RecordLayer13, SealOptions};
///
/// let suite = &aws_lc_rs::TLS13_AES_128_GCM_SHA256;
/// # let shared = SharedSecret::new(&[7; 32])?;
/// # let hello_hash = HashOutput::new(&[1; 32])?;
/// let (_, secrets) = KeySchedule::new(suite, LabelPrefix::DTLS13)?.into_handshake(&shared, &hello_hash)?;
/// let (mut write, read) = secrets.into_write_read(Side::Server);
///
/// // the server seals with its handshake keys (epoch 2)
/// let mut server = RecordLayer13::new(suite, RecordConfig::default())?;
/// server.install_write(write.write_keys()?)?;
/// let mut datagram = [0u8; 1200];
/// let sealed = server.seal(2, ContentType::HANDSHAKE, b"EncryptedExtensions", &SealOptions::default(), &mut datagram)?;
///
/// // a client opens it with the server's read keys
/// # let (_, client_secrets) = KeySchedule::new(suite, LabelPrefix::DTLS13)?.into_handshake(&shared, &hello_hash)?;
/// # let (_, server_secret) = client_secrets.into_write_read(Side::Client);
/// let mut client = RecordLayer13::new(suite, RecordConfig::default())?;
/// client.install_read(server_secret.read_keys()?)?;
/// let datagram = &mut datagram[..sealed.len];
/// let mut cursor = DatagramCursor::new();
/// while let Some(record) = client.open_next(datagram, &mut cursor) {
///     match record {
///         Ok(opened) => assert_eq!(&datagram[opened.plaintext], b"EncryptedExtensions"),
///         Err(e) if e.is_discard() => continue, // silently
///         Err(e) => return Err(e.into()),      // close, with e.alert() if any
///     }
/// }
/// # let _ = read;
/// # Ok(()) }
/// # #[cfg(not(all(feature = "aws-lc-rs", feature = "unstable-internals")))]
/// # fn main() {}
/// ```
pub struct RecordLayer13 {
    suite: &'static Tls13Suite,
    limits: KeyLimits,
    window_size: usize,
    /// The longest DTLSInnerPlaintext to send (the peer's record_size_limit).
    send_limit: usize,
    /// The longest DTLSInnerPlaintext to accept (our record_size_limit).
    recv_limit: usize,
    plain_next_seq: u64,
    write: Vec<WriteEpoch>,
    read: Vec<ReadEpoch>,
    /// The newest epoch a record deprotected in.
    in_use: Option<u64>,
    /// The last epoch installed for reading and for writing; they only
    /// move forward.
    last_read: Option<u64>,
    last_write: Option<u64>,
    unprotected_ok: bool,
    fatal: Option<RecordError>,
}

impl RecordLayer13 {
    /// A layer for `suite`, with no keys yet: it can seal and open
    /// unprotected records only.
    ///
    /// # Errors
    ///
    /// [`Misuse::InvalidSuite`] when the suite's parts do not match its
    /// code point; [`Misuse::ReplayWindowSize`] for a bad window size;
    /// [`Misuse::DatagramLimitZero`].
    pub fn new(suite: &'static Tls13Suite, config: RecordConfig) -> Result<Self, RecordError> {
        suite.validate().map_err(|_| Misuse::InvalidSuite)?;
        config.check()?;
        Ok(Self {
            suite,
            // the sequence number is 64 bits; the last value is never used,
            // so that no counter wraps
            limits: KeyLimits::new(suite.aead().id().limits(), &config, u64::MAX),
            window_size: config.replay_window,
            send_limit: MAX_INNER_PLAINTEXT_LEN,
            recv_limit: MAX_INNER_PLAINTEXT_LEN,
            plain_next_seq: 0,
            write: Vec::with_capacity(MAX_WRITE_EPOCHS),
            read: Vec::with_capacity(MAX_READ_EPOCHS),
            in_use: None,
            last_read: None,
            last_write: None,
            unprotected_ok: true,
            fatal: None,
        })
    }

    /// The cipher suite.
    #[cfg(feature = "unstable-internals")]
    pub fn suite(&self) -> &'static Tls13Suite {
        self.suite
    }

    /// The fatal error that ended this layer, if any.
    #[cfg(feature = "unstable-internals")]
    pub fn fatal_error(&self) -> Option<RecordError> {
        self.fatal
    }

    fn check_alive(&self) -> Result<(), RecordError> {
        match self.fatal {
            Some(e) => Err(e),
            None => Ok(()),
        }
    }

    /// Records `e` as the end of the layer if it is fatal, and returns it.
    fn fail(&mut self, e: RecordError) -> RecordError {
        if e.is_fatal() && self.fatal.is_none() {
            self.fatal = Some(e);
        }
        e
    }

    // ---- keys ----

    /// Takes the sealing keys of the next epoch. They become the current
    /// write epoch; the epoch before stays for retransmissions, and older
    /// ones are dropped.
    ///
    /// # Errors
    ///
    /// [`Misuse::EarlyDataEpoch`] for epoch 1; [`Misuse::EpochOutOfOrder`]
    /// unless the epoch is one more than the last write epoch (2 or more for
    /// the first keys); [`RecordError::EpochExhausted`] past
    /// [`MAX_SEND_EPOCH`] (RFC 9147 §8), which is fatal. The keys are
    /// dropped on any error.
    pub fn install_write(&mut self, keys: WriteKeys) -> Result<(), RecordError> {
        self.check_alive()?;
        let epoch = keys.epoch();
        check_order(self.last_write, epoch).map_err(|e| self.fail(e))?;
        if epoch > MAX_SEND_EPOCH {
            return Err(self.fail(RecordError::EpochExhausted));
        }
        let WriteKeys { aead, sn_mask, .. } = keys;
        if self.write.len() >= MAX_WRITE_EPOCHS {
            self.write.remove(0);
        }
        self.write.push(WriteEpoch {
            epoch,
            aead,
            sn_mask,
            next_seq: 0,
        });
        self.last_write = Some(epoch);
        Ok(())
    }

    /// Takes the opening keys of the next epoch.
    ///
    /// # Errors
    ///
    /// [`Misuse::EarlyDataEpoch`] for epoch 1; [`Misuse::EpochOutOfOrder`]
    /// unless the epoch is one more than the last epoch ever installed for
    /// reading (2 or more for the first keys), so no epoch is installed
    /// twice; [`Misuse::TooManyEpochs`] while an installed epoch has not
    /// been used yet (RFC 9147 §8: "implementations MUST NOT send records
    /// with the new keys or send a new KeyUpdate until the previous
    /// KeyUpdate has been acknowledged"). A server installs the client's
    /// application keys (epoch 3) after the client's handshake records
    /// (epoch 2) have been deprotected, that is when it has the client's
    /// Finished. [`RecordError::EpochExhausted`] past `2^64 - 1`, which is
    /// fatal.
    pub fn install_read(&mut self, keys: ReadKeys) -> Result<(), RecordError> {
        self.check_alive()?;
        let epoch = keys.epoch();
        check_order(self.last_read, epoch).map_err(|e| self.fail(e))?;
        let waiting = self
            .read
            .iter()
            .any(|r| self.in_use.is_none_or(|u| r.epoch > u));
        if waiting || self.read.len() >= MAX_READ_EPOCHS {
            return Err(Misuse::TooManyEpochs.into());
        }
        let window = ReplayWindow::new(self.window_size)?;
        let ReadKeys { aead, sn_mask, .. } = keys;
        self.read.push(ReadEpoch {
            epoch,
            aead,
            sn_mask,
            window,
            failed: 0,
        });
        self.last_read = Some(epoch);
        Ok(())
    }

    /// Drops the opening keys of `epoch`, which must be older than the one
    /// in use: records of it are discarded from now on
    /// ([`Discard::UnknownEpoch`]). For the end of the grace period after a
    /// KeyUpdate or after the handshake (RFC 9147 §4.2.1, §8).
    ///
    /// # Errors
    ///
    /// [`Misuse::RetireInUse`] for the epoch in use, a newer one, or one
    /// that is not held.
    pub fn retire_read(&mut self, epoch: u64) -> Result<(), RecordError> {
        self.check_alive()?;
        let older = self.in_use.is_some_and(|u| epoch < u);
        let at = self.read.iter().position(|r| r.epoch == epoch);
        match at {
            Some(at) if older => {
                self.read.remove(at);
                Ok(())
            }
            _ => Err(Misuse::RetireInUse.into()),
        }
    }

    /// Stops passing unprotected (epoch 0) records through: from now on
    /// they are discarded ([`Discard::Unprotected`]). It cannot be undone.
    ///
    /// When to call it (RFC 9147): epoch 0 carries only ClientHello,
    /// ServerHello and HelloRetryRequest ("There are three unencrypted
    /// messages in DTLS", §6.1), and alerts or ACKs before keys exist.
    /// After the handshake every ACK is protected ("After the handshake,
    /// implementations MUST use the highest available sending epoch",
    /// §7), and the client's final flight and its retransmissions are in
    /// epoch 2. So:
    ///
    /// - a **server** calls it once the client's Finished has verified:
    ///   the client then has the ServerHello, so no epoch-0 record of this
    ///   connection is needed any more (a new ClientHello on the same
    ///   address is a new association, §5.11, and goes to the acceptor);
    /// - a **client** calls it when its final flight is acknowledged (the
    ///   FINISHED state, §5.8.1). Until then the server may retransmit its
    ///   flight, ServerHello (epoch 0) included, which the client answers
    ///   by retransmitting its final flight (§5.8.1: "The implementation
    ///   reads a retransmitted flight from the peer ...").
    pub fn refuse_unprotected(&mut self) {
        self.unprotected_ok = false;
    }

    /// Whether unprotected records are still passed through.
    #[cfg(feature = "unstable-internals")]
    pub fn accepts_unprotected(&self) -> bool {
        self.unprotected_ok
    }

    /// The epochs with read keys, oldest first.
    #[cfg(feature = "unstable-internals")]
    pub fn read_epochs(&self) -> impl Iterator<Item = u64> + '_ {
        self.read.iter().map(|r| r.epoch)
    }

    /// The epochs with write keys, oldest first; the last is the current.
    #[cfg(feature = "unstable-internals")]
    pub fn write_epochs(&self) -> impl Iterator<Item = u64> + '_ {
        self.write.iter().map(|w| w.epoch)
    }

    /// The newest epoch a record deprotected in.
    pub fn read_epoch_in_use(&self) -> Option<u64> {
        self.in_use
    }

    /// Whether read keys are installed that the peer has not used yet
    /// (then no further read keys can be installed).
    pub fn has_waiting_read_epoch(&self) -> bool {
        self.read
            .iter()
            .any(|r| self.in_use.is_none_or(|u| r.epoch > u))
    }

    /// The current write epoch, if keys are installed.
    pub fn current_write_epoch(&self) -> Option<u64> {
        self.write.last().map(|w| w.epoch)
    }

    // ---- limits ----

    /// Sets the peer's record_size_limit (RFC 8449 §4): the longest
    /// DTLSInnerPlaintext this layer seals, content type and padding
    /// included ("The value includes the content type and padding added in
    /// TLS 1.3"). Values above 2^14 + 1 are lowered to it: "an endpoint
    /// MUST NOT send records larger than the protocol-defined limit".
    /// Unprotected records are not subject to it.
    ///
    /// # Errors
    ///
    /// [`RecordError::InvalidRecordSizeLimit`] below 64: the peer sent an
    /// invalid value (fatal, illegal_parameter).
    pub fn set_peer_record_size_limit(&mut self, limit: u16) -> Result<(), RecordError> {
        self.check_alive()?;
        if limit < MIN_RECORD_SIZE_LIMIT {
            return Err(self.fail(RecordError::InvalidRecordSizeLimit(limit)));
        }
        self.send_limit = usize::from(limit).min(MAX_INNER_PLAINTEXT_LEN);
        Ok(())
    }

    /// Sets the record_size_limit this endpoint advertised: protected
    /// records whose DTLSInnerPlaintext would be longer are discarded
    /// (RFC 8449 §4: "a DTLS endpoint that receives a record larger than
    /// its advertised limit MAY either generate a fatal "record_overflow"
    /// alert or discard the record"). Lowered to 2^14 + 1 like the peer's.
    ///
    /// RFC 8449 §4: "Records are subject to the limits that were set in the
    /// handshake that produces the keys that are used to protect those
    /// records." Here every protected epoch comes from the one handshake
    /// (no 0-RTT, no resumption), so the limit applies to all of them.
    ///
    /// # Errors
    ///
    /// [`Misuse::RecordSizeLimitTooSmall`] below 64 (a configuration
    /// mistake; nothing changes).
    pub fn set_local_record_size_limit(&mut self, limit: u16) -> Result<(), RecordError> {
        self.check_alive()?;
        if limit < MIN_RECORD_SIZE_LIMIT {
            return Err(Misuse::RecordSizeLimitTooSmall(limit).into());
        }
        self.recv_limit = usize::from(limit).min(MAX_INNER_PLAINTEXT_LEN);
        Ok(())
    }

    /// The longest payload one protected record carries with `options`:
    /// the peer's record_size_limit (2^14 + 1 without one) less the
    /// content type byte and the padding.
    pub fn max_payload(&self, options: &SealOptions) -> usize {
        self.send_limit
            .saturating_sub(1)
            .saturating_sub(options.padding)
    }

    /// The bytes a protected record adds to its payload with `options`:
    /// header, content type, padding and tag. RFC 9147 §4.4: "The DTLS
    /// record layer SHOULD also allow the upper layer protocol to discover
    /// the amount of record expansion".
    pub fn overhead(&self, options: &SealOptions) -> usize {
        options
            .header_len()
            .saturating_add(1)
            .saturating_add(options.padding)
            .saturating_add(TAG_LEN)
    }

    /// The longest payload of a protected record that fits in `space`
    /// bytes (for example what is left of the path MTU) with `options`.
    #[cfg(feature = "unstable-internals")]
    pub fn max_payload_within(&self, space: usize, options: &SealOptions) -> usize {
        self.max_payload(options)
            .min(space.saturating_sub(self.overhead(options)))
    }

    /// Whether the current sealing keys have sealed enough records that a
    /// KeyUpdate should start now (RFC 9147 §4.5.3: "Implementations
    /// SHOULD initiate a key update before reaching this limit";
    /// [`RecordConfig::key_update_after_sealed`]).
    pub fn needs_key_update(&self) -> bool {
        self.write
            .last()
            .is_some_and(|w| w.next_seq >= self.limits.soft_sealed)
    }

    /// Whether enough records failed authentication with the read keys in
    /// use, or with the keys waiting to be used, that the peer should be
    /// asked to update its keys (RFC 9147 §4.5.3: "Implementations SHOULD
    /// initiate a key update with update_requested before reaching this
    /// limit"; [`RecordConfig::key_update_after_failed`]).
    pub fn should_request_key_update(&self) -> bool {
        self.read
            .iter()
            .filter(|r| self.in_use.is_none_or(|u| r.epoch >= u))
            .any(|r| r.failed >= self.limits.soft_failed)
    }

    /// The usage of the sealing keys of `epoch`.
    pub fn write_usage(&self, epoch: u64) -> Option<WriteUsage> {
        let sealed = if epoch == 0 {
            self.plain_next_seq
        } else {
            self.write.iter().find(|w| w.epoch == epoch)?.next_seq
        };
        Some(WriteUsage {
            epoch,
            sealed,
            max_sealed: if epoch == 0 {
                MAX_SEQ_48.saturating_add(1)
            } else {
                self.limits.max_sealed
            },
            key_update_after: self.limits.soft_sealed,
        })
    }

    /// The usage of the opening keys of `epoch`.
    #[cfg(feature = "unstable-internals")]
    pub fn read_usage(&self, epoch: u64) -> Option<ReadUsage> {
        self.read
            .iter()
            .find(|r| r.epoch == epoch)
            .map(|r| ReadUsage {
                epoch,
                failed: r.failed,
                max_failed: self.limits.max_failed,
                key_update_after: self.limits.soft_failed,
            })
    }

    /// The next sequence number `epoch` (0 for unprotected records) would
    /// seal with, or `None` for an epoch without write keys. A client that
    /// learns its cipher suite from the ServerHello makes a layer for it
    /// and carries its epoch-0 numbering over with
    /// [`advance_write_seq`](Self::advance_write_seq).
    pub fn next_write_seq(&self, epoch: u64) -> Option<u64> {
        if epoch == 0 {
            return Some(self.plain_next_seq);
        }
        self.write
            .iter()
            .find(|w| w.epoch == epoch)
            .map(|w| w.next_seq)
    }

    /// Moves the next sequence number of `epoch` (0 for unprotected
    /// records) forward to `next`. Sequence numbers never go back, so no
    /// nonce is reused. Skipped numbers count as sealed against the
    /// confidentiality limit (the count is the next sequence number).
    ///
    /// # Errors
    ///
    /// [`RecordError::UnknownWriteEpoch`]; [`Misuse::SequenceBackwards`]
    /// when `next` is lower than the next sequence number.
    pub fn advance_write_seq(&mut self, epoch: u64, next: u64) -> Result<(), RecordError> {
        self.check_alive()?;
        let slot = if epoch == 0 {
            &mut self.plain_next_seq
        } else {
            &mut self
                .write
                .iter_mut()
                .find(|w| w.epoch == epoch)
                .ok_or(RecordError::UnknownWriteEpoch { epoch })?
                .next_seq
        };
        if next < *slot {
            return Err(Misuse::SequenceBackwards.into());
        }
        *slot = next;
        Ok(())
    }

    // ---- sealing ----

    /// Seals one unprotected record (DTLSPlaintext, epoch 0) at the start
    /// of `out`: ClientHello, ServerHello, HelloRetryRequest, and alerts or
    /// ACKs before keys exist. Only alert, handshake and ack may be sent
    /// this way (RFC 9147 §4.1).
    ///
    /// # Errors
    ///
    /// [`RecordError::IllegalContentType`]; [`RecordError::PayloadTooLong`]
    /// past 2^14 bytes; [`RecordError::SequenceExhausted`] past `2^48 - 1`;
    /// [`RecordError::BufferTooSmall`]; the fatal error of a spent layer,
    /// unless this is an alert.
    pub fn seal_plaintext(
        &mut self,
        content_type: ContentType,
        payload: &[u8],
        out: &mut [u8],
    ) -> Result<Sealed, RecordError> {
        if content_type != ContentType::ALERT {
            self.check_alive()?;
        }
        if !matches!(
            content_type,
            ContentType::ALERT | ContentType::HANDSHAKE | ContentType::ACK
        ) {
            return Err(RecordError::IllegalContentType(content_type));
        }
        seal_plaintext_record(
            ProtocolVersion::DTLS1_2,
            content_type,
            0,
            &mut self.plain_next_seq,
            payload,
            out,
        )
    }

    /// Seals one protected record of `epoch` at the start of `out`
    /// (RFC 9147 §4): the DTLSInnerPlaintext `payload || content_type ||
    /// zeros(padding)`, the unified header with the low epoch bits and the
    /// low 8 or 16 bits of the sequence number, the AEAD with the header
    /// as additional data and the 64-bit sequence number as the nonce
    /// input, then the record number mask over the sequence number field
    /// (§4.2.3).
    ///
    /// `epoch` is the current write epoch for new data, or the previous one
    /// for a retransmission of a message first sent in it.
    ///
    /// # Errors
    ///
    /// [`RecordError::UnknownWriteEpoch`]; [`RecordError::KeyExhausted`]
    /// at the confidentiality limit (install the next epoch's keys after a
    /// KeyUpdate); [`RecordError::PayloadTooLong`] when content type,
    /// payload and padding pass the peer's record_size_limit;
    /// [`RecordError::IllegalContentType`] for 0;
    /// [`RecordError::BufferTooSmall`]. Nothing is consumed then. The
    /// fatal error of a spent layer, unless this is an alert.
    pub fn seal(
        &mut self,
        epoch: u64,
        content_type: ContentType,
        payload: &[u8],
        options: &SealOptions,
        out: &mut [u8],
    ) -> Result<Sealed, RecordError> {
        if content_type != ContentType::ALERT {
            self.check_alive()?;
        }
        let r = self.seal_inner(epoch, content_type, payload, options, out);
        r.map_err(|e| self.fail(e))
    }

    fn seal_inner(
        &mut self,
        epoch: u64,
        content_type: ContentType,
        payload: &[u8],
        options: &SealOptions,
        out: &mut [u8],
    ) -> Result<Sealed, RecordError> {
        if content_type.0 == 0 {
            return Err(RecordError::IllegalContentType(content_type));
        }
        let send_limit = self.send_limit;
        let max_sealed = self.limits.max_sealed;
        let w = self
            .write
            .iter_mut()
            .find(|w| w.epoch == epoch)
            .ok_or(RecordError::UnknownWriteEpoch { epoch })?;
        let seq = w.next_seq;
        if seq >= max_sealed {
            return Err(RecordError::KeyExhausted { epoch });
        }
        let too_long = RecordError::PayloadTooLong {
            len: usize::MAX,
            max: send_limit,
        };
        let mut inner_len = payload
            .len()
            .checked_add(1)
            .and_then(|n| n.checked_add(options.padding))
            .ok_or(too_long)?;
        if inner_len > send_limit {
            return Err(RecordError::PayloadTooLong {
                len: inner_len,
                max: send_limit,
            });
        }
        // RFC 9147 §4.2.3: "Senders MUST pad short plaintexts out ... in
        // order to make a suitable-length ciphertext". With 16-byte tags
        // the ciphertext is always long enough; this keeps the rule if the
        // tag ever is not.
        let padding = options
            .padding
            .saturating_add(SN_SAMPLE_LEN.saturating_sub(inner_len.saturating_add(TAG_LEN)));
        inner_len = inner_len.max(SN_SAMPLE_LEN.saturating_sub(TAG_LEN));
        let body_len = inner_len.checked_add(TAG_LEN).ok_or(too_long)?;
        let header_len = options.header_len();
        let total = header_len.checked_add(body_len).ok_or(too_long)?;
        if out.len() < total {
            return Err(RecordError::BufferTooSmall { needed: total });
        }
        let record = out
            .get_mut(..total)
            .ok_or(RecordError::BufferTooSmall { needed: total })?;
        let (head, body) = record.split_at_mut(header_len);
        let sixteen = options.seq_len == SeqLen::Sixteen;
        let header = UnifiedHeader {
            cid: None,
            sequence: if sixteen {
                (seq & 0xffff) as u16
            } else {
                (seq & 0xff) as u16
            },
            sequence_16bit: sixteen,
            length_present: options.length_present,
            epoch_low: (epoch & 3) as u8,
        };
        let mut w_head = Writer::new(head);
        header
            .encode(body_len, &mut w_head)
            .map_err(|_| RecordError::BufferTooSmall { needed: total })?;
        // the sequence number is used from here on, even if sealing fails:
        // the AEAD key has claimed it (SealCounter)
        w.next_seq = seq.saturating_add(1);
        let n = seal_inner(
            w.aead.as_ref(),
            seq,
            head,
            content_type,
            payload,
            padding,
            body,
        )?;
        if n != body_len {
            // a provider that does not append a 16-byte tag
            return Err(RecordError::Crypto(CryptoError::Unspecified));
        }
        mask_sequence(w.sn_mask.as_ref(), head, body, options.seq_len)?;
        Ok(Sealed {
            len: total,
            epoch,
            seq,
        })
    }

    // ---- opening ----

    /// Opens the next record of `datagram` at `cursor`, in place, and moves
    /// the cursor past it. `None` when the datagram is done.
    ///
    /// `Err` for a record that is not delivered: most are
    /// [`Disposition::Discard`](crate::record::Disposition::Discard) (drop it, go on
    /// with the next record); a framing error or a per-datagram cap also
    /// stops the datagram. A
    /// [`Disposition::Fatal`](crate::record::Disposition::Fatal) error ends the
    /// connection, and the layer returns it once per datagram from then on.
    pub fn open_next(
        &mut self,
        datagram: &mut [u8],
        cursor: &mut DatagramCursor,
    ) -> Option<Result<Opened, RecordError>> {
        if let Some(e) = self.fatal {
            if cursor.done {
                return None;
            }
            return Some(Err(cursor.stop(e)));
        }
        let (frame, range) = match next_frame(datagram, cursor, self.limits.max_records)? {
            Ok(f) => f,
            Err(e) => return Some(Err(e)),
        };
        let record = datagram.get_mut(range.clone())?;
        let r = match frame {
            Frame::Plaintext {
                content_type,
                epoch,
                seq,
                header_len,
                ..
            } => {
                if self.unprotected_ok {
                    open_plaintext13(content_type, epoch, seq, header_len, range)
                } else {
                    Err(Discard::Unprotected.into())
                }
            }
            Frame::Unified { header, header_len } => {
                self.open_protected(header, header_len, record, range, cursor)
            }
        };
        Some(r.map_err(|e| {
            let e = self.fail(e);
            if e.is_fatal() { cursor.stop(e) } else { e }
        }))
    }

    /// Opens every record of `datagram`: an iterator over
    /// [`RecordLayer13::open_next`]. To install keys between records, use
    /// `open_next` with a [`DatagramCursor`] instead.
    #[cfg(feature = "unstable-internals")]
    pub fn open_datagram<'a>(&'a mut self, datagram: &'a mut [u8]) -> OpenDatagram13<'a> {
        OpenDatagram13 {
            layer: self,
            datagram,
            cursor: DatagramCursor::new(),
        }
    }

    fn open_protected(
        &mut self,
        mut header: UnifiedHeader<'static>,
        header_len: usize,
        record: &mut [u8],
        range: Range<usize>,
        cursor: &mut DatagramCursor,
    ) -> Result<Opened, RecordError> {
        let held: [u64; MAX_READ_EPOCHS] = {
            let mut h = [u64::MAX; MAX_READ_EPOCHS];
            for (slot, r) in h.iter_mut().zip(&self.read) {
                *slot = r.epoch;
            }
            h
        };
        let held = held.get(..self.read.len()).unwrap_or(&[]);
        let reference = self
            .in_use
            .or_else(|| self.read.first().map(|r| r.epoch))
            .ok_or(Discard::UnknownEpoch)?;
        let epoch =
            reconstruct_epoch(held, reference, header.epoch_low).ok_or(Discard::UnknownEpoch)?;
        let (_, body) = record.split_at_mut(header_len);
        // RFC 9147 §4.2.3: at least 16 bytes of ciphertext for the mask
        let sample: &[u8; SN_SAMPLE_LEN] = body
            .get(..SN_SAMPLE_LEN)
            .and_then(|s| s.try_into().ok())
            .ok_or(Discard::TooShort)?;
        // RFC 8446 §5.2 and our record_size_limit (RFC 8449 §4), from the
        // length alone
        if body.len() > MAX_CIPHERTEXT_LEN_13
            || body.len().saturating_sub(TAG_LEN) > self.recv_limit
        {
            return Err(Discard::TooLong.into());
        }
        // the per-datagram cap on deprotection work
        if cursor.failures >= self.limits.max_failures {
            return Err(cursor.stop(Discard::DatagramLimit.into()));
        }
        let at = self
            .read
            .iter()
            .position(|r| r.epoch == epoch)
            .ok_or(Discard::UnknownEpoch)?;
        let re = self.read.get_mut(at).ok_or(Discard::UnknownEpoch)?;
        // a provider failure is handled as a record that fails deprotection
        // (not counted: no forgery attempt reached the AEAD)
        let mask = re.sn_mask.mask(sample).map_err(|_| Discard::AuthFailed)?;
        let len = SeqLen::from_s_bit(header.sequence_16bit);
        header.sequence = match len {
            SeqLen::Sixteen => header.sequence ^ u16::from_be_bytes(mask),
            SeqLen::Eight => (header.sequence ^ u16::from(mask[0])) & 0xff,
        };
        let seq = reconstruct_seq(re.window.next_expected(), header.sequence, len);
        let mut aad = [0u8; MAX_HEADER_LEN];
        let aad = header
            .aad(body.len(), &mut aad)
            .map_err(|_| Discard::UnexpectedFormat)?;
        let inner = match open_inner(&re.aead, seq, aad, body) {
            Ok(inner) => inner,
            Err(OpenFailure::Auth) => {
                cursor.failures = cursor.failures.saturating_add(1);
                re.failed = re.failed.saturating_add(1);
                if re.failed > self.limits.max_failed {
                    return Err(self.integrity_limit(epoch));
                }
                return Err(Discard::AuthFailed.into());
            }
        };
        // RFC 9147 §4.5.1: the replay check after deprotection
        if re.window.accept(seq) != ReplayCheck::New {
            return Err(Discard::Replay.into());
        }
        if self.in_use.is_none_or(|u| epoch > u) {
            self.in_use = Some(epoch);
            let keep_from = epoch.saturating_sub(1);
            self.read.retain(|r| r.epoch >= keep_from);
        }
        let content_type = inner
            .content_type
            .ok_or(RecordError::MissingContentType { epoch, seq })?;
        let start = range
            .start
            .checked_add(header_len)
            .ok_or(Discard::TooLong)?;
        let end = start
            .checked_add(inner.content_len)
            .ok_or(Discard::TooLong)?;
        Ok(Opened {
            epoch,
            seq,
            content_type,
            plaintext: start..end,
            padding: inner.padding,
            record: range,
        })
    }

    /// The integrity limit of `epoch` was passed (RFC 9147 §4.5.3: "If the
    /// number of packets that fail authentication exceeds a limit ... an
    /// implementation SHOULD immediately close the connection").
    ///
    /// §4.5.3 also says "Once a key update has been initiated, the previous
    /// keys can be dropped when the limit is reached rather than closing
    /// the connection". The layer does not know whether this endpoint has
    /// sent its update_requested, and dropping keys the peer may still need
    /// (a retransmitted KeyUpdate in the old epoch, when our ACK was lost)
    /// could stall the connection. So keys are dropped only when they are
    /// older than the epoch in use: the peer has already moved on, and the
    /// connection goes on. Keys in use, or waiting to be used, end the
    /// connection ([`RecordError::AuthFailureLimit`]).
    fn integrity_limit(&mut self, epoch: u64) -> RecordError {
        if self.in_use.is_some_and(|u| epoch < u) {
            self.read.retain(|r| r.epoch != epoch);
            Discard::AuthFailed.into()
        } else {
            RecordError::AuthFailureLimit { epoch }
        }
    }
}

/// The ordering rule for installing keys: epoch 1 never (0-RTT is not
/// supported), the first keys from epoch 2, then each epoch one more than
/// the last.
fn check_order(last: Option<u64>, epoch: u64) -> Result<(), RecordError> {
    if epoch == 1 {
        return Err(Misuse::EarlyDataEpoch.into());
    }
    let expected = match last {
        Some(l) => l.checked_add(1).ok_or(RecordError::EpochExhausted)?,
        None if epoch >= FIRST_EPOCH => return Ok(()),
        None => FIRST_EPOCH,
    };
    if epoch != expected {
        return Err(Misuse::EpochOutOfOrder {
            expected,
            got: epoch,
        }
        .into());
    }
    Ok(())
}

/// XORs the record number mask, from the first 16 bytes of the ciphertext,
/// into the sequence number field of `head` (RFC 9147 §4.2.3). No
/// connection ID, so the field starts at byte 1.
fn mask_sequence(
    sn_mask: &dyn SnMaskKey,
    head: &mut [u8],
    body: &[u8],
    len: SeqLen,
) -> Result<(), RecordError> {
    let sample: &[u8; SN_SAMPLE_LEN] = body
        .get(..SN_SAMPLE_LEN)
        .and_then(|s| s.try_into().ok())
        .ok_or(RecordError::BufferTooSmall {
            needed: SN_SAMPLE_LEN,
        })?;
    let mask = sn_mask.mask(sample).map_err(RecordError::Crypto)?;
    let field = head
        .get_mut(1..)
        .ok_or(RecordError::BufferTooSmall { needed: 2 })?;
    for (b, m) in field.iter_mut().zip(mask).take(len.bytes()) {
        *b ^= m;
    }
    Ok(())
}

/// Seals an unprotected DTLSPlaintext record (both versions).
pub(crate) fn seal_plaintext_record(
    version: ProtocolVersion,
    content_type: ContentType,
    epoch: u16,
    next_seq: &mut u64,
    payload: &[u8],
    out: &mut [u8],
) -> Result<Sealed, RecordError> {
    if payload.len() > MAX_PLAINTEXT_LEN {
        return Err(RecordError::PayloadTooLong {
            len: payload.len(),
            max: MAX_PLAINTEXT_LEN,
        });
    }
    let seq = *next_seq;
    if seq > MAX_SEQ_48 {
        return Err(RecordError::SequenceExhausted);
    }
    let total = payload.len().saturating_add(13);
    if out.len() < total {
        return Err(RecordError::BufferTooSmall { needed: total });
    }
    let mut w = Writer::new(out);
    PlaintextRecord {
        content_type,
        version,
        epoch,
        sequence_number: seq,
        fragment: payload,
    }
    .encode(&mut w)
    .map_err(|_| RecordError::BufferTooSmall { needed: total })?;
    *next_seq = seq.saturating_add(1);
    Ok(Sealed {
        len: w.written(),
        epoch: u64::from(epoch),
        seq,
    })
}

fn open_plaintext13(
    content_type: ContentType,
    epoch: u16,
    seq: u64,
    header_len: usize,
    range: Range<usize>,
) -> Result<Opened, RecordError> {
    // RFC 9147 §4.1: only alert, handshake and ack use DTLSPlaintext, and
    // only in epoch 0
    if epoch != 0
        || !matches!(
            content_type,
            ContentType::ALERT | ContentType::HANDSHAKE | ContentType::ACK
        )
    {
        return Err(Discard::UnexpectedFormat.into());
    }
    let start = range.start.saturating_add(header_len);
    if range.end.saturating_sub(start) > MAX_PLAINTEXT_LEN {
        return Err(Discard::TooLong.into());
    }
    Ok(Opened {
        epoch: 0,
        seq,
        content_type,
        plaintext: start..range.end,
        padding: 0,
        record: range,
    })
}

/// The records of one datagram, opened in order by a [`RecordLayer13`]
/// ([`RecordLayer13::open_datagram`]).
#[cfg(feature = "unstable-internals")]
pub struct OpenDatagram13<'a> {
    layer: &'a mut RecordLayer13,
    datagram: &'a mut [u8],
    cursor: DatagramCursor,
}

#[cfg(feature = "unstable-internals")]
impl OpenDatagram13<'_> {
    /// The datagram, with the records opened so far deprotected in place.
    #[cfg(feature = "unstable-internals")]
    pub fn datagram(&self) -> &[u8] {
        self.datagram
    }
}

#[cfg(feature = "unstable-internals")]
impl Iterator for OpenDatagram13<'_> {
    type Item = Result<Opened, RecordError>;

    fn next(&mut self) -> Option<Self::Item> {
        self.layer.open_next(self.datagram, &mut self.cursor)
    }
}

#[cfg(feature = "unstable-internals")]
impl fmt::Debug for OpenDatagram13<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OpenDatagram13")
            .field("cursor", &self.cursor)
            .finish_non_exhaustive()
    }
}

impl fmt::Debug for RecordLayer13 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RecordLayer13")
            .field("suite", &self.suite.suite())
            .field(
                "write_epochs",
                &DebugList(self.write.iter().map(|w| w.epoch)),
            )
            .field("read_epochs", &DebugList(self.read.iter().map(|r| r.epoch)))
            .field("read_epoch_in_use", &self.in_use)
            .field("fatal", &self.fatal)
            .finish_non_exhaustive()
    }
}

/// Prints epochs as a list without allocating.
pub(crate) struct DebugList<I>(pub(crate) I);

impl<I: Iterator<Item = u64> + Clone> fmt::Debug for DebugList<I> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_list().entries(self.0.clone()).finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `dtls13::keys` never gives keys for epochs 0 or 1, so the ordering
    /// rule is checked here directly.
    #[test]
    fn install_order() {
        let out_of_order = |expected, got| Err(Misuse::EpochOutOfOrder { expected, got }.into());
        assert_eq!(check_order(None, 0), out_of_order(2, 0));
        assert_eq!(check_order(None, 1), Err(Misuse::EarlyDataEpoch.into()));
        assert_eq!(check_order(None, 2), Ok(()));
        assert_eq!(check_order(None, 9), Ok(()));
        assert_eq!(check_order(Some(3), 4), Ok(()));
        assert_eq!(check_order(Some(3), 3), out_of_order(4, 3));
        assert_eq!(check_order(Some(3), 5), out_of_order(4, 5));
        assert_eq!(
            check_order(Some(u64::MAX), 0),
            Err(RecordError::EpochExhausted)
        );
    }
}
