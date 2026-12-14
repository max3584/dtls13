//! The DTLS 1.2 record layer with AEAD cipher suites (RFC 6347 §4.1, RFC
//! 5246 §6.2.3.3, RFC 5288 §3, RFC 7905 §2).

use core::fmt;
use core::ops::Range;

use crate::codec::{ContentType, ProtocolVersion, Writer};
use crate::crypto::{AeadKey, TAG_LEN, Tls12Suite};
use crate::keys::{OpenKey, Tls12Keys};

#[cfg(feature = "unstable-internals")]
use crate::record::config::ReadUsage;
use crate::record::config::{
    KeyLimits, MAX_CIPHERTEXT_LEN_12, MAX_PLAINTEXT_LEN, MAX_SEQ_48, MIN_RECORD_SIZE_LIMIT,
    RecordConfig, Sealed, WriteUsage,
};
use crate::record::dtls13::seal_plaintext_record;
use crate::record::error::{Discard, Misuse, RecordError};
use crate::record::open::{DatagramCursor, Frame, Opened, next_frame};
use crate::record::window::{ReplayCheck, ReplayWindow};

/// The DTLS 1.2 record header: type, version, epoch, 48-bit sequence
/// number, length (RFC 6347 §4.1).
const HEADER_LEN: usize = 13;

/// The protected epoch of a DTLS 1.2 connection: the first ChangeCipherSpec
/// moves from 0 to 1, and there is no renegotiation (docs/DESIGN.md §2).
const EPOCH: u16 = 1;

struct Protected {
    write: Box<dyn AeadKey>,
    read: OpenKey,
    write_next_seq: u64,
    window: ReplayWindow,
    failed: u64,
}

/// The DTLS 1.2 record layer of one connection, for the AEAD cipher suites
/// (AES-GCM, RFC 5288; ChaCha20-Poly1305, RFC 7905).
///
/// Epoch 0 is unprotected; [`RecordLayer12::install_keys`] adds epoch 1,
/// the only protected epoch (no renegotiation). For a protected record:
///
/// - the additional data is `seq_num || type || version || length` with
///   `seq_num` the 64-bit `epoch || sequence_number` (RFC 5246 §6.2.3.3,
///   RFC 6347 §4.1.2.1) and `length` the plaintext length;
/// - AES-GCM records carry an 8-byte explicit nonce, which this layer sets
///   to `epoch || sequence_number` when sealing ("MAY be the 64-bit
///   sequence number", RFC 5288 §3) and reads from the record when opening;
///   ChaCha20-Poly1305 has none and uses `epoch || sequence_number` (RFC
///   7905 §2).
///
/// The replay window is checked before deprotection, to reject duplicates
/// early (RFC 6347 §4.1.2.6: "This SHOULD be the first check"), and updated
/// only after it ("The receive window is updated only if the MAC
/// verification succeeds"). Invalid records are discarded silently
/// (§4.1.2.7). DTLS 1.2 has no key update, so when the sealing key reaches
/// its confidentiality limit or the 48-bit sequence space ends, sealing
/// fails with [`RecordError::KeyExhausted`] and the connection must close
/// (docs/DESIGN.md §5.8).
///
/// **Epoch-0 records are not authenticated**: they are passed through until
/// [`RecordLayer12::refuse_unprotected`]. After a fatal error the layer is
/// spent and returns that error from every call (an alert can still be
/// sealed), as [`RecordLayer13`](crate::record::RecordLayer13) does.
pub struct RecordLayer12 {
    suite: &'static Tls12Suite,
    limits: KeyLimits,
    window_size: usize,
    send_limit: usize,
    recv_limit: usize,
    plain_next_seq: u64,
    keys: Option<Protected>,
    unprotected_ok: bool,
    fatal: Option<RecordError>,
}

impl RecordLayer12 {
    /// A layer for `suite`, with no keys yet.
    ///
    /// # Errors
    ///
    /// [`Misuse::InvalidSuite`] when the suite's parts do not match its
    /// code point; [`Misuse::ReplayWindowSize`] for a bad window size.
    pub fn new(suite: &'static Tls12Suite, config: RecordConfig) -> Result<Self, RecordError> {
        suite.validate().map_err(|_| Misuse::InvalidSuite)?;
        config.check()?;
        Ok(Self {
            suite,
            // 48-bit sequence numbers: 2^48 records per epoch
            limits: KeyLimits::new(suite.aead().id().limits(), &config, MAX_SEQ_48 + 1),
            window_size: config.replay_window,
            send_limit: MAX_PLAINTEXT_LEN,
            recv_limit: MAX_PLAINTEXT_LEN,
            plain_next_seq: 0,
            keys: None,
            unprotected_ok: true,
            fatal: None,
        })
    }

    /// The cipher suite.
    #[cfg(feature = "unstable-internals")]
    pub fn suite(&self) -> &'static Tls12Suite {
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

    fn fail(&mut self, e: RecordError) -> RecordError {
        if e.is_fatal() && self.fatal.is_none() {
            self.fatal = Some(e);
        }
        e
    }

    /// Stops passing unprotected (epoch 0) records through: from now on
    /// they are discarded ([`Discard::Unprotected`]). It cannot be undone.
    ///
    /// When to call it (RFC 6347 §4.2.4): "for at least twice the default
    /// MSL ..., when in the FINISHED state, the node that transmits the
    /// last flight (the server in an ordinary handshake ...) MUST respond
    /// to a retransmit of the peer's last flight with a retransmit of the
    /// last flight". The client's last flight is ClientKeyExchange and
    /// ChangeCipherSpec in epoch 0 and Finished in epoch 1, so a server
    /// calls this when that period ends; a client, which receives the
    /// server's last flight (ChangeCipherSpec in epoch 0), calls it once
    /// the server's Finished has verified and its own last flight needs no
    /// answer any more, that is after the same period.
    pub fn refuse_unprotected(&mut self) {
        self.unprotected_ok = false;
    }

    /// Whether unprotected records are still passed through.
    #[cfg(feature = "unstable-internals")]
    pub fn accepts_unprotected(&self) -> bool {
        self.unprotected_ok
    }

    /// Takes the session's keys from the key block (RFC 5246 §6.3), given
    /// out once: epoch 1 for both directions.
    ///
    /// # Errors
    ///
    /// [`Misuse::KeysAlreadyInstalled`] the second time.
    pub fn install_keys(&mut self, keys: Tls12Keys) -> Result<(), RecordError> {
        self.check_alive()?;
        if self.keys.is_some() {
            return Err(Misuse::KeysAlreadyInstalled.into());
        }
        let Tls12Keys { write, read, .. } = keys;
        self.keys = Some(Protected {
            write,
            read,
            write_next_seq: 0,
            window: ReplayWindow::new(self.window_size)?,
            failed: 0,
        });
        Ok(())
    }

    /// Whether the keys are installed.
    pub fn has_keys(&self) -> bool {
        self.keys.is_some()
    }

    /// Sets the peer's record_size_limit (RFC 8449 §4): the longest
    /// plaintext this layer seals in a protected record ("In TLS 1.2 and
    /// earlier, the limit covers all input to compression and
    /// encryption"). Values above 2^14 are lowered to it.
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
        self.send_limit = usize::from(limit).min(MAX_PLAINTEXT_LEN);
        Ok(())
    }

    /// Sets the record_size_limit this endpoint advertised: protected
    /// records with a longer plaintext are discarded (RFC 8449 §4).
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
        self.recv_limit = usize::from(limit).min(MAX_PLAINTEXT_LEN);
        Ok(())
    }

    /// The longest payload one protected record carries.
    pub fn max_payload(&self) -> usize {
        self.send_limit
    }

    /// The bytes a protected record adds to its payload: header, explicit
    /// nonce and tag.
    pub fn overhead(&self) -> usize {
        HEADER_LEN
            .saturating_add(self.suite.explicit_nonce_len())
            .saturating_add(TAG_LEN)
    }

    /// The longest payload of a protected record that fits in `space`
    /// bytes.
    #[cfg(feature = "unstable-internals")]
    pub fn max_payload_within(&self, space: usize) -> usize {
        self.max_payload()
            .min(space.saturating_sub(self.overhead()))
    }

    /// How much the sealing key of epoch 1 has been used.
    pub fn write_usage(&self) -> Option<WriteUsage> {
        self.keys.as_ref().map(|k| WriteUsage {
            epoch: u64::from(EPOCH),
            sealed: k.write_next_seq,
            max_sealed: self.limits.max_sealed,
            key_update_after: self.limits.soft_sealed,
        })
    }

    /// How much the opening key of epoch 1 has been used.
    #[cfg(feature = "unstable-internals")]
    pub fn read_usage(&self) -> Option<ReadUsage> {
        self.keys.as_ref().map(|k| ReadUsage {
            epoch: u64::from(EPOCH),
            failed: k.failed,
            max_failed: self.limits.max_failed,
            key_update_after: self.limits.soft_failed,
        })
    }

    /// Whether the sealing key is close to its limit
    /// ([`RecordConfig::key_update_after_sealed`]). DTLS 1.2 has no key
    /// update: the connection should be closed and a new one made.
    #[cfg(feature = "unstable-internals")]
    pub fn nearing_key_limit(&self) -> bool {
        self.keys
            .as_ref()
            .is_some_and(|k| k.write_next_seq >= self.limits.soft_sealed)
    }

    /// The next sequence number to seal in `epoch` (0, or 1 once its keys
    /// are installed).
    pub fn next_write_seq(&self, epoch: u64) -> Option<u64> {
        match (epoch, self.keys.as_ref()) {
            (0, _) => Some(self.plain_next_seq),
            (1, Some(k)) => Some(k.write_next_seq),
            _ => None,
        }
    }

    /// Moves the next sequence number of `epoch` (0 or 1) forward to
    /// `next` (for example the ServerHello after a HelloVerifyRequest, RFC
    /// 6347 §4.2.1).
    ///
    /// # Errors
    ///
    /// [`RecordError::UnknownWriteEpoch`]; [`Misuse::SequenceBackwards`].
    pub fn advance_write_seq(&mut self, epoch: u64, next: u64) -> Result<(), RecordError> {
        self.check_alive()?;
        let slot = match (epoch, self.keys.as_mut()) {
            (0, _) => &mut self.plain_next_seq,
            (1, Some(k)) => &mut k.write_next_seq,
            _ => return Err(RecordError::UnknownWriteEpoch { epoch }),
        };
        if next < *slot {
            return Err(Misuse::SequenceBackwards.into());
        }
        *slot = next;
        Ok(())
    }

    /// Seals one unprotected record (epoch 0): change_cipher_spec, alert or
    /// handshake.
    ///
    /// # Errors
    ///
    /// [`RecordError::IllegalContentType`]; [`RecordError::PayloadTooLong`]
    /// past 2^14 bytes; [`RecordError::SequenceExhausted`];
    /// [`RecordError::BufferTooSmall`].
    pub fn seal_plaintext(
        &mut self,
        content_type: ContentType,
        payload: &[u8],
        out: &mut [u8],
    ) -> Result<Sealed, RecordError> {
        if content_type != ContentType::ALERT {
            self.check_alive()?;
        }
        if !is_plaintext_type(content_type) {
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

    /// Seals one protected record of epoch 1 at the start of `out`.
    ///
    /// # Errors
    ///
    /// [`RecordError::UnknownWriteEpoch`] before the keys are installed;
    /// [`RecordError::KeyExhausted`] at the confidentiality limit or the
    /// end of the 48-bit sequence space (close the connection);
    /// [`RecordError::PayloadTooLong`] past the peer's record_size_limit;
    /// [`RecordError::IllegalContentType`] for 0;
    /// [`RecordError::BufferTooSmall`].
    pub fn seal(
        &mut self,
        content_type: ContentType,
        payload: &[u8],
        out: &mut [u8],
    ) -> Result<Sealed, RecordError> {
        if content_type != ContentType::ALERT {
            self.check_alive()?;
        }
        let r = self.seal_record(content_type, payload, out);
        r.map_err(|e| self.fail(e))
    }

    fn seal_record(
        &mut self,
        content_type: ContentType,
        payload: &[u8],
        out: &mut [u8],
    ) -> Result<Sealed, RecordError> {
        if content_type.0 == 0 {
            return Err(RecordError::IllegalContentType(content_type));
        }
        let explicit_len = self.suite.explicit_nonce_len();
        let k = self.keys.as_mut().ok_or(RecordError::UnknownWriteEpoch {
            epoch: u64::from(EPOCH),
        })?;
        let seq = k.write_next_seq;
        if seq >= self.limits.max_sealed || seq > MAX_SEQ_48 {
            return Err(RecordError::KeyExhausted {
                epoch: u64::from(EPOCH),
            });
        }
        if payload.len() > self.send_limit {
            return Err(RecordError::PayloadTooLong {
                len: payload.len(),
                max: self.send_limit,
            });
        }
        let body_len = explicit_len
            .saturating_add(payload.len())
            .saturating_add(TAG_LEN);
        let total = HEADER_LEN.saturating_add(body_len);
        if out.len() < total {
            return Err(RecordError::BufferTooSmall { needed: total });
        }
        let record = out
            .get_mut(..total)
            .ok_or(RecordError::BufferTooSmall { needed: total })?;
        let (head, body) = record.split_at_mut(HEADER_LEN);
        let small = |_| RecordError::BufferTooSmall { needed: total };
        let mut w = Writer::new(head);
        w.u8(content_type.0).map_err(small)?;
        w.u16(ProtocolVersion::DTLS1_2.0).map_err(small)?;
        w.u16(EPOCH).map_err(small)?;
        w.u48(seq).map_err(small)?;
        let length = u16::try_from(body_len).map_err(|_| RecordError::PayloadTooLong {
            len: payload.len(),
            max: self.send_limit,
        })?;
        w.u16(length).map_err(small)?;
        let nonce_seq = epoch_seq(EPOCH, seq);
        let aad = additional_data(
            EPOCH,
            seq,
            content_type,
            ProtocolVersion::DTLS1_2,
            payload.len(),
        )?;
        let (explicit, sealed) = body.split_at_mut(explicit_len);
        // RFC 5288 §3: the explicit nonce; this layer uses epoch || seq
        for (b, x) in explicit.iter_mut().zip(nonce_seq.to_be_bytes()) {
            *b = x;
        }
        let pt = sealed
            .get_mut(..payload.len())
            .ok_or(RecordError::BufferTooSmall { needed: total })?;
        pt.copy_from_slice(payload);
        // the sequence number is used from here on (the key claimed it)
        k.write_next_seq = seq.saturating_add(1);
        k.write
            .seal_in_place(nonce_seq, &aad, sealed, payload.len())
            .map_err(RecordError::Crypto)?;
        Ok(Sealed {
            len: total,
            epoch: u64::from(EPOCH),
            seq,
        })
    }

    /// Opens the next record of `datagram` at `cursor`, in place, and moves
    /// the cursor past it; see
    /// [`RecordLayer13::open_next`](crate::record::RecordLayer13::open_next).
    ///
    /// Epoch 0 records (change_cipher_spec, alert and handshake only) are
    /// passed through unprotected; epoch 1 records are deprotected once the
    /// keys are installed; anything else is discarded.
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
        let Frame::Plaintext {
            content_type,
            version,
            epoch,
            seq,
            header_len,
        } = frame
        else {
            // a DTLS 1.3 unified header has no place here
            return Some(Err(Discard::UnexpectedFormat.into()));
        };
        let start = range.start.saturating_add(header_len);
        let r = match epoch {
            0 if !self.unprotected_ok => Err(Discard::Unprotected.into()),
            0 => {
                if !is_plaintext_type(content_type) {
                    Err(Discard::UnexpectedFormat.into())
                } else if range.end.saturating_sub(start) > MAX_PLAINTEXT_LEN {
                    Err(Discard::TooLong.into())
                } else {
                    Ok(Opened {
                        epoch: 0,
                        seq,
                        content_type,
                        plaintext: start..range.end,
                        padding: 0,
                        record: range,
                    })
                }
            }
            EPOCH => {
                let head = Head {
                    content_type,
                    version,
                    seq,
                    header_len,
                };
                self.open_protected(head, record, range, cursor)
            }
            _ => Err(Discard::UnknownEpoch.into()),
        };
        Some(r.map_err(|e| {
            let e = self.fail(e);
            if e.is_fatal() { cursor.stop(e) } else { e }
        }))
    }

    /// Opens every record of `datagram`; see [`RecordLayer12::open_next`].
    #[cfg(feature = "unstable-internals")]
    pub fn open_datagram<'a>(&'a mut self, datagram: &'a mut [u8]) -> OpenDatagram12<'a> {
        OpenDatagram12 {
            layer: self,
            datagram,
            cursor: DatagramCursor::new(),
        }
    }

    fn open_protected(
        &mut self,
        head: Head,
        record: &mut [u8],
        range: Range<usize>,
        cursor: &mut DatagramCursor,
    ) -> Result<Opened, RecordError> {
        let Head {
            content_type,
            version,
            seq,
            header_len,
        } = head;
        let explicit_len = self.suite.explicit_nonce_len();
        let k = self.keys.as_mut().ok_or(Discard::UnknownEpoch)?;
        let (_, body) = record.split_at_mut(header_len);
        let min = explicit_len.saturating_add(TAG_LEN);
        if body.len() < min {
            return Err(Discard::TooShort.into());
        }
        let plaintext_len = body.len().saturating_sub(min);
        if body.len() > MAX_CIPHERTEXT_LEN_12 || plaintext_len > self.recv_limit {
            return Err(Discard::TooLong.into());
        }
        // RFC 6347 §4.1.2.6: duplicates first; the window moves only after
        // the record is authentic
        if k.window.check(seq) != ReplayCheck::New {
            return Err(Discard::Replay.into());
        }
        // the per-datagram cap on deprotection work
        if cursor.failures >= self.limits.max_failures {
            return Err(cursor.stop(Discard::DatagramLimit.into()));
        }
        let (explicit, sealed) = body.split_at_mut(explicit_len);
        let nonce_seq = match <[u8; 8]>::try_from(&*explicit) {
            // AES-GCM: the explicit nonce as received (RFC 5288 §3)
            Ok(n) => u64::from_be_bytes(n),
            // ChaCha20-Poly1305: epoch || seq (RFC 7905 §2)
            Err(_) => epoch_seq(EPOCH, seq),
        };
        // the version is the one on the wire (RFC 6347 §4.1.2.1)
        let aad = additional_data(EPOCH, seq, content_type, version, plaintext_len)?;
        if k.read.open_in_place(nonce_seq, &aad, sealed).is_err() {
            sealed.fill(0);
            cursor.failures = cursor.failures.saturating_add(1);
            k.failed = k.failed.saturating_add(1);
            if k.failed > self.limits.max_failed {
                // no newer keys to fall back to in DTLS 1.2: fatal, and
                // the layer is spent
                return Err(RecordError::AuthFailureLimit {
                    epoch: u64::from(EPOCH),
                });
            }
            return Err(Discard::AuthFailed.into());
        }
        if k.window.accept(seq) != ReplayCheck::New {
            return Err(Discard::Replay.into());
        }
        let start = range
            .start
            .saturating_add(header_len)
            .saturating_add(explicit_len);
        Ok(Opened {
            epoch: u64::from(EPOCH),
            seq,
            content_type,
            plaintext: start..start.saturating_add(plaintext_len),
            padding: 0,
            record: range,
        })
    }
}

/// The header fields of a protected DTLS 1.2 record.
struct Head {
    content_type: ContentType,
    version: ProtocolVersion,
    seq: u64,
    header_len: usize,
}

fn is_plaintext_type(t: ContentType) -> bool {
    matches!(
        t,
        ContentType::CHANGE_CIPHER_SPEC | ContentType::ALERT | ContentType::HANDSHAKE
    )
}

/// `epoch || sequence_number` as one 64-bit value (RFC 6347 §4.1.2.1).
fn epoch_seq(epoch: u16, seq: u64) -> u64 {
    (u64::from(epoch) << 48) | (seq & MAX_SEQ_48)
}

/// `seq_num || type || version || length` (RFC 5246 §6.2.3.3), with the
/// DTLS `seq_num` = `epoch || sequence_number` and the record's version.
fn additional_data(
    epoch: u16,
    seq: u64,
    content_type: ContentType,
    version: ProtocolVersion,
    plaintext_len: usize,
) -> Result<[u8; 13], RecordError> {
    let len = u16::try_from(plaintext_len).map_err(|_| Discard::TooLong)?;
    let mut aad = [0u8; 13];
    let mut w = Writer::new(&mut aad);
    let fail = |_| RecordError::BufferTooSmall { needed: 13 };
    w.u64(epoch_seq(epoch, seq)).map_err(fail)?;
    w.u8(content_type.0).map_err(fail)?;
    w.u16(version.0).map_err(fail)?;
    w.u16(len).map_err(fail)?;
    Ok(aad)
}

/// The records of one datagram, opened in order by a [`RecordLayer12`]
/// ([`RecordLayer12::open_datagram`]).
#[cfg(feature = "unstable-internals")]
pub struct OpenDatagram12<'a> {
    layer: &'a mut RecordLayer12,
    datagram: &'a mut [u8],
    cursor: DatagramCursor,
}

#[cfg(feature = "unstable-internals")]
impl OpenDatagram12<'_> {
    /// The datagram, with the records opened so far deprotected in place.
    #[cfg(feature = "unstable-internals")]
    pub fn datagram(&self) -> &[u8] {
        self.datagram
    }
}

#[cfg(feature = "unstable-internals")]
impl Iterator for OpenDatagram12<'_> {
    type Item = Result<Opened, RecordError>;

    fn next(&mut self) -> Option<Self::Item> {
        self.layer.open_next(self.datagram, &mut self.cursor)
    }
}

#[cfg(feature = "unstable-internals")]
impl fmt::Debug for OpenDatagram12<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OpenDatagram12")
            .field("cursor", &self.cursor)
            .finish_non_exhaustive()
    }
}

impl fmt::Debug for RecordLayer12 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RecordLayer12")
            .field("suite", &self.suite.suite())
            .field("has_keys", &self.keys.is_some())
            .field("fatal", &self.fatal)
            .finish_non_exhaustive()
    }
}
