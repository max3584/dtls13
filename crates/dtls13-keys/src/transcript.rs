//! The running handshake transcript hash: DTLS 1.3 (RFC 8446 §4.4.1, RFC
//! 9147 §5.2) and DTLS 1.2 (RFC 6347 §4.2.6).

use core::fmt;

use dtls13_codec::HandshakeType;
use dtls13_crypto::{Hash, HashAlgorithm, HashContext, HashOutput};

use crate::error::KeyError;

/// The largest handshake message body: its length is a `uint24`.
pub const MAX_MESSAGE_LEN: usize = 0xff_ffff;

fn u24(len: usize) -> Result<[u8; 3], KeyError> {
    if len > MAX_MESSAGE_LEN {
        return Err(KeyError::InvalidLength {
            what: "handshake message",
            len,
        });
    }
    let [_, a, b, c] = u32::try_from(len)
        .map_err(|_| KeyError::InvalidLength {
            what: "handshake message",
            len,
        })?
        .to_be_bytes();
    Ok([a, b, c])
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum State {
    /// Nothing added yet.
    Empty,
    /// Exactly one message, a ClientHello: the first ClientHello, which a
    /// HelloRetryRequest replaces with its hash.
    ClientHello1,
    /// Anything after the first message (or after `message_hash`).
    Running,
}

/// The DTLS 1.3 transcript hash (RFC 8446 §4.4.1).
///
/// RFC 9147 §5.2: "In DTLS 1.3, the message transcript is computed over the
/// original TLS 1.3-style Handshake messages without the message_seq,
/// fragment_offset, and fragment_length values." Each message enters as
/// `msg_type (1) || length (3) || body`, with the body as reassembled from
/// its fragments (§5.5: "The transcript consists of complete TLS Handshake
/// messages (reassembled as necessary)").
///
/// # HelloRetryRequest
///
/// RFC 8446 §4.4.1: after a HelloRetryRequest, ClientHello1 is replaced by
/// the synthetic message `message_hash (254) || 00 00 Hash.length ||
/// Hash(ClientHello1)`, followed by the HelloRetryRequest and the rest.
///
/// - A server that keeps state calls [`Transcript::replace_with_message_hash`]
///   after adding ClientHello1 and before adding the HelloRetryRequest.
/// - A stateless server (RFC 9147 §5.1) puts
///   [`Transcript::client_hello1_hash`] in the cookie. When ClientHello2
///   arrives with a valid cookie, it starts a new transcript from that hash
///   with [`Transcript::from_client_hello1_hash`], adds the
///   HelloRetryRequest it rebuilds from the cookie, then ClientHello2.
///
/// Both give the same hash (the tests check it). The transcript starts with
/// a ClientHello; `message_hash` can only be made by these two calls, never
/// added as a message.
pub struct Transcript {
    hash: &'static dyn Hash,
    ctx: Box<dyn HashContext>,
    state: State,
}

impl Transcript {
    /// An empty transcript with the cipher suite's hash.
    pub fn new(hash: &'static dyn Hash) -> Self {
        Self {
            hash,
            ctx: hash.start(),
            state: State::Empty,
        }
    }

    /// The transcript after a HelloRetryRequest, rebuilt from the hash of
    /// ClientHello1 alone (a stateless server reads it from the cookie,
    /// RFC 9147 §5.1): it holds the `message_hash` message. Add the
    /// HelloRetryRequest next, then ClientHello2.
    ///
    /// # Errors
    ///
    /// [`KeyError::InvalidLength`] when `client_hello1_hash` is not the
    /// length of `hash`'s output.
    pub fn from_client_hello1_hash(
        hash: &'static dyn Hash,
        client_hello1_hash: &[u8],
    ) -> Result<Self, KeyError> {
        let mut t = Self::new(hash);
        t.start_with_message_hash(client_hello1_hash)?;
        Ok(t)
    }

    /// The hash function.
    pub fn algorithm(&self) -> HashAlgorithm {
        self.hash.algorithm()
    }

    /// Adds a handshake message: `msg_type || uint24 length || body`, with
    /// `body` the complete, reassembled message body.
    ///
    /// # Errors
    ///
    /// [`KeyError::InvalidLength`] when `body` is longer than
    /// [`MAX_MESSAGE_LEN`]; [`KeyError::WrongState`] when the first message
    /// is not a ClientHello, or `msg_type` is `message_hash` (synthetic:
    /// see [`Transcript::replace_with_message_hash`]).
    pub fn add(&mut self, msg_type: HandshakeType, body: &[u8]) -> Result<(), KeyError> {
        let len = u24(body.len())?;
        if msg_type == HandshakeType::MESSAGE_HASH {
            return Err(KeyError::WrongState(
                "message_hash is added by replace_with_message_hash",
            ));
        }
        let next = match self.state {
            State::Empty if msg_type == HandshakeType::CLIENT_HELLO => State::ClientHello1,
            State::Empty => {
                return Err(KeyError::WrongState(
                    "the transcript starts with a ClientHello",
                ));
            }
            State::ClientHello1 | State::Running => State::Running,
        };
        self.ctx.update(&[msg_type.0]);
        self.ctx.update(&len);
        self.ctx.update(body);
        self.state = next;
        Ok(())
    }

    /// Adds a complete TLS-style handshake message: its 4-byte header
    /// (`msg_type`, `uint24 length`) and body, as RFC 8448 prints them.
    ///
    /// # Errors
    ///
    /// [`KeyError::InvalidLength`] when the header is missing or its length
    /// does not match the body; the errors of [`Transcript::add`].
    pub fn add_message(&mut self, message: &[u8]) -> Result<(), KeyError> {
        let bad = KeyError::InvalidLength {
            what: "handshake message",
            len: message.len(),
        };
        let (header, body) = message.split_first_chunk::<4>().ok_or(bad)?;
        let [t, a, b, c] = *header;
        if u32::from_be_bytes([0, a, b, c]) as usize != body.len() {
            return Err(bad);
        }
        self.add(HandshakeType(t), body)
    }

    /// `Hash(ClientHello1)`, for the cookie of a stateless
    /// HelloRetryRequest (RFC 9147 §5.1).
    ///
    /// # Errors
    ///
    /// [`KeyError::WrongState`] unless the transcript holds exactly one
    /// message, a ClientHello.
    pub fn client_hello1_hash(&self) -> Result<HashOutput, KeyError> {
        if self.state != State::ClientHello1 {
            return Err(KeyError::WrongState(
                "the transcript must hold ClientHello1 alone",
            ));
        }
        Ok(self.ctx.current())
    }

    /// Replaces ClientHello1 with the synthetic `message_hash` message
    /// (RFC 8446 §4.4.1), before the HelloRetryRequest is added:
    ///
    /// ```text
    /// message_hash (254) || 00 00 Hash.length || Hash(ClientHello1)
    /// ```
    ///
    /// # Errors
    ///
    /// [`KeyError::WrongState`] unless the transcript holds exactly one
    /// message, a ClientHello (so it can happen once, and only for
    /// ClientHello1).
    pub fn replace_with_message_hash(&mut self) -> Result<(), KeyError> {
        let ch1 = self.client_hello1_hash()?;
        self.ctx = self.hash.start();
        self.state = State::Empty;
        self.start_with_message_hash(ch1.as_bytes())
    }

    fn start_with_message_hash(&mut self, client_hello1_hash: &[u8]) -> Result<(), KeyError> {
        let len = self.hash.algorithm().output_len();
        if client_hello1_hash.len() != len {
            return Err(KeyError::InvalidLength {
                what: "ClientHello1 hash",
                len: client_hello1_hash.len(),
            });
        }
        debug_assert_eq!(self.state, State::Empty);
        self.ctx.update(&[HandshakeType::MESSAGE_HASH.0]);
        self.ctx.update(&u24(len)?);
        self.ctx.update(client_hello1_hash);
        self.state = State::Running;
        Ok(())
    }

    /// The transcript hash of everything added so far
    /// (`Transcript-Hash(M1, ..., Mn)`). The transcript continues.
    pub fn current(&self) -> HashOutput {
        self.ctx.current()
    }

    /// The final transcript hash. Consumes the transcript, so nothing can
    /// be added after it.
    pub fn finish(self) -> HashOutput {
        self.ctx.finish()
    }
}

impl fmt::Debug for Transcript {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Transcript")
            .field("hash", &self.hash.algorithm())
            .field("state", &self.state)
            .finish_non_exhaustive()
    }
}

/// The DTLS 1.2 handshake hash (`handshake_messages`, RFC 5246 §7.4.9),
/// for the Finished messages and the extended master secret's
/// `session_hash` (RFC 7627 §3).
///
/// RFC 6347 §4.2.6: "Hash calculations include entire handshake messages,
/// including DTLS-specific fields: message_seq, fragment_offset, and
/// fragment_length. However, in order to remove sensitivity to handshake
/// message fragmentation, the Finished MAC MUST be computed as if each
/// handshake message had been sent as a single fragment." So each message
/// enters as its 12-byte DTLS header with `fragment_offset = 0` and
/// `fragment_length = length`, then the body, whatever the actual
/// fragmentation.
///
/// "In cases where the cookie exchange is used, the initial ClientHello and
/// HelloVerifyRequest MUST NOT be included": start the transcript at
/// ClientHello2. A HelloVerifyRequest (and a HelloRequest, RFC 5246
/// §7.4.1.1) is refused.
pub struct Transcript12 {
    hash: &'static dyn Hash,
    ctx: Box<dyn HashContext>,
}

impl Transcript12 {
    /// An empty transcript with the PRF hash of the cipher suite.
    pub fn new(hash: &'static dyn Hash) -> Self {
        Self {
            hash,
            ctx: hash.start(),
        }
    }

    /// The hash function.
    pub fn algorithm(&self) -> HashAlgorithm {
        self.hash.algorithm()
    }

    /// Adds a handshake message with its `message_seq`, as if sent in one
    /// fragment.
    ///
    /// # Errors
    ///
    /// [`KeyError::InvalidLength`] when `body` is longer than
    /// [`MAX_MESSAGE_LEN`]; [`KeyError::WrongState`] for a
    /// HelloVerifyRequest or HelloRequest, which are not part of the
    /// transcript, or `message_hash` (DTLS 1.3 only).
    pub fn add(
        &mut self,
        msg_type: HandshakeType,
        message_seq: u16,
        body: &[u8],
    ) -> Result<(), KeyError> {
        let len = u24(body.len())?;
        if matches!(
            msg_type,
            HandshakeType::HELLO_VERIFY_REQUEST
                | HandshakeType::HELLO_REQUEST
                | HandshakeType::MESSAGE_HASH
        ) {
            return Err(KeyError::WrongState(
                "HelloVerifyRequest, HelloRequest and message_hash are not in the DTLS 1.2 transcript",
            ));
        }
        self.ctx.update(&[msg_type.0]);
        self.ctx.update(&len);
        self.ctx.update(&message_seq.to_be_bytes());
        // fragment_offset = 0, fragment_length = length
        self.ctx.update(&[0, 0, 0]);
        self.ctx.update(&len);
        self.ctx.update(body);
        Ok(())
    }

    /// The hash of everything added so far. After the ClientKeyExchange it
    /// is the `session_hash` of the extended master secret (RFC 7627 §3).
    pub fn current(&self) -> HashOutput {
        self.ctx.current()
    }

    /// The final hash. Consumes the transcript.
    pub fn finish(self) -> HashOutput {
        self.ctx.finish()
    }
}

impl fmt::Debug for Transcript12 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Transcript12")
            .field("hash", &self.hash.algorithm())
            .finish_non_exhaustive()
    }
}
