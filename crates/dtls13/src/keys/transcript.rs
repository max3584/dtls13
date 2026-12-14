//! The running handshake transcript hash: DTLS 1.3 (RFC 8446 §4.4.1, RFC
//! 9147 §5.2) and DTLS 1.2 (RFC 6347 §4.2.6).

use core::fmt;

use crate::codec::{CipherSuite, HELLO_RETRY_REQUEST_RANDOM, HandshakeType};
use crate::crypto::{HashContext, HashOutput, Tls12Suite, Tls13Suite};

use crate::keys::error::{Input, KeyError, Misuse};
use crate::keys::schedule::Side;

/// The largest handshake message body: its length is a `uint24`.
pub const MAX_MESSAGE_LEN: usize = 0xff_ffff;

fn u24(len: usize) -> Result<[u8; 3], KeyError> {
    let bad = KeyError::length(Input::HandshakeMessage, len);
    if len > MAX_MESSAGE_LEN {
        return Err(bad);
    }
    let [_, a, b, c] = u32::try_from(len).map_err(|_| bad)?.to_be_bytes();
    Ok([a, b, c])
}

/// Whether a ServerHello body carries the HelloRetryRequest random (RFC
/// 8446 §4.1.3): `legacy_version (2) || random (32) || ...`. `None` when the
/// body is too short to hold a random.
fn is_hello_retry_request(server_hello: &[u8]) -> Option<bool> {
    server_hello
        .get(2..34)
        .map(|random| random == HELLO_RETRY_REQUEST_RANDOM)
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

/// `Hash(ClientHello1)`, tied to the cipher suite whose hash made it: what
/// a stateless server keeps in its cookie (RFC 9147 §5.1).
///
/// # What the cookie MUST bind
///
/// When a server sends a HelloRetryRequest and keeps no state, everything
/// it needs to continue comes back in the client's cookie, so the cookie
/// (the `dtls13::cookie`, docs/DESIGN.md §3.9) MUST:
///
/// - be authenticated with a keyed MAC under a server secret, so that a
///   client cannot choose any of the values below;
/// - carry this hash ([`ClientHello1Hash::as_bytes`]);
/// - carry the cipher suite chosen for the HelloRetryRequest
///   ([`ClientHello1Hash::suite`]): the hash is only meaningful for that
///   suite's hash function, and the server must continue with that suite;
/// - carry everything needed to rebuild the HelloRetryRequest byte for byte
///   (RFC 9147 §5.1: "the complete HelloRetryRequest contents are needed"):
///   the `selected_group` of its `key_share` (if any), the cookie itself,
///   and any other field the server put in it; the HelloRetryRequest must
///   be a deterministic function of the cookie content;
/// - be bound to the client's IP address and port (docs/DESIGN.md §11,
///   Q10), so that it cannot be replayed from another address;
/// - expire (a timestamp checked against a lifetime), so that it cannot be
///   replayed later.
///
/// Rebuild the transcript from it with [`Transcript::after_hello_retry`].
#[derive(Clone, PartialEq, Eq)]
pub struct ClientHello1Hash {
    suite: CipherSuite,
    hash: HashOutput,
}

impl ClientHello1Hash {
    /// The hash read back from a verified cookie, for `suite`.
    ///
    /// # Errors
    ///
    /// [`KeyError::InvalidSuite`] for a suite whose parts do not match;
    /// [`KeyError::InvalidLength`] when `hash` is not the suite's hash
    /// length.
    pub fn new(suite: &'static Tls13Suite, hash: &[u8]) -> Result<Self, KeyError> {
        suite.validate().map_err(|_| KeyError::InvalidSuite)?;
        if hash.len() != suite.hash().algorithm().output_len() {
            return Err(KeyError::length(Input::ClientHello1Hash, hash.len()));
        }
        Ok(Self {
            suite: suite.suite(),
            hash: HashOutput::new(hash)?,
        })
    }

    /// The cipher suite whose hash function made it.
    #[cfg(feature = "unstable-internals")]
    pub fn suite(&self) -> CipherSuite {
        self.suite
    }

    /// The hash bytes, for the cookie.
    pub fn as_bytes(&self) -> &[u8] {
        self.hash.as_bytes()
    }
}

impl fmt::Debug for ClientHello1Hash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClientHello1Hash")
            .field("suite", &self.suite)
            .field("hash", &self.hash)
            .finish()
    }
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
/// Each path is one call, and the only one that accepts a
/// HelloRetryRequest:
///
/// - A server that keeps state adds ClientHello1, then calls
///   [`Transcript::add_hello_retry_request`], which does the replacement
///   and adds the HelloRetryRequest.
/// - A stateless server (RFC 9147 §5.1) puts
///   [`Transcript::client_hello1_hash`] in its cookie (see
///   [`ClientHello1Hash`] for what the cookie must bind). When ClientHello2
///   arrives with a valid cookie, [`Transcript::after_hello_retry`] starts
///   the transcript from that hash and the HelloRetryRequest it rebuilt
///   from the cookie; ClientHello2 comes next.
///
/// Both give the same hash (the tests check it). [`Transcript::add`]
/// refuses a ServerHello that carries the HelloRetryRequest random, a first
/// message that is not a ClientHello, and `message_hash`.
pub struct Transcript {
    suite: &'static Tls13Suite,
    ctx: Box<dyn HashContext>,
    state: State,
}

impl Transcript {
    /// An empty transcript with the cipher suite's hash.
    pub fn new(suite: &'static Tls13Suite) -> Self {
        Self {
            suite,
            ctx: suite.hash().start(),
            state: State::Empty,
        }
    }

    /// The transcript of a stateless server after a HelloRetryRequest: the
    /// `message_hash` of ClientHello1 (from the cookie) followed by the
    /// HelloRetryRequest (`hello_retry_request` is its body, rebuilt from
    /// the cookie). Add ClientHello2 next.
    ///
    /// # Errors
    ///
    /// [`Misuse::SuiteMismatch`] when `client_hello1_hash` was made for
    /// another suite; [`Misuse::NotHelloRetryRequest`] when
    /// `hello_retry_request` does not carry the HelloRetryRequest random.
    pub fn after_hello_retry(
        suite: &'static Tls13Suite,
        client_hello1_hash: &ClientHello1Hash,
        hello_retry_request: &[u8],
    ) -> Result<Self, KeyError> {
        if client_hello1_hash.suite != suite.suite() {
            return Err(Misuse::SuiteMismatch.into());
        }
        let len = u24(hello_retry_request.len())?;
        check_hello_retry_request(hello_retry_request)?;
        let mut t = Self::new(suite);
        t.start_with_message_hash(client_hello1_hash.as_bytes())?;
        t.append(HandshakeType::SERVER_HELLO, len, hello_retry_request);
        Ok(t)
    }

    /// The cipher suite.
    #[cfg(feature = "unstable-internals")]
    pub fn suite(&self) -> &'static Tls13Suite {
        self.suite
    }

    /// Adds a handshake message: `msg_type || uint24 length || body`, with
    /// `body` the complete, reassembled message body.
    ///
    /// # Errors
    ///
    /// [`KeyError::InvalidLength`] when `body` is longer than
    /// [`MAX_MESSAGE_LEN`]; [`KeyError::WrongState`] when the first message
    /// is not a ClientHello ([`Misuse::TranscriptStart`]), for
    /// `message_hash` ([`Misuse::MessageHash`]), and for a ServerHello with
    /// the HelloRetryRequest random ([`Misuse::HelloRetryRequestViaAdd`]:
    /// use [`Transcript::add_hello_retry_request`]).
    pub fn add(&mut self, msg_type: HandshakeType, body: &[u8]) -> Result<(), KeyError> {
        let len = u24(body.len())?;
        if msg_type == HandshakeType::MESSAGE_HASH {
            return Err(Misuse::MessageHash.into());
        }
        if msg_type == HandshakeType::SERVER_HELLO && is_hello_retry_request(body) == Some(true) {
            return Err(Misuse::HelloRetryRequestViaAdd.into());
        }
        let next = match self.state {
            State::Empty if msg_type == HandshakeType::CLIENT_HELLO => State::ClientHello1,
            State::Empty => return Err(Misuse::TranscriptStart.into()),
            State::ClientHello1 | State::Running => State::Running,
        };
        self.append(msg_type, len, body);
        self.state = next;
        Ok(())
    }

    fn append(&mut self, msg_type: HandshakeType, len: [u8; 3], body: &[u8]) {
        self.ctx.update(&[msg_type.0]);
        self.ctx.update(&len);
        self.ctx.update(body);
    }

    /// Adds a complete TLS-style handshake message: its 4-byte header
    /// (`msg_type`, `uint24 length`) and body, as RFC 8448 prints them. A
    /// DTLS message with its 12-byte header is refused (its length field
    /// does not match).
    ///
    /// # Errors
    ///
    /// [`KeyError::InvalidLength`] when the header is missing or its length
    /// does not match the body; the errors of [`Transcript::add`].
    #[cfg(feature = "unstable-internals")]
    pub fn add_message(&mut self, message: &[u8]) -> Result<(), KeyError> {
        let bad = KeyError::length(Input::HandshakeMessage, message.len());
        let (header, body) = message.split_first_chunk::<4>().ok_or(bad)?;
        let [t, a, b, c] = *header;
        if u32::from_be_bytes([0, a, b, c]) as usize != body.len() {
            return Err(bad);
        }
        self.add(HandshakeType(t), body)
    }

    /// `Hash(ClientHello1)` with its suite, for the cookie of a stateless
    /// HelloRetryRequest (RFC 9147 §5.1).
    ///
    /// # Errors
    ///
    /// [`Misuse::NotAfterClientHello1`] unless the transcript holds exactly
    /// one message, a ClientHello.
    pub fn client_hello1_hash(&self) -> Result<ClientHello1Hash, KeyError> {
        if self.state != State::ClientHello1 {
            return Err(Misuse::NotAfterClientHello1.into());
        }
        Ok(ClientHello1Hash {
            suite: self.suite.suite(),
            hash: self.ctx.current(),
        })
    }

    /// Adds a HelloRetryRequest (`body` is the ServerHello body with the
    /// HelloRetryRequest random), first replacing ClientHello1 with the
    /// synthetic `message_hash` message (RFC 8446 §4.4.1):
    ///
    /// ```text
    /// message_hash (254) || 00 00 Hash.length || Hash(ClientHello1) || HelloRetryRequest
    /// ```
    ///
    /// # Errors
    ///
    /// [`Misuse::NotAfterClientHello1`] unless the transcript holds exactly
    /// ClientHello1 (so it happens once); [`Misuse::NotHelloRetryRequest`]
    /// when `body` does not carry the HelloRetryRequest random. Nothing
    /// changes on an error.
    pub fn add_hello_retry_request(&mut self, body: &[u8]) -> Result<(), KeyError> {
        let len = u24(body.len())?;
        let ch1 = self.client_hello1_hash()?;
        check_hello_retry_request(body)?;
        self.ctx = self.suite.hash().start();
        self.state = State::Empty;
        self.start_with_message_hash(ch1.as_bytes())?;
        self.append(HandshakeType::SERVER_HELLO, len, body);
        Ok(())
    }

    fn start_with_message_hash(&mut self, client_hello1_hash: &[u8]) -> Result<(), KeyError> {
        let len = self.suite.hash().algorithm().output_len();
        if client_hello1_hash.len() != len {
            return Err(KeyError::length(
                Input::ClientHello1Hash,
                client_hello1_hash.len(),
            ));
        }
        self.append(HandshakeType::MESSAGE_HASH, u24(len)?, client_hello1_hash);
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
    #[cfg(feature = "unstable-internals")]
    pub fn finish(self) -> HashOutput {
        self.ctx.finish()
    }
}

fn check_hello_retry_request(body: &[u8]) -> Result<(), KeyError> {
    match is_hello_retry_request(body) {
        Some(true) => Ok(()),
        Some(false) => Err(Misuse::NotHelloRetryRequest.into()),
        None => Err(KeyError::length(Input::ServerHello, body.len())),
    }
}

impl fmt::Debug for Transcript {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Transcript")
            .field("suite", &self.suite.suite())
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
/// ClientHello2. The transcript refuses a first message that is not the
/// client's ClientHello, a second ClientHello, a HelloVerifyRequest or
/// HelloRequest (RFC 5246 §7.4.1.1), and a `message_seq` that is not greater
/// than the same sender's previous one (each side counts on its own, RFC
/// 6347 §4.2.2).
pub struct Transcript12 {
    suite: &'static Tls12Suite,
    ctx: Box<dyn HashContext>,
    /// The last `message_seq` of the client and of the server.
    last_seq: [Option<u16>; 2],
}

impl Transcript12 {
    /// An empty transcript with the PRF hash of the cipher suite.
    pub fn new(suite: &'static Tls12Suite) -> Self {
        Self {
            suite,
            ctx: suite.hash().start(),
            last_seq: [None, None],
        }
    }

    /// The cipher suite.
    #[cfg(feature = "unstable-internals")]
    pub fn suite(&self) -> &'static Tls12Suite {
        self.suite
    }

    /// Adds a handshake message sent by `sender` with its `message_seq`, as
    /// if sent in one fragment.
    ///
    /// # Errors
    ///
    /// [`KeyError::InvalidLength`] when `body` is longer than
    /// [`MAX_MESSAGE_LEN`]; [`KeyError::WrongState`] for
    /// [`Misuse::TranscriptStart`], [`Misuse::RepeatedClientHello`],
    /// [`Misuse::NotInTranscript12`] and [`Misuse::SequenceNotIncreasing`].
    /// Nothing changes on an error.
    pub fn add(
        &mut self,
        sender: Side,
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
            return Err(Misuse::NotInTranscript12.into());
        }
        let started = self.last_seq != [None, None];
        let is_client_hello = msg_type == HandshakeType::CLIENT_HELLO;
        if !started && !(is_client_hello && sender == Side::Client) {
            return Err(Misuse::TranscriptStart.into());
        }
        if started && is_client_hello {
            return Err(Misuse::RepeatedClientHello.into());
        }
        let [client, server] = &mut self.last_seq;
        let slot = match sender {
            Side::Client => client,
            Side::Server => server,
        };
        if matches!(*slot, Some(last) if message_seq <= last) {
            return Err(Misuse::SequenceNotIncreasing.into());
        }
        *slot = Some(message_seq);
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
    #[cfg(feature = "unstable-internals")]
    pub fn finish(self) -> HashOutput {
        self.ctx.finish()
    }
}

impl fmt::Debug for Transcript12 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Transcript12")
            .field("suite", &self.suite.suite())
            .finish_non_exhaustive()
    }
}
