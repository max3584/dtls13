//! The DTLSHandshake header and the dispatch of message bodies by type.

use crate::codec::codepoints::HandshakeType;
use crate::codec::error::{DecodeError, DecodeErrorKind, EncodeError};
use crate::codec::hello::{ClientHello, HelloVerifyRequest, ServerHello};
use crate::codec::messages::{
    Certificate, Certificate12, CertificateRequest, CertificateRequest12, CertificateVerify,
    ClientKeyExchange, EncryptedExtensions, Finished, KeyUpdate, NewSessionTicket,
    ServerKeyExchange,
};
use crate::codec::wire::{Decode, Encode, Limits, Reader, Writer};

/// One DTLSHandshake fragment: the 12-byte header and the fragment bytes
/// (RFC 9147 §5.2, RFC 6347 §4.2.2). An unfragmented message has
/// `fragment_offset = 0` and a fragment of `length` bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HandshakeFragment<'a> {
    /// `msg_type`.
    pub msg_type: HandshakeType,
    /// `length`: the length of the whole message body.
    pub length: u32,
    /// `message_seq`.
    pub message_seq: u16,
    /// `fragment_offset`.
    pub fragment_offset: u32,
    /// The fragment; its length is `fragment_length`.
    pub fragment: &'a [u8],
}

impl<'a> HandshakeFragment<'a> {
    /// Size of the DTLSHandshake header.
    pub const HEADER_LEN: usize = 12;

    /// A whole message in one fragment.
    pub fn unfragmented(msg_type: HandshakeType, message_seq: u16, body: &'a [u8]) -> Self {
        Self {
            msg_type,
            length: u32::try_from(body.len()).unwrap_or(u32::MAX),
            message_seq,
            fragment_offset: 0,
            fragment: body,
        }
    }

    /// True if the fragment holds the whole message.
    pub fn is_complete(&self) -> bool {
        self.fragment_offset == 0 && self.fragment.len() == self.length as usize
    }

    /// The end of the fragment within the message.
    pub fn fragment_end(&self) -> u64 {
        u64::from(self.fragment_offset).saturating_add(self.fragment.len() as u64)
    }
}

impl<'a> Decode<'a> for HandshakeFragment<'a> {
    /// Decodes the header and takes the fragment. Fails if `length` exceeds
    /// [`Limits::max_handshake_len`] or the fragment reaches past `length`.
    fn decode(r: &mut Reader<'a>) -> Result<Self, DecodeError> {
        let msg_type = HandshakeType::decode(r)?;
        let at = r.offset();
        let length = r.u24()?;
        let max = r.limits().max_handshake_len;
        if length as usize > max {
            return Err(DecodeError::new(
                DecodeErrorKind::LimitExceeded {
                    limit: "max_handshake_len",
                    max,
                },
                at,
            ));
        }
        let message_seq = r.u16()?;
        let fragment_offset = r.u24()?;
        let at = r.offset();
        let fragment_length = r.u24()?;
        // fragment_offset + fragment_length must not pass the end of the
        // message. Reported as the fragment end (`len`) against the message
        // length (`hi`).
        let end = u64::from(fragment_offset).saturating_add(u64::from(fragment_length));
        if end > u64::from(length) {
            let k = DecodeErrorKind::LengthOutOfRange {
                len: end as usize,
                lo: 0,
                hi: length as usize,
            };
            return Err(DecodeError::new(k, at));
        }
        Ok(Self {
            msg_type,
            length,
            message_seq,
            fragment_offset,
            fragment: r.take(fragment_length as usize)?,
        })
    }
}

impl Encode for HandshakeFragment<'_> {
    fn encode(&self, w: &mut Writer<'_>) -> Result<(), EncodeError> {
        let fragment_length = u32::try_from(self.fragment.len())
            .map_err(|_| EncodeError::IllegalValue("fragment_length"))?;
        if self.fragment_end() > u64::from(self.length) {
            return Err(EncodeError::IllegalValue("fragment_offset"));
        }
        self.msg_type.encode(w)?;
        w.u24(self.length)?;
        w.u16(self.message_seq)?;
        w.u24(self.fragment_offset)?;
        w.u24(fragment_length)?;
        w.put(self.fragment)
    }
}

/// The handshake fragments in a record body, in order. Several messages
/// may share a record (RFC 9147 §5.5). After an error the iterator ends.
#[derive(Clone, Debug)]
pub struct HandshakeFragments<'a> {
    r: Reader<'a>,
    done: bool,
}

impl<'a> HandshakeFragments<'a> {
    /// Fragments of `record_body`, with default limits.
    pub fn new(record_body: &'a [u8]) -> Self {
        Self::with_limits(record_body, Limits::DEFAULT)
    }

    /// Fragments of `record_body`, with `limits`.
    pub fn with_limits(record_body: &'a [u8], limits: Limits) -> Self {
        Self {
            r: Reader::with_limits(record_body, limits),
            done: false,
        }
    }
}

impl<'a> Iterator for HandshakeFragments<'a> {
    type Item = Result<HandshakeFragment<'a>, DecodeError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.done || self.r.is_empty() {
            return None;
        }
        let f = HandshakeFragment::decode(&mut self.r);
        self.done = f.is_err();
        Some(f)
    }
}

/// The handshake fragments in a record body. Shorthand for
/// [`HandshakeFragments::new`].
pub fn handshake_fragments(record_body: &[u8]) -> HandshakeFragments<'_> {
    HandshakeFragments::new(record_body)
}

/// The protocol version a handshake body is read for. Certificate and
/// CertificateRequest differ between the versions, and some message types
/// exist in only one.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum DtlsVersion {
    /// DTLS 1.2 (RFC 6347).
    Dtls12,
    /// DTLS 1.3 (RFC 9147).
    Dtls13,
}

/// A decoded handshake message body.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum HandshakeMessage<'a> {
    /// HelloRequest, DTLS 1.2 (empty).
    HelloRequest,
    /// ClientHello.
    ClientHello(ClientHello<'a>),
    /// ServerHello or HelloRetryRequest.
    ServerHello(ServerHello<'a>),
    /// HelloVerifyRequest, DTLS 1.2.
    HelloVerifyRequest(HelloVerifyRequest<'a>),
    /// NewSessionTicket, DTLS 1.3.
    NewSessionTicket(NewSessionTicket<'a>),
    /// EncryptedExtensions, DTLS 1.3.
    EncryptedExtensions(EncryptedExtensions<'a>),
    /// Certificate, DTLS 1.3.
    Certificate(Certificate<'a>),
    /// Certificate, DTLS 1.2.
    Certificate12(Certificate12<'a>),
    /// ServerKeyExchange (ECDHE), DTLS 1.2.
    ServerKeyExchange(ServerKeyExchange<'a>),
    /// CertificateRequest, DTLS 1.3.
    CertificateRequest(CertificateRequest<'a>),
    /// CertificateRequest, DTLS 1.2.
    CertificateRequest12(CertificateRequest12<'a>),
    /// ServerHelloDone, DTLS 1.2 (empty).
    ServerHelloDone,
    /// CertificateVerify.
    CertificateVerify(CertificateVerify<'a>),
    /// ClientKeyExchange (ECDHE), DTLS 1.2.
    ClientKeyExchange(ClientKeyExchange<'a>),
    /// Finished.
    Finished(Finished<'a>),
    /// KeyUpdate, DTLS 1.3.
    KeyUpdate(KeyUpdate),
    /// A type that has no body defined for `version` here (for example
    /// end_of_early_data or the connection ID messages), kept raw.
    Unknown {
        /// `msg_type`.
        msg_type: HandshakeType,
        /// The body.
        body: &'a [u8],
    },
}

impl<'a> HandshakeMessage<'a> {
    /// Decodes a complete (reassembled) message body of type `msg_type`. The
    /// body must be consumed exactly.
    pub fn decode(
        version: DtlsVersion,
        msg_type: HandshakeType,
        body: &'a [u8],
        limits: Limits,
    ) -> Result<Self, DecodeError> {
        use DtlsVersion::{Dtls12, Dtls13};
        use HandshakeType as T;
        let mut r = Reader::with_limits(body, limits);
        let r = &mut r;
        let msg = match (msg_type, version) {
            (T::HELLO_REQUEST, Dtls12) => Self::HelloRequest,
            (T::CLIENT_HELLO, _) => Self::ClientHello(ClientHello::decode(r)?),
            (T::SERVER_HELLO, _) => Self::ServerHello(ServerHello::decode(r)?),
            (T::HELLO_VERIFY_REQUEST, Dtls12) => {
                Self::HelloVerifyRequest(HelloVerifyRequest::decode(r)?)
            }
            (T::NEW_SESSION_TICKET, Dtls13) => Self::NewSessionTicket(NewSessionTicket::decode(r)?),
            (T::ENCRYPTED_EXTENSIONS, Dtls13) => {
                Self::EncryptedExtensions(EncryptedExtensions::decode(r)?)
            }
            (T::CERTIFICATE, Dtls13) => Self::Certificate(Certificate::decode(r)?),
            (T::CERTIFICATE, Dtls12) => Self::Certificate12(Certificate12::decode(r)?),
            (T::SERVER_KEY_EXCHANGE, Dtls12) => {
                Self::ServerKeyExchange(ServerKeyExchange::decode(r)?)
            }
            (T::CERTIFICATE_REQUEST, Dtls13) => {
                Self::CertificateRequest(CertificateRequest::decode(r)?)
            }
            (T::CERTIFICATE_REQUEST, Dtls12) => {
                Self::CertificateRequest12(CertificateRequest12::decode(r)?)
            }
            (T::SERVER_HELLO_DONE, Dtls12) => Self::ServerHelloDone,
            (T::CERTIFICATE_VERIFY, _) => Self::CertificateVerify(CertificateVerify::decode(r)?),
            (T::CLIENT_KEY_EXCHANGE, Dtls12) => {
                Self::ClientKeyExchange(ClientKeyExchange::decode(r)?)
            }
            (T::FINISHED, _) => Self::Finished(Finished::decode(r)?),
            (T::KEY_UPDATE, Dtls13) => Self::KeyUpdate(KeyUpdate::decode(r)?),
            _ => Self::Unknown {
                msg_type,
                body: r.rest(),
            },
        };
        r.clone().finish()?;
        Ok(msg)
    }

    /// The message type.
    #[cfg(feature = "unstable-internals")]
    pub fn msg_type(&self) -> HandshakeType {
        use HandshakeType as T;
        match self {
            Self::HelloRequest => T::HELLO_REQUEST,
            Self::ClientHello(_) => T::CLIENT_HELLO,
            Self::ServerHello(_) => T::SERVER_HELLO,
            Self::HelloVerifyRequest(_) => T::HELLO_VERIFY_REQUEST,
            Self::NewSessionTicket(_) => T::NEW_SESSION_TICKET,
            Self::EncryptedExtensions(_) => T::ENCRYPTED_EXTENSIONS,
            Self::Certificate(_) | Self::Certificate12(_) => T::CERTIFICATE,
            Self::ServerKeyExchange(_) => T::SERVER_KEY_EXCHANGE,
            Self::CertificateRequest(_) | Self::CertificateRequest12(_) => T::CERTIFICATE_REQUEST,
            Self::ServerHelloDone => T::SERVER_HELLO_DONE,
            Self::CertificateVerify(_) => T::CERTIFICATE_VERIFY,
            Self::ClientKeyExchange(_) => T::CLIENT_KEY_EXCHANGE,
            Self::Finished(_) => T::FINISHED,
            Self::KeyUpdate(_) => T::KEY_UPDATE,
            Self::Unknown { msg_type, .. } => *msg_type,
        }
    }
}

impl Encode for HandshakeMessage<'_> {
    /// Writes the body (without the DTLSHandshake header).
    fn encode(&self, w: &mut Writer<'_>) -> Result<(), EncodeError> {
        match self {
            Self::HelloRequest | Self::ServerHelloDone => Ok(()),
            Self::ClientHello(m) => m.encode(w),
            Self::ServerHello(m) => m.encode(w),
            Self::HelloVerifyRequest(m) => m.encode(w),
            Self::NewSessionTicket(m) => m.encode(w),
            Self::EncryptedExtensions(m) => m.encode(w),
            Self::Certificate(m) => m.encode(w),
            Self::Certificate12(m) => m.encode(w),
            Self::ServerKeyExchange(m) => m.encode(w),
            Self::CertificateRequest(m) => m.encode(w),
            Self::CertificateRequest12(m) => m.encode(w),
            Self::CertificateVerify(m) => m.encode(w),
            Self::ClientKeyExchange(m) => m.encode(w),
            Self::Finished(m) => m.encode(w),
            Self::KeyUpdate(m) => m.encode(w),
            Self::Unknown { body, .. } => w.put(body),
        }
    }
}
