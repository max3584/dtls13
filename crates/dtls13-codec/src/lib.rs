//! Wire formats of DTLS 1.3 ([RFC 9147]) and DTLS 1.2 ([RFC 6347]): records,
//! handshake messages, extensions, alerts and ACKs.
//!
//! The crate is pure: no I/O, no clock, no cryptography and no protocol
//! state. Decoding borrows from the input and never allocates; encoding
//! writes into a caller-supplied buffer (or counts, see
//! [`Encode::encoded_len`]). Protected records are framed but not
//! decrypted; that is the record layer's job (`dtls13-record`).
//!
//! # Safety against hostile input
//!
//! Every length is checked against the remaining input, the bounds of the
//! specification, and the caps in [`Limits`]. Decoding is linear in the
//! input. Errors are typed and never panic: [`DecodeError`] says which
//! alert a malformed message maps to, and [`RecordError`] (from framing a
//! datagram) never maps to one, because invalid records are dropped
//! silently (RFC 9147 §4.5.2).
//!
//! Encoding refuses what decoding refuses: the bounds of the
//! specification, duplicates, and extensions that do not belong in their
//! message. It does not apply the receiver's [`Limits`].
//!
//! # Layout
//!
//! - Records: [`records`] splits a datagram into [`RawRecord`]s by the first
//!   byte (RFC 9147 §4.1): [`PlaintextRecord`] (the DTLSPlaintext and DTLS 1.2
//!   layout), [`UnifiedRecord`] (the DTLS 1.3 unified header, Figure 3) and
//!   [`Tls12CidRecord`] (RFC 9146). [`InnerPlaintext`] splits a decrypted
//!   DTLS 1.3 record into content and type.
//! - Handshake: [`handshake_fragments`] yields the [`HandshakeFragment`]s of a
//!   record (RFC 9147 §5.2). [`HandshakeMessage::decode`] decodes a
//!   reassembled body by type and [`DtlsVersion`].
//! - Messages: [`ClientHello`], [`ServerHello`] (also HelloRetryRequest),
//!   [`HelloVerifyRequest`], [`EncryptedExtensions`], [`Certificate`],
//!   [`CertificateRequest`], [`CertificateVerify`], [`Finished`],
//!   [`KeyUpdate`], [`NewSessionTicket`], the DTLS 1.2 [`Certificate12`],
//!   [`CertificateRequest12`], [`ServerKeyExchange`] and
//!   [`ClientKeyExchange`], and [`Alert`] and [`Ack`].
//! - Extensions: [`Extensions`] and [`Extension`], decoded in the context of
//!   their message; unknown extensions are kept as raw bytes.
//!
//! # Example
//!
//! ```
//! use dtls13_codec::{handshake_fragments, records, Decode, HandshakeType, RawRecord, ClientHello};
//!
//! # fn f(datagram: &[u8]) -> Result<(), dtls13_codec::DecodeError> {
//! for record in records(datagram) {
//!     // A record that cannot be framed is dropped silently (RecordError
//!     // never maps to an alert); so is the rest of the datagram.
//!     let Ok(record) = record else { break };
//!     if let RawRecord::Plaintext(rec) = record {
//!         for frag in handshake_fragments(rec.fragment) {
//!             let frag = frag?;
//!             if frag.msg_type == HandshakeType::CLIENT_HELLO && frag.is_complete() {
//!                 let hello = ClientHello::decode_exact(frag.fragment)?;
//!                 println!("SNI {:?}, DTLS 1.3: {}", hello.server_name(), hello.offers_dtls13());
//!             }
//!         }
//!     }
//! }
//! # Ok(()) }
//! ```
//!
//! [RFC 9147]: https://www.rfc-editor.org/rfc/rfc9147
//! [RFC 6347]: https://www.rfc-editor.org/rfc/rfc6347

#![forbid(unsafe_code)]
#![deny(missing_docs)]
#![cfg_attr(docsrs, feature(doc_cfg))]
#![cfg_attr(
    not(test),
    deny(
        clippy::indexing_slicing,
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::arithmetic_side_effects,
        clippy::panic
    )
)]

mod codepoints;
mod error;
mod extension;
mod handshake;
mod hello;
mod list;
mod messages;
mod record;
mod wire;

pub use codepoints::{
    AlertDescription, AlertLevel, CipherSuite, ContentType, ExtensionType, HandshakeType,
    NamedGroup, ProtocolVersion, SignatureScheme, is_grease,
};
pub use error::{DecodeError, DecodeErrorKind, EncodeError, RecordError};
pub use extension::{
    Extension, ExtensionContext, Extensions, ExtensionsIter, KeyShareEntry, ServerName,
};
pub use handshake::{
    DtlsVersion, HandshakeFragment, HandshakeFragments, HandshakeMessage, handshake_fragments,
};
pub use hello::{
    ClientHello, DOWNGRADE_SENTINEL_DTLS12, HELLO_RETRY_REQUEST_RANDOM, HelloVerifyRequest,
    ServerHello,
};
pub use list::{Asn1Cert, DistinguishedName, List, ListIter, ProtocolName};
pub use messages::{
    Ack, Alert, Certificate, Certificate12, CertificateEntry, CertificateRequest,
    CertificateRequest12, CertificateVerify, ClientKeyExchange, EncryptedExtensions, Finished,
    KeyUpdate, KeyUpdateRequest, NewSessionTicket, RecordNumber, ServerEcdhParams,
    ServerKeyExchange,
};
pub use record::{
    InnerPlaintext, PlaintextRecord, RawRecord, RecordFormat, Records, Tls12CidRecord,
    UnifiedHeader, UnifiedRecord, records,
};
pub use wire::{Decode, Encode, LenPrefix, Limits, Reader, Writer};
