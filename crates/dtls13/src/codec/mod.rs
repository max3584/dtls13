//! Wire formats of DTLS 1.3 ([RFC 9147]) and DTLS 1.2 ([RFC 6347]), as the
//! rest of the API names them: the code points (versions, cipher suites,
//! groups, signature schemes, alerts, message and extension types), the
//! negotiated [`DtlsVersion`], the decoding [`Limits`] a connection applies to
//! its peer's messages, and the [`DistinguishedName`]s of
//! certificate_authorities.
//!
//! The codec itself (records, handshake messages, extensions, alerts and
//! ACKs) is internal to the connections. It is pure: no I/O, no clock, no
//! cryptography and no protocol state; decoding borrows from the input and
//! never allocates.
//!
//! # Safety against hostile input
//!
//! Every length is checked against the remaining input, the bounds of the
//! specification, and the caps in [`Limits`]. Decoding is linear in the
//! input. Errors are typed and never panic: a malformed handshake message
//! maps to an alert, and a record that cannot be framed
//! ([`DecodeErrorKind`], in [`Discard::Framing`](crate::record::Discard::Framing))
//! is dropped silently (RFC 9147 §4.5.2) with the rest of its datagram.
//!
//! Encoding refuses what decoding refuses: the bounds of the specification,
//! duplicates, and extensions that do not belong in their message. It does
//! not apply the receiver's [`Limits`].
//!
//! [RFC 9147]: https://www.rfc-editor.org/rfc/rfc9147
//! [RFC 6347]: https://www.rfc-editor.org/rfc/rfc6347

#![forbid(unsafe_code)]
// Most of this module serves the handshake only. A build without part of
// the handshake (no `server`, no `client` or no `dtls12`) leaves some of it
// without a caller; the full build checks that everything has one.
#![cfg_attr(
    not(all(feature = "server", feature = "client", feature = "dtls12")),
    allow(dead_code, unused_imports)
)]
#![deny(missing_docs)]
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
    NamedGroup, ProtocolVersion, SignatureScheme,
};
internals_only_use!(codepoints::is_grease);
pub use error::DecodeErrorKind;
internal_use!(error::{DecodeError, EncodeError});
internals_only_use!(error::RecordError);
internal_use!(extension::{Extension, Extensions, KeyShareEntry, ServerName});
internals_only_use!(extension::{ExtensionContext, ExtensionsIter});
pub use handshake::DtlsVersion;
internal_use!(handshake::{HandshakeFragment, HandshakeFragments, HandshakeMessage, handshake_fragments});
internal_use!(hello::{ClientHello, DOWNGRADE_SENTINEL_DTLS12, HELLO_RETRY_REQUEST_RANDOM, HelloVerifyRequest, ServerHello});
pub use list::DistinguishedName;
internal_use!(list::{Asn1Cert, List, ProtocolName});
internals_only_use!(list::ListIter);
internal_use!(messages::{Ack, Alert, Certificate, Certificate12, CertificateEntry, CertificateRequest, CertificateRequest12, CertificateVerify, ClientKeyExchange, EncryptedExtensions, Finished, KeyUpdate, KeyUpdateRequest, NewSessionTicket, RecordNumber, ServerEcdhParams, ServerKeyExchange});
internal_use!(record::{InnerPlaintext, PlaintextRecord, RawRecord, UnifiedHeader, records});
internals_only_use!(record::{RecordFormat, Records, Tls12CidRecord, UnifiedRecord});
pub use wire::Limits;
internal_use!(wire::{Decode, Encode, LenPrefix, Reader, Writer});
