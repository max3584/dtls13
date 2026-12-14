//! The other handshake message bodies, alerts and ACKs.

use crate::codec::codepoints::{AlertDescription, AlertLevel, NamedGroup, SignatureScheme};
use crate::codec::error::{DecodeError, DecodeErrorKind, EncodeError};
use crate::codec::extension::{ExtensionContext, Extensions};
use crate::codec::list::{Asn1Cert, DistinguishedName, List};
use crate::codec::wire::{Decode, Encode, LenPrefix, Reader, Writer};

/// EncryptedExtensions (RFC 8446 §4.3.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EncryptedExtensions<'a> {
    /// `extensions<0..2^16-1>`.
    pub extensions: Extensions<'a>,
}

impl<'a> Decode<'a> for EncryptedExtensions<'a> {
    fn decode(r: &mut Reader<'a>) -> Result<Self, DecodeError> {
        Ok(Self {
            extensions: Extensions::decode(r, ExtensionContext::EncryptedExtensions, 0, 0xffff)?,
        })
    }
}

impl Encode for EncryptedExtensions<'_> {
    fn encode(&self, w: &mut Writer<'_>) -> Result<(), EncodeError> {
        self.extensions
            .encode(w, ExtensionContext::EncryptedExtensions, 0, 0xffff)
    }
}

/// `CertificateEntry` of a DTLS 1.3 Certificate (RFC 8446 §4.4.2). The data
/// is an X.509 certificate or, if negotiated, a raw public key; both are
/// opaque here.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CertificateEntry<'a> {
    /// `cert_data<1..2^24-1>` (or `ASN1_subjectPublicKeyInfo`).
    pub cert_data: &'a [u8],
    /// `extensions<0..2^16-1>`.
    pub extensions: Extensions<'a>,
}

impl<'a> Decode<'a> for CertificateEntry<'a> {
    fn decode(r: &mut Reader<'a>) -> Result<Self, DecodeError> {
        Ok(Self {
            cert_data: r.opaque(LenPrefix::U24, 1, 0xff_ffff)?,
            extensions: Extensions::decode(r, ExtensionContext::Certificate, 0, 0xffff)?,
        })
    }
}

impl Encode for CertificateEntry<'_> {
    fn encode(&self, w: &mut Writer<'_>) -> Result<(), EncodeError> {
        w.opaque("cert_data", LenPrefix::U24, 1, 0xff_ffff, self.cert_data)?;
        self.extensions
            .encode(w, ExtensionContext::Certificate, 0, 0xffff)
    }
}

/// Certificate, DTLS 1.3 (RFC 8446 §4.4.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Certificate<'a> {
    /// `certificate_request_context<0..2^8-1>`.
    pub certificate_request_context: &'a [u8],
    /// `certificate_list<0..2^24-1>`.
    pub certificate_list: List<'a, CertificateEntry<'a>>,
}

impl<'a> Decode<'a> for Certificate<'a> {
    fn decode(r: &mut Reader<'a>) -> Result<Self, DecodeError> {
        Ok(Self {
            certificate_request_context: r.opaque(LenPrefix::U8, 0, 0xff)?,
            certificate_list: List::decode_vec(r, LenPrefix::U24, 0, 0xff_ffff)?,
        })
    }
}

impl Encode for Certificate<'_> {
    fn encode(&self, w: &mut Writer<'_>) -> Result<(), EncodeError> {
        w.opaque(
            "certificate_request_context",
            LenPrefix::U8,
            0,
            0xff,
            self.certificate_request_context,
        )?;
        self.certificate_list
            .encode_vec(w, "certificate_list", LenPrefix::U24, 0, 0xff_ffff)
    }
}

/// Certificate, DTLS 1.2 (RFC 5246 §7.4.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Certificate12<'a> {
    /// `certificate_list<0..2^24-1>`.
    pub certificate_list: List<'a, Asn1Cert<'a>>,
}

impl<'a> Decode<'a> for Certificate12<'a> {
    fn decode(r: &mut Reader<'a>) -> Result<Self, DecodeError> {
        Ok(Self {
            certificate_list: List::decode_vec(r, LenPrefix::U24, 0, 0xff_ffff)?,
        })
    }
}

impl Encode for Certificate12<'_> {
    fn encode(&self, w: &mut Writer<'_>) -> Result<(), EncodeError> {
        self.certificate_list
            .encode_vec(w, "certificate_list", LenPrefix::U24, 0, 0xff_ffff)
    }
}

/// CertificateRequest, DTLS 1.3 (RFC 8446 §4.3.2, RFC 9846 §4.4.2).
///
/// RFC 8446 bounds `extensions` as `<2..2^16-1>`; RFC 9846, which obsoletes
/// it, relaxed that to `<0..2^16-1>`. This crate follows RFC 9846 for both
/// decoding and encoding (the design follows RFC 9846 where the two differ).
/// The handshake layer still requires `signature_algorithms`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CertificateRequest<'a> {
    /// `certificate_request_context<0..2^8-1>`.
    pub certificate_request_context: &'a [u8],
    /// `extensions<0..2^16-1>` (RFC 9846).
    pub extensions: Extensions<'a>,
}

impl<'a> Decode<'a> for CertificateRequest<'a> {
    fn decode(r: &mut Reader<'a>) -> Result<Self, DecodeError> {
        Ok(Self {
            certificate_request_context: r.opaque(LenPrefix::U8, 0, 0xff)?,
            extensions: Extensions::decode(r, ExtensionContext::CertificateRequest, 0, 0xffff)?,
        })
    }
}

impl Encode for CertificateRequest<'_> {
    fn encode(&self, w: &mut Writer<'_>) -> Result<(), EncodeError> {
        w.opaque(
            "certificate_request_context",
            LenPrefix::U8,
            0,
            0xff,
            self.certificate_request_context,
        )?;
        self.extensions
            .encode(w, ExtensionContext::CertificateRequest, 0, 0xffff)
    }
}

/// CertificateRequest, DTLS 1.2 (RFC 5246 §7.4.4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CertificateRequest12<'a> {
    /// `certificate_types<1..2^8-1>` (`ClientCertificateType`, e.g.
    /// `ecdsa_sign(64)`).
    pub certificate_types: &'a [u8],
    /// `supported_signature_algorithms<2..2^16-2>`.
    pub supported_signature_algorithms: List<'a, SignatureScheme>,
    /// `certificate_authorities<0..2^16-1>`.
    pub certificate_authorities: List<'a, DistinguishedName<'a>>,
}

impl<'a> Decode<'a> for CertificateRequest12<'a> {
    fn decode(r: &mut Reader<'a>) -> Result<Self, DecodeError> {
        Ok(Self {
            certificate_types: r.opaque(LenPrefix::U8, 1, 0xff)?,
            supported_signature_algorithms: List::decode_vec(r, LenPrefix::U16, 2, 0xfffe)?,
            certificate_authorities: List::decode_vec(r, LenPrefix::U16, 0, 0xffff)?,
        })
    }
}

impl Encode for CertificateRequest12<'_> {
    fn encode(&self, w: &mut Writer<'_>) -> Result<(), EncodeError> {
        w.opaque(
            "certificate_types",
            LenPrefix::U8,
            1,
            0xff,
            self.certificate_types,
        )?;
        self.supported_signature_algorithms.encode_vec(
            w,
            "supported_signature_algorithms",
            LenPrefix::U16,
            2,
            0xfffe,
        )?;
        self.certificate_authorities.encode_vec(
            w,
            "certificate_authorities",
            LenPrefix::U16,
            0,
            0xffff,
        )
    }
}

/// CertificateVerify (RFC 8446 §4.4.3); in DTLS 1.2 the same two fields form
/// the `DigitallySigned` struct (RFC 5246 §4.7, §7.4.8).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CertificateVerify<'a> {
    /// `algorithm`.
    pub algorithm: SignatureScheme,
    /// `signature<0..2^16-1>`.
    pub signature: &'a [u8],
}

impl<'a> Decode<'a> for CertificateVerify<'a> {
    fn decode(r: &mut Reader<'a>) -> Result<Self, DecodeError> {
        Ok(Self {
            algorithm: SignatureScheme::decode(r)?,
            signature: r.opaque(LenPrefix::U16, 0, 0xffff)?,
        })
    }
}

impl Encode for CertificateVerify<'_> {
    fn encode(&self, w: &mut Writer<'_>) -> Result<(), EncodeError> {
        self.algorithm.encode(w)?;
        w.opaque("signature", LenPrefix::U16, 0, 0xffff, self.signature)
    }
}

/// Finished (RFC 8446 §4.4.4, RFC 5246 §7.4.9). `verify_data` fills the
/// body; its expected length (the hash length in 1.3, 12 in 1.2) is checked
/// by the handshake.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Finished<'a> {
    /// `verify_data`.
    pub verify_data: &'a [u8],
}

impl<'a> Decode<'a> for Finished<'a> {
    fn decode(r: &mut Reader<'a>) -> Result<Self, DecodeError> {
        Ok(Self {
            verify_data: r.rest(),
        })
    }
}

impl Encode for Finished<'_> {
    fn encode(&self, w: &mut Writer<'_>) -> Result<(), EncodeError> {
        w.put(self.verify_data)
    }
}

/// `KeyUpdateRequest` (RFC 8446 §4.6.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum KeyUpdateRequest {
    /// `update_not_requested(0)`.
    NotRequested,
    /// `update_requested(1)`.
    Requested,
}

/// KeyUpdate (RFC 8446 §4.6.3, RFC 9147 §8). Any value other than 0 and 1
/// is an error (illegal_parameter).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct KeyUpdate {
    /// `request_update`.
    pub request_update: KeyUpdateRequest,
}

impl<'a> Decode<'a> for KeyUpdate {
    fn decode(r: &mut Reader<'a>) -> Result<Self, DecodeError> {
        let at = r.offset();
        let request_update = match r.u8()? {
            0 => KeyUpdateRequest::NotRequested,
            1 => KeyUpdateRequest::Requested,
            _ => {
                return Err(DecodeError::new(
                    DecodeErrorKind::IllegalValue("request_update"),
                    at,
                ));
            }
        };
        Ok(Self { request_update })
    }
}

impl Encode for KeyUpdate {
    fn encode(&self, w: &mut Writer<'_>) -> Result<(), EncodeError> {
        w.u8(match self.request_update {
            KeyUpdateRequest::NotRequested => 0,
            KeyUpdateRequest::Requested => 1,
        })
    }
}

/// NewSessionTicket, DTLS 1.3 (RFC 8446 §4.6.1). The `extensions` bound is
/// `<0..2^16-1>` as in RFC 9846 §4.7.1 (RFC 8446 had `<0..2^16-2>`). Decoded in full so a
/// client can skip it; resumption is not implemented.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NewSessionTicket<'a> {
    /// `ticket_lifetime`.
    pub ticket_lifetime: u32,
    /// `ticket_age_add`.
    pub ticket_age_add: u32,
    /// `ticket_nonce<0..255>`.
    pub ticket_nonce: &'a [u8],
    /// `ticket<1..2^16-1>`.
    pub ticket: &'a [u8],
    /// `extensions<0..2^16-1>` (RFC 9846).
    pub extensions: Extensions<'a>,
}

impl<'a> Decode<'a> for NewSessionTicket<'a> {
    fn decode(r: &mut Reader<'a>) -> Result<Self, DecodeError> {
        Ok(Self {
            ticket_lifetime: r.u32()?,
            ticket_age_add: r.u32()?,
            ticket_nonce: r.opaque(LenPrefix::U8, 0, 0xff)?,
            ticket: r.opaque(LenPrefix::U16, 1, 0xffff)?,
            extensions: Extensions::decode(r, ExtensionContext::NewSessionTicket, 0, 0xffff)?,
        })
    }
}

impl Encode for NewSessionTicket<'_> {
    fn encode(&self, w: &mut Writer<'_>) -> Result<(), EncodeError> {
        w.u32(self.ticket_lifetime)?;
        w.u32(self.ticket_age_add)?;
        w.opaque("ticket_nonce", LenPrefix::U8, 0, 0xff, self.ticket_nonce)?;
        w.opaque("ticket", LenPrefix::U16, 1, 0xffff, self.ticket)?;
        self.extensions
            .encode(w, ExtensionContext::NewSessionTicket, 0, 0xffff)
    }
}

/// The ECDH parameters of a DTLS 1.2 ServerKeyExchange (RFC 8422 §5.4),
/// with `curve_type = named_curve(3)`, the only type left. These bytes are
/// what the server signs, after the two randoms.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ServerEcdhParams<'a> {
    /// `namedcurve`.
    pub named_curve: NamedGroup,
    /// `public`: `ECPoint.point<1..2^8-1>`.
    pub public: &'a [u8],
}

impl ServerEcdhParams<'_> {
    /// `ECCurveType.named_curve`.
    pub const NAMED_CURVE: u8 = 3;
}

impl<'a> Decode<'a> for ServerEcdhParams<'a> {
    fn decode(r: &mut Reader<'a>) -> Result<Self, DecodeError> {
        let at = r.offset();
        if r.u8()? != Self::NAMED_CURVE {
            return Err(DecodeError::new(
                DecodeErrorKind::IllegalValue("curve_type"),
                at,
            ));
        }
        Ok(Self {
            named_curve: NamedGroup::decode(r)?,
            public: r.opaque(LenPrefix::U8, 1, 0xff)?,
        })
    }
}

impl Encode for ServerEcdhParams<'_> {
    fn encode(&self, w: &mut Writer<'_>) -> Result<(), EncodeError> {
        w.u8(Self::NAMED_CURVE)?;
        self.named_curve.encode(w)?;
        w.opaque("ECPoint.point", LenPrefix::U8, 1, 0xff, self.public)
    }
}

/// ServerKeyExchange for ECDHE, DTLS 1.2 (RFC 8422 §5.4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ServerKeyExchange<'a> {
    /// `params`.
    pub params: ServerEcdhParams<'a>,
    /// `signed_params`, a `DigitallySigned` (RFC 5246 §4.7).
    pub signed_params: CertificateVerify<'a>,
}

impl<'a> Decode<'a> for ServerKeyExchange<'a> {
    fn decode(r: &mut Reader<'a>) -> Result<Self, DecodeError> {
        Ok(Self {
            params: ServerEcdhParams::decode(r)?,
            signed_params: CertificateVerify::decode(r)?,
        })
    }
}

impl Encode for ServerKeyExchange<'_> {
    fn encode(&self, w: &mut Writer<'_>) -> Result<(), EncodeError> {
        self.params.encode(w)?;
        self.signed_params.encode(w)
    }
}

/// ClientKeyExchange for ECDHE, DTLS 1.2 (RFC 8422 §5.7).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ClientKeyExchange<'a> {
    /// `ecdh_Yc`: `ECPoint.point<1..2^8-1>`.
    pub public: &'a [u8],
}

impl<'a> Decode<'a> for ClientKeyExchange<'a> {
    fn decode(r: &mut Reader<'a>) -> Result<Self, DecodeError> {
        Ok(Self {
            public: r.opaque(LenPrefix::U8, 1, 0xff)?,
        })
    }
}

impl Encode for ClientKeyExchange<'_> {
    fn encode(&self, w: &mut Writer<'_>) -> Result<(), EncodeError> {
        w.opaque("ecdh_Yc", LenPrefix::U8, 1, 0xff, self.public)
    }
}

/// Alert (RFC 8446 §6, RFC 5246 §7.2). Levels and descriptions are kept as
/// received; what an unknown value means is up to the handshake.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Alert {
    /// `level`.
    pub level: AlertLevel,
    /// `description`.
    pub description: AlertDescription,
}

impl<'a> Decode<'a> for Alert {
    fn decode(r: &mut Reader<'a>) -> Result<Self, DecodeError> {
        Ok(Self {
            level: AlertLevel::decode(r)?,
            description: AlertDescription::decode(r)?,
        })
    }
}

impl Encode for Alert {
    fn encode(&self, w: &mut Writer<'_>) -> Result<(), EncodeError> {
        self.level.encode(w)?;
        self.description.encode(w)
    }
}

/// `RecordNumber` (RFC 9147 §4).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct RecordNumber {
    /// `epoch`, the full 64-bit epoch.
    pub epoch: u64,
    /// `sequence_number`, the full 64-bit sequence number.
    pub sequence_number: u64,
}

impl<'a> Decode<'a> for RecordNumber {
    fn decode(r: &mut Reader<'a>) -> Result<Self, DecodeError> {
        Ok(Self {
            epoch: r.u64()?,
            sequence_number: r.u64()?,
        })
    }
}

impl Encode for RecordNumber {
    fn encode(&self, w: &mut Writer<'_>) -> Result<(), EncodeError> {
        w.u64(self.epoch)?;
        w.u64(self.sequence_number)
    }
}

/// ACK, content type 26 (RFC 9147 §7). The order of the record numbers
/// (numerically increasing, a sender rule) is not checked here.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ack<'a> {
    /// `record_numbers<0..2^16-1>`.
    pub record_numbers: List<'a, RecordNumber>,
}

impl<'a> Decode<'a> for Ack<'a> {
    fn decode(r: &mut Reader<'a>) -> Result<Self, DecodeError> {
        let at = r.offset();
        let len = r.clone().u16()?;
        if !len.is_multiple_of(16) {
            let len = usize::from(len);
            return Err(DecodeError::new(
                DecodeErrorKind::LengthOutOfRange {
                    len,
                    lo: 0,
                    hi: 0xfff0,
                },
                at,
            ));
        }
        Ok(Self {
            record_numbers: List::decode_vec(r, LenPrefix::U16, 0, 0xffff)?,
        })
    }
}

impl Encode for Ack<'_> {
    fn encode(&self, w: &mut Writer<'_>) -> Result<(), EncodeError> {
        self.record_numbers
            .encode_vec(w, "record_numbers", LenPrefix::U16, 0, 0xffff)
    }
}
