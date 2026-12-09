//! Extensions (RFC 8446 §4.2 and the RFCs named per extension).
//!
//! An extension block is decoded with the context of the message it is in,
//! because some extensions have a different body per message (RFC 8446
//! §4.2.1, §4.2.8). Every extension the crate knows in that context is
//! decoded into its typed form, so a malformed known extension fails the
//! whole message. Everything else, including GREASE (RFC 8701) and known
//! extensions in a message where they have no defined body, is kept as
//! [`Extension::Unknown`] with its raw bytes. Which extensions may appear
//! in which message is protocol policy and left to the handshake layer (RFC
//! 8446 §4.2 table).

use core::fmt;

use crate::codepoints::{ExtensionType, NamedGroup, ProtocolVersion, SignatureScheme};
use crate::error::{DecodeError, DecodeErrorKind, EncodeError};
use crate::list::{DistinguishedName, List, ProtocolName};
use crate::wire::{Decode, Encode, LenPrefix, Limits, Reader, Writer};

/// The message an extension block belongs to (RFC 8446 §4.2 table: CH, SH,
/// HRR, EE, CT, CR, NST).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ExtensionContext {
    /// ClientHello.
    ClientHello,
    /// ServerHello (DTLS 1.3, or DTLS 1.2 where it carries the 1.2
    /// extensions).
    ServerHello,
    /// HelloRetryRequest (a ServerHello with the special random).
    HelloRetryRequest,
    /// EncryptedExtensions.
    EncryptedExtensions,
    /// A CertificateEntry in a DTLS 1.3 Certificate.
    Certificate,
    /// A DTLS 1.3 CertificateRequest.
    CertificateRequest,
    /// NewSessionTicket.
    NewSessionTicket,
}

/// `KeyShareEntry` (RFC 8446 §4.2.8). The key exchange value is opaque here;
/// [`KeyShareEntry::client_len_ok`] and [`KeyShareEntry::server_len_ok`]
/// check its length for the groups the crate knows, including the hybrid
/// groups of RFC 10024 §4.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KeyShareEntry<'a> {
    /// `group`.
    pub group: NamedGroup,
    /// `key_exchange<1..2^16-1>`.
    pub key_exchange: &'a [u8],
}

impl KeyShareEntry<'_> {
    /// False if the group is known and the share is not the length a client
    /// share for it must have (for X25519MLKEM768, 1216 bytes).
    pub fn client_len_ok(&self) -> bool {
        self.group
            .client_share_len()
            .is_none_or(|n| n == self.key_exchange.len())
    }

    /// False if the group is known and the share is not the length a server
    /// share for it must have (for X25519MLKEM768, 1120 bytes).
    pub fn server_len_ok(&self) -> bool {
        self.group
            .server_share_len()
            .is_none_or(|n| n == self.key_exchange.len())
    }
}

impl<'a> Decode<'a> for KeyShareEntry<'a> {
    fn decode(r: &mut Reader<'a>) -> Result<Self, DecodeError> {
        Ok(Self {
            group: NamedGroup::decode(r)?,
            key_exchange: r.opaque(LenPrefix::U16, 1, 0xffff)?,
        })
    }
}

impl Encode for KeyShareEntry<'_> {
    fn encode(&self, w: &mut Writer<'_>) -> Result<(), EncodeError> {
        self.group.encode(w)?;
        w.opaque(
            "KeyShareEntry.key_exchange",
            LenPrefix::U16,
            1,
            0xffff,
            self.key_exchange,
        )
    }
}

/// `ServerName` (RFC 6066 §3). Every name type starts with a 16-bit length,
/// so unknown types are kept as opaque bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ServerName<'a> {
    /// `name_type`; [`ServerName::HOST_NAME`] is the only one defined.
    pub name_type: u8,
    /// The name, `<1..2^16-1>`. For `host_name`, ASCII without a trailing dot.
    pub name: &'a [u8],
}

impl ServerName<'_> {
    /// `host_name(0)`.
    pub const HOST_NAME: u8 = 0;
}

impl<'a> Decode<'a> for ServerName<'a> {
    fn decode(r: &mut Reader<'a>) -> Result<Self, DecodeError> {
        Ok(Self {
            name_type: r.u8()?,
            name: r.opaque(LenPrefix::U16, 1, 0xffff)?,
        })
    }
}

impl Encode for ServerName<'_> {
    fn encode(&self, w: &mut Writer<'_>) -> Result<(), EncodeError> {
        w.u8(self.name_type)?;
        w.opaque("ServerName.name", LenPrefix::U16, 1, 0xffff, self.name)
    }
}

/// One extension, decoded according to its [`ExtensionContext`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Extension<'a> {
    /// `server_name` in a ClientHello: `ServerNameList` (RFC 6066 §3), at most
    /// one name per type.
    ServerName(List<'a, ServerName<'a>>),
    /// `server_name` with empty data, in a ServerHello (DTLS 1.2) or
    /// EncryptedExtensions (RFC 6066 §3).
    ServerNameAck,
    /// `supported_groups` (RFC 8446 §4.2.7, RFC 8422 §5.1.1), in a ClientHello
    /// or EncryptedExtensions.
    SupportedGroups(List<'a, NamedGroup>),
    /// `ec_point_formats` (RFC 8422 §5.1.2), DTLS 1.2 ClientHello and
    /// ServerHello.
    EcPointFormats(&'a [u8]),
    /// `signature_algorithms` (RFC 8446 §4.2.3), ClientHello and
    /// CertificateRequest.
    SignatureAlgorithms(List<'a, SignatureScheme>),
    /// `signature_algorithms_cert` (RFC 8446 §4.2.3), ClientHello and
    /// CertificateRequest.
    SignatureAlgorithmsCert(List<'a, SignatureScheme>),
    /// `application_layer_protocol_negotiation` (RFC 7301 §3.1). A server's
    /// list must hold exactly one name; that is checked by the handshake.
    Alpn(List<'a, ProtocolName<'a>>),
    /// `extended_master_secret` (RFC 7627 §5.1), empty, DTLS 1.2.
    ExtendedMasterSecret,
    /// `record_size_limit` (RFC 8449 §4), at least 64.
    RecordSizeLimit(u16),
    /// `renegotiation_info` (RFC 5746 §3.2), DTLS 1.2.
    RenegotiationInfo(&'a [u8]),
    /// `supported_versions` in a ClientHello (RFC 8446 §4.2.1).
    SupportedVersions(List<'a, ProtocolVersion>),
    /// `supported_versions` in a ServerHello or HelloRetryRequest.
    SelectedVersion(ProtocolVersion),
    /// `cookie` (RFC 8446 §4.2.2), ClientHello and HelloRetryRequest.
    Cookie(&'a [u8]),
    /// `certificate_authorities` (RFC 8446 §4.2.4), ClientHello and
    /// CertificateRequest.
    CertificateAuthorities(List<'a, DistinguishedName<'a>>),
    /// `key_share` in a ClientHello: `KeyShareClientHello` (RFC 8446 §4.2.8),
    /// at most one share per group.
    KeyShareClient(List<'a, KeyShareEntry<'a>>),
    /// `key_share` in a ServerHello: `KeyShareServerHello`.
    KeyShareServer(KeyShareEntry<'a>),
    /// `key_share` in a HelloRetryRequest: `KeyShareHelloRetryRequest`.
    KeyShareHelloRetryRequest(NamedGroup),
    /// Any other extension, kept as raw bytes.
    Unknown {
        /// `extension_type`.
        ext_type: ExtensionType,
        /// `extension_data`.
        data: &'a [u8],
    },
}

impl<'a> Extension<'a> {
    /// The extension's type.
    pub fn ext_type(&self) -> ExtensionType {
        match self {
            Self::ServerName(_) | Self::ServerNameAck => ExtensionType::SERVER_NAME,
            Self::SupportedGroups(_) => ExtensionType::SUPPORTED_GROUPS,
            Self::EcPointFormats(_) => ExtensionType::EC_POINT_FORMATS,
            Self::SignatureAlgorithms(_) => ExtensionType::SIGNATURE_ALGORITHMS,
            Self::SignatureAlgorithmsCert(_) => ExtensionType::SIGNATURE_ALGORITHMS_CERT,
            Self::Alpn(_) => ExtensionType::ALPN,
            Self::ExtendedMasterSecret => ExtensionType::EXTENDED_MASTER_SECRET,
            Self::RecordSizeLimit(_) => ExtensionType::RECORD_SIZE_LIMIT,
            Self::RenegotiationInfo(_) => ExtensionType::RENEGOTIATION_INFO,
            Self::SupportedVersions(_) | Self::SelectedVersion(_) => {
                ExtensionType::SUPPORTED_VERSIONS
            }
            Self::Cookie(_) => ExtensionType::COOKIE,
            Self::CertificateAuthorities(_) => ExtensionType::CERTIFICATE_AUTHORITIES,
            Self::KeyShareClient(_)
            | Self::KeyShareServer(_)
            | Self::KeyShareHelloRetryRequest(_) => ExtensionType::KEY_SHARE,
            Self::Unknown { ext_type, .. } => *ext_type,
        }
    }

    /// Decodes one `Extension` (type, then `extension_data<0..2^16-1>`).
    pub fn decode(r: &mut Reader<'a>, ctx: ExtensionContext) -> Result<Self, DecodeError> {
        let ext_type = ExtensionType::decode(r)?;
        let mut data = r.sub(LenPrefix::U16, 0, 0xffff)?;
        let ext = Self::decode_data(&mut data, ctx, ext_type)?;
        data.finish()?;
        Ok(ext)
    }

    fn decode_data(
        r: &mut Reader<'a>,
        ctx: ExtensionContext,
        ext_type: ExtensionType,
    ) -> Result<Self, DecodeError> {
        use ExtensionContext as C;
        use LenPrefix::{U8, U16};
        Ok(match (ext_type, ctx) {
            (ExtensionType::SERVER_NAME, C::ClientHello) => {
                let list = List::<ServerName<'_>>::decode_vec(r, U16, 1, 0xffff)?;
                let mut seen = [false; 256];
                for name in list.iter() {
                    match seen.get_mut(usize::from(name.name_type)) {
                        Some(true) => {
                            return Err(r.error(DecodeErrorKind::DuplicateEntry(u16::from(
                                name.name_type,
                            ))));
                        }
                        Some(slot) => *slot = true,
                        None => {}
                    }
                }
                Self::ServerName(list)
            }
            (ExtensionType::SERVER_NAME, C::ServerHello | C::EncryptedExtensions) => {
                Self::ServerNameAck
            }
            (ExtensionType::SUPPORTED_GROUPS, C::ClientHello | C::EncryptedExtensions) => {
                Self::SupportedGroups(List::decode_vec(r, U16, 2, 0xffff)?)
            }
            (ExtensionType::EC_POINT_FORMATS, C::ClientHello | C::ServerHello) => {
                Self::EcPointFormats(r.opaque(U8, 1, 0xff)?)
            }
            (ExtensionType::SIGNATURE_ALGORITHMS, C::ClientHello | C::CertificateRequest) => {
                Self::SignatureAlgorithms(List::decode_vec(r, U16, 2, 0xfffe)?)
            }
            (ExtensionType::SIGNATURE_ALGORITHMS_CERT, C::ClientHello | C::CertificateRequest) => {
                Self::SignatureAlgorithmsCert(List::decode_vec(r, U16, 2, 0xfffe)?)
            }
            (ExtensionType::ALPN, C::ClientHello | C::ServerHello | C::EncryptedExtensions) => {
                Self::Alpn(List::decode_vec(r, U16, 2, 0xffff)?)
            }
            (ExtensionType::EXTENDED_MASTER_SECRET, C::ClientHello | C::ServerHello) => {
                Self::ExtendedMasterSecret
            }
            (
                ExtensionType::RECORD_SIZE_LIMIT,
                C::ClientHello | C::ServerHello | C::EncryptedExtensions,
            ) => {
                let at = r.offset();
                let v = r.u16()?;
                if v < 64 {
                    return Err(DecodeError::new(
                        DecodeErrorKind::IllegalValue("record_size_limit"),
                        at,
                    ));
                }
                Self::RecordSizeLimit(v)
            }
            (ExtensionType::RENEGOTIATION_INFO, C::ClientHello | C::ServerHello) => {
                Self::RenegotiationInfo(r.opaque(U8, 0, 0xff)?)
            }
            (ExtensionType::SUPPORTED_VERSIONS, C::ClientHello) => {
                Self::SupportedVersions(List::decode_vec(r, U8, 2, 254)?)
            }
            (ExtensionType::SUPPORTED_VERSIONS, C::ServerHello | C::HelloRetryRequest) => {
                Self::SelectedVersion(ProtocolVersion::decode(r)?)
            }
            (ExtensionType::COOKIE, C::ClientHello | C::HelloRetryRequest) => {
                Self::Cookie(r.opaque(U16, 1, 0xffff)?)
            }
            (ExtensionType::CERTIFICATE_AUTHORITIES, C::ClientHello | C::CertificateRequest) => {
                Self::CertificateAuthorities(List::decode_vec(r, U16, 3, 0xffff)?)
            }
            (ExtensionType::KEY_SHARE, C::ClientHello) => {
                let at = r.offset();
                let list = List::<KeyShareEntry<'_>>::decode_vec(r, U16, 0, 0xffff)?;
                let max = r.limits().max_key_shares;
                let mut n = 0usize;
                for (i, share) in list.iter().enumerate() {
                    n = n.saturating_add(1);
                    if n > max {
                        return Err(DecodeError::new(
                            DecodeErrorKind::LimitExceeded {
                                limit: "max_key_shares",
                                max,
                            },
                            at,
                        ));
                    }
                    if list.iter().take(i).any(|s| s.group == share.group) {
                        return Err(DecodeError::new(
                            DecodeErrorKind::DuplicateEntry(share.group.0),
                            at,
                        ));
                    }
                }
                Self::KeyShareClient(list)
            }
            (ExtensionType::KEY_SHARE, C::ServerHello) => {
                Self::KeyShareServer(KeyShareEntry::decode(r)?)
            }
            (ExtensionType::KEY_SHARE, C::HelloRetryRequest) => {
                Self::KeyShareHelloRetryRequest(NamedGroup::decode(r)?)
            }
            _ => Self::Unknown {
                ext_type,
                data: r.rest(),
            },
        })
    }

    fn encode_data(&self, w: &mut Writer<'_>) -> Result<(), EncodeError> {
        use LenPrefix::{U8, U16};
        match self {
            Self::ServerName(list) => list.encode_vec(w, "server_name_list", U16, 1, 0xffff),
            Self::ServerNameAck | Self::ExtendedMasterSecret => Ok(()),
            Self::SupportedGroups(list) => list.encode_vec(w, "named_group_list", U16, 2, 0xffff),
            Self::EcPointFormats(f) => w.opaque("ec_point_format_list", U8, 1, 0xff, f),
            Self::SignatureAlgorithms(list) | Self::SignatureAlgorithmsCert(list) => {
                list.encode_vec(w, "supported_signature_algorithms", U16, 2, 0xfffe)
            }
            Self::Alpn(list) => list.encode_vec(w, "protocol_name_list", U16, 2, 0xffff),
            Self::RecordSizeLimit(v) => {
                if *v < 64 {
                    return Err(EncodeError::IllegalValue("record_size_limit"));
                }
                w.u16(*v)
            }
            Self::RenegotiationInfo(v) => w.opaque("renegotiated_connection", U8, 0, 0xff, v),
            Self::SupportedVersions(list) => list.encode_vec(w, "versions", U8, 2, 254),
            Self::SelectedVersion(v) => v.encode(w),
            Self::Cookie(c) => w.opaque("cookie", U16, 1, 0xffff, c),
            Self::CertificateAuthorities(list) => list.encode_vec(w, "authorities", U16, 3, 0xffff),
            Self::KeyShareClient(list) => list.encode_vec(w, "client_shares", U16, 0, 0xffff),
            Self::KeyShareServer(entry) => entry.encode(w),
            Self::KeyShareHelloRetryRequest(group) => group.encode(w),
            Self::Unknown { data, .. } => w.put(data),
        }
    }
}

impl Encode for Extension<'_> {
    fn encode(&self, w: &mut Writer<'_>) -> Result<(), EncodeError> {
        self.ext_type().encode(w)?;
        w.sub("extension_data", LenPrefix::U16, 0, 0xffff, |w| {
            self.encode_data(w)
        })
    }
}

/// An extension block, `Extension extensions<lo..hi>`, with no duplicate
/// types (RFC 8446 §4.2).
#[derive(Clone, Copy)]
pub struct Extensions<'a> {
    repr: Repr<'a>,
}

#[derive(Clone, Copy)]
enum Repr<'a> {
    Wire {
        bytes: &'a [u8],
        ctx: ExtensionContext,
    },
    Items(&'a [Extension<'a>]),
}

impl<'a> Extensions<'a> {
    /// An empty block.
    pub const EMPTY: Extensions<'static> = Extensions {
        repr: Repr::Items(&[]),
    };

    /// A block of caller-supplied extensions, for encoding.
    pub fn new(items: &'a [Extension<'a>]) -> Self {
        Self {
            repr: Repr::Items(items),
        }
    }

    /// Reads `Extension extensions<lo..hi>` with a two-byte length, decoding
    /// every extension in context `ctx`, rejecting duplicates and enforcing
    /// [`Limits::max_extensions`].
    pub fn decode(
        r: &mut Reader<'a>,
        ctx: ExtensionContext,
        lo: usize,
        hi: usize,
    ) -> Result<Self, DecodeError> {
        let at = r.offset();
        let mut sub = r.sub(LenPrefix::U16, lo, hi)?;
        let bytes = sub.clone().rest();
        let max = r.limits().max_extensions;
        let mut n = 0usize;
        while !sub.is_empty() {
            n = n.saturating_add(1);
            if n > max {
                return Err(DecodeError::new(
                    DecodeErrorKind::LimitExceeded {
                        limit: "max_extensions",
                        max,
                    },
                    at,
                ));
            }
            Extension::decode(&mut sub, ctx)?;
        }
        let types = || RawTypes(Reader::with_limits(bytes, Limits::NONE));
        for (i, t) in types().enumerate() {
            if types().take(i).any(|u| u == t) {
                return Err(DecodeError::new(DecodeErrorKind::DuplicateExtension(t), at));
            }
        }
        Ok(Self {
            repr: Repr::Wire { bytes, ctx },
        })
    }

    /// Writes the block with a two-byte length checked against `lo..=hi`.
    /// Fails on duplicate types.
    pub fn encode(&self, w: &mut Writer<'_>, lo: usize, hi: usize) -> Result<(), EncodeError> {
        match self.repr {
            Repr::Wire { bytes, .. } => w.opaque("extensions", LenPrefix::U16, lo, hi, bytes),
            Repr::Items(items) => {
                for (i, e) in items.iter().enumerate() {
                    let t = e.ext_type();
                    if items.iter().take(i).any(|p| p.ext_type() == t) {
                        return Err(EncodeError::DuplicateExtension(t.0));
                    }
                }
                w.sub("extensions", LenPrefix::U16, lo, hi, |w| {
                    items.iter().try_for_each(|e| e.encode(w))
                })
            }
        }
    }

    /// The extensions, in order.
    pub fn iter(&self) -> ExtensionsIter<'a> {
        match self.repr {
            Repr::Wire { bytes, ctx } => ExtensionsIter(IterRepr::Wire(
                Reader::with_limits(bytes, Limits::NONE),
                ctx,
            )),
            Repr::Items(items) => ExtensionsIter(IterRepr::Items(items.iter())),
        }
    }

    /// The extension of type `t`, if present.
    pub fn get(&self, t: ExtensionType) -> Option<Extension<'a>> {
        self.iter().find(|e| e.ext_type() == t)
    }

    /// True if an extension of type `t` is present.
    pub fn contains(&self, t: ExtensionType) -> bool {
        self.get(t).is_some()
    }

    /// Number of extensions.
    pub fn len(&self) -> usize {
        self.iter().count()
    }

    /// True if the block is empty.
    pub fn is_empty(&self) -> bool {
        match self.repr {
            Repr::Wire { bytes, .. } => bytes.is_empty(),
            Repr::Items(items) => items.is_empty(),
        }
    }
}

impl PartialEq for Extensions<'_> {
    fn eq(&self, other: &Self) -> bool {
        self.iter().eq(other.iter())
    }
}

impl Eq for Extensions<'_> {}

impl fmt::Debug for Extensions<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_list().entries(self.iter()).finish()
    }
}

/// Iterator over [`Extensions`].
#[derive(Clone, Debug)]
pub struct ExtensionsIter<'a>(IterRepr<'a>);

#[derive(Clone, Debug)]
enum IterRepr<'a> {
    Wire(Reader<'a>, ExtensionContext),
    Items(core::slice::Iter<'a, Extension<'a>>),
}

impl<'a> Iterator for ExtensionsIter<'a> {
    type Item = Extension<'a>;

    fn next(&mut self) -> Option<Extension<'a>> {
        match &mut self.0 {
            // Validated when the block was decoded; cannot fail.
            IterRepr::Wire(r, ctx) if !r.is_empty() => Extension::decode(r, *ctx).ok(),
            IterRepr::Wire(..) => None,
            IterRepr::Items(it) => it.next().copied(),
        }
    }
}

/// Walks the raw extension types of a validated block.
struct RawTypes<'a>(Reader<'a>);

impl Iterator for RawTypes<'_> {
    type Item = u16;

    fn next(&mut self) -> Option<u16> {
        if self.0.is_empty() {
            return None;
        }
        let t = self.0.u16().ok()?;
        self.0.opaque(LenPrefix::U16, 0, 0xffff).ok()?;
        Some(t)
    }
}
