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
//!
//! Encoding a block checks the same rules in reverse: every extension must
//! have the form that decoding would produce in the block's context
//! ([`Extension::belongs_in`]), so a block that encodes also decodes to the
//! same values.
//!
//! Adding a typed variant in a later version changes what used to decode as
//! [`Extension::Unknown`]; the changelog says so when it happens.

use core::fmt;

use crate::codec::codepoints::{ExtensionType, NamedGroup, ProtocolVersion, SignatureScheme};
use crate::codec::error::{DecodeError, DecodeErrorKind, EncodeError};
use crate::codec::list::{DistinguishedName, List, ProtocolName};
use crate::codec::wire::{Decode, Encode, LenPrefix, Reader, Seen16, Writer};

/// The message an extension block belongs to (RFC 8446 §4.2 table: CH, SH,
/// HRR, EE, CT, CR, NST).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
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
    #[cfg(feature = "unstable-internals")]
    pub fn client_len_ok(&self) -> bool {
        self.group
            .client_share_len()
            .is_none_or(|n| n == self.key_exchange.len())
    }

    /// False if the group is known and the share is not the length a server
    /// share for it must have (for X25519MLKEM768, 1120 bytes).
    #[cfg(feature = "unstable-internals")]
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

/// The typed forms, one per (type, context) pair in the table of
/// [`form`]. Decoding and the encode-time context check both use it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Form {
    ServerName,
    ServerNameAck,
    SupportedGroups,
    EcPointFormats,
    SignatureAlgorithms,
    SignatureAlgorithmsCert,
    Alpn,
    ExtendedMasterSecret,
    RecordSizeLimit,
    RenegotiationInfo,
    SupportedVersions,
    SelectedVersion,
    Cookie,
    CertificateAuthorities,
    KeyShareClient,
    KeyShareServer,
    KeyShareHelloRetryRequest,
}

/// The typed form of extension `t` in context `ctx`, or `None` if it is kept
/// raw there.
fn form(t: ExtensionType, ctx: ExtensionContext) -> Option<Form> {
    use ExtensionContext as C;
    use ExtensionType as T;
    Some(match (t, ctx) {
        (T::SERVER_NAME, C::ClientHello) => Form::ServerName,
        (T::SERVER_NAME, C::ServerHello | C::EncryptedExtensions) => Form::ServerNameAck,
        (T::SUPPORTED_GROUPS, C::ClientHello | C::EncryptedExtensions) => Form::SupportedGroups,
        (T::EC_POINT_FORMATS, C::ClientHello | C::ServerHello) => Form::EcPointFormats,
        (T::SIGNATURE_ALGORITHMS, C::ClientHello | C::CertificateRequest) => {
            Form::SignatureAlgorithms
        }
        (T::SIGNATURE_ALGORITHMS_CERT, C::ClientHello | C::CertificateRequest) => {
            Form::SignatureAlgorithmsCert
        }
        (T::ALPN, C::ClientHello | C::ServerHello | C::EncryptedExtensions) => Form::Alpn,
        (T::EXTENDED_MASTER_SECRET, C::ClientHello | C::ServerHello) => Form::ExtendedMasterSecret,
        (T::RECORD_SIZE_LIMIT, C::ClientHello | C::ServerHello | C::EncryptedExtensions) => {
            Form::RecordSizeLimit
        }
        (T::RENEGOTIATION_INFO, C::ClientHello | C::ServerHello) => Form::RenegotiationInfo,
        (T::SUPPORTED_VERSIONS, C::ClientHello) => Form::SupportedVersions,
        (T::SUPPORTED_VERSIONS, C::ServerHello | C::HelloRetryRequest) => Form::SelectedVersion,
        (T::COOKIE, C::ClientHello | C::HelloRetryRequest) => Form::Cookie,
        (T::CERTIFICATE_AUTHORITIES, C::ClientHello | C::CertificateRequest) => {
            Form::CertificateAuthorities
        }
        (T::KEY_SHARE, C::ClientHello) => Form::KeyShareClient,
        (T::KEY_SHARE, C::ServerHello) => Form::KeyShareServer,
        (T::KEY_SHARE, C::HelloRetryRequest) => Form::KeyShareHelloRetryRequest,
        _ => return None,
    })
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

    fn form(&self) -> Option<Form> {
        Some(match self {
            Self::ServerName(_) => Form::ServerName,
            Self::ServerNameAck => Form::ServerNameAck,
            Self::SupportedGroups(_) => Form::SupportedGroups,
            Self::EcPointFormats(_) => Form::EcPointFormats,
            Self::SignatureAlgorithms(_) => Form::SignatureAlgorithms,
            Self::SignatureAlgorithmsCert(_) => Form::SignatureAlgorithmsCert,
            Self::Alpn(_) => Form::Alpn,
            Self::ExtendedMasterSecret => Form::ExtendedMasterSecret,
            Self::RecordSizeLimit(_) => Form::RecordSizeLimit,
            Self::RenegotiationInfo(_) => Form::RenegotiationInfo,
            Self::SupportedVersions(_) => Form::SupportedVersions,
            Self::SelectedVersion(_) => Form::SelectedVersion,
            Self::Cookie(_) => Form::Cookie,
            Self::CertificateAuthorities(_) => Form::CertificateAuthorities,
            Self::KeyShareClient(_) => Form::KeyShareClient,
            Self::KeyShareServer(_) => Form::KeyShareServer,
            Self::KeyShareHelloRetryRequest(_) => Form::KeyShareHelloRetryRequest,
            Self::Unknown { .. } => return None,
        })
    }

    /// True if decoding this extension in a message of context `ctx` gives
    /// back this same form: a typed variant only where the table in this
    /// module defines it, and `Unknown` only for types that have no typed
    /// form there.
    pub fn belongs_in(&self, ctx: ExtensionContext) -> bool {
        form(self.ext_type(), ctx) == self.form()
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
        use LenPrefix::{U8, U16};
        let Some(f) = form(ext_type, ctx) else {
            return Ok(Self::Unknown {
                ext_type,
                data: r.rest(),
            });
        };
        // Offset of the vector a duplicate is reported against.
        let at = r.offset();
        Ok(match f {
            Form::ServerName => {
                let list = List::<ServerName<'_>>::decode_vec(r, U16, 1, 0xffff)?;
                if !r.is_trusted() {
                    let mut seen = [false; 256];
                    for name in list.iter() {
                        if let Some(slot) = seen.get_mut(usize::from(name.name_type)) {
                            if *slot {
                                let k = DecodeErrorKind::DuplicateEntry(u16::from(name.name_type));
                                return Err(DecodeError::new(k, at));
                            }
                            *slot = true;
                        }
                    }
                }
                Self::ServerName(list)
            }
            Form::ServerNameAck => Self::ServerNameAck,
            Form::SupportedGroups => Self::SupportedGroups(List::decode_vec(r, U16, 2, 0xffff)?),
            Form::EcPointFormats => Self::EcPointFormats(r.opaque(U8, 1, 0xff)?),
            Form::SignatureAlgorithms => {
                Self::SignatureAlgorithms(List::decode_vec(r, U16, 2, 0xfffe)?)
            }
            Form::SignatureAlgorithmsCert => {
                Self::SignatureAlgorithmsCert(List::decode_vec(r, U16, 2, 0xfffe)?)
            }
            Form::Alpn => Self::Alpn(List::decode_vec(r, U16, 2, 0xffff)?),
            Form::ExtendedMasterSecret => Self::ExtendedMasterSecret,
            Form::RecordSizeLimit => {
                let v = r.u16()?;
                if v < 64 {
                    let k = DecodeErrorKind::IllegalValue("record_size_limit");
                    return Err(DecodeError::new(k, at));
                }
                Self::RecordSizeLimit(v)
            }
            Form::RenegotiationInfo => Self::RenegotiationInfo(r.opaque(U8, 0, 0xff)?),
            Form::SupportedVersions => Self::SupportedVersions(List::decode_vec(r, U8, 2, 254)?),
            Form::SelectedVersion => Self::SelectedVersion(ProtocolVersion::decode(r)?),
            Form::Cookie => Self::Cookie(r.opaque(U16, 1, 0xffff)?),
            Form::CertificateAuthorities => {
                Self::CertificateAuthorities(List::decode_vec(r, U16, 3, 0xffff)?)
            }
            Form::KeyShareClient => {
                let list = List::<KeyShareEntry<'_>>::decode_vec(r, U16, 0, 0xffff)?;
                if !r.is_trusted() {
                    let max = r.limits().max_key_shares;
                    if list.len() > max {
                        let k = DecodeErrorKind::LimitExceeded {
                            limit: "max_key_shares",
                            max,
                        };
                        return Err(DecodeError::new(k, at));
                    }
                    let mut seen = Seen16::new();
                    for share in list.iter() {
                        if !seen.insert(share.group.0) {
                            let k = DecodeErrorKind::DuplicateEntry(share.group.0);
                            return Err(DecodeError::new(k, at));
                        }
                    }
                }
                Self::KeyShareClient(list)
            }
            Form::KeyShareServer => Self::KeyShareServer(KeyShareEntry::decode(r)?),
            Form::KeyShareHelloRetryRequest => {
                Self::KeyShareHelloRetryRequest(NamedGroup::decode(r)?)
            }
        })
    }

    /// The rules decoding enforces on the contents, checked before encoding.
    fn check_entries(&self) -> Result<(), EncodeError> {
        match self {
            Self::ServerName(list) => {
                let mut seen = [false; 256];
                for name in list.iter() {
                    if let Some(slot) = seen.get_mut(usize::from(name.name_type)) {
                        if *slot {
                            return Err(EncodeError::DuplicateEntry(u16::from(name.name_type)));
                        }
                        *slot = true;
                    }
                }
            }
            Self::KeyShareClient(list) => {
                let mut seen = Seen16::new();
                for share in list.iter() {
                    if !seen.insert(share.group.0) {
                        return Err(EncodeError::DuplicateEntry(share.group.0));
                    }
                }
            }
            Self::RecordSizeLimit(v) if *v < 64 => {
                return Err(EncodeError::IllegalValue("record_size_limit"));
            }
            _ => {}
        }
        Ok(())
    }

    fn encode_data(&self, w: &mut Writer<'_>) -> Result<(), EncodeError> {
        use LenPrefix::{U8, U16};
        self.check_entries()?;
        match self {
            Self::ServerName(list) => list.encode_vec(w, "server_name_list", U16, 1, 0xffff),
            Self::ServerNameAck | Self::ExtendedMasterSecret => Ok(()),
            Self::SupportedGroups(list) => list.encode_vec(w, "named_group_list", U16, 2, 0xffff),
            Self::EcPointFormats(f) => w.opaque("ec_point_format_list", U8, 1, 0xff, f),
            Self::SignatureAlgorithms(list) | Self::SignatureAlgorithmsCert(list) => {
                list.encode_vec(w, "supported_signature_algorithms", U16, 2, 0xfffe)
            }
            Self::Alpn(list) => list.encode_vec(w, "protocol_name_list", U16, 2, 0xffff),
            Self::RecordSizeLimit(v) => w.u16(*v),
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
    /// Writes one extension. The rules on its contents are checked
    /// (duplicate key share groups or server name types, the minimum record
    /// size limit); whether it belongs in a message is checked by
    /// [`Extensions::encode`], which knows the context.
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
        count: usize,
    },
    Items(&'a [Extension<'a>]),
}

impl<'a> Extensions<'a> {
    /// An empty block.
    pub const EMPTY: Extensions<'static> = Extensions {
        repr: Repr::Items(&[]),
    };

    /// A block of caller-supplied extensions, for encoding.
    pub const fn new(items: &'a [Extension<'a>]) -> Self {
        Self {
            repr: Repr::Items(items),
        }
    }

    /// Reads `Extension extensions<lo..hi>` with a two-byte length, decoding
    /// every extension in context `ctx`, rejecting duplicates and enforcing
    /// [`Limits::max_extensions`](crate::codec::Limits::max_extensions). A
    /// duplicate is reported at the offset of the block.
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
        let check = !r.is_trusted();
        let mut seen = check.then(Seen16::new);
        let mut count = 0usize;
        while !sub.is_empty() {
            count = count.saturating_add(1);
            if check && count > max {
                let k = DecodeErrorKind::LimitExceeded {
                    limit: "max_extensions",
                    max,
                };
                return Err(DecodeError::new(k, at));
            }
            let ext = Extension::decode(&mut sub, ctx)?;
            if seen.as_mut().is_some_and(|s| !s.insert(ext.ext_type().0)) {
                let k = DecodeErrorKind::DuplicateExtension(ext.ext_type().0);
                return Err(DecodeError::new(k, at));
            }
        }
        Ok(Self {
            repr: Repr::Wire { bytes, ctx, count },
        })
    }

    /// Writes the block for a message of context `ctx`, with a two-byte
    /// length checked against `lo..=hi`. Fails on duplicate types and on
    /// extensions that do not [belong](Extension::belongs_in) in `ctx`.
    pub fn encode(
        &self,
        w: &mut Writer<'_>,
        ctx: ExtensionContext,
        lo: usize,
        hi: usize,
    ) -> Result<(), EncodeError> {
        match self.repr {
            Repr::Wire { bytes, ctx: c, .. } if c == ctx => {
                w.opaque("extensions", LenPrefix::U16, lo, hi, bytes)
            }
            _ => {
                let mut seen = Seen16::new();
                for e in self.iter() {
                    let t = e.ext_type().0;
                    if !seen.insert(t) {
                        return Err(EncodeError::DuplicateExtension(t));
                    }
                    if !e.belongs_in(ctx) {
                        return Err(EncodeError::WrongContext(t));
                    }
                }
                w.sub("extensions", LenPrefix::U16, lo, hi, |w| {
                    self.iter().try_for_each(|e| e.encode(w))
                })
            }
        }
    }

    /// The extensions, in order.
    pub fn iter(&self) -> ExtensionsIter<'a> {
        match self.repr {
            Repr::Wire { bytes, ctx, .. } => {
                ExtensionsIter(IterRepr::Wire(Reader::trusted(bytes), ctx))
            }
            Repr::Items(items) => ExtensionsIter(IterRepr::Items(items.iter())),
        }
    }

    /// The extension of type `t`, if present. Only that extension is
    /// decoded.
    pub fn get(&self, t: ExtensionType) -> Option<Extension<'a>> {
        match self.repr {
            Repr::Wire { bytes, ctx, .. } => {
                let mut r = Reader::trusted(bytes);
                while !r.is_empty() {
                    let mut at = r.clone();
                    let this = r.u16().ok()?;
                    r.opaque(LenPrefix::U16, 0, 0xffff).ok()?;
                    if this == t.0 {
                        return Extension::decode(&mut at, ctx).ok();
                    }
                }
                None
            }
            Repr::Items(items) => items.iter().find(|e| e.ext_type() == t).copied(),
        }
    }

    /// True if an extension of type `t` is present.
    #[cfg(feature = "unstable-internals")]
    pub fn contains(&self, t: ExtensionType) -> bool {
        self.get(t).is_some()
    }

    /// Number of extensions.
    pub fn len(&self) -> usize {
        match self.repr {
            Repr::Wire { count, .. } => count,
            Repr::Items(items) => items.len(),
        }
    }

    /// True if the block is empty.
    #[cfg(feature = "unstable-internals")]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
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
