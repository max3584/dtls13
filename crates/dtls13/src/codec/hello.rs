//! ClientHello, ServerHello (and HelloRetryRequest), HelloVerifyRequest.

use crate::codec::codepoints::{CipherSuite, ProtocolVersion};
use crate::codec::error::{DecodeError, EncodeError};
#[cfg(feature = "unstable-internals")]
use crate::codec::extension::KeyShareEntry;
use crate::codec::extension::{ExtensionContext, Extensions};
use crate::codec::list::List;
use crate::codec::wire::{Decode, Encode, LenPrefix, Reader, Writer};
#[cfg(any(all(test, feature = "aws-lc-rs"), feature = "unstable-internals"))]
use crate::codec::{
    ExtensionType,
    extension::{Extension, ServerName},
};

/// The `random` of a ServerHello that makes it a HelloRetryRequest: the
/// SHA-256 of "HelloRetryRequest" (RFC 8446 §4.1.3).
pub const HELLO_RETRY_REQUEST_RANDOM: [u8; 32] = [
    0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91,
    0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c,
];

/// The last 8 bytes of ServerHello.random when a server that supports DTLS
/// 1.3 negotiates DTLS 1.2 (RFC 8446 §4.1.3, applied to DTLS by RFC 9147
/// §5.3).
pub const DOWNGRADE_SENTINEL_DTLS12: [u8; 8] = [0x44, 0x4f, 0x57, 0x4e, 0x47, 0x52, 0x44, 0x01];

/// The DTLS ClientHello, the same layout for DTLS 1.2 (RFC 6347 §4.2.1)
/// and DTLS 1.3 (RFC 9147 §5.3).
///
/// Bounds that depend on the version are left to the handshake layer: DTLS
/// 1.3 requires extensions (at least 8 bytes) and an empty `cookie`; DTLS 1.2
/// allows the extension block to be absent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ClientHello<'a> {
    /// `legacy_version` (DTLS 1.3) or `client_version` (DTLS 1.2).
    pub legacy_version: ProtocolVersion,
    /// `random`.
    pub random: [u8; 32],
    /// `legacy_session_id<0..32>`.
    pub legacy_session_id: &'a [u8],
    /// `cookie<0..2^8-1>` (`legacy_cookie` in DTLS 1.3).
    pub cookie: &'a [u8],
    /// `cipher_suites<2..2^16-2>`.
    pub cipher_suites: List<'a, CipherSuite>,
    /// `compression_methods<1..2^8-1>`.
    pub compression_methods: &'a [u8],
    /// `extensions<0..2^16-1>`; `None` when the block is absent (DTLS 1.2).
    pub extensions: Option<Extensions<'a>>,
}

impl<'a> ClientHello<'a> {
    /// The extension block, empty if absent.
    pub fn extensions(&self) -> Extensions<'a> {
        self.extensions.unwrap_or(Extensions::EMPTY)
    }

    /// The `host_name` from `server_name` (RFC 6066 §3), if present.
    #[cfg(any(all(test, feature = "aws-lc-rs"), feature = "unstable-internals"))]
    pub fn server_name(&self) -> Option<&'a [u8]> {
        match self.extensions().get(ExtensionType::SERVER_NAME)? {
            Extension::ServerName(list) => list
                .iter()
                .find(|n| n.name_type == ServerName::HOST_NAME)
                .map(|n| n.name),
            _ => None,
        }
    }

    /// The versions from `supported_versions` (RFC 8446 §4.2.1), if present.
    #[cfg(any(all(test, feature = "aws-lc-rs"), feature = "unstable-internals"))]
    pub fn supported_versions(&self) -> Option<List<'a, ProtocolVersion>> {
        match self.extensions().get(ExtensionType::SUPPORTED_VERSIONS)? {
            Extension::SupportedVersions(list) => Some(list),
            _ => None,
        }
    }

    /// True if `supported_versions` offers DTLS 1.3.
    #[cfg(any(all(test, feature = "aws-lc-rs"), feature = "unstable-internals"))]
    pub fn offers_dtls13(&self) -> bool {
        self.supported_versions()
            .is_some_and(|v| v.contains(&ProtocolVersion::DTLS1_3))
    }

    /// The shares from `key_share` (RFC 8446 §4.2.8), if present.
    #[cfg(feature = "unstable-internals")]
    pub fn key_shares(&self) -> Option<List<'a, KeyShareEntry<'a>>> {
        match self.extensions().get(ExtensionType::KEY_SHARE)? {
            Extension::KeyShareClient(list) => Some(list),
            _ => None,
        }
    }
}

impl<'a> Decode<'a> for ClientHello<'a> {
    fn decode(r: &mut Reader<'a>) -> Result<Self, DecodeError> {
        Ok(Self {
            legacy_version: ProtocolVersion::decode(r)?,
            random: r.array()?,
            legacy_session_id: r.opaque(LenPrefix::U8, 0, 32)?,
            cookie: r.opaque(LenPrefix::U8, 0, 0xff)?,
            cipher_suites: List::decode_vec(r, LenPrefix::U16, 2, 0xfffe)?,
            compression_methods: r.opaque(LenPrefix::U8, 1, 0xff)?,
            extensions: if r.is_empty() {
                None
            } else {
                Some(Extensions::decode(
                    r,
                    ExtensionContext::ClientHello,
                    0,
                    0xffff,
                )?)
            },
        })
    }
}

impl Encode for ClientHello<'_> {
    fn encode(&self, w: &mut Writer<'_>) -> Result<(), EncodeError> {
        self.legacy_version.encode(w)?;
        w.put(&self.random)?;
        w.opaque(
            "legacy_session_id",
            LenPrefix::U8,
            0,
            32,
            self.legacy_session_id,
        )?;
        w.opaque("cookie", LenPrefix::U8, 0, 0xff, self.cookie)?;
        self.cipher_suites
            .encode_vec(w, "cipher_suites", LenPrefix::U16, 2, 0xfffe)?;
        w.opaque(
            "compression_methods",
            LenPrefix::U8,
            1,
            0xff,
            self.compression_methods,
        )?;
        match &self.extensions {
            Some(e) => e.encode(w, ExtensionContext::ClientHello, 0, 0xffff),
            None => Ok(()),
        }
    }
}

/// ServerHello: DTLS 1.3 (RFC 9147 §5.4, RFC 8446 §4.1.3), DTLS 1.2 (RFC
/// 5246 §7.4.1.3), and the HelloRetryRequest (RFC 8446 §4.1.4), which is a
/// ServerHello whose `random` is [`HELLO_RETRY_REQUEST_RANDOM`]. Its
/// extensions are decoded in the HelloRetryRequest context.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ServerHello<'a> {
    /// `legacy_version` (DTLS 1.3, always DTLS 1.2) or `server_version`.
    pub legacy_version: ProtocolVersion,
    /// `random`.
    pub random: [u8; 32],
    /// `legacy_session_id_echo<0..32>`.
    pub legacy_session_id_echo: &'a [u8],
    /// `cipher_suite`.
    pub cipher_suite: CipherSuite,
    /// `legacy_compression_method`.
    pub legacy_compression_method: u8,
    /// `extensions`; `None` when absent (DTLS 1.2 only).
    pub extensions: Option<Extensions<'a>>,
}

impl<'a> ServerHello<'a> {
    /// True if this is a HelloRetryRequest.
    pub fn is_hello_retry_request(&self) -> bool {
        self.random == HELLO_RETRY_REQUEST_RANDOM
    }

    /// The context its extensions are read and written in: HelloRetryRequest
    /// or ServerHello, by the random.
    pub fn extension_context(&self) -> ExtensionContext {
        if self.is_hello_retry_request() {
            ExtensionContext::HelloRetryRequest
        } else {
            ExtensionContext::ServerHello
        }
    }

    /// The extension block, empty if absent.
    pub fn extensions(&self) -> Extensions<'a> {
        self.extensions.unwrap_or(Extensions::EMPTY)
    }

    /// The version from `supported_versions`, if present.
    #[cfg(feature = "unstable-internals")]
    pub fn selected_version(&self) -> Option<ProtocolVersion> {
        match self.extensions().get(ExtensionType::SUPPORTED_VERSIONS)? {
            Extension::SelectedVersion(v) => Some(v),
            _ => None,
        }
    }
}

impl<'a> Decode<'a> for ServerHello<'a> {
    fn decode(r: &mut Reader<'a>) -> Result<Self, DecodeError> {
        let legacy_version = ProtocolVersion::decode(r)?;
        let random = r.array()?;
        let ctx = if random == HELLO_RETRY_REQUEST_RANDOM {
            ExtensionContext::HelloRetryRequest
        } else {
            ExtensionContext::ServerHello
        };
        Ok(Self {
            legacy_version,
            random,
            legacy_session_id_echo: r.opaque(LenPrefix::U8, 0, 32)?,
            cipher_suite: CipherSuite::decode(r)?,
            legacy_compression_method: r.u8()?,
            extensions: if r.is_empty() {
                None
            } else {
                Some(Extensions::decode(r, ctx, 0, 0xffff)?)
            },
        })
    }
}

impl Encode for ServerHello<'_> {
    fn encode(&self, w: &mut Writer<'_>) -> Result<(), EncodeError> {
        self.legacy_version.encode(w)?;
        w.put(&self.random)?;
        w.opaque(
            "legacy_session_id_echo",
            LenPrefix::U8,
            0,
            32,
            self.legacy_session_id_echo,
        )?;
        self.cipher_suite.encode(w)?;
        w.u8(self.legacy_compression_method)?;
        match &self.extensions {
            Some(e) => e.encode(w, self.extension_context(), 0, 0xffff),
            None => Ok(()),
        }
    }
}

/// HelloVerifyRequest, DTLS 1.2 only (RFC 6347 §4.2.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HelloVerifyRequest<'a> {
    /// `server_version`.
    pub server_version: ProtocolVersion,
    /// `cookie<0..2^8-1>`.
    pub cookie: &'a [u8],
}

impl<'a> Decode<'a> for HelloVerifyRequest<'a> {
    fn decode(r: &mut Reader<'a>) -> Result<Self, DecodeError> {
        Ok(Self {
            server_version: ProtocolVersion::decode(r)?,
            cookie: r.opaque(LenPrefix::U8, 0, 0xff)?,
        })
    }
}

impl Encode for HelloVerifyRequest<'_> {
    fn encode(&self, w: &mut Writer<'_>) -> Result<(), EncodeError> {
        self.server_version.encode(w)?;
        w.opaque("cookie", LenPrefix::U8, 0, 0xff, self.cookie)
    }
}
