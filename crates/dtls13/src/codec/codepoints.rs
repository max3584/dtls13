//! Code points as newtypes.
//!
//! They are not enums, so unknown and GREASE values (RFC 8701) decode and
//! re-encode unchanged. `Debug` prints the name of known values.

use core::fmt;

use crate::codec::error::{DecodeError, EncodeError};
use crate::codec::wire::{Decode, Encode, Reader, Writer};

macro_rules! codepoint {
    (
        $(#[$meta:meta])*
        $name:ident($int:ty) via $read:ident {
            $( $(#[$cmeta:meta])* $cname:ident = $value:expr => $iana:literal, )*
        }
    ) => {
        $(#[$meta])*
        #[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
        pub struct $name(pub $int);

        impl $name {
            $( $(#[$cmeta])* pub const $cname: Self = Self($value); )*

            /// The name of this value in the IANA TLS registries (for
            /// example `X25519MLKEM768`, `key_share`, `close_notify`), if
            /// it is one the crate knows. The `_RESERVED` suffix that
            /// marks the values TLS 1.3 no longer uses is left out, as
            /// DTLS 1.2 still uses them (`hello_verify_request`).
            /// `ProtocolVersion` and `AlertLevel` have no registry:
            /// `DTLS 1.2`, `fatal`. `Debug` prints this name.
            pub fn name(self) -> Option<&'static str> {
                match self {
                    $( Self::$cname => Some($iana), )*
                    _ => None,
                }
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                match self.name() {
                    Some(n) => write!(f, "{}({})", stringify!($name), n),
                    None => write!(f, "{}({:#x})", stringify!($name), self.0),
                }
            }
        }

        impl<'a> Decode<'a> for $name {
            fn decode(r: &mut Reader<'a>) -> Result<Self, DecodeError> {
                r.$read().map(Self)
            }
        }

        impl Encode for $name {
            fn encode(&self, w: &mut Writer<'_>) -> Result<(), EncodeError> {
                w.$read(self.0)
            }
        }
    };
}

codepoint! {
    /// `ContentType` (RFC 8446 §B.1, RFC 9147 §4.1, RFC 9146 §4).
    ContentType(u8) via u8 {
        /// `change_cipher_spec(20)`, DTLS 1.2 only.
        CHANGE_CIPHER_SPEC = 20 => "change_cipher_spec",
        /// `alert(21)`.
        ALERT = 21 => "alert",
        /// `handshake(22)`.
        HANDSHAKE = 22 => "handshake",
        /// `application_data(23)`.
        APPLICATION_DATA = 23 => "application_data",
        /// `heartbeat(24)` (RFC 6520).
        HEARTBEAT = 24 => "heartbeat",
        /// `tls12_cid(25)` (RFC 9146 §4).
        TLS12_CID = 25 => "tls12_cid",
        /// `ack(26)` (RFC 9147 §7), registered as `ACK`.
        ACK = 26 => "ACK",
    }
}

codepoint! {
    /// `ProtocolVersion` as it appears on the wire and in
    /// `supported_versions` (RFC 9147 §5.3).
    ProtocolVersion(u16) via u16 {
        /// DTLS 1.0, `{254, 255}`; still used in the initial ClientHello
        /// record and in HelloVerifyRequest (RFC 6347 §4.2.1).
        DTLS1_0 = 0xfeff => "DTLS 1.0",
        /// DTLS 1.2, `{254, 253}`.
        DTLS1_2 = 0xfefd => "DTLS 1.2",
        /// DTLS 1.3, `0xfefc` (in `supported_versions` only).
        DTLS1_3 = 0xfefc => "DTLS 1.3",
    }
}

codepoint! {
    /// `HandshakeType` (RFC 9147 §5.2 and Appendix A.2, RFC 6347 §4.3.2).
    HandshakeType(u8) via u8 {
        /// `hello_request(0)`, DTLS 1.2.
        HELLO_REQUEST = 0 => "hello_request",
        /// `client_hello(1)`.
        CLIENT_HELLO = 1 => "client_hello",
        /// `server_hello(2)`; also HelloRetryRequest in DTLS 1.3.
        SERVER_HELLO = 2 => "server_hello",
        /// `hello_verify_request(3)`, DTLS 1.2.
        HELLO_VERIFY_REQUEST = 3 => "hello_verify_request",
        /// `new_session_ticket(4)`.
        NEW_SESSION_TICKET = 4 => "new_session_ticket",
        /// `end_of_early_data(5)`; never on the wire in DTLS 1.3 (RFC 9147 §5.6).
        END_OF_EARLY_DATA = 5 => "end_of_early_data",
        /// `encrypted_extensions(8)`.
        ENCRYPTED_EXTENSIONS = 8 => "encrypted_extensions",
        /// `request_connection_id(9)` (RFC 9147 §9).
        REQUEST_CONNECTION_ID = 9 => "request_connection_id",
        /// `new_connection_id(10)` (RFC 9147 §9).
        NEW_CONNECTION_ID = 10 => "new_connection_id",
        /// `certificate(11)`.
        CERTIFICATE = 11 => "certificate",
        /// `server_key_exchange(12)`, DTLS 1.2.
        SERVER_KEY_EXCHANGE = 12 => "server_key_exchange",
        /// `certificate_request(13)`.
        CERTIFICATE_REQUEST = 13 => "certificate_request",
        /// `server_hello_done(14)`, DTLS 1.2.
        SERVER_HELLO_DONE = 14 => "server_hello_done",
        /// `certificate_verify(15)`.
        CERTIFICATE_VERIFY = 15 => "certificate_verify",
        /// `client_key_exchange(16)`, DTLS 1.2.
        CLIENT_KEY_EXCHANGE = 16 => "client_key_exchange",
        /// `finished(20)`.
        FINISHED = 20 => "finished",
        /// `key_update(24)`.
        KEY_UPDATE = 24 => "key_update",
        /// `message_hash(254)`; only in the transcript (RFC 8446 §4.4.1).
        MESSAGE_HASH = 254 => "message_hash",
    }
}

codepoint! {
    /// `AlertLevel` (RFC 8446 §6).
    AlertLevel(u8) via u8 {
        /// `warning(1)`.
        WARNING = 1 => "warning",
        /// `fatal(2)`.
        FATAL = 2 => "fatal",
    }
}

codepoint! {
    /// `AlertDescription` (RFC 8446 §6 and §B.2, RFC 5246 §7.2, RFC 9147 §14).
    AlertDescription(u8) via u8 {
        /// `close_notify(0)`.
        CLOSE_NOTIFY = 0 => "close_notify",
        /// `unexpected_message(10)`.
        UNEXPECTED_MESSAGE = 10 => "unexpected_message",
        /// `bad_record_mac(20)`.
        BAD_RECORD_MAC = 20 => "bad_record_mac",
        /// `record_overflow(22)`.
        RECORD_OVERFLOW = 22 => "record_overflow",
        /// `handshake_failure(40)`.
        HANDSHAKE_FAILURE = 40 => "handshake_failure",
        /// `bad_certificate(42)`.
        BAD_CERTIFICATE = 42 => "bad_certificate",
        /// `unsupported_certificate(43)`.
        UNSUPPORTED_CERTIFICATE = 43 => "unsupported_certificate",
        /// `certificate_revoked(44)`.
        CERTIFICATE_REVOKED = 44 => "certificate_revoked",
        /// `certificate_expired(45)`.
        CERTIFICATE_EXPIRED = 45 => "certificate_expired",
        /// `certificate_unknown(46)`.
        CERTIFICATE_UNKNOWN = 46 => "certificate_unknown",
        /// `illegal_parameter(47)`.
        ILLEGAL_PARAMETER = 47 => "illegal_parameter",
        /// `unknown_ca(48)`.
        UNKNOWN_CA = 48 => "unknown_ca",
        /// `access_denied(49)`.
        ACCESS_DENIED = 49 => "access_denied",
        /// `decode_error(50)`.
        DECODE_ERROR = 50 => "decode_error",
        /// `decrypt_error(51)`.
        DECRYPT_ERROR = 51 => "decrypt_error",
        /// `too_many_cids_requested(52)` (RFC 9147 §14).
        TOO_MANY_CIDS_REQUESTED = 52 => "too_many_cids_requested",
        /// `protocol_version(70)`.
        PROTOCOL_VERSION = 70 => "protocol_version",
        /// `insufficient_security(71)`.
        INSUFFICIENT_SECURITY = 71 => "insufficient_security",
        /// `internal_error(80)`.
        INTERNAL_ERROR = 80 => "internal_error",
        /// `inappropriate_fallback(86)`.
        INAPPROPRIATE_FALLBACK = 86 => "inappropriate_fallback",
        /// `user_canceled(90)`.
        USER_CANCELED = 90 => "user_canceled",
        /// `no_renegotiation(100)`, DTLS 1.2 (RFC 5246 §7.2.2).
        NO_RENEGOTIATION = 100 => "no_renegotiation",
        /// `missing_extension(109)`.
        MISSING_EXTENSION = 109 => "missing_extension",
        /// `unsupported_extension(110)`.
        UNSUPPORTED_EXTENSION = 110 => "unsupported_extension",
        /// `unrecognized_name(112)`.
        UNRECOGNIZED_NAME = 112 => "unrecognized_name",
        /// `bad_certificate_status_response(113)`.
        BAD_CERTIFICATE_STATUS_RESPONSE = 113 => "bad_certificate_status_response",
        /// `unknown_psk_identity(115)`.
        UNKNOWN_PSK_IDENTITY = 115 => "unknown_psk_identity",
        /// `certificate_required(116)`.
        CERTIFICATE_REQUIRED = 116 => "certificate_required",
        /// `no_application_protocol(120)`.
        NO_APPLICATION_PROTOCOL = 120 => "no_application_protocol",
    }
}

codepoint! {
    /// `CipherSuite` (RFC 8446 §B.4, RFC 5289, RFC 7905).
    CipherSuite(u16) via u16 {
        /// `TLS_AES_128_GCM_SHA256`.
        TLS_AES_128_GCM_SHA256 = 0x1301 => "TLS_AES_128_GCM_SHA256",
        /// `TLS_AES_256_GCM_SHA384`.
        TLS_AES_256_GCM_SHA384 = 0x1302 => "TLS_AES_256_GCM_SHA384",
        /// `TLS_CHACHA20_POLY1305_SHA256`.
        TLS_CHACHA20_POLY1305_SHA256 = 0x1303 => "TLS_CHACHA20_POLY1305_SHA256",
        /// `TLS_AES_128_CCM_SHA256`.
        TLS_AES_128_CCM_SHA256 = 0x1304 => "TLS_AES_128_CCM_SHA256",
        /// `TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256` (RFC 5289).
        TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256 = 0xc02b => "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
        /// `TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384` (RFC 5289).
        TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384 = 0xc02c => "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
        /// `TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256` (RFC 7905).
        TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256 = 0xcca9 => "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256",
        /// `TLS_EMPTY_RENEGOTIATION_INFO_SCSV` (RFC 5746 §3.3).
        TLS_EMPTY_RENEGOTIATION_INFO_SCSV = 0x00ff => "TLS_EMPTY_RENEGOTIATION_INFO_SCSV",
        /// `TLS_FALLBACK_SCSV` (RFC 7507 §6).
        TLS_FALLBACK_SCSV = 0x5600 => "TLS_FALLBACK_SCSV",
    }
}

codepoint! {
    /// `NamedGroup` (RFC 8446 §4.2.7, RFC 8422 §5.1.1, RFC 10024 §7).
    NamedGroup(u16) via u16 {
        /// `secp256r1`.
        SECP256R1 = 0x0017 => "secp256r1",
        /// `secp384r1`.
        SECP384R1 = 0x0018 => "secp384r1",
        /// `secp521r1`.
        SECP521R1 = 0x0019 => "secp521r1",
        /// `x25519`.
        X25519 = 0x001d => "x25519",
        /// `x448`.
        X448 = 0x001e => "x448",
        /// `SecP256r1MLKEM768` (RFC 10024 §7.2).
        SECP256R1_MLKEM768 = 0x11eb => "SecP256r1MLKEM768",
        /// `X25519MLKEM768` (RFC 10024 §7.1).
        X25519_MLKEM768 = 0x11ec => "X25519MLKEM768",
        /// `SecP384r1MLKEM1024` (RFC 10024 §7.3).
        SECP384R1_MLKEM1024 = 0x11ed => "SecP384r1MLKEM1024",
    }
}

impl NamedGroup {
    /// The length of a valid client `key_exchange` value for this group, if
    /// the group is one the crate knows (RFC 8446 §4.2.8.2, RFC 10024 §4.1).
    pub fn client_share_len(self) -> Option<usize> {
        match self {
            Self::X25519 => Some(32),
            Self::X448 => Some(56),
            Self::SECP256R1 => Some(65),
            Self::SECP384R1 => Some(97),
            Self::SECP521R1 => Some(133),
            Self::X25519_MLKEM768 => Some(1216),
            Self::SECP256R1_MLKEM768 => Some(1249),
            Self::SECP384R1_MLKEM1024 => Some(1665),
            _ => None,
        }
    }

    /// The length of a valid server `key_exchange` value for this group
    /// (RFC 8446 §4.2.8.2, RFC 10024 §4.2).
    pub fn server_share_len(self) -> Option<usize> {
        match self {
            Self::X25519_MLKEM768 => Some(1120),
            Self::SECP256R1_MLKEM768 => Some(1153),
            Self::SECP384R1_MLKEM1024 => Some(1665),
            other => other.client_share_len(),
        }
    }
}

codepoint! {
    /// `SignatureScheme` (RFC 8446 §4.2.3); in DTLS 1.2 the same two bytes are
    /// `SignatureAndHashAlgorithm` (RFC 5246 §7.4.1.4.1, RFC 8422 §5.1.3).
    SignatureScheme(u16) via u16 {
        /// `rsa_pkcs1_sha256`.
        RSA_PKCS1_SHA256 = 0x0401 => "rsa_pkcs1_sha256",
        /// `rsa_pkcs1_sha384`.
        RSA_PKCS1_SHA384 = 0x0501 => "rsa_pkcs1_sha384",
        /// `rsa_pkcs1_sha512`.
        RSA_PKCS1_SHA512 = 0x0601 => "rsa_pkcs1_sha512",
        /// `ecdsa_secp256r1_sha256`.
        ECDSA_SECP256R1_SHA256 = 0x0403 => "ecdsa_secp256r1_sha256",
        /// `ecdsa_secp384r1_sha384`.
        ECDSA_SECP384R1_SHA384 = 0x0503 => "ecdsa_secp384r1_sha384",
        /// `ecdsa_secp521r1_sha512`.
        ECDSA_SECP521R1_SHA512 = 0x0603 => "ecdsa_secp521r1_sha512",
        /// `rsa_pss_rsae_sha256`.
        RSA_PSS_RSAE_SHA256 = 0x0804 => "rsa_pss_rsae_sha256",
        /// `rsa_pss_rsae_sha384`.
        RSA_PSS_RSAE_SHA384 = 0x0805 => "rsa_pss_rsae_sha384",
        /// `rsa_pss_rsae_sha512`.
        RSA_PSS_RSAE_SHA512 = 0x0806 => "rsa_pss_rsae_sha512",
        /// `ed25519`.
        ED25519 = 0x0807 => "ed25519",
        /// `ed448`.
        ED448 = 0x0808 => "ed448",
        /// `rsa_pss_pss_sha256`.
        RSA_PSS_PSS_SHA256 = 0x0809 => "rsa_pss_pss_sha256",
        /// `rsa_pss_pss_sha384`.
        RSA_PSS_PSS_SHA384 = 0x080a => "rsa_pss_pss_sha384",
        /// `rsa_pss_pss_sha512`.
        RSA_PSS_PSS_SHA512 = 0x080b => "rsa_pss_pss_sha512",
    }
}

codepoint! {
    /// `ExtensionType` (RFC 8446 §4.2 and the RFCs named per value).
    ExtensionType(u16) via u16 {
        /// `server_name(0)` (RFC 6066 §3).
        SERVER_NAME = 0 => "server_name",
        /// `max_fragment_length(1)` (RFC 6066 §4).
        MAX_FRAGMENT_LENGTH = 1 => "max_fragment_length",
        /// `status_request(5)` (RFC 6066 §8).
        STATUS_REQUEST = 5 => "status_request",
        /// `supported_groups(10)` (RFC 8446 §4.2.7, RFC 8422 §5.1.1).
        SUPPORTED_GROUPS = 10 => "supported_groups",
        /// `ec_point_formats(11)` (RFC 8422 §5.1.2), DTLS 1.2.
        EC_POINT_FORMATS = 11 => "ec_point_formats",
        /// `signature_algorithms(13)` (RFC 8446 §4.2.3).
        SIGNATURE_ALGORITHMS = 13 => "signature_algorithms",
        /// `use_srtp(14)` (RFC 5764).
        USE_SRTP = 14 => "use_srtp",
        /// `application_layer_protocol_negotiation(16)` (RFC 7301 §3.1).
        ALPN = 16 => "application_layer_protocol_negotiation",
        /// `padding(21)` (RFC 7685).
        PADDING = 21 => "padding",
        /// `encrypt_then_mac(22)` (RFC 7366), DTLS 1.2.
        ENCRYPT_THEN_MAC = 22 => "encrypt_then_mac",
        /// `extended_master_secret(23)` (RFC 7627 §5.1), DTLS 1.2; registered
        /// as `extended_main_secret`.
        EXTENDED_MASTER_SECRET = 23 => "extended_main_secret",
        /// `record_size_limit(28)` (RFC 8449 §4).
        RECORD_SIZE_LIMIT = 28 => "record_size_limit",
        /// `session_ticket(35)` (RFC 5077), DTLS 1.2.
        SESSION_TICKET = 35 => "session_ticket",
        /// `pre_shared_key(41)` (RFC 8446 §4.2.11).
        PRE_SHARED_KEY = 41 => "pre_shared_key",
        /// `early_data(42)` (RFC 8446 §4.2.10).
        EARLY_DATA = 42 => "early_data",
        /// `supported_versions(43)` (RFC 8446 §4.2.1).
        SUPPORTED_VERSIONS = 43 => "supported_versions",
        /// `cookie(44)` (RFC 8446 §4.2.2).
        COOKIE = 44 => "cookie",
        /// `psk_key_exchange_modes(45)` (RFC 8446 §4.2.9).
        PSK_KEY_EXCHANGE_MODES = 45 => "psk_key_exchange_modes",
        /// `certificate_authorities(47)` (RFC 8446 §4.2.4).
        CERTIFICATE_AUTHORITIES = 47 => "certificate_authorities",
        /// `oid_filters(48)` (RFC 8446 §4.2.5).
        OID_FILTERS = 48 => "oid_filters",
        /// `post_handshake_auth(49)` (RFC 8446 §4.2.6).
        POST_HANDSHAKE_AUTH = 49 => "post_handshake_auth",
        /// `signature_algorithms_cert(50)` (RFC 8446 §4.2.3).
        SIGNATURE_ALGORITHMS_CERT = 50 => "signature_algorithms_cert",
        /// `key_share(51)` (RFC 8446 §4.2.8).
        KEY_SHARE = 51 => "key_share",
        /// `connection_id(54)` (RFC 9146 §3).
        CONNECTION_ID = 54 => "connection_id",
        /// `renegotiation_info(0xff01)` (RFC 5746 §3.2), DTLS 1.2.
        RENEGOTIATION_INFO = 0xff01 => "renegotiation_info",
    }
}

/// True for the GREASE values of RFC 8701 §2 (`0x?A?A` with both bytes
/// equal), which apply to cipher suites, extensions, named groups,
/// signature algorithms and versions.
#[cfg(feature = "unstable-internals")]
pub fn is_grease(value: u16) -> bool {
    let [hi, lo] = value.to_be_bytes();
    hi == lo && hi & 0x0f == 0x0a
}
