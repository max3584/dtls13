//! DTLS 1.2 cookies: the `cookie` of a HelloVerifyRequest (RFC 6347
//! §4.2.1).

use crate::codec::{ClientHello, ProtocolVersion, Reader};

use crate::cookie::address::ClientAddress;
use crate::cookie::error::CookieError;
use crate::cookie::keys::{CookieKeys, TAG_LEN};
use crate::cookie::time::UnixTime;

/// The domain label that starts the tag input of DTLS 1.2 cookies.
pub(crate) const LABEL: &[u8] = b"dtls13 cookie hvr v1";

/// The length of every DTLS 1.2 cookie: key id (1), timestamp (4) and the
/// tag (16). RFC 6347 §4.2.1 allows up to 255 bytes ("This specification
/// increases the cookie size limit to 255 bytes"; the limit "remains 32
/// for previous versions of DTLS", which this also meets).
pub const DTLS12_COOKIE_LEN: usize = 1 + 4 + TAG_LEN;

/// The ClientHello fields a DTLS 1.2 cookie is bound to.
///
/// RFC 6347 §4.2.1: "When responding to a HelloVerifyRequest, the client
/// MUST use the same parameter values (version, random, session_id,
/// cipher_suites, compression_method) as it did in the original
/// ClientHello. The server SHOULD use those values to generate its cookie
/// and verify that they are correct upon cookie receipt." With the address,
/// this is the RFC's `Cookie = HMAC(Secret, Client-IP, Client-Parameters)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ClientHelloParams<'a> {
    /// `client_version`.
    pub client_version: ProtocolVersion,
    /// `random`.
    pub random: [u8; 32],
    /// `session_id<0..32>`.
    pub session_id: &'a [u8],
    /// `cipher_suites<2..2^16-2>` as on the wire, without the length.
    pub cipher_suites: &'a [u8],
    /// `compression_methods<1..2^8-1>`, without the length.
    pub compression_methods: &'a [u8],
}

impl<'a> ClientHelloParams<'a> {
    /// The fields of a decoded ClientHello. `None` for a ClientHello built
    /// from items rather than decoded (its cipher suites have no wire
    /// bytes); a received ClientHello always works.
    pub fn from_client_hello(hello: &ClientHello<'a>) -> Option<Self> {
        Some(Self {
            client_version: hello.legacy_version,
            random: hello.random,
            session_id: hello.legacy_session_id,
            cipher_suites: hello.cipher_suites.wire_bytes()?,
            compression_methods: hello.compression_methods,
        })
    }

    fn check(&self) -> Result<(), CookieError> {
        if self.session_id.len() > 32
            || self.cipher_suites.len() > usize::from(u16::MAX)
            || self.compression_methods.len() > usize::from(u8::MAX)
        {
            return Err(CookieError::InvalidInput(
                "ClientHello field longer than its length prefix allows",
            ));
        }
        Ok(())
    }
}

impl CookieKeys {
    internal! {
        /// Makes the cookie of a HelloVerifyRequest for the client at `client`
        /// and the ClientHello fields `hello`, issued at `now`, into `out`.
        /// Returns its length, always [`DTLS12_COOKIE_LEN`].
        ///
        /// Layout: `key_id (1) || issued_at (4) || tag (16)`, with `tag` the
        /// first 16 bytes of `HMAC-SHA256(key, "dtls13 cookie hvr v1" ||
        /// client address || key_id || issued_at || client_version (2) ||
        /// random (32) || session_id_len (1) || session_id ||
        /// cipher_suites_len (2) || cipher_suites || compression_methods_len
        /// (1) || compression_methods)`.
        ///
        /// # Errors
        ///
        /// [`CookieError::InvalidInput`] for fields longer than their length
        /// prefix; [`CookieError::BufferTooSmall`].
        pub fn mint_dtls12(
            &self,
            now: UnixTime,
            client: &ClientAddress,
            hello: &ClientHelloParams<'_>,
            out: &mut [u8],
        ) -> Result<usize, CookieError> {
            hello.check()?;
            let out = out
                .get_mut(..DTLS12_COOKIE_LEN)
                .ok_or(CookieError::BufferTooSmall {
                    needed: DTLS12_COOKIE_LEN,
                })?;
            let (key_id, key) = self.minting_key(now)?;
            let mut head = [0u8; 5];
            let [id, s0, s1, s2, s3] = &mut head;
            *id = key_id;
            [*s0, *s1, *s2, *s3] = now.stamp().to_be_bytes();
            let mut tag = [0u8; TAG_LEN];
            tag_dtls12(key.get(), client, &head, hello, &mut tag);
            let (h, t) = out
                .split_at_mut_checked(head.len())
                .ok_or(CookieError::BufferTooSmall {
                    needed: DTLS12_COOKIE_LEN,
                })?;
            h.copy_from_slice(&head);
            t.copy_from_slice(&tag);
            Ok(DTLS12_COOKIE_LEN)
        }
    }

    internal! {
        /// Checks the cookie of a ClientHello from the client at `client`
        /// against its fields `hello`, at `now`.
        ///
        /// The checks are those of [`verify_dtls13`](Self::verify_dtls13): the
        /// length, the key id, the age and the tag (constant-time). A cookie
        /// made for another address or port, for a ClientHello with other
        /// fields, by another key, or changed in any byte, fails.
        ///
        /// # Errors
        ///
        /// An error with [`Disposition::Invalid`](crate::cookie::Disposition::Invalid)
        /// ([`CookieError::Malformed`], [`CookieError::UnknownKey`],
        /// [`CookieError::Expired`], [`CookieError::FromFuture`],
        /// [`CookieError::BadTag`]): RFC 6347 §4.2.1, "it SHOULD treat it the
        /// same as a ClientHello with no cookie", that is, answer with a new
        /// HelloVerifyRequest and send no alert. [`CookieError::InvalidInput`]
        /// for fields longer than their length prefix (never for a decoded
        /// ClientHello).
        pub fn verify_dtls12(
            &self,
            now: UnixTime,
            client: &ClientAddress,
            hello: &ClientHelloParams<'_>,
            cookie: &[u8],
        ) -> Result<(), CookieError> {
            hello.check()?;
            if cookie.len() != DTLS12_COOKIE_LEN {
                return Err(CookieError::Malformed);
            }
            let mut r = Reader::new(cookie);
            let (Ok(key_id), Ok(stamp), Ok(tag)) = (r.u8(), r.u32(), r.take(TAG_LEN)) else {
                return Err(CookieError::Malformed);
            };
            let key = self.verifying_key(now, key_id, stamp)?;
            let head = cookie.get(..5).ok_or(CookieError::Malformed)?;
            let mut expected = [0u8; TAG_LEN];
            tag_dtls12(key.get(), client, head, hello, &mut expected);
            if !self.tags_equal(&expected, tag) {
                return Err(CookieError::BadTag);
            }
            Ok(())
        }
    }
}

fn tag_dtls12(
    key: &dyn crate::crypto::HmacKey,
    client: &ClientAddress,
    head: &[u8],
    hello: &ClientHelloParams<'_>,
    out: &mut [u8; TAG_LEN],
) {
    // lengths checked by `ClientHelloParams::check`
    let sid_len = [u8::try_from(hello.session_id.len()).unwrap_or(u8::MAX)];
    let cs_len = u16::try_from(hello.cipher_suites.len())
        .unwrap_or(u16::MAX)
        .to_be_bytes();
    let cm_len = [u8::try_from(hello.compression_methods.len()).unwrap_or(u8::MAX)];
    let version = hello.client_version.0.to_be_bytes();
    CookieKeys::tag(
        key,
        LABEL,
        client,
        &[
            head,
            &version,
            &hello.random,
            &sid_len,
            hello.session_id,
            &cs_len,
            hello.cipher_suites,
            &cm_len,
            hello.compression_methods,
        ],
        out,
    );
}
