//! DTLS 1.3 cookies: the `cookie` extension of a stateless
//! HelloRetryRequest (RFC 9147 §5.1, RFC 8446 §4.2.2).

use crate::codec::{CipherSuite, NamedGroup, Reader, Writer};

use crate::cookie::address::ClientAddress;
use crate::cookie::error::CookieError;
use crate::cookie::keys::{CookieKeys, TAG_LEN};
use crate::cookie::time::UnixTime;

/// The domain label that starts the tag input of DTLS 1.3 cookies (the
/// DTLS 1.2 label differs, so a cookie of one version never verifies as
/// the other).
pub(crate) const LABEL: &[u8] = b"dtls13 cookie hrr v1";

/// The longest `extra` field ([`HrrState::extra`]).
pub const MAX_EXTRA_LEN: usize = 64;

/// The hash lengths a cookie may carry: SHA-256 and SHA-384, the hashes of
/// the TLS 1.3 cipher suites (RFC 8446 Appendix B.4).
const HASH_LENS: [usize; 2] = [32, 48];

const FLAG_GROUP: u8 = 0x01;

/// The shortest DTLS 1.3 cookie: key id (1), timestamp (4), suite (2),
/// flags (1), hash length (1), a SHA-256 hash (32), extra length (1) and
/// the tag (16).
pub const MIN_DTLS13_COOKIE_LEN: usize = 1 + 4 + 2 + 1 + 1 + 32 + 1 + TAG_LEN;

/// The longest DTLS 1.3 cookie: with a group (2), a SHA-384 hash (48) and
/// [`MAX_EXTRA_LEN`] bytes of `extra`. Far below the `cookie<1..2^16-1>`
/// bound of RFC 8446 §4.2.2.
pub const MAX_DTLS13_COOKIE_LEN: usize = 1 + 4 + 2 + 1 + 2 + 1 + 48 + 1 + MAX_EXTRA_LEN + TAG_LEN;

/// What a stateless DTLS 1.3 server keeps in its HelloRetryRequest cookie
/// to continue when ClientHello2 arrives (docs/DESIGN.md §3.9, "Cookie
/// binding for DTLS 1.3").
///
/// RFC 9147 §5.1: "a stateless server-cookie implementation requires the
/// content or hash of the initial ClientHello (and HelloRetryRequest) to be
/// stored in the cookie. The initial ClientHello is included in the
/// handshake transcript as a synthetic "message_hash" message, so only the
/// hash value is needed for the handshake to complete, though the complete
/// HelloRetryRequest contents are needed." RFC 8446 §4.2.2: "The server can
/// do this by storing the hash of the ClientHello in the HelloRetryRequest
/// cookie (protected with some suitable integrity protection algorithm)."
///
/// With `dtls13::keys`: `cipher_suite` and `client_hello1_hash` are
/// `ClientHello1Hash::suite` and `ClientHello1Hash::as_bytes`, and come
/// back through `ClientHello1Hash::new(suite, client_hello1_hash)` for
/// `Transcript::after_hello_retry`. The HelloRetryRequest must be a
/// deterministic function of this state (its `selected_group`, its suite,
/// and whatever the server records in `extra`), so that the server
/// rebuilds the same bytes for the transcript. A DTLS 1.3 server never
/// echoes the client's `legacy_session_id` (RFC 9147 §5: "DTLS servers
/// MUST NOT echo the "legacy_session_id" value from the client"), so the
/// HelloRetryRequest does not depend on it.
///
/// None of this is secret: the client knows ClientHello1. The tag keeps
/// the client from choosing any of it.
///
/// # Example
///
/// What the acceptor does: a cookie minted for a HelloRetryRequest, verified
/// when ClientHello2 echoes it, refused from another port, and accepted
/// under the previous key after one rotation only.
///
/// ```
/// # #[cfg(all(feature = "aws-lc-rs", feature = "unstable-internals"))]
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// use std::net::SocketAddr;
/// use dtls13::codec::{CipherSuite, NamedGroup};
/// use dtls13::cookie::{ClientAddress, CookieConfig, CookieError, CookieKeys, HrrState, UnixTime};
///
/// let mut keys = CookieKeys::new(dtls13::crypto::aws_lc_rs::provider(), CookieConfig::default())?;
/// let client = ClientAddress::from("198.51.100.7:40000".parse::<SocketAddr>()?);
/// let now = UnixTime::from_secs(1_800_000_000);
///
/// // ClientHello1 offered no X25519 share: ask for one, keep no state
/// let ch1_hash = [0x5a; 32]; // Transcript::client_hello1_hash() in `dtls13::keys`
/// let state = HrrState {
///     cipher_suite: CipherSuite::TLS_AES_128_GCM_SHA256,
///     selected_group: Some(NamedGroup::X25519),
///     client_hello1_hash: &ch1_hash,
///     extra: &[],
/// };
/// let mut cookie = [0u8; dtls13::cookie::MAX_DTLS13_COOKIE_LEN];
/// let n = keys.mint_dtls13(now, &client, &state, &mut cookie)?;
/// // ... HelloRetryRequest with this cookie; ClientHello2 echoes it ...
///
/// let later = now.saturating_add_secs(1);
/// assert_eq!(keys.verify_dtls13(later, &client, &cookie[..n])?, state);
///
/// // from another port: refused (illegal_parameter in DTLS 1.3)
/// let other = ClientAddress::from("198.51.100.7:40001".parse::<SocketAddr>()?);
/// let e = keys.verify_dtls13(later, &other, &cookie[..n]).unwrap_err();
/// assert_eq!(e, CookieError::BadTag);
/// assert!(e.is_invalid());
///
/// // after a rotation the previous key is still accepted, for the lifetime
/// keys.rotate()?;
/// assert!(keys.verify_dtls13(later, &client, &cookie[..n]).is_ok());
/// let expired = now.saturating_add_secs(31);
/// assert_eq!(keys.verify_dtls13(expired, &client, &cookie[..n]), Err(CookieError::Expired));
/// // a second rotation drops it
/// keys.rotate()?;
/// assert_eq!(keys.verify_dtls13(later, &client, &cookie[..n]), Err(CookieError::UnknownKey));
/// # Ok(()) }
/// # #[cfg(not(all(feature = "aws-lc-rs", feature = "unstable-internals")))]
/// # fn main() {}
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct HrrState<'a> {
    /// The cipher suite of the HelloRetryRequest; the server continues
    /// with it (RFC 8446 §4.1.4: the client checks that the ServerHello
    /// has the same suite).
    pub cipher_suite: CipherSuite,
    /// The `selected_group` of the HelloRetryRequest's `key_share`
    /// extension, if it has one (RFC 8446 §4.2.8).
    pub selected_group: Option<NamedGroup>,
    /// `Hash(ClientHello1)` with the suite's hash (32 or 48 bytes).
    pub client_hello1_hash: &'a [u8],
    /// Anything else the server needs to rebuild its HelloRetryRequest or
    /// to continue (for example which configuration it chose), up to
    /// [`MAX_EXTRA_LEN`] bytes. Usually empty.
    pub extra: &'a [u8],
}

impl HrrState<'_> {
    /// The length of the cookie for this state.
    pub fn cookie_len(&self) -> usize {
        let group = if self.selected_group.is_some() { 2 } else { 0 };
        // every term is bounded (checked in `check`), no overflow
        (MIN_DTLS13_COOKIE_LEN - 32)
            .saturating_add(group)
            .saturating_add(self.client_hello1_hash.len())
            .saturating_add(self.extra.len())
    }

    fn check(&self) -> Result<(), CookieError> {
        if !HASH_LENS.contains(&self.client_hello1_hash.len()) {
            return Err(CookieError::InvalidInput(
                "ClientHello1 hash must be 32 or 48 bytes",
            ));
        }
        if self.extra.len() > MAX_EXTRA_LEN {
            return Err(CookieError::InvalidInput("extra is longer than 64 bytes"));
        }
        Ok(())
    }
}

/// A DTLS 1.3 cookie split into its fields (not yet checked).
struct Parsed<'c> {
    key_id: u8,
    stamp: u32,
    state: HrrState<'c>,
    /// The bytes the tag covers (everything before the tag).
    body: &'c [u8],
    tag: &'c [u8],
}

fn parse(cookie: &[u8]) -> Option<Parsed<'_>> {
    if cookie.len() < MIN_DTLS13_COOKIE_LEN || cookie.len() > MAX_DTLS13_COOKIE_LEN {
        return None;
    }
    let body_len = cookie.len().checked_sub(TAG_LEN)?;
    let (body, tag) = cookie.split_at_checked(body_len)?;
    let mut r = Reader::new(body);
    let key_id = r.u8().ok()?;
    let stamp = r.u32().ok()?;
    let cipher_suite = CipherSuite(r.u16().ok()?);
    let flags = r.u8().ok()?;
    if flags & !FLAG_GROUP != 0 {
        return None;
    }
    let selected_group = if flags & FLAG_GROUP != 0 {
        Some(NamedGroup(r.u16().ok()?))
    } else {
        None
    };
    let hash_len = usize::from(r.u8().ok()?);
    if !HASH_LENS.contains(&hash_len) {
        return None;
    }
    let client_hello1_hash = r.take(hash_len).ok()?;
    let extra_len = usize::from(r.u8().ok()?);
    if extra_len > MAX_EXTRA_LEN {
        return None;
    }
    let extra = r.take(extra_len).ok()?;
    r.finish().ok()?;
    Some(Parsed {
        key_id,
        stamp,
        state: HrrState {
            cipher_suite,
            selected_group,
            client_hello1_hash,
            extra,
        },
        body,
        tag,
    })
}

impl CookieKeys {
    internal! {
        /// Makes the `cookie` extension value of a HelloRetryRequest for the
        /// client at `client`, carrying `state`, issued at `now`, into `out`.
        /// Returns its length ([`HrrState::cookie_len`], at most
        /// [`MAX_DTLS13_COOKIE_LEN`]).
        ///
        /// Layout: `key_id (1) || issued_at (4) || cipher_suite (2) || flags
        /// (1) || [selected_group (2)] || hash_len (1) || Hash(ClientHello1) ||
        /// extra_len (1) || extra || tag (16)`, with `tag` the first 16 bytes
        /// of `HMAC-SHA256(key, "dtls13 cookie hrr v1" || client address ||
        /// everything before the tag)`.
        ///
        /// # Errors
        ///
        /// [`CookieError::InvalidInput`] for a hash that is not 32 or 48 bytes
        /// or not the length of the suite's hash, a suite the provider does
        /// not have, or `extra` over [`MAX_EXTRA_LEN`] bytes;
        /// [`CookieError::BufferTooSmall`].
        pub fn mint_dtls13(
            &self,
            now: UnixTime,
            client: &ClientAddress,
            state: &HrrState<'_>,
            out: &mut [u8],
        ) -> Result<usize, CookieError> {
            state.check()?;
            let suite =
                self.provider()
                    .tls13_suite(state.cipher_suite)
                    .ok_or(CookieError::InvalidInput(
                        "the provider has no such TLS 1.3 cipher suite",
                    ))?;
            if suite.hash().algorithm().output_len() != state.client_hello1_hash.len() {
                return Err(CookieError::InvalidInput(
                    "ClientHello1 hash length does not match the suite",
                ));
            }
            let len = state.cookie_len();
            let out = out
                .get_mut(..len)
                .ok_or(CookieError::BufferTooSmall { needed: len })?;
            let (key_id, key) = self.minting_key(now)?;
            let body_len = len.saturating_sub(TAG_LEN);
            let (body, tag_out) = out
                .split_at_mut_checked(body_len)
                .ok_or(CookieError::BufferTooSmall { needed: len })?;
            write_body(body, key_id, now.stamp(), state)
                .ok_or(CookieError::BufferTooSmall { needed: len })?;
            let mut tag = [0u8; TAG_LEN];
            Self::tag(key.get(), LABEL, client, &[body], &mut tag);
            tag_out.copy_from_slice(&tag);
            Ok(len)
        }
    }

    internal! {
        /// Checks the cookie a ClientHello2 carries in its `cookie` extension,
        /// from the client at `client`, at `now`, and returns the state the
        /// server put in it.
        ///
        /// The checks, cheapest first: the layout, the key id (a key this set
        /// still accepts), the age (at most
        /// [`lifetime`](crate::cookie::CookieConfig::lifetime) old, at most
        /// [`max_skew`](crate::cookie::CookieConfig::max_skew) in the future), and the
        /// tag, compared with the provider's constant-time `ct_eq`. A cookie
        /// made for another address or port, by another key, or changed in any
        /// byte, fails.
        ///
        /// The returned `cipher_suite` is the one [`mint_dtls13`](Self::mint_dtls13)
        /// checked against the provider; the handshake still looks it up
        /// again (`ClientHello1Hash::new` refuses a hash of the wrong length).
        ///
        /// # Errors
        ///
        /// An error with [`Disposition::Invalid`](crate::cookie::Disposition::Invalid):
        /// [`CookieError::Malformed`], [`CookieError::UnknownKey`],
        /// [`CookieError::Expired`], [`CookieError::FromFuture`] or
        /// [`CookieError::BadTag`]. RFC 9147 §5.1: the server "MUST terminate
        /// the handshake with an "illegal_parameter" alert"
        /// ([`CookieError::alert`]).
        pub fn verify_dtls13<'c>(
            &self,
            now: UnixTime,
            client: &ClientAddress,
            cookie: &'c [u8],
        ) -> Result<HrrState<'c>, CookieError> {
            let p = parse(cookie).ok_or(CookieError::Malformed)?;
            let key = self.verifying_key(now, p.key_id, p.stamp)?;
            let mut expected = [0u8; TAG_LEN];
            Self::tag(key.get(), LABEL, client, &[p.body], &mut expected);
            if !self.tags_equal(&expected, p.tag) {
                return Err(CookieError::BadTag);
            }
            Ok(p.state)
        }
    }
}

fn write_body(body: &mut [u8], key_id: u8, stamp: u32, state: &HrrState<'_>) -> Option<()> {
    let mut w = Writer::new(body);
    w.u8(key_id).ok()?;
    w.u32(stamp).ok()?;
    w.u16(state.cipher_suite.0).ok()?;
    match state.selected_group {
        Some(g) => {
            w.u8(FLAG_GROUP).ok()?;
            w.u16(g.0).ok()?;
        }
        None => w.u8(0).ok()?,
    }
    w.u8(u8::try_from(state.client_hello1_hash.len()).ok()?)
        .ok()?;
    w.put(state.client_hello1_hash).ok()?;
    w.u8(u8::try_from(state.extra.len()).ok()?).ok()?;
    w.put(state.extra).ok()?;
    (w.written() == body.len()).then_some(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bounds() {
        assert_eq!(MIN_DTLS13_COOKIE_LEN, 58);
        assert_eq!(MAX_DTLS13_COOKIE_LEN, 140);
        let h = [0u8; 48];
        let x = [0u8; MAX_EXTRA_LEN];
        let s = HrrState {
            cipher_suite: CipherSuite::TLS_AES_256_GCM_SHA384,
            selected_group: Some(NamedGroup::X25519),
            client_hello1_hash: &h,
            extra: &x,
        };
        assert_eq!(s.cookie_len(), MAX_DTLS13_COOKIE_LEN);
        let s = HrrState {
            cipher_suite: CipherSuite::TLS_AES_128_GCM_SHA256,
            selected_group: None,
            client_hello1_hash: &h[..32],
            extra: &[],
        };
        assert_eq!(s.cookie_len(), MIN_DTLS13_COOKIE_LEN);
    }

    #[test]
    fn layout_round_trips_through_parse() {
        let h = [7u8; 32];
        let s = HrrState {
            cipher_suite: CipherSuite::TLS_CHACHA20_POLY1305_SHA256,
            selected_group: Some(NamedGroup::SECP256R1),
            client_hello1_hash: &h,
            extra: b"cfg",
        };
        let mut buf = vec![0u8; s.cookie_len()];
        let body_len = buf.len() - TAG_LEN;
        write_body(&mut buf[..body_len], 9, 0x0102_0304, &s).unwrap();
        assert_eq!(&buf[..8], [9, 1, 2, 3, 4, 0x13, 0x03, FLAG_GROUP]);
        let p = parse(&buf).unwrap();
        assert_eq!((p.key_id, p.stamp), (9, 0x0102_0304));
        assert_eq!(p.state, s);
        assert_eq!(p.body.len(), body_len);
        assert_eq!(p.tag.len(), TAG_LEN);
    }

    #[test]
    fn parse_refuses_unknown_flags_hash_lengths_and_trailing_bytes() {
        let h = [1u8; 32];
        let s = HrrState {
            cipher_suite: CipherSuite::TLS_AES_128_GCM_SHA256,
            selected_group: None,
            client_hello1_hash: &h,
            extra: &[],
        };
        let mut buf = vec![0u8; s.cookie_len()];
        let body_len = buf.len() - TAG_LEN;
        write_body(&mut buf[..body_len], 0, 0, &s).unwrap();
        assert!(parse(&buf).is_some());
        let mut bad = buf.clone();
        bad[7] = 0x02; // unknown flag
        assert!(parse(&bad).is_none());
        let mut bad = buf.clone();
        bad[8] = 33; // hash length
        assert!(parse(&bad).is_none());
        let mut bad = buf.clone();
        bad[8 + 1 + 32] = 1; // extra length past the end
        assert!(parse(&bad).is_none());
        let mut longer = buf.clone();
        longer.insert(body_len, 0); // a trailing body byte
        assert!(parse(&longer).is_none());
        assert!(parse(&buf[..buf.len() - 1]).is_none());
        assert!(parse(&[]).is_none());
        assert!(parse(&[0; MAX_DTLS13_COOKIE_LEN + 1]).is_none());
    }
}
