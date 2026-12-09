//! The cookie keys: a current key, the keys still accepted, and rotation.

use core::fmt;
use std::sync::Arc;

use dtls13_crypto::{CryptoProvider, HashAlgorithm, Hkdf, Hmac, HmacKey, Secret};
use zeroize::Zeroizing;

use crate::address::ClientAddress;
use crate::config::CookieConfig;
use crate::error::CookieError;
use crate::time::UnixTime;

/// The length of a cookie secret: 32 bytes.
pub const SECRET_LEN: usize = 32;

/// The length of the tag at the end of every cookie: HMAC-SHA256 truncated
/// to 16 bytes (128 bits). RFC 2104 §5 allows truncation to half the hash
/// length; a forger gets one online guess per datagram, each of which must
/// also arrive within the cookie's lifetime.
pub const TAG_LEN: usize = 16;

/// The HKDF info label for scheduled keys: `"dtls13 cookie" ||
/// generation (8 bytes, big-endian)` (docs/DESIGN.md §3.9).
const SCHEDULE_LABEL: &[u8] = b"dtls13 cookie";

/// MAC inputs up to this length are joined on the stack and passed to the
/// provider as one slice, so that verifying a cookie does not allocate
/// (the aws-lc-rs provider joins multi-part inputs in a heap buffer).
const MAC_STACK_LEN: usize = 512;

/// A 32-byte secret for cookie keys: a key set by hand
/// ([`CookieKeys::with_secret`], [`CookieKeys::rotate_to`]) or the seed of
/// a schedule ([`CookieKeys::with_schedule`]).
///
/// Wiped on drop; `Debug` prints nothing of it. Give every server instance
/// behind one address the same secret so that they accept each other's
/// cookies.
pub struct CookieSecret(Zeroizing<[u8; SECRET_LEN]>);

impl CookieSecret {
    /// The secret `bytes`. Moving the array may leave a copy on the stack
    /// (docs/DESIGN.md §5.6); prefer [`CookieSecret::from_slice`] from a
    /// buffer that is wiped.
    pub fn from_bytes(bytes: [u8; SECRET_LEN]) -> Self {
        Self(Zeroizing::new(bytes))
    }

    /// Copies a 32-byte secret.
    ///
    /// # Errors
    ///
    /// [`CookieError::InvalidInput`] unless `bytes` is 32 bytes long.
    pub fn from_slice(bytes: &[u8]) -> Result<Self, CookieError> {
        let mut s = Zeroizing::new([0u8; SECRET_LEN]);
        if bytes.len() != SECRET_LEN {
            return Err(CookieError::InvalidInput("cookie secret length"));
        }
        s.copy_from_slice(bytes);
        Ok(Self(s))
    }

    /// A random secret from the provider.
    ///
    /// # Errors
    ///
    /// [`CookieError::Crypto`] when the random number generator fails.
    pub fn generate(provider: &dyn CryptoProvider) -> Result<Self, CookieError> {
        let mut s = Zeroizing::new([0u8; SECRET_LEN]);
        provider.fill_random(s.as_mut_slice())?;
        Ok(Self(s))
    }

    fn bytes(&self) -> &[u8] {
        self.0.as_slice()
    }
}

impl fmt::Debug for CookieSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("CookieSecret(..)")
    }
}

/// One key: its id (the first byte of every cookie it makes) and the
/// provider's HMAC key.
struct Slot {
    id: u8,
    key: Box<dyn HmacKey>,
}

enum Mode {
    /// Keys set by hand: the current one and the previous one.
    Manual,
    /// Keys derived from a seed per period of Unix time.
    Schedule {
        /// HKDF-Extract of the seed.
        prk: Secret,
        /// The generation of the current key: `now / rotation_period`.
        generation: u64,
    },
}

/// The keys that make and check cookies.
///
/// A key set holds the **current** key, which makes every new cookie, and
/// the keys whose cookies are still accepted. RFC 9147 §5.1: "It is
/// RECOMMENDED that servers implement a key rotation scheme that allows
/// the server to manage keys with overlapping lifetimes"; RFC 6347 §4.2.1:
/// "the server can have a limited window during which it accepts both
/// secrets. \[IKEv2\] suggests adding a version number to cookies to detect
/// this case." Each cookie starts with the id of its key, so checking one
/// costs one HMAC whatever the number of keys.
///
/// Two ways to rotate:
///
/// - **By hand** ([`CookieKeys::new`], [`CookieKeys::with_secret`]):
///   [`rotate`](CookieKeys::rotate) or [`rotate_to`](CookieKeys::rotate_to)
///   make a new current key and keep the old one as the previous key, whose
///   cookies stay valid for their lifetime;
///   [`retire_previous`](CookieKeys::retire_previous) drops it early.
/// - **On a schedule** ([`CookieKeys::with_schedule`]): from a shared seed,
///   key `g` is `HKDF-Expand(HKDF-Extract(seed), "dtls13 cookie" || g, 32)`
///   with `g = unix_seconds / rotation_period`. Every instance with the
///   same seed derives the same keys with no coordination. The set holds
///   the keys of generations `g - 1`, `g` and `g + 1` (an instance whose
///   clock is a little ahead may already use `g + 1`);
///   [`refresh`](CookieKeys::refresh) moves it along.
///
/// Making and checking cookies take `&self`, so one key set can be shared
/// by every receive loop (`Arc<CookieKeys>`); rotation takes `&mut self`
/// (swap the `Arc`, or give each loop its own scheduled set).
pub struct CookieKeys {
    provider: Arc<dyn CryptoProvider>,
    config: CookieConfig,
    hmac: &'static dyn Hmac,
    mode: Mode,
    /// The current key.
    current: Slot,
    /// The previous key (both modes) and, on a schedule, the next one.
    previous: Option<Slot>,
    next: Option<Slot>,
}

impl CookieKeys {
    /// A key set with a random secret (key id 0), rotated by hand.
    ///
    /// # Errors
    ///
    /// [`CookieError::InvalidConfig`]; [`CookieError::Crypto`] when the
    /// provider has no HMAC-SHA256 or its random number generator fails.
    pub fn new(
        provider: Arc<dyn CryptoProvider>,
        config: CookieConfig,
    ) -> Result<Self, CookieError> {
        let secret = CookieSecret::generate(&*provider)?;
        Self::with_secret(provider, config, &secret, 0)
    }

    /// A key set with `secret` as its current key, with id `key_id`,
    /// rotated by hand.
    ///
    /// # Errors
    ///
    /// As [`CookieKeys::new`].
    pub fn with_secret(
        provider: Arc<dyn CryptoProvider>,
        config: CookieConfig,
        secret: &CookieSecret,
        key_id: u8,
    ) -> Result<Self, CookieError> {
        config.validate()?;
        let hmac = hmac_sha256(&*provider)?;
        let current = Slot {
            id: key_id,
            key: hmac.with_key(secret.bytes()),
        };
        Ok(Self {
            provider,
            config,
            hmac,
            mode: Mode::Manual,
            current,
            previous: None,
            next: None,
        })
    }

    /// A key set derived from `seed` on a schedule of
    /// [`CookieConfig::rotation_period`], positioned at `now`. Each key's
    /// id is the low byte of its generation.
    ///
    /// # Errors
    ///
    /// As [`CookieKeys::new`], and [`CookieError::Crypto`] when the
    /// provider has no HKDF-SHA256.
    pub fn with_schedule(
        provider: Arc<dyn CryptoProvider>,
        config: CookieConfig,
        seed: &CookieSecret,
        now: UnixTime,
    ) -> Result<Self, CookieError> {
        config.validate()?;
        let hmac = hmac_sha256(&*provider)?;
        let hkdf = hkdf_sha256(&*provider)?;
        let prk = hkdf.extract(None, seed.bytes());
        let generation = generation_at(now, &config);
        let (previous, current, next) = derive_around(hkdf, hmac, &prk, generation)?;
        Ok(Self {
            provider,
            config,
            hmac,
            mode: Mode::Schedule { prk, generation },
            current,
            previous,
            next,
        })
    }

    /// The configuration.
    pub fn config(&self) -> &CookieConfig {
        &self.config
    }

    /// The provider.
    pub fn provider(&self) -> &Arc<dyn CryptoProvider> {
        &self.provider
    }

    /// The id of the current key (the first byte of new cookies).
    pub fn current_key_id(&self) -> u8 {
        self.current.id
    }

    /// The ids of the keys whose cookies are accepted, the current one
    /// first.
    pub fn accepted_key_ids(&self) -> impl Iterator<Item = u8> + '_ {
        core::iter::once(&self.current)
            .chain(self.previous.as_ref())
            .chain(self.next.as_ref())
            .map(|s| s.id)
    }

    /// Whether the keys follow a schedule
    /// ([`CookieKeys::with_schedule`]).
    pub fn is_scheduled(&self) -> bool {
        matches!(self.mode, Mode::Schedule { .. })
    }

    /// Rotates to a new random key whose id is the current id plus one
    /// (wrapping). The current key becomes the previous key; the previous
    /// one is dropped.
    ///
    /// # Errors
    ///
    /// [`CookieError::Misuse`] for scheduled keys (use
    /// [`refresh`](CookieKeys::refresh)); [`CookieError::Crypto`] when the
    /// random number generator fails. Nothing changes on an error.
    pub fn rotate(&mut self) -> Result<(), CookieError> {
        let secret = CookieSecret::generate(&*self.provider)?;
        self.rotate_to(&secret, self.current.id.wrapping_add(1))
    }

    /// Rotates to `secret` with id `key_id`. The current key becomes the
    /// previous key; the previous one is dropped. Cookies of the previous
    /// key are accepted until the next rotation or
    /// [`retire_previous`](CookieKeys::retire_previous), and in any case
    /// only for their lifetime, since no new cookie is made with it.
    ///
    /// # Errors
    ///
    /// [`CookieError::Misuse`] for scheduled keys, or when `key_id` is the
    /// current key's id (the two keys must be told apart). Nothing changes
    /// on an error.
    pub fn rotate_to(&mut self, secret: &CookieSecret, key_id: u8) -> Result<(), CookieError> {
        if self.is_scheduled() {
            return Err(CookieError::Misuse(
                "scheduled cookie keys rotate with refresh",
            ));
        }
        if key_id == self.current.id {
            return Err(CookieError::Misuse(
                "the new cookie key id must differ from the current one",
            ));
        }
        let new = Slot {
            id: key_id,
            key: self.hmac.with_key(secret.bytes()),
        };
        let old = core::mem::replace(&mut self.current, new);
        self.previous = Some(old);
        Ok(())
    }

    /// Stops accepting cookies of the previous key (manual keys), or of
    /// the previous generation until the next change of generation
    /// (scheduled keys).
    pub fn retire_previous(&mut self) {
        self.previous = None;
    }

    /// Moves scheduled keys to the generation of `now`: when the period
    /// changed, the keys of generations `g - 1`, `g` and `g + 1` are held,
    /// with `g = now / rotation_period`. Cheap when nothing changes; call
    /// it at least once per period (for example once per received
    /// datagram, or from a timer). Keys set by hand do not change.
    ///
    /// Returns whether the keys changed.
    ///
    /// # Errors
    ///
    /// [`CookieError::Crypto`] if a derivation fails; nothing changes then.
    pub fn refresh(&mut self, now: UnixTime) -> Result<bool, CookieError> {
        let g = generation_at(now, &self.config);
        let Mode::Schedule { prk, generation } = &mut self.mode else {
            return Ok(false);
        };
        if g == *generation {
            return Ok(false);
        }
        let hkdf = hkdf_sha256(&*self.provider)?;
        if generation.checked_add(1) == Some(g) && self.next.is_some() {
            // the usual step: the next key becomes the current one, and
            // only the new next key is derived (before anything changes)
            let new_next = derive(hkdf, self.hmac, prk, g.checked_add(1))?;
            if let Some(next) = self.next.take() {
                let old = core::mem::replace(&mut self.current, next);
                self.previous = Some(old);
                self.next = new_next;
            }
        } else {
            let (p, c, n) = derive_around(hkdf, self.hmac, prk, g)?;
            (self.previous, self.current, self.next) = (p, c, n);
        }
        *generation = g;
        Ok(true)
    }

    /// The key with id `id`, if it is accepted.
    pub(crate) fn key_for(&self, id: u8) -> Option<&dyn HmacKey> {
        core::iter::once(&self.current)
            .chain(self.previous.as_ref())
            .chain(self.next.as_ref())
            .find(|s| s.id == id)
            .map(|s| &*s.key)
    }

    /// The current key and its id.
    pub(crate) fn current(&self) -> (u8, &dyn HmacKey) {
        (self.current.id, &*self.current.key)
    }

    /// Checks a cookie's timestamp against `now`: at most `lifetime`
    /// seconds old and at most `max_skew` seconds in the future.
    pub(crate) fn check_fresh(&self, now: UnixTime, stamp: u32) -> Result<(), CookieError> {
        let age = now.age_of(stamp);
        if age < 0 {
            if age.saturating_neg() > self.config.skew_secs() {
                return Err(CookieError::FromFuture);
            }
        } else if age > self.config.lifetime_secs() {
            return Err(CookieError::Expired);
        }
        Ok(())
    }

    /// The truncated tag of `key` over `label || address || parts`, into
    /// `out`.
    pub(crate) fn tag(
        key: &dyn HmacKey,
        label: &[u8],
        address: &ClientAddress,
        parts: &[&[u8]],
        out: &mut [u8; TAG_LEN],
    ) {
        let addr = address.as_bytes();
        let total = parts.iter().map(|p| p.len()).fold(
            label.len().saturating_add(addr.len()),
            usize::saturating_add,
        );
        let mut stack = [0u8; MAC_STACK_LEN];
        let full = match stack.get_mut(..total) {
            Some(buf) => {
                let mut pos = 0usize;
                for p in [label, addr].iter().chain(parts) {
                    // the sum of the lengths is `total`, so every range fits
                    let end = pos.saturating_add(p.len());
                    if let Some(dst) = buf.get_mut(pos..end) {
                        dst.copy_from_slice(p);
                    }
                    pos = end;
                }
                key.sign(&[buf])
            }
            None => {
                let mut all: Vec<&[u8]> = Vec::with_capacity(parts.len().saturating_add(2));
                all.push(label);
                all.push(addr);
                all.extend_from_slice(parts);
                key.sign(&all)
            }
        };
        if let Some(t) = full.as_bytes().get(..TAG_LEN) {
            out.copy_from_slice(t);
        }
    }

    /// Compares a received tag with the expected one in constant time
    /// (the provider's `ct_eq`, docs/DESIGN.md §5.6).
    pub(crate) fn tags_equal(&self, expected: &[u8; TAG_LEN], received: &[u8]) -> bool {
        self.provider.ct_eq(expected, received)
    }
}

impl fmt::Debug for CookieKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut d = f.debug_struct("CookieKeys");
        d.field("config", &self.config)
            .field("current_key_id", &self.current.id)
            .field("previous_key_id", &self.previous.as_ref().map(|s| s.id));
        if let Mode::Schedule { generation, .. } = self.mode {
            d.field("generation", &generation)
                .field("next_key_id", &self.next.as_ref().map(|s| s.id));
        }
        d.finish_non_exhaustive()
    }
}

/// The generation of `now`: `unix_seconds / rotation_period`.
fn generation_at(now: UnixTime, config: &CookieConfig) -> u64 {
    // the period is at least 1 s after validate
    now.as_secs().checked_div(config.period_secs()).unwrap_or(0)
}

fn hmac_sha256(provider: &dyn CryptoProvider) -> Result<&'static dyn Hmac, CookieError> {
    provider
        .hmac(HashAlgorithm::Sha256)
        .ok_or(CookieError::Crypto(
            dtls13_crypto::CryptoError::UnsupportedAlgorithm,
        ))
}

fn hkdf_sha256(provider: &dyn CryptoProvider) -> Result<&'static dyn Hkdf, CookieError> {
    provider
        .hkdf(HashAlgorithm::Sha256)
        .ok_or(CookieError::Crypto(
            dtls13_crypto::CryptoError::UnsupportedAlgorithm,
        ))
}

/// The key of generation `g`, or `None` when `g` does not exist (past the
/// ends of `u64`).
fn derive(
    hkdf: &dyn Hkdf,
    hmac: &'static dyn Hmac,
    prk: &Secret,
    g: Option<u64>,
) -> Result<Option<Slot>, CookieError> {
    let Some(g) = g else { return Ok(None) };
    let mut key = Zeroizing::new([0u8; SECRET_LEN]);
    hkdf.expand(prk, &[SCHEDULE_LABEL, &g.to_be_bytes()], key.as_mut_slice())?;
    Ok(Some(Slot {
        // the low byte of the generation: three consecutive ones differ
        id: g.to_be_bytes()[7],
        key: hmac.with_key(key.as_slice()),
    }))
}

/// The keys of generations `g - 1`, `g` and `g + 1`.
type Around = (Option<Slot>, Slot, Option<Slot>);

/// The keys of generations `g - 1`, `g` and `g + 1`.
fn derive_around(
    hkdf: &dyn Hkdf,
    hmac: &'static dyn Hmac,
    prk: &Secret,
    g: u64,
) -> Result<Around, CookieError> {
    let previous = derive(hkdf, hmac, prk, g.checked_sub(1))?;
    let current = derive(hkdf, hmac, prk, Some(g))?
        .ok_or(CookieError::Crypto(dtls13_crypto::CryptoError::Unspecified))?;
    let next = derive(hkdf, hmac, prk, g.checked_add(1))?;
    Ok((previous, current, next))
}
