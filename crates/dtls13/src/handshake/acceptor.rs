//! The stateless acceptor: answers new clients with a HelloRetryRequest
//! carrying a cookie, and makes a connection only for a ClientHello whose
//! cookie proves the client's address (RFC 9147 §5.1).

use core::fmt;
use std::sync::Arc;
use std::time::Instant;

use crate::cert::ClientHelloInfo;
use crate::codec::{AlertDescription, DtlsVersion, HandshakeType};
use crate::cookie::{ClientAddress, CookieKeys, HrrState, MAX_DTLS13_COOKIE_LEN, UnixTime};
#[cfg(feature = "dtls12")]
use crate::cookie::{ClientHelloParams, DTLS12_COOKIE_LEN};
use crate::crypto::{CryptoProvider, HashAlgorithm};
use crate::keys::ClientHello1Hash;

use crate::handshake::config::{ServerConfig, SystemTimeProvider, TimeProvider};
use crate::handshake::connection::ServerConnection;
use crate::handshake::error::Error;
use crate::handshake::hello::{self, AfterRetry, BINDING_LEN, Hello};
use crate::handshake::pool::{MAX_FRAGMENTS_PER_DATAGRAM, Pool, PoolConfig, Pooled, StreamDone};
use crate::handshake::server::{Connection13, Retry, Setup, first_flight_bound};
use crate::handshake::stream::{MAX_SKELETON_LEN, StreamSetup, StreamedHello};
use crate::handshake::wire;

/// The largest ClientHello body the acceptor reads from one datagram. A
/// ClientHello in several fragments (for example one with a hybrid key
/// share on a path with a 1500-byte MTU) goes through the pending
/// ClientHello pool, whose limit is
/// [`PoolTuning::max_hello_len`](crate::handshake::PoolTuning::max_hello_len)
/// (docs/DESIGN.md §7.2).
pub const MAX_CLIENT_HELLO_LEN: usize = 16 * 1024;

/// Chooses the configuration for a ClientHello (for example by server
/// name), or refuses the client.
pub trait ChooseConfig: Send + Sync + fmt::Debug {
    /// The configuration for this ClientHello, or `None` to drop it.
    fn choose(&self, hello: &ClientHelloInfo<'_>) -> Option<Arc<ServerConfig>>;

    /// The crypto provider the configurations use, if they share one: the
    /// acceptor hashes streamed ClientHellos with it
    /// ([`PoolConfig::streaming`]). The default, `None`, leaves the
    /// acceptor's default (aws-lc-rs with that feature, or
    /// [`Acceptor::with_crypto_provider`]).
    fn provider(&self) -> Option<Arc<dyn CryptoProvider>> {
        None
    }
}

impl ChooseConfig for Arc<ServerConfig> {
    fn choose(&self, _hello: &ClientHelloInfo<'_>) -> Option<Arc<ServerConfig>> {
        Some(Arc::clone(self))
    }

    fn provider(&self) -> Option<Arc<dyn CryptoProvider>> {
        Some(Arc::clone(&self.provider))
    }
}

/// When the acceptor asks for a cookie.
#[derive(Debug)]
#[non_exhaustive]
pub enum CookiePolicy {
    /// Every ClientHello without a valid cookie gets a HelloRetryRequest
    /// (RFC 9147 §5.1: "The default SHOULD be that the exchange is
    /// performed"). The client's address is validated before anything is
    /// allocated for it. rproxy's choice (docs/DESIGN.md §11, Q1).
    Always(CookieKeys),
    /// The cookie exchange is skipped when the client sent an acceptable
    /// key share and three times the ClientHello holds the server's first
    /// flight twice (once, and once more after a loss): for networks where
    /// amplification is not a concern (RFC 9147 §5.1: "the server MAY be
    /// configured not to perform a cookie exchange"). The connection then
    /// sends at most three times what it received until the handshake
    /// completes; a hello too small for that gets the cookie exchange. A HelloRetryRequest that
    /// asks for another key share still carries a cookie, so the acceptor
    /// stays stateless.
    WhenNeeded(CookieKeys),
}

/// Why the acceptor dropped a datagram. For metrics only: nothing was
/// sent, and nothing was kept.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum DropReason {
    /// The datagram does not start with an unprotected handshake record
    /// carrying a ClientHello.
    NotClientHello,
    /// The ClientHello does not decode.
    Malformed,
    /// The ClientHello offers no version the configuration speaks (DTLS
    /// 1.3, and DTLS 1.2 with the `dtls12` feature; DTLS 1.0 never). Before
    /// the address is validated no alert is sent.
    UnsupportedVersion,
    /// A fragment of a ClientHello that the pending ClientHello pool did
    /// not take (longer than [`PoolTuning::max_hello_len`](crate::handshake::PoolTuning::max_hello_len), inconsistent,
    /// out of order, no room, or the pool is off), or a ClientHello longer
    /// than [`MAX_CLIENT_HELLO_LEN`].
    Fragmented,
    /// A fragmented ClientHello that the pool streamed
    /// ([`PoolConfig::streaming`]) but that cannot be answered from what
    /// it kept: a ClientHello2 with a valid cookie from an address the
    /// pool had forgotten (its key share was not kept), a hello whose ALPN
    /// or certificate_authorities lists do not fit what is kept for
    /// [`ChooseConfig`], or one whose suite needs a hash the provider
    /// lacks. The address is remembered now: the client's retransmission
    /// (RFC 9147 §5.8.2) is reassembled whole and answered as usual.
    RetryBuffered,
    /// [`ChooseConfig::choose`] refused the client.
    NoConfig,
    /// No cipher suite in common, so no HelloRetryRequest can be made.
    /// Before the address is validated no alert is sent (docs/DESIGN.md
    /// §5.7).
    NoCommonParameters,
    /// The reply would be more than three times the size of the datagram
    /// (RFC 9147 §5.1).
    Amplification,
    /// `out` is too small for the reply.
    BufferTooSmall,
    /// A local failure (the cookie keys or the provider).
    Internal,
}

/// What the routing step needs from a new connection's ClientHello.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct AcceptedHello {
    /// The host name of server_name, if sent.
    pub server_name: Option<String>,
    /// The negotiated application protocol, if any.
    pub alpn: Option<Vec<u8>>,
    /// Whether the client's address was validated by a cookie. Always
    /// true with [`CookiePolicy::Always`] and with
    /// [`Acceptor::accept_requiring_cookie`].
    pub address_validated: bool,
}

impl AcceptedHello {
    /// Whether the new connection may replace an existing connection of the
    /// same address: only when the cookie proved that the client receives
    /// at that address. RFC 9147 §5.11: the server "MUST NOT destroy the
    /// existing association until the client has demonstrated reachability
    /// either by completing a cookie exchange or by completing a complete
    /// handshake". Without a cookie (under [`CookiePolicy::WhenNeeded`]) the
    /// ClientHello may come from anyone who knows the address.
    pub fn may_replace_existing(&self) -> bool {
        self.address_validated
    }
}

/// Where a datagram goes: the answer of [`Acceptor::route`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Route {
    /// To the address's connection, [`ServerConnection::handle_datagram`].
    Connection,
    /// The address has no connection: to [`Acceptor::accept`].
    Accept,
    /// A ClientHello that starts a new association on an address that
    /// has a connection (RFC 9147 §5.11): to
    /// [`Acceptor::accept_requiring_cookie`]. A connection it returns
    /// replaces the old one; until then the old one stays.
    AcceptRequiringCookie,
}

/// What [`Acceptor::accept`] did with a datagram.
#[derive(Debug)]
#[non_exhaustive]
pub enum Accept {
    /// Send `out[..n]` to the client: a HelloRetryRequest, or a fatal
    /// alert (illegal_parameter for an invalid cookie, RFC 9147 §5.1, or
    /// the alert of a ClientHello2 that cannot be served). Nothing was
    /// kept.
    Reply(usize),
    /// A new connection, which already processed the ClientHello and has
    /// its first flight ready ([`ServerConnection::poll_transmit`]).
    ///
    /// **If a connection already exists for this address**, the new one
    /// replaces it only when
    /// [`hello.may_replace_existing()`](AcceptedHello::may_replace_existing)
    /// (the cookie validated the address, RFC 9147 §5.11); otherwise drop
    /// the new connection and keep the old one. The simplest way to get
    /// this right is to call [`Acceptor::accept_requiring_cookie`] for
    /// addresses that have a connection: it never returns an unvalidated
    /// one (a genuine client gets a HelloRetryRequest and comes back with
    /// a cookie).
    New {
        /// The connection.
        conn: Box<ServerConnection>,
        /// What routing needs.
        hello: AcceptedHello,
    },
    /// A fragment of a ClientHello, kept in the pending ClientHello pool
    /// until the rest arrives (docs/DESIGN.md §7.2). Nothing to send.
    Pending,
    /// As [`Accept::Pending`], and send `out[..n]` to the client: an ACK
    /// (RFC 9147 §7) of the ClientHello records taken so far, after a
    /// fragment past a gap, so that the client resends the missing ones at
    /// once (RFC 9147 §7.3). Only with [`PoolTuning::ack_requests`](crate::handshake::PoolTuning::ack_requests); the
    /// ACKs to a hello stay within the bytes its datagrams brought.
    PendingAck(usize),
    /// Dropped silently.
    Drop(DropReason),
    /// Only from [`Acceptor::validate`] and
    /// [`Acceptor::validate_requiring_cookie`], where `accept` would
    /// return [`Accept::New`]: a ClientHello whose cookie (or, under
    /// [`CookiePolicy::WhenNeeded`], whose key share and size) let it make
    /// a connection, with its parameters negotiated. Nothing is sent yet;
    /// [`ValidatedHello::build`] makes the connection. The same rule
    /// holds for an address that already has a connection
    /// ([`AcceptedHello::may_replace_existing`]).
    Validated(Box<ValidatedHello>),
}

/// The stateless acceptor (docs/DESIGN.md §4.1). One per receive loop:
/// [`accept`](Self::accept) takes `&mut self` for its scratch buffer, to
/// refresh its cookie keys and for the pending ClientHello pool.
///
/// The pool is the only thing it keeps per client: what it needs of a
/// ClientHello that came in several records, until the hello is whole
/// (streamed for a ClientHello1 that gets a HelloRetryRequest anyway,
/// buffered otherwise; bounded per address and in all, the fewest bytes
/// received per byte charged or the stale out first; see [`PoolConfig`]
/// and docs/DESIGN.md §7). A ClientHello in one record never touches it
/// (its HelloRetryRequest only marks the address in the pool's fixed
/// table of recent HelloRetryRequests). With several receive loops
/// (SO_REUSEPORT), the kernel sends one client's datagrams to one socket,
/// so each loop's acceptor sees all of a hello's fragments.
pub struct Acceptor {
    chooser: Arc<dyn ChooseConfig>,
    cookies: CookieKeys,
    always: bool,
    time: Arc<dyn TimeProvider>,
    scratch: Vec<u8>,
    pool: Pool,
    /// The hashes for streamed ClientHellos (`None`: buffered whole).
    stream: Option<StreamSetup>,
    /// Where a streamed hello's fields are written for parsing.
    skeleton: Vec<u8>,
}

impl fmt::Debug for Acceptor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Acceptor")
            .field("chooser", &self.chooser)
            .field("always_cookie", &self.always)
            .field("pending_hellos", &self.pool.len())
            .field("pending_bytes", &self.pool.bytes())
            .field("streaming", &self.stream.is_some())
            .finish_non_exhaustive()
    }
}

impl Acceptor {
    /// An acceptor that picks configurations with `chooser`. Wall-clock
    /// time for the cookies comes from `SystemTime::now()`
    /// ([`with_time_provider`](Self::with_time_provider) to change it).
    /// Streamed ClientHellos ([`PoolConfig::streaming`]) are hashed with
    /// [`ChooseConfig::provider`], else the aws-lc-rs provider (with the
    /// `aws-lc-rs` feature; see
    /// [`with_crypto_provider`](Self::with_crypto_provider)).
    pub fn new(chooser: Arc<dyn ChooseConfig>, policy: CookiePolicy) -> Self {
        let (cookies, always) = match policy {
            CookiePolicy::Always(k) => (k, true),
            CookiePolicy::WhenNeeded(k) => (k, false),
        };
        let stream = match chooser.provider() {
            Some(p) => StreamSetup::new(&*p, None),
            #[cfg(feature = "aws-lc-rs")]
            None => StreamSetup::new(&*crate::crypto::aws_lc_rs::provider(), None),
            #[cfg(not(feature = "aws-lc-rs"))]
            None => None,
        };
        Self {
            chooser,
            cookies,
            always,
            time: Arc::new(SystemTimeProvider),
            scratch: vec![0; MAX_CLIENT_HELLO_LEN + 64],
            pool: Pool::new(PoolConfig::default()),
            stream,
            skeleton: vec![0; MAX_SKELETON_LEN],
        }
    }

    /// Hashes streamed ClientHellos ([`PoolConfig::streaming`]) with
    /// `provider`'s SHA-256 and SHA-384 (for a FIPS provider, say). By
    /// default [`ChooseConfig::provider`] (the configuration's with
    /// [`with_config`](Self::with_config)), else aws-lc-rs (with the
    /// `aws-lc-rs` feature). Without SHA-256, or without a provider,
    /// fragmented ClientHellos are buffered whole; a hello whose suite
    /// needs SHA-384 the provider lacks is answered after its
    /// retransmission ([`DropReason::RetryBuffered`]).
    pub fn with_crypto_provider(mut self, provider: Arc<dyn CryptoProvider>) -> Self {
        let fixed = self.stream.as_mut().and_then(|s| s.take_fixed());
        self.stream = StreamSetup::new(&*provider, fixed);
        self
    }

    /// Sets the pending ClientHello pool (default [`PoolConfig::default`]:
    /// a 2 MiB budget, a quarter of it for ClientHello2s, ClientHello1s
    /// streamed, 5 s without new bytes). Hellos pending now are dropped.
    ///
    /// # Errors
    ///
    /// [`Error::Config`] for bounds that [`PoolConfig::validate`] refuses.
    pub fn with_pool_config(mut self, config: PoolConfig) -> Result<Self, Error> {
        config.validate()?;
        self.pool = Pool::new(config);
        Ok(self)
    }

    /// The bounds of the pending ClientHello pool.
    pub fn pool_config(&self) -> &PoolConfig {
        self.pool.config()
    }

    /// The ClientHellos waiting in the pool for more fragments.
    pub fn pending_hellos(&self) -> usize {
        self.pool.len()
    }

    /// The pending ClientHellos that are streamed (the others are
    /// buffered whole).
    pub fn pending_streamed_hellos(&self) -> usize {
        self.pool.streamed()
    }

    /// The bytes the pool's reserve
    /// ([`PoolTuning::reserved_bytes`](crate::handshake::PoolTuning::reserved_bytes)) is charged for now.
    pub fn pending_reserved_bytes(&self) -> usize {
        self.pool.reserved_bytes()
    }

    /// Whether the pool remembers sending a HelloRetryRequest to `peer`
    /// (its next fragmented hello is buffered, in the reserve).
    pub fn recently_retried(&mut self, now: Instant, peer: &ClientAddress) -> bool {
        self.pool.recently_retried(peer, now)
    }

    /// The bytes the pool is charged for now (each pending hello's claimed
    /// length plus [`ENTRY_OVERHEAD`](crate::handshake::ENTRY_OVERHEAD)), at most
    /// [`PoolConfig::max_bytes`].
    pub fn pending_bytes(&self) -> usize {
        self.pool.bytes()
    }

    /// Drops the pending ClientHellos past their time: no new bytes for
    /// [`PoolConfig::lifetime`], or older than
    /// [`PoolTuning::max_lifetime`](crate::handshake::PoolTuning::max_lifetime).
    /// [`accept`](Self::accept) does this on every call; call it from a
    /// timer to give the memory back when no ClientHellos come.
    pub fn expire_pending(&mut self, now: Instant) {
        self.pool.expire(now);
    }

    /// An acceptor with one configuration for every client. Streamed
    /// ClientHellos are hashed with the configuration's provider, and
    /// only with the hash of the suite it will choose.
    pub fn with_config(config: Arc<ServerConfig>, policy: CookiePolicy) -> Self {
        let fixed = config
            .suites
            .iter()
            .map(|s| (s.suite(), s.hash().algorithm()))
            .collect();
        let stream = StreamSetup::new(&*config.provider, Some(fixed));
        let mut a = Self::new(Arc::new(config), policy);
        a.stream = stream;
        a
    }

    /// Takes wall-clock time from `time` (cookie timestamps).
    pub fn with_time_provider(mut self, time: Arc<dyn TimeProvider>) -> Self {
        self.time = time;
        self
    }

    /// The cookie keys (to rotate them).
    pub fn cookie_keys_mut(&mut self) -> &mut CookieKeys {
        &mut self.cookies
    }

    /// Whether `datagram` starts with an unprotected ClientHello (epoch 0),
    /// that is, the start of a new association or a retransmitted
    /// ClientHello. Cheap: no allocation, no cryptography.
    pub fn is_client_hello(datagram: &[u8]) -> bool {
        wire::first_client_hello(datagram).is_some()
    }

    /// The `random` of the ClientHello `datagram` starts with, if any.
    /// A connection whose [`ServerConnection::client_random`] is the same
    /// is the one this ClientHello belongs to (a retransmission): send the
    /// datagram to it instead of the acceptor. Any other ClientHello from
    /// the address of a connection is a new association (RFC 9147 §5.11),
    /// for the acceptor.
    pub fn client_hello_random(datagram: &[u8]) -> Option<[u8; 32]> {
        let (_, frag) = wire::first_client_hello(datagram)?;
        wire::client_hello_random(&frag)
    }

    /// Where a datagram from an address goes, given the connection that
    /// address has now, if any (docs/DESIGN.md §4.3, the routing rules of
    /// §3.12, "As implemented (M8)"):
    ///
    /// - no connection: [`Route::Accept`], for [`accept`](Self::accept);
    /// - a connection, and the datagram is not a ClientHello, or is (a
    ///   fragment of) the connection's own ClientHello (a retransmission,
    ///   which the connection answers by resending its flight): during the
    ///   handshake a fragment of the connection's ClientHello
    ///   `message_seq` and length, which the connection compares byte for
    ///   byte (once one differs, before the client showed it has the
    ///   connection's keys, the next ones take the last path: the hello
    ///   may have been joined wrongly from unprotected fragments, and the
    ///   client's retransmission then makes a validated connection that
    ///   replaces this one; once it has them, only the hello's own bytes);
    ///   otherwise a first fragment with the connection's
    ///   [`client_random`](ServerConnection::client_random):
    ///   [`Route::Connection`], for [`ServerConnection::handle_datagram`];
    /// - a connection, and a ClientHello with another random (a new
    ///   association, RFC 9147 §5.11): [`Route::AcceptRequiringCookie`],
    ///   for [`accept_requiring_cookie`](Self::accept_requiring_cookie),
    ///   whose connection may then replace the old one.
    ///
    /// Cheap: no allocation, no cryptography. Remove a connection from
    /// the table once it [`is_closed`](ServerConnection::is_closed), so
    /// that a later ClientHello from its address takes the first path.
    pub fn route(datagram: &[u8], existing: Option<&ServerConnection>) -> Route {
        let Some(conn) = existing else {
            return Route::Accept;
        };
        match wire::first_client_hello(datagram) {
            None => Route::Connection,
            Some((_, frag)) => {
                if conn.claims_client_hello(&frag) {
                    Route::Connection
                } else {
                    Route::AcceptRequiringCookie
                }
            }
        }
    }

    /// Handles a datagram from `peer` that belongs to no connection (or a
    /// ClientHello that starts a new association, RFC 9147 §5.11), with
    /// the reply, if any, written into `out`.
    ///
    /// - No cookie: a HelloRetryRequest with a cookie bound to `peer`, the
    ///   suite and the group the server wants, and `Hash(ClientHello1)`;
    ///   nothing is kept. Its size is checked against three times the
    ///   datagram (RFC 9147 §5.1). With [`CookiePolicy::WhenNeeded`] and
    ///   an acceptable key share, a connection instead.
    /// - A valid cookie: a connection, whose transcript starts from the
    ///   cookie (`message_hash` of ClientHello1, then the HelloRetryRequest
    ///   rebuilt from the cookie, RFC 8446 §4.4.1).
    /// - An invalid cookie: an illegal_parameter alert (RFC 9147 §5.1,
    ///   MUST).
    ///
    /// Before the address is validated, nothing else is answered: a
    /// datagram that is not a usable ClientHello is dropped without an
    /// alert (docs/DESIGN.md §5.7). The exception is
    /// [`CookiePolicy::WhenNeeded`]: a hello taken without a cookie that
    /// cannot be served gets its alert (15 bytes) at once, since that policy
    /// is for networks where amplification is not a concern.
    ///
    /// For an address that already has a connection, use
    /// [`accept_requiring_cookie`](Self::accept_requiring_cookie) (see
    /// [`Accept::New`]).
    pub fn accept(
        &mut self,
        now: Instant,
        peer: &ClientAddress,
        datagram: &[u8],
        out: &mut [u8],
    ) -> Accept {
        let require = self.always;
        self.accept_inner(now, peer, datagram, out, require, Finish::Build)
    }

    /// As [`accept`](Self::accept), but a ClientHello without a cookie
    /// always gets a HelloRetryRequest, whatever the [`CookiePolicy`]: a
    /// connection it returns is always validated
    /// ([`AcceptedHello::may_replace_existing`]). For ClientHellos from an
    /// address that already has a connection (RFC 9147 §5.11), so that a
    /// spoofed ClientHello cannot displace a live association.
    pub fn accept_requiring_cookie(
        &mut self,
        now: Instant,
        peer: &ClientAddress,
        datagram: &[u8],
        out: &mut [u8],
    ) -> Accept {
        self.accept_inner(now, peer, datagram, out, true, Finish::Build)
    }

    /// As [`accept`](Self::accept), but a ClientHello that would make a
    /// connection is returned as [`Accept::Validated`] instead: the
    /// cookie is checked and the parameters are negotiated (an alert, if
    /// they cannot be, is a [`Accept::Reply`] as from `accept`), but the
    /// key exchange, the signature and the connection's state are left to
    /// [`ValidatedHello::build`]. Between the two the embedder can apply
    /// its own admission checks (a cap on sessions, limits per source),
    /// so that a refused client costs no public-key operation, and can
    /// build the connection elsewhere (for example in the session's own
    /// task). Every other answer (HelloRetryRequest, HelloVerifyRequest,
    /// alerts, the pool's `Pending` and `PendingAck`, drops) is the same
    /// as from `accept`, byte for byte; `accept` is this followed at once
    /// by `build`.
    ///
    /// # Pending hellos
    ///
    /// No connection exists until `build` returns one, so
    /// [`route`](Self::route) sends the address's datagrams here
    /// meanwhile. Keep the [`ValidatedHello`]s not built yet (and the
    /// builds in flight) by address, and route a ClientHello from an
    /// address that has one as if it had a connection:
    ///
    /// - the same hello again
    ///   ([`ValidatedHello::is_retransmission`]): drop it; the build will
    ///   answer it (with its flight, which the connection resends on the
    ///   client's next retransmission);
    /// - another hello: [`validate_requiring_cookie`](Self::validate_requiring_cookie),
    ///   and let its result replace the pending one only if
    ///   [`may_replace_existing`](AcceptedHello::may_replace_existing)
    ///   (RFC 9147 §5.11). Under [`CookiePolicy::WhenNeeded`] a hello
    ///   without a cookie is not validated, and anyone who knows the
    ///   address could have sent it: it must not displace a pending hello
    ///   or a connection.
    ///
    /// # Bounding what is outstanding
    ///
    /// Each value holds a copy of its ClientHello (up to 16 KiB;
    /// [`ValidatedHello::memory_usage`]). With [`CookiePolicy::Always`] a
    /// value needs a cookie, that is one round trip from the address;
    /// under [`CookiePolicy::WhenNeeded`] an unvalidated one can come with
    /// every datagram. Bound the values you keep (by count and by
    /// `memory_usage`, overall and per address or prefix), prefer the
    /// address-validated ones when shedding, and drop those older than a
    /// few retransmission intervals ([`ValidatedHello::validated_at`]):
    /// their client has given up or resent its hello.
    pub fn validate(
        &mut self,
        now: Instant,
        peer: &ClientAddress,
        datagram: &[u8],
        out: &mut [u8],
    ) -> Accept {
        let require = self.always;
        self.accept_inner(now, peer, datagram, out, require, Finish::Defer)
    }

    /// As [`validate`](Self::validate) for
    /// [`accept_requiring_cookie`](Self::accept_requiring_cookie): a
    /// ClientHello without a cookie always gets a HelloRetryRequest, so a
    /// [`ValidatedHello`] it returns is always validated
    /// ([`AcceptedHello::may_replace_existing`]).
    pub fn validate_requiring_cookie(
        &mut self,
        now: Instant,
        peer: &ClientAddress,
        datagram: &[u8],
        out: &mut [u8],
    ) -> Accept {
        self.accept_inner(now, peer, datagram, out, true, Finish::Defer)
    }

    fn accept_inner(
        &mut self,
        now: Instant,
        peer: &ClientAddress,
        datagram: &[u8],
        out: &mut [u8],
        require_cookie: bool,
        finish: Finish,
    ) -> Accept {
        let unix = UnixTime::from_secs(self.time.now().as_secs());
        // cheap within a period; only an optimisation (`dtls13::cookie`)
        let _ = self.cookies.refresh(unix);
        let Some((record_seq, frag)) = wire::first_client_hello(datagram) else {
            return Accept::Drop(DropReason::NotClientHello);
        };
        // a ClientHello in several fragments waits in the pool until it is
        // whole (docs/DESIGN.md §7.2); nothing is answered before
        let pooled;
        let (body, message_seq, record_seq, received) = if frag.is_complete() {
            if frag.fragment.len() > MAX_CLIENT_HELLO_LEN {
                return Accept::Drop(DropReason::Fragmented);
            }
            (frag.fragment, frag.message_seq, record_seq, datagram.len())
        } else {
            // a new hello that will get a HelloRetryRequest anyway is
            // streamed
            let stream = self.stream.as_ref();
            match pool_datagram(&mut self.pool, stream, require_cookie, now, peer, datagram) {
                Pooled::Pending => return Accept::Pending,
                Pooled::Ack(a) => {
                    return match wire::plaintext_ack(&a.records[..a.n], a.seq, out) {
                        Ok(n) => Accept::PendingAck(n),
                        Err(_) => Accept::Pending,
                    };
                }
                Pooled::Refused => return Accept::Drop(DropReason::Fragmented),
                Pooled::Malformed => return Accept::Drop(DropReason::Malformed),
                Pooled::Streamed(done) => return self.answer_streamed(now, peer, unix, &done, out),
                Pooled::Complete(c) => {
                    pooled = c;
                    (
                        &pooled.message.body[..],
                        pooled.message.message_seq,
                        pooled.record_seq,
                        pooled.received,
                    )
                }
            }
        };
        let Ok(hello) = Hello::parse(body, crate::codec::Limits::DEFAULT) else {
            return Accept::Drop(DropReason::Malformed);
        };
        // the configuration is chosen for the highest version the client
        // offers, and then decides
        let Some(highest) = hello.highest_version() else {
            return Accept::Drop(DropReason::UnsupportedVersion);
        };
        let Some(config) = self.chooser.choose(&hello.info(highest)) else {
            return Accept::Drop(DropReason::NoConfig);
        };
        // docs/DESIGN.md §5.9: DTLS 1.3 whenever both sides speak it
        let version = if hello.offers_dtls13 && config.supports(DtlsVersion::Dtls13) {
            DtlsVersion::Dtls13
        } else if hello.offers_dtls12 && config.supports(DtlsVersion::Dtls12) {
            DtlsVersion::Dtls12
        } else {
            return Accept::Drop(DropReason::UnsupportedVersion);
        };
        let alert =
            |a: AlertDescription, out: &mut [u8]| match wire::plaintext_alert(a, record_seq, out) {
                Ok(n) => Accept::Reply(n),
                Err(_) => Accept::Drop(DropReason::BufferTooSmall),
            };
        let setup = SetupParts {
            now,
            body,
            message_seq,
            record_seq,
            datagram_len: received,
        };
        #[cfg(feature = "dtls12")]
        if version == DtlsVersion::Dtls12 {
            return self.accept12(
                &config,
                &hello,
                peer,
                unix,
                setup,
                require_cookie,
                finish,
                out,
            );
        }
        let _ = version;
        if let Some(cookie) = hello.cookie {
            let state = match self.cookies.verify_dtls13(unix, peer, cookie) {
                Ok(state) => state,
                // RFC 9147 §5.1: "If a server receives a ClientHello with an
                // invalid cookie, it MUST terminate the handshake with an
                // "illegal_parameter" alert."
                Err(e) if e.is_invalid() => {
                    return alert(AlertDescription::ILLEGAL_PARAMETER, out);
                }
                Err(_) => return Accept::Drop(DropReason::Internal),
            };
            // From here on the address is validated: every refusal gets
            // its alert.
            let mut hrr = [0u8; 512];
            return match self.after_cookie(&config, &hello, cookie, state, &mut hrr) {
                Ok((neg, after, ch1_hash, hrr_len)) => {
                    let retry = RetryParts {
                        after,
                        client_hello1_hash: ch1_hash,
                        hello_retry_request: &hrr[..hrr_len],
                    };
                    finish13(
                        finish,
                        &config,
                        &hello,
                        setup,
                        neg,
                        Some(retry),
                        true,
                        peer,
                        out,
                    )
                }
                Err(e) => match e.alert() {
                    Some(a) => alert(a, out),
                    None => Accept::Drop(DropReason::Internal),
                },
            };
        }
        if !require_cookie
            && hello.problem.is_none()
            && hello::choose_suite(&config, &hello).is_some()
            && hello::choose_share(&config, &hello).is_some()
        {
            // RFC 9147 §5.1: "the server MAY be configured not to perform a
            // cookie exchange". The operator chose a network where
            // amplification is not a concern, so a refusal gets its alert
            // (at most 15 bytes) towards the unvalidated address.
            //
            // Only when two transmissions of the whole first flight fit in
            // three times the ClientHello (RFC 9147 §5.1: "A server SHOULD
            // limit the amount of data it sends toward a client address to
            // three times the amount of data sent by the client"): the
            // flight once, and once more after a loss. A client need not
            // acknowledge a partial flight (RFC 9147 §7.3: "the use of the
            // ACK message is optional, because the peer will retransmit in
            // any case"), and OpenSSL 4.1's sends nothing after a
            // ServerHello until it has the rest, so a flight the limit
            // holds back waits for a client that waits for it. A larger
            // flight gets the cookie exchange, which validates the address
            // (found with OpenSSL 4.1 in M9). The bound is computed before
            // the key exchange and the signature, so a hello that gets a
            // HelloRetryRequest costs no more than under
            // CookiePolicy::Always.
            let neg = match hello::negotiate(&config, &hello, None) {
                Ok(neg) => neg,
                Err(e) => {
                    return match e.alert() {
                        Some(a) => alert(a, out),
                        None => Accept::Drop(DropReason::Internal),
                    };
                }
            };
            let fits = first_flight_bound(&config, &hello, &neg)
                .is_ok_and(|bound| bound.saturating_mul(2) <= received.saturating_mul(3));
            if fits {
                return finish13(finish, &config, &hello, setup, neg, None, false, peer, out);
            }
        }
        let reply = Reply {
            record_seq,
            received,
            sent: 0,
            fragmented: !frag.is_complete(),
        };
        self.hello_retry(&config, &hello, None, peer, unix, now, reply, out)
    }

    /// Answers a whole streamed ClientHello: from the fields it kept and
    /// its hashes, the HelloRetryRequest the whole hello would get (the
    /// same bytes: the skeleton gives the same choices, the hashes are of
    /// the hello's own bytes).
    fn answer_streamed(
        &mut self,
        now: Instant,
        peer: &ClientAddress,
        unix: UnixTime,
        done: &StreamDone,
        out: &mut [u8],
    ) -> Accept {
        if !done.hello.dtls13 {
            // a DTLS 1.2 hello: the HelloVerifyRequest's cookie binds
            // fields the skeleton does not keep (RFC 6347 §4.2.1), so the
            // retransmission is buffered whole and answered as usual
            #[cfg(feature = "dtls12")]
            {
                self.pool.remember(peer, now, true);
                return Accept::Drop(DropReason::RetryBuffered);
            }
            #[cfg(not(feature = "dtls12"))]
            return Accept::Drop(DropReason::UnsupportedVersion);
        }
        // the skeleton buffer is lent out while the hello borrows it
        let mut buf = core::mem::take(&mut self.skeleton);
        let r = self.answer_skeleton(now, peer, unix, done, &mut buf, out);
        self.skeleton = buf;
        r
    }

    fn answer_skeleton(
        &mut self,
        now: Instant,
        peer: &ClientAddress,
        unix: UnixTime,
        done: &StreamDone,
        buf: &mut [u8],
        out: &mut [u8],
    ) -> Accept {
        // what the skeleton cannot show as the whole hello would is not
        // given to ChooseConfig at all (it could refuse or choose on less
        // than the client sent): the retransmission is buffered whole
        if done.hello.cookie_unverified {
            // a cookie whose bytes there was no room to keep: the hello is
            // a ClientHello2 the pool cannot check now
            self.pool.remember(peer, now, true);
            return Accept::Drop(DropReason::RetryBuffered);
        }
        if let Some(cookie) = &done.hello.cookie {
            // a ClientHello2 the pool took for a ClientHello1: its key
            // share is gone, but a valid cookie proves the address, so its
            // retransmission is buffered whole
            return match self.cookies.verify_dtls13(unix, peer, cookie) {
                Ok(_) => {
                    self.pool.remember(peer, now, true);
                    Accept::Drop(DropReason::RetryBuffered)
                }
                // RFC 9147 §5.1, as for a whole hello
                Err(e) if e.is_invalid() => {
                    match wire::plaintext_alert(
                        AlertDescription::ILLEGAL_PARAMETER,
                        done.record_seq,
                        out,
                    ) {
                        Ok(n) => Accept::Reply(n),
                        Err(_) => Accept::Drop(DropReason::BufferTooSmall),
                    }
                }
                Err(_) => Accept::Drop(DropReason::Internal),
            };
        }
        if done.hello.fallback {
            self.pool.remember(peer, now, true);
            return Accept::Drop(DropReason::RetryBuffered);
        }
        let Some(n) = done.hello.skeleton(buf) else {
            return Accept::Drop(DropReason::Internal);
        };
        let Ok(hello) = Hello::parse(&buf[..n], crate::codec::Limits::DEFAULT) else {
            return Accept::Drop(DropReason::Internal);
        };
        let Some(config) = self.chooser.choose(&hello.info(DtlsVersion::Dtls13)) else {
            return Accept::Drop(DropReason::NoConfig);
        };
        if !config.supports(DtlsVersion::Dtls13) {
            // a configuration without DTLS 1.3 (`with_versions`): whether
            // the client also offers DTLS 1.2 is not kept, so the
            // retransmission is buffered whole and decides
            self.pool.remember(peer, now, true);
            return Accept::Drop(DropReason::RetryBuffered);
        }
        let reply = Reply {
            record_seq: done.record_seq,
            received: done.received,
            sent: done.sent,
            fragmented: true,
        };
        self.hello_retry(
            &config,
            &hello,
            Some(&done.hello),
            peer,
            unix,
            now,
            reply,
            out,
        )
    }

    /// Answers a ClientHello without a cookie with a HelloRetryRequest.
    /// `streamed` has the hashes of a streamed hello (whose `hello` is the
    /// skeleton); otherwise they are computed from `hello`'s body.
    #[allow(clippy::too_many_arguments)]
    fn hello_retry(
        &mut self,
        config: &ServerConfig,
        hello: &Hello<'_>,
        streamed: Option<&StreamedHello>,
        peer: &ClientAddress,
        unix: UnixTime,
        now: Instant,
        reply: Reply,
        out: &mut [u8],
    ) -> Accept {
        let Some(choice) = hello::choose_hrr(config, hello) else {
            return Accept::Drop(DropReason::NoCommonParameters);
        };
        let computed;
        let (ch1_hash, binding) = match streamed {
            Some(s) => match s.digest(choice.suite.hash().algorithm()) {
                Some(d) => (d.client_hello1.as_bytes(), s.binding),
                // the suite's hash is not the streaming provider's: the
                // retransmission is buffered whole
                None => {
                    self.pool.remember(peer, now, true);
                    return Accept::Drop(DropReason::RetryBuffered);
                }
            },
            None => {
                let body = hello.ch_body;
                // Hash(ClientHello1) = Hash(msg_type || uint24 length ||
                // body) (RFC 8446 §4.4.1), in one call so that nothing is
                // allocated
                let Some(header_and_body) = self.scratch.get_mut(..body.len() + 4) else {
                    return Accept::Drop(DropReason::Fragmented);
                };
                let [_, a, b, c] = (body.len() as u32).to_be_bytes();
                header_and_body[..4].copy_from_slice(&[HandshakeType::CLIENT_HELLO.0, a, b, c]);
                header_and_body[4..].copy_from_slice(body);
                computed = choice.suite.hash().hash(header_and_body);
                let Some(binding) = config
                    .provider
                    .hash(HashAlgorithm::Sha256)
                    .and_then(|h| hello::retry_binding(h, hello, &mut self.scratch))
                else {
                    return Accept::Drop(DropReason::Internal);
                };
                (computed.as_bytes(), binding)
            }
        };
        let state = HrrState {
            cipher_suite: choice.suite.suite(),
            selected_group: choice.selected_group,
            client_hello1_hash: ch1_hash,
            extra: &binding,
        };
        let mut cookie = [0u8; MAX_DTLS13_COOKIE_LEN];
        let Ok(cookie_len) = self.cookies.mint_dtls13(unix, peer, &state, &mut cookie) else {
            return Accept::Drop(DropReason::Internal);
        };
        let cookie = &cookie[..cookie_len];
        // the HelloRetryRequest body goes after the room for the fragment
        // header, which `plaintext_handshake` writes into the scratch
        let (frag_buf, body_buf) = self.scratch.split_at_mut(MAX_CLIENT_HELLO_LEN / 2);
        let Ok(hrr_len) = wire::hello_retry_request(
            choice.suite.suite(),
            choice.selected_group,
            cookie,
            body_buf,
        ) else {
            return Accept::Drop(DropReason::Internal);
        };
        let record_seq = reply.record_seq;
        // RFC 9147 §5.2: "The first message each side transmits in each
        // association always has message_seq = 0". The record reuses the
        // ClientHello's sequence number, as RFC 6347 §4.2.1 asks of a
        // DTLS 1.2 HelloVerifyRequest (RFC 9147 has no rule here; see
        // docs/DESIGN.md §3.12, "As implemented (M8)").
        let Ok(n) = wire::plaintext_handshake(
            HandshakeType::SERVER_HELLO,
            0,
            &body_buf[..hrr_len],
            record_seq,
            frag_buf,
            out,
        ) else {
            return Accept::Drop(DropReason::BufferTooSmall);
        };
        // RFC 9147 §5.1: "A server SHOULD limit the amount of data it sends
        // toward a client address to three times the amount of data sent
        // by the client before it verifies that the client is able to
        // receive data at that address." An ACK sent for the hello counts.
        if n > reply.received.saturating_mul(3).saturating_sub(reply.sent) {
            return Accept::Drop(DropReason::Amplification);
        }
        // its next fragmented hello is most likely the ClientHello2: the
        // pool buffers it whole, in its reserve. Only when ClientHello2 is
        // likely to come in fragments. A *strong* entry, which only another
        // strong one can push out of the table, when the sender paid for
        // it: ClientHello1 came in fragments or in a datagram of
        // REMEMBER_FROM bytes or more. A *weak* one when only ClientHello2
        // will be long (a requested share added to a short ClientHello1):
        // small spoofed hellos can cycle those, not the strong ones
        let ch2 = hello
            .ch_body
            .len()
            .saturating_add(4 + cookie_len)
            .saturating_add(
                choice
                    .selected_group
                    .and_then(|g| g.client_share_len())
                    .unwrap_or(0),
            );
        let strong = reply.fragmented || reply.received >= REMEMBER_FROM;
        if strong || ch2 >= REMEMBER_FROM {
            self.pool.remember(peer, now, strong);
        }
        Accept::Reply(n)
    }

    /// Continues from a valid cookie: rebuilds the HelloRetryRequest (into
    /// `hrr`, its length returned) and what the transcript starts from,
    /// checks ClientHello2 against the cookie, negotiates. No public-key
    /// operation: those are the connection's.
    #[allow(clippy::type_complexity)]
    fn after_cookie<'a>(
        &mut self,
        config: &Arc<ServerConfig>,
        hello: &Hello<'a>,
        cookie: &[u8],
        state: HrrState<'_>,
        hrr: &mut [u8; 512],
    ) -> Result<(hello::Negotiated<'a>, AfterRetry, ClientHello1Hash, usize), Error> {
        let suite = config.suite(state.cipher_suite).ok_or(Error::illegal(
            "the cookie's cipher suite is not configured",
        ))?;
        // RFC 8446 §4.1.2: ClientHello2 repeats ClientHello1 but for the
        // fields a HelloRetryRequest may change
        let binding = config
            .provider
            .hash(HashAlgorithm::Sha256)
            .and_then(|h| hello::retry_binding(h, hello, &mut self.scratch))
            .ok_or(Error::Internal("ClientHello2 binding"))?;
        if state.extra.len() != BINDING_LEN || !config.provider.ct_eq(state.extra, &binding) {
            return Err(Error::illegal(
                "ClientHello2 changed more than a HelloRetryRequest allows",
            ));
        }
        let ch1_hash = ClientHello1Hash::new(suite, state.client_hello1_hash)
            .map_err(|_| Error::illegal("the cookie's ClientHello1 hash"))?;
        let hrr_len =
            wire::hello_retry_request(state.cipher_suite, state.selected_group, cookie, hrr)
                .map_err(|_| Error::Internal("HelloRetryRequest rebuild"))?;
        let after = AfterRetry {
            suite: state.cipher_suite,
            selected_group: state.selected_group,
        };
        let neg = hello::negotiate(config, hello, Some(after))?;
        Ok((neg, after, ch1_hash, hrr_len))
    }

    /// A ClientHello answered as DTLS 1.2 (RFC 6347 §4.2.1): a
    /// HelloVerifyRequest with a cookie bound to the address and the
    /// ClientHello's fields, and a connection once the client repeats the
    /// hello with that cookie. An invalid cookie is treated like none
    /// ("it SHOULD treat it the same as a ClientHello with no cookie"):
    /// a new HelloVerifyRequest, no alert.
    #[cfg(feature = "dtls12")]
    #[allow(clippy::too_many_arguments)]
    fn accept12(
        &mut self,
        config: &Arc<ServerConfig>,
        hello: &Hello<'_>,
        peer: &ClientAddress,
        unix: UnixTime,
        setup: SetupParts<'_>,
        require_cookie: bool,
        finish: Finish,
        out: &mut [u8],
    ) -> Accept {
        use crate::handshake::server12::{choose_suite12, first_flight_bound12, negotiate12};
        let alert = |e: Error, out: &mut [u8]| match e.alert() {
            Some(a) => match wire::plaintext_alert12(a, setup.record_seq, out) {
                Ok(n) => Accept::Reply(n),
                Err(_) => Accept::Drop(DropReason::BufferTooSmall),
            },
            None => Accept::Drop(DropReason::Internal),
        };
        let connect = |validated: bool, params, out: &mut [u8]| {
            finish12(finish, config, hello, setup, params, validated, peer, out)
        };
        let Some(fields) = ClientHelloParams::from_client_hello(&hello.ch) else {
            return Accept::Drop(DropReason::Malformed);
        };
        let cookie = hello.ch.cookie;
        if !cookie.is_empty() {
            match self.cookies.verify_dtls12(unix, peer, &fields, cookie) {
                // From here on the address is validated: every refusal gets
                // its alert.
                Ok(()) => {
                    return match negotiate12(config, hello) {
                        Ok(p) => connect(true, p, out),
                        Err(e) => alert(e, out),
                    };
                }
                // RFC 6347 §4.2.1: "If a server receives a ClientHello with
                // an invalid cookie, it SHOULD treat it the same as a
                // ClientHello with no cookie."
                Err(e) if e.is_invalid() => {}
                Err(_) => return Accept::Drop(DropReason::Internal),
            }
        }
        if !require_cookie && hello.problem12.is_none() && choose_suite12(config, hello).is_some() {
            // RFC 6347 §4.2.1: "If the server is being operated in an
            // environment where amplification is not a problem, the server
            // MAY be configured not to perform a cookie exchange." As for
            // DTLS 1.3, only when two transmissions of flight 4 fit in three
            // times the ClientHello (docs/DESIGN.md §3.13, "As implemented
            // (M9)")
            let params = match negotiate12(config, hello) {
                Ok(p) => p,
                Err(e) => return alert(e, out),
            };
            let fits = first_flight_bound12(config, hello, &params)
                .is_ok_and(|bound| bound.saturating_mul(2) <= setup.datagram_len.saturating_mul(3));
            if fits {
                return connect(false, params, out);
            }
        }
        self.hello_verify(
            &fields,
            peer,
            unix,
            setup.record_seq,
            setup.datagram_len,
            out,
        )
    }

    /// Answers a DTLS 1.2 ClientHello without a valid cookie with a
    /// HelloVerifyRequest (RFC 6347 §4.2.1).
    #[cfg(feature = "dtls12")]
    fn hello_verify(
        &mut self,
        fields: &ClientHelloParams<'_>,
        peer: &ClientAddress,
        unix: UnixTime,
        record_seq: u64,
        datagram_len: usize,
        out: &mut [u8],
    ) -> Accept {
        let mut cookie = [0u8; DTLS12_COOKIE_LEN];
        let Ok(cookie_len) = self.cookies.mint_dtls12(unix, peer, fields, &mut cookie) else {
            return Accept::Drop(DropReason::Internal);
        };
        let (frag_buf, body_buf) = self.scratch.split_at_mut(MAX_CLIENT_HELLO_LEN / 2);
        let Ok(hvr_len) = wire::hello_verify_request(&cookie[..cookie_len], body_buf) else {
            return Accept::Drop(DropReason::Internal);
        };
        // RFC 6347 §4.2.2: the HelloVerifyRequest is message 0; §4.2.1: "the
        // server MUST use the record sequence number in the ClientHello as
        // the record sequence number in the HelloVerifyRequest"
        let Ok(n) = wire::plaintext_handshake(
            HandshakeType::HELLO_VERIFY_REQUEST,
            0,
            &body_buf[..hvr_len],
            record_seq,
            frag_buf,
            out,
        ) else {
            return Accept::Drop(DropReason::BufferTooSmall);
        };
        // RFC 6347 §4.2.1: the cookie exchange keeps the server from being
        // used "as an amplifier"; the HelloVerifyRequest itself is smaller
        // than any ClientHello, checked all the same
        if n > datagram_len.saturating_mul(3) {
            return Accept::Drop(DropReason::Amplification);
        }
        Accept::Reply(n)
    }
}

/// Where a HelloRetryRequest goes and what it may cost.
#[derive(Clone, Copy)]
struct Reply {
    /// Its record sequence number.
    record_seq: u64,
    /// The bytes of the datagrams that carried the hello.
    received: usize,
    /// The bytes already sent for the hello (ACKs).
    sent: usize,
    /// The hello came in fragments.
    fragmented: bool,
}

/// The ClientHello1 datagram length, or the ClientHello2 length
/// (estimated), from which the pool remembers the address of an
/// unfragmented ClientHello1 it answers: below that, ClientHello2 most
/// likely comes whole on today's paths (and if not, it is answered after
/// its retransmission, [`DropReason::RetryBuffered`]).
const REMEMBER_FROM: usize = 1000;

/// Gives the ClientHello fragments of `datagram` (unprotected handshake
/// records of epoch 0) to the pool. The datagram's length goes to the
/// hello's reply budget once.
fn pool_datagram(
    pool: &mut Pool,
    stream: Option<&StreamSetup>,
    may_stream: bool,
    now: Instant,
    peer: &ClientAddress,
    datagram: &[u8],
) -> Pooled {
    let mut charge = datagram.len();
    let mut result = Pooled::Refused;
    let mut taken = 0;
    for rec in crate::codec::records(datagram) {
        let Ok(crate::codec::RawRecord::Plaintext(rec)) = rec else {
            break;
        };
        if rec.content_type != crate::codec::ContentType::HANDSHAKE || rec.epoch != 0 {
            break;
        }
        for frag in crate::codec::handshake_fragments(rec.fragment) {
            let Ok(frag) = frag else { break };
            if frag.msg_type != HandshakeType::CLIENT_HELLO {
                continue;
            }
            if taken == MAX_FRAGMENTS_PER_DATAGRAM {
                return result;
            }
            taken += 1;
            match pool.push(
                now,
                peer,
                rec.sequence_number,
                &frag,
                charge,
                stream,
                may_stream,
            ) {
                r @ (Pooled::Complete(_) | Pooled::Streamed(_)) => return r,
                Pooled::Pending => {
                    charge = 0;
                    if !matches!(result, Pooled::Ack(_)) {
                        result = Pooled::Pending;
                    }
                }
                Pooled::Ack(a) => {
                    charge = 0;
                    result = Pooled::Ack(a);
                }
                Pooled::Malformed => {
                    if matches!(result, Pooled::Refused) {
                        result = Pooled::Malformed;
                    }
                }
                Pooled::Refused => {}
            }
        }
    }
    result
}

/// What the acceptor knows of the ClientHello datagram.
#[derive(Clone, Copy)]
struct SetupParts<'a> {
    now: Instant,
    body: &'a [u8],
    message_seq: u16,
    record_seq: u64,
    datagram_len: usize,
}

impl<'a> SetupParts<'a> {
    fn into_setup<'s>(
        self,
        hello: &'s Hello<'a>,
        neg: hello::Negotiated<'a>,
        retry: Option<Retry<'s>>,
        validated: bool,
    ) -> Setup<'s>
    where
        'a: 's,
    {
        Setup {
            now: self.now,
            hello,
            client_hello: self.body,
            message_seq: self.message_seq,
            record_seq: self.record_seq,
            retry,
            negotiated: neg,
            validated,
            datagram_len: self.datagram_len,
        }
    }
}

/// Whether a ClientHello that makes a connection gets it now
/// ([`Acceptor::accept`]) or as a [`ValidatedHello`] ([`Acceptor::validate`]).
#[derive(Clone, Copy, PartialEq, Eq)]
enum Finish {
    Build,
    Defer,
}

/// The HelloRetryRequest a ClientHello2 answers, as the cookie gave it.
struct RetryParts<'a> {
    after: AfterRetry,
    client_hello1_hash: ClientHello1Hash,
    hello_retry_request: &'a [u8],
}

/// A DTLS 1.3 ClientHello that makes a connection: now, or later.
#[allow(clippy::too_many_arguments)]
fn finish13(
    finish: Finish,
    config: &Arc<ServerConfig>,
    hello: &Hello<'_>,
    setup: SetupParts<'_>,
    neg: hello::Negotiated<'_>,
    retry: Option<RetryParts<'_>>,
    validated: bool,
    peer: &ClientAddress,
    out: &mut [u8],
) -> Accept {
    if finish == Finish::Defer {
        let accepted = AcceptedHello {
            server_name: hello.server_name.map(str::to_owned),
            alpn: neg.alpn.clone(),
            address_validated: validated,
        };
        let retry = retry.map(|r| OwnedRetry {
            after: r.after,
            client_hello1_hash: r.client_hello1_hash,
            hello_retry_request: r.hello_retry_request.to_vec(),
        });
        return Accept::Validated(Box::new(ValidatedHello::new(
            config,
            setup,
            *peer,
            accepted,
            Kind::V13 { retry },
        )));
    }
    let retry = retry.map(|r| Retry {
        client_hello1_hash: r.client_hello1_hash,
        hello_retry_request: r.hello_retry_request,
    });
    match Connection13::accept(config, setup.into_setup(hello, neg, retry, validated)) {
        Ok(conn) => new_connection(conn.into(), hello, validated),
        Err(e) => alert13(&e, setup.record_seq, out),
    }
}

/// A DTLS 1.2 ClientHello that makes a connection: now, or later.
#[cfg(feature = "dtls12")]
#[allow(clippy::too_many_arguments)]
fn finish12(
    finish: Finish,
    config: &Arc<ServerConfig>,
    hello: &Hello<'_>,
    setup: SetupParts<'_>,
    params: crate::handshake::server12::Params12,
    validated: bool,
    peer: &ClientAddress,
    out: &mut [u8],
) -> Accept {
    use crate::handshake::server12::{Connection12, Setup12};
    if finish == Finish::Defer {
        let accepted = AcceptedHello {
            server_name: hello.server_name.map(str::to_owned),
            alpn: params.alpn.clone(),
            address_validated: validated,
        };
        return Accept::Validated(Box::new(ValidatedHello::new(
            config,
            setup,
            *peer,
            accepted,
            Kind::V12 { params },
        )));
    }
    let setup12 = Setup12 {
        now: setup.now,
        hello,
        client_hello: setup.body,
        message_seq: setup.message_seq,
        record_seq: setup.record_seq,
        params,
        validated,
        datagram_len: setup.datagram_len,
    };
    match Connection12::accept(config, setup12) {
        Ok(conn) => new_connection(conn.into(), hello, validated),
        Err(e) => alert12(&e, setup.record_seq, out),
    }
}

/// The alert for a refusal after the address is validated (DTLS 1.3).
fn alert13(e: &Error, record_seq: u64, out: &mut [u8]) -> Accept {
    match e.alert() {
        Some(a) => match wire::plaintext_alert(a, record_seq, out) {
            Ok(n) => Accept::Reply(n),
            Err(_) => Accept::Drop(DropReason::BufferTooSmall),
        },
        None => Accept::Drop(DropReason::Internal),
    }
}

/// The same in DTLS 1.2.
#[cfg(feature = "dtls12")]
fn alert12(e: &Error, record_seq: u64, out: &mut [u8]) -> Accept {
    match e.alert() {
        Some(a) => match wire::plaintext_alert12(a, record_seq, out) {
            Ok(n) => Accept::Reply(n),
            Err(_) => Accept::Drop(DropReason::BufferTooSmall),
        },
        None => Accept::Drop(DropReason::Internal),
    }
}

/// [`OwnedRetry`]'s HelloRetryRequest, owned.
struct OwnedRetry {
    after: AfterRetry,
    client_hello1_hash: ClientHello1Hash,
    hello_retry_request: Vec<u8>,
}

/// What each version needs besides the ClientHello.
enum Kind {
    V13 {
        retry: Option<OwnedRetry>,
    },
    #[cfg(feature = "dtls12")]
    V12 {
        params: crate::handshake::server12::Params12,
    },
}

/// A ClientHello the acceptor validated ([`Acceptor::validate`]) whose
/// connection is not built yet: the cookie is checked (or, under
/// [`CookiePolicy::WhenNeeded`], not needed), the configuration chosen
/// and the parameters negotiated, so the connection cannot be refused for
/// them any more. It owns what [`build`](Self::build) needs (the
/// ClientHello, about 1.5 KB for a hybrid share, and the chosen
/// configuration), and can be sent to another thread or task.
///
/// Building does the expensive part: the key exchange (with ML-KEM, an
/// encapsulation), the CertificateVerify or ServerKeyExchange signature,
/// the key schedule and the connection's buffers. Apply admission checks
/// before it, and drop the value to refuse the client: nothing was sent
/// and nothing else is kept.
pub struct ValidatedHello {
    config: Arc<ServerConfig>,
    body: Vec<u8>,
    message_seq: u16,
    record_seq: u64,
    datagram_len: usize,
    peer: ClientAddress,
    hello: AcceptedHello,
    random: [u8; 32],
    validated_at: Instant,
    kind: Kind,
}

impl fmt::Debug for ValidatedHello {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ValidatedHello")
            .field("version", &self.version())
            .field("peer", &self.peer)
            .field("hello", &self.hello)
            .finish_non_exhaustive()
    }
}

impl ValidatedHello {
    fn new(
        config: &Arc<ServerConfig>,
        setup: SetupParts<'_>,
        peer: ClientAddress,
        hello: AcceptedHello,
        kind: Kind,
    ) -> Self {
        let mut random = [0u8; 32];
        // the ClientHello body: legacy_version (2), then random (32)
        if let Some(r) = setup.body.get(2..34) {
            random.copy_from_slice(r);
        }
        Self {
            config: config.clone(),
            body: setup.body.to_vec(),
            message_seq: setup.message_seq,
            record_seq: setup.record_seq,
            datagram_len: setup.datagram_len,
            peer,
            hello,
            random,
            validated_at: setup.now,
            kind,
        }
    }

    /// What routing needs: the server name, the negotiated ALPN, whether
    /// the cookie validated the address
    /// ([`AcceptedHello::may_replace_existing`]).
    pub fn hello(&self) -> &AcceptedHello {
        &self.hello
    }

    /// The negotiated protocol version.
    pub fn version(&self) -> DtlsVersion {
        match self.kind {
            Kind::V13 { .. } => DtlsVersion::Dtls13,
            #[cfg(feature = "dtls12")]
            Kind::V12 { .. } => DtlsVersion::Dtls12,
        }
    }

    /// The client's address, as given to the acceptor.
    pub fn peer(&self) -> &ClientAddress {
        &self.peer
    }

    /// The `random` of the ClientHello (see
    /// [`Acceptor::client_hello_random`]): a ClientHello with the same
    /// random is a retransmission of this one.
    pub fn client_random(&self) -> [u8; 32] {
        self.random
    }

    /// Whether `datagram` carries this ClientHello again (a ClientHello
    /// with the same random, [`Acceptor::client_hello_random`]): a
    /// retransmission to drop while this value waits to be built.
    pub fn is_retransmission(&self, datagram: &[u8]) -> bool {
        Acceptor::client_hello_random(datagram) == Some(self.random)
    }

    /// The `now` given to the [`Acceptor::validate`] call that made this
    /// value: to drop values that waited too long.
    pub fn validated_at(&self) -> Instant {
        self.validated_at
    }

    /// The configuration chosen for the client.
    pub fn config(&self) -> &Arc<ServerConfig> {
        &self.config
    }

    /// Bytes this value holds, approximately (the configuration, shared,
    /// not counted).
    pub fn memory_usage(&self) -> usize {
        let retry = match &self.kind {
            Kind::V13 { retry: Some(r) } => r.hello_retry_request.capacity(),
            _ => 0,
        };
        core::mem::size_of::<Self>()
            .saturating_add(self.body.capacity())
            .saturating_add(retry)
            .saturating_add(self.hello.server_name.as_ref().map_or(0, String::capacity))
            .saturating_add(self.hello.alpn.as_ref().map_or(0, Vec::capacity))
    }

    /// Builds the connection: [`Accept::New`], with the first flight
    /// ready ([`ServerConnection::poll_transmit`]) and its timers started
    /// at `now`; or [`Accept::Reply`] with an alert in `out` (for example
    /// an invalid key share, found by the key exchange) to send to the
    /// client; or [`Accept::Drop`] for a local failure. The same as
    /// [`Acceptor::accept`] would have returned for the ClientHello.
    ///
    /// In DTLS 1.3 the build negotiates again from the ClientHello, so
    /// the configuration's
    /// [`ResolvesServerCert::resolve`](crate::cert::ResolvesServerCert::resolve)
    /// is called twice for a hello taken through `validate` and `build`
    /// (once in each; `accept` calls it once). A resolver should give the
    /// same answer for the same hello; if it gives none at the build, the
    /// result is [`Accept::Reply`] with a handshake_failure alert. (DTLS
    /// 1.2 keeps what `validate` negotiated.)
    pub fn build(self, now: Instant, out: &mut [u8]) -> Accept {
        let Self {
            config,
            body,
            message_seq,
            record_seq,
            datagram_len,
            peer,
            hello: accepted,
            kind,
            ..
        } = self;
        let Ok(hello) = Hello::parse(&body, crate::codec::Limits::DEFAULT) else {
            return Accept::Drop(DropReason::Internal);
        };
        let setup = SetupParts {
            now,
            body: &body,
            message_seq,
            record_seq,
            datagram_len,
        };
        let validated = accepted.address_validated;
        match kind {
            Kind::V13 { retry } => {
                let after = retry.as_ref().map(|r| r.after);
                let neg = match hello::negotiate(&config, &hello, after) {
                    Ok(neg) => neg,
                    Err(e) => return alert13(&e, record_seq, out),
                };
                let retry = retry.as_ref().map(|r| RetryParts {
                    after: r.after,
                    client_hello1_hash: r.client_hello1_hash.clone(),
                    hello_retry_request: &r.hello_retry_request,
                });
                finish13(
                    Finish::Build,
                    &config,
                    &hello,
                    setup,
                    neg,
                    retry,
                    validated,
                    &peer,
                    out,
                )
            }
            #[cfg(feature = "dtls12")]
            Kind::V12 { params } => finish12(
                Finish::Build,
                &config,
                &hello,
                setup,
                params,
                validated,
                &peer,
                out,
            ),
        }
    }
}

fn new_connection(conn: ServerConnection, hello: &Hello<'_>, validated: bool) -> Accept {
    let accepted = AcceptedHello {
        server_name: hello.server_name.map(str::to_owned),
        alpn: conn.alpn().map(<[u8]>::to_vec),
        address_validated: validated,
    };
    Accept::New {
        conn: Box::new(conn),
        hello: accepted,
    }
}
