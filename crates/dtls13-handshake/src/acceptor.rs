//! The stateless acceptor: answers new clients with a HelloRetryRequest
//! carrying a cookie, and makes a connection only for a ClientHello whose
//! cookie proves the client's address (RFC 9147 §5.1).

use core::fmt;
use std::sync::Arc;
use std::time::Instant;

use dtls13_cert::ClientHelloInfo;
use dtls13_codec::{AlertDescription, HandshakeType};
use dtls13_cookie::{ClientAddress, CookieKeys, HrrState, MAX_DTLS13_COOKIE_LEN, UnixTime};
use dtls13_keys::ClientHello1Hash;

use crate::config::{ServerConfig, SystemTimeProvider, TimeProvider};
use crate::error::Error;
use crate::hello::{self, AfterRetry, BINDING_LEN, Hello};
use crate::server::{Retry, ServerConnection, Setup, first_flight_bound};
use crate::wire;

/// The largest ClientHello body the acceptor reads from one datagram. A
/// longer one (or one in several fragments, for example with a hybrid key
/// share) waits for milestone M10, which adds a bounded pool for
/// fragmented ClientHellos (docs/DESIGN.md §7.2).
pub const MAX_CLIENT_HELLO_LEN: usize = 16 * 1024;

/// Chooses the configuration for a ClientHello (for example by server
/// name), or refuses the client.
pub trait ChooseConfig: Send + Sync + fmt::Debug {
    /// The configuration for this ClientHello, or `None` to drop it.
    fn choose(&self, hello: &ClientHelloInfo<'_>) -> Option<Arc<ServerConfig>>;
}

impl ChooseConfig for Arc<ServerConfig> {
    fn choose(&self, _hello: &ClientHelloInfo<'_>) -> Option<Arc<ServerConfig>> {
        Some(Arc::clone(self))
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
    /// The ClientHello is fragmented (milestone M10) or longer than
    /// [`MAX_CLIENT_HELLO_LEN`].
    Fragmented,
    /// The ClientHello does not offer DTLS 1.3 (DTLS 1.2 comes with
    /// milestone M11).
    NotDtls13,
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
    /// Dropped silently.
    Drop(DropReason),
}

/// The stateless acceptor (docs/DESIGN.md §4.1). One per receive loop:
/// [`accept`](Self::accept) takes `&mut self` for its scratch buffer and
/// to refresh its cookie keys, and keeps nothing per client.
pub struct Acceptor {
    chooser: Arc<dyn ChooseConfig>,
    cookies: CookieKeys,
    always: bool,
    time: Arc<dyn TimeProvider>,
    scratch: Vec<u8>,
}

impl fmt::Debug for Acceptor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Acceptor")
            .field("chooser", &self.chooser)
            .field("always_cookie", &self.always)
            .finish_non_exhaustive()
    }
}

impl Acceptor {
    /// An acceptor that picks configurations with `chooser`. Wall-clock
    /// time for the cookies comes from `SystemTime::now()`
    /// ([`with_time_provider`](Self::with_time_provider) to change it).
    pub fn new(chooser: Arc<dyn ChooseConfig>, policy: CookiePolicy) -> Self {
        let (cookies, always) = match policy {
            CookiePolicy::Always(k) => (k, true),
            CookiePolicy::WhenNeeded(k) => (k, false),
        };
        Self {
            chooser,
            cookies,
            always,
            time: Arc::new(SystemTimeProvider),
            scratch: vec![0; MAX_CLIENT_HELLO_LEN + 64],
        }
    }

    /// An acceptor with one configuration for every client.
    pub fn with_config(config: Arc<ServerConfig>, policy: CookiePolicy) -> Self {
        Self::new(Arc::new(config), policy)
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
    /// - a connection, and the datagram is not a ClientHello, or is a
    ///   ClientHello with the connection's own
    ///   [`client_random`](ServerConnection::client_random) (a
    ///   retransmission, which the connection answers by resending its
    ///   flight): [`Route::Connection`], for
    ///   [`ServerConnection::handle_datagram`];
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
                if wire::client_hello_random(&frag) == Some(conn.client_random()) {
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
        self.accept_inner(now, peer, datagram, out, require)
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
        self.accept_inner(now, peer, datagram, out, true)
    }

    fn accept_inner(
        &mut self,
        now: Instant,
        peer: &ClientAddress,
        datagram: &[u8],
        out: &mut [u8],
        require_cookie: bool,
    ) -> Accept {
        let unix = UnixTime::from_secs(self.time.now().as_secs());
        // cheap within a period; only an optimisation (dtls13-cookie)
        let _ = self.cookies.refresh(unix);
        let Some((record_seq, frag)) = wire::first_client_hello(datagram) else {
            return Accept::Drop(DropReason::NotClientHello);
        };
        if !frag.is_complete() || frag.fragment.len() > MAX_CLIENT_HELLO_LEN {
            return Accept::Drop(DropReason::Fragmented);
        }
        let body = frag.fragment;
        let Ok(hello) = Hello::parse(body, dtls13_codec::Limits::DEFAULT) else {
            return Accept::Drop(DropReason::Malformed);
        };
        if !hello.offers_dtls13 {
            return Accept::Drop(DropReason::NotDtls13);
        }
        let Some(config) = self.chooser.choose(&hello.info()) else {
            return Accept::Drop(DropReason::NoConfig);
        };
        let alert =
            |a: AlertDescription, out: &mut [u8]| match wire::plaintext_alert(a, record_seq, out) {
                Ok(n) => Accept::Reply(n),
                Err(_) => Accept::Drop(DropReason::BufferTooSmall),
            };
        let setup = SetupParts {
            now,
            body,
            message_seq: frag.message_seq,
            record_seq,
            datagram_len: datagram.len(),
        };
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
            return match self.after_cookie(&config, &hello, cookie, state, setup) {
                Ok(conn) => new_connection(conn, &hello, true),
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
                .is_ok_and(|bound| bound.saturating_mul(2) <= datagram.len().saturating_mul(3));
            if fits {
                return match ServerConnection::accept(
                    &config,
                    setup.into_setup(&hello, neg, None, false),
                ) {
                    Ok(conn) => new_connection(conn, &hello, false),
                    Err(e) => match e.alert() {
                        Some(a) => alert(a, out),
                        None => Accept::Drop(DropReason::Internal),
                    },
                };
            }
        }
        self.hello_retry(&config, &hello, peer, unix, record_seq, datagram.len(), out)
    }

    /// Answers a ClientHello without a cookie with a HelloRetryRequest.
    #[allow(clippy::too_many_arguments)]
    fn hello_retry(
        &mut self,
        config: &ServerConfig,
        hello: &Hello<'_>,
        peer: &ClientAddress,
        unix: UnixTime,
        record_seq: u64,
        datagram_len: usize,
        out: &mut [u8],
    ) -> Accept {
        let Some(choice) = hello::choose_hrr(config, hello) else {
            return Accept::Drop(DropReason::NoCommonParameters);
        };
        let body = hello.ch_body;
        // Hash(ClientHello1) = Hash(msg_type || uint24 length || body)
        // (RFC 8446 §4.4.1), in one call so that nothing is allocated
        let Some(header_and_body) = self.scratch.get_mut(..body.len() + 4) else {
            return Accept::Drop(DropReason::Fragmented);
        };
        let [_, a, b, c] = (body.len() as u32).to_be_bytes();
        header_and_body[..4].copy_from_slice(&[HandshakeType::CLIENT_HELLO.0, a, b, c]);
        header_and_body[4..].copy_from_slice(body);
        let ch1_hash = choice.suite.hash().hash(header_and_body);
        let Some(binding) = hello::retry_binding(choice.suite, hello, &mut self.scratch) else {
            return Accept::Drop(DropReason::Internal);
        };
        let state = HrrState {
            cipher_suite: choice.suite.suite(),
            selected_group: choice.selected_group,
            client_hello1_hash: ch1_hash.as_bytes(),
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
        // receive data at that address."
        if n > datagram_len.saturating_mul(3) {
            return Accept::Drop(DropReason::Amplification);
        }
        Accept::Reply(n)
    }

    /// Continues from a valid cookie: rebuilds the HelloRetryRequest and
    /// the transcript, checks ClientHello2 against the cookie, negotiates.
    fn after_cookie(
        &mut self,
        config: &Arc<ServerConfig>,
        hello: &Hello<'_>,
        cookie: &[u8],
        state: HrrState<'_>,
        setup: SetupParts<'_>,
    ) -> Result<ServerConnection, Error> {
        let suite = config.suite(state.cipher_suite).ok_or(Error::illegal(
            "the cookie's cipher suite is not configured",
        ))?;
        // RFC 8446 §4.1.2: ClientHello2 repeats ClientHello1 but for the
        // fields a HelloRetryRequest may change
        let binding = hello::retry_binding(suite, hello, &mut self.scratch)
            .ok_or(Error::Internal("ClientHello2 binding"))?;
        if state.extra.len() != BINDING_LEN || !config.provider.ct_eq(state.extra, &binding) {
            return Err(Error::illegal(
                "ClientHello2 changed more than a HelloRetryRequest allows",
            ));
        }
        let ch1_hash = ClientHello1Hash::new(suite, state.client_hello1_hash)
            .map_err(|_| Error::illegal("the cookie's ClientHello1 hash"))?;
        let mut hrr = [0u8; 512];
        let hrr_len =
            wire::hello_retry_request(state.cipher_suite, state.selected_group, cookie, &mut hrr)
                .map_err(|_| Error::Internal("HelloRetryRequest rebuild"))?;
        let neg = hello::negotiate(
            config,
            hello,
            Some(AfterRetry {
                suite: state.cipher_suite,
                selected_group: state.selected_group,
            }),
        )?;
        let retry = Retry {
            client_hello1_hash: ch1_hash,
            hello_retry_request: &hrr[..hrr_len],
        };
        ServerConnection::accept(config, setup.into_setup(hello, neg, Some(retry), true))
    }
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
