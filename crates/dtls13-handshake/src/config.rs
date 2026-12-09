//! The server configuration.

use core::fmt;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use dtls13_cert::{CertifiedKey, ClientCertVerifier, ResolvesServerCert, StaticCertResolver};
use dtls13_codec::{CipherSuite, NamedGroup};
use dtls13_crypto::{CryptoProvider, KxGroup, Tls13Suite};
use dtls13_fragment::{DEFAULT_MAX_ACK_RECORDS, ReassemblyLimits, TimerConfig};
use dtls13_record::{MAX_INNER_PLAINTEXT_LEN, MIN_RECORD_SIZE_LIMIT, RecordConfig};

use crate::error::Error;

/// Wall-clock time, for what needs it: cookie timestamps and the validity
/// of client certificates. Monotonic time comes in as an `Instant` with
/// every call instead.
pub trait TimeProvider: Send + Sync + fmt::Debug {
    /// The time since the Unix epoch.
    fn now(&self) -> Duration;
}

/// [`TimeProvider`] from `SystemTime::now()`.
#[derive(Clone, Copy, Debug, Default)]
pub struct SystemTimeProvider;

impl TimeProvider for SystemTimeProvider {
    fn now(&self) -> Duration {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or(Duration::ZERO)
    }
}

/// The default handshake deadline (docs/DESIGN.md §5.5, decision Q2).
pub const DEFAULT_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(30);

/// The default largest datagram the server sends.
pub const DEFAULT_MTU: usize = 1200;

/// The smallest `mtu` accepted: room for a record header, a handshake
/// fragment header and some payload.
pub const MIN_MTU: usize = 128;

/// How long the server keeps the client's handshake keys (epoch 2) after
/// the handshake, to acknowledge a retransmitted final flight: twice the
/// maximum segment lifetime of RFC 793 (2 x 2 minutes), as RFC 9147
/// §5.8.1 asks ("for at least twice the default MSL ... the server MUST
/// respond to retransmission of the client's final flight with a
/// retransmit of its ACK").
pub const DEFAULT_FINAL_FLIGHT_LINGER: Duration = Duration::from_secs(240);

/// How long the client's previous read keys are kept after it moved to
/// new keys with a KeyUpdate, for reordered records: one maximum segment
/// lifetime (RFC 9147 §4.2.1: implementations "MAY choose to retain keying
/// material from previous epochs for up to the default MSL").
pub const DEFAULT_OLD_EPOCH_LINGER: Duration = Duration::from_secs(120);

/// The shortest time between two KeyUpdates the server sends in answer to
/// the client's update_requested (docs/DESIGN.md §5.8: the peer's
/// KeyUpdates are rate-limited).
pub const DEFAULT_KEY_UPDATE_ANSWER_INTERVAL: Duration = Duration::from_secs(1);

/// The bounds on what a connection keeps for the peer (docs/DESIGN.md
/// §5.4).
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Limits {
    /// Reassembly of the client's handshake messages: the size of each
    /// message type, the bytes buffered, how far ahead
    /// (`dtls13-fragment`).
    pub reassembly: ReassemblyLimits,
    /// Record numbers kept for ACKs (RFC 9147 §7).
    pub max_ack_records: usize,
    /// Caps applied when decoding the client's messages (extensions, key
    /// shares, message length).
    pub codec: dtls13_codec::Limits,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            reassembly: ReassemblyLimits::default(),
            max_ack_records: DEFAULT_MAX_ACK_RECORDS,
            codec: dtls13_codec::Limits::DEFAULT,
        }
    }
}

/// The configuration of a DTLS 1.3 server: what it offers, its
/// certificates, its limits and timers. Built with
/// `ServerConfig::builder` (feature `aws-lc-rs`) or
/// [`ServerConfig::builder_with_provider`]
/// and shared by every connection that uses it (`Arc<ServerConfig>`).
pub struct ServerConfig {
    pub(crate) provider: Arc<dyn CryptoProvider>,
    pub(crate) suites: Vec<&'static Tls13Suite>,
    pub(crate) groups: Vec<&'static dyn KxGroup>,
    pub(crate) cert_resolver: Arc<dyn ResolvesServerCert>,
    pub(crate) client_verifier: Option<Arc<dyn ClientCertVerifier>>,
    pub(crate) alpn: Vec<Vec<u8>>,
    pub(crate) limits: Limits,
    pub(crate) timer: TimerConfig,
    pub(crate) handshake_timeout: Duration,
    pub(crate) idle_timeout: Option<Duration>,
    pub(crate) send_empty_ticket: bool,
    pub(crate) mtu: usize,
    pub(crate) record: RecordConfig,
    pub(crate) record_size_limit: u16,
    pub(crate) time: Arc<dyn TimeProvider>,
    pub(crate) final_flight_linger: Duration,
    pub(crate) old_epoch_linger: Duration,
    pub(crate) key_update_answer_interval: Duration,
}

impl fmt::Debug for ServerConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ServerConfig")
            .field(
                "suites",
                &self.suites.iter().map(|s| s.suite()).collect::<Vec<_>>(),
            )
            .field(
                "groups",
                &self.groups.iter().map(|g| g.name()).collect::<Vec<_>>(),
            )
            .field("alpn", &self.alpn)
            .field("client_auth", &self.client_verifier.is_some())
            .field("mtu", &self.mtu)
            .field("handshake_timeout", &self.handshake_timeout)
            .field("idle_timeout", &self.idle_timeout)
            .finish_non_exhaustive()
    }
}

impl ServerConfig {
    /// A builder with the aws-lc-rs provider.
    #[cfg(feature = "aws-lc-rs")]
    #[cfg_attr(docsrs, doc(cfg(feature = "aws-lc-rs")))]
    pub fn builder() -> ServerConfigBuilder {
        Self::builder_with_provider(dtls13_crypto::aws_lc_rs::provider())
    }

    /// A builder with `provider`.
    pub fn builder_with_provider(provider: Arc<dyn CryptoProvider>) -> ServerConfigBuilder {
        ServerConfigBuilder {
            provider,
            suites: None,
            groups: None,
            cert_resolver: None,
            client_verifier: None,
            alpn: Vec::new(),
            limits: Limits::default(),
            timer: TimerConfig::default(),
            handshake_timeout: DEFAULT_HANDSHAKE_TIMEOUT,
            idle_timeout: None,
            send_empty_ticket: true,
            mtu: DEFAULT_MTU,
            record: RecordConfig::default(),
            record_size_limit: MAX_INNER_PLAINTEXT_LEN as u16,
            time: Arc::new(SystemTimeProvider),
            final_flight_linger: DEFAULT_FINAL_FLIGHT_LINGER,
            old_epoch_linger: DEFAULT_OLD_EPOCH_LINGER,
            key_update_answer_interval: DEFAULT_KEY_UPDATE_ANSWER_INTERVAL,
        }
    }

    /// The crypto provider.
    pub fn provider(&self) -> &Arc<dyn CryptoProvider> {
        &self.provider
    }

    /// The cipher suites, in the server's order of preference.
    pub fn cipher_suites(&self) -> impl Iterator<Item = CipherSuite> + '_ {
        self.suites.iter().map(|s| s.suite())
    }

    /// The key exchange groups, in the server's order of preference.
    pub fn groups(&self) -> impl Iterator<Item = NamedGroup> + '_ {
        self.groups.iter().map(|g| g.name())
    }

    /// The client certificate verifier, if clients are asked for
    /// certificates.
    pub fn client_cert_verifier(&self) -> Option<&Arc<dyn ClientCertVerifier>> {
        self.client_verifier.as_ref()
    }

    /// The application protocols (ALPN), in the server's order of
    /// preference.
    pub fn alpn_protocols(&self) -> &[Vec<u8>] {
        &self.alpn
    }

    /// The limits.
    pub fn limits(&self) -> &Limits {
        &self.limits
    }

    /// Whether an empty NewSessionTicket follows the handshake
    /// ([`ServerConfigBuilder::with_empty_session_ticket`]).
    pub fn sends_empty_session_ticket(&self) -> bool {
        self.send_empty_ticket
    }

    /// The idle timeout of established connections, if any.
    pub fn idle_timeout(&self) -> Option<Duration> {
        self.idle_timeout
    }

    /// The largest datagram the server sends.
    pub fn mtu(&self) -> usize {
        self.mtu
    }

    /// The wall clock.
    pub fn time_provider(&self) -> &Arc<dyn TimeProvider> {
        &self.time
    }

    pub(crate) fn suite(&self, suite: CipherSuite) -> Option<&'static Tls13Suite> {
        self.suites.iter().copied().find(|s| s.suite() == suite)
    }

    pub(crate) fn group(&self, group: NamedGroup) -> Option<&'static dyn KxGroup> {
        self.groups.iter().copied().find(|g| g.name() == group)
    }
}

/// Builds a [`ServerConfig`]. Everything has a default except the server's
/// certificates ([`with_cert_resolver`](Self::with_cert_resolver) or
/// [`with_single_cert`](Self::with_single_cert)).
pub struct ServerConfigBuilder {
    provider: Arc<dyn CryptoProvider>,
    suites: Option<Vec<CipherSuite>>,
    groups: Option<Vec<NamedGroup>>,
    cert_resolver: Option<Arc<dyn ResolvesServerCert>>,
    client_verifier: Option<Arc<dyn ClientCertVerifier>>,
    alpn: Vec<Vec<u8>>,
    limits: Limits,
    timer: TimerConfig,
    handshake_timeout: Duration,
    idle_timeout: Option<Duration>,
    send_empty_ticket: bool,
    mtu: usize,
    record: RecordConfig,
    record_size_limit: u16,
    time: Arc<dyn TimeProvider>,
    final_flight_linger: Duration,
    old_epoch_linger: Duration,
    key_update_answer_interval: Duration,
}

impl fmt::Debug for ServerConfigBuilder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ServerConfigBuilder")
            .field("suites", &self.suites)
            .field("groups", &self.groups)
            .field("mtu", &self.mtu)
            .finish_non_exhaustive()
    }
}

/// The default cipher suites, in order of preference: AES-128-GCM,
/// AES-256-GCM, ChaCha20-Poly1305 (those the provider has).
pub const DEFAULT_CIPHER_SUITES: &[CipherSuite] = &[
    CipherSuite::TLS_AES_128_GCM_SHA256,
    CipherSuite::TLS_AES_256_GCM_SHA384,
    CipherSuite::TLS_CHACHA20_POLY1305_SHA256,
];

/// The default groups, in order of preference (docs/DESIGN.md §7.4):
/// X25519MLKEM768 (with the `mlkem` feature, on by default), X25519,
/// secp256r1, secp384r1; those the provider has.
///
/// The hybrid group comes first: with the default
/// [`CookiePolicy::Always`](crate::CookiePolicy::Always) a client that
/// lists it but sent only a classical share is asked for it in the
/// cookie HelloRetryRequest, at no extra round trip (§7.3). Its
/// ClientHello (about 1.4 KB) is often fragmented; the acceptor's pending
/// ClientHello pool reassembles it (§7.2).
#[cfg(feature = "mlkem")]
pub const DEFAULT_GROUPS: &[NamedGroup] = &[
    NamedGroup::X25519_MLKEM768,
    NamedGroup::X25519,
    NamedGroup::SECP256R1,
    NamedGroup::SECP384R1,
];

/// The default groups, in order of preference (docs/DESIGN.md §7.4):
/// X25519, secp256r1, secp384r1; those the provider has. The `mlkem`
/// feature (on by default) puts X25519MLKEM768 first; without it the
/// group can still be configured with
/// [`with_groups`](ServerConfigBuilder::with_groups).
#[cfg(not(feature = "mlkem"))]
pub const DEFAULT_GROUPS: &[NamedGroup] = &[
    NamedGroup::X25519,
    NamedGroup::SECP256R1,
    NamedGroup::SECP384R1,
];

impl ServerConfigBuilder {
    /// The certificates, chosen per ClientHello (for example by server
    /// name with `SniCertResolver`).
    pub fn with_cert_resolver(mut self, resolver: Arc<dyn ResolvesServerCert>) -> Self {
        self.cert_resolver = Some(resolver);
        self
    }

    /// One certificate chain and key for every client.
    pub fn with_single_cert(self, key: Arc<CertifiedKey>) -> Self {
        self.with_cert_resolver(Arc::new(StaticCertResolver::new(key)))
    }

    /// Client certificates (RFC 8446 §4.3.2, §4.4.2): when the verifier
    /// offers client authentication, the server sends a
    /// CertificateRequest with its signature schemes and CA names, checks
    /// the client's chain with `verify_client_cert` and its
    /// CertificateVerify with `verify_signature`. Without a verifier (the
    /// default) no certificate is asked for.
    pub fn with_client_cert_verifier(mut self, verifier: Arc<dyn ClientCertVerifier>) -> Self {
        self.client_verifier = Some(verifier);
        self
    }

    /// The cipher suites, in order of preference. Default
    /// [`DEFAULT_CIPHER_SUITES`].
    pub fn with_cipher_suites(mut self, suites: &[CipherSuite]) -> Self {
        self.suites = Some(suites.to_vec());
        self
    }

    /// The key exchange groups, in order of preference. Default
    /// [`DEFAULT_GROUPS`].
    pub fn with_groups(mut self, groups: &[NamedGroup]) -> Self {
        self.groups = Some(groups.to_vec());
        self
    }

    /// The application protocols the server accepts (ALPN, RFC 7301), in
    /// order of preference. Empty (the default): ALPN is not negotiated.
    pub fn with_alpn_protocols(mut self, protocols: Vec<Vec<u8>>) -> Self {
        self.alpn = protocols;
        self
    }

    /// The limits.
    pub fn with_limits(mut self, limits: Limits) -> Self {
        self.limits = limits;
        self
    }

    /// The retransmission timer (RFC 9147 §5.8.2). Default: 1 s initial,
    /// 60 s cap, 7 retransmissions.
    pub fn with_timer(mut self, timer: TimerConfig) -> Self {
        self.timer = timer;
        self
    }

    /// The handshake deadline. Default 30 s.
    pub fn with_handshake_timeout(mut self, timeout: Duration) -> Self {
        self.handshake_timeout = timeout;
        self
    }

    /// Ends an established connection when no authentic record has come
    /// from the client for `timeout` ([`Error::IdleTimeout`], with a
    /// close_notify; [`ServerConnection::poll_timeout`](crate::ServerConnection::poll_timeout)
    /// includes the deadline). Only the client's protected records count:
    /// what the server sends does not, and nor does anything unprotected
    /// (anyone can send that). `None`, the default, keeps a connection
    /// until it is closed: the application owns its session table and its
    /// eviction (docs/DESIGN.md §4.1), and DTLS has no keep-alive, so a
    /// useful value depends on the application's traffic.
    pub fn with_idle_timeout(mut self, timeout: Option<Duration>) -> Self {
        self.idle_timeout = timeout;
        self
    }

    /// Sends one NewSessionTicket right after the handshake, with
    /// `ticket_lifetime` 0 (RFC 8446 §4.6.1: "a value of zero indicates
    /// that the ticket should be discarded immediately"): no resumption is
    /// offered. On by default, for interoperability: OpenSSL 4.1.1's
    /// client can otherwise stop after the handshake when the server's
    /// first datagram was lost but a later one of its flight arrived; the
    /// ticket gets it going again (docs/DESIGN.md §9.5).
    ///
    /// The cost: one more record and its ACK per handshake, and a
    /// [`ServerConnection::key_update`](crate::ServerConnection::key_update)
    /// waits until the ticket is acknowledged (about one round trip;
    /// RFC 9147 §8 and erratum 8047). An unacknowledged ticket is resent
    /// on the retransmission timer and then dropped without ending the
    /// connection.
    pub fn with_empty_session_ticket(mut self, send: bool) -> Self {
        self.send_empty_ticket = send;
        self
    }

    /// The largest datagram the server sends (the path MTU less the IP
    /// and UDP headers). Default 1200 bytes.
    pub fn with_mtu(mut self, mtu: usize) -> Self {
        self.mtu = mtu;
        self
    }

    /// The record layer's configuration (replay window, AEAD limits,
    /// per-datagram caps).
    pub fn with_record_config(mut self, record: RecordConfig) -> Self {
        self.record = record;
        self
    }

    /// The record_size_limit the server advertises when the client sends
    /// one (RFC 8449): the longest protected record the server accepts.
    /// Default 2^14 + 1 (no limit below the protocol's).
    pub fn with_record_size_limit(mut self, limit: u16) -> Self {
        self.record_size_limit = limit;
        self
    }

    /// The wall clock (certificate validity). Default `SystemTime::now()`.
    pub fn with_time_provider(mut self, time: Arc<dyn TimeProvider>) -> Self {
        self.time = time;
        self
    }

    /// How long the client's handshake keys are kept after the handshake
    /// to acknowledge a retransmitted final flight. Default 240 s.
    pub fn with_final_flight_linger(mut self, linger: Duration) -> Self {
        self.final_flight_linger = linger;
        self
    }

    /// How long the client's previous read keys are kept after a KeyUpdate.
    /// Default 120 s.
    pub fn with_old_epoch_linger(mut self, linger: Duration) -> Self {
        self.old_epoch_linger = linger;
        self
    }

    /// The shortest time between two KeyUpdates sent in answer to the
    /// client's update_requested; requests in between get no new update
    /// (the client's own new keys are still taken). Default 1 s.
    pub fn with_key_update_answer_interval(mut self, interval: Duration) -> Self {
        self.key_update_answer_interval = interval;
        self
    }

    /// Checks the configuration and builds it.
    ///
    /// # Errors
    ///
    /// [`Error::Config`]: no certificates, a cipher suite or group the
    /// provider does not have (or none at all), an MTU below
    /// [`MIN_MTU`], a record_size_limit below 64, or invalid limits or
    /// timer values.
    pub fn build(self) -> Result<ServerConfig, Error> {
        let cert_resolver = self
            .cert_resolver
            .ok_or(Error::Config("no server certificate"))?;
        let suites = match self.suites {
            Some(list) => {
                let mut out = Vec::with_capacity(list.len());
                for s in list {
                    let suite = self
                        .provider
                        .tls13_suite(s)
                        .ok_or(Error::Config("a cipher suite the provider does not have"))?;
                    if !out.iter().any(|o: &&Tls13Suite| o.suite() == s) {
                        out.push(suite);
                    }
                }
                out
            }
            None => DEFAULT_CIPHER_SUITES
                .iter()
                .filter_map(|&s| self.provider.tls13_suite(s))
                .collect(),
        };
        if suites.is_empty() {
            return Err(Error::Config("no cipher suite"));
        }
        let groups = match self.groups {
            Some(list) => {
                let mut out: Vec<&'static dyn KxGroup> = Vec::with_capacity(list.len());
                for g in list {
                    let group = self
                        .provider
                        .kx_group(g)
                        .ok_or(Error::Config("a group the provider does not have"))?;
                    if !out.iter().any(|o| o.name() == g) {
                        out.push(group);
                    }
                }
                out
            }
            None => DEFAULT_GROUPS
                .iter()
                .filter_map(|&g| self.provider.kx_group(g))
                .collect(),
        };
        if groups.is_empty() {
            return Err(Error::Config("no key exchange group"));
        }
        if self.mtu < MIN_MTU {
            return Err(Error::Config("mtu below MIN_MTU"));
        }
        if self.record_size_limit < MIN_RECORD_SIZE_LIMIT {
            return Err(Error::Config("record_size_limit below 64"));
        }
        if self.alpn.iter().any(|p| p.is_empty() || p.len() > 255) {
            return Err(Error::Config(
                "an ALPN protocol name must be 1 to 255 bytes",
            ));
        }
        self.limits
            .reassembly
            .validate()
            .map_err(|_| Error::Config("invalid reassembly limits"))?;
        if self.limits.max_ack_records == 0 {
            return Err(Error::Config("max_ack_records must be at least 1"));
        }
        self.timer
            .validate()
            .map_err(|_| Error::Config("invalid timer configuration"))?;
        if self.handshake_timeout.is_zero() {
            return Err(Error::Config("handshake timeout of zero"));
        }
        if self.idle_timeout.is_some_and(|t| t.is_zero()) {
            return Err(Error::Config("idle timeout of zero"));
        }
        // the record layer checks its own configuration
        let probe = suites
            .first()
            .copied()
            .ok_or(Error::Config("no cipher suite"))?;
        dtls13_record::RecordLayer13::new(probe, self.record.clone())
            .map_err(|_| Error::Config("invalid record layer configuration"))?;
        Ok(ServerConfig {
            provider: self.provider,
            suites,
            groups,
            cert_resolver,
            client_verifier: self.client_verifier,
            alpn: self.alpn,
            limits: self.limits,
            timer: self.timer,
            handshake_timeout: self.handshake_timeout,
            idle_timeout: self.idle_timeout,
            send_empty_ticket: self.send_empty_ticket,
            mtu: self.mtu,
            record: self.record,
            record_size_limit: self.record_size_limit,
            time: self.time,
            final_flight_linger: self.final_flight_linger,
            old_epoch_linger: self.old_epoch_linger,
            key_update_answer_interval: self.key_update_answer_interval,
        })
    }
}
