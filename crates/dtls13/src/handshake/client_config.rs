//! The client configuration.

use core::fmt;
use std::sync::Arc;
use std::time::Duration;

use crate::cert::{CertifiedKey, ServerCertVerifier};
use crate::codec::{CipherSuite, DtlsVersion, NamedGroup};
use crate::crypto::{CryptoProvider, KxGroup, Tls12Suite, Tls13Suite};
use crate::fragment::TimerConfig;
use crate::record::{MAX_INNER_PLAINTEXT_LEN, MIN_RECORD_SIZE_LIMIT, RecordConfig};

use crate::handshake::config::{
    DEFAULT_CIPHER_SUITES, DEFAULT_DTLS12_CIPHER_SUITES, DEFAULT_GROUPS, DEFAULT_HANDSHAKE_TIMEOUT,
    DEFAULT_KEY_UPDATE_ANSWER_INTERVAL, DEFAULT_MTU, DEFAULT_OLD_EPOCH_LINGER, DEFAULT_VERSIONS,
    Limits, MIN_MTU, SystemTimeProvider, TimeProvider,
};
use crate::handshake::error::Error;

/// The configuration of a DTLS client: what it offers, how it verifies the
/// server, its certificate (if any), its limits and timers. Built with
/// `ClientConfig::builder` (feature `aws-lc-rs`) or
/// [`ClientConfig::builder_with_provider`] and shared by every connection
/// that uses it (`Arc<ClientConfig>`); the server's name is given per
/// connection ([`ClientConnection::new`](crate::handshake::ClientConnection::new)).
pub struct ClientConfig {
    pub(crate) provider: Arc<dyn CryptoProvider>,
    pub(crate) versions: Vec<DtlsVersion>,
    pub(crate) suites: Vec<&'static Tls13Suite>,
    pub(crate) suites12: Vec<&'static Tls12Suite>,
    pub(crate) groups: Vec<&'static dyn KxGroup>,
    pub(crate) key_shares: Vec<&'static dyn KxGroup>,
    pub(crate) verifier: Arc<dyn ServerCertVerifier>,
    pub(crate) client_cert: Option<Arc<CertifiedKey>>,
    pub(crate) alpn: Vec<Vec<u8>>,
    pub(crate) limits: Limits,
    pub(crate) timer: TimerConfig,
    pub(crate) handshake_timeout: Duration,
    pub(crate) idle_timeout: Option<Duration>,
    pub(crate) mtu: usize,
    pub(crate) record: RecordConfig,
    pub(crate) record_size_limit: Option<u16>,
    pub(crate) time: Arc<dyn TimeProvider>,
    pub(crate) old_epoch_linger: Duration,
    pub(crate) key_update_answer_interval: Duration,
}

impl fmt::Debug for ClientConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClientConfig")
            .field("versions", &self.versions)
            .field(
                "suites",
                &self.suites.iter().map(|s| s.suite()).collect::<Vec<_>>(),
            )
            .field(
                "groups",
                &self.groups.iter().map(|g| g.name()).collect::<Vec<_>>(),
            )
            .field(
                "key_shares",
                &self.key_shares.iter().map(|g| g.name()).collect::<Vec<_>>(),
            )
            .field("verifier", &self.verifier)
            .field("client_cert", &self.client_cert.is_some())
            .field("alpn", &self.alpn)
            .field("mtu", &self.mtu)
            .field("handshake_timeout", &self.handshake_timeout)
            .field("idle_timeout", &self.idle_timeout)
            .finish_non_exhaustive()
    }
}

impl ClientConfig {
    /// A builder with the aws-lc-rs provider.
    #[cfg(feature = "aws-lc-rs")]
    #[cfg_attr(docsrs, doc(cfg(feature = "aws-lc-rs")))]
    pub fn builder() -> ClientConfigBuilder {
        Self::builder_with_provider(crate::crypto::aws_lc_rs::provider())
    }

    /// A builder with `provider`.
    pub fn builder_with_provider(provider: Arc<dyn CryptoProvider>) -> ClientConfigBuilder {
        ClientConfigBuilder {
            provider,
            versions: None,
            suites: None,
            suites12: None,
            groups: None,
            key_shares: None,
            verifier: None,
            client_cert: None,
            alpn: Vec::new(),
            limits: Limits::default(),
            timer: TimerConfig::default(),
            handshake_timeout: DEFAULT_HANDSHAKE_TIMEOUT,
            idle_timeout: None,
            mtu: DEFAULT_MTU,
            record: RecordConfig::default(),
            record_size_limit: None,
            time: Arc::new(SystemTimeProvider),
            old_epoch_linger: DEFAULT_OLD_EPOCH_LINGER,
            key_update_answer_interval: DEFAULT_KEY_UPDATE_ANSWER_INTERVAL,
        }
    }

    /// The crypto provider.
    pub fn provider(&self) -> &Arc<dyn CryptoProvider> {
        &self.provider
    }

    /// The protocol versions offered (DTLS 1.3 is preferred: a server
    /// that speaks it chooses it, RFC 8446 §4.2.1).
    pub fn versions(&self) -> &[DtlsVersion] {
        &self.versions
    }

    /// Whether `version` is offered.
    pub fn supports(&self, version: DtlsVersion) -> bool {
        self.versions.contains(&version)
    }

    /// The DTLS 1.2 cipher suites offered, in order of preference.
    pub fn dtls12_cipher_suites(&self) -> impl Iterator<Item = CipherSuite> + '_ {
        self.suites12.iter().map(|s| s.suite())
    }

    pub(crate) fn suite12(&self, suite: CipherSuite) -> Option<&'static Tls12Suite> {
        self.suites12.iter().copied().find(|s| s.suite() == suite)
    }

    /// The DTLS 1.3 cipher suites offered, in order of preference.
    pub fn cipher_suites(&self) -> impl Iterator<Item = CipherSuite> + '_ {
        self.suites.iter().map(|s| s.suite())
    }

    /// The groups offered in supported_groups, in order of preference.
    pub fn groups(&self) -> impl Iterator<Item = NamedGroup> + '_ {
        self.groups.iter().map(|g| g.name())
    }

    /// The groups the first ClientHello carries a key share for.
    pub fn key_share_groups(&self) -> impl Iterator<Item = NamedGroup> + '_ {
        self.key_shares.iter().map(|g| g.name())
    }

    /// The server certificate verifier.
    pub fn server_cert_verifier(&self) -> &Arc<dyn ServerCertVerifier> {
        &self.verifier
    }

    /// The client certificate, if any.
    pub fn client_cert(&self) -> Option<&Arc<CertifiedKey>> {
        self.client_cert.as_ref()
    }

    /// The application protocols offered (ALPN), in order of preference.
    pub fn alpn_protocols(&self) -> &[Vec<u8>] {
        &self.alpn
    }

    /// The limits.
    pub fn limits(&self) -> &Limits {
        &self.limits
    }

    /// The largest datagram the client sends.
    pub fn mtu(&self) -> usize {
        self.mtu
    }

    /// The handshake deadline.
    pub fn handshake_timeout(&self) -> Duration {
        self.handshake_timeout
    }

    /// The idle timeout of established connections, if any.
    pub fn idle_timeout(&self) -> Option<Duration> {
        self.idle_timeout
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

/// Builds a [`ClientConfig`]. Everything has a default except how the
/// server is verified
/// ([`with_server_cert_verifier`](Self::with_server_cert_verifier)).
///
/// # Main settings
///
/// The server certificate verifier (`crate::cert::WebPkiServerVerifier`
/// with the roots to trust, as a rule);
/// [`with_client_cert`](Self::with_client_cert) (a certificate for servers
/// that ask for one); [`with_alpn_protocols`](Self::with_alpn_protocols);
/// [`with_mtu`](Self::with_mtu);
/// [`with_handshake_timeout`](Self::with_handshake_timeout);
/// [`with_idle_timeout`](Self::with_idle_timeout).
///
/// # Advanced
///
/// The rest have defaults that follow from the provider and the RFCs and
/// rarely need changing: the versions ([`DEFAULT_VERSIONS`]), the cipher
/// suites (those of [`DEFAULT_CIPHER_SUITES`] and
/// [`DEFAULT_DTLS12_CIPHER_SUITES`] the provider has), the groups
/// ([`DEFAULT_GROUPS`]) and the groups of the first key shares (derived
/// from the groups: the first one and, when it is a hybrid group, the first
/// classical one too, as OpenSSL does), the limits, the timers and lingers,
/// the record settings and record_size_limit, the clock.
pub struct ClientConfigBuilder {
    provider: Arc<dyn CryptoProvider>,
    versions: Option<Vec<DtlsVersion>>,
    suites: Option<Vec<CipherSuite>>,
    suites12: Option<Vec<CipherSuite>>,
    groups: Option<Vec<NamedGroup>>,
    key_shares: Option<Vec<NamedGroup>>,
    verifier: Option<Arc<dyn ServerCertVerifier>>,
    client_cert: Option<Arc<CertifiedKey>>,
    alpn: Vec<Vec<u8>>,
    limits: Limits,
    timer: TimerConfig,
    handshake_timeout: Duration,
    idle_timeout: Option<Duration>,
    mtu: usize,
    record: RecordConfig,
    record_size_limit: Option<u16>,
    time: Arc<dyn TimeProvider>,
    old_epoch_linger: Duration,
    key_update_answer_interval: Duration,
}

impl fmt::Debug for ClientConfigBuilder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClientConfigBuilder")
            .field("suites", &self.suites)
            .field("groups", &self.groups)
            .field("key_shares", &self.key_shares)
            .field("mtu", &self.mtu)
            .finish_non_exhaustive()
    }
}

/// Whether a group is a hybrid (post-quantum) one of RFC 10024.
pub(crate) fn is_hybrid(group: NamedGroup) -> bool {
    matches!(
        group,
        NamedGroup::X25519_MLKEM768
            | NamedGroup::SECP256R1_MLKEM768
            | NamedGroup::SECP384R1_MLKEM1024
    )
}

impl ClientConfigBuilder {
    /// How the server's certificate and signature are verified, for the
    /// name each connection is made for. Required.
    pub fn with_server_cert_verifier(mut self, verifier: Arc<dyn ServerCertVerifier>) -> Self {
        self.verifier = Some(verifier);
        self
    }

    /// A certificate and key for servers that ask for one (RFC 8446
    /// §4.4.2): sent when the server's CertificateRequest accepts the key's
    /// signature scheme, otherwise the client answers with an empty
    /// Certificate (RFC 8446 §4.4.2: "If the server requests client
    /// authentication but no suitable certificate is available, the client
    /// MUST send a Certificate message containing no certificates"). Without
    /// one (the default) the client always answers so.
    pub fn with_client_cert(mut self, key: Arc<CertifiedKey>) -> Self {
        self.client_cert = Some(key);
        self
    }

    /// The application protocols to offer (ALPN, RFC 7301), in order of
    /// preference. Empty (the default): no ALPN.
    pub fn with_alpn_protocols(mut self, protocols: Vec<Vec<u8>>) -> Self {
        self.alpn = protocols;
        self
    }

    /// The largest datagram the client sends (the path MTU less the IP and
    /// UDP headers). Default 1200 bytes. A ClientHello longer than that
    /// (one with an X25519MLKEM768 share is about 1.4 KB) goes out in
    /// several fragments (RFC 9147 §5.5).
    pub fn with_mtu(mut self, mtu: usize) -> Self {
        self.mtu = mtu;
        self
    }

    /// The handshake deadline. Default 30 s.
    pub fn with_handshake_timeout(mut self, timeout: Duration) -> Self {
        self.handshake_timeout = timeout;
        self
    }

    /// Ends an established connection when no authentic record has come
    /// from the server for `timeout` (`Error::IdleTimeout`, with a
    /// close_notify). `None`, the default, keeps a connection until it is
    /// closed.
    pub fn with_idle_timeout(mut self, timeout: Option<Duration>) -> Self {
        self.idle_timeout = timeout;
        self
    }

    /// The protocol versions to offer. Default [`DEFAULT_VERSIONS`]: DTLS
    /// 1.3 and, with the `dtls12` feature, DTLS 1.2 (one ClientHello offers
    /// both; a server that speaks DTLS 1.3 chooses it, and one that chooses
    /// DTLS 1.2 while it speaks DTLS 1.3 is refused by the downgrade
    /// sentinel, RFC 8446 §4.1.3). A DTLS 1.2 server with an ECDSA
    /// certificate needs its curve among the groups (RFC 8422 §5.1; the
    /// default groups have P-256 and P-384). A server that takes a
    /// ClientHello in one datagram only (OpenSSL's `DTLSv1_listen`) needs a
    /// classical first key share ([`with_key_shares`](Self::with_key_shares))
    /// or DTLS 1.2 alone: the default hybrid share makes a ClientHello of
    /// 1.4 KB.
    pub fn with_versions(mut self, versions: &[DtlsVersion]) -> Self {
        self.versions = Some(versions.to_vec());
        self
    }

    /// The DTLS 1.2 cipher suites, in order of preference. Default
    /// [`DEFAULT_DTLS12_CIPHER_SUITES`] (ECDHE_ECDSA with AEAD only,
    /// docs/DESIGN.md §2).
    pub fn with_dtls12_cipher_suites(mut self, suites: &[CipherSuite]) -> Self {
        self.suites12 = Some(suites.to_vec());
        self
    }

    /// The DTLS 1.3 cipher suites, in order of preference. Default
    /// [`DEFAULT_CIPHER_SUITES`].
    pub fn with_cipher_suites(mut self, suites: &[CipherSuite]) -> Self {
        self.suites = Some(suites.to_vec());
        self
    }

    /// The groups of supported_groups, in order of preference. Default
    /// [`DEFAULT_GROUPS`].
    pub fn with_groups(mut self, groups: &[NamedGroup]) -> Self {
        self.groups = Some(groups.to_vec());
        self
    }

    /// The groups the first ClientHello carries a key share for (each must
    /// be one of the groups). Default: the first group and, when it is a
    /// hybrid group, also the first classical group (so a server without
    /// the hybrid group needs no HelloRetryRequest). A server that wants
    /// another of the groups asks for it with a HelloRetryRequest (RFC
    /// 8446 §4.1.4). An empty list sends no share at all, which always
    /// costs that round trip.
    pub fn with_key_shares(mut self, groups: &[NamedGroup]) -> Self {
        self.key_shares = Some(groups.to_vec());
        self
    }

    /// The limits on what a connection keeps for the server.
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

    /// The record layer's configuration (replay window, AEAD limits,
    /// per-datagram caps).
    pub fn with_record_config(mut self, record: RecordConfig) -> Self {
        self.record = record;
        self
    }

    /// Sends record_size_limit (RFC 8449) with this value: the longest
    /// protected record the client accepts, and an invitation to the
    /// server to announce its own. Default: not sent (records of up to the
    /// protocol's maximum are accepted anyway). A larger value than the
    /// protocol's maximum is sent as 2^14 + 1.
    pub fn with_record_size_limit(mut self, limit: Option<u16>) -> Self {
        self.record_size_limit = limit;
        self
    }

    /// The wall clock (certificate validity). Default `SystemTime::now()`.
    pub fn with_time_provider(mut self, time: Arc<dyn TimeProvider>) -> Self {
        self.time = time;
        self
    }

    /// How long the server's previous read keys are kept after a KeyUpdate
    /// or after the handshake. Default 120 s.
    pub fn with_old_epoch_linger(mut self, linger: Duration) -> Self {
        self.old_epoch_linger = linger;
        self
    }

    /// The shortest time between two KeyUpdates sent in answer to the
    /// server's update_requested. Default 1 s.
    pub fn with_key_update_answer_interval(mut self, interval: Duration) -> Self {
        self.key_update_answer_interval = interval;
        self
    }

    /// Checks the configuration and builds it.
    ///
    /// # Errors
    ///
    /// [`Error::Config`]: no server certificate verifier, a verifier
    /// without signature schemes, a cipher suite or group the provider
    /// does not have (or none at all), a key share group that is not among
    /// the groups, an MTU below [`MIN_MTU`], a record_size_limit below 64,
    /// an ALPN name of 0 or more than 255 bytes, or invalid limits or timer
    /// values.
    pub fn build(self) -> Result<ClientConfig, Error> {
        let verifier = self
            .verifier
            .ok_or(Error::Config("no server certificate verifier"))?;
        if verifier.supported_schemes().is_empty() {
            return Err(Error::Config(
                "the server certificate verifier offers no signature scheme",
            ));
        }
        let suites = match self.suites {
            Some(list) => {
                let mut out: Vec<&'static Tls13Suite> = Vec::with_capacity(list.len());
                for s in list {
                    let suite = self
                        .provider
                        .tls13_suite(s)
                        .ok_or(Error::Config("a cipher suite the provider does not have"))?;
                    if !out.iter().any(|o| o.suite() == s) {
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
        let versions_given = self.versions.is_some();
        let mut versions: Vec<DtlsVersion> = Vec::with_capacity(2);
        for v in self.versions.unwrap_or_else(|| DEFAULT_VERSIONS.to_vec()) {
            if !versions.contains(&v) {
                versions.push(v);
            }
        }
        if versions.is_empty() {
            return Err(Error::Config("no protocol version"));
        }
        if !cfg!(feature = "dtls12") && versions.contains(&DtlsVersion::Dtls12) {
            return Err(Error::Config("DTLS 1.2 needs the dtls12 feature"));
        }
        let suites12_given = self.suites12.is_some();
        let suites12: Vec<&'static Tls12Suite> = match self.suites12 {
            Some(list) => {
                let mut out: Vec<&'static Tls12Suite> = Vec::with_capacity(list.len());
                for s in list {
                    let suite = self.provider.tls12_suite(s).ok_or(Error::Config(
                        "a DTLS 1.2 cipher suite the provider does not have",
                    ))?;
                    if !out.iter().any(|o| o.suite() == s) {
                        out.push(suite);
                    }
                }
                out
            }
            None => DEFAULT_DTLS12_CIPHER_SUITES
                .iter()
                .filter_map(|&s| self.provider.tls12_suite(s))
                .collect(),
        };
        if suites12.is_empty() && versions.contains(&DtlsVersion::Dtls12) {
            if versions_given || suites12_given {
                return Err(Error::Config("no DTLS 1.2 cipher suite"));
            }
            versions.retain(|v| *v != DtlsVersion::Dtls12);
        }
        if suites.is_empty() && versions.contains(&DtlsVersion::Dtls13) {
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
        let key_shares = match self.key_shares {
            Some(list) => {
                let mut out: Vec<&'static dyn KxGroup> = Vec::with_capacity(list.len());
                for g in list {
                    let group = groups
                        .iter()
                        .copied()
                        .find(|o| o.name() == g)
                        .ok_or(Error::Config("a key share group that is not offered"))?;
                    if !out.iter().any(|o| o.name() == g) {
                        out.push(group);
                    }
                }
                out
            }
            None => {
                let mut out = Vec::with_capacity(2);
                if let Some(&first) = groups.first() {
                    out.push(first);
                    if is_hybrid(first.name())
                        && let Some(&classical) = groups.iter().find(|g| !is_hybrid(g.name()))
                    {
                        out.push(classical);
                    }
                }
                out
            }
        };
        if versions.contains(&DtlsVersion::Dtls12)
            && !versions.contains(&DtlsVersion::Dtls13)
            && !groups.iter().any(|g| !is_hybrid(g.name()))
        {
            // hybrid groups are TLS 1.3 only (docs/DESIGN.md §7.4)
            return Err(Error::Config("no classical group for DTLS 1.2"));
        }
        if self.mtu < MIN_MTU {
            return Err(Error::Config("mtu below MIN_MTU"));
        }
        if self
            .record_size_limit
            .is_some_and(|l| l < MIN_RECORD_SIZE_LIMIT)
        {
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
        if let Some(&probe) = suites.first() {
            crate::record::RecordLayer13::new(probe, self.record.clone())
                .map_err(|_| Error::Config("invalid record layer configuration"))?;
        }
        if let Some(&probe) = suites12.first() {
            crate::record::RecordLayer12::new(probe, self.record.clone())
                .map_err(|_| Error::Config("invalid record layer configuration"))?;
        }
        Ok(ClientConfig {
            provider: self.provider,
            versions,
            suites,
            suites12,
            groups,
            key_shares,
            verifier,
            client_cert: self.client_cert,
            alpn: self.alpn,
            limits: self.limits,
            timer: self.timer,
            handshake_timeout: self.handshake_timeout,
            idle_timeout: self.idle_timeout,
            mtu: self.mtu,
            record: self.record,
            record_size_limit: self
                .record_size_limit
                .map(|l| l.min(MAX_INNER_PLAINTEXT_LEN as u16)),
            time: self.time,
            old_epoch_linger: self.old_epoch_linger,
            key_update_answer_interval: self.key_update_answer_interval,
        })
    }
}
