//! Reading a ClientHello: the extensions the server uses, the rules of RFC
//! 8446 and RFC 9147 it must check, and the negotiation of the parameters.
//!
//! Everything here works on fixed-size arrays, so that the acceptor can
//! answer a ClientHello without a valid cookie without allocating.

use std::sync::Arc;

use crate::cert::{CertifiedKey, ClientHelloInfo};
use crate::codec::{
    AlertDescription, CipherSuite, ClientHello, Decode, DistinguishedName, DtlsVersion, Extension,
    ExtensionType, KeyShareEntry, NamedGroup, ProtocolVersion, ServerName, SignatureScheme,
};
use crate::crypto::{KxGroup, Tls13Suite};

use crate::handshake::config::ServerConfig;
use crate::handshake::error::Error;

/// A list of at most `N` items on the stack. Items past `N` are dropped
/// (the lists are the client's preferences; the server reads the first
/// `N`).
#[derive(Clone, Copy, Debug)]
pub(crate) struct Stack<T: Copy, const N: usize> {
    items: [T; N],
    len: usize,
}

impl<T: Copy, const N: usize> Stack<T, N> {
    pub(crate) fn new(fill: T) -> Self {
        Self {
            items: [fill; N],
            len: 0,
        }
    }

    pub(crate) fn push(&mut self, item: T) {
        if let Some(slot) = self.items.get_mut(self.len) {
            *slot = item;
            self.len += 1;
        }
    }

    pub(crate) fn as_slice(&self) -> &[T] {
        self.items.get(..self.len).unwrap_or(&[])
    }
}

/// The most entries of each list the server reads.
const MAX_SCHEMES: usize = 64;
const MAX_GROUPS: usize = 32;
const MAX_SHARES: usize = 16;
const MAX_ALPN: usize = 32;
const MAX_CAS: usize = 32;

/// A rule of the protocol the ClientHello breaks: the alert and why.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Problem {
    pub alert: AlertDescription,
    pub reason: &'static str,
}

impl Problem {
    const fn illegal(reason: &'static str) -> Self {
        Self {
            alert: AlertDescription::ILLEGAL_PARAMETER,
            reason,
        }
    }

    const fn missing(reason: &'static str) -> Self {
        Self {
            alert: AlertDescription::MISSING_EXTENSION,
            reason,
        }
    }

    pub(crate) fn into_error(self) -> Error {
        Error::peer(self.alert, self.reason)
    }
}

/// A decoded ClientHello with the extensions the server reads.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Hello<'a> {
    pub ch: ClientHello<'a>,
    /// The encoded ClientHello body.
    pub ch_body: &'a [u8],
    pub server_name: Option<&'a str>,
    pub schemes: Stack<SignatureScheme, MAX_SCHEMES>,
    pub schemes_cert: Option<Stack<SignatureScheme, MAX_SCHEMES>>,
    pub groups: Stack<NamedGroup, MAX_GROUPS>,
    pub shares: Stack<KeyShareEntry<'a>, MAX_SHARES>,
    pub alpn: Stack<&'a [u8], MAX_ALPN>,
    pub cas: Stack<DistinguishedName<'a>, MAX_CAS>,
    pub cookie: Option<&'a [u8]>,
    pub record_size_limit: Option<u16>,
    pub offers_dtls13: bool,
    /// DTLS 1.2 is offered: listed in supported_versions or, without that
    /// extension, `legacy_version` is DTLS 1.2 (RFC 8446 §4.2.1: with the
    /// extension present "servers MUST NOT use the ClientHello.legacy_version
    /// value for version negotiation").
    pub offers_dtls12: bool,
    /// supported_groups was sent (DTLS 1.2: without it nothing restricts
    /// the server's curves; RFC 8422 §5.1: it "SHOULD be sent").
    pub sent_supported_groups: bool,
    /// extended_master_secret was sent (RFC 7627 §5.1).
    #[cfg_attr(not(feature = "dtls12"), allow(dead_code))]
    pub extended_master_secret: bool,
    /// The client supports secure renegotiation (RFC 5746 §3.6): an empty
    /// renegotiation_info or TLS_EMPTY_RENEGOTIATION_INFO_SCSV. The DTLS
    /// 1.2 ServerHello then carries an empty renegotiation_info.
    #[cfg_attr(not(feature = "dtls12"), allow(dead_code))]
    pub secure_renegotiation: bool,
    /// ec_point_formats was sent (RFC 8422 §5.1.2); the DTLS 1.2 ServerHello
    /// answers it.
    #[cfg_attr(not(feature = "dtls12"), allow(dead_code))]
    pub sent_ec_point_formats: bool,
    /// TLS_FALLBACK_SCSV is in the cipher suites (RFC 7507 §3).
    #[cfg_attr(not(feature = "dtls12"), allow(dead_code))]
    pub fallback_scsv: bool,
    /// The first rule the hello breaks, if any, when answered as DTLS 1.3.
    /// The acceptor answers a ClientHello without a cookie anyway (with a
    /// HelloRetryRequest) and sends this alert once the address is
    /// validated (docs/DESIGN.md §5.7).
    pub problem: Option<Problem>,
    /// The same for DTLS 1.2: the rules of RFC 5246, RFC 8422, RFC 5746 and
    /// RFC 6066 a DTLS 1.2 ClientHello breaks.
    #[cfg_attr(not(feature = "dtls12"), allow(dead_code))]
    pub problem12: Option<Problem>,
}

impl<'a> Hello<'a> {
    /// Decodes `body` and reads its extensions.
    pub(crate) fn parse(
        body: &'a [u8],
        limits: crate::codec::Limits,
    ) -> Result<Self, crate::codec::DecodeError> {
        let ch = ClientHello::decode_exact_with(body, limits)?;
        let mut h = Hello {
            ch,
            ch_body: body,
            server_name: None,
            schemes: Stack::new(SignatureScheme(0)),
            schemes_cert: None,
            groups: Stack::new(NamedGroup(0)),
            shares: Stack::new(KeyShareEntry {
                group: NamedGroup(0),
                key_exchange: &[],
            }),
            alpn: Stack::new(&[]),
            cas: Stack::new(DistinguishedName(&[])),
            cookie: None,
            record_size_limit: None,
            offers_dtls13: false,
            offers_dtls12: false,
            sent_supported_groups: false,
            extended_master_secret: false,
            secure_renegotiation: false,
            sent_ec_point_formats: false,
            fallback_scsv: false,
            problem: None,
            problem12: None,
        };
        h.read_extensions();
        Ok(h)
    }

    /// A rule of DTLS 1.3.
    fn flag(&mut self, p: Problem) {
        if self.problem.is_none() {
            self.problem = Some(p);
        }
    }

    /// A rule of DTLS 1.2.
    fn flag12(&mut self, p: Problem) {
        if self.problem12.is_none() {
            self.problem12 = Some(p);
        }
    }

    /// A rule of both versions.
    fn flag_both(&mut self, p: Problem) {
        self.flag(p);
        self.flag12(p);
    }

    fn read_extensions(&mut self) {
        let ext = self.ch.extensions();
        let count = ext.len();
        let mut supported_groups = None;
        let mut key_share = None;
        let mut signature_algorithms = false;
        let mut supported_versions = false;
        for (i, e) in ext.iter().enumerate() {
            match e {
                Extension::SupportedVersions(list) => {
                    supported_versions = true;
                    self.offers_dtls13 = list.contains(&ProtocolVersion::DTLS1_3);
                    self.offers_dtls12 = list.contains(&ProtocolVersion::DTLS1_2);
                }
                Extension::ExtendedMasterSecret => self.extended_master_secret = true,
                Extension::RenegotiationInfo(data) => {
                    // RFC 5746 §3.6: "The server MUST then verify that the
                    // length of the "renegotiated_connection" field is zero,
                    // and if it is not, MUST abort the handshake" (§3: "abort
                    // the handshake" is "send a fatal handshake_failure
                    // alert")
                    if data.is_empty() {
                        self.secure_renegotiation = true;
                    } else {
                        self.flag12(Problem {
                            alert: AlertDescription::HANDSHAKE_FAILURE,
                            reason: "renegotiation_info is not empty",
                        });
                    }
                }
                Extension::EcPointFormats(formats) => {
                    self.sent_ec_point_formats = true;
                    // RFC 8422 §5.1.2: "If the client sends the extension and
                    // the extension does not contain the uncompressed point
                    // format, and the client has used the Supported Groups
                    // extension to indicate support for any of the curves
                    // defined in this specification, then the server MUST abort
                    // the handshake and return an illegal_parameter alert."
                    if !formats.contains(&0) {
                        self.flag12(Problem::illegal("ec_point_formats without uncompressed"));
                    }
                }
                Extension::ServerName(list) => {
                    // RFC 6066 §3: "The ServerNameList MUST NOT contain more
                    // than one name of the same name_type"; a host name is
                    // ASCII and has no trailing dot.
                    let mut hosts = list.iter().filter(|n| n.name_type == ServerName::HOST_NAME);
                    if let Some(host) = hosts.next() {
                        match core::str::from_utf8(host.name) {
                            Ok(s) if is_host_name(s) => self.server_name = Some(s),
                            _ => self.flag_both(Problem::illegal("server_name is not a host name")),
                        }
                    }
                    if hosts.next().is_some() {
                        self.flag_both(Problem::illegal("server_name with two host names"));
                    }
                }
                Extension::SignatureAlgorithms(list) => {
                    signature_algorithms = true;
                    list.iter().for_each(|s| self.schemes.push(s));
                }
                Extension::SignatureAlgorithmsCert(list) => {
                    let mut s = Stack::new(SignatureScheme(0));
                    list.iter().for_each(|x| s.push(x));
                    self.schemes_cert = Some(s);
                }
                Extension::SupportedGroups(list) => {
                    self.sent_supported_groups = true;
                    supported_groups = Some(list);
                    list.iter().for_each(|g| self.groups.push(g));
                }
                Extension::KeyShareClient(list) => {
                    key_share = Some(list);
                    list.iter().for_each(|k| self.shares.push(k));
                }
                Extension::Alpn(list) => {
                    list.iter().for_each(|p| self.alpn.push(p.0));
                }
                Extension::CertificateAuthorities(list) => {
                    list.iter().for_each(|d| self.cas.push(d));
                }
                Extension::Cookie(c) => self.cookie = Some(c),
                Extension::RecordSizeLimit(v) => {
                    // RFC 8449 §4: "MUST treat receipt of a smaller value
                    // as a fatal error and generate an "illegal_parameter"
                    // alert"
                    if v < crate::record::MIN_RECORD_SIZE_LIMIT {
                        self.flag_both(Problem::illegal("record_size_limit below 64"));
                    }
                    self.record_size_limit = Some(v);
                }
                Extension::Unknown { ext_type, .. }
                    if ext_type == ExtensionType::PRE_SHARED_KEY && i + 1 != count =>
                {
                    // RFC 8446 §4.2.11: "The "pre_shared_key" extension MUST
                    // be the last extension in the ClientHello ... Servers
                    // MUST check that it is the last extension and
                    // otherwise fail the handshake with an
                    // "illegal_parameter" alert."
                    self.flag(Problem::illegal("pre_shared_key is not the last extension"));
                }
                _ => {}
            }
        }
        if !supported_versions {
            // RFC 6347 §4.2.1 and RFC 5246 §7.4.1.2: client_version is the
            // highest version the client supports; DTLS versions count down
            // (1.0 is 0xfeff, 1.2 0xfefd), and DTLS 1.0 is never accepted
            // (RFC 8996)
            let v = self.ch.legacy_version.0;
            self.offers_dtls12 = v & 0xff00 == 0xfe00 && v <= ProtocolVersion::DTLS1_2.0;
        }
        let suites = self.ch.cipher_suites;
        if suites.contains(&CipherSuite::TLS_EMPTY_RENEGOTIATION_INFO_SCSV) {
            self.secure_renegotiation = true;
        }
        self.fallback_scsv = suites.contains(&CipherSuite::TLS_FALLBACK_SCSV);
        // RFC 5246 §7.4.1.2: "This vector MUST contain, and all
        // implementations MUST support, CompressionMethod.null"
        if !self.ch.compression_methods.contains(&0) {
            self.flag12(Problem::illegal("no null compression method"));
        }
        // RFC 9147 §5.3: "If a DTLS 1.3 ClientHello is received with any
        // other value in this field, the server MUST abort the handshake
        // with an "illegal_parameter" alert."
        if !self.ch.cookie.is_empty() {
            self.flag(Problem::illegal("legacy_cookie is not empty"));
        }
        // RFC 8446 §4.1.2: "If a TLS 1.3 ClientHello is received with any
        // other value in this field, the server MUST abort the handshake
        // with an "illegal_parameter" alert."
        if self.ch.compression_methods != [0] {
            self.flag(Problem::illegal("compression method other than null"));
        }
        // RFC 8446 §9.2: a ClientHello for (EC)DHE "If containing a
        // "supported_groups" extension, it MUST also contain a "key_share"
        // extension, and vice versa." Without a PSK both are needed, and
        // so is "signature_algorithms" for certificate authentication
        // (RFC 8446 §4.2.3: "MUST abort the handshake with a
        // "missing_extension" alert").
        match (supported_groups, key_share) {
            (Some(groups), Some(shares)) => {
                // RFC 8446 §4.2.8: "Clients MUST NOT offer multiple
                // KeyShareEntry values for the same group. Clients MUST NOT
                // offer any KeyShareEntry values for groups not listed in
                // the client's "supported_groups" extension. ... Servers
                // MAY check for violations of these rules and abort the
                // handshake with an "illegal_parameter" alert"
                let mut seen = Stack::<NamedGroup, MAX_SHARES>::new(NamedGroup(0));
                for share in shares.iter() {
                    if seen.as_slice().contains(&share.group) {
                        self.flag(Problem::illegal("two key shares for one group"));
                    }
                    seen.push(share.group);
                    if !groups.contains(&share.group) {
                        self.flag(Problem::illegal("key share for a group not offered"));
                    }
                }
            }
            _ => self.flag(Problem::missing("supported_groups and key_share")),
        }
        if !signature_algorithms {
            self.flag(Problem::missing("signature_algorithms"));
        }
    }

    /// The highest version the client offers, which is what
    /// `ChooseConfig` sees (the configuration then decides).
    pub(crate) fn highest_version(&self) -> Option<DtlsVersion> {
        if self.offers_dtls13 {
            Some(DtlsVersion::Dtls13)
        } else if self.offers_dtls12 {
            Some(DtlsVersion::Dtls12)
        } else {
            None
        }
    }

    /// What `ResolvesServerCert` and `ChooseConfig` see, for `version`.
    pub(crate) fn info(&self, version: DtlsVersion) -> ClientHelloInfo<'_> {
        let mut info = ClientHelloInfo::new(version, self.schemes.as_slice())
            .with_alpn(self.alpn.as_slice())
            .with_certificate_authorities(self.cas.as_slice());
        // DTLS 1.2: without supported_groups (RFC 8422 §5.1: it "SHOULD be
        // sent") nothing restricts the certificate's curve
        if self.sent_supported_groups {
            info = info.with_supported_groups(self.groups.as_slice());
        }
        if let Some(name) = self.server_name {
            info = info.with_server_name(name);
        }
        if let Some(cert) = &self.schemes_cert {
            info = info.with_signature_schemes_cert(cert.as_slice());
        }
        info
    }

    /// The client's share for `group`, if it sent one.
    pub(crate) fn share_for(&self, group: NamedGroup) -> Option<KeyShareEntry<'a>> {
        self.shares
            .as_slice()
            .iter()
            .copied()
            .find(|s| s.group == group)
    }
}

/// A host name as RFC 6066 §3 allows it: ASCII letters, digits, '-', '.'
/// and '_' (seen in practice), not empty, no trailing dot, at most 255
/// bytes. IP address literals are refused later by the certificate
/// resolver ("Literal IPv4 and IPv6 addresses are not permitted").
fn is_host_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 255
        && !s.ends_with('.')
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.' || b == b'_')
}

/// The cipher suite: the server's first that the client offers
/// (docs/DESIGN.md §7.4: the server's preference wins).
pub(crate) fn choose_suite(
    config: &ServerConfig,
    hello: &Hello<'_>,
) -> Option<&'static Tls13Suite> {
    config
        .suites
        .iter()
        .copied()
        .find(|s| hello.ch.cipher_suites.contains(&s.suite()))
}

/// What a ClientHello without a cookie gets: the suite for the
/// HelloRetryRequest and the group to ask a share for, if the client has
/// none for the server's preferred common group.
pub(crate) struct HrrChoice {
    pub suite: &'static Tls13Suite,
    pub selected_group: Option<NamedGroup>,
}

/// Decides the HelloRetryRequest for a ClientHello without a cookie.
/// `None` if there is no common suite.
///
/// The group: the server's most preferred group the client lists in
/// supported_groups. If the client sent no share for it, the
/// HelloRetryRequest asks for it (docs/DESIGN.md §7.3: the cookie round
/// trip asks for the preferred group at no extra cost); RFC 8446 §4.1.4
/// forbids asking for a group the client already sent a share for, which
/// this never does. Without a common group the HelloRetryRequest carries
/// the cookie only, and ClientHello2 fails with handshake_failure.
pub(crate) fn choose_hrr(config: &ServerConfig, hello: &Hello<'_>) -> Option<HrrChoice> {
    let suite = choose_suite(config, hello)?;
    let preferred = config
        .groups
        .iter()
        .map(|g| g.name())
        .find(|g| hello.groups.as_slice().contains(g));
    let selected_group = preferred.filter(|&g| hello.share_for(g).is_none());
    Some(HrrChoice {
        suite,
        selected_group,
    })
}

/// The share the server uses without a HelloRetryRequest that asked for
/// one: the server's most preferred group the client sent a share for.
pub(crate) fn choose_share<'a>(
    config: &ServerConfig,
    hello: &Hello<'a>,
) -> Option<(&'static dyn KxGroup, KeyShareEntry<'a>)> {
    config
        .groups
        .iter()
        .copied()
        .find_map(|g| hello.share_for(g.name()).map(|s| (g, s)))
}

/// The parameters of the handshake.
pub(crate) struct Negotiated<'a> {
    pub suite: &'static Tls13Suite,
    pub group: &'static dyn KxGroup,
    pub share: &'a [u8],
    pub key: Arc<CertifiedKey>,
    pub alpn: Option<Vec<u8>>,
}

/// The cookie's state, for ClientHello2.
#[derive(Clone, Copy)]
pub(crate) struct AfterRetry {
    pub suite: crate::codec::CipherSuite,
    pub selected_group: Option<NamedGroup>,
}

/// Negotiates everything for a ClientHello the server answers with a
/// ServerHello: after a HelloRetryRequest (`retry`), or directly.
///
/// # Errors
///
/// The alert to send: the first rule the hello breaks, then
/// handshake_failure when nothing is in common, illegal_parameter when
/// ClientHello2 does not follow the HelloRetryRequest (RFC 8446 §4.1.4),
/// no_application_protocol (RFC 7301 §3.2).
pub(crate) fn negotiate<'a>(
    config: &ServerConfig,
    hello: &Hello<'a>,
    retry: Option<AfterRetry>,
) -> Result<Negotiated<'a>, Error> {
    if !hello.offers_dtls13 {
        return Err(Error::NoCommonParameters {
            alert: AlertDescription::PROTOCOL_VERSION,
            what: "protocol version",
        });
    }
    if let Some(p) = hello.problem {
        return Err(p.into_error());
    }
    let no = |what| Error::NoCommonParameters {
        alert: AlertDescription::HANDSHAKE_FAILURE,
        what,
    };
    let (suite, group, share) = match retry {
        Some(r) => {
            // RFC 8446 §4.1.4: the server's ServerHello uses the suite of
            // its HelloRetryRequest, which the client must still offer.
            let suite = config
                .suite(r.suite)
                .filter(|s| hello.ch.cipher_suites.contains(&s.suite()))
                .ok_or(Error::illegal(
                    "ClientHello2 dropped the suite of the HelloRetryRequest",
                ))?;
            match r.selected_group {
                Some(g) => {
                    // RFC 8446 §4.1.2: the client MUST replace "key_share"
                    // with "a list containing a single KeyShareEntry from
                    // the indicated group"; §4.2.8: "the server MUST
                    // verify ... and abort with illegal_parameter"
                    let shares = hello.shares.as_slice();
                    let [only] = shares else {
                        return Err(Error::illegal(
                            "ClientHello2 must have one key share, for the requested group",
                        ));
                    };
                    if only.group != g {
                        return Err(Error::illegal(
                            "ClientHello2 key share is not for the requested group",
                        ));
                    }
                    let group = config
                        .group(g)
                        .ok_or(Error::Internal("requested group not configured"))?;
                    (suite, group, only.key_exchange)
                }
                None => {
                    let (group, share) =
                        choose_share(config, hello).ok_or(no("key exchange group"))?;
                    (suite, group, share.key_exchange)
                }
            }
        }
        None => {
            let suite = choose_suite(config, hello).ok_or(no("cipher suite"))?;
            // without a cookie exchange there is no HelloRetryRequest to
            // ask for another share (the acceptor sends one when needed)
            let (group, share) = choose_share(config, hello).ok_or(no("key exchange group"))?;
            (suite, group, share.key_exchange)
        }
    };
    let key = config
        .cert_resolver
        .resolve(&hello.info(DtlsVersion::Dtls13))
        .ok_or(no("certificate or signature scheme"))?;
    let alpn = if config.alpn.is_empty() || hello.alpn.as_slice().is_empty() {
        None
    } else {
        // RFC 7301 §3.2: "the server SHALL respond with a fatal
        // "no_application_protocol" alert" when it supports none of the
        // client's protocols
        let chosen = config
            .alpn
            .iter()
            .find(|p| hello.alpn.as_slice().contains(&p.as_slice()))
            .ok_or(Error::NoCommonParameters {
                alert: AlertDescription::NO_APPLICATION_PROTOCOL,
                what: "application protocol",
            })?;
        Some(chosen.clone())
    };
    Ok(Negotiated {
        suite,
        group,
        share,
        key,
        alpn,
    })
}

/// A digest of the ClientHello fields that ClientHello2 must repeat after
/// a HelloRetryRequest, to carry in the cookie (RFC 8446 §4.1.2: "the
/// client MUST send the same ClientHello without modification, except as
/// follows": a new key_share, early_data removed, the cookie added,
/// pre_shared_key updated, padding changed). Everything else is hashed:
/// random, legacy_session_id, the cipher suites, the compression methods,
/// and every other extension, in order. The first 16 bytes of its SHA-256,
/// whatever the suite (only this server reads it back, from the cookie; one
/// hash lets a streamed ClientHello1 run one context for it, docs/DESIGN.md
/// §7, "As implemented (streaming)").
///
/// `scratch` holds the hashed bytes, which are never longer than the
/// ClientHello body (`None` if it is too small). No allocation.
pub(crate) fn retry_binding(
    sha256: &dyn crate::crypto::Hash,
    hello: &Hello<'_>,
    scratch: &mut [u8],
) -> Option<[u8; BINDING_LEN]> {
    let ch = &hello.ch;
    let mut w = crate::codec::Writer::new(scratch);
    w.put(&ch.random).ok()?;
    w.opaque(
        "legacy_session_id",
        crate::codec::LenPrefix::U8,
        0,
        32,
        ch.legacy_session_id,
    )
    .ok()?;
    ch.cipher_suites
        .encode_vec(
            &mut w,
            "cipher_suites",
            crate::codec::LenPrefix::U16,
            2,
            0xfffe,
        )
        .ok()?;
    w.opaque(
        "compression_methods",
        crate::codec::LenPrefix::U8,
        1,
        0xff,
        ch.compression_methods,
    )
    .ok()?;
    for e in ch.extensions().iter() {
        if matches!(
            e.ext_type(),
            ExtensionType::KEY_SHARE
                | ExtensionType::EARLY_DATA
                | ExtensionType::COOKIE
                | ExtensionType::PRE_SHARED_KEY
                | ExtensionType::PADDING
        ) {
            continue;
        }
        crate::codec::Encode::encode(&e, &mut w).ok()?;
    }
    let n = w.written();
    let h = sha256.hash(scratch.get(..n)?);
    let mut out = [0u8; BINDING_LEN];
    out.copy_from_slice(h.as_bytes().get(..BINDING_LEN)?);
    Some(out)
}

/// The length of [`retry_binding`].
pub(crate) const BINDING_LEN: usize = 16;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_names() {
        for ok in ["a", "server.test", "x-y.example", "_srv.example", "A1.B2"] {
            assert!(is_host_name(ok), "{ok}");
        }
        let long = "a".repeat(256);
        for bad in [
            "",
            "trailing.",
            "sp ace",
            "naïve.test",
            "nul\0",
            long.as_str(),
        ] {
            assert!(!is_host_name(bad), "{bad:?}");
        }
    }

    #[test]
    fn stack_drops_items_past_its_size() {
        let mut s = Stack::<u8, 2>::new(0);
        assert!(s.as_slice().is_empty());
        s.push(1);
        s.push(2);
        s.push(3);
        assert_eq!(s.as_slice(), &[1, 2]);
    }
}
