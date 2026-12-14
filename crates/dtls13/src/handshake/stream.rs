//! Streaming a fragmented ClientHello1 (docs/DESIGN.md §7, "As
//! implemented (streaming)").
//!
//! With [`CookiePolicy::Always`](crate::handshake::CookiePolicy::Always) a
//! ClientHello without a cookie is always answered with a
//! HelloRetryRequest, so its key share is never used. Its bytes need not
//! be kept: [`StreamHello`] takes the fragments in order, feeds them to
//! the running hashes the cookie needs (`Hash(ClientHello1)`, RFC 8446
//! §4.4.1, and the binding of [`hello::retry_binding`](crate::handshake::hello)),
//! checks them as the codec would (`ClientHello::decode_exact_with` with
//! [`Limits::DEFAULT`](crate::codec::Limits::DEFAULT)), keeps the few
//! fields the HelloRetryRequest and [`ChooseConfig`](crate::handshake::ChooseConfig)
//! read, and forgets the rest as it passes. When the hello is whole,
//! [`StreamedHello::skeleton`] writes a small ClientHello with those
//! fields, which the acceptor parses like any other; the hashes come from
//! the stream.
//!
//! The state is a few hundred bytes plus the hash contexts, whatever the
//! hello's length. Everything kept is bounded: the lists the server reads
//! are cut where [`Hello`](crate::handshake::hello) cuts them, and the names
//! (server_name, ALPN, certificate_authorities) have [`NAME_BYTES`] each.
//! A hello whose names do not fit is not answered from the stream: it is
//! marked [`StreamedHello::fallback`], and the acceptor has its
//! retransmission buffered whole, so that `ChooseConfig` always sees what
//! it would see in a whole hello.

use crate::codec::{CipherSuite, ExtensionType, ProtocolVersion};
use crate::crypto::{CryptoProvider, Hash, HashAlgorithm, HashContext, HashOutput};

use crate::handshake::hello::BINDING_LEN;

/// The most bytes of ALPN protocol names, and of certificate_authorities,
/// kept for [`ChooseConfig`](crate::handshake::ChooseConfig) (each list on its own;
/// the host name has its 255). A list that does not fit makes the hello a
/// [`StreamedHello::fallback`].
pub(crate) const NAME_BYTES: usize = 256;
/// The most server name types told apart (the codec refuses two names of
/// one type; more types than this make the hello a fallback).
const MAX_NAME_TYPES: usize = 8;

/// The most entries of each list kept (as `hello.rs` reads them).
const MAX_SCHEMES: usize = 64;
const MAX_GROUPS: usize = 32;
const MAX_SHARES: usize = 16;
/// The codec's `Limits::DEFAULT`.
const MAX_EXTENSIONS: usize = 64;
const MAX_KEY_SHARES: usize = 16;

/// What the acceptor tells the streaming parser before it starts.
#[derive(Debug)]
pub(crate) struct StreamSetup {
    /// SHA-256 (the binding, and the transcript of the SHA-256 suites) and
    /// SHA-384 (if the provider has it) from the provider.
    sha256: &'static dyn Hash,
    sha384: Option<&'static dyn Hash>,
    /// The hash of each TLS 1.3 suite the provider has.
    suite_hashes: Vec<(CipherSuite, HashAlgorithm)>,
    /// With one configuration for every client: its suites in preference
    /// order, so that the suite (and so the one hash needed) is known
    /// once the client's cipher_suites are read.
    fixed_suites: Option<Vec<(CipherSuite, HashAlgorithm)>>,
}

impl StreamSetup {
    /// The setup for `provider`, `None` without SHA-256. `fixed` are the
    /// suites of the one configuration, if the acceptor has one.
    pub(crate) fn new(
        provider: &dyn CryptoProvider,
        fixed: Option<Vec<(CipherSuite, HashAlgorithm)>>,
    ) -> Option<Self> {
        let sha256 = provider.hash(HashAlgorithm::Sha256)?;
        Some(Self {
            sha256,
            sha384: provider.hash(HashAlgorithm::Sha384),
            suite_hashes: provider
                .tls13_cipher_suites()
                .iter()
                .map(|s| (s.suite(), s.hash().algorithm()))
                .collect(),
            fixed_suites: fixed,
        })
    }

    /// The fixed configuration's suites, taken out (to build the setup
    /// again with another provider).
    pub(crate) fn take_fixed(&mut self) -> Option<Vec<(CipherSuite, HashAlgorithm)>> {
        self.fixed_suites.take()
    }

    /// Whether [`ChooseConfig`](crate::handshake::ChooseConfig) is a fixed
    /// configuration, which reads nothing of the hello.
    pub(crate) fn is_fixed(&self) -> bool {
        self.fixed_suites.is_some()
    }
}

/// A running `Hash(ClientHello1)`: the handshake header and the whole
/// body, with one hash function.
struct Transcript {
    alg: HashAlgorithm,
    ctx: Box<dyn HashContext>,
}

/// `Hash(ClientHello1)` of a whole hello with one hash function.
#[derive(Debug)]
pub(crate) struct Digest {
    pub alg: HashAlgorithm,
    pub client_hello1: HashOutput,
}

/// The lists of the hello that only [`ChooseConfig`](crate::handshake::ChooseConfig)
/// reads (not kept for a fixed configuration).
struct Info {
    schemes: [u16; MAX_SCHEMES],
    n_schemes: u8,
    schemes_cert: [u16; MAX_SCHEMES],
    /// `None` without signature_algorithms_cert.
    n_schemes_cert: Option<u8>,
    /// The host name, then the encoded `ProtocolName` items, then the
    /// encoded `DistinguishedName` items, in [`NAMES_CAP`] bytes allocated
    /// once.
    names: Vec<u8>,
    server_name: (usize, usize),
    /// A host name longer than 255 bytes (not a host name).
    long_name: bool,
    alpn: (usize, usize),
    cas: (usize, usize),
}

/// The host name (255 bytes at most) and [`NAME_BYTES`] for each list.
const NAMES_CAP: usize = 255 + 2 * NAME_BYTES;

impl Info {
    fn new() -> Box<Self> {
        Box::new(Self {
            schemes: [0; MAX_SCHEMES],
            n_schemes: 0,
            schemes_cert: [0; MAX_SCHEMES],
            n_schemes_cert: None,
            names: Vec::with_capacity(NAMES_CAP),
            server_name: (0, 0),
            long_name: false,
            alpn: (0, 0),
            cas: (0, 0),
        })
    }

    fn range(&self, r: (usize, usize)) -> &[u8] {
        self.names.get(r.0..r.0 + r.1).unwrap_or(&[])
    }
}

/// Where the parser is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Step {
    Version,
    Random,
    SidLen,
    Sid,
    CookieLen,
    Cookie,
    SuitesLen,
    Suite,
    CompLen,
    Comp,
    BlockLen,
    ExtHeader,
    ListLen(List),
    Item(List),
    ItemBody(List),
    OpaqueLen(Opaque),
    OpaqueBody(Opaque),
    RecordSizeLimit,
    SkipExt,
    Done,
}

/// The list forms of the ClientHello extensions (codec `extension.rs`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum List {
    ServerName,
    Groups,
    Schemes,
    SchemesCert,
    Alpn,
    Versions,
    Cas,
    KeyShare,
}

impl List {
    /// The list's length prefix and bounds.
    fn prefix(self) -> (u32, u32, u32) {
        match self {
            Self::ServerName => (2, 1, 0xffff),
            Self::Groups | Self::Alpn => (2, 2, 0xffff),
            Self::Schemes | Self::SchemesCert => (2, 2, 0xfffe),
            Self::Versions => (1, 2, 254),
            Self::Cas => (2, 3, 0xffff),
            Self::KeyShare => (2, 0, 0xffff),
        }
    }

    /// The fixed head of one item.
    fn head(self) -> u32 {
        match self {
            Self::ServerName => 3,
            Self::Alpn => 1,
            Self::KeyShare => 4,
            _ => 2,
        }
    }
}

/// The opaque forms that fill their extension.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Opaque {
    EcPointFormats,
    Renegotiation,
    Cookie,
}

impl Opaque {
    fn prefix(self) -> (u32, u32, u32) {
        match self {
            Self::EcPointFormats => (1, 1, 0xff),
            Self::Renegotiation => (1, 0, 0xff),
            Self::Cookie => (2, 1, 0xffff),
        }
    }
}

/// The hello does not decode (what the codec would refuse).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Malformed;

/// A ClientHello taken in order, fragment by fragment.
pub(crate) struct StreamHello {
    len: u32,
    pos: u32,
    step: Step,
    /// Bytes still wanted by the current step.
    want: u32,
    /// The bytes of a fixed field read so far.
    stage: [u8; 4],
    nstage: u8,
    /// Whether the bytes now read go into the binding hash.
    bind: bool,
    block_end: u32,
    ext_end: u32,
    list_end: u32,
    /// What the current item is: a host name to keep, an item to keep in
    /// `info`, or nothing.
    keep_item: bool,
    ext_types: [u16; MAX_EXTENSIONS],
    n_ext: u8,
    random: [u8; 32],
    sid: [u8; 32],
    sid_len: u8,
    /// The client's suites 0x1300 to 0x13ff (the only ones a TLS 1.3
    /// configuration has).
    suites13: [u64; 4],
    dtls13: bool,
    groups: [u16; MAX_GROUPS],
    n_groups: u8,
    shares: [u16; MAX_SHARES],
    n_shares: u8,
    /// Server name types seen (the codec refuses two of one type).
    name_types: [u8; MAX_NAME_TYPES],
    n_name_types: u8,
    /// Something the stream cannot answer exactly as the whole hello
    /// would be answered (names that do not fit, many server name types).
    fallback: bool,
    /// A cookie whose bytes were dropped ([`forget_cookie`](Self::forget_cookie)).
    cookie_unverified: bool,
    info: Option<Box<Info>>,
    /// The cookie extension, if any (a ClientHello2): its bytes, up to
    /// one more than the longest cookie (so that a longer one fails the
    /// check), allocated when it appears ([`COOKIE_CHARGE`]).
    cookie: Option<Vec<u8>>,
    /// The binding of `retry_binding`, SHA-256.
    binding: Box<dyn HashContext>,
    /// The handshake header and the bytes up to the end of the client's
    /// cipher_suites ([`PREFIX_MAX`] at most, allocated with the hello):
    /// `Hash(ClientHello1)` starts once the suites say which hash is
    /// needed, so no context runs for a hash no suite needs. `None` once
    /// the suites are read (or if the prefix was longer: a fallback).
    prefix: Option<Vec<u8>>,
    /// `Hash(ClientHello1)` with the hashes a suite the server could
    /// choose needs, from the end of the client's suites on.
    transcripts: [Option<Transcript>; 2],
}

/// The longest prefix of a hello (handshake header, version, random,
/// legacy_session_id, legacy_cookie and cipher_suites) kept until the
/// suites are read; real ones are about 80 to 160 bytes. A longer one
/// makes the hello a fallback (answered after its retransmission).
pub(crate) const PREFIX_MAX: usize = 256;

impl core::fmt::Debug for StreamHello {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("StreamHello")
            .field("len", &self.len)
            .field("pos", &self.pos)
            .field("step", &self.step)
            .field("fallback", &self.fallback)
            .finish_non_exhaustive()
    }
}

/// The longest cookie kept (one more than any valid cookie).
const COOKIE_KEEP: usize = crate::cookie::MAX_DTLS13_COOKIE_LEN + 1;

/// The bytes on the heap of a hash context (the box and the hash state
/// the provider allocates), charged per context. aws-lc-rs keeps an
/// `EVP_MD_CTX` in the box (about 64 bytes) and allocates the hash state
/// in C (112 bytes for SHA-256, 216 for SHA-384, plus the allocator's
/// overhead); `tests/pool_memory.rs` measures the whole with glibc's heap
/// statistics (about 200 bytes for SHA-256 and 300 for SHA-384).
pub(crate) const HASH_CONTEXT_CHARGE: usize = 256;
/// The bytes on the heap of [`Info`] when it is kept: the box (with the
/// two lists of schemes) and the names ([`NAMES_CAP`]).
pub(crate) const INFO_CHARGE: usize = 384 + NAMES_CAP;
/// The bytes of the cookie of a streamed ClientHello2, charged when it
/// appears.
pub(crate) const COOKIE_CHARGE: usize = COOKIE_KEEP + 32;
/// What the hash contexts (and the prefix kept until the suites are read)
/// of a streamed hello cost at most: the binding, then the prefix or the
/// transcripts the suites need (one with a fixed configuration, two
/// otherwise).
pub(crate) fn contexts_charge(fixed: bool) -> usize {
    let transcripts = if fixed { 1 } else { 2 };
    HASH_CONTEXT_CHARGE + (transcripts * HASH_CONTEXT_CHARGE).max(PREFIX_MAX + 32)
}

impl StreamHello {
    /// A hello of `len` bytes.
    pub(crate) fn new(setup: &StreamSetup, len: u32) -> Self {
        let mut prefix = Vec::with_capacity(PREFIX_MAX);
        // RFC 8446 §4.4.1: Hash(msg_type || uint24 length || body)
        let [_, a, b, c] = len.to_be_bytes();
        prefix.extend_from_slice(&[crate::codec::HandshakeType::CLIENT_HELLO.0, a, b, c]);
        Self {
            len,
            pos: 0,
            step: Step::Version,
            want: 2,
            stage: [0; 4],
            nstage: 0,
            bind: false,
            block_end: len,
            ext_end: len,
            list_end: len,
            keep_item: false,
            ext_types: [0; MAX_EXTENSIONS],
            n_ext: 0,
            random: [0; 32],
            sid: [0; 32],
            sid_len: 0,
            suites13: [0; 4],
            dtls13: false,
            groups: [0; MAX_GROUPS],
            n_groups: 0,
            shares: [0; MAX_SHARES],
            n_shares: 0,
            name_types: [0; MAX_NAME_TYPES],
            n_name_types: 0,
            fallback: false,
            cookie_unverified: false,
            info: (!setup.is_fixed()).then(Info::new),
            cookie: None,
            binding: setup.sha256.start(),
            prefix: Some(prefix),
            transcripts: [None, None],
        }
    }

    /// The bytes of the hello taken so far (the in-order point).
    pub(crate) fn position(&self) -> usize {
        self.pos as usize
    }

    /// The claimed length.
    pub(crate) fn len(&self) -> usize {
        self.len as usize
    }

    /// Whether a cookie extension appeared (its bytes are kept:
    /// [`COOKIE_CHARGE`]).
    pub(crate) fn has_cookie(&self) -> bool {
        self.cookie.is_some() || self.cookie_unverified
    }

    /// Drops the cookie's bytes (no room for them): the hello is then
    /// [`StreamedHello::cookie_unverified`].
    pub(crate) fn forget_cookie(&mut self) {
        self.cookie = None;
        self.cookie_unverified = true;
    }

    /// Takes the next bytes of the hello (from [`position`](Self::position)
    /// on).
    ///
    /// # Errors
    ///
    /// [`Malformed`] when the bytes cannot start a ClientHello the codec
    /// decodes.
    pub(crate) fn feed(&mut self, setup: &StreamSetup, mut data: &[u8]) -> Result<(), Malformed> {
        let room = (self.len - self.pos) as usize;
        if data.len() > room {
            return Err(Malformed);
        }
        while !data.is_empty() {
            self.settle(setup)?;
            if self.step == Step::Done {
                return Err(Malformed);
            }
            let take = data.len().min(self.want as usize);
            let (chunk, rest) = data.split_at(take);
            data = rest;
            match &mut self.prefix {
                Some(p) if p.len() + chunk.len() <= PREFIX_MAX => p.extend_from_slice(chunk),
                Some(_) => {
                    // a prefix longer than real hellos have: the stream
                    // does not answer this hello
                    self.prefix = None;
                    self.fallback = true;
                }
                None => {
                    for t in self.transcripts.iter_mut().flatten() {
                        t.ctx.update(chunk);
                    }
                }
            }
            if self.bind {
                self.binding.update(chunk);
            }
            self.sink(chunk);
            self.pos += take as u32;
            self.want -= take as u32;
            if self.want == 0 {
                self.field_done(setup)?;
            }
        }
        self.settle(setup)
    }

    /// Completes the steps that need no more bytes (empty fields, the ends
    /// of lists and extensions).
    fn settle(&mut self, setup: &StreamSetup) -> Result<(), Malformed> {
        while self.want == 0 && self.step != Step::Done {
            self.field_done(setup)?;
        }
        Ok(())
    }

    /// Where the bytes of the current step go.
    fn sink(&mut self, chunk: &[u8]) {
        match self.step {
            Step::Random => {
                let at = 32 - self.want as usize;
                if let Some(d) = self.random.get_mut(at..at + chunk.len()) {
                    d.copy_from_slice(chunk);
                }
            }
            Step::Sid => {
                let at = usize::from(self.sid_len) - self.want as usize;
                if let Some(d) = self.sid.get_mut(at..at + chunk.len()) {
                    d.copy_from_slice(chunk);
                }
            }
            Step::ItemBody(list) if self.keep_item => {
                if let Some(info) = self.info.as_deref_mut() {
                    // within NAMES_CAP: the items were measured before
                    // they were kept
                    info.names.extend_from_slice(chunk);
                    match list {
                        List::ServerName => info.server_name.1 += chunk.len(),
                        List::Alpn => info.alpn.1 += chunk.len(),
                        List::Cas => info.cas.1 += chunk.len(),
                        _ => {}
                    }
                }
            }
            Step::OpaqueBody(Opaque::Cookie) => {
                if let Some(c) = self.cookie.as_mut() {
                    let n = chunk.len().min(COOKIE_KEEP.saturating_sub(c.len()));
                    c.extend_from_slice(&chunk[..n]);
                }
            }
            Step::Version
            | Step::SidLen
            | Step::CookieLen
            | Step::SuitesLen
            | Step::Suite
            | Step::CompLen
            | Step::BlockLen
            | Step::ExtHeader
            | Step::ListLen(_)
            | Step::Item(_)
            | Step::OpaqueLen(_)
            | Step::RecordSizeLimit => {
                let at = usize::from(self.nstage);
                if let Some(d) = self.stage.get_mut(at..at + chunk.len()) {
                    d.copy_from_slice(chunk);
                }
                self.nstage += chunk.len() as u8;
            }
            _ => {}
        }
    }

    fn staged(&self) -> u32 {
        let s = &self.stage[..usize::from(self.nstage)];
        s.iter().fold(0u32, |acc, &b| (acc << 8) | u32::from(b))
    }

    fn staged_pair(&self) -> (u16, u16) {
        (
            u16::from_be_bytes([self.stage[0], self.stage[1]]),
            u16::from_be_bytes([self.stage[2], self.stage[3]]),
        )
    }

    /// Moves to `step`, which wants `n` bytes ending at most at `end`.
    fn go(&mut self, step: Step, n: u32, end: u32) -> Result<(), Malformed> {
        if self.pos.checked_add(n).is_none_or(|e| e > end) {
            return Err(Malformed);
        }
        self.step = step;
        self.want = n;
        self.nstage = 0;
        Ok(())
    }

    /// A length prefix within `lo..=hi` and the scope ending at `end` is
    /// read: its value.
    fn bounded(&self, lo: u32, hi: u32, end: u32) -> Result<u32, Malformed> {
        let v = self.staged();
        if v < lo || v > hi || self.pos.saturating_add(v) > end {
            return Err(Malformed);
        }
        Ok(v)
    }

    /// The current step has all its bytes.
    fn field_done(&mut self, setup: &StreamSetup) -> Result<(), Malformed> {
        let len = self.len;
        match self.step {
            Step::Version => {
                self.bind = true;
                self.go(Step::Random, 32, len)
            }
            Step::Random => self.go(Step::SidLen, 1, len),
            Step::SidLen => {
                let n = self.bounded(0, 32, len)?;
                self.sid_len = n as u8;
                self.go(Step::Sid, n, len)
            }
            Step::Sid => {
                self.bind = false;
                self.go(Step::CookieLen, 1, len)
            }
            Step::CookieLen => {
                let n = self.bounded(0, 0xff, len)?;
                self.go(Step::Cookie, n, len)
            }
            Step::Cookie => {
                // the suites, with their length, are bound again
                self.bind = true;
                self.go(Step::SuitesLen, 2, len)
            }
            Step::SuitesLen => {
                let n = self.bounded(2, 0xfffe, len)?;
                self.list_end = self.pos + n;
                self.next_suite(setup)
            }
            Step::Suite => {
                let s = self.staged() as u16;
                if s >> 8 == 0x13 {
                    let i = usize::from(s & 0xff);
                    self.suites13[i / 64] |= 1 << (i % 64);
                }
                self.next_suite(setup)
            }
            Step::CompLen => {
                let n = self.bounded(1, 0xff, len)?;
                self.go(Step::Comp, n, len)
            }
            Step::Comp => {
                self.bind = false;
                if self.pos == len {
                    // no extension block (the codec takes that for DTLS 1.2)
                    self.step = Step::Done;
                    return Ok(());
                }
                self.go(Step::BlockLen, 2, len)
            }
            Step::BlockLen => {
                let n = self.bounded(0, 0xffff, len)?;
                // decode_exact: the block ends the hello
                if self.pos + n != len {
                    return Err(Malformed);
                }
                self.block_end = len;
                self.next_extension()
            }
            Step::ExtHeader => self.extension(),
            Step::ListLen(list) => {
                let (_, lo, hi) = list.prefix();
                let n = self.bounded(lo, hi, self.ext_end)?;
                // the list fills the extension (`data.finish()`)
                if self.pos + n != self.ext_end {
                    return Err(Malformed);
                }
                self.list_end = self.ext_end;
                self.next_item(list)
            }
            Step::Item(list) => self.item(list),
            Step::ItemBody(list) => {
                if self.keep_item && list == List::ServerName {
                    self.keep_item = false;
                }
                self.next_item(list)
            }
            Step::OpaqueLen(o) => {
                let (_, lo, hi) = o.prefix();
                let n = self.bounded(lo, hi, self.ext_end)?;
                if self.pos + n != self.ext_end {
                    return Err(Malformed);
                }
                if o == Opaque::Cookie {
                    self.cookie = Some(Vec::with_capacity(COOKIE_KEEP));
                }
                self.go(Step::OpaqueBody(o), n, self.ext_end)
            }
            Step::OpaqueBody(_) | Step::SkipExt => self.next_extension(),
            Step::RecordSizeLimit => {
                // RFC 8449 §4, as the codec checks it
                if self.staged() < 64 || self.pos != self.ext_end {
                    return Err(Malformed);
                }
                self.next_extension()
            }
            Step::Done => Ok(()),
        }
    }

    fn next_suite(&mut self, setup: &StreamSetup) -> Result<(), Malformed> {
        if self.pos == self.list_end {
            self.prune(setup);
            return self.go(Step::CompLen, 1, self.len);
        }
        self.go(Step::Suite, 2, self.list_end)
    }

    /// The client's suites are known: keeps only the hashes a suite the
    /// server could choose uses.
    fn prune(&mut self, setup: &StreamSetup) {
        let offered = |s: CipherSuite| {
            let [hi, lo] = s.0.to_be_bytes();
            let i = usize::from(lo);
            hi == 0x13 && self.suites13[i / 64] & (1 << (i % 64)) != 0
        };
        let mut need = [false; 2];
        let slot = |a: HashAlgorithm| match a {
            HashAlgorithm::Sha384 => 1,
            _ => 0,
        };
        match &setup.fixed_suites {
            Some(list) => {
                // hello::choose_suite: the configuration's first suite the
                // client offers
                if let Some(&(_, a)) = list.iter().find(|(s, _)| offered(*s)) {
                    need[slot(a)] = true;
                }
            }
            None => {
                for i in 0..=255u16 {
                    let s = CipherSuite(0x1300 | i);
                    if !offered(s) {
                        continue;
                    }
                    match setup.suite_hashes.iter().find(|(x, _)| *x == s) {
                        Some(&(_, a)) => need[slot(a)] = true,
                        // a suite this provider lacks: another configuration's
                        // provider may have it, with either hash
                        None => need = [true, true],
                    }
                }
            }
        }
        // the transcripts start now, from the prefix
        let Some(prefix) = self.prefix.take() else {
            return;
        };
        let hashes = [Some(setup.sha256), setup.sha384];
        for (i, t) in self.transcripts.iter_mut().enumerate() {
            if need[i]
                && let Some(h) = hashes[i]
            {
                let mut ctx = h.start();
                ctx.update(&prefix);
                *t = Some(Transcript {
                    alg: h.algorithm(),
                    ctx,
                });
            }
        }
    }

    fn next_extension(&mut self) -> Result<(), Malformed> {
        self.bind = false;
        if self.pos == self.block_end {
            self.step = Step::Done;
            self.want = 0;
            return Ok(());
        }
        self.go(Step::ExtHeader, 4, self.block_end)
    }

    /// An extension header is read.
    fn extension(&mut self) -> Result<(), Malformed> {
        let (t, n) = self.staged_pair();
        let n = u32::from(n);
        if self.pos.saturating_add(n) > self.block_end {
            return Err(Malformed);
        }
        // Extensions::decode: at most 64, no type twice
        let count = usize::from(self.n_ext);
        if count >= MAX_EXTENSIONS || self.ext_types[..count].contains(&t) {
            return Err(Malformed);
        }
        self.ext_types[count] = t;
        self.n_ext += 1;
        self.ext_end = self.pos + n;
        let ty = ExtensionType(t);
        // hello::retry_binding hashes every extension but these, header
        // included
        self.bind = !matches!(
            ty,
            ExtensionType::KEY_SHARE
                | ExtensionType::EARLY_DATA
                | ExtensionType::COOKIE
                | ExtensionType::PRE_SHARED_KEY
                | ExtensionType::PADDING
        );
        if self.bind {
            let header = self.stage;
            self.binding.update(&header);
        }
        let end = self.ext_end;
        match ty {
            ExtensionType::SERVER_NAME => self.go(Step::ListLen(List::ServerName), 2, end),
            ExtensionType::SUPPORTED_GROUPS => self.go(Step::ListLen(List::Groups), 2, end),
            ExtensionType::SIGNATURE_ALGORITHMS => self.go(Step::ListLen(List::Schemes), 2, end),
            ExtensionType::SIGNATURE_ALGORITHMS_CERT => {
                if let Some(info) = self.info.as_deref_mut() {
                    info.n_schemes_cert = Some(0);
                }
                self.go(Step::ListLen(List::SchemesCert), 2, end)
            }
            ExtensionType::ALPN => {
                if let Some(info) = self.info.as_deref_mut() {
                    info.alpn = (info.names.len(), 0);
                }
                self.go(Step::ListLen(List::Alpn), 2, end)
            }
            ExtensionType::SUPPORTED_VERSIONS => self.go(Step::ListLen(List::Versions), 1, end),
            ExtensionType::CERTIFICATE_AUTHORITIES => {
                if let Some(info) = self.info.as_deref_mut() {
                    info.cas = (info.names.len(), 0);
                }
                self.go(Step::ListLen(List::Cas), 2, end)
            }
            ExtensionType::KEY_SHARE => self.go(Step::ListLen(List::KeyShare), 2, end),
            ExtensionType::EC_POINT_FORMATS => {
                self.go(Step::OpaqueLen(Opaque::EcPointFormats), 1, end)
            }
            ExtensionType::RENEGOTIATION_INFO => {
                self.go(Step::OpaqueLen(Opaque::Renegotiation), 1, end)
            }
            ExtensionType::COOKIE => self.go(Step::OpaqueLen(Opaque::Cookie), 2, end),
            ExtensionType::RECORD_SIZE_LIMIT => self.go(Step::RecordSizeLimit, 2, end),
            ExtensionType::EXTENDED_MASTER_SECRET => {
                if n != 0 {
                    return Err(Malformed);
                }
                self.next_extension()
            }
            _ => self.go(Step::SkipExt, n, end),
        }
    }

    fn next_item(&mut self, list: List) -> Result<(), Malformed> {
        if self.pos == self.list_end {
            // the list fills its extension
            return self.next_extension();
        }
        self.go(Step::Item(list), list.head(), self.list_end)
    }

    /// The fixed head of an item is read.
    fn item(&mut self, list: List) -> Result<(), Malformed> {
        let end = self.list_end;
        match list {
            List::Groups => {
                let g = self.staged() as u16;
                if let Some(slot) = self.groups.get_mut(usize::from(self.n_groups)) {
                    *slot = g;
                    self.n_groups += 1;
                }
                self.next_item(list)
            }
            List::Schemes | List::SchemesCert => {
                let s = self.staged() as u16;
                if let Some(info) = self.info.as_deref_mut() {
                    let (v, n) = if list == List::Schemes {
                        (&mut info.schemes, Some(&mut info.n_schemes))
                    } else {
                        (&mut info.schemes_cert, info.n_schemes_cert.as_mut())
                    };
                    if let Some(n) = n
                        && let Some(slot) = v.get_mut(usize::from(*n))
                    {
                        *slot = s;
                        *n += 1;
                    }
                }
                self.next_item(list)
            }
            List::Versions => {
                if self.staged() as u16 == ProtocolVersion::DTLS1_3.0 {
                    self.dtls13 = true;
                }
                self.next_item(list)
            }
            List::ServerName => {
                let t = self.stage[0];
                let n = u32::from(u16::from_be_bytes([self.stage[1], self.stage[2]]));
                if n < 1 || self.pos.saturating_add(n) > end {
                    return Err(Malformed);
                }
                let seen = usize::from(self.n_name_types);
                if self.name_types[..seen].contains(&t) {
                    return Err(Malformed);
                }
                match self.name_types.get_mut(seen) {
                    Some(slot) => {
                        *slot = t;
                        self.n_name_types += 1;
                    }
                    // more types than told apart: a duplicate after this
                    // would go unseen, so the stream does not answer it
                    None => self.fallback = true,
                }
                // hello.rs: the host name (one at most, the codec refuses
                // two of one type)
                self.keep_item = false;
                if t == 0
                    && let Some(info) = self.info.as_deref_mut()
                {
                    if n <= 255 {
                        info.server_name = (info.names.len(), 0);
                        self.keep_item = true;
                    } else {
                        info.long_name = true;
                    }
                }
                self.go(Step::ItemBody(list), n, end)
            }
            List::Alpn | List::Cas => {
                let n = self.staged();
                let (lo, hi) = if list == List::Alpn {
                    (1, 0xff)
                } else {
                    (1, 0xffff)
                };
                if n < lo || n > hi || self.pos.saturating_add(n) > end {
                    return Err(Malformed);
                }
                self.keep_item = false;
                if let Some(info) = self.info.as_deref_mut() {
                    let head = list.head() as usize;
                    let kept = if list == List::Alpn {
                        &mut info.alpn
                    } else {
                        &mut info.cas
                    };
                    if kept.1 + head + n as usize <= NAME_BYTES {
                        kept.1 += head;
                        info.names.extend_from_slice(&self.stage[..head]);
                        self.keep_item = true;
                    } else {
                        // ChooseConfig would see less than in the whole
                        // hello (and than in ClientHello2): not answered
                        // from the stream
                        self.fallback = true;
                    }
                }
                self.go(Step::ItemBody(list), n, end)
            }
            List::KeyShare => {
                let (g, n) = self.staged_pair();
                let n = u32::from(n);
                if n < 1 || self.pos.saturating_add(n) > end {
                    return Err(Malformed);
                }
                // the codec: at most 16 shares, one per group
                let count = usize::from(self.n_shares);
                if count >= MAX_KEY_SHARES || self.shares[..count].contains(&g) {
                    return Err(Malformed);
                }
                self.shares[count] = g;
                self.n_shares += 1;
                self.keep_item = false;
                self.go(Step::ItemBody(list), n, end)
            }
        }
    }

    /// The hello is whole: the fields and the hashes.
    ///
    /// # Errors
    ///
    /// [`Malformed`] if it ends early.
    pub(crate) fn finish(self) -> Result<StreamedHello, Malformed> {
        if self.pos != self.len || self.step != Step::Done {
            return Err(Malformed);
        }
        let [a, b] = self.transcripts;
        let digests = [a, b].map(|t| {
            t.map(|t| Digest {
                alg: t.alg,
                client_hello1: t.ctx.finish(),
            })
        });
        let full = self.binding.finish();
        let mut binding = [0u8; BINDING_LEN];
        binding.copy_from_slice(full.as_bytes().get(..BINDING_LEN).ok_or(Malformed)?);
        Ok(StreamedHello {
            random: self.random,
            sid: self.sid,
            sid_len: self.sid_len,
            suites13: self.suites13,
            dtls13: self.dtls13,
            groups: self.groups,
            n_groups: self.n_groups,
            shares: self.shares,
            n_shares: self.n_shares,
            info: self.info,
            cookie: self.cookie,
            fallback: self.fallback,
            cookie_unverified: self.cookie_unverified,
            digests,
            binding,
        })
    }
}

/// What a whole streamed ClientHello left.
pub(crate) struct StreamedHello {
    random: [u8; 32],
    sid: [u8; 32],
    sid_len: u8,
    suites13: [u64; 4],
    pub dtls13: bool,
    groups: [u16; MAX_GROUPS],
    n_groups: u8,
    shares: [u16; MAX_SHARES],
    n_shares: u8,
    info: Option<Box<Info>>,
    /// The cookie, if the hello had one (a ClientHello2).
    pub cookie: Option<Vec<u8>>,
    /// The hello cannot be answered from what was kept (see
    /// [`NAME_BYTES`]): the acceptor has its retransmission buffered.
    pub fallback: bool,
    /// It had a cookie whose bytes there was no room to keep.
    pub cookie_unverified: bool,
    digests: [Option<Digest>; 2],
    /// `retry_binding` (SHA-256).
    pub binding: [u8; BINDING_LEN],
}

impl core::fmt::Debug for StreamedHello {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("StreamedHello")
            .field("dtls13", &self.dtls13)
            .field("cookie", &self.cookie.is_some())
            .field("digests", &self.digests)
            .finish_non_exhaustive()
    }
}

/// A little writer for the skeleton.
struct Out<'a> {
    buf: &'a mut [u8],
    n: usize,
}

impl Out<'_> {
    fn put(&mut self, b: &[u8]) -> Option<()> {
        self.buf
            .get_mut(self.n..self.n + b.len())?
            .copy_from_slice(b);
        self.n += b.len();
        Some(())
    }

    fn u8(&mut self, v: u8) -> Option<()> {
        self.put(&[v])
    }

    fn u16(&mut self, v: u16) -> Option<()> {
        self.put(&v.to_be_bytes())
    }

    /// A 16-bit length prefix to fill in later.
    fn mark(&mut self) -> Option<usize> {
        let at = self.n;
        self.u16(0)?;
        Some(at)
    }

    fn fill(&mut self, at: usize) -> Option<()> {
        let len = u16::try_from(self.n - at - 2).ok()?;
        self.buf
            .get_mut(at..at + 2)?
            .copy_from_slice(&len.to_be_bytes());
        Some(())
    }

    fn ext(&mut self, t: ExtensionType, body: impl FnOnce(&mut Self) -> Option<()>) -> Option<()> {
        self.u16(t.0)?;
        let at = self.mark()?;
        body(self)?;
        self.fill(at)
    }

    fn list16(&mut self, items: &[u16]) -> Option<()> {
        let at = self.mark()?;
        items.iter().try_for_each(|&i| self.u16(i))?;
        self.fill(at)
    }
}

impl StreamedHello {
    /// Writes a ClientHello body with the fields the acceptor reads for a
    /// HelloRetryRequest (random, legacy_session_id, the TLS 1.3 suites,
    /// supported_versions, supported_groups, the key share groups with a
    /// placeholder share, and for [`ChooseConfig`](crate::handshake::ChooseConfig)
    /// server_name, signature_algorithms(_cert), ALPN and
    /// certificate_authorities as far as kept), for
    /// [`Hello::parse`](crate::handshake::hello). `None` if `out` is too small.
    pub(crate) fn skeleton(&self, out: &mut [u8]) -> Option<usize> {
        let mut w = Out { buf: out, n: 0 };
        w.u16(ProtocolVersion::DTLS1_2.0)?;
        w.put(&self.random)?;
        w.u8(self.sid_len)?;
        w.put(self.sid.get(..usize::from(self.sid_len))?)?;
        // legacy_cookie
        w.u8(0)?;
        let at = w.mark()?;
        for i in 0..=255u16 {
            let idx = usize::from(i);
            if self.suites13[idx / 64] & (1 << (idx % 64)) != 0 {
                w.u16(0x1300 | i)?;
            }
        }
        if w.n == at + 2 {
            // no TLS 1.3 suite: one that no configuration has keeps the
            // list valid and chooses nothing
            w.u16(0x00ff)?;
        }
        w.fill(at)?;
        // compression_methods: null
        w.put(&[1, 0])?;
        let block = w.mark()?;
        w.ext(ExtensionType::SUPPORTED_VERSIONS, |w| {
            // whether DTLS 1.3 is offered is all the acceptor reads
            let v = if self.dtls13 {
                ProtocolVersion::DTLS1_3
            } else {
                ProtocolVersion::DTLS1_2
            };
            w.u8(2)?;
            w.u16(v.0)
        })?;
        if self.n_groups > 0 {
            w.ext(ExtensionType::SUPPORTED_GROUPS, |w| {
                w.list16(self.groups.get(..usize::from(self.n_groups))?)
            })?;
        }
        w.ext(ExtensionType::KEY_SHARE, |w| {
            let at = w.mark()?;
            for &g in self.shares.get(..usize::from(self.n_shares))? {
                // the group only: the share itself was not kept
                w.u16(g)?;
                w.u16(1)?;
                w.u8(0)?;
            }
            w.fill(at)
        })?;
        if let Some(info) = &self.info {
            let name = info.range(info.server_name);
            if !name.is_empty() && !info.long_name {
                w.ext(ExtensionType::SERVER_NAME, |w| {
                    let at = w.mark()?;
                    w.u8(0)?;
                    w.u16(u16::try_from(name.len()).ok()?)?;
                    w.put(name)?;
                    w.fill(at)
                })?;
            }
            let schemes = info.schemes.get(..usize::from(info.n_schemes))?;
            if !schemes.is_empty() {
                w.ext(ExtensionType::SIGNATURE_ALGORITHMS, |w| w.list16(schemes))?;
            }
            if let Some(n) = info.n_schemes_cert
                && n > 0
            {
                let cert = info.schemes_cert.get(..usize::from(n))?;
                w.ext(ExtensionType::SIGNATURE_ALGORITHMS_CERT, |w| w.list16(cert))?;
            }
            for (t, r) in [
                (ExtensionType::ALPN, info.alpn),
                (ExtensionType::CERTIFICATE_AUTHORITIES, info.cas),
            ] {
                let items = info.range(r);
                if !items.is_empty() {
                    w.ext(t, |w| {
                        let at = w.mark()?;
                        w.put(items)?;
                        w.fill(at)
                    })?;
                }
            }
        }
        w.fill(block)?;
        Some(w.n)
    }

    /// The digests for hash function `alg`, if kept.
    pub(crate) fn digest(&self, alg: HashAlgorithm) -> Option<&Digest> {
        self.digests.iter().flatten().find(|d| d.alg == alg)
    }
}

/// The groups a [`StreamedHello`] lists (tests).
#[cfg(all(test, feature = "aws-lc-rs"))]
impl StreamedHello {
    fn group_list(&self) -> Vec<crate::codec::NamedGroup> {
        self.groups[..usize::from(self.n_groups)]
            .iter()
            .map(|&g| crate::codec::NamedGroup(g))
            .collect()
    }
}

/// The longest skeleton [`StreamedHello::skeleton`] writes: the fixed
/// fields, 256 suites, the lists at their limits and [`NAME_BYTES`].
pub(crate) const MAX_SKELETON_LEN: usize = 2
    + 32
    + 33
    + 1
    + 2
    + 512
    + 2
    + 2
    + 7
    + 6
    + 2 * MAX_GROUPS
    + 6
    + 5 * MAX_SHARES
    + 9
    + 255
    + 2 * (6 + 2 * MAX_SCHEMES)
    + 2 * 6
    + 2 * NAME_BYTES;

// the tests use the aws-lc-rs provider
#[cfg(all(test, feature = "aws-lc-rs"))]
mod tests {
    use super::*;
    use crate::codec::{
        ClientHello, Decode, Encode, Extension, Extensions, KeyShareEntry, NamedGroup,
    };

    fn setup(fixed: bool) -> StreamSetup {
        let p = crate::crypto::aws_lc_rs::provider();
        let f = fixed.then(|| {
            vec![
                (CipherSuite::TLS_AES_128_GCM_SHA256, HashAlgorithm::Sha256),
                (CipherSuite::TLS_AES_256_GCM_SHA384, HashAlgorithm::Sha384),
            ]
        });
        StreamSetup::new(&*p, f).unwrap()
    }

    fn sample() -> Vec<u8> {
        let groups = [NamedGroup::X25519, NamedGroup::SECP256R1];
        let shares = [KeyShareEntry {
            group: NamedGroup::X25519,
            key_exchange: &[9; 32],
        }];
        let versions = [ProtocolVersion::DTLS1_3];
        let schemes = [crate::codec::SignatureScheme::ECDSA_SECP256R1_SHA256];
        let name = [crate::codec::ServerName {
            name_type: 0,
            name: b"server.test",
        }];
        let ext = [
            Extension::ServerName(crate::codec::List::from_items(&name)),
            Extension::SupportedVersions(crate::codec::List::from_items(&versions)),
            Extension::SupportedGroups(crate::codec::List::from_items(&groups)),
            Extension::SignatureAlgorithms(crate::codec::List::from_items(&schemes)),
            Extension::Unknown {
                ext_type: ExtensionType::PADDING,
                data: &[0; 40],
            },
            Extension::KeyShareClient(crate::codec::List::from_items(&shares)),
        ];
        let suites = [
            CipherSuite::TLS_AES_128_GCM_SHA256,
            CipherSuite::TLS_AES_256_GCM_SHA384,
            CipherSuite(0xc02b),
        ];
        ClientHello {
            legacy_version: ProtocolVersion::DTLS1_2,
            random: [7; 32],
            legacy_session_id: &[1, 2, 3],
            cookie: &[],
            cipher_suites: crate::codec::List::from_items(&suites),
            compression_methods: &[0],
            extensions: Some(Extensions::new(&ext)),
        }
        .encode_to_vec()
        .unwrap()
    }

    fn stream(setup: &StreamSetup, body: &[u8], step: usize) -> Result<StreamedHello, Malformed> {
        let mut s = StreamHello::new(setup, body.len() as u32);
        for c in body.chunks(step.max(1)) {
            s.feed(setup, c)?;
        }
        s.finish()
    }

    #[test]
    fn a_streamed_hello_hashes_as_the_whole() {
        let body = sample();
        for fixed in [false, true] {
            let setup = setup(fixed);
            for step in [1, 2, 3, 7, 100, body.len()] {
                let s = stream(&setup, &body, step).unwrap();
                assert!(s.dtls13);
                assert_eq!(s.group_list(), [NamedGroup::X25519, NamedGroup::SECP256R1]);
                let mut whole = vec![1u8, 0, 0, body.len() as u8];
                whole.extend_from_slice(&body);
                let p = crate::crypto::aws_lc_rs::provider();
                let sha256 = p.hash(HashAlgorithm::Sha256).unwrap();
                let d = s.digest(HashAlgorithm::Sha256).unwrap();
                assert_eq!(d.client_hello1.as_bytes(), sha256.hash(&whole).as_bytes());
                // the fixed configuration's first suite is SHA-256: the
                // SHA-384 hashes were dropped after cipher_suites
                assert_eq!(s.digest(HashAlgorithm::Sha384).is_some(), !fixed);
                let mut out = vec![0u8; MAX_SKELETON_LEN];
                let n = s.skeleton(&mut out).unwrap();
                let sk = ClientHello::decode_exact(&out[..n]).unwrap();
                assert_eq!(sk.random, [7; 32]);
                assert_eq!(sk.legacy_session_id, &[1, 2, 3]);
                assert!(sk.offers_dtls13());
                assert_eq!(
                    sk.server_name().is_some(),
                    !fixed,
                    "the name is kept only for a chooser"
                );
            }
        }
    }

    #[test]
    fn every_cut_of_a_short_hello_is_refused() {
        let body = sample();
        let setup = setup(false);
        for cut in 0..body.len() {
            let mut s = StreamHello::new(&setup, cut as u32);
            let r = s
                .feed(&setup, &body[..cut])
                .and_then(|()| s.finish().map(|_| ()));
            assert_eq!(
                r.is_ok(),
                ClientHello::decode_exact(&body[..cut]).is_ok(),
                "{cut}"
            );
        }
    }

    #[test]
    fn the_hashes_no_suite_needs_are_dropped() {
        let count = |s: &StreamHello| s.transcripts.iter().flatten().count();
        let setup = setup(true);
        // none before the suites are read: the prefix is kept instead
        let s = StreamHello::new(&setup, 300);
        assert_eq!(count(&s), 0);
        assert!(s.prefix.is_some());
        let body = sample();
        let mut s = StreamHello::new(&setup, body.len() as u32);
        s.feed(&setup, &body[..120]).unwrap();
        assert_eq!(count(&s), 1);
    }

    mod differential {
        use super::*;
        use crate::codec::{DistinguishedName, List, ProtocolName, ServerName, SignatureScheme};
        use crate::handshake::hello::{Hello, retry_binding};
        use proptest::prelude::*;

        /// A ClientHello built from arbitrary parts (valid), then maybe
        /// broken: a byte changed, cut short or lengthened.
        #[allow(clippy::type_complexity)]
        fn hello(
            parts: &(
                Vec<u16>,
                Vec<u16>,
                Vec<(u16, usize)>,
                Vec<u16>,
                Option<Vec<u8>>,
                Vec<Vec<u8>>,
                Vec<Vec<u8>>,
                Vec<(u16, Vec<u8>)>,
                bool,
                Option<Vec<u8>>,
                u8,
            ),
        ) -> Vec<u8> {
            let (suites, groups, shares, schemes, name, alpn, cas, unknown, v13, cookie, sid) =
                parts;
            let suites: Vec<CipherSuite> = suites.iter().map(|&s| CipherSuite(s)).collect();
            let groups: Vec<NamedGroup> = groups.iter().map(|&g| NamedGroup(g)).collect();
            let mut seen = Vec::new();
            let shares: Vec<(u16, usize)> = shares
                .iter()
                .copied()
                .filter(|(g, _)| {
                    let new = !seen.contains(g);
                    seen.push(*g);
                    new
                })
                .collect();
            let share_bytes: Vec<Vec<u8>> = shares.iter().map(|&(_, n)| vec![5; n]).collect();
            let shares: Vec<KeyShareEntry<'_>> = shares
                .iter()
                .zip(&share_bytes)
                .map(|(&(g, _), b)| KeyShareEntry {
                    group: NamedGroup(g),
                    key_exchange: b,
                })
                .collect();
            let schemes: Vec<SignatureScheme> =
                schemes.iter().map(|&s| SignatureScheme(s)).collect();
            let versions = if *v13 {
                vec![ProtocolVersion::DTLS1_2, ProtocolVersion::DTLS1_3]
            } else {
                vec![ProtocolVersion::DTLS1_2]
            };
            let names: Vec<ServerName<'_>> = name
                .iter()
                .map(|n| ServerName {
                    name_type: 0,
                    name: n,
                })
                .collect();
            let alpn: Vec<ProtocolName<'_>> = alpn.iter().map(|p| ProtocolName(p)).collect();
            let cas: Vec<DistinguishedName<'_>> =
                cas.iter().map(|d| DistinguishedName(d)).collect();
            let mut ext = vec![
                Extension::SupportedVersions(List::from_items(&versions)),
                Extension::SupportedGroups(List::from_items(&groups)),
                Extension::SignatureAlgorithms(List::from_items(&schemes)),
            ];
            if !names.is_empty() {
                ext.insert(0, Extension::ServerName(List::from_items(&names)));
            }
            if !alpn.is_empty() {
                ext.push(Extension::Alpn(List::from_items(&alpn)));
            }
            if !cas.is_empty() {
                ext.push(Extension::CertificateAuthorities(List::from_items(&cas)));
            }
            for (t, d) in unknown {
                if ext.iter().all(|e| e.ext_type().0 != *t)
                    && !matches!(*t, 0 | 10 | 11 | 13 | 16 | 23 | 28 | 43 | 44 | 47 | 50 | 51)
                    && *t != 0xff01
                {
                    ext.push(Extension::Unknown {
                        ext_type: ExtensionType(*t),
                        data: d,
                    });
                }
            }
            if let Some(c) = cookie {
                ext.push(Extension::Cookie(c));
            }
            ext.push(Extension::RecordSizeLimit(1000));
            ext.push(Extension::KeyShareClient(List::from_items(&shares)));
            let sid = vec![9u8; usize::from(*sid % 33)];
            ClientHello {
                legacy_version: ProtocolVersion::DTLS1_2,
                random: [3; 32],
                legacy_session_id: &sid,
                cookie: &[],
                cipher_suites: List::from_items(&suites),
                compression_methods: &[0],
                extensions: Some(Extensions::new(&ext)),
            }
            .encode_to_vec()
            .unwrap_or_default()
        }

        fn check(body: &[u8], chunk: usize, fixed: bool) -> Result<(), TestCaseError> {
            let setup = setup(fixed);
            let whole = Hello::parse(body, crate::codec::Limits::DEFAULT);
            let mut s = StreamHello::new(&setup, body.len() as u32);
            let mut streamed = Ok(());
            for c in body.chunks(chunk.max(1)) {
                streamed = s.feed(&setup, c);
                if streamed.is_err() {
                    break;
                }
            }
            let streamed = streamed.and_then(|()| s.finish());
            prop_assert_eq!(whole.is_ok(), streamed.is_ok(), "{:02x?}", body);
            let (Ok(h), Ok(s)) = (whole, streamed) else {
                return Ok(());
            };
            prop_assert_eq!(h.offers_dtls13, s.dtls13);
            // the cookie, or as much of a longer one as makes it fail the
            // length check
            prop_assert_eq!(
                h.cookie.map(|c| c[..c.len().min(COOKIE_KEEP)].to_vec()),
                s.cookie.clone()
            );
            let mut sk = vec![0u8; MAX_SKELETON_LEN];
            let n = s.skeleton(&mut sk).unwrap();
            let k = Hello::parse(&sk[..n], crate::codec::Limits::DEFAULT).unwrap();
            prop_assert_eq!(k.ch.random, h.ch.random);
            prop_assert_eq!(k.ch.legacy_session_id, h.ch.legacy_session_id);
            prop_assert_eq!(k.offers_dtls13, h.offers_dtls13);
            prop_assert_eq!(k.groups.as_slice(), h.groups.as_slice());
            let groups = |x: &Hello<'_>| -> Vec<NamedGroup> {
                x.shares.as_slice().iter().map(|e| e.group).collect()
            };
            prop_assert_eq!(groups(&k), groups(&h));
            let p = crate::crypto::aws_lc_rs::provider();
            for suite in p.tls13_cipher_suites() {
                prop_assert_eq!(
                    k.ch.cipher_suites.contains(&suite.suite()),
                    h.ch.cipher_suites.contains(&suite.suite())
                );
                let Some(d) = s.digest(suite.hash().algorithm()) else {
                    // only dropped when no suite needs it
                    if fixed || s.fallback {
                        continue;
                    }
                    prop_assert!(!h.ch.cipher_suites.contains(&suite.suite()));
                    continue;
                };
                let mut whole = vec![1u8];
                whole.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
                whole.extend_from_slice(body);
                let expected = suite.hash().hash(&whole);
                prop_assert_eq!(d.client_hello1.as_bytes(), expected.as_bytes());
            }
            let mut scratch = vec![0u8; body.len() + 64];
            let sha256 = p.hash(HashAlgorithm::Sha256).unwrap();
            let b = retry_binding(sha256, &h, &mut scratch).unwrap();
            prop_assert_eq!(s.binding, b);
            if !fixed && !s.fallback {
                // what ChooseConfig reads: all of it, or the hello is a
                // fallback
                prop_assert_eq!(k.server_name, h.server_name);
                prop_assert_eq!(k.schemes.as_slice(), h.schemes.as_slice());
                prop_assert_eq!(k.alpn.as_slice(), h.alpn.as_slice());
                prop_assert_eq!(k.cas.as_slice(), h.cas.as_slice());
                prop_assert_eq!(
                    k.schemes_cert.map(|x| x.as_slice().to_vec()),
                    h.schemes_cert.map(|x| x.as_slice().to_vec())
                );
            }
            Ok(())
        }

        proptest! {
            #![proptest_config(ProptestConfig::with_cases(512))]

            /// The streamed hello decodes exactly when the whole one does,
            /// and gives the same hashes, the same choices and the names
            /// kept, whatever the chunks.
            #[test]
            fn streamed_and_whole_agree(
                parts in (
                    proptest::collection::vec(prop_oneof![0x1301u16..0x1306, any::<u16>()], 1..8),
                    proptest::collection::vec(prop_oneof![Just(0x11ecu16), Just(29), Just(23), any::<u16>()], 1..40),
                    proptest::collection::vec((prop_oneof![Just(0x11ecu16), Just(29), any::<u16>()], 1usize..80), 0..4),
                    proptest::collection::vec(any::<u16>(), 1..70),
                    proptest::option::of(proptest::collection::vec(prop_oneof![Just(b'a'), Just(b'.'), any::<u8>()], 1..300)),
                    proptest::collection::vec(proptest::collection::vec(any::<u8>(), 1..40), 0..20),
                    proptest::collection::vec(proptest::collection::vec(any::<u8>(), 1..90), 0..8),
                    proptest::collection::vec((any::<u16>(), proptest::collection::vec(any::<u8>(), 0..60)), 0..5),
                    any::<bool>(),
                    proptest::option::of(proptest::collection::vec(any::<u8>(), 1..200)),
                    any::<u8>(),
                ),
                damage in proptest::option::of((any::<prop::sample::Index>(), any::<u8>(), 0u8..3)),
                chunk in 1usize..300,
                fixed in any::<bool>(),
            ) {
                let mut body = hello(&parts);
                if body.is_empty() {
                    body = sample();
                }
                if let Some((at, v, how)) = damage {
                    let i = at.index(body.len());
                    match how {
                        0 => body[i] ^= v | 1,
                        1 => body.truncate(i),
                        _ => body.insert(i, v),
                    }
                }
                check(&body, chunk, fixed)?;
            }
        }
    }
}
