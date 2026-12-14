//! The server connection the application drives, whatever version was
//! negotiated: DTLS 1.3 (`server.rs`) or DTLS 1.2 (`server12.rs`, feature
//! `dtls12`).

use core::fmt;
use std::time::Instant;

use crate::cert::pki_types::CertificateDer;
use crate::codec::{DtlsVersion, HandshakeFragment};

use crate::handshake::error::Error;
use crate::handshake::server::{Connection13, Event, Incoming, Negotiated, Stats};
#[cfg(feature = "dtls12")]
use crate::handshake::server12::Connection12;

/// One version's state machine. A connection is handed out boxed
/// ([`Accept::New`](crate::handshake::Accept::New)), so the size difference costs
/// nothing.
#[allow(clippy::large_enum_variant)]
enum Inner {
    V13(Connection13),
    #[cfg(feature = "dtls12")]
    V12(Connection12),
}

macro_rules! each {
    ($self:expr, $c:ident => $e:expr) => {
        match $self {
            Inner::V13($c) => $e,
            #[cfg(feature = "dtls12")]
            Inner::V12($c) => $e,
        }
    };
}

/// One server connection (docs/DESIGN.md §4.2), made by the
/// [`Acceptor`](crate::handshake::Acceptor) once the client's address is validated.
/// The same type for DTLS 1.3 and DTLS 1.2 (feature `dtls12`):
/// [`negotiated`](Self::negotiated) says which one the handshake chose,
/// and the few calls that exist in one version only say so
/// ([`key_update`](Self::key_update) in DTLS 1.2 is
/// [`Error::Unsupported`]).
///
/// Sans-I/O: feed it datagrams ([`handle_datagram`](Self::handle_datagram))
/// and timeouts ([`handle_timeout`](Self::handle_timeout) at
/// [`poll_timeout`](Self::poll_timeout)), send what
/// [`poll_transmit`](Self::poll_transmit) writes, and read
/// [`poll_event`](Self::poll_event). Every call takes the current
/// `Instant`; the connection never reads a clock.
pub struct ServerConnection {
    inner: Inner,
}

impl fmt::Debug for ServerConnection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        each!(&self.inner, c => c.fmt(f))
    }
}

impl From<Connection13> for ServerConnection {
    fn from(c: Connection13) -> Self {
        Self {
            inner: Inner::V13(c),
        }
    }
}

#[cfg(feature = "dtls12")]
impl From<Connection12> for ServerConnection {
    fn from(c: Connection12) -> Self {
        Self {
            inner: Inner::V12(c),
        }
    }
}

impl ServerConnection {
    /// The protocol version of this connection.
    pub fn version(&self) -> DtlsVersion {
        match &self.inner {
            Inner::V13(_) => DtlsVersion::Dtls13,
            #[cfg(feature = "dtls12")]
            Inner::V12(_) => DtlsVersion::Dtls12,
        }
    }

    /// Whether the handshake is still running.
    pub fn is_handshaking(&self) -> bool {
        each!(&self.inner, c => c.is_handshaking())
    }

    /// Whether the connection is over (closed or failed). Drain
    /// [`poll_transmit`](Self::poll_transmit) once more: it may hold a
    /// close_notify or a fatal alert.
    pub fn is_closed(&self) -> bool {
        each!(&self.inner, c => c.is_closed())
    }

    /// The parameters the handshake agreed on (the version among them).
    pub fn negotiated(&self) -> Negotiated {
        each!(&self.inner, c => c.negotiated())
    }

    /// The host name the client asked for (server_name), if any.
    pub fn server_name(&self) -> Option<&str> {
        each!(&self.inner, c => c.server_name())
    }

    /// The negotiated application protocol (ALPN), if any.
    pub fn alpn(&self) -> Option<&[u8]> {
        each!(&self.inner, c => c.alpn())
    }

    /// The client's certificate chain (end entity first) once the handshake
    /// is complete, if the client sent one that the verifier accepted
    /// (`verify_client_cert`) and proved it holds the key
    /// (CertificateVerify). `None` for an unauthenticated client.
    pub fn peer_certificates(&self) -> Option<&[CertificateDer<'static>]> {
        each!(&self.inner, c => c.peer_certificates())
    }

    /// The `random` of the client's ClientHello: a ClientHello datagram
    /// with this random (see [`Acceptor::client_hello_random`](crate::handshake::Acceptor::client_hello_random))
    /// is a retransmission for this connection.
    pub fn client_random(&self) -> [u8; 32] {
        each!(&self.inner, c => c.client_random())
    }

    /// The counters.
    pub fn stats(&self) -> Stats {
        each!(&self.inner, c => c.stats())
    }

    /// The largest datagram [`poll_transmit`](Self::poll_transmit) writes
    /// (handshake flights, ACKs, alerts). It does not limit
    /// [`send`](Self::send), whose records are bounded by the protocol.
    pub fn mtu(&self) -> usize {
        each!(&self.inner, c => c.mtu())
    }

    /// Changes the largest datagram this connection sends, for example
    /// after a path MTU change. Retransmissions use the new size with
    /// smaller fragments (RFC 9147 §5.5, RFC 6347 §4.2.3). Values below
    /// [`MIN_MTU`](crate::handshake::MIN_MTU) are raised to it.
    pub fn set_mtu(&mut self, mtu: usize) {
        each!(&mut self.inner, c => c.set_mtu(mtu))
    }

    /// Bytes this connection holds, approximately: the fixed part, the
    /// reassembly buffer, the flight (shared bodies counted in full), the
    /// scratch buffer and the queues (docs/DESIGN.md §5.4).
    pub fn memory_usage(&self) -> usize {
        each!(&self.inner, c => c.memory_usage())
    }

    /// The next event, if any.
    pub fn poll_event(&mut self) -> Option<Event> {
        each!(&mut self.inner, c => c.poll_event())
    }

    /// Exports keying material (for example DTLS-SRTP keys, RFC 5764):
    /// RFC 8446 §7.5 for DTLS 1.3, RFC 5705 §4 for DTLS 1.2. Available once
    /// the handshake is complete. In DTLS 1.3 no context and an empty
    /// context give the same output (RFC 8446 §7.5); in DTLS 1.2 they
    /// differ (RFC 5705 §4: DTLS-SRTP uses no context, RFC 5764 §4.2).
    ///
    /// # Errors
    ///
    /// [`Error::NotEstablished`] before the handshake is complete;
    /// [`Error::Config`] for an empty, too long or (DTLS 1.2) reserved
    /// label, or too long an output or context.
    pub fn export_keying_material(
        &self,
        out: &mut [u8],
        label: &[u8],
        context: Option<&[u8]>,
    ) -> Result<(), Error> {
        each!(&self.inner, c => c.export_keying_material(out, label, context))
    }

    /// Processes a datagram from the client: handshake messages, ACKs,
    /// alerts and application data. The application data is decrypted in
    /// place and returned as slices of `datagram`.
    ///
    /// Records that fail deprotection, replays, records of unknown epochs
    /// and unprotected records after the handshake are dropped silently
    /// (RFC 9147 §4.5.2, RFC 6347 §4.1.2.7) and counted in
    /// [`stats`](Self::stats).
    pub fn handle_datagram<'d>(&mut self, now: Instant, datagram: &'d mut [u8]) -> Incoming<'d> {
        each!(&mut self.inner, c => c.handle_datagram(now, datagram))
    }

    /// When [`handle_timeout`](Self::handle_timeout) should be called next:
    /// the retransmission timer, a delayed ACK, the handshake deadline, the
    /// end of a grace period, the idle timeout.
    pub fn poll_timeout(&self) -> Option<Instant> {
        each!(&self.inner, c => c.poll_timeout())
    }

    /// Time passed: retransmits the flight on timeout (RFC 9147 §5.8.1, RFC
    /// 6347 §4.2.4), ends a handshake past its deadline or its
    /// retransmission limit ([`Error::HandshakeTimeout`]), and ends what
    /// has a grace period or an idle timeout.
    pub fn handle_timeout(&mut self, now: Instant) {
        each!(&mut self.inner, c => c.handle_timeout(now))
    }

    /// Writes the next datagram to send into `out` (at most
    /// [`mtu`](Self::mtu) bytes) and returns its length, or `None` when
    /// there is nothing to send now. Call it until it returns `None` after
    /// every other call.
    pub fn poll_transmit(&mut self, now: Instant, out: &mut [u8]) -> Option<usize> {
        each!(&mut self.inner, c => c.poll_transmit(now, out))
    }

    /// Starts a KeyUpdate of the server's sending keys (DTLS 1.3, RFC 8446
    /// §4.6.3, RFC 9147 §8); `request_peer` sets update_requested, asking
    /// the client to update its keys too. The server moves to the new keys
    /// once the KeyUpdate is acknowledged.
    ///
    /// # Errors
    ///
    /// [`Error::Unsupported`] on a DTLS 1.2 connection (DTLS 1.2 has no key
    /// update; docs/DESIGN.md §5.8); [`Error::NotEstablished`] before the
    /// handshake is complete, [`Error::Closed`] after it ended;
    /// [`Error::KeyUpdateInProgress`] while the previous KeyUpdate, or the
    /// NewSessionTicket of
    /// [`ServerConfigBuilder::with_empty_session_ticket`](crate::handshake::ServerConfigBuilder::with_empty_session_ticket),
    /// is not acknowledged (RFC 9147 §8 and erratum 8047);
    /// [`Error::EpochsExhausted`] when the next epoch would pass
    /// `2^48 - 1`.
    pub fn key_update(&mut self, now: Instant, request_peer: bool) -> Result<(), Error> {
        match &mut self.inner {
            Inner::V13(c) => c.key_update(now, request_peer),
            #[cfg(feature = "dtls12")]
            Inner::V12(_) => Err(Error::Unsupported("DTLS 1.2 has no KeyUpdate")),
        }
    }

    /// Seals `data` as one application data record into `out` (one
    /// datagram) and returns its length. No internal queue: the record is
    /// in `out` when this returns, and the connection keeps no buffer for
    /// it.
    ///
    /// The record is limited by the protocol, not by the
    /// [`mtu`](Self::mtu): up to the client's record_size_limit when it
    /// sent one (RFC 8449 §4), else 2^14 bytes of data in DTLS 1.2 (RFC
    /// 5246 §6.2.1) and 2^14 - 1 in DTLS 1.3: one less than RFC 8446 §5.4
    /// allows, because OpenSSL refuses a DTLS 1.3 record with the full
    /// 2^14 (docs/DESIGN.md §9.5); a client that announces a
    /// record_size_limit of 2^14 + 1 gets 2^14. Application data is
    /// never split across records (RFC 9147 §4.4), so a record longer than
    /// the path MTU leaves as one datagram that IP fragments; keep `data`
    /// small enough for the path when that matters. The MTU governs the
    /// handshake flights, ACKs and alerts that
    /// [`poll_transmit`](Self::poll_transmit) writes.
    ///
    /// # Errors
    ///
    /// [`Error::NotEstablished`] before the handshake is complete;
    /// [`Error::Closed`] after it ended (a DTLS 1.2 connection also closes
    /// itself, with a close_notify, when its sending keys reach their
    /// limit, which it has no KeyUpdate to renew; docs/DESIGN.md §5.8);
    /// [`Error::PayloadTooLarge`] when `data` does not fit in one record
    /// (the client's record_size_limit, or 2^14 bytes; 2^14 - 1 in DTLS
    /// 1.3);
    /// [`Error::BufferTooSmall`] when `out` cannot hold the record (`data`
    /// plus the record overhead); nothing is consumed then;
    /// [`Error::KeysExhausted`] (DTLS 1.3) when the sending keys reached
    /// their limit and the KeyUpdate that renews them is not acknowledged
    /// yet; a fatal record error ends the connection.
    pub fn send(&mut self, now: Instant, data: &[u8], out: &mut [u8]) -> Result<usize, Error> {
        each!(&mut self.inner, c => c.send(now, data, out))
    }

    /// Closes the connection: queues a close_notify (RFC 8446 §6.1, RFC
    /// 5246 §7.2.1) for [`poll_transmit`](Self::poll_transmit). Nothing is
    /// received or sent afterwards.
    pub fn close(&mut self, now: Instant) {
        each!(&mut self.inner, c => c.close(now))
    }

    /// See [`Acceptor::route`](crate::handshake::Acceptor::route).
    pub(crate) fn claims_client_hello(&self, frag: &HandshakeFragment<'_>) -> bool {
        each!(&self.inner, c => c.claims_client_hello(frag))
    }
}
