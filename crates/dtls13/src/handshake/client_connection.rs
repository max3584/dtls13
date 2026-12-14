//! The client connection the application drives.

use core::fmt;
use std::sync::Arc;
use std::time::Instant;

use crate::cert::pki_types::{CertificateDer, ServerName};
use crate::codec::{AlertDescription, DtlsVersion};

use crate::handshake::client::Client13;
use crate::handshake::client_config::ClientConfig;
use crate::handshake::client12::Client12;
use crate::handshake::error::Error;
use crate::handshake::server::{Event, Incoming, Negotiated, Stats};

/// One DTLS client connection (docs/DESIGN.md §4.2), the mirror of
/// [`ServerConnection`](crate::handshake::ServerConnection): made with
/// [`ClientConnection::new`] for a server name, it sends its ClientHello on
/// the first [`poll_transmit`](Self::poll_transmit), runs the handshake
/// (HelloRetryRequest, fragmented flights, retransmissions, ACKs, the
/// server's certificate checked by the configuration's verifier for the
/// name), then carries application data, KeyUpdates and close.
///
/// Sans-I/O: feed it the server's datagrams
/// ([`handle_datagram`](Self::handle_datagram)) and timeouts
/// ([`handle_timeout`](Self::handle_timeout) at
/// [`poll_timeout`](Self::poll_timeout)), send what
/// [`poll_transmit`](Self::poll_transmit) writes, and read
/// [`poll_event`](Self::poll_event). Every call takes the current
/// `Instant`; the connection never reads a clock (the wall clock for the
/// certificate's validity comes from the configuration's `TimeProvider`).
///
/// What the server sends before its handshake keys are in use (the
/// HelloRetryRequest, the ServerHello, unprotected alerts) is not
/// authenticated, so none of it ends the handshake: a copy that differs
/// replaces what was taken, a refused one waits for another copy, and an
/// unprotected alert is only reported
/// ([`unprotected_alert`](Self::unprotected_alert), and as the error if the
/// handshake times out; docs/DESIGN.md §3.12, "As implemented (M13)").
///
/// With DTLS 1.2 enabled (the default with the `dtls12` feature) the
/// ClientHello offers both versions; a DTLS 1.2 server's answer
/// (HelloVerifyRequest, then its flight 4) makes this a DTLS 1.2
/// connection ([`version`](Self::version)), and a DTLS 1.2 ServerHello
/// carrying the downgrade sentinel of a DTLS 1.3 server (RFC 8446 §4.1.3)
/// is refused.
pub struct ClientConnection {
    inner: Inner,
}

enum Inner {
    V13(Box<Client13>),
    V12(Box<Client12>),
}

/// Calls `$m` on whichever version the connection runs.
macro_rules! each {
    ($s:expr, $c:ident => $e:expr) => {
        match $s {
            Inner::V13($c) => $e,
            Inner::V12($c) => $e,
        }
    };
}

impl fmt::Debug for ClientConnection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        each!(&self.inner, c => c.fmt(f))
    }
}

impl ClientConnection {
    /// A connection to `server_name`: a DNS name (sent as server_name, RFC
    /// 6066 §3, and matched against the certificate's DNS names) or an IP
    /// address (matched against its IP address names, not sent). The
    /// ClientHello is ready: call [`poll_transmit`](Self::poll_transmit).
    /// The handshake deadline counts from `now`.
    ///
    /// # Errors
    ///
    /// [`Error::Crypto`] when the provider cannot make a random value or a
    /// key pair; [`Error::Internal`] should never happen.
    pub fn new(
        config: Arc<ClientConfig>,
        server_name: ServerName<'static>,
        now: Instant,
    ) -> Result<Self, Error> {
        Ok(Self {
            inner: Inner::V13(Box::new(Client13::new(config, server_name, now)?)),
        })
    }

    /// The hello phase took a DTLS 1.2 server's flight 4: the connection
    /// goes on as DTLS 1.2.
    fn upgrade(&mut self, now: Instant) {
        let Inner::V13(c) = &mut self.inner else {
            return;
        };
        let Some(h) = c.take_handoff() else {
            return;
        };
        match Client12::new(*h, now) {
            Ok(c12) => self.inner = Inner::V12(Box::new(c12)),
            Err(e) => c.fail(e),
        }
    }

    /// The protocol version of this connection: DTLS 1.3 until a DTLS 1.2
    /// server's ServerHello and the rest of its first flight are taken.
    pub fn version(&self) -> DtlsVersion {
        match self.inner {
            Inner::V13(_) => DtlsVersion::Dtls13,
            Inner::V12(_) => DtlsVersion::Dtls12,
        }
    }

    /// Whether the handshake is still running. It is complete when the
    /// server's Finished verified and the client's final flight is queued
    /// ([`Event::HandshakeComplete`]); the final flight is retransmitted
    /// until the server acknowledges it.
    pub fn is_handshaking(&self) -> bool {
        each!(&self.inner, c => c.is_handshaking())
    }

    /// Whether the connection is over (closed or failed). Drain
    /// [`poll_transmit`](Self::poll_transmit) once more: it may hold a
    /// close_notify or a fatal alert.
    pub fn is_closed(&self) -> bool {
        each!(&self.inner, c => c.is_closed())
    }

    /// The parameters the handshake agreed on, once the server's
    /// CertificateVerify verified.
    pub fn negotiated(&self) -> Option<Negotiated> {
        each!(&self.inner, c => c.negotiated())
    }

    /// The name this connection is for.
    pub fn server_name(&self) -> &ServerName<'static> {
        each!(&self.inner, c => c.server_name())
    }

    /// The application protocol the server chose (ALPN), if any.
    pub fn alpn(&self) -> Option<&[u8]> {
        each!(&self.inner, c => c.alpn())
    }

    /// The server's certificate chain (end entity first) once the handshake
    /// is complete: verified by the configuration's verifier, with the
    /// server's proof of its key.
    pub fn peer_certificates(&self) -> Option<&[CertificateDer<'static>]> {
        each!(&self.inner, c => c.peer_certificates())
    }

    /// The `random` of this connection's ClientHello.
    pub fn client_random(&self) -> [u8; 32] {
        each!(&self.inner, c => c.client_random())
    }

    /// The last unprotected (unauthenticated, so ignored) fatal alert that
    /// came during the handshake, if any: a server that refuses the
    /// ClientHello sends one before it has keys, and so may anyone who
    /// knows the addresses. It is also the error if the handshake then
    /// times out.
    pub fn unprotected_alert(&self) -> Option<AlertDescription> {
        each!(&self.inner, c => c.unprotected_alert())
    }

    /// The counters.
    pub fn stats(&self) -> Stats {
        each!(&self.inner, c => c.stats())
    }

    /// The largest datagram [`poll_transmit`](Self::poll_transmit) writes.
    /// It does not limit [`send`](Self::send).
    pub fn mtu(&self) -> usize {
        each!(&self.inner, c => c.mtu())
    }

    /// Changes the largest datagram this connection sends, for example
    /// after a path MTU change; retransmissions use smaller fragments (RFC
    /// 9147 §5.5). Values below [`MIN_MTU`](crate::handshake::MIN_MTU) are raised to
    /// it.
    pub fn set_mtu(&mut self, mtu: usize) {
        each!(&mut self.inner, c => c.set_mtu(mtu))
    }

    /// Bytes this connection holds, approximately (docs/DESIGN.md §5.4).
    pub fn memory_usage(&self) -> usize {
        each!(&self.inner, c => c.memory_usage())
    }

    /// The next event, if any.
    pub fn poll_event(&mut self) -> Option<Event> {
        each!(&mut self.inner, c => c.poll_event())
    }

    /// Exports keying material (RFC 8446 §7.5; for example DTLS-SRTP keys,
    /// RFC 5764). Available once the handshake is complete. No context and
    /// an empty context give the same output.
    ///
    /// # Errors
    ///
    /// [`Error::NotEstablished`] before the handshake is complete;
    /// [`Error::Config`] for an empty or too long label or output.
    pub fn export_keying_material(
        &self,
        out: &mut [u8],
        label: &[u8],
        context: Option<&[u8]>,
    ) -> Result<(), Error> {
        each!(&self.inner, c => c.export_keying_material(out, label, context))
    }

    /// Processes a datagram from the server: handshake messages, ACKs,
    /// alerts and application data, decrypted in place and returned as
    /// slices of `datagram`. Records that fail deprotection, replays and
    /// records of unknown epochs are dropped silently (RFC 9147 §4.5.2) and
    /// counted in [`stats`](Self::stats).
    pub fn handle_datagram<'d>(&mut self, now: Instant, datagram: &'d mut [u8]) -> Incoming<'d> {
        let incoming = each!(&mut self.inner, c => c.handle_datagram(now, datagram));
        self.upgrade(now);
        incoming
    }

    /// When [`handle_timeout`](Self::handle_timeout) should be called next.
    pub fn poll_timeout(&self) -> Option<Instant> {
        each!(&self.inner, c => c.poll_timeout())
    }

    /// Time passed: retransmits on timeout (RFC 9147 §5.8), ends a
    /// handshake past its deadline or retransmission limit
    /// ([`Error::HandshakeTimeout`], or the refusal or unprotected alert
    /// that came last), and ends what has a grace period or an idle
    /// timeout.
    pub fn handle_timeout(&mut self, now: Instant) {
        each!(&mut self.inner, c => c.handle_timeout(now))
    }

    /// Writes the next datagram to send into `out` (at most
    /// [`mtu`](Self::mtu) bytes) and returns its length, or `None` when
    /// there is nothing to send now. Call it until it returns `None` after
    /// every other call (and after [`new`](Self::new), for the
    /// ClientHello).
    pub fn poll_transmit(&mut self, now: Instant, out: &mut [u8]) -> Option<usize> {
        each!(&mut self.inner, c => c.poll_transmit(now, out))
    }

    /// Starts a KeyUpdate of the client's sending keys (RFC 8446 §4.6.3,
    /// RFC 9147 §8); `request_peer` asks the server to update its keys
    /// too. The client moves to the new keys once the KeyUpdate is
    /// acknowledged.
    ///
    /// # Errors
    ///
    /// [`Error::Unsupported`] on a DTLS 1.2 connection;
    /// [`Error::NotEstablished`], [`Error::Closed`];
    /// [`Error::KeyUpdateInProgress`] while the client's final flight or
    /// its previous KeyUpdate is not acknowledged (RFC 9147 §8 and erratum
    /// 8047); [`Error::EpochsExhausted`].
    pub fn key_update(&mut self, now: Instant, request_peer: bool) -> Result<(), Error> {
        match &mut self.inner {
            Inner::V13(c) => c.key_update(now, request_peer),
            // DTLS 1.2 has no KeyUpdate (RFC 6347)
            Inner::V12(_) => Err(Error::Unsupported("KeyUpdate")),
        }
    }

    /// Seals `data` as one application data record into `out` (one
    /// datagram) and returns its length. Possible as soon as the handshake
    /// is complete ([`Event::HandshakeComplete`]); send what
    /// [`poll_transmit`](Self::poll_transmit) has first (the client's final
    /// flight): a server drops application data that arrives before the
    /// client's Finished (RFC 9147 §5.8.1: "discard or buffer"), and DTLS
    /// does not retransmit application data. The record is limited by
    /// the protocol, not the MTU: the server's record_size_limit when it
    /// sent one, else 2^14 - 1 bytes (docs/DESIGN.md §4.2).
    ///
    /// # Errors
    ///
    /// As [`ServerConnection::send`](crate::handshake::ServerConnection::send).
    pub fn send(&mut self, now: Instant, data: &[u8], out: &mut [u8]) -> Result<usize, Error> {
        each!(&mut self.inner, c => c.send(now, data, out))
    }

    /// Closes the connection: queues a close_notify (RFC 8446 §6.1).
    pub fn close(&mut self, now: Instant) {
        each!(&mut self.inner, c => c.close(now))
    }
}
