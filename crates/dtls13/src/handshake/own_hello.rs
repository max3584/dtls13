//! The ClientHello a connection was made from, and the routing rules that
//! depend on it (docs/DESIGN.md §7, "As implemented (M10)", "Routing"):
//! the same for DTLS 1.3 and DTLS 1.2 connections.

use crate::codec::HandshakeFragment;

use crate::handshake::wire;

/// What a ClientHello that reached a connection is to it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum HelloSeen {
    /// A retransmission of the connection's own ClientHello: the client
    /// may not have the server's flight (RFC 9147 §5.8.1 case 3; RFC 6347
    /// §4.2.4).
    Retransmission,
    /// Another hello with the connection's `message_seq`: the hello the
    /// connection was made from may have been joined wrongly in the pool,
    /// or this one is forged. Nothing to do here.
    Other,
    /// A ClientHello with another random: a new association (RFC 9147
    /// §5.11).
    NewAssociation,
}

/// The connection's ClientHello and what the client has shown.
#[derive(Clone, Debug)]
pub(crate) struct OwnHello {
    /// The ClientHello this connection was made from (`message_seq` and
    /// body), kept during the handshake to recognise a retransmission of
    /// one of its later fragments (they do not carry the random).
    hello: Option<(u16, Box<[u8]>)>,
    /// A fragment of that `message_seq` came with other bytes: the hello
    /// may have been joined wrongly in the pool, so its fragments now go
    /// to the acceptor ([`Acceptor::route`](crate::handshake::Acceptor::route)).
    disowned: bool,
    /// A record of the client deprotected: the client derived our keys,
    /// so the ClientHello is confirmed and is never disowned.
    client_has_keys: bool,
    random: [u8; 32],
}

impl OwnHello {
    pub(crate) fn new(message_seq: u16, body: &[u8], random: [u8; 32]) -> Self {
        Self {
            hello: Some((message_seq, body.into())),
            disowned: false,
            client_has_keys: false,
            random,
        }
    }

    /// The client's random.
    pub(crate) fn random(&self) -> [u8; 32] {
        self.random
    }

    /// The bytes kept.
    pub(crate) fn len(&self) -> usize {
        self.hello.as_ref().map_or(0, |(_, b)| b.len())
    }

    /// The handshake is over: only the random is kept.
    pub(crate) fn forget(&mut self) {
        self.hello = None;
    }

    /// A record of the client deprotected: the client has the keys of
    /// this connection's ServerHello, so the hello is its own.
    pub(crate) fn confirm(&mut self) {
        self.disowned = false;
        self.client_has_keys = true;
    }

    /// Whether `frag` is a fragment of the ClientHello this connection was
    /// made from: during the handshake, a fragment of the same
    /// `message_seq`, the same length and the same bytes, wherever it
    /// starts; otherwise (an earlier ClientHello, or after the handshake) a
    /// first fragment with the connection's random.
    pub(crate) fn owns(&self, frag: &HandshakeFragment<'_>) -> bool {
        if let Some((seq, body)) = &self.hello
            && *seq == frag.message_seq
        {
            let start = frag.fragment_offset as usize;
            return frag.length as usize == body.len()
                && start
                    .checked_add(frag.fragment.len())
                    .and_then(|end| body.get(start..end))
                    == Some(frag.fragment);
        }
        frag.fragment_offset == 0 && wire::client_hello_random(frag) == Some(self.random)
    }

    /// Whether [`Acceptor::route`](crate::handshake::Acceptor::route) sends `frag`
    /// to this connection. During the handshake, every fragment of the
    /// connection's ClientHello `message_seq` comes here, so that the
    /// connection can compare its bytes (a fragment of another length is
    /// another hello, for the acceptor); once one of the same length
    /// differs (the hello was joined wrongly in the pool, docs/DESIGN.md
    /// §7.2, or forged), none does any more: all the fragments of the
    /// client's next retransmission go to the acceptor, whose validated
    /// connection replaces this one (RFC 9147 §5.11). Once a record of the
    /// client deprotected, the client has the keys of this connection's
    /// ServerHello, so its hello is confirmed: then only fragments with its
    /// bytes come here. Otherwise a first fragment with the connection's
    /// random (a retransmitted earlier ClientHello, or one after the
    /// handshake).
    pub(crate) fn claims(&self, frag: &HandshakeFragment<'_>) -> bool {
        if let Some((seq, body)) = &self.hello
            && *seq == frag.message_seq
        {
            if frag.length as usize != body.len() {
                return false;
            }
            // once the client has our keys the hello is confirmed: only
            // its own bytes come here, another hello of the same length
            // (a new association) goes to the acceptor
            if self.client_has_keys {
                return self.owns(frag);
            }
            return !self.disowned;
        }
        frag.fragment_offset == 0 && wire::client_hello_random(frag) == Some(self.random)
    }

    /// A ClientHello fragment reached the connection.
    pub(crate) fn seen(&mut self, frag: &HandshakeFragment<'_>) -> HelloSeen {
        if let Some((seq, body)) = &self.hello
            && *seq == frag.message_seq
            && !self.owns(frag)
        {
            // Another hello with our message_seq. Of the same length and
            // before the client showed it has our keys, the hello we were
            // made from may have been joined wrongly in the pool: from now
            // on its fragments go to the acceptor (`claims`). Of another
            // length it is another hello (or a forgery): it changes
            // nothing.
            if frag.length as usize == body.len() && !self.client_has_keys {
                self.disowned = true;
            }
            return HelloSeen::Other;
        }
        if self.owns(frag) {
            HelloSeen::Retransmission
        } else {
            HelloSeen::NewAssociation
        }
    }
}
