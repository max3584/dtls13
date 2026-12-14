//! The client address a cookie is bound to.

use core::fmt;
use std::net::{IpAddr, SocketAddr, SocketAddrV4, SocketAddrV6};

use crate::cookie::error::CookieError;

/// The longest opaque address ([`ClientAddress::opaque`]).
pub const MAX_OPAQUE_ADDRESS_LEN: usize = 64;

/// The longest encoding: a tag byte, a length byte and an opaque address.
const MAX_ENCODED_LEN: usize = 2 + MAX_OPAQUE_ADDRESS_LEN;

const TAG_V4: u8 = 4;
const TAG_V6: u8 = 6;
const TAG_OPAQUE: u8 = 0xff;

/// The client address a cookie is bound to, in a canonical encoding that
/// enters every cookie's tag.
///
/// RFC 9147 §5.1: "If the client's apparent IP address is embedded in the
/// cookie, this prevents an attacker from generating an acceptable
/// ClientHello apparently from another user." Cookies are bound to the IP
/// address **and the port** (docs/DESIGN.md §11, Q10), so a cookie is
/// accepted only from the address and port it was sent to.
///
/// - IPv4: the address and the port.
/// - IPv6: the address, the port and the scope id (a link-local address
///   on another interface is another peer). The flow label is left out:
///   it is the sender's per-packet choice.
/// - An IPv4-mapped IPv6 address (`::ffff:a.b.c.d`, from a dual-stack
///   socket) is the same client as `a.b.c.d` and encodes the same way.
/// - [`ClientAddress::opaque`]: any other binding (another transport, or a
///   deliberate choice such as the IP address alone), up to
///   [`MAX_OPAQUE_ADDRESS_LEN`] bytes, never equal to an IP encoding.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct ClientAddress {
    bytes: [u8; MAX_ENCODED_LEN],
    // invariant: len <= MAX_ENCODED_LEN
    len: u8,
}

impl ClientAddress {
    /// The address and port of a UDP peer.
    pub fn from_socket_addr(addr: SocketAddr) -> Self {
        match addr {
            SocketAddr::V4(a) => Self::from_v4(a),
            SocketAddr::V6(a) => Self::from_v6(a),
        }
    }

    /// An opaque binding of 1 to [`MAX_OPAQUE_ADDRESS_LEN`] bytes, for
    /// transports other than UDP over IP, or to bind something other than
    /// the IP address and port.
    ///
    /// # Errors
    ///
    /// [`CookieError::InvalidInput`] for an empty or longer address.
    pub fn opaque(address: &[u8]) -> Result<Self, CookieError> {
        let len = u8::try_from(address.len())
            .ok()
            .filter(|&l| l > 0 && usize::from(l) <= MAX_OPAQUE_ADDRESS_LEN)
            .ok_or(CookieError::InvalidInput("opaque address length"))?;
        Self::encode(&[&[TAG_OPAQUE, len], address])
            .ok_or(CookieError::InvalidInput("opaque address length"))
    }

    /// The canonical encoding that enters the tag (public data).
    pub fn as_bytes(&self) -> &[u8] {
        self.bytes.get(..usize::from(self.len)).unwrap_or(&[])
    }

    fn from_v4(a: SocketAddrV4) -> Self {
        let ip = a.ip().octets();
        let port = a.port().to_be_bytes();
        Self::encode(&[&[TAG_V4], &ip, &port]).unwrap_or(Self::EMPTY)
    }

    fn from_v6(a: SocketAddrV6) -> Self {
        if let Some(v4) = a.ip().to_ipv4_mapped() {
            return Self::from_v4(SocketAddrV4::new(v4, a.port()));
        }
        let ip = a.ip().octets();
        let port = a.port().to_be_bytes();
        let scope = a.scope_id().to_be_bytes();
        Self::encode(&[&[TAG_V6], &ip, &port, &scope]).unwrap_or(Self::EMPTY)
    }

    /// Unreachable fallback for the fixed-size encodings, which always
    /// fit.
    const EMPTY: Self = Self {
        bytes: [0; MAX_ENCODED_LEN],
        len: 0,
    };

    fn encode(parts: &[&[u8]]) -> Option<Self> {
        let mut out = Self::EMPTY;
        let mut pos = 0usize;
        for p in parts {
            let end = pos.checked_add(p.len())?;
            out.bytes.get_mut(pos..end)?.copy_from_slice(p);
            pos = end;
        }
        out.len = u8::try_from(pos).ok()?;
        Some(out)
    }
}

impl From<SocketAddr> for ClientAddress {
    fn from(a: SocketAddr) -> Self {
        Self::from_socket_addr(a)
    }
}

impl From<SocketAddrV4> for ClientAddress {
    fn from(a: SocketAddrV4) -> Self {
        Self::from_v4(a)
    }
}

impl From<SocketAddrV6> for ClientAddress {
    fn from(a: SocketAddrV6) -> Self {
        Self::from_v6(a)
    }
}

impl From<(IpAddr, u16)> for ClientAddress {
    fn from((ip, port): (IpAddr, u16)) -> Self {
        Self::from_socket_addr(SocketAddr::new(ip, port))
    }
}

impl fmt::Debug for ClientAddress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ClientAddress(")?;
        for b in self.as_bytes() {
            write!(f, "{b:02x}")?;
        }
        f.write_str(")")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    #[test]
    fn encodings() {
        let v4 = ClientAddress::from("192.0.2.7:4433".parse::<SocketAddr>().unwrap());
        assert_eq!(v4.as_bytes(), [4, 192, 0, 2, 7, 0x11, 0x51]);

        let v6: SocketAddr = "[2001:db8::1]:443".parse().unwrap();
        let e = ClientAddress::from(v6);
        assert_eq!(e.as_bytes().len(), 1 + 16 + 2 + 4);
        assert_eq!(e.as_bytes()[0], 6);
        assert_eq!(&e.as_bytes()[17..19], [1, 0xbb]);
        assert_eq!(&e.as_bytes()[19..], [0, 0, 0, 0]);

        let o = ClientAddress::opaque(b"cid").unwrap();
        assert_eq!(o.as_bytes(), [0xff, 3, b'c', b'i', b'd']);
        assert!(format!("{o:?}").contains("ff03636964"));
    }

    #[test]
    fn mapped_ipv4_is_the_ipv4_client() {
        let v4 = SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 9), 5684);
        let mapped = SocketAddrV6::new(v4.ip().to_ipv6_mapped(), 5684, 7, 0);
        assert_eq!(ClientAddress::from(v4), ClientAddress::from(mapped));
        // an IPv4-compatible (not mapped) address is a different IPv6 peer
        let compat = SocketAddrV6::new(v4.ip().to_ipv6_compatible(), 5684, 0, 0);
        assert_ne!(ClientAddress::from(v4), ClientAddress::from(compat));
    }

    #[test]
    fn flow_label_is_ignored_and_scope_id_is_not() {
        let ip = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1);
        let a = SocketAddrV6::new(ip, 9, 0, 1);
        let b = SocketAddrV6::new(ip, 9, 0xabcde, 1);
        let c = SocketAddrV6::new(ip, 9, 0, 2);
        assert_eq!(ClientAddress::from(a), ClientAddress::from(b));
        assert_ne!(ClientAddress::from(a), ClientAddress::from(c));
    }

    #[test]
    fn opaque_bounds() {
        assert!(ClientAddress::opaque(&[]).is_err());
        assert!(ClientAddress::opaque(&[1; MAX_OPAQUE_ADDRESS_LEN]).is_ok());
        assert_eq!(
            ClientAddress::opaque(&[1; MAX_OPAQUE_ADDRESS_LEN + 1]),
            Err(CookieError::InvalidInput("opaque address length"))
        );
        // an opaque address with the bytes of an IP encoding is still
        // another binding
        let ip = ClientAddress::from((IpAddr::V4(Ipv4Addr::LOCALHOST), 1));
        assert_ne!(ClientAddress::opaque(ip.as_bytes()).unwrap(), ip);
    }
}
