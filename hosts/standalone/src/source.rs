//! Request sources for the per-source limits (spec §16, §17;
//! host-standalone.md §4, §5).
//!
//! A source carries the client's address: 4 bytes for IPv4 (including an
//! IPv4-mapped IPv6 address), 16 for IPv6. The limiter counts an IPv6 source
//! at its /64, /56 and /48 ([`crate::limiter`]): one IPv6 subscriber usually
//! holds a whole /64 or more, so counting single IPv6 addresses would give
//! each client billions of independent limits. The blocklist sees the whole
//! address.

use std::net::{IpAddr, SocketAddr};

use siggy_relay_core::Source;

/// Header a Cloudflare tunnel or proxy uses to report the client address
/// (host-standalone.md §4).
pub const DEFAULT_PROXY_HEADER: &str = "cf-connecting-ip";

/// The limiter source for a client address: the 4 bytes of an IPv4 address
/// (including an IPv4-mapped IPv6 address), or the 16 bytes of an IPv6
/// address.
pub fn source_of(ip: IpAddr) -> Source {
    match canonical_ip(ip) {
        IpAddr::V4(v4) => Source(v4.octets().to_vec()),
        IpAddr::V6(v6) => Source(v6.octets().to_vec()),
    }
}

/// Which peers may report the client address in a proxy header
/// (host-standalone.md §4).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub enum TrustProxy {
    /// Any loopback peer, for a tunnel daemon on the same machine such as
    /// `cloudflared`.
    Loopback,
    /// Exactly this peer address.
    Addr(IpAddr),
}

impl TrustProxy {
    /// Parses `loopback` or an IP address.
    pub fn parse(s: &str) -> Option<TrustProxy> {
        if s.eq_ignore_ascii_case("loopback") {
            return Some(TrustProxy::Loopback);
        }
        s.parse().ok().map(TrustProxy::Addr)
    }

    /// Whether a connection from `peer` is the trusted proxy.
    pub fn trusts(&self, peer: IpAddr) -> bool {
        let peer = canonical_ip(peer);
        match self {
            TrustProxy::Loopback => peer.is_loopback(),
            TrustProxy::Addr(a) => canonical_ip(*a) == peer,
        }
    }
}

impl std::str::FromStr for TrustProxy {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        TrustProxy::parse(s).ok_or_else(|| format!("expected `loopback` or an IP address, got {s:?}"))
    }
}

/// An IPv4-mapped IPv6 address as plain IPv4; other addresses unchanged.
pub fn canonical_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(ip, IpAddr::V4),
        v4 => v4,
    }
}

/// How the HTTPS + WebSocket listener determines a request's client address.
#[derive(Clone, Debug)]
pub struct ClientAddr {
    /// The trusted proxy, if any.
    pub trust: Option<TrustProxy>,
    /// Lowercase name of the header carrying the client address.
    pub header: String,
}

/// Why a trusted proxy's client-address header was not used.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ProxyHeaderIssue {
    /// The header is absent.
    Missing,
    /// The header appears more than once.
    Repeated,
    /// The value is a list (an `X-Forwarded-For`-style chain): the header
    /// must carry exactly one client address (OW-F-06).
    List,
    /// The value is not an IP address.
    Invalid,
}

impl ClientAddr {
    /// The client address of a request from `peer`: the proxy header's value
    /// when `peer` is the trusted proxy and the header holds exactly one valid
    /// IP address, otherwise `peer` itself. A header from any other peer is
    /// ignored, so clients cannot choose their own source.
    pub fn resolve<'a>(&self, peer: SocketAddr, header_values: impl Iterator<Item = &'a [u8]>) -> IpAddr {
        self.resolve_checked(peer, header_values).0
    }

    /// Like [`resolve`](Self::resolve), and also says why a trusted proxy's
    /// header was not used. A list-shaped value such as
    /// `203.0.113.9, 10.0.0.1` is never split: which element is the client
    /// depends on the proxy chain, so the relay does not guess, and counts the
    /// request as the proxy's own.
    pub fn resolve_checked<'a>(
        &self,
        peer: SocketAddr,
        header_values: impl Iterator<Item = &'a [u8]>,
    ) -> (IpAddr, Option<ProxyHeaderIssue>) {
        let peer_ip = canonical_ip(peer.ip());
        let Some(trust) = self.trust else {
            return (peer_ip, None);
        };
        if !trust.trusts(peer_ip) {
            return (peer_ip, None);
        }
        let mut values = header_values;
        let first = match (values.next(), values.next()) {
            (None, _) => return (peer_ip, Some(ProxyHeaderIssue::Missing)),
            (Some(_), Some(_)) => return (peer_ip, Some(ProxyHeaderIssue::Repeated)),
            (Some(first), None) => first,
        };
        let Ok(text) = std::str::from_utf8(first) else {
            return (peer_ip, Some(ProxyHeaderIssue::Invalid));
        };
        if text.contains(',') {
            return (peer_ip, Some(ProxyHeaderIssue::List));
        }
        match text.trim().parse::<IpAddr>() {
            Ok(ip) => (canonical_ip(ip), None),
            Err(_) => (peer_ip, Some(ProxyHeaderIssue::Invalid)),
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn v4_and_v6_addresses() {
        assert_eq!(source_of("192.0.2.7".parse().unwrap()).0, vec![192, 0, 2, 7]);
        let a = source_of("2001:db8:1:2:aaaa::1".parse().unwrap());
        assert_eq!(a.0.len(), 16, "the whole address; the limiter aggregates prefixes");
        assert_eq!(a.0[..8], [0x20, 0x01, 0x0d, 0xb8, 0, 1, 0, 2]);
        assert_eq!(source_of("::ffff:192.0.2.7".parse().unwrap()).0, vec![192, 0, 2, 7]);
    }

    #[test]
    fn trust_parse() {
        assert_eq!(TrustProxy::parse("loopback"), Some(TrustProxy::Loopback));
        assert_eq!(TrustProxy::parse("LOOPBACK"), Some(TrustProxy::Loopback));
        assert_eq!(TrustProxy::parse("10.0.0.1"), Some(TrustProxy::Addr("10.0.0.1".parse().unwrap())));
        assert_eq!(TrustProxy::parse("nope"), None);
        assert!("x".parse::<TrustProxy>().is_err());
    }

    fn resolve(c: &ClientAddr, peer: &str, headers: &[&str]) -> IpAddr {
        c.resolve(peer.parse().unwrap(), headers.iter().map(|h| h.as_bytes()))
    }

    #[test]
    fn proxy_header_trusted_only_from_proxy() {
        let c = ClientAddr { trust: Some(TrustProxy::Loopback), header: DEFAULT_PROXY_HEADER.into() };
        assert_eq!(resolve(&c, "127.0.0.1:5000", &["203.0.113.9"]), "203.0.113.9".parse::<IpAddr>().unwrap());
        assert_eq!(resolve(&c, "[::1]:5000", &[" 2001:db8::1 "]), "2001:db8::1".parse::<IpAddr>().unwrap());
        // Not from the proxy: header ignored.
        assert_eq!(resolve(&c, "198.51.100.1:5000", &["203.0.113.9"]), "198.51.100.1".parse::<IpAddr>().unwrap());
        // Missing, malformed or duplicated header: the peer address.
        assert_eq!(resolve(&c, "127.0.0.1:5000", &[]), "127.0.0.1".parse::<IpAddr>().unwrap());
        assert_eq!(resolve(&c, "127.0.0.1:5000", &["junk"]), "127.0.0.1".parse::<IpAddr>().unwrap());
        assert_eq!(resolve(&c, "127.0.0.1:5000", &["203.0.113.9", "203.0.113.10"]), "127.0.0.1".parse::<IpAddr>().unwrap());

        let none = ClientAddr { trust: None, header: DEFAULT_PROXY_HEADER.into() };
        assert_eq!(resolve(&none, "127.0.0.1:5000", &["203.0.113.9"]), "127.0.0.1".parse::<IpAddr>().unwrap());

        let exact = ClientAddr { trust: Some(TrustProxy::Addr("10.0.0.2".parse().unwrap())), header: DEFAULT_PROXY_HEADER.into() };
        assert_eq!(resolve(&exact, "10.0.0.2:1", &["203.0.113.9"]), "203.0.113.9".parse::<IpAddr>().unwrap());
        assert_eq!(resolve(&exact, "10.0.0.3:1", &["203.0.113.9"]), "10.0.0.3".parse::<IpAddr>().unwrap());
    }

    #[test]
    fn list_shaped_proxy_headers_are_not_split() {
        // OW-F-06: an X-Forwarded-For chain is not one client address.
        let c = ClientAddr { trust: Some(TrustProxy::Loopback), header: "x-forwarded-for".into() };
        let checked = |headers: &[&str]| c.resolve_checked("127.0.0.1:5000".parse().unwrap(), headers.iter().map(|h| h.as_bytes()));
        let peer: IpAddr = "127.0.0.1".parse().unwrap();
        assert_eq!(checked(&["203.0.113.9, 10.0.0.1"]), (peer, Some(ProxyHeaderIssue::List)));
        assert_eq!(checked(&["203.0.113.9,"]), (peer, Some(ProxyHeaderIssue::List)));
        assert_eq!(checked(&["203.0.113.9", "10.0.0.1"]), (peer, Some(ProxyHeaderIssue::Repeated)));
        assert_eq!(checked(&[]), (peer, Some(ProxyHeaderIssue::Missing)));
        assert_eq!(checked(&["unknown"]), (peer, Some(ProxyHeaderIssue::Invalid)));
        assert_eq!(checked(&[" 203.0.113.9 "]), ("203.0.113.9".parse().unwrap(), None));
        assert_eq!(checked(&["::ffff:203.0.113.9"]), ("203.0.113.9".parse().unwrap(), None));
        // Headers from anyone else are not even looked at.
        let untrusted = c.resolve_checked("198.51.100.1:1".parse().unwrap(), ["203.0.113.9, 1.2.3.4"].iter().map(|h| h.as_bytes()));
        assert_eq!(untrusted, ("198.51.100.1".parse().unwrap(), None));
    }
}
