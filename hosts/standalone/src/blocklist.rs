//! The operator's blocklist (spec §17; host-standalone.md §5): source address
//! prefixes, and rooms by the SHA-256 of their canonical `RoomRef`.
//!
//! The file is plain text, one entry per line; `#` starts a comment:
//!
//! ```text
//! 198.51.100.7                 # one IPv4 address
//! 203.0.113.0/24               # an IPv4 prefix
//! 2001:db8:bad::/48            # an IPv6 prefix
//! room:<64 hex digits>         # SHA-256(canonical(RoomRef))
//! ```
//!
//! The relay checks it on every request, and on every new connection. It
//! loads the file at start and again on `SIGHUP`; a file that fails to parse
//! leaves the previous list in place. A room entry names a room without
//! revealing it: the relay only ever compares hashes.

use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::path::Path;

use siggy_proto::RoomRef;
use siggy_proto::hash::sha256;
use siggy_relay_core::Source;

use crate::source::canonical_ip;

/// Why a blocklist could not be loaded.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum BlocklistError {
    /// The file could not be read.
    #[error("reading the blocklist: {0}")]
    Io(String),
    /// A line is not an address, a prefix or a room hash.
    #[error("blocklist line {line}: {reason}")]
    Line {
        /// 1-based line number.
        line: usize,
        /// What is wrong with it.
        reason: &'static str,
    },
}

/// Blocked address prefixes and rooms. Empty by default.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Blocklist {
    /// IPv4 prefixes: prefix length to masked addresses.
    v4: HashMap<u8, HashSet<u32>>,
    /// IPv6 prefixes: prefix length to masked addresses.
    v6: HashMap<u8, HashSet<u128>>,
    /// SHA-256 of canonical `RoomRef`s.
    rooms: HashSet<[u8; 32]>,
}

fn mask_v4(a: u32, len: u8) -> u32 {
    if len == 0 { 0 } else { a & (u32::MAX << (32 - u32::from(len))) }
}

fn mask_v6(a: u128, len: u8) -> u128 {
    if len == 0 { 0 } else { a & (u128::MAX << (128 - u32::from(len))) }
}

impl Blocklist {
    /// Parses the text format described in the module documentation.
    pub fn parse(text: &str) -> Result<Blocklist, BlocklistError> {
        let mut list = Blocklist::default();
        for (i, raw) in text.lines().enumerate() {
            let line = raw.split('#').next().unwrap_or("").trim();
            if line.is_empty() {
                continue;
            }
            let err = |reason| BlocklistError::Line { line: i + 1, reason };
            if let Some(hex_hash) = line.strip_prefix("room:") {
                let bytes = hex::decode(hex_hash.trim()).map_err(|_| err("room hash is not hex"))?;
                let hash = <[u8; 32]>::try_from(bytes.as_slice()).map_err(|_| err("room hash is not 32 bytes"))?;
                list.rooms.insert(hash);
                continue;
            }
            let (addr, len) = match line.split_once('/') {
                Some((a, l)) => (a.trim(), Some(l.trim().parse::<u8>().map_err(|_| err("prefix length is not a number"))?)),
                None => (line, None),
            };
            let ip: IpAddr = addr.parse().map_err(|_| err("not an IP address, prefix or room:<hash>"))?;
            match canonical_ip(ip) {
                IpAddr::V4(v4) => {
                    let len = len.unwrap_or(32);
                    if len > 32 {
                        return Err(err("IPv4 prefix longer than 32"));
                    }
                    list.v4.entry(len).or_default().insert(mask_v4(u32::from(v4), len));
                }
                IpAddr::V6(v6) => {
                    let len = len.unwrap_or(128);
                    if len > 128 {
                        return Err(err("IPv6 prefix longer than 128"));
                    }
                    list.v6.entry(len).or_default().insert(mask_v6(u128::from(v6), len));
                }
            }
        }
        Ok(list)
    }

    /// Reads and parses a blocklist file.
    pub fn load(path: &Path) -> Result<Blocklist, BlocklistError> {
        let text = std::fs::read_to_string(path).map_err(|e| BlocklistError::Io(e.to_string()))?;
        Blocklist::parse(&text)
    }

    /// Number of entries.
    pub fn len(&self) -> usize {
        self.v4.values().map(HashSet::len).sum::<usize>() + self.v6.values().map(HashSet::len).sum::<usize>() + self.rooms.len()
    }

    /// Whether the list has no entries.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Whether `ip` falls in a blocked prefix.
    pub fn blocks_ip(&self, ip: IpAddr) -> bool {
        match canonical_ip(ip) {
            IpAddr::V4(v4) => {
                let a = u32::from(v4);
                self.v4.iter().any(|(&len, set)| set.contains(&mask_v4(a, len)))
            }
            IpAddr::V6(v6) => {
                let a = u128::from(v6);
                self.v6.iter().any(|(&len, set)| set.contains(&mask_v6(a, len)))
            }
        }
    }

    /// Whether a source made by [`source_of`](crate::source::source_of) (the
    /// client address's bytes) is blocked. Other sources never are.
    pub fn blocks_source(&self, src: &Source) -> bool {
        if let Ok(b) = <[u8; 4]>::try_from(src.0.as_slice()) {
            return self.blocks_ip(IpAddr::from(b));
        }
        if let Ok(b) = <[u8; 16]>::try_from(src.0.as_slice()) {
            return self.blocks_ip(IpAddr::from(b));
        }
        false
    }

    /// Whether the room whose canonical `RoomRef` hashes to `hash` is blocked.
    pub fn blocks_room_hash(&self, hash: &[u8; 32]) -> bool {
        self.rooms.contains(hash)
    }

    /// Whether `room` is blocked.
    pub fn blocks_room(&self, room: &RoomRef) -> bool {
        self.blocks_room_hash(&sha256(&room.encode()))
    }
}

/// The blocklist entry for `room`: `room:` and the hex SHA-256 of its
/// canonical encoding.
pub fn room_entry(room: &RoomRef) -> String {
    format!("room:{}", hex::encode(sha256(&room.encode())))
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn prefixes_and_addresses() {
        let room = RoomRef::new("pk", vec![7; 32]);
        let text =
            format!("# comment\n\n198.51.100.7\n203.0.113.0/24  # a /24\n2001:db8:bad::/48\n::ffff:192.0.2.1\n{}\n", room_entry(&room));
        let b = Blocklist::parse(&text).unwrap();
        assert_eq!(b.len(), 5);
        assert!(b.blocks_ip(ip("198.51.100.7")));
        assert!(!b.blocks_ip(ip("198.51.100.8")));
        assert!(b.blocks_ip(ip("203.0.113.200")));
        assert!(!b.blocks_ip(ip("203.0.114.1")));
        assert!(b.blocks_ip(ip("2001:db8:bad:ffff::1")));
        assert!(!b.blocks_ip(ip("2001:db8:bae::1")));
        assert!(b.blocks_ip(ip("192.0.2.1")), "IPv4-mapped entries are IPv4");
        assert!(b.blocks_ip(ip("::ffff:203.0.113.5")), "IPv4-mapped addresses are checked as IPv4");
        assert!(b.blocks_room(&room));
        assert!(!b.blocks_room(&RoomRef::new("pk", vec![8; 32])));
        assert!(!b.blocks_room(&RoomRef::new("x-test", vec![7; 32])), "the scheme is part of the room");
        assert!(b.blocks_source(&crate::source::source_of(ip("2001:db8:bad:1:2:3:4:5"))));
        assert!(b.blocks_source(&crate::source::source_of(ip("203.0.113.9"))));
        assert!(!b.blocks_source(&Source(vec![1, 2, 3])));
    }

    #[test]
    fn whole_address_space_and_host_routes() {
        let b = Blocklist::parse("0.0.0.0/0\n2001:db8::1/128").unwrap();
        assert!(b.blocks_ip(ip("8.8.8.8")));
        assert!(b.blocks_ip(ip("2001:db8::1")));
        assert!(!b.blocks_ip(ip("2001:db8::2")));
    }

    #[test]
    fn bad_lines_are_refused_with_their_number() {
        for (text, line) in
            [("1.2.3.4\nnot-an-ip", 2), ("1.2.3.0/33", 1), ("::/129", 1), ("1.2.3.0/x", 1), ("room:abcd", 1), ("\n\nroom:zz", 3)]
        {
            match Blocklist::parse(text) {
                Err(BlocklistError::Line { line: l, .. }) => assert_eq!(l, line, "{text:?}"),
                other => panic!("{text:?}: {other:?}"),
            }
        }
        assert!(matches!(Blocklist::load(Path::new("/nonexistent/siggy-blocklist")), Err(BlocklistError::Io(_))));
        assert!(Blocklist::parse("").unwrap().is_empty());
    }
}
