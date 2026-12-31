//! Feed Parser - parses IP lists from various formats

#![allow(dead_code)]

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

/// CIDR entry with network address and prefix length
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CidrEntry {
    pub addr: Ipv4Addr,
    pub prefix_len: u8,
}

/// IPv6 CIDR entry with network address and prefix length.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CidrEntryV6 {
    pub addr: Ipv6Addr,
    pub prefix_len: u8,
}

/// Parsed dual-stack feed CIDR entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ParsedFeedCidr {
    V4(CidrEntry),
    V6(CidrEntryV6),
}

/// Minimum allowed CIDR prefix length to prevent poisoned feeds from blackholing the internet.
pub const MIN_CIDR_PREFIX: u8 = 8;
pub const MIN_CIDR_PREFIX_V6: u8 = 16;

/// Reject bogon, loopback, RFC1918, CGNAT, link-local, multicast, and reserved ranges.
fn is_protected_ipv4(ip: Ipv4Addr) -> bool {
    let octets = ip.octets();
    octets[0] == 0 // 0.0.0.0/8 (includes 0.0.0.0/0)
        || octets[0] == 10 // 10.0.0.0/8
        || octets[0] == 127 // 127.0.0.0/8
        || (octets[0] == 100 && (octets[1] & 0xC0) == 64) // 100.64.0.0/10
        || (octets[0] == 169 && octets[1] == 254) // 169.254.0.0/16
        || (octets[0] == 172 && (octets[1] & 0xF0) == 16) // 172.16.0.0/12
        || (octets[0] == 192 && octets[1] == 168) // 192.168.0.0/16
        || octets[0] >= 224 // multicast & reserved (224.0.0.0/4, 240.0.0.0/4)
}

/// Reject unspecified, loopback, ULA, link-local, multicast, and protected IPv4-mapped IPv6 ranges.
fn is_protected_ipv6(ip: Ipv6Addr) -> bool {
    if let Some(mapped_v4) = ip.to_ipv4_mapped() {
        return is_protected_ipv4(mapped_v4);
    }
    let segs = ip.segments();
    ip.is_unspecified()
        || ip.is_loopback()
        || (segs[0] & 0xfe00) == 0xfc00 // fc00::/7 (ULA)
        || (segs[0] & 0xffc0) == 0xfe80 // fe80::/10 (link-local)
        || (segs[0] & 0xff00) == 0xff00 // ff00::/8 (multicast)
}

fn normalize_ipv6(ip: Ipv6Addr, prefix_len: u8) -> Ipv6Addr {
    let mut bytes = ip.octets();
    let full = (prefix_len / 8) as usize;
    let rem = prefix_len % 8;
    if full < bytes.len() {
        if rem == 0 {
            bytes[full] = 0;
        } else {
            bytes[full] &= u8::MAX << (8 - rem);
        }
        for b in &mut bytes[full + 1..] {
            *b = 0;
        }
    }
    Ipv6Addr::from(bytes)
}

/// Parse a line from a feed file into an IPv4 or IPv6 CIDR entry.
pub fn parse_line_cidr_any(line: &str) -> Option<ParsedFeedCidr> {
    let line = line.trim();
    if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
        return None;
    }

    let ip_part = line.split([';', '#']).next().unwrap_or("").trim();
    if ip_part.is_empty() {
        return None;
    }

    if let Some((addr_str, prefix_str)) = ip_part.split_once('/') {
        let ip = IpAddr::from_str(addr_str).ok()?;
        let prefix_len: u8 = prefix_str.parse().ok()?;
        return match ip {
            IpAddr::V4(v4) => {
                if !(MIN_CIDR_PREFIX..=32).contains(&prefix_len) {
                    return None;
                }
                let mask = u32::MAX
                    .checked_shl(32 - u32::from(prefix_len))
                    .unwrap_or(0);
                let network = Ipv4Addr::from(u32::from(v4) & mask);
                if is_protected_ipv4(network) {
                    return None;
                }
                Some(ParsedFeedCidr::V4(CidrEntry {
                    addr: network,
                    prefix_len,
                }))
            }
            IpAddr::V6(v6) => {
                if !(MIN_CIDR_PREFIX_V6..=128).contains(&prefix_len) {
                    return None;
                }
                let network = normalize_ipv6(v6, prefix_len);
                if is_protected_ipv6(network) {
                    return None;
                }
                Some(ParsedFeedCidr::V6(CidrEntryV6 {
                    addr: network,
                    prefix_len,
                }))
            }
        };
    }

    match IpAddr::from_str(ip_part).ok()? {
        IpAddr::V4(v4) => {
            if is_protected_ipv4(v4) {
                return None;
            }
            Some(ParsedFeedCidr::V4(CidrEntry {
                addr: v4,
                prefix_len: 32,
            }))
        }
        IpAddr::V6(v6) => {
            if is_protected_ipv6(v6) {
                return None;
            }
            Some(ParsedFeedCidr::V6(CidrEntryV6 {
                addr: v6,
                prefix_len: 128,
            }))
        }
    }
}

/// Parse entire feed content into separate IPv4 and IPv6 CIDR entry lists.
pub fn parse_feed_cidr_dual(content: &str) -> (Vec<CidrEntry>, Vec<CidrEntryV6>) {
    let mut v4 = Vec::new();
    let mut v6 = Vec::new();
    for line in content.lines() {
        match parse_line_cidr_any(line) {
            Some(ParsedFeedCidr::V4(e)) => v4.push(e),
            Some(ParsedFeedCidr::V6(e)) => v6.push(e),
            None => {}
        }
    }
    (v4, v6)
}

/// Parse a line from a feed file, extracting IP or CIDR
/// Returns None for comments, empty lines, protected ranges, or invalid entries
pub fn parse_line_cidr(line: &str) -> Option<CidrEntry> {
    let line = line.trim();

    // Skip comments and empty lines
    if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
        return None;
    }

    // Handle inline comments (e.g., "1.2.3.0/24 ; SBL123456")
    let ip_part = line.split([';', '#']).next().unwrap_or("").trim();

    if ip_part.is_empty() {
        return None;
    }

    // Check if it's a CIDR notation
    if ip_part.contains('/') {
        let parts: Vec<&str> = ip_part.split('/').collect();
        if parts.len() != 2 {
            return None;
        }

        let ip = Ipv4Addr::from_str(parts[0]).ok()?;
        let prefix_len: u8 = parts[1].parse().ok()?;

        if !(MIN_CIDR_PREFIX..=32).contains(&prefix_len) {
            return None;
        }

        // Normalize to network address (mask off host bits) without shift overflow
        let addr_u32 = u32::from(ip);
        let mask = u32::MAX
            .checked_shl(32 - u32::from(prefix_len))
            .unwrap_or(0);
        let network = Ipv4Addr::from(addr_u32 & mask);

        if is_protected_ipv4(network) {
            return None;
        }

        return Some(CidrEntry {
            addr: network,
            prefix_len,
        });
    }

    // Single IP = /32
    if let Ok(ip) = Ipv4Addr::from_str(ip_part) {
        if is_protected_ipv4(ip) {
            return None;
        }
        return Some(CidrEntry {
            addr: ip,
            prefix_len: 32,
        });
    }

    None
}

/// Parse entire feed content, returning CIDR entries
pub fn parse_feed_cidr(content: &str) -> Vec<CidrEntry> {
    content.lines().filter_map(parse_line_cidr).collect()
}

// Legacy function for backward compatibility
pub fn parse_line(line: &str) -> Option<Vec<Ipv4Addr>> {
    parse_line_cidr(line).map(|e| vec![e.addr])
}

pub fn parse_feed(content: &str) -> Vec<Ipv4Addr> {
    content.lines().filter_map(parse_line).flatten().collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_single_ip() {
        let result = parse_line("203.0.113.1");
        assert_eq!(result, Some(vec![Ipv4Addr::new(203, 0, 113, 1)]));
    }

    #[test]
    fn test_parse_comment() {
        assert_eq!(parse_line("# comment"), None);
        assert_eq!(parse_line("; comment"), None);
    }

    #[test]
    fn test_parse_inline_comment() {
        let result = parse_line("1.2.3.4 ; SBL123");
        assert_eq!(result, Some(vec![Ipv4Addr::new(1, 2, 3, 4)]));
    }

    #[test]
    fn test_rejects_dangerous_and_protected_ranges() {
        assert_eq!(parse_line_cidr("0.0.0.0/0"), None);
        assert_eq!(parse_line_cidr("1.0.0.0/7"), None);
        assert_eq!(parse_line_cidr("127.0.0.1"), None);
        assert_eq!(parse_line_cidr("10.0.0.0/8"), None);
        assert_eq!(parse_line_cidr("172.16.0.0/12"), None);
        assert_eq!(parse_line_cidr("192.168.1.1"), None);
        assert_eq!(parse_line_cidr("100.64.0.0/10"), None);
        assert_eq!(parse_line_cidr("169.254.0.0/16"), None);
        assert_eq!(parse_line_cidr("224.0.0.1"), None);
        assert_eq!(parse_line_cidr("240.0.0.0/8"), None);
        assert_eq!(
            parse_line_cidr("198.51.100.42/24"),
            Some(CidrEntry {
                addr: Ipv4Addr::new(198, 51, 100, 0),
                prefix_len: 24,
            })
        );
    }

    #[test]
    fn test_parse_ipv6_cidrs_and_reject_protected() {
        assert_eq!(parse_line_cidr_any("::/0"), None);
        assert_eq!(parse_line_cidr_any("::1"), None);
        assert_eq!(parse_line_cidr_any("fc00::/7"), None);
        assert_eq!(parse_line_cidr_any("fd12:3456::/48"), None);
        assert_eq!(parse_line_cidr_any("fe80::/10"), None);
        assert_eq!(parse_line_cidr_any("ff02::1"), None);
        assert_eq!(parse_line_cidr_any("2001:db8::/8"), None);
        assert_eq!(parse_line_cidr_any("::ffff:127.0.0.1"), None);

        assert_eq!(
            parse_line_cidr_any("2001:db8:feed:abcd::5/48 ; test feed"),
            Some(ParsedFeedCidr::V6(CidrEntryV6 {
                addr: "2001:db8:feed::".parse().unwrap(),
                prefix_len: 48,
            }))
        );
        assert_eq!(
            parse_line_cidr_any("2001:db8:cafe::1"),
            Some(ParsedFeedCidr::V6(CidrEntryV6 {
                addr: "2001:db8:cafe::1".parse().unwrap(),
                prefix_len: 128,
            }))
        );

        let (v4, v6) = parse_feed_cidr_dual("198.51.101.0/24\n2001:db8:feed::/48\n::1\n");
        assert_eq!(v4.len(), 1);
        assert_eq!(v6.len(), 1);
    }
}
