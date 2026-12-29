//! Feed Parser - parses IP lists from various formats

#![allow(dead_code)]

use std::net::Ipv4Addr;
use std::str::FromStr;

/// CIDR entry with network address and prefix length
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CidrEntry {
    pub addr: Ipv4Addr,
    pub prefix_len: u8,
}

/// Minimum allowed CIDR prefix length to prevent poisoned feeds from blackholing the internet.
pub const MIN_CIDR_PREFIX: u8 = 8;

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
}
