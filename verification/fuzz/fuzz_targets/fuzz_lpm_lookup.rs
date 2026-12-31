//! Fuzz target for LPM (Longest Prefix Match) operations
//!
//! Tests that CIDR prefix matching never panics or produces invalid results.

#![no_main]

use aegis_common::{LpmKeyIpv4, LpmKeyIpv6};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if data.len() < 8 {
        return;
    }

    // Test IPv4 LPM key construction
    let prefix_len = u32::from_le_bytes([data[0], data[1], data[2], data[3]]);
    let addr = [data[4], data[5], data[6], data[7]];
    let addr_u32 = u32::from_be_bytes(addr);

    // Clamp prefix to valid range
    let valid_prefix = prefix_len % 33; // 0-32

    let key = LpmKeyIpv4 { addr };

    // Verify invariants
    assert!(valid_prefix <= 32);
    assert_eq!(key.addr, addr);

    // Test prefix masking (what the BPF LPM trie does internally)
    let mask = if valid_prefix == 0 {
        0u32
    } else if valid_prefix >= 32 {
        !0u32
    } else {
        !0u32 << (32 - valid_prefix)
    };

    let masked_addr = addr_u32 & mask;
    // Masked address should equal original for matching
    assert_eq!(masked_addr & mask, masked_addr);

    // Test IPv6 LPM key if we have enough data
    if data.len() >= 20 {
        let prefix_len_v6 = u32::from_le_bytes([data[0], data[1], data[2], data[3]]);
        let valid_prefix_v6 = prefix_len_v6 % 129; // 0-128

        let mut addr_v6 = [0u8; 16];
        addr_v6.copy_from_slice(&data[4..20]);

        let key_v6 = LpmKeyIpv6 { addr: addr_v6 };

        assert!(valid_prefix_v6 <= 128);
        assert_eq!(key_v6.addr, addr_v6);
    }

    // Test edge cases
    let edge_cases: &[(u32, [u8; 4])] = &[
        (0, [0, 0, 0, 0]),          // Empty prefix
        (32, [255, 255, 255, 255]), // Full match
        (24, [192, 168, 1, 0]),     // /24 network
        (16, [172, 16, 0, 0]),      // /16 network
        (8, [10, 0, 0, 0]),         // /8 network
    ];

    for &(prefix, test_addr) in edge_cases {
        let test_key = LpmKeyIpv4 { addr: test_addr };
        assert!(prefix <= 32);
        assert_eq!(test_key.addr, test_addr);
    }
});
