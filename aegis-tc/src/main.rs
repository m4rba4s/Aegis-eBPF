//! Aegis TC Egress Firewall - eBPF Program
//!
//! This is the TC (Traffic Control) egress firewall for outbound traffic.
//! All shared types are imported from aegis-common (Single Source of Truth).

#![no_std]
#![no_main]

mod headers;
mod parsing;

use aya_ebpf::{
    bindings::TC_ACT_OK,
    bindings::TC_ACT_SHOT,
    macros::{classifier, map},
    maps::{
        lpm_trie::{Key, LpmTrie},
        HashMap, LruHashMap, RingBuf,
    },
    programs::TcContext,
};
use headers::{
    EthHdr, Ipv4Hdr, Ipv6ExtHdr, Ipv6FragHdr, Ipv6Hdr, Ipv6RoutingHdr, ETH_P_IP, ETH_P_IPV6,
};
use parsing::ptr_at;

// ============================================================
// IMPORTS FROM aegis-common (Single Source of Truth)
// ============================================================
use aegis_common::{
    CidrBlockEntry,
    ConnTrackKey,
    ConnTrackKeyIpv6,
    ConnTrackState,
    Ipv6Addr,
    LpmKeyIpv4,
    LpmKeyIpv6,
    PacketLog,
    PortScanState,
    ACTION_DROP,
    ACTION_PASS,
    CAT_MANUAL,
    CFG_DROP_FRAGMENTS,
    CFG_DROP_IPV4_OPTIONS,
    CFG_DROP_UNKNOWN_IPV6_NEXTHDR,
    CFG_INTERFACE_MODE,
    CFG_PORT_SCAN,
    CFG_THREAT_FEEDS,
    CFG_VERBOSE,
    CONN_FIN_WAIT,
    CONN_SYN_SENT,
    HOOK_TC_EGRESS,
    REASON_CIDR_FEED,
    REASON_EGRESS_BLOCK,
    REASON_PORTSCAN,
    ROUTING_TYPE_0,
    THREAT_EGRESS_BLOCKED,
    THREAT_NONE,
    THREAT_SCAN_PORT,
    MAP_CAP_CONNTRACK,
    MAP_CAP_EGRESS_BLOCKLIST,
    MAP_CAP_CIDR,
    MAP_CAP_CONFIG,
    MAP_CAP_EVENT_RING_BYTES,
    MAP_CAP_PORT_SCAN,
    NEXTHDR_TCP,
    NEXTHDR_UDP,
    PORT_SCAN_THRESHOLD,
    PORT_SCAN_WINDOW_NS,
    NEXTHDR_AUTH,
    NEXTHDR_DEST,
    NEXTHDR_ESP,
    NEXTHDR_FRAGMENT,
    NEXTHDR_GRE,
    NEXTHDR_HOP,
    NEXTHDR_ICMP,
    NEXTHDR_ICMPV6,
    NEXTHDR_IPIP,
    NEXTHDR_IPV6,
    NEXTHDR_NONE,
    NEXTHDR_OSPF,
    NEXTHDR_ROUTING,
    NEXTHDR_SCTP,
    REASON_IPV6_POLICY,
    THREAT_IPV6_EXT_CHAIN,
    THREAT_IPV6_FRAGMENT,
    THREAT_IPV6_HOP_BY_HOP,
    THREAT_IPV6_ROUTING_TYPE0,
    THREAT_IPV6_UNKNOWN_EXT,
};

// ============================================================
// BPF MAPS (Shared with XDP via pinning)
// ============================================================

/// Shared connection tracking map (pinned: shared with XDP)
#[map]
static CONN_TRACK: LruHashMap<ConnTrackKey, ConnTrackState> = LruHashMap::pinned(MAP_CAP_CONNTRACK, 0);

/// IPv6 Connection tracking (pinned: shared with XDP)
#[map]
static CONN_TRACK_IPV6: LruHashMap<ConnTrackKeyIpv6, ConnTrackState> = LruHashMap::pinned(MAP_CAP_CONNTRACK, 0);

/// Egress-specific blocklist (destination IPs we block outgoing to)
#[map]
static EGRESS_BLOCKLIST: HashMap<u32, u32> = HashMap::with_max_entries(MAP_CAP_EGRESS_BLOCKLIST, 0);

/// CIDR-based egress blocklist (for C2/malware feeds)
#[map]
static EGRESS_CIDR_BLOCKLIST: LpmTrie<LpmKeyIpv4, CidrBlockEntry> =
    LpmTrie::with_max_entries(MAP_CAP_CIDR, 0);

/// Shared config map (pinned: shared with XDP)
#[map]
static CONFIG: HashMap<u32, u32> = HashMap::pinned(MAP_CAP_CONFIG, 0);

/// Shared ring buffer for logging (pinned: shared with XDP)
#[map]
static EVENTS: RingBuf = RingBuf::pinned(MAP_CAP_EVENT_RING_BYTES, 0);

/// TC-owned port scan detection map.
#[map]
static PORT_SCAN: LruHashMap<u32, PortScanState> = LruHashMap::with_max_entries(MAP_CAP_PORT_SCAN, 0);

/// IPv6 egress blocklist (destination IPs we block outgoing to)
#[map]
static EGRESS_BLOCKLIST_IPV6: HashMap<Ipv6Addr, u32> = HashMap::with_max_entries(MAP_CAP_EGRESS_BLOCKLIST, 0);

/// IPv6 CIDR-based egress blocklist
#[map]
static EGRESS_CIDR_BLOCKLIST_IPV6: LpmTrie<LpmKeyIpv6, CidrBlockEntry> =
    LpmTrie::with_max_entries(MAP_CAP_CIDR, 0);

// ============================================================
// TC ENTRY POINT
// ============================================================

#[inline(always)]
fn is_module_enabled(key: u32) -> bool {
    unsafe { CONFIG.get(&key).copied().unwrap_or(1) == 1 }
}

/// Check if an opt-in packet-policy toggle is enabled (default: disabled if not set).
#[inline(always)]
fn is_policy_enabled(key: u32) -> bool {
    unsafe { CONFIG.get(&key).copied().unwrap_or(0) == 1 }
}

#[classifier]
pub fn tc_egress(ctx: TcContext) -> i32 {
    match try_tc_egress(ctx) {
        Ok(ret) => ret,
        Err(_) => TC_ACT_OK, // Fail-open on parse errors (safety)
    }
}

#[inline(always)]
fn try_tc_ipv6(ctx: TcContext, ip_offset: usize) -> Result<i32, ()> {
    let ipv6_hdr: *const Ipv6Hdr = ptr_at(&ctx, ip_offset)?;
    let version = (unsafe { (*ipv6_hdr).ver_tc_fl[0] } >> 4) & 0x0F;
    if version != 6 {
        return Ok(TC_ACT_SHOT);
    }
    let src_addr = unsafe { (*ipv6_hdr).src_addr };
    let dst_addr = unsafe { (*ipv6_hdr).dst_addr };
    let next_header = unsafe { (*ipv6_hdr).next_header };
    let payload_len = u16::from_be(unsafe { (*ipv6_hdr).payload_len });

    // --- AEGIS-004: IPv6 EGRESS BLOCKLIST CHECK ---
    // 1. Exact IPv6 address match
    if let Some(_) = unsafe { EGRESS_BLOCKLIST_IPV6.get(&dst_addr) } {
        log_ipv6_egress_block(&dst_addr, payload_len);
        return Ok(TC_ACT_SHOT);
    }
    // 2. CIDR/LPM match
    let cidr_key = Key::new(
        128,
        LpmKeyIpv6 {
            addr: dst_addr,
        },
    );
    if let Some(entry) = EGRESS_CIDR_BLOCKLIST_IPV6.get(&cidr_key) {
        if entry.category == CAT_MANUAL || is_module_enabled(CFG_THREAT_FEEDS) {
            log_ipv6_egress_block(&dst_addr, payload_len);
            return Ok(TC_ACT_SHOT);
        }
    }

    // --- EXTENSION HEADER HANDLING (R5/T08 parity with XDP) ---
    let mut current_nh = next_header;
    let mut l4_offset = ip_offset + Ipv6Hdr::LEN;
    let mut is_known_l4 = false;
    let mut is_unknown_nh = false;
    let mut ext_hdr_malformed = false;
    let mut frag_seen = false;
    let mut is_non_atomic_frag = false;
    let mut is_non_first_frag = false;

    for hop_idx in 0..4 {
        match current_nh {
            NEXTHDR_TCP | NEXTHDR_UDP | NEXTHDR_ICMPV6 | NEXTHDR_ESP | NEXTHDR_GRE
            | NEXTHDR_SCTP | NEXTHDR_OSPF | NEXTHDR_ICMP | NEXTHDR_IPIP | NEXTHDR_IPV6
            | NEXTHDR_NONE => {
                is_known_l4 = true;
                break;
            }
            NEXTHDR_FRAGMENT => {
                if frag_seen {
                    return log_ipv6_drop_tc(
                        &dst_addr,
                        current_nh,
                        REASON_IPV6_POLICY,
                        THREAT_IPV6_FRAGMENT,
                        payload_len,
                    );
                }
                frag_seen = true;
                let Ok(frag_hdr) = ptr_at::<Ipv6FragHdr>(&ctx, l4_offset) else {
                    return log_ipv6_drop_tc(
                        &dst_addr,
                        current_nh,
                        REASON_IPV6_POLICY,
                        THREAT_IPV6_FRAGMENT,
                        payload_len,
                    );
                };
                let frag_next = unsafe { (*frag_hdr).next_header };
                let frag_offset = unsafe { (*frag_hdr).offset() };
                let more_frags = unsafe { (*frag_hdr).more_fragments() };
                l4_offset += Ipv6FragHdr::LEN;
                current_nh = frag_next;
                if l4_offset > 1500 {
                    ext_hdr_malformed = true;
                    break;
                }
                if frag_offset == 0 && !more_frags {
                    // RFC 6946 atomic fragment: continue as normal packet.
                    continue;
                }
                is_non_atomic_frag = true;
                if frag_offset > 0 {
                    if current_nh == NEXTHDR_TCP && frag_offset == 1 {
                        return log_ipv6_drop_tc(
                            &dst_addr,
                            current_nh,
                            REASON_IPV6_POLICY,
                            THREAT_IPV6_FRAGMENT,
                            payload_len,
                        );
                    }
                    is_non_first_frag = true;
                    break;
                }
            }
            NEXTHDR_AUTH => {
                let Ok(ext_hdr) = ptr_at::<Ipv6ExtHdr>(&ctx, l4_offset) else {
                    ext_hdr_malformed = true;
                    break;
                };
                current_nh = unsafe { (*ext_hdr).next_header };
                let ext_len = unsafe { (*ext_hdr).hdr_ext_len };
                l4_offset += ((ext_len as usize) + 2) * 4;
                if l4_offset > 1500 || ptr_at::<u8>(&ctx, l4_offset.saturating_sub(1)).is_err() {
                    ext_hdr_malformed = true;
                    break;
                }
            }
            NEXTHDR_HOP => {
                if hop_idx != 0 {
                    return log_ipv6_drop_tc(
                        &dst_addr,
                        current_nh,
                        REASON_IPV6_POLICY,
                        THREAT_IPV6_HOP_BY_HOP,
                        payload_len,
                    );
                }
                let Ok(ext_hdr) = ptr_at::<Ipv6ExtHdr>(&ctx, l4_offset) else {
                    ext_hdr_malformed = true;
                    break;
                };
                current_nh = unsafe { (*ext_hdr).next_header };
                let ext_len = unsafe { (*ext_hdr).hdr_ext_len };
                l4_offset += ((ext_len as usize) + 1) * 8;
                if l4_offset > 1500 || ptr_at::<u8>(&ctx, l4_offset.saturating_sub(1)).is_err() {
                    ext_hdr_malformed = true;
                    break;
                }
            }
            NEXTHDR_ROUTING => {
                let Ok(rt_hdr) = ptr_at::<Ipv6RoutingHdr>(&ctx, l4_offset) else {
                    ext_hdr_malformed = true;
                    break;
                };
                if unsafe { (*rt_hdr).routing_type } == ROUTING_TYPE_0 {
                    return log_ipv6_drop_tc(
                        &dst_addr,
                        current_nh,
                        REASON_IPV6_POLICY,
                        THREAT_IPV6_ROUTING_TYPE0,
                        payload_len,
                    );
                }
                current_nh = unsafe { (*rt_hdr).next_header };
                let ext_len = unsafe { (*rt_hdr).hdr_ext_len };
                l4_offset += ((ext_len as usize) + 1) * 8;
                if l4_offset > 1500 || ptr_at::<u8>(&ctx, l4_offset.saturating_sub(1)).is_err() {
                    ext_hdr_malformed = true;
                    break;
                }
            }
            NEXTHDR_DEST => {
                let Ok(ext_hdr) = ptr_at::<Ipv6ExtHdr>(&ctx, l4_offset) else {
                    ext_hdr_malformed = true;
                    break;
                };
                current_nh = unsafe { (*ext_hdr).next_header };
                let ext_len = unsafe { (*ext_hdr).hdr_ext_len };
                l4_offset += ((ext_len as usize) + 1) * 8;
                if l4_offset > 1500 || ptr_at::<u8>(&ctx, l4_offset.saturating_sub(1)).is_err() {
                    ext_hdr_malformed = true;
                    break;
                }
            }
            _ => {
                is_unknown_nh = true;
                break;
            }
        }
    }

    if is_non_first_frag {
        if is_policy_enabled(CFG_DROP_FRAGMENTS) {
            return log_ipv6_drop_tc(
                &dst_addr,
                current_nh,
                REASON_IPV6_POLICY,
                THREAT_IPV6_FRAGMENT,
                payload_len,
            );
        }
        return Ok(TC_ACT_OK);
    }

    if ext_hdr_malformed || (!is_known_l4 && !is_unknown_nh) {
        return log_ipv6_drop_tc(
            &dst_addr,
            current_nh,
            REASON_IPV6_POLICY,
            THREAT_IPV6_EXT_CHAIN,
            payload_len,
        );
    }

    if is_unknown_nh {
        if is_module_enabled(CFG_DROP_UNKNOWN_IPV6_NEXTHDR) {
            return log_ipv6_drop_tc(
                &dst_addr,
                current_nh,
                REASON_IPV6_POLICY,
                THREAT_IPV6_UNKNOWN_EXT,
                payload_len,
            );
        }
        return Ok(TC_ACT_OK);
    }

    if is_non_atomic_frag && is_policy_enabled(CFG_DROP_FRAGMENTS) {
        return log_ipv6_drop_tc(
            &dst_addr,
            current_nh,
            REASON_IPV6_POLICY,
            THREAT_IPV6_FRAGMENT,
            payload_len,
        );
    }

    if current_nh == NEXTHDR_TCP {
        if l4_offset > 1500 || ptr_at::<u8>(&ctx, l4_offset + 19).is_err() {
            return if is_non_atomic_frag {
                log_ipv6_drop_tc(
                    &dst_addr,
                    current_nh,
                    REASON_IPV6_POLICY,
                    THREAT_IPV6_FRAGMENT,
                    payload_len,
                )
            } else {
                Ok(TC_ACT_SHOT)
            };
        }
        let sp: *const u16 = ptr_at(&ctx, l4_offset)?;
        let src_port = u16::from_be(unsafe { *sp });
        let dp: *const u16 = ptr_at(&ctx, l4_offset + 2)?;
        let dst_port = u16::from_be(unsafe { *dp });
        let flags: *const u8 = ptr_at(&ctx, l4_offset + 13)?;
        let tcp_flags = unsafe { *flags };

        let syn = tcp_flags & 0x02 != 0;
        let ack = tcp_flags & 0x10 != 0;

        if syn && !ack {
            let conn_key = ConnTrackKeyIpv6 {
                src_ip: src_addr,
                dst_ip: dst_addr,
                src_port,
                dst_port,
                proto: current_nh,
                _pad: [0u8; 3],
            };
            let now_ns = unsafe { aya_ebpf::helpers::bpf_ktime_get_ns() };
            let new_state = ConnTrackState {
                state: CONN_SYN_SENT,
                direction: 0,
                _pad: [0u8; 6],
                last_seen: now_ns,
                packets: 1,
                bytes: payload_len as u32,
            };
            let _ = CONN_TRACK_IPV6.insert(&conn_key, &new_state, 0);
        }
    } else if current_nh == NEXTHDR_UDP {
        if l4_offset > 1500 || ptr_at::<u8>(&ctx, l4_offset + 7).is_err() {
            return if is_non_atomic_frag {
                log_ipv6_drop_tc(
                    &dst_addr,
                    current_nh,
                    REASON_IPV6_POLICY,
                    THREAT_IPV6_FRAGMENT,
                    payload_len,
                )
            } else {
                Ok(TC_ACT_SHOT)
            };
        }
        let sp: *const u16 = ptr_at(&ctx, l4_offset)?;
        let src_port = u16::from_be(unsafe { *sp });
        let dp: *const u16 = ptr_at(&ctx, l4_offset + 2)?;
        let dst_port = u16::from_be(unsafe { *dp });

        let conn_key = ConnTrackKeyIpv6 {
            src_ip: src_addr,
            dst_ip: dst_addr,
            src_port,
            dst_port,
            proto: current_nh,
            _pad: [0u8; 3],
        };
        let now_ns = unsafe { aya_ebpf::helpers::bpf_ktime_get_ns() };
        let new_state = ConnTrackState {
            state: CONN_SYN_SENT,
            direction: 0,
            _pad: [0u8; 6],
            last_seen: now_ns,
            packets: 1,
            bytes: payload_len as u32,
        };
        let _ = CONN_TRACK_IPV6.insert(&conn_key, &new_state, 0);
    } else if current_nh == NEXTHDR_SCTP && (l4_offset > 1500 || ptr_at::<u8>(&ctx, l4_offset + 11).is_err()) {
        return if is_non_atomic_frag {
            log_ipv6_drop_tc(
                &dst_addr,
                current_nh,
                REASON_IPV6_POLICY,
                THREAT_IPV6_FRAGMENT,
                payload_len,
            )
        } else {
            Ok(TC_ACT_SHOT)
        };
    }

    Ok(TC_ACT_OK)
}

/// Log IPv6 egress blocklist hit via shared EVENTS ring.
/// Uses last 4 bytes of IPv6 dst as PacketLog.dst_ip for basic identification.
#[inline(always)]
fn log_ipv6_egress_block(dst_addr: &Ipv6Addr, payload_len: u16) {
    let timestamp = unsafe { aya_ebpf::helpers::bpf_ktime_get_ns() };
    // Extract last 4 bytes of IPv6 address for compact logging
    let dst_ip_tail = u32::from_be_bytes([
        dst_addr[12], dst_addr[13], dst_addr[14], dst_addr[15],
    ]);
    let log_entry = PacketLog {
        src_ip: 0,
        dst_ip: dst_ip_tail,
        src_port: 0,
        dst_port: 0,
        proto: 0,
        tcp_flags: 0,
        action: ACTION_DROP,
        reason: REASON_EGRESS_BLOCK,
        threat_type: THREAT_EGRESS_BLOCKED,
        hook: HOOK_TC_EGRESS,
        packet_len: payload_len,
        _pad: [0; 4],
        timestamp,
    };
    let _ = EVENTS.output(&log_entry, 0);
}

#[inline(always)]
fn log_ipv6_drop_tc(
    dst_addr: &Ipv6Addr,
    proto: u8,
    reason: u8,
    threat_type: u8,
    payload_len: u16,
) -> Result<i32, ()> {
    let timestamp = unsafe { aya_ebpf::helpers::bpf_ktime_get_ns() };
    let dst_ip_tail = u32::from_be_bytes([
        dst_addr[12], dst_addr[13], dst_addr[14], dst_addr[15],
    ]);
    let log_entry = PacketLog {
        src_ip: 0,
        dst_ip: dst_ip_tail,
        src_port: 0,
        dst_port: 0,
        proto,
        tcp_flags: 0,
        action: ACTION_DROP,
        reason,
        threat_type,
        hook: HOOK_TC_EGRESS,
        packet_len: payload_len,
        _pad: [0; 4],
        timestamp,
    };
    let _ = EVENTS.output(&log_entry, 0);
    Ok(TC_ACT_SHOT)
}

fn try_tc_egress(ctx: TcContext) -> Result<i32, ()> {
    // Get interface mode (L2 vs L3)
    let is_l3_mode = unsafe { CONFIG.get(&CFG_INTERFACE_MODE).copied().unwrap_or(0) == 1 };

    let ip_offset = if is_l3_mode {
        let ver_byte: *const u8 = ptr_at(&ctx, 0)?;
        let version = unsafe { (*ver_byte >> 4) & 0x0F };
        match version {
            6 => return try_tc_ipv6(ctx, 0),
            4 => 0usize,
            _ => return Ok(TC_ACT_SHOT),
        }
    } else {
        // Check ether_type for L2
        let eth_hdr: *const EthHdr = ptr_at(&ctx, 0)?;
        let ether_type = u16::from_be(unsafe { (*eth_hdr).ether_type });
        if ether_type == ETH_P_IPV6 {
            return try_tc_ipv6(ctx, EthHdr::LEN);
        }
        // AEGIS-003: Fail-closed SHOT for VLAN-tagged frames.
        const ETH_P_8021Q: u16 = 0x8100;
        const ETH_P_8021AD: u16 = 0x88A8;
        if ether_type == ETH_P_8021Q || ether_type == ETH_P_8021AD {
            return Ok(TC_ACT_SHOT);
        }
        if ether_type != ETH_P_IP {
            return Ok(TC_ACT_OK);
        }
        EthHdr::LEN
    };

    let ipv4_hdr: *const Ipv4Hdr = ptr_at(&ctx, ip_offset)?;
    let src_addr = unsafe { (*ipv4_hdr).src_addr };
    let dst_addr = unsafe { (*ipv4_hdr).dst_addr };
    let proto = unsafe { (*ipv4_hdr).proto };
    let total_len = u16::from_be(unsafe { (*ipv4_hdr).tot_len });

    // W-3: Fail-closed on invalid IP version / IHL (< 5) or truncated total_len (Parity with XDP)
    let ip_ver = unsafe { (*ipv4_hdr).version_ihl >> 4 };
    if ip_ver != 4 {
        return Ok(TC_ACT_SHOT);
    }
    let ip_ihl = unsafe { (*ipv4_hdr).ihl() & 0x0F };
    if ip_ihl < 5 {
        return Ok(TC_ACT_SHOT);
    }
    let ihl_bytes = (ip_ihl as usize) * 4;
    if !(20..=60).contains(&ihl_bytes) || (total_len as usize) < ihl_bytes {
        return Ok(TC_ACT_SHOT);
    }

    // Enforce destination policy before options/fragments/L4 reads. Truncated,
    // optioned, or fragmented packets to blocked destinations must still SHOT.
    if let Some(_) = unsafe { EGRESS_BLOCKLIST.get(&dst_addr) } {
        log_and_drop(
            &ctx,
            src_addr,
            dst_addr,
            0,
            0,
            proto,
            0,
            total_len,
            REASON_EGRESS_BLOCK,
            THREAT_EGRESS_BLOCKED,
        );
        return Ok(TC_ACT_SHOT);
    }

    let cidr_key = Key::new(
        32,
        LpmKeyIpv4 {
            addr: dst_addr.to_ne_bytes(),
        },
    );
    if let Some(entry) = EGRESS_CIDR_BLOCKLIST.get(&cidr_key) {
        if entry.category == CAT_MANUAL || is_module_enabled(CFG_THREAT_FEEDS) {
            let reason = if entry.category == CAT_MANUAL {
                REASON_EGRESS_BLOCK
            } else {
                REASON_CIDR_FEED
            };
            log_and_drop(
                &ctx,
                src_addr,
                dst_addr,
                0,
                0,
                proto,
                0,
                total_len,
                reason,
                THREAT_EGRESS_BLOCKED,
            );
            return Ok(TC_ACT_SHOT);
        }
    }

    // IPv4 options (IHL > 5): verify option bytes fit, optionally drop.
    if ip_ihl > 5 {
        if ptr_at::<u8>(&ctx, ip_offset + ihl_bytes - 1).is_err() {
            return Ok(TC_ACT_SHOT);
        }
        if is_policy_enabled(CFG_DROP_IPV4_OPTIONS) {
            return Ok(TC_ACT_SHOT);
        }
    }

    // IPv4 fragmentation handling (R5/T08 parity with XDP).
    let frag_off = u16::from_be(unsafe { (*ipv4_hdr).frag_off });
    let frag_offset = frag_off & 0x1FFF;
    let more_fragments = (frag_off & 0x2000) != 0;

    if frag_offset > 0 {
        if proto == NEXTHDR_TCP && frag_offset == 1 {
            return Ok(TC_ACT_SHOT);
        }
        if is_policy_enabled(CFG_DROP_FRAGMENTS) {
            return Ok(TC_ACT_SHOT);
        }
        return Ok(TC_ACT_OK);
    }

    let l4_offset = ip_offset + ihl_bytes;
    let l4_len = (total_len as usize) - ihl_bytes;

    if more_fragments {
        if is_policy_enabled(CFG_DROP_FRAGMENTS) {
            return Ok(TC_ACT_SHOT);
        }
        if (proto == NEXTHDR_TCP && l4_len < 20)
            || (proto == NEXTHDR_UDP && l4_len < 8)
            || (proto == NEXTHDR_SCTP && l4_len < 12)
        {
            return Ok(TC_ACT_SHOT);
        }
    }

    // L4 parsing
    let mut src_port = 0u16;
    let mut dst_port = 0u16;
    let mut tcp_flags = 0u8;

    if proto == 6 {
        // TCP
        let src_port_ptr: *const u16 = ptr_at(&ctx, l4_offset)?;
        src_port = u16::from_be(unsafe { *src_port_ptr });

        let dst_port_ptr: *const u16 = ptr_at(&ctx, l4_offset + 2)?;
        dst_port = u16::from_be(unsafe { *dst_port_ptr });

        let flags_ptr: *const u8 = ptr_at(&ctx, l4_offset + 13)?;
        tcp_flags = unsafe { *flags_ptr };
    } else if proto == 17 {
        // UDP
        let src_port_ptr: *const u16 = ptr_at(&ctx, l4_offset)?;
        src_port = u16::from_be(unsafe { *src_port_ptr });

        let dst_port_ptr: *const u16 = ptr_at(&ctx, l4_offset + 2)?;
        dst_port = u16::from_be(unsafe { *dst_port_ptr });
    }

    let now_ns = unsafe { aya_ebpf::helpers::bpf_ktime_get_ns() };

    // --- PORT SCAN DETECTION ---
    if is_module_enabled(CFG_PORT_SCAN) && proto == 6 {
        let syn = tcp_flags & 0x02 != 0;
        let ack = tcp_flags & 0x10 != 0;

        if syn && !ack {
            let port_index = (dst_port & 0xFF) as usize;
            let bitmap_index = port_index / 32;
            let bit_position = port_index % 32;

            if let Some(state) = PORT_SCAN.get_ptr_mut(&src_addr) {
                let state_ref = unsafe { &mut *state };

                if now_ns.saturating_sub(state_ref.first_seen) > PORT_SCAN_WINDOW_NS {
                    state_ref.port_bitmap = [0u32; 8];
                    state_ref.port_count = 0;
                    state_ref.first_seen = now_ns;
                }

                if bitmap_index < 8 {
                    let bit_mask = 1u32 << bit_position;
                    if state_ref.port_bitmap[bitmap_index] & bit_mask == 0 {
                        state_ref.port_bitmap[bitmap_index] |= bit_mask;
                        state_ref.port_count = state_ref.port_count.saturating_add(1);
                    }

                    if state_ref.port_count > PORT_SCAN_THRESHOLD {
                        log_and_drop(
                            &ctx,
                            src_addr,
                            dst_addr,
                            src_port,
                            dst_port,
                            proto,
                            tcp_flags,
                            total_len,
                            REASON_PORTSCAN,
                            THREAT_SCAN_PORT,
                        );
                        return Ok(TC_ACT_SHOT);
                    }
                }
            } else {
                let mut new_state = PortScanState {
                    port_bitmap: [0u32; 8],
                    port_count: 1,
                    _pad: [0u8; 6],
                    first_seen: now_ns,
                };
                if bitmap_index < 8 {
                    new_state.port_bitmap[bitmap_index] = 1u32 << bit_position;
                }
                let _ = PORT_SCAN.insert(&src_addr, &new_state, 0);
            }
        }
    }

    // --- CONNECTION STATE TRACKING ---
    if proto == 6 {
        // TCP
        let syn = tcp_flags & 0x02 != 0;
        let ack = tcp_flags & 0x10 != 0;
        let fin = tcp_flags & 0x01 != 0;

        // Outgoing SYN (no ACK) = new connection initiation
        if syn && !ack {
            let conn_key = ConnTrackKey {
                src_ip: src_addr,
                dst_ip: dst_addr,
                src_port,
                dst_port,
                proto,
                _pad: [0u8; 3],
            };

            let new_state = ConnTrackState {
                state: CONN_SYN_SENT,
                direction: 0, // Outgoing
                _pad: [0u8; 6],
                last_seen: now_ns,
                packets: 1,
                bytes: total_len as u32,
            };

            let _ = CONN_TRACK.insert(&conn_key, &new_state, 0);
            if is_module_enabled(CFG_VERBOSE) {
                log_pass(
                    &ctx, src_addr, dst_addr, src_port, dst_port, proto, tcp_flags, total_len,
                );
            }
        }

        // Outgoing FIN = connection closing
        if fin {
            let conn_key = ConnTrackKey {
                src_ip: src_addr,
                dst_ip: dst_addr,
                src_port,
                dst_port,
                proto,
                _pad: [0u8; 3],
            };

            if let Some(state) = unsafe { CONN_TRACK.get(&conn_key) } {
                let mut updated = *state;
                updated.state = CONN_FIN_WAIT;
                updated.last_seen = now_ns;
                updated.packets = updated.packets.saturating_add(1);
                updated.bytes = updated.bytes.saturating_add(total_len as u32);
                let _ = CONN_TRACK.insert(&conn_key, &updated, 0);
            }
        }
    }

    // UDP: Track outgoing for pseudo-state
    if proto == 17 {
        let conn_key = ConnTrackKey {
            src_ip: src_addr,
            dst_ip: dst_addr,
            src_port,
            dst_port,
            proto,
            _pad: [0u8; 3],
        };

        let new_state = ConnTrackState {
            state: CONN_SYN_SENT, // Pseudo-state for UDP
            direction: 0,
            _pad: [0u8; 6],
            last_seen: now_ns,
            packets: 1,
            bytes: total_len as u32,
        };
        let _ = CONN_TRACK.insert(&conn_key, &new_state, 0);
    }

    Ok(TC_ACT_OK)
}

#[inline(always)]
fn log_and_drop(
    _ctx: &TcContext,
    src_ip: u32,
    dst_ip: u32,
    src_port: u16,
    dst_port: u16,
    proto: u8,
    tcp_flags: u8,
    packet_len: u16,
    reason: u8,
    threat_type: u8,
) {
    let timestamp = unsafe { aya_ebpf::helpers::bpf_ktime_get_ns() };

    let log_entry = PacketLog {
        src_ip,
        dst_ip,
        src_port,
        dst_port,
        proto,
        tcp_flags,
        action: ACTION_DROP,
        reason,
        threat_type,
        hook: HOOK_TC_EGRESS,
        packet_len,
        _pad: [0; 4],
        timestamp,
    };
    let _ = EVENTS.output(&log_entry, 0);
}

#[inline(always)]
fn log_pass(
    _ctx: &TcContext,
    src_ip: u32,
    dst_ip: u32,
    src_port: u16,
    dst_port: u16,
    proto: u8,
    tcp_flags: u8,
    packet_len: u16,
) {
    let timestamp = unsafe { aya_ebpf::helpers::bpf_ktime_get_ns() };

    let log_entry = PacketLog {
        src_ip,
        dst_ip,
        src_port,
        dst_port,
        proto,
        tcp_flags,
        action: ACTION_PASS,
        reason: 0, // REASON_DEFAULT
        threat_type: THREAT_NONE,
        hook: HOOK_TC_EGRESS,
        packet_len,
        _pad: [0; 4],
        timestamp,
    };
    let _ = EVENTS.output(&log_entry, 0);
}

#[cfg(not(test))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    unsafe { core::hint::unreachable_unchecked() }
}
