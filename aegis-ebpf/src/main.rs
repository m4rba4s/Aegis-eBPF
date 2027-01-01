//! Aegis XDP Firewall - eBPF Program
//!
//! This is the XDP (eXpress Data Path) ingress firewall.
//! All shared types are imported from aegis-common (Single Source of Truth).

#![no_std]
#![no_main]
#![feature(asm_experimental_arch)]

mod headers;
mod parsing;

use aya_ebpf::{
    bindings::xdp_action,
    macros::{map, xdp},
    maps::{
        lpm_trie::{Key, LpmTrie},
        Array, HashMap, LruHashMap, PerCpuArray, RingBuf,
    },
    programs::XdpContext,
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
    FlowKey,
    FlowKeyIpv6,
    LpmKeyIpv4,
    LpmKeyIpv6,
    // Structures - IPv4
    PacketLog,
    // Structures - IPv6
    PacketLogIpv6,
    PortScanPortKey,
    PortScanPortKeyIpv6,
    PortScanState,
    RateLimitState,
    Stats,
    ACTION_ALERT,
    ACTION_DROP,
    // Actions
    ACTION_PASS,
    CFG_DROP_FRAGMENTS,
    CFG_DROP_IPV4_OPTIONS,
    CFG_DROP_UNKNOWN_IPV6_NEXTHDR,
    CFG_INTERFACE_MODE,
    CFG_PORT_SCAN,
    // Config keys
    CFG_RATE_LIMIT,
    CFG_SCAN_DETECT,
    CFG_THREAT_FEEDS,
    CFG_VERBOSE,
    // Hook points
    HOOK_XDP,
    MAX_TOKENS,
    NEXTHDR_AUTH,
    NEXTHDR_DEST,
    NEXTHDR_ESP,
    NEXTHDR_FRAGMENT,
    NEXTHDR_GRE,
    // IPv6 next header protocol constants
    NEXTHDR_HOP,
    NEXTHDR_ICMP,
    NEXTHDR_ICMPV6,
    NEXTHDR_IPIP,
    NEXTHDR_IPV6,
    NEXTHDR_NONE,
    NEXTHDR_OSPF,
    NEXTHDR_ROUTING,
    NEXTHDR_SCTP,
    NEXTHDR_TCP,
    NEXTHDR_UDP,
    REASON_CIDR_FEED,
    // Verdict reasons
    REASON_DEFAULT,
    // IPv6 constants
    REASON_IPV6_POLICY,
    REASON_MALFORMED,
    REASON_MANUAL_BLOCK,
    REASON_PORTSCAN,
    REASON_RATELIMIT,
    REASON_TCP_ANOMALY,
    REASON_WHITELIST,
    ROUTING_TYPE_0,
    THREAT_BLOCKLIST,
    THREAT_FLOOD_SYN,
    THREAT_IPV6_EXT_CHAIN,
    THREAT_IPV6_FRAGMENT,
    THREAT_IPV6_HOP_BY_HOP,
    THREAT_IPV6_ROUTING_TYPE0,
    THREAT_IPV6_UNKNOWN_EXT,
    // Threat types - IPv4
    THREAT_NONE,
    THREAT_SCAN_NULL,
    THREAT_SCAN_PORT,
    THREAT_SCAN_SYNFIN,
    THREAT_SCAN_XMAS,
    // Port scan constants
    PORT_SCAN_THRESHOLD,
    PORT_SCAN_WINDOW_NS,
    // Rate limiting constants
    TOKENS_PER_SEC,
    GLOBAL_SYN_RATE_THRESHOLD,
    // Map capacity constants (ABI contract with TC)
    MAP_CAP_BLOCKLIST,
    MAP_CAP_ALLOWLIST,
    MAP_CAP_CIDR,
    MAP_CAP_MANUAL_CIDR,
    MAP_CAP_EVENT_RING_BYTES,
    MAP_CAP_PORT_SCAN,
    MAP_CAP_PORT_SCAN_PORTS,
    MAP_CAP_RATE_LIMIT,
    MAP_CAP_CONFIG,
    MAP_CAP_STATS,
};

// ============================================================
// BPF MAPS
// ============================================================

/// Exact match blocklist (manual blocks)
#[map]
static BLOCKLIST: HashMap<FlowKey, u32> = HashMap::with_max_entries(MAP_CAP_BLOCKLIST, 0);

/// Explicit IPv4 Allowlist (LPM Trie: hosts and CIDRs that bypass checks)
#[map]
static ALLOWLIST: LpmTrie<LpmKeyIpv4, u32> = LpmTrie::with_max_entries(MAP_CAP_ALLOWLIST, 0);

/// CIDR prefix blocklist using LPM Trie (threat feeds only; gated by CFG_THREAT_FEEDS)
#[map]
static CIDR_BLOCKLIST: LpmTrie<LpmKeyIpv4, CidrBlockEntry> = LpmTrie::with_max_entries(MAP_CAP_CIDR, 0);

/// Manual IPv4 CIDR blocklist (YAML/CLI/API; always enforced, isolated from feeds)
#[map]
static MANUAL_CIDR_BLOCKLIST: LpmTrie<LpmKeyIpv4, u32> =
    LpmTrie::with_max_entries(MAP_CAP_MANUAL_CIDR, 0);

/// Ring buffer for packet events (pinned: shared with TC)
#[map]
static EVENTS: RingBuf = RingBuf::pinned(MAP_CAP_EVENT_RING_BYTES, 0);

/// Per-CPU health statistics
#[map]
static STATS: PerCpuArray<Stats> = PerCpuArray::with_max_entries(MAP_CAP_STATS, 0);

/// Rate limit map: IP -> RateLimitState (LRU: evicts oldest on overflow)
#[map]
static RATE_LIMIT: LruHashMap<u32, RateLimitState> = LruHashMap::with_max_entries(MAP_CAP_RATE_LIMIT, 0);

/// Global SYN flood counter (cross-CPU Array, T10):
/// [0]=syn_count, [1]=window_start_ns, [2]=alerted (0/1).
/// Emits advisory ACTION_ALERT once per 1s window; never blanket-drops legitimate clients.
#[map]
static GLOBAL_SYN_CTR: Array<u64> = Array::with_max_entries(3, 0);

/// Per-source IPv6 SYN rate limit map (T10 parity with IPv4 `RATE_LIMIT`).
#[map]
static RATE_LIMIT_IPV6: LruHashMap<[u8; 16], RateLimitState> =
    LruHashMap::with_max_entries(MAP_CAP_RATE_LIMIT, 0);

/// Config map for runtime toggles (pinned: shared with TC)
#[map]
static CONFIG: HashMap<u32, u32> = HashMap::pinned(MAP_CAP_CONFIG, 0);

// ============================================================
// IPv6 BPF MAPS
// ============================================================

/// IPv6 exact match blocklist (manual blocks)
#[map]
static BLOCKLIST_IPV6: HashMap<FlowKeyIpv6, u32> = HashMap::with_max_entries(1024, 0);

/// Explicit IPv6 Allowlist (LPM Trie: hosts and CIDRs that bypass checks)
#[map]
static ALLOWLIST_IPV6: LpmTrie<LpmKeyIpv6, u32> =
    LpmTrie::with_max_entries(MAP_CAP_ALLOWLIST, 0);

/// IPv6 CIDR prefix blocklist using LPM Trie (threat feeds only; gated by CFG_THREAT_FEEDS)
#[map]
static CIDR_BLOCKLIST_IPV6: LpmTrie<LpmKeyIpv6, CidrBlockEntry> =
    LpmTrie::with_max_entries(16384, 0);

/// Manual IPv6 CIDR blocklist (YAML/CLI/API; always enforced, isolated from feeds)
#[map]
static MANUAL_CIDR_BLOCKLIST_IPV6: LpmTrie<LpmKeyIpv6, u32> =
    LpmTrie::with_max_entries(MAP_CAP_MANUAL_CIDR, 0);

/// IPv6 event log (pinned: shared with TC egress)
#[map]
static EVENTS_IPV6: RingBuf = RingBuf::pinned(MAP_CAP_EVENT_RING_BYTES, 0);

/// Ingress port-scan detection state per IPv4 source (detect-only, T09).
#[map]
static PORT_SCAN: LruHashMap<u32, PortScanState> = LruHashMap::with_max_entries(MAP_CAP_PORT_SCAN, 0);

/// Seen `(src_ip, dst_port)` entries for collision-free IPv4 port-scan counting (T09).
#[map]
static PORT_SCAN_PORTS: LruHashMap<PortScanPortKey, u64> =
    LruHashMap::with_max_entries(MAP_CAP_PORT_SCAN_PORTS, 0);

/// Ingress port-scan detection state per IPv6 source (detect-only, T09).
#[map]
static PORT_SCAN_IPV6: LruHashMap<[u8; 16], PortScanState> =
    LruHashMap::with_max_entries(MAP_CAP_PORT_SCAN, 0);

/// Seen `(src_ip, dst_port)` entries for collision-free IPv6 port-scan counting (T09).
#[map]
static PORT_SCAN_PORTS_IPV6: LruHashMap<PortScanPortKeyIpv6, u64> =
    LruHashMap::with_max_entries(MAP_CAP_PORT_SCAN_PORTS, 0);

// ============================================================
// HELPER FUNCTIONS
// ============================================================

/// Check if module is enabled (default: enabled if not set)
#[inline(always)]
fn is_module_enabled(key: u32) -> bool {
    unsafe { CONFIG.get(&key).copied().unwrap_or(1) == 1 }
}

/// Check if an opt-in packet-policy toggle is enabled (default: disabled if not set).
#[inline(always)]
fn is_policy_enabled(key: u32) -> bool {
    unsafe { CONFIG.get(&key).copied().unwrap_or(0) == 1 }
}

// Stats increment helpers
#[inline(always)]
fn stats_inc_seen() {
    unsafe {
        if let Some(s) = STATS.get_ptr_mut(0) {
            (*s).pkts_seen = (*s).pkts_seen.wrapping_add(1);
        }
    }
}

#[inline(always)]
fn stats_inc_pass() {
    unsafe {
        if let Some(s) = STATS.get_ptr_mut(0) {
            (*s).pkts_pass = (*s).pkts_pass.wrapping_add(1);
        }
    }
}

#[inline(always)]
fn stats_inc_drop() {
    unsafe {
        if let Some(s) = STATS.get_ptr_mut(0) {
            (*s).pkts_drop = (*s).pkts_drop.wrapping_add(1);
        }
    }
}

#[inline(always)]
fn stats_inc_event_ok() {
    unsafe {
        if let Some(s) = STATS.get_ptr_mut(0) {
            (*s).events_ok = (*s).events_ok.wrapping_add(1);
        }
    }
}

#[inline(always)]
fn stats_inc_block_manual() {
    unsafe {
        if let Some(s) = STATS.get_ptr_mut(0) {
            (*s).block_manual = (*s).block_manual.wrapping_add(1);
        }
    }
}

#[inline(always)]
fn stats_inc_block_cidr() {
    unsafe {
        if let Some(s) = STATS.get_ptr_mut(0) {
            (*s).block_cidr = (*s).block_cidr.wrapping_add(1);
        }
    }
}

#[inline(always)]
fn stats_inc_ipv6_seen() {
    unsafe {
        if let Some(s) = STATS.get_ptr_mut(0) {
            (*s).ipv6_seen = (*s).ipv6_seen.wrapping_add(1);
        }
    }
}

#[inline(always)]
fn stats_inc_ipv6_pass() {
    unsafe {
        if let Some(s) = STATS.get_ptr_mut(0) {
            (*s).ipv6_pass = (*s).ipv6_pass.wrapping_add(1);
        }
    }
}

#[inline(always)]
fn stats_inc_ipv6_drop() {
    unsafe {
        if let Some(s) = STATS.get_ptr_mut(0) {
            (*s).ipv6_drop = (*s).ipv6_drop.wrapping_add(1);
        }
    }
}

#[inline(always)]
fn stats_inc_event_fail() {
    unsafe {
        if let Some(s) = STATS.get_ptr_mut(0) {
            (*s).events_fail = (*s).events_fail.wrapping_add(1);
        }
    }
}

#[inline(always)]
fn stats_inc_portscan_hits() {
    unsafe {
        if let Some(s) = STATS.get_ptr_mut(0) {
            (*s).portscan_hits = (*s).portscan_hits.wrapping_add(1);
        }
    }
}

/// Update the cross-CPU global SYN counter and return `true` once per 1s window
/// when aggregate IPv4+IPv6 SYN rate exceeds `GLOBAL_SYN_RATE_THRESHOLD`.
/// Advisory only — never drops packets (T10).
#[inline(always)]
fn record_global_syn_alert(now_ns: u64) -> bool {
    let (Some(syn_count_ptr), Some(window_ts_ptr), Some(alerted_ptr)) = (
        GLOBAL_SYN_CTR.get_ptr_mut(0),
        GLOBAL_SYN_CTR.get_ptr_mut(1),
        GLOBAL_SYN_CTR.get_ptr_mut(2),
    ) else {
        return false;
    };
    unsafe {
        let window_ts = core::ptr::read_volatile(window_ts_ptr);
        if now_ns.saturating_sub(window_ts) >= 1_000_000_000 {
            core::ptr::write_volatile(window_ts_ptr, now_ns);
            core::ptr::write_volatile(syn_count_ptr, 1);
            core::ptr::write_volatile(alerted_ptr, 0);
            return false;
        }
        // Emit BPF v1 `BPF_XADD` (`lock *(u64 *)(ptr + 0) += 1`) instead of BPF v3 `BPF_FETCH`
        // (and avoid `AtomicU64::fetch_add`, which is absent on `bpfel-unknown-none`).
        core::arch::asm!(
            "lock *(u64 *)({ptr} + 0) += {val}",
            ptr = in(reg) syn_count_ptr,
            val = in(reg) 1u64,
            options(nostack),
        );
        let count = core::ptr::read_volatile(syn_count_ptr);
        if count > GLOBAL_SYN_RATE_THRESHOLD as u64 && core::ptr::read_volatile(alerted_ptr) == 0 {
            core::ptr::write_volatile(alerted_ptr, 1);
            return true;
        }
    }
    false
}

/// Refill and consume one token from a per-source SYN token bucket.
/// Returns `true` if allowed, `false` if rate-limited (T10).
#[inline(always)]
fn consume_syn_token(state: &mut RateLimitState, now_ns: u64) -> bool {
    const NS_PER_TOKEN: u64 = 1_000_000_000 / (TOKENS_PER_SEC as u64);
    let delta_ns = now_ns.saturating_sub(state.last_update);
    let earned_u64 = delta_ns / NS_PER_TOKEN;
    if earned_u64 > 0 {
        let earned = if earned_u64 > MAX_TOKENS as u64 {
            MAX_TOKENS
        } else {
            earned_u64 as u32
        };
        let new_tokens = state.tokens.saturating_add(earned);
        state.tokens = if new_tokens > MAX_TOKENS {
            MAX_TOKENS
        } else {
            new_tokens
        };
        if state.tokens == MAX_TOKENS {
            state.last_update = now_ns;
        } else {
            state.last_update = state
                .last_update
                .saturating_add(earned_u64.saturating_mul(NS_PER_TOKEN));
        }
    }

    if state.tokens > 0 {
        state.tokens -= 1;
        true
    } else {
        false
    }
}

#[inline(always)]
fn stats_add_exec_time(delta: u64) {
    unsafe {
        if let Some(s) = STATS.get_ptr_mut(0) {
            (*s).xdp_exec_time_sum_ns = (*s).xdp_exec_time_sum_ns.wrapping_add(delta);
            if delta > (*s).xdp_exec_time_max_ns {
                (*s).xdp_exec_time_max_ns = delta;
            }
        }
    }
}

// ============================================================
// XDP ENTRY POINT
// ============================================================

#[xdp]
pub fn xdp_firewall(ctx: XdpContext) -> u32 {
    let start_ns = unsafe { aya_ebpf::helpers::bpf_ktime_get_ns() };

    let ret = match try_xdp_firewall(ctx) {
        Ok(ret) => ret,
        Err(_) => xdp_action::XDP_ABORTED,
    };

    // Check outcome and update global counters
    if ret == xdp_action::XDP_DROP || ret == xdp_action::XDP_ABORTED {
        stats_inc_drop();
    } else if ret == xdp_action::XDP_PASS {
        stats_inc_pass();
    }

    let end_ns = unsafe { aya_ebpf::helpers::bpf_ktime_get_ns() };
    stats_add_exec_time(end_ns.saturating_sub(start_ns));

    ret
}

fn try_xdp_firewall(ctx: XdpContext) -> Result<u32, ()> {
    // Increment packet counter
    stats_inc_seen();

    // Check CONFIG map for interface mode (0 = L2/Ethernet, 1 = L3/raw IP)
    let is_l3_mode = unsafe { CONFIG.get(&CFG_INTERFACE_MODE).copied().unwrap_or(0) == 1 };

    // Determine IP version and offset
    let (ip_offset, ether_type) = if is_l3_mode {
        // L3 interface - check IP version from first byte
        // Use black_box to prevent compiler from optimizing away the bounds check pattern
        // The eBPF verifier REQUIRES seeing: if (pkt + N) > pkt_end
        let data = ctx.data();
        let data_end = ctx.data_end();
        let check_end = core::hint::black_box(data + 1);
        if check_end > data_end {
            return Ok(xdp_action::XDP_PASS);
        }
        let version = unsafe { (*(data as *const u8) >> 4) & 0xF };
        let etype = match version {
            4 => ETH_P_IP,
            6 => ETH_P_IPV6,
            _ => return Ok(xdp_action::XDP_DROP),
        };
        (0usize, etype)
    } else {
        // L2 interface - check ether_type
        let eth_hdr: *const EthHdr = ptr_at(&ctx, 0)?;
        let etype = u16::from_be(unsafe { (*eth_hdr).ether_type });
        (EthHdr::LEN, etype)
    };

    // Route to IPv6 handler if needed (scalar wrapper avoids sret Result across BPF calls on 5.15)
    if ether_type == ETH_P_IPV6 {
        return Ok(xdp_ipv6(&ctx, ip_offset));
    }

    // AEGIS-003: Fail-closed DROP for VLAN-tagged frames.
    // VLAN headers shift the real EtherType, so tagged traffic would bypass
    // all L3/L4 inspection. Drop until bounded VLAN parsing is implemented.
    const ETH_P_8021Q: u16 = 0x8100;
    const ETH_P_8021AD: u16 = 0x88A8;
    if ether_type == ETH_P_8021Q || ether_type == ETH_P_8021AD {
        return Ok(xdp_action::XDP_DROP);
    }

    // Not IPv4? Pass through (ARP, LLDP, etc.)
    if ether_type != ETH_P_IP {
        return Ok(xdp_action::XDP_PASS);
    }

    // --- IPv4 PROCESSING ---
    let ipv4_hdr: *const Ipv4Hdr = ptr_at(&ctx, ip_offset)?;
    let src_addr = unsafe { (*ipv4_hdr).src_addr };
    let dst_addr = unsafe { (*ipv4_hdr).dst_addr };
    let proto = unsafe { (*ipv4_hdr).proto };
    let total_len = u16::from_be(unsafe { (*ipv4_hdr).tot_len });

    let mut src_port = 0u16;
    let mut dst_port = 0u16;
    let mut tcp_flags = 0u8;

    // --- EXPLICIT IPv4 LPM ALLOWLIST ---
    // Built-in RFC1918/loopback whitelist removed (T04): trusted hosts/CIDRs
    // must be configured explicitly via ALLOWLIST.
    let src_bytes = src_addr.to_ne_bytes();
    let allow_key = Key::new(32, LpmKeyIpv4 { addr: src_bytes });
    if ALLOWLIST.get(&allow_key).is_some() {
        if is_module_enabled(CFG_VERBOSE) {
            log_packet(
                &ctx,
                src_addr,
                dst_addr,
                src_port,
                dst_port,
                proto,
                tcp_flags,
                ACTION_PASS,
                REASON_WHITELIST,
                THREAT_NONE,
                total_len,
            );
        }
        return Ok(xdp_action::XDP_PASS);
    }

    // --- BLOCKLIST CHECKS ---
    // Exact-match manual bans and CIDR feeds are checked before scan/rate-limit logic.


    // Wildcard blocklist (IP-only block, any port/proto)
    let key_wild_early = FlowKey {
        src_ip: src_addr,
        dst_port: 0,
        proto: 0,
        _pad: 0,
    };
    if let Some(_) = unsafe { BLOCKLIST.get(&key_wild_early) } {
        stats_inc_block_manual();
        return log_and_return(
            &ctx, src_addr, dst_addr, src_port, dst_port,
            proto, tcp_flags, ACTION_DROP, REASON_MANUAL_BLOCK,
            THREAT_BLOCKLIST, total_len,
        );
    }

    // Protocol-only wildcard blocklist (ip, *, proto)
    if proto != 0 {
        let key_proto_only = FlowKey {
            src_ip: src_addr,
            dst_port: 0,
            proto,
            _pad: 0,
        };
        if let Some(_) = unsafe { BLOCKLIST.get(&key_proto_only) } {
            stats_inc_block_manual();
            return log_and_return(
                &ctx, src_addr, dst_addr, src_port, dst_port,
                proto, tcp_flags, ACTION_DROP, REASON_MANUAL_BLOCK,
                THREAT_BLOCKLIST, total_len,
            );
        }
    }

    // Manual CIDR blocklist (always enforced, isolated from threat feeds)
    let cidr_key_early = Key::new(32, LpmKeyIpv4 { addr: src_bytes });
    if MANUAL_CIDR_BLOCKLIST.get(&cidr_key_early).is_some() {
        stats_inc_block_manual();
        return log_and_return(
            &ctx, src_addr, dst_addr, src_port, dst_port,
            proto, tcp_flags, ACTION_DROP, REASON_MANUAL_BLOCK,
            THREAT_BLOCKLIST, total_len,
        );
    }

    // Threat-feed CIDR blocklist (gated by CFG_THREAT_FEEDS; cannot shadow manual rules)
    if is_module_enabled(CFG_THREAT_FEEDS) && CIDR_BLOCKLIST.get(&cidr_key_early).is_some() {
        stats_inc_block_cidr();
        return log_and_return(
            &ctx, src_addr, dst_addr, src_port, dst_port,
            proto, tcp_flags, ACTION_DROP, REASON_CIDR_FEED,
            THREAT_BLOCKLIST, total_len,
        );
    }


    // Fail-closed: DROP invalid IPv4 version, invalid IHL (< 5), or truncated total_len.
    let ip_ver = unsafe { (*ipv4_hdr).version_ihl >> 4 };
    if ip_ver != 4 {
        return Ok(xdp_action::XDP_DROP);
    }
    let ip_ihl = unsafe { (*ipv4_hdr).ihl() & 0x0F };
    if ip_ihl < 5 {
        return Ok(xdp_action::XDP_DROP);
    }
    let ihl_bytes = (ip_ihl as usize) * 4;
    if !(20..=60).contains(&ihl_bytes) || (total_len as usize) < ihl_bytes {
        return Ok(xdp_action::XDP_DROP);
    }

    // IPv4 options (IHL > 5, e.g., IGMP Router Alert): verify bytes fit, optionally drop.
    if ip_ihl > 5 {
        if ptr_at::<u8>(&ctx, ip_offset + ihl_bytes - 1).is_err() {
            return Ok(xdp_action::XDP_DROP);
        }
        if is_policy_enabled(CFG_DROP_IPV4_OPTIONS) {
            return log_and_return(
                &ctx,
                src_addr,
                dst_addr,
                src_port,
                dst_port,
                proto,
                tcp_flags,
                ACTION_DROP,
                REASON_MALFORMED,
                THREAT_NONE,
                total_len,
            );
        }
    }

    // IPv4 fragmentation handling (R5/T08):
    // - Non-first fragments (offset > 0): drop TCP offset=1 overlap (RFC 1858);
    //   otherwise governed by CFG_DROP_FRAGMENTS (default PASS after IP/CIDR/proto checks).
    // - First fragments (offset == 0, MF == 1): parse L4 header and enforce port/proto/scan/rate
    //   rules; if allowed, governed by CFG_DROP_FRAGMENTS (default PASS).
    let frag_off = u16::from_be(unsafe { (*ipv4_hdr).frag_off });
    let frag_offset = frag_off & 0x1FFF;
    let more_fragments = (frag_off & 0x2000) != 0;
    let is_fragment = frag_offset != 0 || more_fragments;

    if frag_offset > 0 {
        if proto == NEXTHDR_TCP && frag_offset == 1 {
            return log_and_return(
                &ctx,
                src_addr,
                dst_addr,
                0,
                0,
                proto,
                0,
                ACTION_DROP,
                REASON_MALFORMED,
                THREAT_NONE,
                total_len,
            );
        }
        if is_policy_enabled(CFG_DROP_FRAGMENTS) {
            return log_and_return(
                &ctx,
                src_addr,
                dst_addr,
                0,
                0,
                proto,
                0,
                ACTION_DROP,
                REASON_MALFORMED,
                THREAT_NONE,
                total_len,
            );
        }
        if is_module_enabled(CFG_VERBOSE) {
            log_packet(
                &ctx,
                src_addr,
                dst_addr,
                0,
                0,
                proto,
                0,
                ACTION_PASS,
                REASON_DEFAULT,
                THREAT_NONE,
                total_len,
            );
        }
        return Ok(xdp_action::XDP_PASS);
    }

    let l4_offset = ip_offset + ihl_bytes;
    let l4_len = (total_len as usize) - ihl_bytes;

    // L4 length validation and port/flag parsing for unfragmented & first-fragment packets.
    if proto == NEXTHDR_TCP {
        if l4_len < 20 || ptr_at::<u8>(&ctx, l4_offset + 19).is_err() {
            return Ok(xdp_action::XDP_DROP);
        }
        let Ok(src_port_ptr) = ptr_at::<u16>(&ctx, l4_offset) else {
            return Ok(xdp_action::XDP_DROP);
        };
        let Ok(dst_port_ptr) = ptr_at::<u16>(&ctx, l4_offset + 2) else {
            return Ok(xdp_action::XDP_DROP);
        };
        let Ok(flags_ptr) = ptr_at::<u8>(&ctx, l4_offset + 13) else {
            return Ok(xdp_action::XDP_DROP);
        };
        src_port = u16::from_be(unsafe { *src_port_ptr });
        dst_port = u16::from_be(unsafe { *dst_port_ptr });
        tcp_flags = unsafe { *flags_ptr };
    } else if proto == NEXTHDR_UDP {
        if l4_len < 8 || ptr_at::<u8>(&ctx, l4_offset + 7).is_err() {
            return Ok(xdp_action::XDP_DROP);
        }
        let Ok(src_port_ptr) = ptr_at::<u16>(&ctx, l4_offset) else {
            return Ok(xdp_action::XDP_DROP);
        };
        let Ok(dst_port_ptr) = ptr_at::<u16>(&ctx, l4_offset + 2) else {
            return Ok(xdp_action::XDP_DROP);
        };
        src_port = u16::from_be(unsafe { *src_port_ptr });
        dst_port = u16::from_be(unsafe { *dst_port_ptr });
    } else if proto == NEXTHDR_SCTP {
        if l4_len < 12 || ptr_at::<u8>(&ctx, l4_offset + 11).is_err() {
            return Ok(xdp_action::XDP_DROP);
        }
        let Ok(src_port_ptr) = ptr_at::<u16>(&ctx, l4_offset) else {
            return Ok(xdp_action::XDP_DROP);
        };
        let Ok(dst_port_ptr) = ptr_at::<u16>(&ctx, l4_offset + 2) else {
            return Ok(xdp_action::XDP_DROP);
        };
        src_port = u16::from_be(unsafe { *src_port_ptr });
        dst_port = u16::from_be(unsafe { *dst_port_ptr });
    }

    // Exact match blocklist (manual blocks)
    let key_exact = FlowKey {
        src_ip: src_addr,
        dst_port,
        proto,
        _pad: 0,
    };
    if let Some(_) = unsafe { BLOCKLIST.get(&key_exact) } {
        stats_inc_block_manual();
        return log_and_return(
            &ctx, src_addr, dst_addr, src_port, dst_port,
            proto, tcp_flags, ACTION_DROP, REASON_MANUAL_BLOCK,
            THREAT_BLOCKLIST, total_len,
        );
    }

    // Port-only wildcard blocklist (ip, dst_port, *)
    if dst_port != 0 {
        let key_port_only = FlowKey {
            src_ip: src_addr,
            dst_port,
            proto: 0,
            _pad: 0,
        };
        if let Some(_) = unsafe { BLOCKLIST.get(&key_port_only) } {
            stats_inc_block_manual();
            return log_and_return(
                &ctx, src_addr, dst_addr, src_port, dst_port,
                proto, tcp_flags, ACTION_DROP, REASON_MANUAL_BLOCK,
                THREAT_BLOCKLIST, total_len,
            );
        }
    }

    // XDP is stateless; evaluate scan detection directly.
    let now_ns = unsafe { aya_ebpf::helpers::bpf_ktime_get_ns() };

    // --- SCAN DETECTION (Xmas/Null/SYN+FIN) ---
    if is_module_enabled(CFG_SCAN_DETECT) && proto == 6 {
        let fin = tcp_flags & 0x01 != 0;
        let syn = tcp_flags & 0x02 != 0;
        let psh = tcp_flags & 0x08 != 0;
        let urg = tcp_flags & 0x20 != 0;

        // Xmas Tree Scan (FIN + URG + PSH)
        if fin && urg && psh {
            return log_and_return(
                &ctx,
                src_addr,
                dst_addr,
                src_port,
                dst_port,
                proto,
                tcp_flags,
                ACTION_DROP,
                REASON_TCP_ANOMALY,
                THREAT_SCAN_XMAS,
                total_len,
            );
        }

        // Null Scan (No flags set)
        if tcp_flags == 0 {
            return log_and_return(
                &ctx,
                src_addr,
                dst_addr,
                src_port,
                dst_port,
                proto,
                tcp_flags,
                ACTION_DROP,
                REASON_TCP_ANOMALY,
                THREAT_SCAN_NULL,
                total_len,
            );
        }

        // SYN + FIN (Illegal)
        if syn && fin {
            return log_and_return(
                &ctx,
                src_addr,
                dst_addr,
                src_port,
                dst_port,
                proto,
                tcp_flags,
                ACTION_DROP,
                REASON_TCP_ANOMALY,
                THREAT_SCAN_SYNFIN,
                total_len,
            );
        }
    }

    // --- INGRESS PORT SCAN DETECTION (detect-only, collision-free, T09) ---
    if is_module_enabled(CFG_PORT_SCAN) && proto == NEXTHDR_TCP {
        let syn = tcp_flags & 0x02 != 0;
        let ack = tcp_flags & 0x10 != 0;
        if syn && !ack {
            let port_key = PortScanPortKey {
                src_ip: src_addr,
                dst_port,
                _pad: 0,
            };
            if let Some(state_ptr) = PORT_SCAN.get_ptr_mut(&src_addr) {
                let state = unsafe { &mut *state_ptr };
                if now_ns.saturating_sub(state.first_seen) > PORT_SCAN_WINDOW_NS {
                    state.first_seen = now_ns;
                    state.port_count = 1;
                    state.alerted = 0;
                    let _ = PORT_SCAN_PORTS.insert(&port_key, &now_ns, 0);
                } else {
                    let window_ts = state.first_seen;
                    let already_seen = unsafe {
                        PORT_SCAN_PORTS
                            .get(&port_key)
                            .is_some_and(|&seen| seen == window_ts)
                    };
                    if !already_seen {
                        let _ = PORT_SCAN_PORTS.insert(&port_key, &window_ts, 0);
                        state.port_count = state.port_count.saturating_add(1);
                    }
                    if state.port_count > PORT_SCAN_THRESHOLD && state.alerted == 0 {
                        state.alerted = 1;
                        stats_inc_portscan_hits();
                        log_packet(
                            &ctx,
                            src_addr,
                            dst_addr,
                            src_port,
                            dst_port,
                            proto,
                            tcp_flags,
                            ACTION_ALERT,
                            REASON_PORTSCAN,
                            THREAT_SCAN_PORT,
                            total_len,
                        );
                    }
                }
            } else {
                let new_state = PortScanState {
                    first_seen: now_ns,
                    port_count: 1,
                    alerted: 0,
                    _pad: [0; 5],
                };
                let _ = PORT_SCAN.insert(&src_addr, &new_state, 0);
                let _ = PORT_SCAN_PORTS.insert(&port_key, &now_ns, 0);
            }
        }
    }

    // --- SYN FLOOD RATE LIMITING (T10) ---
    if is_module_enabled(CFG_RATE_LIMIT) && proto == 6 {
        let syn = tcp_flags & 0x02 != 0;
        let ack = tcp_flags & 0x10 != 0;

        if syn && !ack {
            // === Cross-CPU global SYN rate alert (advisory only; never blanket-drops) ===
            if record_global_syn_alert(now_ns) {
                log_packet(
                    &ctx,
                    src_addr,
                    dst_addr,
                    src_port,
                    dst_port,
                    proto,
                    tcp_flags,
                    ACTION_ALERT,
                    REASON_RATELIMIT,
                    THREAT_FLOOD_SYN,
                    total_len,
                );
            }

            // === Per-IP SYN rate limiting (catches single-source floods) ===
            if let Some(state) = RATE_LIMIT.get_ptr_mut(&src_addr) {
                let state = unsafe { &mut *state };
                if !consume_syn_token(state, now_ns) {
                    return log_and_return(
                        &ctx,
                        src_addr,
                        dst_addr,
                        src_port,
                        dst_port,
                        proto,
                        tcp_flags,
                        ACTION_DROP,
                        REASON_RATELIMIT,
                        THREAT_FLOOD_SYN,
                        total_len,
                    );
                }
            } else {
                let new_state = RateLimitState {
                    tokens: MAX_TOKENS - 1,
                    _pad: [0; 4],
                    last_update: now_ns,
                };
                let _ = RATE_LIMIT.insert(&src_addr, &new_state, 0);
            }
        }
    }

    // If packet is a first fragment and passed L4 checks, apply fragment policy.
    if is_fragment && is_policy_enabled(CFG_DROP_FRAGMENTS) {
        return log_and_return(
            &ctx,
            src_addr,
            dst_addr,
            src_port,
            dst_port,
            proto,
            tcp_flags,
            ACTION_DROP,
            REASON_MALFORMED,
            THREAT_NONE,
            total_len,
        );
    }

    // Verbose logging for normal pass
    if is_module_enabled(CFG_VERBOSE) {
        log_packet(
            &ctx,
            src_addr,
            dst_addr,
            src_port,
            dst_port,
            proto,
            tcp_flags,
            ACTION_PASS,
            REASON_DEFAULT,
            THREAT_NONE,
            total_len,
        );
    }

    Ok(xdp_action::XDP_PASS)
}

// ============================================================
// IPv6 PROCESSING (with security bypass protection)
// ============================================================

/// Scalar-returning wrapper around `try_xdp_ipv6` so Linux 5.15 verifier never sees
/// a `Result<u32, ()>` `sret` stack slot with an uninitialized payload on the `Err` branch.
#[inline(never)]
fn xdp_ipv6(ctx: &XdpContext, ip_offset: usize) -> u32 {
    match try_xdp_ipv6(ctx, ip_offset) {
        Ok(ret) => ret,
        Err(_) => xdp_action::XDP_ABORTED,
    }
}

/// Process IPv6 packets with extension header chain protection
#[inline(always)]
fn try_xdp_ipv6(ctx: &XdpContext, ip_offset: usize) -> Result<u32, ()> {
    stats_inc_ipv6_seen();

    // Parse IPv6 base header
    let ipv6_hdr: *const Ipv6Hdr = ptr_at(ctx, ip_offset)?;
    let src_addr = unsafe { (*ipv6_hdr).src_addr };
    let dst_addr = unsafe { (*ipv6_hdr).dst_addr };
    let payload_len = u16::from_be(unsafe { (*ipv6_hdr).payload_len });
    let next_header = unsafe { (*ipv6_hdr).next_header };

    // Validate version (fail-closed)
    let version = unsafe { (*ipv6_hdr).version() };
    if version != 6 {
        stats_inc_ipv6_drop();
        return Ok(xdp_action::XDP_DROP);
    }

    let mut src_port = 0u16;
    let mut dst_port = 0u16;
    let mut tcp_flags = 0u8;
    let ext_hdr_count: u8 = 0;

    // --- EXPLICIT IPv6 LPM ALLOWLIST ---
    // Built-in link-local/loopback/multicast whitelist removed (T04):
    // trusted IPv6 hosts/CIDRs must be configured explicitly via ALLOWLIST_IPV6.
    let allow_key = Key::new(128, LpmKeyIpv6 { addr: src_addr });
    if ALLOWLIST_IPV6.get(&allow_key).is_some() {
        stats_inc_ipv6_pass();
        return Ok(xdp_action::XDP_PASS);
    }

    // --- IPv6 WILDCARD BLOCKLIST (BEFORE extension header loop) ---
    // Critical: prevents manually blocked sources from bypassing bans via Fragment header.
    let key_wild_early = FlowKeyIpv6 {
        src_ip: src_addr,
        dst_port: 0,
        proto: 0,
        _pad: 0,
    };
    if let Some(_) = unsafe { BLOCKLIST_IPV6.get(&key_wild_early) } {
        stats_inc_ipv6_drop();
        stats_inc_block_manual();
        return log_ipv6_drop(
            ctx,
            &src_addr,
            &dst_addr,
            src_port,
            dst_port,
            next_header,
            tcp_flags,
            REASON_MANUAL_BLOCK,
            THREAT_BLOCKLIST,
            payload_len,
            ext_hdr_count,
        );
    }

    // --- IPv6 MANUAL & THREAT-FEED CIDR BLOCKLISTS ---
    let cidr_key = Key::new(128, LpmKeyIpv6 { addr: src_addr });
    if MANUAL_CIDR_BLOCKLIST_IPV6.get(&cidr_key).is_some() {
        stats_inc_ipv6_drop();
        stats_inc_block_manual();
        return log_ipv6_drop(
            ctx,
            &src_addr,
            &dst_addr,
            src_port,
            dst_port,
            next_header,
            tcp_flags,
            REASON_MANUAL_BLOCK,
            THREAT_BLOCKLIST,
            payload_len,
            ext_hdr_count,
        );
    }
    if is_module_enabled(CFG_THREAT_FEEDS) && CIDR_BLOCKLIST_IPV6.get(&cidr_key).is_some() {
        stats_inc_ipv6_drop();
        stats_inc_block_cidr();
        return log_ipv6_drop(
            ctx,
            &src_addr,
            &dst_addr,
            src_port,
            dst_port,
            next_header,
            tcp_flags,
            REASON_CIDR_FEED,
            THREAT_BLOCKLIST,
            payload_len,
            ext_hdr_count,
        );
    }


    // --- EXTENSION HEADER HANDLING (R5/T08) ---
    let mut current_nh = next_header;
    let mut l4_offset = ip_offset + Ipv6Hdr::LEN;
    let mut ext_hdr_count = 0u8;
    let mut is_known_l4 = false;
    let mut is_unknown_nh = false;
    let mut ext_hdr_malformed = false;
    let mut frag_seen = false;
    let mut is_non_atomic_frag = false;
    let mut is_non_first_frag = false;

    // Bounded loop: parse up to 4 extension headers.
    for hop_idx in 0..4 {
        match current_nh {
            NEXTHDR_TCP | NEXTHDR_UDP | NEXTHDR_ICMPV6 | NEXTHDR_ESP | NEXTHDR_GRE
            | NEXTHDR_SCTP | NEXTHDR_OSPF | NEXTHDR_ICMP | NEXTHDR_IPIP | NEXTHDR_IPV6
            | NEXTHDR_NONE => {
                is_known_l4 = true;
                break;
            }
            NEXTHDR_FRAGMENT => {
                // Reject nested Fragment headers unconditionally.
                if frag_seen {
                    stats_inc_ipv6_drop();
                    return log_ipv6_drop(
                        ctx,
                        &src_addr,
                        &dst_addr,
                        0,
                        0,
                        current_nh,
                        0,
                        REASON_IPV6_POLICY,
                        THREAT_IPV6_FRAGMENT,
                        payload_len,
                        ext_hdr_count,
                    );
                }
                frag_seen = true;
                let Ok(frag_hdr) = ptr_at::<Ipv6FragHdr>(ctx, l4_offset) else {
                    stats_inc_ipv6_drop();
                    return log_ipv6_drop(
                        ctx,
                        &src_addr,
                        &dst_addr,
                        0,
                        0,
                        current_nh,
                        0,
                        REASON_IPV6_POLICY,
                        THREAT_IPV6_FRAGMENT,
                        payload_len,
                        ext_hdr_count,
                    );
                };
                let frag_next = unsafe { (*frag_hdr).next_header };
                let frag_offset = unsafe { (*frag_hdr).offset() };
                let more_frags = unsafe { (*frag_hdr).more_fragments() };
                l4_offset += Ipv6FragHdr::LEN;
                ext_hdr_count += 1;
                current_nh = frag_next;
                if l4_offset > 1500 {
                    ext_hdr_malformed = true;
                    break;
                }
                if frag_offset == 0 && !more_frags {
                    // RFC 6946 atomic fragment: treat identically to a normal packet.
                    continue;
                }
                is_non_atomic_frag = true;
                if frag_offset > 0 {
                    // Reject TCP offset=1 overlapping fragments.
                    if current_nh == NEXTHDR_TCP && frag_offset == 1 {
                        stats_inc_ipv6_drop();
                        return log_ipv6_drop(
                            ctx,
                            &src_addr,
                            &dst_addr,
                            0,
                            0,
                            current_nh,
                            0,
                            REASON_IPV6_POLICY,
                            THREAT_IPV6_FRAGMENT,
                            payload_len,
                            ext_hdr_count,
                        );
                    }
                    is_non_first_frag = true;
                    break;
                }
                // First fragment (offset=0, M=1): continue loop to parse L4 header.
            }
            NEXTHDR_AUTH => {
                let Ok(ext_hdr) = ptr_at::<Ipv6ExtHdr>(ctx, l4_offset) else {
                    ext_hdr_malformed = true;
                    break;
                };
                current_nh = unsafe { (*ext_hdr).next_header };
                let ext_len = unsafe { (*ext_hdr).hdr_ext_len };
                l4_offset += ((ext_len as usize) + 2) * 4;
                if l4_offset > 1500 || ptr_at::<u8>(ctx, l4_offset.saturating_sub(1)).is_err() {
                    ext_hdr_malformed = true;
                    break;
                }
                ext_hdr_count += 1;
            }
            NEXTHDR_HOP => {
                if hop_idx != 0 {
                    stats_inc_ipv6_drop();
                    return log_ipv6_drop(
                        ctx,
                        &src_addr,
                        &dst_addr,
                        0,
                        0,
                        current_nh,
                        0,
                        REASON_IPV6_POLICY,
                        THREAT_IPV6_HOP_BY_HOP,
                        payload_len,
                        ext_hdr_count,
                    );
                }
                let Ok(ext_hdr) = ptr_at::<Ipv6ExtHdr>(ctx, l4_offset) else {
                    ext_hdr_malformed = true;
                    break;
                };
                current_nh = unsafe { (*ext_hdr).next_header };
                let ext_len = unsafe { (*ext_hdr).hdr_ext_len };
                l4_offset += ((ext_len as usize) + 1) * 8;
                if l4_offset > 1500 || ptr_at::<u8>(ctx, l4_offset.saturating_sub(1)).is_err() {
                    ext_hdr_malformed = true;
                    break;
                }
                ext_hdr_count += 1;
            }
            NEXTHDR_ROUTING => {
                let Ok(rt_hdr) = ptr_at::<Ipv6RoutingHdr>(ctx, l4_offset) else {
                    ext_hdr_malformed = true;
                    break;
                };
                if unsafe { (*rt_hdr).routing_type } == ROUTING_TYPE_0 {
                    stats_inc_ipv6_drop();
                    return log_ipv6_drop(
                        ctx,
                        &src_addr,
                        &dst_addr,
                        0,
                        0,
                        current_nh,
                        0,
                        REASON_IPV6_POLICY,
                        THREAT_IPV6_ROUTING_TYPE0,
                        payload_len,
                        ext_hdr_count,
                    );
                }
                current_nh = unsafe { (*rt_hdr).next_header };
                let ext_len = unsafe { (*rt_hdr).hdr_ext_len };
                l4_offset += ((ext_len as usize) + 1) * 8;
                if l4_offset > 1500 || ptr_at::<u8>(ctx, l4_offset.saturating_sub(1)).is_err() {
                    ext_hdr_malformed = true;
                    break;
                }
                ext_hdr_count += 1;
            }
            NEXTHDR_DEST => {
                let Ok(ext_hdr) = ptr_at::<Ipv6ExtHdr>(ctx, l4_offset) else {
                    ext_hdr_malformed = true;
                    break;
                };
                current_nh = unsafe { (*ext_hdr).next_header };
                let ext_len = unsafe { (*ext_hdr).hdr_ext_len };
                l4_offset += ((ext_len as usize) + 1) * 8;
                if l4_offset > 1500 || ptr_at::<u8>(ctx, l4_offset.saturating_sub(1)).is_err() {
                    ext_hdr_malformed = true;
                    break;
                }
                ext_hdr_count += 1;
            }
            _ => {
                is_unknown_nh = true;
                break;
            }
        }
    }

    // Non-first fragment (no L4 header present): enforce proto-only blocklist, then fragment policy.
    if is_non_first_frag {
        if current_nh != 0 {
            let key_proto_only = FlowKeyIpv6 {
                src_ip: src_addr,
                dst_port: 0,
                proto: current_nh,
                _pad: 0,
            };
            if let Some(_) = unsafe { BLOCKLIST_IPV6.get(&key_proto_only) } {
                stats_inc_ipv6_drop();
                stats_inc_block_manual();
                return log_ipv6_drop(
                    ctx,
                    &src_addr,
                    &dst_addr,
                    0,
                    0,
                    current_nh,
                    0,
                    REASON_MANUAL_BLOCK,
                    THREAT_BLOCKLIST,
                    payload_len,
                    ext_hdr_count,
                );
            }
        }
        if is_policy_enabled(CFG_DROP_FRAGMENTS) {
            stats_inc_ipv6_drop();
            return log_ipv6_drop(
                ctx,
                &src_addr,
                &dst_addr,
                0,
                0,
                current_nh,
                0,
                REASON_IPV6_POLICY,
                THREAT_IPV6_FRAGMENT,
                payload_len,
                ext_hdr_count,
            );
        }
        stats_inc_ipv6_pass();
        return Ok(xdp_action::XDP_PASS);
    }

    if ext_hdr_malformed || (!is_known_l4 && !is_unknown_nh) {
        stats_inc_ipv6_drop();
        return log_ipv6_drop(
            ctx,
            &src_addr,
            &dst_addr,
            0,
            0,
            current_nh,
            0,
            REASON_IPV6_POLICY,
            THREAT_IPV6_EXT_CHAIN,
            payload_len,
            ext_hdr_count,
        );
    }

    if is_unknown_nh {
        if current_nh != 0 {
            let key_proto_only = FlowKeyIpv6 {
                src_ip: src_addr,
                dst_port: 0,
                proto: current_nh,
                _pad: 0,
            };
            if let Some(_) = unsafe { BLOCKLIST_IPV6.get(&key_proto_only) } {
                stats_inc_ipv6_drop();
                stats_inc_block_manual();
                return log_ipv6_drop(
                    ctx,
                    &src_addr,
                    &dst_addr,
                    0,
                    0,
                    current_nh,
                    0,
                    REASON_MANUAL_BLOCK,
                    THREAT_BLOCKLIST,
                    payload_len,
                    ext_hdr_count,
                );
            }
        }
        if is_module_enabled(CFG_DROP_UNKNOWN_IPV6_NEXTHDR) {
            stats_inc_ipv6_drop();
            return log_ipv6_drop(
                ctx,
                &src_addr,
                &dst_addr,
                0,
                0,
                current_nh,
                0,
                REASON_IPV6_POLICY,
                THREAT_IPV6_UNKNOWN_EXT,
                payload_len,
                ext_hdr_count,
            );
        }
        stats_inc_ipv6_pass();
        return Ok(xdp_action::XDP_PASS);
    }

    let next_header = current_nh;
    let trunc_threat = if is_non_atomic_frag {
        THREAT_IPV6_FRAGMENT
    } else {
        THREAT_NONE
    };

    if next_header == NEXTHDR_TCP {
        if l4_offset > 1500 || ptr_at::<u8>(ctx, l4_offset + 19).is_err() {
            stats_inc_ipv6_drop();
            return log_ipv6_drop(
                ctx,
                &src_addr,
                &dst_addr,
                0,
                0,
                next_header,
                0,
                REASON_IPV6_POLICY,
                trunc_threat,
                payload_len,
                ext_hdr_count,
            );
        }
        let Ok(sp) = ptr_at::<u16>(ctx, l4_offset) else {
            stats_inc_ipv6_drop();
            return Ok(xdp_action::XDP_DROP);
        };
        let Ok(dp) = ptr_at::<u16>(ctx, l4_offset + 2) else {
            stats_inc_ipv6_drop();
            return Ok(xdp_action::XDP_DROP);
        };
        let Ok(flags) = ptr_at::<u8>(ctx, l4_offset + 13) else {
            stats_inc_ipv6_drop();
            return Ok(xdp_action::XDP_DROP);
        };
        src_port = u16::from_be(unsafe { *sp });
        dst_port = u16::from_be(unsafe { *dp });
        tcp_flags = unsafe { *flags };
    } else if next_header == NEXTHDR_UDP {
        if l4_offset > 1500 || ptr_at::<u8>(ctx, l4_offset + 7).is_err() {
            stats_inc_ipv6_drop();
            return log_ipv6_drop(
                ctx,
                &src_addr,
                &dst_addr,
                0,
                0,
                next_header,
                0,
                REASON_IPV6_POLICY,
                trunc_threat,
                payload_len,
                ext_hdr_count,
            );
        }
        let Ok(sp) = ptr_at::<u16>(ctx, l4_offset) else {
            stats_inc_ipv6_drop();
            return Ok(xdp_action::XDP_DROP);
        };
        let Ok(dp) = ptr_at::<u16>(ctx, l4_offset + 2) else {
            stats_inc_ipv6_drop();
            return Ok(xdp_action::XDP_DROP);
        };
        src_port = u16::from_be(unsafe { *sp });
        dst_port = u16::from_be(unsafe { *dp });
    } else if next_header == NEXTHDR_SCTP {
        if l4_offset > 1500 || ptr_at::<u8>(ctx, l4_offset + 11).is_err() {
            stats_inc_ipv6_drop();
            return log_ipv6_drop(
                ctx,
                &src_addr,
                &dst_addr,
                0,
                0,
                next_header,
                0,
                REASON_IPV6_POLICY,
                trunc_threat,
                payload_len,
                ext_hdr_count,
            );
        }
        let Ok(sp) = ptr_at::<u16>(ctx, l4_offset) else {
            stats_inc_ipv6_drop();
            return Ok(xdp_action::XDP_DROP);
        };
        let Ok(dp) = ptr_at::<u16>(ctx, l4_offset + 2) else {
            stats_inc_ipv6_drop();
            return Ok(xdp_action::XDP_DROP);
        };
        src_port = u16::from_be(unsafe { *sp });
        dst_port = u16::from_be(unsafe { *dp });
    }

    // --- IPv6 EXACT / PARTIAL BLOCKLIST ---
    let key_exact = FlowKeyIpv6 {
        src_ip: src_addr,
        dst_port,
        proto: next_header,
        _pad: 0,
    };

    if let Some(_) = unsafe { BLOCKLIST_IPV6.get(&key_exact) } {
        stats_inc_ipv6_drop();
        stats_inc_block_manual();
        return log_ipv6_drop(
            ctx,
            &src_addr,
            &dst_addr,
            src_port,
            dst_port,
            next_header,
            tcp_flags,
            REASON_MANUAL_BLOCK,
            THREAT_BLOCKLIST,
            payload_len,
            ext_hdr_count,
        );
    }

    if next_header != 0 {
        let key_proto_only = FlowKeyIpv6 {
            src_ip: src_addr,
            dst_port: 0,
            proto: next_header,
            _pad: 0,
        };
        if let Some(_) = unsafe { BLOCKLIST_IPV6.get(&key_proto_only) } {
            stats_inc_ipv6_drop();
            stats_inc_block_manual();
            return log_ipv6_drop(
                ctx,
                &src_addr,
                &dst_addr,
                src_port,
                dst_port,
                next_header,
                tcp_flags,
                REASON_MANUAL_BLOCK,
                THREAT_BLOCKLIST,
                payload_len,
                ext_hdr_count,
            );
        }
    }

    if dst_port != 0 {
        let key_port_only = FlowKeyIpv6 {
            src_ip: src_addr,
            dst_port,
            proto: 0,
            _pad: 0,
        };
        if let Some(_) = unsafe { BLOCKLIST_IPV6.get(&key_port_only) } {
            stats_inc_ipv6_drop();
            stats_inc_block_manual();
            return log_ipv6_drop(
                ctx,
                &src_addr,
                &dst_addr,
                src_port,
                dst_port,
                next_header,
                tcp_flags,
                REASON_MANUAL_BLOCK,
                THREAT_BLOCKLIST,
                payload_len,
                ext_hdr_count,
            );
        }
    }

    // XDP is stateless for IPv6 as well.

    // --- TCP SCAN DETECTION for IPv6 ---
    if is_module_enabled(CFG_SCAN_DETECT) && next_header == NEXTHDR_TCP {
        let fin = tcp_flags & 0x01 != 0;
        let syn = tcp_flags & 0x02 != 0;
        let psh = tcp_flags & 0x08 != 0;
        let urg = tcp_flags & 0x20 != 0;

        // Xmas Tree
        if fin && urg && psh {
            stats_inc_ipv6_drop();
            return log_ipv6_drop(
                ctx,
                &src_addr,
                &dst_addr,
                src_port,
                dst_port,
                next_header,
                tcp_flags,
                REASON_TCP_ANOMALY,
                THREAT_SCAN_XMAS,
                payload_len,
                ext_hdr_count,
            );
        }

        // Null Scan
        if tcp_flags == 0 {
            stats_inc_ipv6_drop();
            return log_ipv6_drop(
                ctx,
                &src_addr,
                &dst_addr,
                src_port,
                dst_port,
                next_header,
                tcp_flags,
                REASON_TCP_ANOMALY,
                THREAT_SCAN_NULL,
                payload_len,
                ext_hdr_count,
            );
        }

        // SYN+FIN
        if syn && fin {
            stats_inc_ipv6_drop();
            return log_ipv6_drop(
                ctx,
                &src_addr,
                &dst_addr,
                src_port,
                dst_port,
                next_header,
                tcp_flags,
                REASON_TCP_ANOMALY,
                THREAT_SCAN_SYNFIN,
                payload_len,
                ext_hdr_count,
            );
        }
    }

    // --- INGRESS PORT SCAN DETECTION for IPv6 (detect-only, collision-free, T09) ---
    if is_module_enabled(CFG_PORT_SCAN) && next_header == NEXTHDR_TCP {
        let syn = tcp_flags & 0x02 != 0;
        let ack = tcp_flags & 0x10 != 0;
        if syn && !ack {
            let now_ns = unsafe { aya_ebpf::helpers::bpf_ktime_get_ns() };
            let port_key = PortScanPortKeyIpv6 {
                src_ip: src_addr,
                dst_port,
                _pad: 0,
            };
            if let Some(state_ptr) = PORT_SCAN_IPV6.get_ptr_mut(&src_addr) {
                let state = unsafe { &mut *state_ptr };
                if now_ns.saturating_sub(state.first_seen) > PORT_SCAN_WINDOW_NS {
                    state.first_seen = now_ns;
                    state.port_count = 1;
                    state.alerted = 0;
                    let _ = PORT_SCAN_PORTS_IPV6.insert(&port_key, &now_ns, 0);
                } else {
                    let window_ts = state.first_seen;
                    let already_seen = unsafe {
                        PORT_SCAN_PORTS_IPV6
                            .get(&port_key)
                            .is_some_and(|&seen| seen == window_ts)
                    };
                    if !already_seen {
                        let _ = PORT_SCAN_PORTS_IPV6.insert(&port_key, &window_ts, 0);
                        state.port_count = state.port_count.saturating_add(1);
                    }
                    if state.port_count > PORT_SCAN_THRESHOLD && state.alerted == 0 {
                        state.alerted = 1;
                        stats_inc_portscan_hits();
                        log_ipv6_alert(
                            &src_addr,
                            &dst_addr,
                            src_port,
                            dst_port,
                            next_header,
                            tcp_flags,
                            REASON_PORTSCAN,
                            THREAT_SCAN_PORT,
                            payload_len,
                            ext_hdr_count,
                        );
                    }
                }
            } else {
                let new_state = PortScanState {
                    first_seen: now_ns,
                    port_count: 1,
                    alerted: 0,
                    _pad: [0; 5],
                };
                let _ = PORT_SCAN_IPV6.insert(&src_addr, &new_state, 0);
                let _ = PORT_SCAN_PORTS_IPV6.insert(&port_key, &now_ns, 0);
            }
        }
    }

    // --- SYN FLOOD RATE LIMITING for IPv6 (T10 parity with IPv4) ---
    if is_module_enabled(CFG_RATE_LIMIT) && next_header == NEXTHDR_TCP {
        let syn = tcp_flags & 0x02 != 0;
        let ack = tcp_flags & 0x10 != 0;
        if syn && !ack {
            let now_ns = unsafe { aya_ebpf::helpers::bpf_ktime_get_ns() };
            if record_global_syn_alert(now_ns) {
                log_ipv6_alert(
                    &src_addr,
                    &dst_addr,
                    src_port,
                    dst_port,
                    next_header,
                    tcp_flags,
                    REASON_RATELIMIT,
                    THREAT_FLOOD_SYN,
                    payload_len,
                    ext_hdr_count,
                );
            }

            if let Some(state) = RATE_LIMIT_IPV6.get_ptr_mut(&src_addr) {
                let state = unsafe { &mut *state };
                if !consume_syn_token(state, now_ns) {
                    stats_inc_ipv6_drop();
                    return log_ipv6_drop(
                        ctx,
                        &src_addr,
                        &dst_addr,
                        src_port,
                        dst_port,
                        next_header,
                        tcp_flags,
                        REASON_RATELIMIT,
                        THREAT_FLOOD_SYN,
                        payload_len,
                        ext_hdr_count,
                    );
                }
            } else {
                let new_state = RateLimitState {
                    tokens: MAX_TOKENS - 1,
                    _pad: [0; 4],
                    last_update: now_ns,
                };
                let _ = RATE_LIMIT_IPV6.insert(&src_addr, &new_state, 0);
            }
        }
    }

    if is_non_atomic_frag && is_policy_enabled(CFG_DROP_FRAGMENTS) {
        stats_inc_ipv6_drop();
        return log_ipv6_drop(
            ctx,
            &src_addr,
            &dst_addr,
            src_port,
            dst_port,
            next_header,
            tcp_flags,
            REASON_IPV6_POLICY,
            THREAT_IPV6_FRAGMENT,
            payload_len,
            ext_hdr_count,
        );
    }

    stats_inc_ipv6_pass();
    Ok(xdp_action::XDP_PASS)
}

/// Log IPv6 alert event without dropping the packet (T09 detect-only port scan).
#[inline(always)]
#[allow(clippy::too_many_arguments)]
fn log_ipv6_alert(
    src_ip: &[u8; 16],
    dst_ip: &[u8; 16],
    src_port: u16,
    dst_port: u16,
    proto: u8,
    tcp_flags: u8,
    reason: u8,
    threat_type: u8,
    packet_len: u16,
    ext_hdr_count: u8,
) {
    let log = PacketLogIpv6 {
        src_ip: *src_ip,
        dst_ip: *dst_ip,
        src_port,
        dst_port,
        proto,
        tcp_flags,
        action: ACTION_ALERT,
        reason,
        threat_type,
        hook: HOOK_XDP,
        packet_len,
        ext_hdr_count,
        _pad: [0u8; 3],
    };
    if EVENTS_IPV6.output(&log, 0).is_ok() {
        stats_inc_event_ok();
    } else {
        stats_inc_event_fail();
    }
}

/// Log IPv6 drop event and return XDP_DROP
#[inline(always)]
fn log_ipv6_drop(
    _ctx: &XdpContext,
    src_ip: &[u8; 16],
    dst_ip: &[u8; 16],
    src_port: u16,
    dst_port: u16,
    proto: u8,
    tcp_flags: u8,
    reason: u8,
    threat_type: u8,
    packet_len: u16,
    ext_hdr_count: u8,
) -> Result<u32, ()> {
    let log = PacketLogIpv6 {
        src_ip: *src_ip,
        dst_ip: *dst_ip,
        src_port,
        dst_port,
        proto,
        tcp_flags,
        action: ACTION_DROP,
        reason,
        threat_type,
        hook: HOOK_XDP,
        packet_len,
        ext_hdr_count,
        _pad: [0u8; 3],
    };
    if EVENTS_IPV6.output(&log, 0).is_ok() {
        stats_inc_event_ok();
    } else {
        stats_inc_event_fail();
    }
    Ok(xdp_action::XDP_DROP)
}

// ============================================================
// LOGGING HELPERS
// ============================================================

#[inline(always)]
fn log_packet(
    _ctx: &XdpContext,
    src_ip: u32,
    dst_ip: u32,
    src_port: u16,
    dst_port: u16,
    proto: u8,
    tcp_flags: u8,
    action: u8,
    reason: u8,
    threat_type: u8,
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
        action,
        reason,
        threat_type,
        hook: HOOK_XDP,
        packet_len,
        _pad: [0; 4],
        timestamp,
    };
    if EVENTS.output(&log_entry, 0).is_ok() {
        stats_inc_event_ok();
    } else {
        stats_inc_event_fail();
    }
}

fn log_and_return(
    _ctx: &XdpContext,
    src_ip: u32,
    dst_ip: u32,
    src_port: u16,
    dst_port: u16,
    proto: u8,
    tcp_flags: u8,
    action: u8,
    reason: u8,
    threat_type: u8,
    packet_len: u16,
) -> Result<u32, ()> {
    let timestamp = unsafe { aya_ebpf::helpers::bpf_ktime_get_ns() };

    let log_entry = PacketLog {
        src_ip,
        dst_ip,
        src_port,
        dst_port,
        proto,
        tcp_flags,
        action,
        reason,
        threat_type,
        hook: HOOK_XDP,
        packet_len,
        _pad: [0; 4],
        timestamp,
    };
    if EVENTS.output(&log_entry, 0).is_ok() {
        stats_inc_event_ok();
    } else {
        stats_inc_event_fail();
    }

    if action == ACTION_DROP {
        Ok(xdp_action::XDP_DROP)
    } else {
        Ok(xdp_action::XDP_PASS)
    }
}

#[cfg(not(test))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    unsafe { core::hint::unreachable_unchecked() }
}
