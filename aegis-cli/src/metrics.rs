//! Aegis REST API + Prometheus Metrics Server
//!
//! Unified HTTP server on localhost:9100 serving:
//!   - GET  /metrics         — Prometheus text exposition
//!   - GET  /health          — health check
//!   - GET  /api/stats       — JSON firewall statistics
//!   - GET  /api/blocklist   — JSON blocked IPs
//!   - GET  /api/config      — current YAML config
//!   - GET  /api/feeds       — feed cache metadata
//!   - GET  /api/geo/:ip     — GeoIP lookup
//!   - POST /api/block       — add IP to blocklist (auth required)
//!   - POST /api/unblock     — remove IP from blocklist (auth required)
//!   - GET  /                — embedded web dashboard

use serde::Deserialize;
use std::fmt::Write;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::{RwLock, Semaphore};

use aegis_common::{LpmKeyIpv4, LpmKeyIpv6, Stats};
use aya::maps::lpm_trie::Key;

use crate::config::{self, RuleTarget};
use crate::dashboard;
pub use crate::map_manager::SharedHandles;
use crate::map_manager::BLOCK_TAG_DYNAMIC;

/// Default bind address (localhost only — security)
const DEFAULT_ADDR: &str = "127.0.0.1:9100";

/// Maximum concurrent HTTP connections to prevent FD exhaustion.
const MAX_CONCURRENT_CONNS: usize = 64;

/// Maximum total HTTP request size (headers + body).
const MAX_REQUEST_BYTES: usize = 8192;

#[cfg(test)]
#[derive(Deserialize)]
struct IpRequest {
    ip: String,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum PortInput {
    Num(u16),
    Str(String),
}

#[derive(Deserialize)]
#[serde(untagged)]
enum ProtoInput {
    Num(u8),
    Str(String),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BlockRuleRequest {
    ip: String,
    #[serde(default)]
    port: Option<PortInput>,
    #[serde(default)]
    proto: Option<ProtoInput>,
}

// ── Cached Stats (1s TTL) ───────────────────────────────────────────────

struct CachedStats {
    stats: Option<Stats>,
    blocklist_count: u64,
    updated_at: Instant,
}

impl CachedStats {
    fn new() -> Self {
        Self {
            stats: None,
            blocklist_count: 0,
            updated_at: Instant::now() - Duration::from_secs(10),
        }
    }

    fn is_stale(&self) -> bool {
        self.updated_at.elapsed() > Duration::from_secs(1)
    }

    fn refresh(&mut self, handles: &SharedHandles) {
        self.stats = read_bpf_stats_shared(handles);
        self.blocklist_count = read_blocklist_count_shared(handles);
        self.updated_at = Instant::now();
    }
}

// ── BPF Map Readers (via pre-opened handles) ───────────────────────────

fn read_bpf_stats_shared(handles: &SharedHandles) -> Option<Stats> {
    let array = handles.stats.lock().ok()?;
    let values = array.get(&0, 0).ok()?;
    let mut total = Stats::default();
    for stat in values.iter() {
        total.pkts_seen += stat.pkts_seen;
        total.pkts_drop += stat.pkts_drop;
        total.pkts_pass += stat.pkts_pass;
        total.events_ok += stat.events_ok;
        total.events_fail += stat.events_fail;
        total.ipv6_seen += stat.ipv6_seen;
        total.ipv6_pass += stat.ipv6_pass;
        total.ipv6_drop += stat.ipv6_drop;
        total.block_manual += stat.block_manual;
        total.block_cidr += stat.block_cidr;
        total.portscan_hits += stat.portscan_hits;
        total.xdp_exec_time_sum_ns += stat.xdp_exec_time_sum_ns;
        if stat.xdp_exec_time_max_ns > total.xdp_exec_time_max_ns {
            total.xdp_exec_time_max_ns = stat.xdp_exec_time_max_ns;
        }
    }
    Some(total)
}

fn read_blocklist_count_shared(handles: &SharedHandles) -> u64 {
    let v4 = handles
        .blocklist
        .lock()
        .map(|hm| hm.keys().count() as u64)
        .unwrap_or(0);
    let v6 = handles
        .blocklist_v6
        .lock()
        .map(|hm| hm.keys().count() as u64)
        .unwrap_or(0);
    let c4 = handles
        .manual_cidr_blocklist
        .as_ref()
        .and_then(|m| m.lock().ok())
        .map(|t| t.iter().filter_map(|r| r.ok()).count() as u64)
        .unwrap_or(0);
    let c6 = handles
        .manual_cidr_blocklist_v6
        .as_ref()
        .and_then(|m| m.lock().ok())
        .map(|t| t.iter().filter_map(|r| r.ok()).count() as u64)
        .unwrap_or(0);
    v4 + v6 + c4 + c6
}

fn read_blocklist_ips_shared(handles: &SharedHandles) -> Vec<String> {
    let mut out = Vec::new();
    if let Ok(hm) = handles.blocklist.lock() {
        out.extend(
            hm.keys()
                .filter_map(|k| k.ok())
                .map(|k| Ipv4Addr::from(u32::from_be(k.src_ip)).to_string()),
        );
    }
    if let Ok(hm6) = handles.blocklist_v6.lock() {
        out.extend(
            hm6.keys()
                .filter_map(|k| k.ok())
                .map(|k| Ipv6Addr::from(k.src_ip).to_string()),
        );
    }
    out
}

fn read_blocklist_cidrs_shared(handles: &SharedHandles) -> Vec<String> {
    let mut out = Vec::new();
    if let Some(ref arc) = handles.manual_cidr_blocklist {
        if let Ok(trie) = arc.lock() {
            for (key, _tag) in trie.iter().flatten() {
                let addr = Ipv4Addr::from(key.data().addr);
                out.push(format!("{addr}/{}", key.prefix_len()));
            }
        }
    }
    if let Some(ref arc) = handles.manual_cidr_blocklist_v6 {
        if let Ok(trie) = arc.lock() {
            for (key, _tag) in trie.iter().flatten() {
                let addr = Ipv6Addr::from(key.data().addr);
                out.push(format!("{addr}/{}", key.prefix_len()));
            }
        }
    }
    out.sort();
    out
}

// ── Softnet / NAPI Stats Reader ─────────────────────────────────────────

struct SoftnetStats {
    processed: u64,
    dropped: u64,
    time_squeeze: u64,
    backlog_len: u64,
}

fn read_softnet_stats() -> Option<SoftnetStats> {
    let content = std::fs::read_to_string("/proc/net/softnet_stat").ok()?;
    let mut total = SoftnetStats {
        processed: 0,
        dropped: 0,
        time_squeeze: 0,
        backlog_len: 0,
    };

    for line in content.lines() {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() >= 3 {
            total.processed += u64::from_str_radix(cols[0], 16).unwrap_or(0);
            total.dropped += u64::from_str_radix(cols[1], 16).unwrap_or(0);
            total.time_squeeze += u64::from_str_radix(cols[2], 16).unwrap_or(0);
        }
        if cols.len() > 11 {
            total.backlog_len += u64::from_str_radix(cols[11], 16).unwrap_or(0);
        }
    }

    Some(total)
}

// ── Prometheus Renderer ─────────────────────────────────────────────────

fn render_prometheus(stats: &Option<Stats>, blocklist_count: u64) -> String {
    let mut buf = String::with_capacity(2048);

    if let Some(s) = stats {
        let _ = writeln!(buf, "# HELP aegis_packets_seen_total Total packets seen");
        let _ = writeln!(buf, "# TYPE aegis_packets_seen_total counter");
        let _ = writeln!(buf, "aegis_packets_seen_total {}", s.pkts_seen);

        let _ = writeln!(buf, "# HELP aegis_packets_drop_total Total packets dropped");
        let _ = writeln!(buf, "# TYPE aegis_packets_drop_total counter");
        let _ = writeln!(buf, "aegis_packets_drop_total {}", s.pkts_drop);

        let _ = writeln!(buf, "# HELP aegis_packets_pass_total Total packets passed");
        let _ = writeln!(buf, "# TYPE aegis_packets_pass_total counter");
        let _ = writeln!(buf, "aegis_packets_pass_total {}", s.pkts_pass);

        let _ = writeln!(
            buf,
            "# HELP aegis_ipv6_packets_seen_total Total IPv6 packets seen"
        );
        let _ = writeln!(buf, "# TYPE aegis_ipv6_packets_seen_total counter");
        let _ = writeln!(buf, "aegis_ipv6_packets_seen_total {}", s.ipv6_seen);

        let _ = writeln!(
            buf,
            "# HELP aegis_ipv6_packets_pass_total Total IPv6 packets passed"
        );
        let _ = writeln!(buf, "# TYPE aegis_ipv6_packets_pass_total counter");
        let _ = writeln!(buf, "aegis_ipv6_packets_pass_total {}", s.ipv6_pass);

        let _ = writeln!(
            buf,
            "# HELP aegis_ipv6_packets_drop_total Total IPv6 packets dropped"
        );
        let _ = writeln!(buf, "# TYPE aegis_ipv6_packets_drop_total counter");
        let _ = writeln!(buf, "aegis_ipv6_packets_drop_total {}", s.ipv6_drop);

        let _ = writeln!(buf, "# HELP aegis_block_manual_total Manual block hits");
        let _ = writeln!(buf, "# TYPE aegis_block_manual_total counter");
        let _ = writeln!(buf, "aegis_block_manual_total {}", s.block_manual);

        let _ = writeln!(buf, "# HELP aegis_block_cidr_total CIDR feed block hits");
        let _ = writeln!(buf, "# TYPE aegis_block_cidr_total counter");
        let _ = writeln!(buf, "aegis_block_cidr_total {}", s.block_cidr);

        let _ = writeln!(buf, "# HELP aegis_portscan_hits_total Port scan detections");
        let _ = writeln!(buf, "# TYPE aegis_portscan_hits_total counter");
        let _ = writeln!(buf, "aegis_portscan_hits_total {}", s.portscan_hits);

        let _ = writeln!(
            buf,
            "# HELP aegis_events_ok_total BPF events successfully sent to userspace"
        );
        let _ = writeln!(buf, "# TYPE aegis_events_ok_total counter");
        let _ = writeln!(buf, "aegis_events_ok_total {}", s.events_ok);

        let _ = writeln!(
            buf,
            "# HELP aegis_events_fail_total BPF events dropped due to RingBuffer overflow"
        );
        let _ = writeln!(buf, "# TYPE aegis_events_fail_total counter");
        let _ = writeln!(buf, "aegis_events_fail_total {}", s.events_fail);

        let _ = writeln!(
            buf,
            "# HELP aegis_xdp_exec_time_sum_ns Sum of measured XDP program execution time in nanoseconds"
        );
        let _ = writeln!(buf, "# TYPE aegis_xdp_exec_time_sum_ns counter");
        let _ = writeln!(buf, "aegis_xdp_exec_time_sum_ns {}", s.xdp_exec_time_sum_ns);

        let _ = writeln!(
            buf,
            "# HELP aegis_xdp_exec_time_max_ns Maximum measured XDP program execution time in nanoseconds"
        );
        let _ = writeln!(buf, "# TYPE aegis_xdp_exec_time_max_ns gauge");
        let _ = writeln!(buf, "aegis_xdp_exec_time_max_ns {}", s.xdp_exec_time_max_ns);
    } else {
        let _ = writeln!(buf, "# aegis: BPF maps not available (is aegis running?)");
    }

    let _ = writeln!(buf, "# HELP aegis_blocklist_entries Current blocklist size");
    let _ = writeln!(buf, "# TYPE aegis_blocklist_entries gauge");
    let _ = writeln!(buf, "aegis_blocklist_entries {}", blocklist_count);

    let _ = writeln!(buf, "# HELP aegis_up Aegis firewall running (1 = up)");
    let _ = writeln!(buf, "# TYPE aegis_up gauge");
    let _ = writeln!(buf, "aegis_up {}", if stats.is_some() { 1 } else { 0 });

    if let Some(softnet) = read_softnet_stats() {
        let _ = writeln!(
            buf,
            "# HELP aegis_softnet_processed_total Packets processed via NAPI"
        );
        let _ = writeln!(buf, "# TYPE aegis_softnet_processed_total counter");
        let _ = writeln!(buf, "aegis_softnet_processed_total {}", softnet.processed);

        let _ = writeln!(
            buf,
            "# HELP aegis_softnet_dropped_total Packets dropped (full backlog)"
        );
        let _ = writeln!(buf, "# TYPE aegis_softnet_dropped_total counter");
        let _ = writeln!(buf, "aegis_softnet_dropped_total {}", softnet.dropped);
    }

    buf
}

// ── JSON Renderers (serde_json — zero injection) ────────────────────────

fn json_stats(stats: &Option<Stats>, blocklist_count: u64) -> String {
    match stats {
        Some(s) => {
            let avg_ns = s.xdp_exec_time_sum_ns.checked_div(s.pkts_seen).unwrap_or(0);
            serde_json::json!({
                "up": true,
                "packets": {
                    "seen": s.pkts_seen,
                    "drop": s.pkts_drop,
                    "pass": s.pkts_pass,
                },
                "ipv6": {
                    "seen": s.ipv6_seen,
                    "drop": s.ipv6_drop,
                    "pass": s.ipv6_pass,
                },
                "blocks": {
                    "manual": s.block_manual,
                    "cidr_feed": s.block_cidr,
                },
                "portscan_hits": s.portscan_hits,
                "events": {
                    "ok": s.events_ok,
                    "fail": s.events_fail,
                },
                "blocklist_entries": blocklist_count,
                "xdp_execution_time": {
                    "avg_ns": avg_ns,
                    "max_ns": s.xdp_exec_time_max_ns,
                },
            })
            .to_string()
        }
        None => serde_json::json!({
            "up": false,
            "error": "BPF maps not available",
        })
        .to_string(),
    }
}

fn json_blocklist(handles: &SharedHandles) -> String {
    let ips = read_blocklist_ips_shared(handles);
    let cidrs = read_blocklist_cidrs_shared(handles);
    serde_json::json!({
        "count": ips.len() + cidrs.len(),
        "ips": ips,
        "cidrs": cidrs,
    })
    .to_string()
}

fn json_config() -> String {
    let path = "aegis.yaml";
    match std::fs::read_to_string(path) {
        Ok(content) => serde_json::json!({
            "path": path,
            "content": content,
        })
        .to_string(),
        Err(e) => serde_json::json!({
            "error": e.to_string(),
        })
        .to_string(),
    }
}

fn json_feeds() -> String {
    let cache_dir = crate::feeds::cache_dir();
    let mut feeds = Vec::new();

    if let Ok(entries) = std::fs::read_dir(&cache_dir) {
        for entry in entries.flatten() {
            if let Some(name) = entry.file_name().to_str() {
                let size = entry.metadata().map(|m| m.len()).unwrap_or(0);
                let modified = entry
                    .metadata()
                    .ok()
                    .and_then(|m| m.modified().ok())
                    .and_then(|t| t.elapsed().ok())
                    .map(|d| d.as_secs())
                    .unwrap_or(0);
                feeds.push(serde_json::json!({
                    "name": name,
                    "size_bytes": size,
                    "age_secs": modified,
                }));
            }
        }
    }

    serde_json::json!({
        "cache_dir": cache_dir.display().to_string(),
        "feeds": feeds,
    })
    .to_string()
}

fn json_geo(ip_str: &str, geo_db: &crate::geo::SharedGeoLookup) -> String {
    let ip: IpAddr = match ip_str.parse() {
        Ok(ip) => ip,
        Err(_) => {
            return serde_json::json!({
                "error": format!("invalid IP: {}", ip_str),
            })
            .to_string();
        }
    };

    match geo_db {
        Some(g) => match g.lookup(ip) {
            Some(result) => serde_json::json!({
                "ip": ip_str,
                "country": result.country_code,
                "city": result.city,
            })
            .to_string(),
            None => serde_json::json!({
                "ip": ip_str,
                "error": "not found in GeoIP database",
            })
            .to_string(),
        },
        None => serde_json::json!({
            "error": "GeoIP database not available",
        })
        .to_string(),
    }
}

// ── Block / Unblock via BPF Map ─────────────────────────────────────────

fn block_rule(handles: &SharedHandles, rule: &config::ParsedFlowRule) -> (u16, String) {
    if rule.target.is_protected_manual_target() {
        return (
            400,
            serde_json::json!({ "error": "refusing to block unspecified, loopback, or broadcast target" })
                .to_string(),
        );
    }

    let result: Result<(), (u16, String)> = match rule.target {
        RuleTarget::V4Host(_) => {
            let key = rule.to_v4_flow_key().expect("V4Host");
            handles
                .blocklist
                .lock()
                .map_err(|e| (500, format!("BLOCKLIST lock error: {e}")))
                .and_then(|mut hm| {
                    hm.insert(key, BLOCK_TAG_DYNAMIC, 0)
                        .map_err(|e| (500, format!("insert failed: {e}")))
                })
        }
        RuleTarget::V6Host(_) => {
            let key = rule.to_v6_flow_key().expect("V6Host");
            handles
                .blocklist_v6
                .lock()
                .map_err(|e| (500, format!("BLOCKLIST_IPV6 lock error: {e}")))
                .and_then(|mut hm| {
                    hm.insert(key, BLOCK_TAG_DYNAMIC, 0)
                        .map_err(|e| (500, format!("insert failed: {e}")))
                })
        }
        RuleTarget::V4Cidr { addr, prefix } => match handles.manual_cidr_blocklist.as_ref() {
            Some(arc) => {
                let key = Key::new(
                    u32::from(prefix),
                    LpmKeyIpv4 {
                        addr: addr.octets(),
                    },
                );
                arc.lock()
                    .map_err(|e| (500, format!("MANUAL_CIDR_BLOCKLIST lock error: {e}")))
                    .and_then(|mut trie| {
                        trie.insert(&key, BLOCK_TAG_DYNAMIC, 0)
                            .map_err(|e| (500, format!("insert failed: {e}")))
                    })
            }
            None => Err((503, "MANUAL_CIDR_BLOCKLIST map unavailable".to_string())),
        },
        RuleTarget::V6Cidr { addr, prefix } => match handles.manual_cidr_blocklist_v6.as_ref() {
            Some(arc) => {
                let key = Key::new(
                    u32::from(prefix),
                    LpmKeyIpv6 {
                        addr: addr.octets(),
                    },
                );
                arc.lock()
                    .map_err(|e| (500, format!("MANUAL_CIDR_BLOCKLIST_IPV6 lock error: {e}")))
                    .and_then(|mut trie| {
                        trie.insert(&key, BLOCK_TAG_DYNAMIC, 0)
                            .map_err(|e| (500, format!("insert failed: {e}")))
                    })
            }
            None => Err((
                503,
                "MANUAL_CIDR_BLOCKLIST_IPV6 map unavailable".to_string(),
            )),
        },
    };

    match result {
        Ok(()) => (
            200,
            serde_json::json!({
                "ok": true,
                "blocked": rule.target.to_string(),
                "port": rule.dst_port,
                "proto": rule.proto,
            })
            .to_string(),
        ),
        Err((status, msg)) => (status, serde_json::json!({ "error": msg }).to_string()),
    }
}

fn unblock_rule(handles: &SharedHandles, rule: &config::ParsedFlowRule) -> (u16, String) {
    let result: Result<(), (u16, String)> = match rule.target {
        RuleTarget::V4Host(_) => {
            let key = rule.to_v4_flow_key().expect("V4Host");
            handles
                .blocklist
                .lock()
                .map_err(|e| (500, format!("BLOCKLIST lock error: {e}")))
                .and_then(|mut hm| {
                    hm.remove(&key)
                        .map_err(|e| (500, format!("remove failed: {e}")))
                })
        }
        RuleTarget::V6Host(_) => {
            let key = rule.to_v6_flow_key().expect("V6Host");
            handles
                .blocklist_v6
                .lock()
                .map_err(|e| (500, format!("BLOCKLIST_IPV6 lock error: {e}")))
                .and_then(|mut hm| {
                    hm.remove(&key)
                        .map_err(|e| (500, format!("remove failed: {e}")))
                })
        }
        RuleTarget::V4Cidr { addr, prefix } => match handles.manual_cidr_blocklist.as_ref() {
            Some(arc) => {
                let key = Key::new(
                    u32::from(prefix),
                    LpmKeyIpv4 {
                        addr: addr.octets(),
                    },
                );
                arc.lock()
                    .map_err(|e| (500, format!("MANUAL_CIDR_BLOCKLIST lock error: {e}")))
                    .and_then(|mut trie| {
                        trie.remove(&key)
                            .map_err(|e| (500, format!("remove failed: {e}")))
                    })
            }
            None => Err((503, "MANUAL_CIDR_BLOCKLIST map unavailable".to_string())),
        },
        RuleTarget::V6Cidr { addr, prefix } => match handles.manual_cidr_blocklist_v6.as_ref() {
            Some(arc) => {
                let key = Key::new(
                    u32::from(prefix),
                    LpmKeyIpv6 {
                        addr: addr.octets(),
                    },
                );
                arc.lock()
                    .map_err(|e| (500, format!("MANUAL_CIDR_BLOCKLIST_IPV6 lock error: {e}")))
                    .and_then(|mut trie| {
                        trie.remove(&key)
                            .map_err(|e| (500, format!("remove failed: {e}")))
                    })
            }
            None => Err((
                503,
                "MANUAL_CIDR_BLOCKLIST_IPV6 map unavailable".to_string(),
            )),
        },
    };

    match result {
        Ok(()) => (
            200,
            serde_json::json!({
                "ok": true,
                "unblocked": rule.target.to_string(),
                "port": rule.dst_port,
                "proto": rule.proto,
            })
            .to_string(),
        ),
        Err((status, msg)) => (status, serde_json::json!({ "error": msg }).to_string()),
    }
}

// ── RBAC Check for Map Updates ──────────────────────────────────────────

/// Lookup a header strictly in the HTTP header section (never scans the body).
fn header_value<'a>(headers_section: &'a str, name: &str) -> Option<&'a str> {
    headers_section.lines().skip(1).find_map(|line| {
        let (key, value) = line.split_once(':')?;
        key.trim()
            .eq_ignore_ascii_case(name)
            .then_some(value.trim())
    })
}

fn constant_time_eq(provided: &[u8], expected: &[u8]) -> bool {
    if provided.len() != expected.len() {
        return false;
    }

    let mut diff = 0u8;
    for (a, b) in provided.iter().zip(expected.iter()) {
        diff |= a ^ b;
    }
    diff == 0
}

fn check_map_write_auth(headers_section: &str, expected_token: Option<&str>) -> bool {
    // Write endpoints fail closed: a pre-loaded token plus an explicit role is required.
    let Some(expected) = expected_token.filter(|t| !t.is_empty()) else {
        return false;
    };

    let Some(provided) = header_value(headers_section, "X-Aegis-Token") else {
        return false;
    };
    if !constant_time_eq(provided.as_bytes(), expected.as_bytes()) {
        return false;
    }

    matches!(
        header_value(headers_section, "X-Aegis-Role"),
        Some("admin") | Some("map-writer")
    )
}

#[cfg(test)]
fn parse_ip_body(body: &str) -> Option<String> {
    serde_json::from_str::<IpRequest>(body)
        .ok()
        .map(|req| req.ip)
}

fn parse_block_rule_body(body: &str) -> Result<config::ParsedFlowRule, String> {
    let req: BlockRuleRequest =
        serde_json::from_str(body).map_err(|e| format!("invalid JSON rule body: {e}"))?;
    let port_str = req.port.map(|p| match p {
        PortInput::Num(n) => n.to_string(),
        PortInput::Str(s) => s,
    });
    let proto_str = req.proto.map(|p| match p {
        ProtoInput::Num(n) => n.to_string(),
        ProtoInput::Str(s) => s,
    });
    config::parse_flow_rule_parts(&req.ip, port_str.as_deref(), proto_str.as_deref())
        .map_err(|e| e.to_string())
}

fn parse_history_minutes(query: Option<&str>) -> Option<u64> {
    let q = query?;
    for pair in q.split('&') {
        if let Some(val) = pair.strip_prefix("minutes=") {
            return val.parse::<u64>().ok().filter(|&m| m > 0);
        }
    }
    None
}

// ── HTTP Response Helpers ───────────────────────────────────────────────

/// Strict `Host` header validation defending all GET and POST endpoints against DNS rebinding (T14).
fn validate_host_header(
    headers_section: &str,
    bound_addr: SocketAddr,
) -> Result<(), (u16, &'static str)> {
    let hosts: Vec<&str> = headers_section
        .lines()
        .skip(1)
        .filter_map(|line| {
            let (key, value) = line.split_once(':')?;
            key.trim().eq_ignore_ascii_case("host").then_some(value)
        })
        .collect();
    if hosts.len() != 1 {
        return Err((400, "missing or duplicate Host header"));
    }

    let raw = hosts[0].trim();
    if raw.is_empty()
        || raw
            .chars()
            .any(|c| c.is_whitespace() || matches!(c, '@' | '/' | '\\'))
    {
        return Err((400, "invalid Host header"));
    }

    let (host, opt_port) = if let Some(rest) = raw.strip_prefix('[') {
        let Some((ip_part, after)) = rest.split_once(']') else {
            return Err((400, "invalid Host header"));
        };
        let port = if after.is_empty() {
            None
        } else if let Some(p) = after.strip_prefix(':') {
            Some(p)
        } else {
            return Err((400, "invalid Host header"));
        };
        let parsed_ip: std::net::Ipv6Addr =
            ip_part.parse().map_err(|_| (400, "invalid Host header"))?;
        let allowed_ip =
            parsed_ip.is_loopback() || matches!(bound_addr.ip(), IpAddr::V6(b) if b == parsed_ip);
        if !allowed_ip {
            return Err((403, "forbidden host"));
        }
        (ip_part, port)
    } else if let Some((h, p)) = raw.split_once(':') {
        if p.contains(':') {
            return Err((400, "invalid Host header"));
        }
        (h, Some(p))
    } else {
        (raw, None)
    };

    if !raw.starts_with('[') {
        let allowed_host = host.eq_ignore_ascii_case("localhost")
            || host == "127.0.0.1"
            || host == bound_addr.ip().to_string();
        if !allowed_host {
            return Err((403, "forbidden host"));
        }
    }

    if let Some(port_str) = opt_port {
        let port: u16 = port_str.parse().map_err(|_| (400, "invalid Host header"))?;
        if bound_addr.port() != 0 && port != bound_addr.port() {
            return Err((403, "forbidden host"));
        }
    }

    Ok(())
}

fn http_json(status: u16, body: &str) -> Vec<u8> {
    let status_text = match status {
        200 => "OK",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        413 => "Payload Too Large",
        429 => "Too Many Requests",
        500 => "Internal Server Error",
        503 => "Service Unavailable",
        _ => "Error",
    };
    format!(
        "HTTP/1.1 {} {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nX-Content-Type-Options: nosniff\r\nX-Frame-Options: DENY\r\nCache-Control: no-store\r\nContent-Security-Policy: default-src 'none'\r\nConnection: close\r\n\r\n{}",
        status, status_text, body.len(), body
    )
    .into_bytes()
}

fn http_html(body: &str) -> Vec<u8> {
    format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nX-Content-Type-Options: nosniff\r\nX-Frame-Options: DENY\r\nContent-Security-Policy: default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n{}",
        body.len(), body
    )
    .into_bytes()
}

fn http_text(body: &str) -> Vec<u8> {
    format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/plain; version=0.0.4; charset=utf-8\r\nContent-Length: {}\r\nX-Content-Type-Options: nosniff\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n{}",
        body.len(), body
    )
    .into_bytes()
}

// ── Main Server ─────────────────────────────────────────────────────────

pub async fn spawn_metrics_server(
    addr: Option<&str>,
    handles: Arc<SharedHandles>,
) -> anyhow::Result<SocketAddr> {
    let bind_addr: SocketAddr = addr
        .unwrap_or(DEFAULT_ADDR)
        .parse()
        .map_err(|e| anyhow::anyhow!("invalid metrics bind address: {}", e))?;

    let listener = TcpListener::bind(bind_addr).await?;
    let actual_addr = listener.local_addr()?;

    let cache = Arc::new(RwLock::new(CachedStats::new()));
    let conn_limit = Arc::new(Semaphore::new(MAX_CONCURRENT_CONNS));

    tokio::spawn(async move {
        loop {
            let (mut stream, peer) = match listener.accept().await {
                Ok(conn) => conn,
                Err(_) => continue,
            };

            let Ok(permit) = conn_limit.clone().try_acquire_owned() else {
                let resp = http_json(503, r#"{"error":"server busy"}"#);
                let _ = stream.write_all(&resp).await;
                continue;
            };

            let cache = cache.clone();
            let handles = handles.clone();

            tokio::spawn(async move {
                let _permit = permit;

                // API Rate Limiting (per-IP token bucket)
                if !crate::api_ratelimit::check_rate_limit(peer.ip()) {
                    let body = crate::api_ratelimit::rate_limit_response();
                    let resp = http_json(429, &body);
                    let _ = stream.write_all(&resp).await;
                    return;
                }

                // Robust HTTP reading with Transfer-Encoding rejection and strict size cap
                let read_result = tokio::time::timeout(Duration::from_secs(5), async {
                    let mut buffer = Vec::with_capacity(2048);
                    let mut header_end: Option<usize> = None;
                    let mut content_length: usize = 0;

                    loop {
                        let mut chunk = [0u8; 1024];
                        match stream.read(&mut chunk).await {
                            Ok(0) => break,
                            Ok(n) => {
                                buffer.extend_from_slice(&chunk[..n]);
                                if buffer.len() > MAX_REQUEST_BYTES {
                                    let resp = http_json(413, r#"{"error":"payload too large"}"#);
                                    let _ = stream.write_all(&resp).await;
                                    return None;
                                }

                                if header_end.is_none() {
                                    let req_str = String::from_utf8_lossy(&buffer);
                                    if let Some(pos) = req_str.find("\r\n\r\n") {
                                        header_end = Some(pos);
                                        let headers = &req_str[..pos];
                                        let mut seen_cl = false;
                                        for line in headers.lines().skip(1) {
                                            let lower = line.to_ascii_lowercase();
                                            if lower.starts_with("transfer-encoding:") {
                                                let resp = http_json(
                                                    400,
                                                    r#"{"error":"transfer-encoding not supported"}"#,
                                                );
                                                let _ = stream.write_all(&resp).await;
                                                return None;
                                            }
                                            if let Some(value) =
                                                lower.strip_prefix("content-length:")
                                            {
                                                if seen_cl {
                                                    let resp = http_json(
                                                        400,
                                                        r#"{"error":"duplicate content-length"}"#,
                                                    );
                                                    let _ = stream.write_all(&resp).await;
                                                    return None;
                                                }
                                                seen_cl = true;
                                                content_length =
                                                    match value.trim().parse::<usize>() {
                                                        Ok(len) => len,
                                                        Err(_) => {
                                                            let resp = http_json(
                                                                400,
                                                                r#"{"error":"invalid content-length"}"#,
                                                            );
                                                            let _ = stream.write_all(&resp).await;
                                                            return None;
                                                        }
                                                    };
                                                if pos + 4 + content_length > MAX_REQUEST_BYTES {
                                                    let resp = http_json(
                                                        413,
                                                        r#"{"error":"payload too large"}"#,
                                                    );
                                                    let _ = stream.write_all(&resp).await;
                                                    return None;
                                                }
                                            }
                                        }
                                    }
                                }

                                if let Some(pos) = header_end {
                                    if buffer.len() >= pos + 4 + content_length {
                                        break;
                                    }
                                }
                            }
                            Err(_) => return None,
                        }
                    }
                    if buffer.is_empty() {
                        return None;
                    }
                    Some(String::from_utf8_lossy(&buffer).to_string())
                })
                .await;

                let req_str = match read_result {
                    Ok(Some(s)) => s,
                    _ => return,
                };

                let response = route_request(&req_str, &cache, &handles, actual_addr).await;
                let _ = stream.write_all(&response).await;
            });
        }
    });

    Ok(actual_addr)
}

async fn route_request(
    full_req: &str,
    cache: &Arc<RwLock<CachedStats>>,
    handles: &SharedHandles,
    bound_addr: SocketAddr,
) -> Vec<u8> {
    let (headers_section, body_section) = match full_req.split_once("\r\n\r\n") {
        Some((h, b)) => (h, b),
        None => (full_req, ""),
    };
    if let Err((status, msg)) = validate_host_header(headers_section, bound_addr) {
        let body = serde_json::json!({ "error": msg }).to_string();
        return http_json(status, &body);
    }
    let first_line = headers_section.lines().next().unwrap_or("");
    let parts: Vec<&str> = first_line.split_whitespace().collect();
    let (method, raw_target) = match parts.as_slice() {
        [m, p, ..] => (*m, *p),
        _ => return http_json(400, r#"{"error":"malformed request"}"#),
    };
    let (path, query) = match raw_target.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (raw_target, None),
    };

    match (method, path) {
        // ── Dashboard ───────────────────────────────────
        ("GET", "/") => http_html(dashboard::DASHBOARD_HTML),

        // ── Prometheus ──────────────────────────────────
        ("GET", "/metrics") => {
            let mut c = cache.write().await;
            if c.is_stale() {
                c.refresh(handles);
            }
            let body = render_prometheus(&c.stats, c.blocklist_count);
            http_text(&body)
        }

        // ── Health (real attach verification, T14) ──────
        ("GET", "/health") => {
            let stats_readable = read_bpf_stats_shared(handles).is_some();
            match handles.attach_health.as_ref().map(|p| p.check()) {
                Some(status) => {
                    let healthy = stats_readable && status.is_healthy();
                    let detail = if healthy {
                        "ok".to_string()
                    } else if !stats_readable && status.is_healthy() {
                        "stats map unreadable".to_string()
                    } else if !stats_readable {
                        format!("{}, stats map unreadable", status.detail)
                    } else {
                        status.detail.clone()
                    };
                    let body = serde_json::json!({
                        "status": if healthy { "ok" } else { "unhealthy" },
                        "iface": status.iface,
                        "iface_present": status.iface_present,
                        "xdp_attached": status.xdp_attached,
                        "tc_expected": status.tc_expected,
                        "tc_attached": status.tc_attached,
                        "stats_readable": stats_readable,
                        "detail": detail,
                    })
                    .to_string();
                    http_json(if healthy { 200 } else { 503 }, &body)
                }
                None => {
                    let body = serde_json::json!({
                        "status": "unhealthy",
                        "iface_present": false,
                        "xdp_attached": false,
                        "tc_expected": true,
                        "tc_attached": false,
                        "stats_readable": stats_readable,
                        "detail": "attach health probe unavailable",
                    })
                    .to_string();
                    http_json(503, &body)
                }
            }
        }

        // ── API: Stats ──────────────────────────────────
        ("GET", "/api/stats") => {
            let mut c = cache.write().await;
            if c.is_stale() {
                c.refresh(handles);
            }
            let body = json_stats(&c.stats, c.blocklist_count);
            http_json(200, &body)
        }

        // ── API: Blocklist ──────────────────────────────
        ("GET", "/api/blocklist") => http_json(200, &json_blocklist(handles)),

        // ── API: Config ─────────────────────────────────
        ("GET", "/api/config") => http_json(200, &json_config()),

        // ── API: Feeds ──────────────────────────────────
        ("GET", "/api/feeds") => http_json(200, &json_feeds()),

        // ── API: GeoIP ──────────────────────────────────
        ("GET", p) if p.starts_with("/api/geo/") => {
            let ip = &p["/api/geo/".len()..];
            http_json(200, &json_geo(ip, &handles.geo_db))
        }

        // ── API: Block (POST, auth required) ────────────
        ("POST", "/api/block") => {
            if !check_map_write_auth(headers_section, handles.api_token.as_deref()) {
                return http_json(401, r#"{"error":"unauthorized"}"#);
            }
            match parse_block_rule_body(body_section) {
                Ok(rule) => {
                    let (status, body) = block_rule(handles, &rule);
                    http_json(status, &body)
                }
                Err(err) => {
                    let body = serde_json::json!({ "error": err }).to_string();
                    http_json(400, &body)
                }
            }
        }

        // ── API: Unblock (POST, auth required) ──────────
        ("POST", "/api/unblock") => {
            if !check_map_write_auth(headers_section, handles.api_token.as_deref()) {
                return http_json(401, r#"{"error":"unauthorized"}"#);
            }
            match parse_block_rule_body(body_section) {
                Ok(rule) => {
                    let (status, body) = unblock_rule(handles, &rule);
                    http_json(status, &body)
                }
                Err(err) => {
                    let body = serde_json::json!({ "error": err }).to_string();
                    http_json(400, &body)
                }
            }
        }

        // ── API: Stats History (time-series) ────────
        ("GET", "/api/history") => {
            let minutes = parse_history_minutes(query);
            http_json(200, &crate::stats_history::get_history_json(minutes))
        }

        // ── 404 ─────────────────────────────────────────
        _ => http_json(404, r#"{"error":"not found"}"#),
    }
}

#[cfg(test)]
mod tests {
    use super::{
        check_map_write_auth, json_geo, json_stats, parse_block_rule_body, parse_history_minutes,
        parse_ip_body, render_prometheus,
    };
    use aegis_common::Stats;

    #[test]
    fn exports_xdp_execution_time_metrics() {
        let stats = Stats {
            pkts_seen: 4,
            xdp_exec_time_sum_ns: 120,
            xdp_exec_time_max_ns: 50,
            ..Stats::default()
        };

        let prometheus = render_prometheus(&Some(stats), 7);
        assert!(prometheus.contains("aegis_xdp_exec_time_sum_ns 120"));
        assert!(prometheus.contains("aegis_xdp_exec_time_max_ns 50"));

        let json = json_stats(&Some(stats), 7);
        assert!(json.contains(r#""xdp_execution_time":{"avg_ns":30,"max_ns":50}"#));
    }

    #[test]
    fn zero_packets_produce_zero_average_execution_time() {
        let stats = Stats {
            xdp_exec_time_sum_ns: 120,
            xdp_exec_time_max_ns: 50,
            ..Stats::default()
        };

        let json = json_stats(&Some(stats), 0);
        assert!(json.contains(r#""xdp_execution_time":{"avg_ns":0,"max_ns":50}"#));
    }

    #[test]
    fn auth_ignores_spoofed_headers_in_body() {
        let full_req = "POST /api/block HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\nX-Aegis-Token: secret\r\nX-Aegis-Role: admin\r\n";
        let (headers, _body) = full_req.split_once("\r\n\r\n").unwrap();
        assert!(!check_map_write_auth(headers, Some("secret")));

        let valid_headers = "POST /api/block HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Aegis-Token: secret\r\nX-Aegis-Role: admin";
        assert!(check_map_write_auth(valid_headers, Some("secret")));
        assert!(!check_map_write_auth(valid_headers, Some("wrong")));
        assert!(!check_map_write_auth(valid_headers, None));
    }

    #[test]
    fn json_geo_escapes_injection_payload() {
        let out = json_geo("x\",\"injected\":true,\"y\":\"", &None);
        let parsed: serde_json::Value = serde_json::from_str(&out).unwrap();
        assert!(parsed.get("injected").is_none());
        assert!(parsed.get("error").is_some());
    }

    #[test]
    fn parse_ip_body_handles_whitespace() {
        assert_eq!(
            parse_ip_body(r#"{ "ip" : "203.0.113.5" }"#).as_deref(),
            Some("203.0.113.5")
        );
        assert_eq!(parse_ip_body(r#"{"other":"1.2.3.4"}"#), None);
    }

    #[test]
    fn parse_block_rule_body_validates_port_and_proto() {
        let ip_only = parse_block_rule_body(r#"{"ip":"203.0.113.5"}"#).unwrap();
        assert_eq!(ip_only.dst_port, 0);
        assert_eq!(ip_only.proto, 0);

        let full_num =
            parse_block_rule_body(r#"{"ip":"203.0.113.5","port":22,"proto":6}"#).unwrap();
        assert_eq!(full_num.dst_port, 22);
        assert_eq!(full_num.proto, 6);

        let full_str =
            parse_block_rule_body(r#"{"ip":"203.0.113.5","port":"53","proto":"udp"}"#).unwrap();
        assert_eq!(full_str.dst_port, 53);
        assert_eq!(full_str.proto, 17);

        let wild =
            parse_block_rule_body(r#"{"ip":"203.0.113.5","port":"*","proto":"any"}"#).unwrap();
        assert_eq!(wild.dst_port, 0);
        assert_eq!(wild.proto, 0);

        assert!(parse_block_rule_body(r#"{"ip":"203.0.113.5","proto":"tpc"}"#).is_err());
        assert!(parse_block_rule_body(r#"{"ip":"203.0.113.5","port":"ssh"}"#).is_err());
        assert!(parse_block_rule_body(r#"{"ip":"203.0.113.5","port":70000}"#).is_err());
        assert!(parse_block_rule_body(r#"{"ip":"203.0.113.5","unknown":1}"#).is_err());
    }

    #[test]
    fn parse_block_rule_body_accepts_ipv6_host_and_cidr_and_rejects_cidr_with_port() {
        let v6_host =
            parse_block_rule_body(r#"{"ip":"2001:db8:dead::10","port":22,"proto":"tcp"}"#).unwrap();
        assert_eq!(v6_host.target, "2001:db8:dead::10");
        assert_eq!(v6_host.dst_port, 22);
        assert_eq!(v6_host.proto, 6);

        let v6_cidr = parse_block_rule_body(r#"{"ip":"2001:db8:beef::/48"}"#).unwrap();
        assert_eq!(v6_cidr.target, "2001:db8:beef::/48");
        assert_eq!(v6_cidr.dst_port, 0);
        assert_eq!(v6_cidr.proto, 0);

        assert!(parse_block_rule_body(r#"{"ip":"2001:db8:beef::/48","port":443}"#).is_err());
        assert!(parse_block_rule_body(r#"{"ip":"198.51.100.0/24","proto":"tcp"}"#).is_err());
    }

    #[test]
    fn parse_history_minutes_query() {
        assert_eq!(parse_history_minutes(Some("minutes=60")), Some(60));
        assert_eq!(parse_history_minutes(Some("foo=bar&minutes=15")), Some(15));
        assert_eq!(parse_history_minutes(Some("minutes=0")), None);
        assert_eq!(parse_history_minutes(None), None);
    }

    #[test]
    fn http_json_formats_403_forbidden() {
        let resp =
            String::from_utf8(super::http_json(403, r#"{"error":"forbidden host"}"#)).unwrap();
        assert!(
            resp.starts_with("HTTP/1.1 403 Forbidden\r\n"),
            "expected 403 Forbidden status line, got: {resp:?}"
        );
    }

    #[test]
    fn host_header_blocks_dns_rebinding_and_allows_loopback() {
        let bound: std::net::SocketAddr = "127.0.0.1:9100".parse().unwrap();
        for ok in [
            "GET /api/stats HTTP/1.1\r\nHost: 127.0.0.1:9100",
            "GET /api/stats HTTP/1.1\r\nHost: 127.0.0.1",
            "GET /api/stats HTTP/1.1\r\nHost: localhost:9100",
            "GET /api/stats HTTP/1.1\r\nHost: LOCALHOST",
            "GET /api/stats HTTP/1.1\r\nHost: [::1]:9100",
            "GET /api/stats HTTP/1.1\r\nHost: [::1]",
        ] {
            assert!(
                super::validate_host_header(ok, bound).is_ok(),
                "expected allowed Host header: {ok:?}"
            );
        }

        for bad_403 in [
            "GET /api/stats HTTP/1.1\r\nHost: evil.com:9100",
            "GET /api/stats HTTP/1.1\r\nHost: 127.0.0.1.evil.com:9100",
            "GET /api/stats HTTP/1.1\r\nHost: localhost.evil.com",
            "GET /api/stats HTTP/1.1\r\nHost: 127.0.0.1:9999",
        ] {
            assert_eq!(
                super::validate_host_header(bad_403, bound).unwrap_err().0,
                403,
                "expected 403 for Host header: {bad_403:?}"
            );
        }

        for bad_400 in [
            "GET /api/stats HTTP/1.1",
            "GET /api/stats HTTP/1.1\r\nHost: 127.0.0.1:9100\r\nHost: localhost:9100",
            "GET /api/stats HTTP/1.1\r\nHost: 127.0.0.1@evil.com",
            "GET /api/stats HTTP/1.1\r\nHost: 127.0.0.1:notaport",
        ] {
            assert_eq!(
                super::validate_host_header(bad_400, bound).unwrap_err().0,
                400,
                "expected 400 for Host header: {bad_400:?}"
            );
        }
    }
}
