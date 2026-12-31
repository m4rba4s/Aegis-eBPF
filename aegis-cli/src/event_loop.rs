use crate::alerts;
use crate::cef_export;
use crate::config::{AutoBanConfig, LoggingConfig, WebhooksConfig};
use crate::format;
use crate::map_manager::{is_safe_dynamic_ban_ipv4, BLOCK_TAG_DYNAMIC};
use crate::pcap;
use aegis_common::{
    FlowKey, PacketLog, PacketLogIpv6, HOOK_XDP, REASON_CIDR_FEED, REASON_CONNTRACK,
    REASON_DEFAULT, REASON_EGRESS_BLOCK, REASON_IPV6_POLICY, REASON_MALFORMED, REASON_MANUAL_BLOCK,
    REASON_PORTSCAN, REASON_RATELIMIT, REASON_TCP_ANOMALY, REASON_WHITELIST, THREAT_BLOCKLIST,
    THREAT_EGRESS_BLOCKED, THREAT_FLOOD_SYN, THREAT_INCOMING_SYN, THREAT_IPV6_EXT_CHAIN,
    THREAT_IPV6_FRAGMENT, THREAT_IPV6_HOP_BY_HOP, THREAT_IPV6_ROUTING_TYPE0, THREAT_NONE,
    THREAT_SCAN_NULL, THREAT_SCAN_PORT, THREAT_SCAN_SYNFIN, THREAT_SCAN_XMAS,
};
use aya::maps::{MapData, RingBuf};
use std::collections::VecDeque;
use std::mem;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::ptr;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::io::unix::AsyncFd;

pub struct EventLoopContext {
    pub logs_arc: Arc<Mutex<VecDeque<String>>>,
    pub blocklist_arc: Arc<Mutex<aya::maps::HashMap<MapData, FlowKey, u32>>>,
    pub remote_log_base: Option<String>,
    pub logging_cfg: LoggingConfig,
    pub webhooks_cfg: WebhooksConfig,
    pub autoban_cfg: AutoBanConfig,
    pub pcap_on: bool,
    pub stdout_tx: Option<tokio::sync::mpsc::Sender<String>>,
}

/// Evaluate and apply the production OODA auto-ban rule on a kernel `PacketLog`.
/// Returns `Ok(true)` if a new entry was inserted into `blocklist`.
/// NOTE (T01 baseline): still bans sources on `THREAT_FLOOD_SYN` and `THREAT_SCAN_PORT`
/// with a monotonic lifetime counter.
pub fn maybe_autoban_on_event<T>(
    log: &PacketLog,
    autoban_cfg: &AutoBanConfig,
    blocklist: &mut aya::maps::HashMap<T, FlowKey, u32>,
    ban_count: &std::sync::atomic::AtomicUsize,
) -> Result<bool, String>
where
    T: std::borrow::BorrowMut<MapData>,
{
    let src_ip = Ipv4Addr::from(u32::from_be(log.src_ip));
    if !(autoban_cfg.enabled
        && log.hook == HOOK_XDP
        && (log.threat_type == THREAT_FLOOD_SYN || log.threat_type == THREAT_SCAN_PORT)
        && is_safe_dynamic_ban_ipv4(src_ip))
    {
        return Ok(false);
    }

    let key = FlowKey {
        src_ip: log.src_ip, // Already Network Byte Order from eBPF
        dst_port: 0,        // Wildcard port
        proto: 0,           // Wildcard proto
        _pad: 0,
    };
    if blocklist.get(&key, 0).is_ok() {
        return Ok(false);
    }

    let max_bans = autoban_cfg.max_entries;
    let current_bans = ban_count.load(std::sync::atomic::Ordering::Relaxed);
    if current_bans >= max_bans {
        return Err(format!(
            "⚠️ AUTO-BAN LIMIT ({}) reached, skipping {}",
            max_bans, src_ip
        ));
    }

    blocklist
        .insert(key, BLOCK_TAG_DYNAMIC, 0)
        .map_err(|e| format!("❌ AUTO-BAN FAILED for {}: {}", src_ip, e))?;
    ban_count.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    Ok(true)
}

pub fn spawn_event_loops(bpf: &mut aya::Ebpf, ctx: EventLoopContext) -> Result<(), anyhow::Error> {
    let logs_arc = ctx.logs_arc;
    let blocklist_arc = ctx.blocklist_arc;
    let remote_log_base = ctx.remote_log_base;
    let _logging_cfg = ctx.logging_cfg;
    let webhooks_cfg = ctx.webhooks_cfg;
    let autoban_cfg = ctx.autoban_cfg;
    let pcap_on = ctx.pcap_on;
    let stdout_tx = ctx.stdout_tx;

    // Take ownership of EVENTS (IPv4/TC shared ring buffer)
    let events_map = bpf.take_map("EVENTS").expect("EVENTS map not found");
    let events = RingBuf::try_from(events_map)?;

    // Take ownership of EVENTS_IPV6
    let events_ipv6_map = bpf
        .take_map("EVENTS_IPV6")
        .expect("EVENTS_IPV6 map not found");
    let events_ipv6 = RingBuf::try_from(events_ipv6_map)?;

    // Channel for lock-free logging
    let (log_tx, mut log_rx) = tokio::sync::mpsc::channel::<String>(1024);

    // Bridge: channel -> shared VecDeque (for TUI) + streaming stdout channel (never freezes after 100 logs)
    let logs_for_bridge = logs_arc.clone();
    tokio::spawn(async move {
        while let Some(msg) = log_rx.recv().await {
            if let Some(ref tx) = stdout_tx {
                let _ = tx.try_send(msg.clone());
            }
            let mut logs = logs_for_bridge
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if logs.len() >= 100 {
                logs.pop_front();
            }
            logs.push_back(msg);
        }
    });

    // Lifetime auto-ban counter. This is intentionally a monotonic high-water mark:
    // it's incremented on auto-ban but NEVER decremented on unblock. After 512
    // cumulative auto-bans, the OODA loop permanently disarms. This prevents
    // attackers from cycling ban/unban to exhaust the BLOCKLIST map (1024 entries).
    let ban_count_atomic = Arc::new(std::sync::atomic::AtomicUsize::new(0));

    // Pre-create a shared UDP socket for remote logging (avoid per-event socket creation)
    let remote_socket: Option<Arc<std::net::UdpSocket>> = remote_log_base
        .as_ref()
        .and_then(|_| std::net::UdpSocket::bind("0.0.0.0:0").ok().map(Arc::new));

    let log_tx_inner = log_tx.clone();
    let remote_log = remote_log_base.clone();
    let remote_sock = remote_socket.clone();
    let webhooks_cfg_inner = webhooks_cfg.clone();
    let blocklist_inner = blocklist_arc.clone();
    let ban_count_inner = ban_count_atomic.clone();

    tokio::spawn(async move {
        let mut events = match AsyncFd::new(events) {
            Ok(events) => events,
            Err(e) => {
                let _ = log_tx_inner.try_send(format!("EVENTS ringbuf async setup failed: {}", e));
                return;
            }
        };

        loop {
            let mut guard = match events.readable_mut().await {
                Ok(guard) => guard,
                Err(e) => {
                    let _ = log_tx_inner.try_send(format!("EVENTS ringbuf poll failed: {}", e));
                    break;
                }
            };

            let ring = guard.get_inner_mut();
            while let Some(item) = ring.next() {
                if item.len() < mem::size_of::<PacketLog>() {
                    continue;
                }
                let log = unsafe { ptr::read_unaligned(item.as_ptr() as *const PacketLog) };
                let src_ip = Ipv4Addr::from(u32::from_be(log.src_ip));
                let dst_ip = Ipv4Addr::from(u32::from_be(log.dst_ip));

                // Format threat type using constants from aegis_common
                let threat_str = match log.threat_type {
                    THREAT_SCAN_XMAS => "XMAS_SCAN",
                    THREAT_SCAN_NULL => "NULL_SCAN",
                    THREAT_SCAN_SYNFIN => "SYNFIN_SCAN",
                    THREAT_SCAN_PORT => "PORT_SCAN",
                    THREAT_FLOOD_SYN => "SYN_FLOOD",
                    THREAT_BLOCKLIST => "BLOCKLIST",
                    THREAT_INCOMING_SYN => "INCOMING_SYN",
                    THREAT_EGRESS_BLOCKED => "EGRESS_BLOCKED",
                    _ => "NONE",
                };

                // Format reason (WHY this action)
                let reason_str = match log.reason {
                    REASON_DEFAULT => "DEFAULT",
                    REASON_WHITELIST => "WHITELIST",
                    REASON_CONNTRACK => "CONNTRACK",
                    REASON_MANUAL_BLOCK => "MANUAL_BLOCK",
                    REASON_CIDR_FEED => "CIDR_FEED",
                    REASON_PORTSCAN => "PORTSCAN",
                    REASON_TCP_ANOMALY => "TCP_ANOMALY",
                    REASON_RATELIMIT => "RATELIMIT",
                    REASON_IPV6_POLICY => "IPV6_POLICY",
                    REASON_MALFORMED => "MALFORMED",
                    REASON_EGRESS_BLOCK => "EGRESS_BLOCK",
                    _ => "UNKNOWN",
                };

                // Format TCP flags
                let flags_str = format::format_tcp_flags(log.tcp_flags);

                let action_icon = if log.action == 1 { "❌" } else { "✅" };

                let msg = match log.threat_type {
                    THREAT_SCAN_XMAS => format!(
                        "🎄 XMAS SCAN: {} -> {}:{} [{}]",
                        src_ip, dst_ip, log.dst_port, flags_str
                    ),
                    THREAT_SCAN_NULL => {
                        format!("⚫ NULL SCAN: {} -> {}:{}", src_ip, dst_ip, log.dst_port)
                    }
                    THREAT_SCAN_SYNFIN => format!(
                        "💀 SYNFIN: {} -> {}:{} [{}]",
                        src_ip, dst_ip, log.dst_port, flags_str
                    ),
                    THREAT_SCAN_PORT => {
                        format!("🔍 PORT SCAN: {} scanned port {}", src_ip, log.dst_port)
                    }
                    THREAT_FLOOD_SYN => {
                        format!("🔥 SYN FLOOD: {} -> {}:{}", src_ip, dst_ip, log.dst_port)
                    }
                    THREAT_BLOCKLIST => format!("🚫 BLOCKED: {} ({})", src_ip, reason_str),
                    THREAT_INCOMING_SYN => {
                        format!("🛡️ DROP SYN: {} -> {}:{}", src_ip, dst_ip, log.dst_port)
                    }
                    THREAT_EGRESS_BLOCKED => format!(
                        "🚫 EGRESS BLOCKED: {} -> {} ({})",
                        src_ip, dst_ip, reason_str
                    ),
                    _ => format!(
                        "{} {} -> {}:{} [{}] reason={}",
                        action_icon, src_ip, dst_ip, log.dst_port, flags_str, reason_str
                    ),
                };

                // Remote Logging (JSON) — UDP with shared socket
                if let (Some(ref remote), Some(ref sock)) = (&remote_log, &remote_sock) {
                    let json_log = serde_json::json!({
                        "src_ip": src_ip.to_string(),
                        "dst_ip": dst_ip.to_string(),
                        "src_port": log.src_port,
                        "dst_port": log.dst_port,
                        "proto": log.proto,
                        "tcp_flags": log.tcp_flags,
                        "action": log.action,
                        "reason": reason_str,
                        "threat_type": threat_str,
                        "packet_len": log.packet_len,
                        "timestamp": chrono::Utc::now().to_rfc3339()
                    });
                    let _ = sock.send_to(json_log.to_string().as_bytes(), remote.as_str());
                }
                // Push to shared log deque (TUI reads this, REPL printer prints this)
                let full_msg = format!(
                    "{} | Reason: {} | Action: {}",
                    msg,
                    reason_str,
                    if log.action == 1 { "DROP" } else { "PASS" }
                );
                let _ = log_tx_inner.try_send(full_msg);

                // --- DYNAMIC AUTO-BAN (OODA Loop) ---
                // Shared production helper so T00/T01 tests exercise exact daemon behavior.
                {
                    let mut blocklist = blocklist_inner
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner());
                    match maybe_autoban_on_event(
                        &log,
                        &autoban_cfg,
                        &mut blocklist,
                        &ban_count_inner,
                    ) {
                        Ok(true) => {
                            let _ = log_tx_inner
                                .try_send(format!("⛔ AUTO-BANNED {} (OODA Trigger)", src_ip));
                        }
                        Ok(false) => {}
                        Err(msg) => {
                            let _ = log_tx_inner.try_send(msg);
                        }
                    }
                }
                // ------------------------------------

                // --- CEF / PCAP Export on DROP ---
                if log.action == 1 {
                    let proto_name = match log.proto {
                        6 => "tcp",
                        17 => "udp",
                        1 => "icmp",
                        _ => "ip",
                    };
                    cef_export::report_block(
                        &src_ip.to_string(),
                        &dst_ip.to_string(),
                        log.src_port,
                        log.dst_port,
                        proto_name,
                        reason_str,
                    );
                    if pcap_on {
                        let ts_ns = SystemTime::now()
                            .duration_since(UNIX_EPOCH)
                            .unwrap_or_default()
                            .as_nanos() as u64;
                        pcap::write_packet(
                            log.src_ip,
                            log.dst_ip,
                            log.src_port,
                            log.dst_port,
                            log.proto,
                            &[],
                            ts_ns,
                        );
                    }
                }
                // ---------------------------------

                // --- ALERTS DISPATCH ---
                if log.threat_type != THREAT_NONE {
                    alerts::dispatch(
                        &webhooks_cfg_inner,
                        alerts::Alert {
                            severity: match log.threat_type {
                                THREAT_FLOOD_SYN | THREAT_SCAN_PORT => alerts::Severity::High,
                                THREAT_SCAN_XMAS | THREAT_SCAN_NULL | THREAT_SCAN_SYNFIN => {
                                    alerts::Severity::Medium
                                }
                                _ => alerts::Severity::Low,
                            },
                            title: format!("Aegis: {}", threat_str),
                            message: msg.clone(),
                            source_ip: src_ip.to_string(),
                            details: format!(
                                "Port: {}, Proto: {}, Reason: {}",
                                log.dst_port, log.proto, reason_str
                            ),
                        },
                    );
                }
                // -----------------------
            }
            guard.clear_ready();
        }
    });

    // --- IPv6 EVENT LOOP ---
    let log_tx_v6 = log_tx.clone();
    tokio::spawn(async move {
        let mut events_ipv6 = match AsyncFd::new(events_ipv6) {
            Ok(events) => events,
            Err(e) => {
                let _ =
                    log_tx_v6.try_send(format!("EVENTS_IPV6 ringbuf async setup failed: {}", e));
                return;
            }
        };

        loop {
            let mut guard = match events_ipv6.readable_mut().await {
                Ok(guard) => guard,
                Err(e) => {
                    let _ = log_tx_v6.try_send(format!("EVENTS_IPV6 ringbuf poll failed: {}", e));
                    break;
                }
            };

            let ring = guard.get_inner_mut();
            while let Some(item) = ring.next() {
                if item.len() < mem::size_of::<PacketLogIpv6>() {
                    continue;
                }
                let log = unsafe { ptr::read_unaligned(item.as_ptr() as *const PacketLogIpv6) };

                // Convert IPv6 bytes to Ipv6Addr for display
                let src_ip = Ipv6Addr::from(log.src_ip);
                let dst_ip = Ipv6Addr::from(log.dst_ip);

                // Format IPv6 threat type
                let threat_str = match log.threat_type {
                    THREAT_IPV6_EXT_CHAIN => "IPv6_EXT_CHAIN",
                    THREAT_IPV6_ROUTING_TYPE0 => "IPv6_ROUTING_TYPE0",
                    THREAT_IPV6_FRAGMENT => "IPv6_FRAGMENT",
                    THREAT_IPV6_HOP_BY_HOP => "IPv6_HOP_BY_HOP",
                    THREAT_SCAN_XMAS => "XMAS_SCAN",
                    THREAT_SCAN_NULL => "NULL_SCAN",
                    THREAT_SCAN_SYNFIN => "SYNFIN_SCAN",
                    THREAT_BLOCKLIST => "BLOCKLIST",
                    _ => "NONE",
                };

                let msg = match log.threat_type {
                    THREAT_IPV6_EXT_CHAIN => format!(
                        "⛓️ IPv6 EXT CHAIN ATTACK: {} ({} hdrs)",
                        src_ip, log.ext_hdr_count
                    ),
                    THREAT_IPV6_ROUTING_TYPE0 => {
                        format!("🚨 IPv6 TYPE0 ROUTING (deprecated): {}", src_ip)
                    }
                    THREAT_IPV6_FRAGMENT => {
                        format!("💥 IPv6 FRAGMENT ATTACK: {} -> {}", src_ip, dst_ip)
                    }
                    THREAT_IPV6_HOP_BY_HOP => format!("🔗 IPv6 HOP-BY-HOP MISUSE: {}", src_ip),
                    THREAT_SCAN_XMAS => format!(
                        "🎄 IPv6 XMAS SCAN: {} -> {}:{}",
                        src_ip, dst_ip, log.dst_port
                    ),
                    THREAT_SCAN_NULL => format!(
                        "⚫ IPv6 NULL SCAN: {} -> {}:{}",
                        src_ip, dst_ip, log.dst_port
                    ),
                    THREAT_SCAN_SYNFIN => {
                        format!("💀 IPv6 SYNFIN: {} -> {}:{}", src_ip, dst_ip, log.dst_port)
                    }
                    THREAT_BLOCKLIST => format!("🚫 IPv6 BLOCKED: {} ({})", src_ip, threat_str),
                    _ => format!(
                        "🌐 IPv6: {} -> {}:{} [{}]",
                        src_ip, dst_ip, log.dst_port, threat_str
                    ),
                };

                // Push to shared log deque only — no stdout
                let _ = log_tx_v6.try_send(msg);
            }
            guard.clear_ready();
        }
    });

    Ok(())
}
