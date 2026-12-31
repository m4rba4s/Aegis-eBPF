use crate::alerts;
use crate::cef_export;
use crate::config::{AutoBanConfig, LoggingConfig, WebhooksConfig};
use crate::format;
use aegis_common::{
    FlowKey, PacketLog, PacketLogIpv6, ACTION_ALERT, ACTION_DROP, REASON_CIDR_FEED, REASON_DEFAULT,
    REASON_EGRESS_BLOCK, REASON_IPV6_POLICY, REASON_MALFORMED, REASON_MANUAL_BLOCK,
    REASON_PORTSCAN, REASON_RATELIMIT, REASON_TCP_ANOMALY, REASON_WHITELIST, THREAT_BLOCKLIST,
    THREAT_EGRESS_BLOCKED, THREAT_FLOOD_SYN, THREAT_INCOMING_SYN, THREAT_IPV6_EXT_CHAIN,
    THREAT_IPV6_FRAGMENT, THREAT_IPV6_HOP_BY_HOP, THREAT_IPV6_ROUTING_TYPE0,
    THREAT_IPV6_UNKNOWN_EXT, THREAT_NONE, THREAT_SCAN_NULL, THREAT_SCAN_PORT, THREAT_SCAN_SYNFIN,
    THREAT_SCAN_XMAS,
};
use aya::maps::{MapData, RingBuf};
use std::collections::VecDeque;
use std::mem;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::ptr;
use std::sync::{Arc, Mutex};
use tokio::io::unix::AsyncFd;

pub struct EventLoopContext {
    pub logs_arc: Arc<Mutex<VecDeque<String>>>,
    pub blocklist_arc: Arc<Mutex<aya::maps::HashMap<MapData, FlowKey, u32>>>,
    pub remote_log_base: Option<String>,
    pub logging_cfg: LoggingConfig,
    pub webhooks_cfg: WebhooksConfig,
    pub autoban_cfg: AutoBanConfig,
    pub stdout_tx: Option<tokio::sync::mpsc::Sender<String>>,
}

/// Return whether a kernel `PacketLog` event is eligible for dynamic auto-ban.
///
/// Invariant R7 / T01: pre-handshake XDP/TC signals (`THREAT_FLOOD_SYN`,
/// `THREAT_SCAN_PORT`, TCP flag scans, etc.) are trivially spoofable and carry
/// neither completed-handshake proof nor a TTL, so auto-ban on `PacketLog`
/// is unconditionally disabled. SYN rate limiting remains active in XDP
/// without mutating `BLOCKLIST`.
pub fn is_autoban_allowed_event(_log: &PacketLog) -> bool {
    false
}

/// Evaluate and apply dynamic auto-ban on a kernel `PacketLog`.
/// Returns `Ok(true)` if a new entry was inserted into `blocklist`.
///
/// Under R7 / T01, pre-handshake events never mutate `BLOCKLIST` and never trip
/// a lifetime auto-ban counter.
pub fn maybe_autoban_on_event<T>(
    log: &PacketLog,
    autoban_cfg: &AutoBanConfig,
    _blocklist: &mut aya::maps::HashMap<T, FlowKey, u32>,
    _ban_count: &std::sync::atomic::AtomicUsize,
) -> Result<bool, String>
where
    T: std::borrow::BorrowMut<MapData>,
{
    if !autoban_cfg.enabled || !is_autoban_allowed_event(log) {
        return Ok(false);
    }
    Ok(false)
}

pub fn format_reason(reason: u8) -> &'static str {
    match reason {
        REASON_DEFAULT => "DEFAULT",
        REASON_WHITELIST => "WHITELIST",
        REASON_MANUAL_BLOCK => "MANUAL_BLOCK",
        REASON_CIDR_FEED => "CIDR_FEED",
        REASON_PORTSCAN => "PORTSCAN",
        REASON_TCP_ANOMALY => "TCP_ANOMALY",
        REASON_RATELIMIT => "RATELIMIT",
        REASON_IPV6_POLICY => "IPV6_POLICY",
        REASON_MALFORMED => "MALFORMED",
        REASON_EGRESS_BLOCK => "EGRESS_BLOCK",
        _ => "UNKNOWN",
    }
}

pub fn format_proto_name(proto: u8) -> &'static str {
    match proto {
        6 => "tcp",
        17 => "udp",
        1 => "icmp",
        58 => "icmpv6",
        _ => "ip",
    }
}

pub fn format_ipv6_threat(threat_type: u8) -> &'static str {
    match threat_type {
        THREAT_IPV6_EXT_CHAIN => "IPv6_EXT_CHAIN",
        THREAT_IPV6_ROUTING_TYPE0 => "IPv6_ROUTING_TYPE0",
        THREAT_IPV6_FRAGMENT => "IPv6_FRAGMENT",
        THREAT_IPV6_HOP_BY_HOP => "IPv6_HOP_BY_HOP",
        THREAT_IPV6_UNKNOWN_EXT => "IPv6_UNKNOWN_EXT",
        THREAT_SCAN_XMAS => "XMAS_SCAN",
        THREAT_SCAN_NULL => "NULL_SCAN",
        THREAT_SCAN_SYNFIN => "SYNFIN_SCAN",
        THREAT_SCAN_PORT => "PORT_SCAN",
        THREAT_FLOOD_SYN => "SYN_FLOOD",
        THREAT_BLOCKLIST => "BLOCKLIST",
        THREAT_EGRESS_BLOCKED => "EGRESS_BLOCKED",
        _ => "NONE",
    }
}

pub fn build_ipv6_alert(log: &PacketLogIpv6, msg: &str) -> Option<alerts::Alert> {
    if log.threat_type == THREAT_NONE {
        return None;
    }
    let src_ip = Ipv6Addr::from(log.src_ip);
    let dst_ip = Ipv6Addr::from(log.dst_ip);
    let threat_str = format_ipv6_threat(log.threat_type);
    let reason_str = format_reason(log.reason);
    let proto_name = format_proto_name(log.proto);
    let severity = match log.threat_type {
        THREAT_FLOOD_SYN
        | THREAT_SCAN_PORT
        | THREAT_EGRESS_BLOCKED
        | THREAT_IPV6_ROUTING_TYPE0
        | THREAT_IPV6_EXT_CHAIN => alerts::Severity::High,
        THREAT_SCAN_XMAS
        | THREAT_SCAN_NULL
        | THREAT_SCAN_SYNFIN
        | THREAT_IPV6_FRAGMENT
        | THREAT_IPV6_HOP_BY_HOP
        | THREAT_IPV6_UNKNOWN_EXT => alerts::Severity::Medium,
        _ => alerts::Severity::Low,
    };
    Some(alerts::Alert {
        severity,
        title: format!("Aegis: {}", threat_str),
        message: msg.to_string(),
        source_ip: src_ip.to_string(),
        details: format!(
            "Dst: {}, Port: {}, Proto: {}, Reason: {}",
            dst_ip, log.dst_port, proto_name, reason_str
        ),
    })
}

pub fn spawn_event_loops(bpf: &mut aya::Ebpf, ctx: EventLoopContext) -> Result<(), anyhow::Error> {
    let logs_arc = ctx.logs_arc;
    let blocklist_arc = ctx.blocklist_arc;
    let remote_log_base = ctx.remote_log_base;
    let _logging_cfg = ctx.logging_cfg;
    let webhooks_cfg = ctx.webhooks_cfg;
    let autoban_cfg = ctx.autoban_cfg;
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

    if autoban_cfg.enabled {
        let _ = log_tx.try_send(
            "INFO: pre-handshake SYN/scan auto-ban is disabled (R7/T01); SYN rate limiting remains active without mutating BLOCKLIST".to_string(),
        );
    }

    // Retained for signature parity with `maybe_autoban_on_event`; pre-handshake
    // signals never mutate BLOCKLIST or increment this counter under R7/T01.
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
        // SAFETY: `events` is an owned `aya::maps::RingBuf<MapData>` whose underlying BPF map fd
        // stays open and unchanged for the entire lifetime of this `AsyncFd` wrapper.
        let mut events = match unsafe { AsyncFd::register(events) } {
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
                let reason_str = format_reason(log.reason);

                // Format TCP flags
                let flags_str = format::format_tcp_flags(log.tcp_flags);

                let action_icon = match log.action {
                    ACTION_DROP => "❌",
                    ACTION_ALERT => "⚠️",
                    _ => "✅",
                };
                let action_label = match log.action {
                    ACTION_DROP => "DROP",
                    ACTION_ALERT => "ALERT",
                    _ => "PASS",
                };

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
                    msg, reason_str, action_label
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

                // --- CEF Export on DROP ---
                if log.action == ACTION_DROP {
                    let proto_name = format_proto_name(log.proto);
                    cef_export::report_block(
                        &src_ip.to_string(),
                        &dst_ip.to_string(),
                        log.src_port,
                        log.dst_port,
                        proto_name,
                        reason_str,
                    );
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
    let remote_log_v6 = remote_log_base.clone();
    let remote_sock_v6 = remote_socket.clone();
    let webhooks_cfg_v6 = webhooks_cfg.clone();
    tokio::spawn(async move {
        // SAFETY: `events_ipv6` is an owned `aya::maps::RingBuf<MapData>` whose underlying BPF map
        // fd stays open and unchanged for the entire lifetime of this `AsyncFd` wrapper.
        let mut events_ipv6 = match unsafe { AsyncFd::register(events_ipv6) } {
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
                let threat_str = format_ipv6_threat(log.threat_type);
                let reason_str = format_reason(log.reason);
                let proto_name = format_proto_name(log.proto);
                let action_label = match log.action {
                    ACTION_DROP => "DROP",
                    ACTION_ALERT => "ALERT",
                    _ => "PASS",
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
                    THREAT_IPV6_UNKNOWN_EXT => format!(
                        "❓ IPv6 UNKNOWN NEXT HEADER ({}): {} -> {}",
                        log.proto, src_ip, dst_ip
                    ),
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
                    THREAT_SCAN_PORT => {
                        format!(
                            "🔍 IPv6 PORT SCAN: {} -> {}:{}",
                            src_ip, dst_ip, log.dst_port
                        )
                    }
                    THREAT_FLOOD_SYN => {
                        format!(
                            "🔥 IPv6 SYN FLOOD: {} -> {}:{}",
                            src_ip, dst_ip, log.dst_port
                        )
                    }
                    THREAT_BLOCKLIST => format!("🚫 IPv6 BLOCKED: {} ({})", src_ip, reason_str),
                    THREAT_EGRESS_BLOCKED => format!(
                        "🚫 IPv6 EGRESS BLOCKED: {} -> {} ({})",
                        src_ip, dst_ip, reason_str
                    ),
                    _ => format!(
                        "🌐 IPv6: {} -> {}:{} [{}]",
                        src_ip, dst_ip, log.dst_port, threat_str
                    ),
                };

                // Remote Logging (JSON) — UDP with shared socket (IPv6 parity, T14)
                if let (Some(ref remote), Some(ref sock)) = (&remote_log_v6, &remote_sock_v6) {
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
                        "hook": log.hook,
                        "ext_hdr_count": log.ext_hdr_count,
                        "packet_len": log.packet_len,
                        "timestamp": chrono::Utc::now().to_rfc3339()
                    });
                    let _ = sock.send_to(json_log.to_string().as_bytes(), remote.as_str());
                }

                // Push to shared log deque (and stdout in daemon/REPL)
                let full_msg = format!(
                    "{} | Reason: {} | Action: {}",
                    msg, reason_str, action_label
                );
                let _ = log_tx_v6.try_send(full_msg);

                // --- CEF Export on IPv6 DROP (T14) ---
                if log.action == ACTION_DROP {
                    cef_export::report_block(
                        &src_ip.to_string(),
                        &dst_ip.to_string(),
                        log.src_port,
                        log.dst_port,
                        proto_name,
                        reason_str,
                    );
                }

                // --- Webhook Alerts Dispatch for IPv6 (T14) ---
                if let Some(alert) = build_ipv6_alert(&log, &msg) {
                    alerts::dispatch(&webhooks_cfg_v6, alert);
                }
            }
            guard.clear_ready();
        }
    });

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use aegis_common::HOOK_XDP;

    fn sample_log(threat_type: u8) -> PacketLog {
        PacketLog {
            src_ip: u32::from(Ipv4Addr::new(198, 51, 100, 77)).to_be(),
            dst_ip: u32::from(Ipv4Addr::new(192, 0, 2, 1)).to_be(),
            src_port: 40000,
            dst_port: 443,
            proto: 6,
            tcp_flags: 0x02,
            action: 1,
            reason: REASON_RATELIMIT,
            threat_type,
            hook: HOOK_XDP,
            packet_len: 54,
            _pad: [0; 4],
            timestamp: 1,
        }
    }

    #[test]
    fn test_is_autoban_allowed_event_rejects_all_spoofable_threats() {
        for threat in [
            THREAT_FLOOD_SYN,
            THREAT_SCAN_PORT,
            THREAT_SCAN_XMAS,
            THREAT_SCAN_NULL,
            THREAT_SCAN_SYNFIN,
            THREAT_INCOMING_SYN,
            THREAT_BLOCKLIST,
            THREAT_EGRESS_BLOCKED,
            THREAT_NONE,
        ] {
            assert!(
                !is_autoban_allowed_event(&sample_log(threat)),
                "threat_type {threat} must not be eligible for auto-ban under R7/T01"
            );
        }
    }

    #[test]
    fn test_port_scan_map_struct_sizes() {
        assert_eq!(
            std::mem::size_of::<aegis_common::PortScanState>(),
            16,
            "PortScanState must be 16 bytes aligned"
        );
        assert_eq!(
            std::mem::size_of::<aegis_common::PortScanPortKey>(),
            8,
            "PortScanPortKey must be 8 bytes aligned"
        );
        assert_eq!(
            std::mem::size_of::<aegis_common::PortScanPortKeyIpv6>(),
            20,
            "PortScanPortKeyIpv6 must be 20 bytes aligned"
        );
    }

    #[test]
    fn test_ipv6_event_builds_cef_and_webhook_alert_for_ingress_and_egress() {
        let src: Ipv6Addr = "2001:db8:bad::77".parse().unwrap();
        let dst: Ipv6Addr = "2001:db8::1".parse().unwrap();
        let ingress = PacketLogIpv6 {
            src_ip: src.octets(),
            dst_ip: dst.octets(),
            src_port: 40000,
            dst_port: 443,
            proto: 6,
            tcp_flags: 0x02,
            action: ACTION_DROP,
            reason: REASON_MANUAL_BLOCK,
            threat_type: THREAT_BLOCKLIST,
            hook: HOOK_XDP,
            packet_len: 60,
            ext_hdr_count: 0,
            _pad: [0; 3],
        };
        let alert_in = build_ipv6_alert(&ingress, "blocked v6").expect("expected ingress alert");
        assert_eq!(alert_in.source_ip, "2001:db8:bad::77");
        assert_eq!(alert_in.title, "Aegis: BLOCKLIST");
        assert!(alert_in.details.contains("Dst: 2001:db8::1"));
        assert!(alert_in.details.contains("Reason: MANUAL_BLOCK"));

        let egress = PacketLogIpv6 {
            hook: aegis_common::HOOK_TC_EGRESS,
            reason: REASON_EGRESS_BLOCK,
            threat_type: THREAT_EGRESS_BLOCKED,
            proto: 58,
            ..ingress
        };
        assert_eq!(format_ipv6_threat(egress.threat_type), "EGRESS_BLOCKED");
        assert_eq!(format_proto_name(egress.proto), "icmpv6");
        let alert_eg = build_ipv6_alert(&egress, "egress blocked v6").expect("expected alert");
        assert_eq!(alert_eg.severity, alerts::Severity::High);
        assert_eq!(alert_eg.title, "Aegis: EGRESS_BLOCKED");
        assert!(alert_eg.details.contains("Proto: icmpv6"));

        let benign = PacketLogIpv6 {
            threat_type: THREAT_NONE,
            ..ingress
        };
        assert!(build_ipv6_alert(&benign, "pass").is_none());
    }
}
