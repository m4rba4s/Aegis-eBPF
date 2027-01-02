//! Section 5 Acceptance Matrix executed against real eBPF bytecode via
//! `BPF_PROG_TEST_RUN` and production map/config/event helpers.
//!
//! All 12 matrix tests are marked `#[ignore]` so non-privileged `cargo test`
//! never invokes `bpf()`. Run the full matrix inside a disposable VM with:
//!
//! ```sh
//! sudo ./scripts/run-t00-matrix.sh
//! ```

use aegis_cli::bpf_harness::{
    build_eth_arp, build_eth_ipv4_raw_header, build_eth_ipv4_tcp, build_eth_ipv4_tcp_fragment,
    build_eth_ipv4_udp, build_eth_ipv4_udp_fragment, build_eth_ipv4_with_options_tcp,
    build_eth_ipv6_atomic_fragment_tcp, build_eth_ipv6_ext_chain, build_eth_ipv6_fragment,
    build_eth_ipv6_proto, build_eth_ipv6_sctp, build_eth_ipv6_tcp, build_eth_ipv6_udp,
    build_eth_vlan_ipv4_tcp, build_raw_ipv4_tcp, build_tcp_header_bytes, build_udp_payload_bytes,
    resolve_tc_object_path, resolve_xdp_object_path, TcHarness, XdpHarness, TCP_ACK, TCP_FIN,
    TCP_PSH, TCP_SYN, TCP_URG, TC_ACT_OK, TC_ACT_SHOT, XDP_DROP, XDP_PASS,
};
use aegis_cli::command_handler::{
    execute_repl_line, execute_repl_line_all, handle_command, BlocklistMaps, ReplOutcome,
};
use aegis_cli::config::{
    load_startup_rules_config, AegisConfig, Config, EgressCidrRule, EgressRule, Rule,
};
use aegis_cli::event_loop::maybe_autoban_on_event;
use aegis_cli::feeds::{
    apply_feed_content_to_maps, sync_parsed_feeds_to_maps, FeedCategory, FeedConfig, FeedTargetMaps,
};
use aegis_cli::map_manager::{
    run_feeds_load_command, run_feeds_load_command_in_dir, BLOCK_TAG_STATIC_YAML, INSTANCE_ENV,
};
use aegis_common::{
    FlowKey, FlowKeyIpv6, PacketLog, ACTION_ALERT, ACTION_DROP, GLOBAL_SYN_RATE_THRESHOLD,
    HOOK_XDP, NEXTHDR_DEST, NEXTHDR_ESP, NEXTHDR_FRAGMENT, NEXTHDR_GRE, NEXTHDR_HOP, NEXTHDR_NONE,
    NEXTHDR_OSPF, NEXTHDR_ROUTING, NEXTHDR_SCTP, NEXTHDR_TCP, NEXTHDR_UDP, REASON_PORTSCAN,
    REASON_RATELIMIT, THREAT_FLOOD_SYN, THREAT_INCOMING_SYN, THREAT_SCAN_NULL, THREAT_SCAN_PORT,
    THREAT_SCAN_SYNFIN, THREAT_SCAN_XMAS,
};
use std::fs;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

const MATRIX_CASES: [(&str, &str); 12] = [
    ("M01", "T04"),
    ("M02", "T02"),
    ("M03", "T03"),
    ("M04", "T08"),
    ("M05", "T01"),
    ("M06", "T10"),
    ("M07", "T08"),
    ("M08", "T05"),
    ("M09", "T06"),
    ("M10", "T06"),
    ("M11", "T07"),
    ("M12", "T11"),
];

fn empty_config() -> Config {
    Config {
        rules: vec![],
        egress_rules: vec![],
        egress_cidrs: vec![],
        remote_log: None,
        blocked_countries: vec![],
    }
}

fn drop_rule_v4(ip: Ipv4Addr, port: u16, proto: &str) -> Rule {
    Rule {
        ip: ip.into(),
        port,
        proto: proto.to_string(),
        advanced: Default::default(),
        webhooks: Default::default(),
        action: "drop".to_string(),
    }
}

fn unique_temp_path(label: &str) -> std::path::PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    std::env::temp_dir().join(format!(
        "aegis-t00-{}-{}-{}",
        label,
        std::process::id(),
        nanos
    ))
}

#[test]
fn test_matrix_registry_covers_all_12_spec_cases() {
    assert_eq!(MATRIX_CASES.len(), 12);
    for (idx, (id, _task)) in MATRIX_CASES.iter().enumerate() {
        assert_eq!(*id, format!("M{:02}", idx + 1));
    }

    let xdp = resolve_xdp_object_path();
    let tc = resolve_tc_object_path();
    if xdp.exists() {
        let bytes = fs::read(&xdp).unwrap();
        assert_eq!(&bytes[..4], b"\x7fELF", "XDP object is not ELF");
    }
    if tc.exists() {
        let bytes = fs::read(&tc).unwrap();
        assert_eq!(&bytes[..4], b"\x7fELF", "TC object is not ELF");
    }
}

/// M01 (T04): Banned 203.0.113.10 on veth0 must be dropped on ingress.
/// Expected to FAIL on baseline 843b6d3 because reversed `to_be_bytes()`
/// whitelists 203.0.113.10 on virtual interfaces.
#[test]
#[ignore = "T00 acceptance matrix: run in disposable VM with CAP_BPF via ./scripts/run-t00-matrix.sh"]
fn matrix_01_t04_banned_203_0_113_10_on_veth_drops() {
    let banned = Ipv4Addr::new(203, 0, 113, 10);
    let mut cfg = empty_config();
    cfg.rules.push(drop_rule_v4(banned, 0, ""));

    let harness = XdpHarness::load("veth0", &cfg, &AegisConfig::default()).unwrap();
    let pkt = build_eth_ipv4_tcp(banned, Ipv4Addr::new(192, 0, 2, 1), 41000, 443, TCP_SYN);
    let res = harness.run_packet(&pkt).unwrap();
    assert_eq!(
        res.retval, XDP_DROP,
        "M01/T04: banned {banned} on veth0 must return XDP_DROP"
    );
}

/// M01b (T04): Built-in whitelist must be gone (no implicit RFC1918/loopback/link-local
/// or reversed-endian bypass), and explicit LPM allowlist CIDRs must work for both v4 and v6.
#[test]
#[ignore = "T00 acceptance matrix: run in disposable VM with CAP_BPF via ./scripts/run-t00-matrix.sh"]
fn matrix_01b_t04_explicit_lpm_allowlist_v4_and_v6_and_no_implicit_whitelist() {
    let dst_v4 = Ipv4Addr::new(192, 0, 2, 1);
    let dst_v6: Ipv6Addr = "2001:db8::1".parse().unwrap();

    // Part 1: empty allowlist -> every banned host (public, reversed-endian, private,
    // loopback, link-local) must DROP on veth0.
    let v4_banned = [
        Ipv4Addr::new(203, 0, 113, 10),
        Ipv4Addr::new(198, 51, 100, 127),
        Ipv4Addr::new(8, 8, 168, 192),
        Ipv4Addr::new(10, 1, 2, 3),
        Ipv4Addr::new(192, 168, 1, 20),
        Ipv4Addr::new(127, 0, 0, 1),
    ];
    let mut cfg1 = empty_config();
    for ip in v4_banned {
        cfg1.rules.push(drop_rule_v4(ip, 0, ""));
    }
    let h1 = XdpHarness::load("veth0", &cfg1, &AegisConfig::default()).unwrap();
    {
        let mut bl6 = h1.policy.blocklist_v6.lock().unwrap();
        for v6_str in ["fe80::1", "::1"] {
            let ip6: Ipv6Addr = v6_str.parse().unwrap();
            let key = FlowKeyIpv6 {
                src_ip: ip6.octets(),
                dst_port: 0,
                proto: 0,
                _pad: 0,
            };
            bl6.insert(key, BLOCK_TAG_STATIC_YAML, 0).unwrap();
        }
    }

    for ip in v4_banned {
        let pkt = build_eth_ipv4_tcp(ip, dst_v4, 41100, 443, TCP_SYN);
        assert_eq!(
            h1.run_packet(&pkt).unwrap().retval,
            XDP_DROP,
            "M01b/T04: {ip} must DROP on veth0 without explicit allowlist"
        );
    }
    for v6_str in ["fe80::1", "::1"] {
        let ip6: Ipv6Addr = v6_str.parse().unwrap();
        let pkt = build_eth_ipv6_tcp(ip6, dst_v6, 41101, 443, TCP_SYN);
        assert_eq!(
            h1.run_packet(&pkt).unwrap().retval,
            XDP_DROP,
            "M01b/T04: {v6_str} must DROP on veth0 without explicit allowlist"
        );
    }
    drop(h1);

    // Part 2: explicit LPM allowlist for v4 (/8) and v6 (/48) overrides blocklist.
    let mut sys_cfg = AegisConfig::default();
    sys_cfg.allowlist.ips = vec!["10.0.0.0/8".to_string(), "2001:db8:a110::/48".to_string()];

    let mut cfg2 = empty_config();
    cfg2.rules
        .push(drop_rule_v4(Ipv4Addr::new(10, 1, 2, 3), 0, ""));
    cfg2.rules
        .push(drop_rule_v4(Ipv4Addr::new(203, 0, 113, 10), 0, ""));
    let h2 = XdpHarness::load("veth0", &cfg2, &sys_cfg).unwrap();
    {
        let mut bl6 = h2.policy.blocklist_v6.lock().unwrap();
        for v6_str in ["2001:db8:a110::42", "2001:db8:dead::1"] {
            let ip6: Ipv6Addr = v6_str.parse().unwrap();
            let key = FlowKeyIpv6 {
                src_ip: ip6.octets(),
                dst_port: 0,
                proto: 0,
                _pad: 0,
            };
            bl6.insert(key, BLOCK_TAG_STATIC_YAML, 0).unwrap();
        }
    }

    let v4_allowed = build_eth_ipv4_tcp(Ipv4Addr::new(10, 1, 2, 3), dst_v4, 41200, 443, TCP_SYN);
    let v4_blocked =
        build_eth_ipv4_tcp(Ipv4Addr::new(203, 0, 113, 10), dst_v4, 41201, 443, TCP_SYN);
    let v6_allowed = build_eth_ipv6_tcp(
        "2001:db8:a110::42".parse().unwrap(),
        dst_v6,
        41202,
        443,
        TCP_SYN,
    );
    let v6_blocked = build_eth_ipv6_tcp(
        "2001:db8:dead::1".parse().unwrap(),
        dst_v6,
        41203,
        443,
        TCP_SYN,
    );

    assert_eq!(
        h2.run_packet(&v4_allowed).unwrap().retval,
        XDP_PASS,
        "M01b/T04: explicit IPv4 LPM allowlist 10.0.0.0/8 must PASS 10.1.2.3"
    );
    assert_eq!(
        h2.run_packet(&v4_blocked).unwrap().retval,
        XDP_DROP,
        "M01b/T04: non-allowlisted 203.0.113.10 must DROP"
    );
    assert_eq!(
        h2.run_packet(&v6_allowed).unwrap().retval,
        XDP_PASS,
        "M01b/T04: explicit IPv6 LPM allowlist 2001:db8:a110::/48 must PASS"
    );
    assert_eq!(
        h2.run_packet(&v6_blocked).unwrap().retval,
        XDP_DROP,
        "M01b/T04: non-allowlisted IPv6 2001:db8:dead::1 must DROP"
    );
}

/// M02 (T02): `block X 22`, `block X 22 tcp`, and YAML `proto: tcp, port: 0` must all DROP.
/// Expected to FAIL on baseline 843b6d3 (missing partial lookups + CLI proto parse bug).
#[test]
#[ignore = "T00 acceptance matrix: run in disposable VM with CAP_BPF via ./scripts/run-t00-matrix.sh"]
fn matrix_02_t02_block_port_and_proto_variants_drop() {
    let ip_port_only = Ipv4Addr::new(198, 51, 100, 21);
    let ip_port_proto = Ipv4Addr::new(198, 51, 100, 22);
    let ip_proto_only = Ipv4Addr::new(198, 51, 100, 23);

    let mut cfg = empty_config();
    cfg.rules.push(drop_rule_v4(ip_proto_only, 0, "tcp"));

    let harness = XdpHarness::load("eth0", &cfg, &AegisConfig::default()).unwrap();
    {
        let mut blocklist = harness.policy.blocklist.lock().unwrap();
        handle_command(&mut blocklist, vec!["block", "198.51.100.21", "22"]).unwrap();
        handle_command(&mut blocklist, vec!["block", "198.51.100.22", "22", "tcp"]).unwrap();
    }

    for (label, ip) in [
        ("block X 22", ip_port_only),
        ("block X 22 tcp", ip_port_proto),
        ("yaml proto=tcp port=0", ip_proto_only),
    ] {
        let pkt = build_eth_ipv4_tcp(ip, Ipv4Addr::new(192, 0, 2, 1), 42000, 22, TCP_SYN);
        let res = harness.run_packet(&pkt).unwrap();
        assert_eq!(
            res.retval, XDP_DROP,
            "M02/T02: rule variant '{label}' must DROP TCP/22 from {ip}"
        );
    }
}

/// M02b (T02): verify all 4 lookup forms `(ip,port,proto)`, `(ip,port,*)`, `(ip,*,proto)`,
/// `(ip,*,*)` on both IPv4 and IPv6 with negative selectivity checks, plus strict rejection
/// of garbage CLI inputs without inserting wildcard entries.
#[test]
#[ignore = "T00 acceptance matrix: run in disposable VM with CAP_BPF via ./scripts/run-t00-matrix.sh"]
fn matrix_02b_t02_all_four_combinations_v4_v6_and_strict_rejection() {
    let dst_v4 = Ipv4Addr::new(192, 0, 2, 1);
    let dst_v6: Ipv6Addr = "2001:db8::1".parse().unwrap();

    let harness = XdpHarness::load("eth0", &empty_config(), &AegisConfig::default()).unwrap();

    let v4_exact = Ipv4Addr::new(198, 51, 100, 31);
    let v4_port = Ipv4Addr::new(198, 51, 100, 32);
    let v4_proto = Ipv4Addr::new(198, 51, 100, 33);
    let v4_wild = Ipv4Addr::new(198, 51, 100, 34);
    let v4_bad = Ipv4Addr::new(198, 51, 100, 35);

    {
        let mut blocklist = harness.policy.blocklist.lock().unwrap();
        // All 4 IPv4 combinations via production CLI handler
        handle_command(&mut blocklist, vec!["block", "198.51.100.31", "22", "tcp"]).unwrap();
        handle_command(&mut blocklist, vec!["block", "198.51.100.32", "53", "*"]).unwrap();
        handle_command(&mut blocklist, vec!["block", "198.51.100.33", "*", "udp"]).unwrap();
        handle_command(&mut blocklist, vec!["block", "198.51.100.34", "*", "*"]).unwrap();

        // Garbage inputs must error and insert nothing (no silent widening to 0/0)
        assert!(handle_command(&mut blocklist, vec!["block", "198.51.100.35", "ssh"]).is_err());
        assert!(
            handle_command(&mut blocklist, vec!["block", "198.51.100.35", "22", "tpc"]).is_err()
        );
        assert!(handle_command(&mut blocklist, vec!["block", "not-an-ip", "22", "tcp"]).is_err());
        assert!(handle_command(&mut blocklist, vec!["block"]).is_err());
        assert!(handle_command(
            &mut blocklist,
            vec!["block", "198.51.100.35", "22", "tcp", "extra"]
        )
        .is_err());
    }

    // IPv4 positive & negative checks
    assert_eq!(
        harness
            .run_packet(&build_eth_ipv4_tcp(v4_exact, dst_v4, 42001, 22, TCP_SYN))
            .unwrap()
            .retval,
        XDP_DROP
    );
    assert_eq!(
        harness
            .run_packet(&build_eth_ipv4_tcp(v4_exact, dst_v4, 42001, 443, TCP_SYN))
            .unwrap()
            .retval,
        XDP_PASS
    );
    assert_eq!(
        harness
            .run_packet(&build_eth_ipv4_udp(v4_exact, dst_v4, 42001, 22, b"hi"))
            .unwrap()
            .retval,
        XDP_PASS
    );

    assert_eq!(
        harness
            .run_packet(&build_eth_ipv4_tcp(v4_port, dst_v4, 42002, 53, TCP_SYN))
            .unwrap()
            .retval,
        XDP_DROP
    );
    assert_eq!(
        harness
            .run_packet(&build_eth_ipv4_udp(v4_port, dst_v4, 42002, 53, b"q"))
            .unwrap()
            .retval,
        XDP_DROP
    );
    assert_eq!(
        harness
            .run_packet(&build_eth_ipv4_udp(v4_port, dst_v4, 42002, 5353, b"q"))
            .unwrap()
            .retval,
        XDP_PASS
    );

    assert_eq!(
        harness
            .run_packet(&build_eth_ipv4_udp(v4_proto, dst_v4, 42003, 9999, b"u"))
            .unwrap()
            .retval,
        XDP_DROP
    );
    assert_eq!(
        harness
            .run_packet(&build_eth_ipv4_tcp(v4_proto, dst_v4, 42003, 9999, TCP_SYN))
            .unwrap()
            .retval,
        XDP_PASS
    );

    assert_eq!(
        harness
            .run_packet(&build_eth_ipv4_tcp(v4_wild, dst_v4, 42004, 8080, TCP_SYN))
            .unwrap()
            .retval,
        XDP_DROP
    );
    assert_eq!(
        harness
            .run_packet(&build_eth_ipv4_udp(v4_wild, dst_v4, 42004, 8080, b"w"))
            .unwrap()
            .retval,
        XDP_DROP
    );

    // Rejected garbage CLI rules left no wildcard entry
    assert_eq!(
        harness
            .run_packet(&build_eth_ipv4_tcp(v4_bad, dst_v4, 42005, 22, TCP_SYN))
            .unwrap()
            .retval,
        XDP_PASS
    );

    // IPv6 all 4 combinations directly in BLOCKLIST_IPV6
    let v6_exact: Ipv6Addr = "2001:db8:20::1".parse().unwrap();
    let v6_port: Ipv6Addr = "2001:db8:20::2".parse().unwrap();
    let v6_proto: Ipv6Addr = "2001:db8:20::3".parse().unwrap();
    let v6_wild: Ipv6Addr = "2001:db8:20::4".parse().unwrap();
    {
        let mut bl6 = harness.policy.blocklist_v6.lock().unwrap();
        bl6.insert(
            FlowKeyIpv6 {
                src_ip: v6_exact.octets(),
                dst_port: 22,
                proto: 6,
                _pad: 0,
            },
            1,
            0,
        )
        .unwrap();
        bl6.insert(
            FlowKeyIpv6 {
                src_ip: v6_port.octets(),
                dst_port: 53,
                proto: 0,
                _pad: 0,
            },
            1,
            0,
        )
        .unwrap();
        bl6.insert(
            FlowKeyIpv6 {
                src_ip: v6_proto.octets(),
                dst_port: 0,
                proto: 17,
                _pad: 0,
            },
            1,
            0,
        )
        .unwrap();
        bl6.insert(
            FlowKeyIpv6 {
                src_ip: v6_wild.octets(),
                dst_port: 0,
                proto: 0,
                _pad: 0,
            },
            1,
            0,
        )
        .unwrap();
    }

    assert_eq!(
        harness
            .run_packet(&build_eth_ipv6_tcp(v6_exact, dst_v6, 43001, 22, TCP_SYN))
            .unwrap()
            .retval,
        XDP_DROP
    );
    assert_eq!(
        harness
            .run_packet(&build_eth_ipv6_tcp(v6_exact, dst_v6, 43001, 443, TCP_SYN))
            .unwrap()
            .retval,
        XDP_PASS
    );
    assert_eq!(
        harness
            .run_packet(&build_eth_ipv6_udp(v6_exact, dst_v6, 43001, 22, b"x"))
            .unwrap()
            .retval,
        XDP_PASS
    );

    assert_eq!(
        harness
            .run_packet(&build_eth_ipv6_tcp(v6_port, dst_v6, 43002, 53, TCP_SYN))
            .unwrap()
            .retval,
        XDP_DROP
    );
    assert_eq!(
        harness
            .run_packet(&build_eth_ipv6_udp(v6_port, dst_v6, 43002, 53, b"q"))
            .unwrap()
            .retval,
        XDP_DROP
    );
    assert_eq!(
        harness
            .run_packet(&build_eth_ipv6_udp(v6_port, dst_v6, 43002, 5353, b"q"))
            .unwrap()
            .retval,
        XDP_PASS
    );

    assert_eq!(
        harness
            .run_packet(&build_eth_ipv6_udp(v6_proto, dst_v6, 43003, 9999, b"u"))
            .unwrap()
            .retval,
        XDP_DROP
    );
    assert_eq!(
        harness
            .run_packet(&build_eth_ipv6_tcp(v6_proto, dst_v6, 43003, 9999, TCP_SYN))
            .unwrap()
            .retval,
        XDP_PASS
    );

    assert_eq!(
        harness
            .run_packet(&build_eth_ipv6_tcp(v6_wild, dst_v6, 43004, 8080, TCP_SYN))
            .unwrap()
            .retval,
        XDP_DROP
    );
}

/// M03 (T03): IPv6 /128 host and /48 CIDR rules parsed from YAML must DROP on ingress.
/// Expected to FAIL on baseline 843b6d3 (`Rule.ip` is `Ipv4Addr` only).
#[test]
#[ignore = "T00 acceptance matrix: run in disposable VM with CAP_BPF via ./scripts/run-t00-matrix.sh"]
fn matrix_03_t03_ipv6_ingress_host_and_cidr_drop() {
    let yaml_path = unique_temp_path("m03.yaml");
    let yaml = r#"
rules:
  - ip: "2001:db8:dead::10"
    action: drop
  - ip: "2001:db8:beef::/48"
    action: drop
"#;
    fs::write(&yaml_path, yaml).unwrap();
    let cfg = Config::load(yaml_path.to_str().unwrap())
        .expect("M03/T03: Config::load must accept IPv6 /128 and /48 ingress rules");
    let _ = fs::remove_file(&yaml_path);

    let harness = XdpHarness::load("eth0", &cfg, &AegisConfig::default()).unwrap();
    let dst: Ipv6Addr = "2001:db8::1".parse().unwrap();

    let host_pkt = build_eth_ipv6_tcp(
        "2001:db8:dead::10".parse().unwrap(),
        dst,
        43000,
        443,
        TCP_SYN,
    );
    assert_eq!(
        harness.run_packet(&host_pkt).unwrap().retval,
        XDP_DROP,
        "M03/T03: IPv6 /128 ingress rule must DROP"
    );

    let cidr_pkt = build_eth_ipv6_tcp(
        "2001:db8:beef:1234::42".parse().unwrap(),
        dst,
        43001,
        443,
        TCP_SYN,
    );
    assert_eq!(
        harness.run_packet(&cidr_pkt).unwrap().retval,
        XDP_DROP,
        "M03/T03: IPv6 /48 ingress rule must DROP"
    );
}

/// M03b (T03): IPv6 host/port/proto/CIDR via REPL (including manual CIDRs with threat_feeds=false),
/// rejection of CIDR+port/proto, unblock recovery, and dual-stack feed ingestion.
#[test]
#[ignore = "T00 acceptance matrix: run in disposable VM with CAP_BPF via ./scripts/run-t00-matrix.sh"]
fn matrix_03b_t03_ipv6_cli_yaml_cidr_and_feed_parity() {
    let dst_v4 = Ipv4Addr::new(192, 0, 2, 1);
    let dst_v6: Ipv6Addr = "2001:db8::1".parse().unwrap();

    // Part 1: Manual IPv6 host, port+proto, and v4/v6 CIDRs enforced even with threat_feeds=false.
    let mut sys_cfg = AegisConfig::default();
    sys_cfg.modules.threat_feeds = false;
    let harness = XdpHarness::load("eth0", &empty_config(), &sys_cfg).unwrap();
    {
        let mut v4 = harness.policy.blocklist.lock().unwrap();
        let mut v6 = harness.policy.blocklist_v6.lock().unwrap();
        let mut cidr_v4 = harness
            .policy
            .manual_cidr_blocklist
            .as_ref()
            .unwrap()
            .lock()
            .unwrap();
        let mut cidr_v6 = harness
            .policy
            .manual_cidr_blocklist_v6
            .as_ref()
            .unwrap()
            .lock()
            .unwrap();
        let mut maps = BlocklistMaps {
            v4: &mut v4,
            v6: Some(&mut v6),
            cidr_v4: Some(&mut cidr_v4),
            cidr_v6: Some(&mut cidr_v6),
        };

        for cmd in [
            "block 2001:db8:c1::1",
            "block 2001:db8:c1::2 22 tcp",
            "block 2001:db8:c2::/48",
            "block 198.51.100.0/24",
        ] {
            assert_eq!(
                execute_repl_line_all(&mut maps, cmd).unwrap(),
                ReplOutcome::Handled,
                "M03b/T03: '{cmd}' must succeed"
            );
        }
        assert!(matches!(
            execute_repl_line_all(&mut maps, "block 2001:db8:c2::/48 22 tcp"),
            Ok(ReplOutcome::CommandError(_))
        ));
    }

    assert_eq!(
        harness
            .run_packet(&build_eth_ipv6_tcp(
                "2001:db8:c1::1".parse().unwrap(),
                dst_v6,
                43100,
                443,
                TCP_SYN
            ))
            .unwrap()
            .retval,
        XDP_DROP
    );
    assert_eq!(
        harness
            .run_packet(&build_eth_ipv6_tcp(
                "2001:db8:c1::2".parse().unwrap(),
                dst_v6,
                43101,
                22,
                TCP_SYN
            ))
            .unwrap()
            .retval,
        XDP_DROP
    );
    assert_eq!(
        harness
            .run_packet(&build_eth_ipv6_tcp(
                "2001:db8:c1::2".parse().unwrap(),
                dst_v6,
                43102,
                443,
                TCP_SYN
            ))
            .unwrap()
            .retval,
        XDP_PASS
    );
    assert_eq!(
        harness
            .run_packet(&build_eth_ipv6_tcp(
                "2001:db8:c2:99::5".parse().unwrap(),
                dst_v6,
                43103,
                443,
                TCP_SYN
            ))
            .unwrap()
            .retval,
        XDP_DROP
    );
    assert_eq!(
        harness
            .run_packet(&build_eth_ipv4_tcp(
                Ipv4Addr::new(198, 51, 100, 77),
                dst_v4,
                43104,
                443,
                TCP_SYN
            ))
            .unwrap()
            .retval,
        XDP_DROP
    );

    // Unblock restores PASS
    {
        let mut v4 = harness.policy.blocklist.lock().unwrap();
        let mut v6 = harness.policy.blocklist_v6.lock().unwrap();
        let mut cidr_v4 = harness
            .policy
            .manual_cidr_blocklist
            .as_ref()
            .unwrap()
            .lock()
            .unwrap();
        let mut cidr_v6 = harness
            .policy
            .manual_cidr_blocklist_v6
            .as_ref()
            .unwrap()
            .lock()
            .unwrap();
        let mut maps = BlocklistMaps {
            v4: &mut v4,
            v6: Some(&mut v6),
            cidr_v4: Some(&mut cidr_v4),
            cidr_v6: Some(&mut cidr_v6),
        };
        assert_eq!(
            execute_repl_line_all(&mut maps, "unblock 2001:db8:c1::1").unwrap(),
            ReplOutcome::Handled
        );
        assert_eq!(
            execute_repl_line_all(&mut maps, "unblock 2001:db8:c2::/48").unwrap(),
            ReplOutcome::Handled
        );
    }
    assert_eq!(
        harness
            .run_packet(&build_eth_ipv6_tcp(
                "2001:db8:c1::1".parse().unwrap(),
                dst_v6,
                43105,
                443,
                TCP_SYN
            ))
            .unwrap()
            .retval,
        XDP_PASS
    );
    assert_eq!(
        harness
            .run_packet(&build_eth_ipv6_tcp(
                "2001:db8:c2:99::5".parse().unwrap(),
                dst_v6,
                43106,
                443,
                TCP_SYN
            ))
            .unwrap()
            .retval,
        XDP_PASS
    );
    drop(harness);

    // Part 2: Dual-stack threat feed ingestion (without mutating HOME env var).
    let mut feed_sys_cfg = AegisConfig::default();
    feed_sys_cfg.modules.threat_feeds = true;
    let feed_harness = XdpHarness::load("eth0", &empty_config(), &feed_sys_cfg).unwrap();
    let feed_cfg = FeedConfig {
        name: "t03_dual_feed".to_string(),
        url: "https://example.invalid/feed.txt".to_string(),
        category: FeedCategory::Spamhaus,
        enabled: true,
        update_interval_secs: 3600,
    };
    {
        let mut cidr_v4 = feed_harness
            .policy
            .cidr_blocklist
            .as_ref()
            .unwrap()
            .lock()
            .unwrap();
        let mut cidr_v6 = feed_harness
            .policy
            .cidr_blocklist_v6
            .as_ref()
            .unwrap()
            .lock()
            .unwrap();
        let (loaded, errors) = apply_feed_content_to_maps(
            &mut cidr_v4,
            Some(&mut cidr_v6),
            &feed_cfg,
            "198.51.101.0/24\n2001:db8:feed::/48\n",
        );
        assert_eq!(loaded, 2);
        assert_eq!(errors, 0);
    }

    assert_eq!(
        feed_harness
            .run_packet(&build_eth_ipv4_tcp(
                Ipv4Addr::new(198, 51, 101, 42),
                dst_v4,
                43201,
                443,
                TCP_SYN
            ))
            .unwrap()
            .retval,
        XDP_DROP,
        "M03b/T03: IPv4 feed CIDR must DROP"
    );
    assert_eq!(
        feed_harness
            .run_packet(&build_eth_ipv6_tcp(
                "2001:db8:feed:abcd::1".parse().unwrap(),
                dst_v6,
                43202,
                443,
                TCP_SYN
            ))
            .unwrap()
            .retval,
        XDP_DROP,
        "M03b/T03: IPv6 feed CIDR must DROP"
    );
}

/// M04 (T08): IPv6 atomic fragment targeting a blocked TCP port must DROP.
/// Expected to FAIL on baseline 843b6d3 (`NEXTHDR_FRAGMENT` unconditionally returns XDP_PASS).
#[test]
#[ignore = "T00 acceptance matrix: run in disposable VM with CAP_BPF via ./scripts/run-t00-matrix.sh"]
fn matrix_04_t08_ipv6_atomic_fragment_to_blocked_port_drops() {
    let harness = XdpHarness::load("eth0", &empty_config(), &AegisConfig::default()).unwrap();
    let src: Ipv6Addr = "2001:db8:cafe::5".parse().unwrap();
    let dst: Ipv6Addr = "2001:db8::1".parse().unwrap();

    {
        let mut bl6 = harness.policy.blocklist_v6.lock().unwrap();
        let key = FlowKeyIpv6 {
            src_ip: src.octets(),
            dst_port: 22,
            proto: 6,
            _pad: 0,
        };
        bl6.insert(key, BLOCK_TAG_STATIC_YAML, 0).unwrap();
    }

    let pkt = build_eth_ipv6_atomic_fragment_tcp(src, dst, 44000, 22, TCP_SYN);
    let res = harness.run_packet(&pkt).unwrap();
    assert_eq!(
        res.retval, XDP_DROP,
        "M04/T08: IPv6 atomic fragment to blocked port 22 must DROP"
    );
}

/// M04b (T08/R5): Comprehensive IPv6 fragment, extension-chain, and upper-layer
/// protocol matrix on XDP ingress.
#[test]
#[ignore = "T00 acceptance matrix: run in disposable VM with CAP_BPF via ./scripts/run-t00-matrix.sh"]
fn matrix_04b_t08_ipv6_fragments_ext_chains_and_upper_protos_xdp() {
    let src: Ipv6Addr = "2001:db8:cafe::50".parse().unwrap();
    let dst: Ipv6Addr = "2001:db8::1".parse().unwrap();
    let blocked_esp_src: Ipv6Addr = "2001:db8:cafe::51".parse().unwrap();
    let blocked_sctp_src: Ipv6Addr = "2001:db8:cafe::52".parse().unwrap();

    let mut cfg = empty_config();
    cfg.rules.push(Rule {
        ip: src.into(),
        port: 22,
        proto: "tcp".to_string(),
        action: "drop".to_string(),
        advanced: Default::default(),
        webhooks: Default::default(),
    });
    cfg.rules.push(Rule {
        ip: blocked_esp_src.into(),
        port: 0,
        proto: NEXTHDR_ESP.to_string(),
        action: "drop".to_string(),
        advanced: Default::default(),
        webhooks: Default::default(),
    });
    cfg.rules.push(Rule {
        ip: blocked_sctp_src.into(),
        port: 9899,
        proto: NEXTHDR_SCTP.to_string(),
        action: "drop".to_string(),
        advanced: Default::default(),
        webhooks: Default::default(),
    });

    // Default policy: drop_fragments=false, drop_unknown_ipv6_next_header=true
    let default_h = XdpHarness::load("eth0", &cfg, &AegisConfig::default()).unwrap();

    // Atomic fragment to allowed port PASSes; Xmas scan DROPped.
    assert_eq!(
        default_h
            .run_packet(&build_eth_ipv6_atomic_fragment_tcp(
                src, dst, 44001, 443, TCP_SYN
            ))
            .unwrap()
            .retval,
        XDP_PASS,
        "M04b/T08: IPv6 atomic fragment to allowed port 443 must PASS"
    );
    assert_eq!(
        default_h
            .run_packet(&build_eth_ipv6_atomic_fragment_tcp(
                src,
                dst,
                44002,
                443,
                TCP_FIN | TCP_PSH | TCP_URG
            ))
            .unwrap()
            .retval,
        XDP_DROP,
        "M04b/T08: IPv6 atomic fragment TCP Xmas scan must DROP"
    );

    // First fragment to blocked TCP port 22 DROPs even when drop_fragments=false.
    let tcp_22 = build_tcp_header_bytes(44003, 22, TCP_SYN);
    assert_eq!(
        default_h
            .run_packet(&build_eth_ipv6_fragment(
                src,
                dst,
                NEXTHDR_TCP,
                0,
                true,
                &tcp_22
            ))
            .unwrap()
            .retval,
        XDP_DROP,
        "M04b/T08: IPv6 first fragment to blocked TCP/22 must DROP"
    );

    // Legitimate first and non-first UDP fragments PASS when drop_fragments=false.
    let udp_53 = build_udp_payload_bytes(51000, 53, &[0x42; 32]);
    let udp_first = build_eth_ipv6_fragment(src, dst, NEXTHDR_UDP, 0, true, &udp_53);
    let udp_nonfirst = build_eth_ipv6_fragment(src, dst, NEXTHDR_UDP, 8, false, &[0x43; 32]);
    assert_eq!(
        default_h.run_packet(&udp_first).unwrap().retval,
        XDP_PASS,
        "M04b/T08: IPv6 first UDP fragment must PASS by default"
    );
    assert_eq!(
        default_h.run_packet(&udp_nonfirst).unwrap().retval,
        XDP_PASS,
        "M04b/T08: IPv6 non-first UDP fragment must PASS by default"
    );

    // TCP overlap (offset=1), tiny TCP first fragment, and nested Fragment header always DROP.
    assert_eq!(
        default_h
            .run_packet(&build_eth_ipv6_fragment(
                src,
                dst,
                NEXTHDR_TCP,
                1,
                false,
                &[0xAA; 16]
            ))
            .unwrap()
            .retval,
        XDP_DROP,
        "M04b/T08: IPv6 TCP overlap fragment (offset=1) must DROP"
    );
    assert_eq!(
        default_h
            .run_packet(&build_eth_ipv6_fragment(
                src,
                dst,
                NEXTHDR_TCP,
                0,
                true,
                &[0xAA; 8]
            ))
            .unwrap()
            .retval,
        XDP_DROP,
        "M04b/T08: IPv6 tiny TCP first fragment (<20B) must DROP"
    );
    let mut nested_frag = vec![NEXTHDR_FRAGMENT, 0, 0, 0, 1, 2, 3, 4];
    nested_frag.extend_from_slice(&[NEXTHDR_TCP, 0, 0, 0, 5, 6, 7, 8]);
    assert_eq!(
        default_h
            .run_packet(&build_eth_ipv6_ext_chain(
                src,
                dst,
                NEXTHDR_FRAGMENT,
                &nested_frag,
                &build_tcp_header_bytes(44004, 443, TCP_SYN),
            ))
            .unwrap()
            .retval,
        XDP_DROP,
        "M04b/T08: IPv6 nested Fragment header must DROP"
    );

    // Upper-layer protocols: ESP, GRE, OSPF, NONE, SCTP PASS by default, DROP when blocked.
    for (name, nh) in [
        ("ESP", NEXTHDR_ESP),
        ("GRE", NEXTHDR_GRE),
        ("OSPF", NEXTHDR_OSPF),
        ("NONE", NEXTHDR_NONE),
    ] {
        let payload = if nh == NEXTHDR_NONE {
            &[][..]
        } else {
            &[0x11; 16][..]
        };
        assert_eq!(
            default_h
                .run_packet(&build_eth_ipv6_proto(src, dst, nh, payload))
                .unwrap()
                .retval,
            XDP_PASS,
            "M04b/T08: IPv6 {name} ({nh}) must PASS by default"
        );
    }
    assert_eq!(
        default_h
            .run_packet(&build_eth_ipv6_proto(
                blocked_esp_src,
                dst,
                NEXTHDR_ESP,
                &[0x22; 16]
            ))
            .unwrap()
            .retval,
        XDP_DROP,
        "M04b/T08: blocked IPv6 ESP proto rule must DROP"
    );
    assert_eq!(
        default_h
            .run_packet(&build_eth_ipv6_sctp(src, dst, 5000, 9900, &[0x33; 8]))
            .unwrap()
            .retval,
        XDP_PASS,
        "M04b/T08: allowed IPv6 SCTP must PASS"
    );
    assert_eq!(
        default_h
            .run_packet(&build_eth_ipv6_sctp(
                blocked_sctp_src,
                dst,
                5000,
                9899,
                &[0x33; 8]
            ))
            .unwrap()
            .retval,
        XDP_DROP,
        "M04b/T08: blocked IPv6 SCTP port 9899 must DROP"
    );
    assert_eq!(
        default_h
            .run_packet(&build_eth_ipv6_sctp(
                blocked_sctp_src,
                dst,
                5000,
                9900,
                &[0x33; 8]
            ))
            .unwrap()
            .retval,
        XDP_PASS,
        "M04b/T08: unblocked IPv6 SCTP port 9900 must PASS"
    );

    // Hop-by-Hop at hop 0 PASS (and DROP if blocked port); at hop 1 DROP.
    let hbh_ok = [NEXTHDR_TCP, 0, 0, 0, 0, 0, 0, 0];
    assert_eq!(
        default_h
            .run_packet(&build_eth_ipv6_ext_chain(
                src,
                dst,
                NEXTHDR_HOP,
                &hbh_ok,
                &build_tcp_header_bytes(44010, 443, TCP_SYN),
            ))
            .unwrap()
            .retval,
        XDP_PASS,
        "M04b/T08: IPv6 Hop-by-Hop at hop 0 + TCP/443 must PASS"
    );
    assert_eq!(
        default_h
            .run_packet(&build_eth_ipv6_ext_chain(
                src,
                dst,
                NEXTHDR_HOP,
                &hbh_ok,
                &build_tcp_header_bytes(44010, 22, TCP_SYN),
            ))
            .unwrap()
            .retval,
        XDP_DROP,
        "M04b/T08: IPv6 Hop-by-Hop at hop 0 + blocked TCP/22 must DROP"
    );
    let mut misplaced_hbh = vec![NEXTHDR_HOP, 0, 0, 0, 0, 0, 0, 0];
    misplaced_hbh.extend_from_slice(&[NEXTHDR_TCP, 0, 0, 0, 0, 0, 0, 0]);
    assert_eq!(
        default_h
            .run_packet(&build_eth_ipv6_ext_chain(
                src,
                dst,
                NEXTHDR_DEST,
                &misplaced_hbh,
                &build_tcp_header_bytes(44011, 443, TCP_SYN),
            ))
            .unwrap()
            .retval,
        XDP_DROP,
        "M04b/T08: IPv6 Hop-by-Hop at hop 1 must DROP"
    );

    // Routing Type 0 DROP.
    let rt0 = [NEXTHDR_TCP, 0, 0, 0, 0, 0, 0, 0]; // routing_type = 0
    assert_eq!(
        default_h
            .run_packet(&build_eth_ipv6_ext_chain(
                src,
                dst,
                NEXTHDR_ROUTING,
                &rt0,
                &build_tcp_header_bytes(44012, 443, TCP_SYN),
            ))
            .unwrap()
            .retval,
        XDP_DROP,
        "M04b/T08: IPv6 Routing Type 0 must DROP"
    );

    // 4 Destination Options headers (chain exceeds 4-hop limit) DROP.
    let mut four_dest = Vec::new();
    for _ in 0..3 {
        four_dest.extend_from_slice(&[NEXTHDR_DEST, 0, 0, 0, 0, 0, 0, 0]);
    }
    four_dest.extend_from_slice(&[NEXTHDR_TCP, 0, 0, 0, 0, 0, 0, 0]);
    assert_eq!(
        default_h
            .run_packet(&build_eth_ipv6_ext_chain(
                src,
                dst,
                NEXTHDR_DEST,
                &four_dest,
                &build_tcp_header_bytes(44013, 443, TCP_SYN),
            ))
            .unwrap()
            .retval,
        XDP_DROP,
        "M04b/T08: IPv6 4-ext-header chain must DROP"
    );

    // Unknown Next Header (253) DROPs by default.
    assert_eq!(
        default_h
            .run_packet(&build_eth_ipv6_proto(src, dst, 253, &[0x55; 8]))
            .unwrap()
            .retval,
        XDP_DROP,
        "M04b/T08: IPv6 unknown Next Header (253) must DROP by default"
    );

    // With drop_fragments=true: atomic PASSes, non-atomic first & non-first DROP.
    let mut drop_frag_cfg = AegisConfig::default();
    drop_frag_cfg.policy.drop_fragments = true;
    let drop_frag_h = XdpHarness::load("eth0", &cfg, &drop_frag_cfg).unwrap();
    assert_eq!(
        drop_frag_h
            .run_packet(&build_eth_ipv6_atomic_fragment_tcp(
                src, dst, 44020, 443, TCP_SYN
            ))
            .unwrap()
            .retval,
        XDP_PASS,
        "M04b/T08: IPv6 atomic fragment must still PASS when drop_fragments=true"
    );
    assert_eq!(
        drop_frag_h.run_packet(&udp_first).unwrap().retval,
        XDP_DROP,
        "M04b/T08: IPv6 first UDP fragment must DROP when drop_fragments=true"
    );
    assert_eq!(
        drop_frag_h.run_packet(&udp_nonfirst).unwrap().retval,
        XDP_DROP,
        "M04b/T08: IPv6 non-first UDP fragment must DROP when drop_fragments=true"
    );

    // With drop_unknown_ipv6_next_header=false: unknown 253 PASSes, OOB ext header STILL DROPs.
    let mut allow_unk_cfg = AegisConfig::default();
    allow_unk_cfg.policy.drop_unknown_ipv6_next_header = false;
    let allow_unk_h = XdpHarness::load("eth0", &cfg, &allow_unk_cfg).unwrap();
    assert_eq!(
        allow_unk_h
            .run_packet(&build_eth_ipv6_proto(src, dst, 253, &[0x55; 8]))
            .unwrap()
            .retval,
        XDP_PASS,
        "M04b/T08: IPv6 unknown Next Header (253) must PASS when drop_unknown_ipv6_next_header=false"
    );
    let oob_ext = [NEXTHDR_TCP, 250, 0, 0, 0, 0, 0, 0];
    assert_eq!(
        allow_unk_h
            .run_packet(&build_eth_ipv6_ext_chain(
                src,
                dst,
                NEXTHDR_DEST,
                &oob_ext,
                &[0x66; 8],
            ))
            .unwrap()
            .retval,
        XDP_DROP,
        "M04b/T08: IPv6 OOB ext header length must always DROP"
    );
}

/// M05 (T01): Spoofed SYN flood must produce ZERO auto-ban entries in BLOCKLIST.
/// Expected to FAIL on baseline 843b6d3 (`maybe_autoban_on_event` bans `THREAT_FLOOD_SYN`).
#[test]
#[ignore = "T00 acceptance matrix: run in disposable VM with CAP_BPF via ./scripts/run-t00-matrix.sh"]
fn matrix_05_t01_spoofed_syn_flood_causes_zero_autobans() {
    let mut sys_cfg = AegisConfig::default();
    sys_cfg.modules.rate_limit = true;
    let mut harness = XdpHarness::load("eth0", &empty_config(), &sys_cfg).unwrap();

    let spoofed = Ipv4Addr::new(198, 51, 100, 77);
    let dst = Ipv4Addr::new(192, 0, 2, 1);
    for i in 0u16..205 {
        let pkt = build_eth_ipv4_tcp(spoofed, dst, 40000 + i, 443, TCP_SYN);
        let _ = harness.run_packet(&pkt).unwrap();
    }

    let events = harness.drain_v4_events();
    let ban_count = AtomicUsize::new(0);
    let mut inserted = 0usize;
    {
        let mut blocklist = harness.policy.blocklist.lock().unwrap();
        for ev in &events {
            if maybe_autoban_on_event(ev, &sys_cfg.autoban, &mut blocklist, &ban_count)
                .unwrap_or(false)
            {
                inserted += 1;
            }
        }
    }

    assert_eq!(
        inserted,
        0,
        "M05/T01: spoofed SYN flood must add 0 entries to BLOCKLIST (events={})",
        events.len()
    );
}

/// M05b (T01): Even with `[autoban] enabled = true`, spoofed SYN floods trigger
/// XDP rate limiting while inserting zero entries into BLOCKLIST and leaving
/// legitimate non-SYN traffic passing from the spoofed victim IPs.
#[test]
#[ignore = "T00 acceptance matrix: run in disposable VM with CAP_BPF via ./scripts/run-t00-matrix.sh"]
fn matrix_05b_t01_rate_limit_active_and_zero_autobans_even_when_enabled() {
    let mut sys_cfg = AegisConfig::default();
    sys_cfg.modules.rate_limit = true;
    sys_cfg.autoban.enabled = true;
    let mut harness = XdpHarness::load("eth0", &empty_config(), &sys_cfg).unwrap();

    let victim_a = Ipv4Addr::new(1, 1, 1, 1);
    let victim_b = Ipv4Addr::new(198, 51, 100, 88);
    let dst = Ipv4Addr::new(192, 0, 2, 1);

    for victim in [victim_a, victim_b] {
        let mut drops = 0usize;
        for i in 0u16..210 {
            let pkt = build_eth_ipv4_tcp(victim, dst, 45000 + i, 443, TCP_SYN);
            if harness.run_packet(&pkt).unwrap().retval == XDP_DROP {
                drops += 1;
            }
        }
        assert!(
            drops >= 10,
            "M05b/T01: XDP SYN rate limit must stay active for {victim} (drops={drops})"
        );
    }

    let events = harness.drain_v4_events();
    assert!(
        !events.is_empty(),
        "M05b/T01: expected rate-limit events from EVENTS ring buffer"
    );
    assert!(
        events.iter().any(|ev| ev.threat_type == THREAT_FLOOD_SYN),
        "M05b/T01: expected at least one THREAT_FLOOD_SYN event"
    );

    let ban_count = AtomicUsize::new(0);
    let mut inserted = 0usize;
    let blocklist_entries = {
        let mut blocklist = harness.policy.blocklist.lock().unwrap();
        for ev in &events {
            if maybe_autoban_on_event(ev, &sys_cfg.autoban, &mut blocklist, &ban_count).unwrap() {
                inserted += 1;
            }
        }
        for threat in [
            THREAT_FLOOD_SYN,
            THREAT_SCAN_PORT,
            THREAT_SCAN_XMAS,
            THREAT_SCAN_NULL,
            THREAT_SCAN_SYNFIN,
            THREAT_INCOMING_SYN,
        ] {
            let synthetic = PacketLog {
                src_ip: u32::from(victim_a).to_be(),
                dst_ip: u32::from(dst).to_be(),
                src_port: 50000,
                dst_port: 443,
                proto: 6,
                tcp_flags: TCP_SYN,
                action: 1,
                reason: 0,
                threat_type: threat,
                hook: HOOK_XDP,
                packet_len: 54,
                _pad: [0; 4],
                timestamp: 1,
            };
            if maybe_autoban_on_event(&synthetic, &sys_cfg.autoban, &mut blocklist, &ban_count)
                .unwrap()
            {
                inserted += 1;
            }
        }
        blocklist.iter().count()
    };

    assert_eq!(inserted, 0, "M05b/T01: zero auto-bans allowed");
    assert_eq!(
        ban_count.load(Ordering::Relaxed),
        0,
        "M05b/T01: ban_count must stay 0"
    );
    assert_eq!(blocklist_entries, 0, "M05b/T01: BLOCKLIST must stay empty");

    for victim in [victim_a, victim_b] {
        let ack_pkt = build_eth_ipv4_tcp(victim, dst, 46000, 443, TCP_ACK);
        assert_eq!(
            harness.run_packet(&ack_pkt).unwrap().retval,
            XDP_PASS,
            "M05b/T01: non-SYN TCP_ACK from spoofed victim {victim} must still PASS"
        );
    }
}

/// M06 (T10): IPv6 SYN flood must be rate-limited.
/// Expected to FAIL on baseline 843b6d3 (IPv6 path has no SYN rate limiting).
#[test]
#[ignore = "T00 acceptance matrix: run in disposable VM with CAP_BPF via ./scripts/run-t00-matrix.sh"]
fn matrix_06_t10_ipv6_syn_flood_is_rate_limited() {
    let mut sys_cfg = AegisConfig::default();
    sys_cfg.modules.rate_limit = true;
    let harness = XdpHarness::load("eth0", &empty_config(), &sys_cfg).unwrap();

    let src: Ipv6Addr = "2001:db8:f100::9".parse().unwrap();
    let dst: Ipv6Addr = "2001:db8::1".parse().unwrap();
    let mut drops = 0usize;
    for i in 0u16..250 {
        let pkt = build_eth_ipv6_tcp(src, dst, 30000 + i, 443, TCP_SYN);
        if harness.run_packet(&pkt).unwrap().retval == XDP_DROP {
            drops += 1;
        }
    }

    assert!(
        drops > 0,
        "M06/T10: IPv6 SYN flood must trigger rate limiting (drops > 0)"
    );
}

/// M06b (T10): IPv6 per-source SYN rate limiting parity, zero collateral drop
/// within the same /64, non-destructive cross-CPU `GLOBAL_SYN_CTR` (`Array<u64>`),
/// and `modules.rate_limit = false` toggle behavior.
#[test]
#[ignore = "T00 acceptance matrix: run in disposable VM with CAP_BPF via ./scripts/run-t00-matrix.sh"]
fn matrix_06b_t10_ipv6_ratelimit_parity_and_global_counter_no_collateral_drop() {
    let mut sys_cfg = AegisConfig::default();
    sys_cfg.modules.rate_limit = true;
    sys_cfg.modules.port_scan = false;

    // 1. Per-source IPv6 SYN rate limiting with zero collateral damage in same /64.
    let mut h = XdpHarness::load("eth0", &empty_config(), &sys_cfg).unwrap();
    let flooder: Ipv6Addr = "2001:db8:f100::9".parse().unwrap();
    let legit_same_64: Ipv6Addr = "2001:db8:f100::10".parse().unwrap();
    let dst_v6: Ipv6Addr = "2001:db8::1".parse().unwrap();

    let mut drops = 0usize;
    for i in 0u16..250 {
        let pkt = build_eth_ipv6_tcp(flooder, dst_v6, 30000 + i, 443, TCP_SYN);
        if h.run_packet(&pkt).unwrap().retval == XDP_DROP {
            drops += 1;
        }
    }
    assert!(
        drops >= 45,
        "M06b/T10: expected >= 45 drops for 250 IPv6 SYNs (MAX_TOKENS=200), got {drops}"
    );

    let v6_events = h.drain_v6_events();
    assert!(
        v6_events.iter().any(|ev| {
            ev.hook == HOOK_XDP
                && ev.action == ACTION_DROP
                && ev.reason == REASON_RATELIMIT
                && ev.threat_type == THREAT_FLOOD_SYN
                && ev.src_ip == flooder.octets()
        }),
        "M06b/T10: expected IPv6 ACTION_DROP REASON_RATELIMIT THREAT_FLOOD_SYN event"
    );

    assert_eq!(
        h.run_packet(&build_eth_ipv6_tcp(
            legit_same_64,
            dst_v6,
            40001,
            443,
            TCP_SYN
        ))
        .unwrap()
        .retval,
        XDP_PASS,
        "M06b/T10: legitimate peer in same /64 must still PASS"
    );
    assert_eq!(
        h.run_packet(&build_eth_ipv6_tcp(flooder, dst_v6, 40002, 443, TCP_ACK))
            .unwrap()
            .retval,
        XDP_PASS,
        "M06b/T10: non-SYN TCP_ACK from flooder must still PASS"
    );

    // 2. Cross-CPU GLOBAL_SYN_CTR (`Array<u64>`, NOT `PerCpuArray`) alerts without blanket-dropping.
    let mut gh = XdpHarness::load("eth0", &empty_config(), &sys_cfg).unwrap();
    let monotonic_ns = || -> u64 {
        let mut ts = libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        let rc = unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts) };
        assert_eq!(rc, 0, "clock_gettime(CLOCK_MONOTONIC) failed");
        (ts.tv_sec as u64)
            .saturating_mul(1_000_000_000)
            .saturating_add(ts.tv_nsec as u64)
    };
    let now_ns = monotonic_ns();
    {
        let map = gh
            .bpf
            .map_mut("GLOBAL_SYN_CTR")
            .expect("GLOBAL_SYN_CTR map missing");
        let mut ctr: aya::maps::Array<_, u64> =
            aya::maps::Array::try_from(map).expect("GLOBAL_SYN_CTR must be cross-CPU Array<u64>");
        ctr.set(0, GLOBAL_SYN_RATE_THRESHOLD as u64, 0).unwrap();
        ctr.set(1, now_ns, 0).unwrap();
        ctr.set(2, 0, 0).unwrap();
    }

    let fresh_v4 = Ipv4Addr::new(198, 51, 100, 201);
    let dst_v4 = Ipv4Addr::new(192, 0, 2, 1);
    assert_eq!(
        gh.run_packet(&build_eth_ipv4_tcp(fresh_v4, dst_v4, 41001, 443, TCP_SYN))
            .unwrap()
            .retval,
        XDP_PASS,
        "M06b/T10: global SYN counter threshold must NOT blanket-drop legitimate IPv4 client"
    );
    let g_v4_alerts: Vec<_> = gh
        .drain_v4_events()
        .into_iter()
        .filter(|e| {
            e.action == ACTION_ALERT
                && e.reason == REASON_RATELIMIT
                && e.threat_type == THREAT_FLOOD_SYN
        })
        .collect();
    assert_eq!(
        g_v4_alerts.len(),
        1,
        "M06b/T10: expected 1 advisory IPv4 global SYN alert"
    );

    let fresh_v6_a: Ipv6Addr = "2001:db8:1e91::1".parse().unwrap();
    assert_eq!(
        gh.run_packet(&build_eth_ipv6_tcp(fresh_v6_a, dst_v6, 41002, 443, TCP_SYN))
            .unwrap()
            .retval,
        XDP_PASS,
        "M06b/T10: global SYN counter threshold must NOT blanket-drop legitimate IPv6 client"
    );
    assert!(
        gh.drain_v6_events()
            .iter()
            .all(|e| e.threat_type != THREAT_FLOOD_SYN),
        "M06b/T10: must not emit duplicate global SYN alert within same 1s window"
    );

    {
        let map = gh.bpf.map_mut("GLOBAL_SYN_CTR").unwrap();
        let mut ctr: aya::maps::Array<_, u64> = aya::maps::Array::try_from(map).unwrap();
        ctr.set(1, monotonic_ns(), 0).unwrap();
        ctr.set(2, 0, 0).unwrap();
    }
    let fresh_v6_b: Ipv6Addr = "2001:db8:1e91::2".parse().unwrap();
    assert_eq!(
        gh.run_packet(&build_eth_ipv6_tcp(fresh_v6_b, dst_v6, 41003, 443, TCP_SYN))
            .unwrap()
            .retval,
        XDP_PASS,
        "M06b/T10: global SYN alert on IPv6 must still PASS legitimate client"
    );
    let g_v6_alerts: Vec<_> = gh
        .drain_v6_events()
        .into_iter()
        .filter(|e| {
            e.action == ACTION_ALERT
                && e.reason == REASON_RATELIMIT
                && e.threat_type == THREAT_FLOOD_SYN
        })
        .collect();
    assert_eq!(
        g_v6_alerts.len(),
        1,
        "M06b/T10: expected 1 advisory IPv6 global SYN alert after resetting alerted flag"
    );

    // 3. Toggle off: modules.rate_limit = false passes all 500 SYNs (v4 + v6).
    let mut off_cfg = AegisConfig::default();
    off_cfg.modules.rate_limit = false;
    off_cfg.modules.port_scan = false;
    let h_off = XdpHarness::load("eth0", &empty_config(), &off_cfg).unwrap();
    let src_v4_off = Ipv4Addr::new(198, 51, 100, 202);
    let src_v6_off: Ipv6Addr = "2001:db8:f100::202".parse().unwrap();
    for i in 0u16..250 {
        assert_eq!(
            h_off
                .run_packet(&build_eth_ipv4_tcp(
                    src_v4_off,
                    dst_v4,
                    42000 + i,
                    443,
                    TCP_SYN
                ))
                .unwrap()
                .retval,
            XDP_PASS
        );
        assert_eq!(
            h_off
                .run_packet(&build_eth_ipv6_tcp(
                    src_v6_off,
                    dst_v6,
                    43000 + i,
                    443,
                    TCP_SYN
                ))
                .unwrap()
                .retval,
            XDP_PASS
        );
    }
}

/// M07 (T08): Legitimate fragmented UDP packet must PASS by default.
/// Expected to FAIL on baseline 843b6d3 (all IPv4 fragments return XDP_DROP).
#[test]
#[ignore = "T00 acceptance matrix: run in disposable VM with CAP_BPF via ./scripts/run-t00-matrix.sh"]
fn matrix_07_t08_fragmented_legitimate_udp_passes_by_default() {
    let harness = XdpHarness::load("eth0", &empty_config(), &AegisConfig::default()).unwrap();
    let pkt = build_eth_ipv4_udp_fragment(
        Ipv4Addr::new(198, 51, 100, 12),
        Ipv4Addr::new(192, 0, 2, 1),
        51234,
        53,
        0,
        true,
        &[0x42; 64],
    );
    let res = harness.run_packet(&pkt).unwrap();
    assert_eq!(
        res.retval, XDP_PASS,
        "M07/T08: legitimate fragmented UDP must PASS by default"
    );
}

/// M07b (T08/R5): IPv4 fragments, options, malformed headers, VLAN, ARP, and
/// TC egress fragment/IPv6 verdict-table parity.
#[test]
#[ignore = "T00 acceptance matrix: run in disposable VM with CAP_BPF via ./scripts/run-t00-matrix.sh"]
fn matrix_07b_t08_ipv4_fragments_options_and_verdict_table_xdp_and_tc() {
    let src_v4 = Ipv4Addr::new(198, 51, 100, 60);
    let dst_v4 = Ipv4Addr::new(192, 0, 2, 1);
    let blocked_egress_v4 = Ipv4Addr::new(203, 0, 113, 60);
    let src_v6: Ipv6Addr = "2001:db8:e6::1".parse().unwrap();
    let dst_v6: Ipv6Addr = "2001:db8:e6::2".parse().unwrap();
    let blocked_egress_v6: Ipv6Addr = "2001:db8:bad::60".parse().unwrap();

    let mut xdp_cfg = empty_config();
    xdp_cfg.rules.push(drop_rule_v4(src_v4, 53, "udp"));
    xdp_cfg.rules.push(drop_rule_v4(src_v4, 22, "tcp"));

    let xdp_default = XdpHarness::load("eth0", &xdp_cfg, &AegisConfig::default()).unwrap();

    // XDP IPv4 first fragment to blocked UDP/53 DROPs even with drop_fragments=false.
    assert_eq!(
        xdp_default
            .run_packet(&build_eth_ipv4_udp_fragment(
                src_v4,
                dst_v4,
                51234,
                53,
                0,
                true,
                &[0x42; 64]
            ))
            .unwrap()
            .retval,
        XDP_DROP,
        "M07b/T08: XDP IPv4 first fragment to blocked UDP/53 must DROP"
    );
    // XDP IPv4 non-first UDP fragment PASSes by default.
    let v4_udp_nonfirst =
        build_eth_ipv4_udp_fragment(src_v4, dst_v4, 51234, 53, 9, false, &[0x43; 32]);
    let v4_udp_first_ok =
        build_eth_ipv4_udp_fragment(src_v4, dst_v4, 51234, 5353, 0, true, &[0x44; 32]);
    assert_eq!(
        xdp_default.run_packet(&v4_udp_nonfirst).unwrap().retval,
        XDP_PASS,
        "M07b/T08: XDP IPv4 non-first UDP fragment must PASS by default"
    );
    // Tiny TCP first fragment and overlapping TCP non-first fragment always DROP.
    assert_eq!(
        xdp_default
            .run_packet(&build_eth_ipv4_raw_header(
                0x45,
                None,
                6,
                0x2000,
                src_v4,
                dst_v4,
                &[],
                &[0xAA; 8]
            ))
            .unwrap()
            .retval,
        XDP_DROP,
        "M07b/T08: XDP IPv4 tiny TCP first fragment must DROP"
    );
    assert_eq!(
        xdp_default
            .run_packet(&build_eth_ipv4_tcp_fragment(
                src_v4,
                dst_v4,
                40000,
                443,
                TCP_SYN,
                1,
                false,
                &[0xAA; 16]
            ))
            .unwrap()
            .retval,
        XDP_DROP,
        "M07b/T08: XDP IPv4 TCP overlap fragment (offset=1) must DROP"
    );

    // IPv4 IGMP with Router Alert option (IHL=6) PASSes by default; TCP with options enforces ports.
    let igmp_ra = build_eth_ipv4_raw_header(
        0x46,
        None,
        2,
        0,
        src_v4,
        dst_v4,
        &[0x94, 0x04, 0x00, 0x00],
        &[0x11, 0x64, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00],
    );
    assert_eq!(
        xdp_default.run_packet(&igmp_ra).unwrap().retval,
        XDP_PASS,
        "M07b/T08: XDP IPv4 IGMP Router Alert (IHL=6) must PASS by default"
    );
    assert_eq!(
        xdp_default
            .run_packet(&build_eth_ipv4_with_options_tcp(
                src_v4,
                dst_v4,
                40001,
                22,
                TCP_SYN,
                &[0x01, 0x01, 0x01, 0x01],
            ))
            .unwrap()
            .retval,
        XDP_DROP,
        "M07b/T08: XDP IPv4 TCP with options (IHL=6) to blocked port 22 must DROP"
    );
    assert_eq!(
        xdp_default
            .run_packet(&build_eth_ipv4_with_options_tcp(
                src_v4,
                dst_v4,
                40002,
                443,
                TCP_SYN,
                &[0x01, 0x01, 0x01, 0x01],
            ))
            .unwrap()
            .retval,
        XDP_PASS,
        "M07b/T08: XDP IPv4 TCP with options (IHL=6) to allowed port 443 must PASS"
    );

    // Malformed IHL=4 DROP, VLAN 802.1Q DROP, ARP PASS.
    assert_eq!(
        xdp_default
            .run_packet(&build_eth_ipv4_raw_header(
                0x44,
                None,
                6,
                0,
                src_v4,
                dst_v4,
                &[],
                &[0u8; 20]
            ))
            .unwrap()
            .retval,
        XDP_DROP,
        "M07b/T08: XDP malformed IPv4 IHL=4 must DROP"
    );
    assert_eq!(
        xdp_default
            .run_packet(&build_eth_vlan_ipv4_tcp(
                src_v4, dst_v4, 40003, 443, TCP_SYN, 100
            ))
            .unwrap()
            .retval,
        XDP_DROP,
        "M07b/T08: XDP 802.1Q VLAN frame must DROP"
    );
    assert_eq!(
        xdp_default.run_packet(&build_eth_arp()).unwrap().retval,
        XDP_PASS,
        "M07b/T08: XDP ARP frame must PASS"
    );

    // XDP with drop_fragments=true and drop_ipv4_options=true.
    let mut xdp_strict_cfg = AegisConfig::default();
    xdp_strict_cfg.policy.drop_fragments = true;
    xdp_strict_cfg.policy.drop_ipv4_options = true;
    let xdp_strict = XdpHarness::load("eth0", &xdp_cfg, &xdp_strict_cfg).unwrap();
    assert_eq!(
        xdp_strict.run_packet(&v4_udp_first_ok).unwrap().retval,
        XDP_DROP,
        "M07b/T08: XDP IPv4 first UDP fragment must DROP when drop_fragments=true"
    );
    assert_eq!(
        xdp_strict.run_packet(&v4_udp_nonfirst).unwrap().retval,
        XDP_DROP,
        "M07b/T08: XDP IPv4 non-first UDP fragment must DROP when drop_fragments=true"
    );
    assert_eq!(
        xdp_strict.run_packet(&igmp_ra).unwrap().retval,
        XDP_DROP,
        "M07b/T08: XDP IPv4 IGMP Router Alert must DROP when drop_ipv4_options=true"
    );

    // --- TC EGRESS PARITY ---
    let mut tc_cfg = empty_config();
    tc_cfg.egress_rules.push(EgressRule {
        ip: blocked_egress_v4.into(),
        action: "drop".to_string(),
    });
    tc_cfg.egress_rules.push(EgressRule {
        ip: blocked_egress_v6.into(),
        action: "drop".to_string(),
    });
    let tc_default = TcHarness::load_with_config("eth0", &tc_cfg, &AegisConfig::default()).unwrap();

    assert_eq!(
        tc_default.run_packet(&v4_udp_first_ok).unwrap().retval,
        TC_ACT_OK,
        "M07b/T08: TC IPv4 first UDP fragment must PASS by default"
    );
    assert_eq!(
        tc_default.run_packet(&v4_udp_nonfirst).unwrap().retval,
        TC_ACT_OK,
        "M07b/T08: TC IPv4 non-first UDP fragment must PASS by default"
    );
    assert_eq!(
        tc_default
            .run_packet(&build_eth_ipv4_udp_fragment(
                src_v4,
                blocked_egress_v4,
                51234,
                53,
                0,
                true,
                &[0x44; 32]
            ))
            .unwrap()
            .retval,
        TC_ACT_SHOT,
        "M07b/T08: TC IPv4 fragment to blocked egress destination must SHOT"
    );
    assert_eq!(
        tc_default.run_packet(&igmp_ra).unwrap().retval,
        TC_ACT_OK,
        "M07b/T08: TC IPv4 IGMP Router Alert must PASS by default"
    );
    assert_eq!(
        tc_default
            .run_packet(&build_eth_ipv4_raw_header(
                0x44,
                None,
                6,
                0,
                src_v4,
                dst_v4,
                &[],
                &[0u8; 20]
            ))
            .unwrap()
            .retval,
        TC_ACT_SHOT,
        "M07b/T08: TC malformed IPv4 IHL=4 must SHOT"
    );
    assert_eq!(
        tc_default
            .run_packet(&build_eth_vlan_ipv4_tcp(
                src_v4, dst_v4, 40003, 443, TCP_SYN, 100
            ))
            .unwrap()
            .retval,
        TC_ACT_SHOT,
        "M07b/T08: TC 802.1Q VLAN frame must SHOT"
    );
    assert_eq!(
        tc_default.run_packet(&build_eth_arp()).unwrap().retval,
        TC_ACT_OK,
        "M07b/T08: TC ARP frame must PASS"
    );

    // TC IPv6 upper-layer protocols, fragments, and extension-header rules.
    for (name, nh) in [
        ("ESP", NEXTHDR_ESP),
        ("GRE", NEXTHDR_GRE),
        ("OSPF", NEXTHDR_OSPF),
    ] {
        assert_eq!(
            tc_default
                .run_packet(&build_eth_ipv6_proto(src_v6, dst_v6, nh, &[0x11; 16]))
                .unwrap()
                .retval,
            TC_ACT_OK,
            "M07b/T08: TC IPv6 {name} ({nh}) must PASS by default"
        );
    }
    assert_eq!(
        tc_default
            .run_packet(&build_eth_ipv6_sctp(src_v6, dst_v6, 5000, 9900, &[0x33; 8]))
            .unwrap()
            .retval,
        TC_ACT_OK,
        "M07b/T08: TC IPv6 SCTP must PASS by default"
    );
    assert_eq!(
        tc_default
            .run_packet(&build_eth_ipv6_atomic_fragment_tcp(
                src_v6, dst_v6, 44030, 443, TCP_SYN
            ))
            .unwrap()
            .retval,
        TC_ACT_OK,
        "M07b/T08: TC IPv6 atomic fragment must PASS"
    );
    assert_eq!(
        tc_default
            .run_packet(&build_eth_ipv6_atomic_fragment_tcp(
                src_v6,
                blocked_egress_v6,
                44031,
                443,
                TCP_SYN
            ))
            .unwrap()
            .retval,
        TC_ACT_SHOT,
        "M07b/T08: TC IPv6 atomic fragment to blocked destination must SHOT"
    );
    let tc_v6_first = build_eth_ipv6_fragment(
        src_v6,
        dst_v6,
        NEXTHDR_UDP,
        0,
        true,
        &build_udp_payload_bytes(51000, 53, &[0x42; 32]),
    );
    let tc_v6_nonfirst =
        build_eth_ipv6_fragment(src_v6, dst_v6, NEXTHDR_UDP, 8, false, &[0x43; 32]);
    assert_eq!(
        tc_default.run_packet(&tc_v6_first).unwrap().retval,
        TC_ACT_OK,
        "M07b/T08: TC IPv6 first UDP fragment must PASS by default"
    );
    assert_eq!(
        tc_default.run_packet(&tc_v6_nonfirst).unwrap().retval,
        TC_ACT_OK,
        "M07b/T08: TC IPv6 non-first UDP fragment must PASS by default"
    );
    assert_eq!(
        tc_default
            .run_packet(&build_eth_ipv6_ext_chain(
                src_v6,
                dst_v6,
                NEXTHDR_ROUTING,
                &[NEXTHDR_TCP, 0, 0, 0, 0, 0, 0, 0],
                &build_tcp_header_bytes(44032, 443, TCP_SYN),
            ))
            .unwrap()
            .retval,
        TC_ACT_SHOT,
        "M07b/T08: TC IPv6 Routing Type 0 must SHOT"
    );
    let mut tc_misplaced_hbh = vec![NEXTHDR_HOP, 0, 0, 0, 0, 0, 0, 0];
    tc_misplaced_hbh.extend_from_slice(&[NEXTHDR_TCP, 0, 0, 0, 0, 0, 0, 0]);
    assert_eq!(
        tc_default
            .run_packet(&build_eth_ipv6_ext_chain(
                src_v6,
                dst_v6,
                NEXTHDR_DEST,
                &tc_misplaced_hbh,
                &build_tcp_header_bytes(44033, 443, TCP_SYN),
            ))
            .unwrap()
            .retval,
        TC_ACT_SHOT,
        "M07b/T08: TC IPv6 misplaced Hop-by-Hop must SHOT"
    );
    let mut tc_four_dest = Vec::new();
    for _ in 0..3 {
        tc_four_dest.extend_from_slice(&[NEXTHDR_DEST, 0, 0, 0, 0, 0, 0, 0]);
    }
    tc_four_dest.extend_from_slice(&[NEXTHDR_TCP, 0, 0, 0, 0, 0, 0, 0]);
    assert_eq!(
        tc_default
            .run_packet(&build_eth_ipv6_ext_chain(
                src_v6,
                dst_v6,
                NEXTHDR_DEST,
                &tc_four_dest,
                &build_tcp_header_bytes(44034, 443, TCP_SYN),
            ))
            .unwrap()
            .retval,
        TC_ACT_SHOT,
        "M07b/T08: TC IPv6 4-ext-header chain must SHOT"
    );
    assert_eq!(
        tc_default
            .run_packet(&build_eth_ipv6_ext_chain(
                src_v6,
                dst_v6,
                NEXTHDR_DEST,
                &[NEXTHDR_TCP, 250, 0, 0, 0, 0, 0, 0],
                &[0x66; 8],
            ))
            .unwrap()
            .retval,
        TC_ACT_SHOT,
        "M07b/T08: TC IPv6 OOB ext header length must SHOT"
    );
    assert_eq!(
        tc_default
            .run_packet(&build_eth_ipv6_proto(src_v6, dst_v6, 253, &[0x55; 8]))
            .unwrap()
            .retval,
        TC_ACT_SHOT,
        "M07b/T08: TC IPv6 unknown Next Header (253) must SHOT by default"
    );

    // TC strict policy toggles: drop_fragments=true, drop_ipv4_options=true, drop_unknown=false.
    let mut tc_strict_cfg = AegisConfig::default();
    tc_strict_cfg.policy.drop_fragments = true;
    tc_strict_cfg.policy.drop_ipv4_options = true;
    tc_strict_cfg.policy.drop_unknown_ipv6_next_header = false;
    let tc_strict = TcHarness::load_with_config("eth0", &tc_cfg, &tc_strict_cfg).unwrap();
    assert_eq!(
        tc_strict.run_packet(&v4_udp_first_ok).unwrap().retval,
        TC_ACT_SHOT,
        "M07b/T08: TC IPv4 first UDP fragment must SHOT when drop_fragments=true"
    );
    assert_eq!(
        tc_strict.run_packet(&v4_udp_nonfirst).unwrap().retval,
        TC_ACT_SHOT,
        "M07b/T08: TC IPv4 non-first UDP fragment must SHOT when drop_fragments=true"
    );
    assert_eq!(
        tc_strict.run_packet(&igmp_ra).unwrap().retval,
        TC_ACT_SHOT,
        "M07b/T08: TC IPv4 IGMP Router Alert must SHOT when drop_ipv4_options=true"
    );
    assert_eq!(
        tc_strict.run_packet(&tc_v6_first).unwrap().retval,
        TC_ACT_SHOT,
        "M07b/T08: TC IPv6 first UDP fragment must SHOT when drop_fragments=true"
    );
    assert_eq!(
        tc_strict.run_packet(&tc_v6_nonfirst).unwrap().retval,
        TC_ACT_SHOT,
        "M07b/T08: TC IPv6 non-first UDP fragment must SHOT when drop_fragments=true"
    );
    assert_eq!(
        tc_strict
            .run_packet(&build_eth_ipv6_proto(src_v6, dst_v6, 253, &[0x55; 8]))
            .unwrap()
            .retval,
        TC_ACT_OK,
        "M07b/T08: TC IPv6 unknown Next Header (253) must PASS when drop_unknown_ipv6_next_header=false"
    );
}

/// M08 (T05): Rule on `tailscale0` (L3 raw IP interface) must DROP.
/// Expected to FAIL on baseline 843b6d3 (only `wg*` and `tun*` select L3 mode).
#[test]
#[ignore = "T00 acceptance matrix: run in disposable VM with CAP_BPF via ./scripts/run-t00-matrix.sh"]
fn matrix_08_t05_tailscale0_l3_rule_drops() {
    let banned = Ipv4Addr::new(198, 51, 100, 88);
    let mut cfg = empty_config();
    cfg.rules.push(drop_rule_v4(banned, 0, ""));

    let harness = XdpHarness::load("tailscale0", &cfg, &AegisConfig::default()).unwrap();
    let raw_pkt = build_raw_ipv4_tcp(banned, Ipv4Addr::new(100, 64, 0, 1), 45000, 443, TCP_SYN);
    let res = harness.run_packet(&raw_pkt).unwrap();
    assert_eq!(
        res.retval, XDP_DROP,
        "M08/T05: raw L3 IPv4 packet on tailscale0 must DROP"
    );
}

/// M08b (T05): sysfs `ARPHRD_*` detection handles renamed WireGuard, PPP, Ethernet,
/// and Loopback without name heuristics, and refuses unknown or missing interface types.
#[test]
#[ignore = "T00 acceptance matrix: run in disposable VM with CAP_BPF via ./scripts/run-t00-matrix.sh"]
fn matrix_08b_t05_sysfs_arphrd_modes_and_unknown_type_refuses_startup() {
    struct DirCleanup(std::path::PathBuf);
    impl Drop for DirCleanup {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    let sysfs_root = unique_temp_path("m08b-sysfs");
    let _cleanup = DirCleanup(sysfs_root.clone());
    for (name, arphrd) in [
        ("vpn-corp0", "65534\n"),
        ("ppp0", "512\n"),
        ("eth-custom", "1\n"),
        ("lo", "772\n"),
        ("ib0", "32\n"),
        ("can0", "280\n"),
    ] {
        let dir = sysfs_root.join(name);
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("type"), arphrd).unwrap();
    }

    let banned = Ipv4Addr::new(198, 51, 100, 89);
    let allowed = Ipv4Addr::new(198, 51, 100, 189);
    let dst = Ipv4Addr::new(100, 64, 0, 1);
    let mut cfg = empty_config();
    cfg.rules.push(drop_rule_v4(banned, 0, ""));

    // L3 interfaces (renamed WireGuard ARPHRD_NONE, PPP ARPHRD_PPP)
    for iface in ["vpn-corp0", "ppp0"] {
        let harness =
            XdpHarness::load_with_sysfs(iface, &cfg, &AegisConfig::default(), &sysfs_root).unwrap();
        let drop_pkt = build_raw_ipv4_tcp(banned, dst, 45001, 443, TCP_SYN);
        let pass_pkt = build_raw_ipv4_tcp(allowed, dst, 45002, 443, TCP_SYN);
        assert_eq!(
            harness.run_packet(&drop_pkt).unwrap().retval,
            XDP_DROP,
            "M08b/T05: raw L3 banned IP on {iface} must DROP"
        );
        assert_eq!(
            harness.run_packet(&pass_pkt).unwrap().retval,
            XDP_PASS,
            "M08b/T05: raw L3 non-banned IP on {iface} must PASS"
        );
    }

    // L2 interfaces (custom Ethernet ARPHRD_ETHER, loopback ARPHRD_LOOPBACK)
    for iface in ["eth-custom", "lo"] {
        let harness =
            XdpHarness::load_with_sysfs(iface, &cfg, &AegisConfig::default(), &sysfs_root).unwrap();
        let eth_drop = build_eth_ipv4_tcp(banned, dst, 45003, 443, TCP_SYN);
        assert_eq!(
            harness.run_packet(&eth_drop).unwrap().retval,
            XDP_DROP,
            "M08b/T05: L2 Ethernet banned IP on {iface} must DROP"
        );
    }

    // Unsupported or missing interface types must refuse startup
    for iface in ["ib0", "can0", "missing0"] {
        let res = XdpHarness::load_with_sysfs(iface, &cfg, &AegisConfig::default(), &sysfs_root);
        assert!(
            res.is_err(),
            "M08b/T05: unsupported or missing interface '{iface}' must fail startup"
        );
    }
}

/// M09 (T06): Malformed YAML on startup must return an error and refuse startup.
/// Expected to FAIL on baseline 843b6d3 (`load_startup_rules_config` falls back silently).
#[test]
#[ignore = "T00 acceptance matrix: run in disposable VM with CAP_BPF via ./scripts/run-t00-matrix.sh"]
fn matrix_09_t06_broken_yaml_refuses_startup() {
    let yaml_path = unique_temp_path("m09-broken.yaml");
    fs::write(&yaml_path, "rules: [unclosed_yaml\n").unwrap();
    let res = load_startup_rules_config(yaml_path.to_str().unwrap());
    let _ = fs::remove_file(&yaml_path);
    assert!(
        res.is_err(),
        "M09/T06: broken YAML on startup must fail instead of returning empty rules"
    );
}

/// M10 (T06): `unblock` of a nonexistent entry must return `CommandError` without exiting,
/// and the firewall must continue dropping existing rules.
/// Expected to FAIL on baseline 843b6d3 (`execute_repl_line` propagates `Err` via `?`).
#[test]
#[ignore = "T00 acceptance matrix: run in disposable VM with CAP_BPF via ./scripts/run-t00-matrix.sh"]
fn matrix_10_t06_unblock_nonexistent_errors_without_fatal_exit() {
    let banned = Ipv4Addr::new(198, 51, 100, 90);
    let mut cfg = empty_config();
    cfg.rules.push(drop_rule_v4(banned, 0, ""));

    let harness = XdpHarness::load("eth0", &cfg, &AegisConfig::default()).unwrap();
    let outcome = {
        let mut blocklist = harness.policy.blocklist.lock().unwrap();
        execute_repl_line(&mut blocklist, "unblock 198.51.100.99")
    };
    assert!(
        matches!(outcome, Ok(ReplOutcome::CommandError(_))),
        "M10/T06: unblock nonexistent must return Ok(CommandError(_)), got: {outcome:?}"
    );

    let pkt = build_eth_ipv4_tcp(banned, Ipv4Addr::new(192, 0, 2, 1), 46000, 443, TCP_SYN);
    assert_eq!(
        harness.run_packet(&pkt).unwrap().retval,
        XDP_DROP,
        "M10/T06: firewall must keep dropping existing rules after failed unblock"
    );
}

/// M10b (T06): `save` preserves non-ingress YAML sections, existing file `(gid, mode)`,
/// and operator runtime blocks (`BLOCK_TAG_DYNAMIC`) while excluding external tag `3` bans;
/// REPL survives failing `unblock`, `save`, `restore`, `block`, and unknown commands while
/// XDP continues dropping active rules.
#[test]
#[ignore = "T00 acceptance matrix: run in disposable VM with CAP_BPF via ./scripts/run-t00-matrix.sh"]
fn matrix_10b_t06_save_preserves_policy_and_repl_survives_errors() {
    let static_ip = Ipv4Addr::new(198, 51, 100, 92);
    let dynamic_ip = Ipv4Addr::new(198, 51, 100, 93);
    let fleet_ip = Ipv4Addr::new(198, 51, 100, 94);
    let dst = Ipv4Addr::new(192, 0, 2, 1);

    let yaml_path = unique_temp_path("m10b-save.yaml");
    let initial = Config {
        rules: vec![drop_rule_v4(static_ip, 0, "")],
        egress_rules: vec![EgressRule {
            ip: std::net::IpAddr::V4(Ipv4Addr::new(203, 0, 113, 44)),
            action: "drop".to_string(),
        }],
        egress_cidrs: vec![EgressCidrRule {
            cidr: "203.0.113.0/24".to_string(),
            action: "drop".to_string(),
        }],
        remote_log: Some("10.0.0.9:514".to_string()),
        blocked_countries: vec!["ZZ".to_string()],
    };
    initial.save(yaml_path.to_str().unwrap()).unwrap();

    #[cfg(unix)]
    let before_meta = {
        use std::os::unix::fs::{chown, MetadataExt, PermissionsExt};
        fs::set_permissions(&yaml_path, fs::Permissions::from_mode(0o640)).unwrap();
        let _ = chown(&yaml_path, None, Some(65534));
        let meta = fs::metadata(&yaml_path).unwrap();
        (meta.gid(), meta.mode() & 0o777)
    };

    let cfg = load_startup_rules_config(yaml_path.to_str().unwrap()).unwrap();
    let harness = XdpHarness::load("eth0", &cfg, &AegisConfig::default()).unwrap();

    {
        let mut blocklist = harness.policy.blocklist.lock().unwrap();
        assert_eq!(
            execute_repl_line(&mut blocklist, "block 198.51.100.93").unwrap(),
            ReplOutcome::Handled
        );
        let fleet_key = FlowKey {
            src_ip: u32::from(fleet_ip).to_be(),
            dst_port: 0,
            proto: 0,
            _pad: 0,
        };
        blocklist.insert(fleet_key, 3u32, 0).unwrap();

        let save_cmd = format!("save {}", yaml_path.display());
        assert_eq!(
            execute_repl_line(&mut blocklist, &save_cmd).unwrap(),
            ReplOutcome::Handled
        );
    }

    let reloaded = Config::load(yaml_path.to_str().unwrap()).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let after = fs::metadata(&yaml_path).unwrap();
        assert_eq!(
            (after.gid(), after.mode() & 0o777),
            before_meta,
            "M10b/T06: save must preserve existing YAML (gid, mode)"
        );
    }
    let _ = fs::remove_file(&yaml_path);

    assert_eq!(reloaded.rules.len(), 2);
    assert_eq!(reloaded.rules[0].ip, static_ip);
    assert_eq!(reloaded.rules[1].ip, dynamic_ip);
    assert_eq!(reloaded.egress_rules.len(), 1);
    assert_eq!(reloaded.egress_cidrs.len(), 1);
    assert_eq!(reloaded.remote_log.as_deref(), Some("10.0.0.9:514"));
    assert_eq!(reloaded.blocked_countries, vec!["ZZ".to_string()]);

    {
        let mut blocklist = harness.policy.blocklist.lock().unwrap();
        for bad_cmd in [
            "unblock 198.51.100.250",
            "save /nonexistent_dir_t06/out.yaml",
            "restore /nonexistent_dir_t06/missing.yaml",
            "block not-an-ip",
            "unknowncmd",
        ] {
            let outcome = execute_repl_line(&mut blocklist, bad_cmd);
            assert!(
                matches!(outcome, Ok(ReplOutcome::CommandError(_))),
                "M10b/T06: expected CommandError for '{bad_cmd}', got {outcome:?}"
            );
        }
    }

    for ip in [static_ip, dynamic_ip] {
        let pkt = build_eth_ipv4_tcp(ip, dst, 46100, 443, TCP_SYN);
        assert_eq!(
            harness.run_packet(&pkt).unwrap().retval,
            XDP_DROP,
            "M10b/T06: rule for {ip} must keep dropping after REPL errors"
        );
    }
}

/// M11 (T07): `feeds load` must update the running daemon's pinned `CIDR_BLOCKLIST`.
/// Expected to FAIL on baseline 843b6d3 (`run_feeds_load_command` writes into an unpinned copy).
#[test]
#[ignore = "T00 acceptance matrix: run in disposable VM with CAP_BPF via ./scripts/run-t00-matrix.sh"]
fn matrix_11_t07_feeds_load_updates_pinned_active_policy() {
    let harness = XdpHarness::load("eth0", &empty_config(), &AegisConfig::default()).unwrap();
    let pinned_cidr = harness.pin_dir().join("CIDR_BLOCKLIST");
    assert!(
        pinned_cidr.exists(),
        "M11/T07: XdpHarness must pre-pin CIDR_BLOCKLIST in isolated pin dir"
    );

    // Point `HOME` to a temp directory with a cached feed so the test is offline-safe.
    let fake_home = unique_temp_path("m11-home");
    let cache_dir = fake_home.join(".cache").join("aegis").join("feeds");
    fs::create_dir_all(&cache_dir).unwrap();
    fs::write(cache_dir.join("t00_feed.txt"), "198.51.100.0/24\n").unwrap();

    // Baseline `Ebpf::load_file` pins `CONFIG` and `EVENTS` under `/sys/fs/bpf/` by default.
    // Track pre-existing state so we only remove pins newly leaked by this call.
    let default_config_pin = Path::new("/sys/fs/bpf/CONFIG");
    let default_events_pin = Path::new("/sys/fs/bpf/EVENTS");
    let had_default_config = default_config_pin.exists();
    let had_default_events = default_events_pin.exists();

    let prev_home = std::env::var_os("HOME");
    let prev_inst = std::env::var_os(INSTANCE_ENV);
    std::env::set_var("HOME", &fake_home);
    std::env::set_var(INSTANCE_ENV, harness.pin_dir());

    let feed = FeedConfig {
        name: "t00_feed".to_string(),
        url: "http://127.0.0.1:1/unreachable".to_string(),
        category: aegis_cli::feeds::FeedCategory::Spamhaus,
        enabled: true,
        update_interval_secs: 3600,
    };

    let rt = tokio::runtime::Runtime::new().unwrap();
    let xdp_path = resolve_xdp_object_path();
    let load_res = rt.block_on(run_feeds_load_command(
        xdp_path.to_str().unwrap(),
        &[feed],
        1024 * 1024,
    ));

    if !had_default_config && default_config_pin.exists() {
        let _ = fs::remove_file(default_config_pin);
    }
    if !had_default_events && default_events_pin.exists() {
        let _ = fs::remove_file(default_events_pin);
    }

    match prev_home {
        Some(v) => std::env::set_var("HOME", v),
        None => std::env::remove_var("HOME"),
    }
    match prev_inst {
        Some(v) => std::env::set_var(INSTANCE_ENV, v),
        None => std::env::remove_var("INSTANCE_ENV"),
    }
    let _ = fs::remove_dir_all(&fake_home);

    let loaded = load_res.expect("M11/T07: feeds load must succeed using cached feed");
    assert!(loaded > 0, "M11/T07: expected > 0 feed entries loaded");

    let pkt = build_eth_ipv4_tcp(
        Ipv4Addr::new(198, 51, 100, 55),
        Ipv4Addr::new(192, 0, 2, 1),
        47000,
        443,
        TCP_SYN,
    );
    assert_eq!(
        harness.run_packet(&pkt).unwrap().retval,
        XDP_DROP,
        "M11/T07: active XDP program must drop IP from newly loaded feed"
    );
}

/// M11b (T07): Diff-based threat-feed sync updates both ingress (XDP) and egress (TC)
/// C2 maps, evicts stale entries on refresh, preserves `CAT_MANUAL` entries, and fails
/// explicitly when pinned maps are absent.
#[test]
#[ignore = "T00 acceptance matrix: run in disposable VM with CAP_BPF via ./scripts/run-t00-matrix.sh"]
fn matrix_11b_t07_feeds_diff_eviction_preserves_manual_and_blocks_egress_c2() {
    let mut cfg = empty_config();
    cfg.rules.push(Rule {
        ip: "203.0.113.0/24".parse().unwrap(),
        port: 0,
        proto: String::new(),
        advanced: Default::default(),
        webhooks: Default::default(),
        action: "drop".to_string(),
    });
    cfg.egress_cidrs.push(EgressCidrRule {
        cidr: "203.0.113.0/24".to_string(),
        action: "drop".to_string(),
    });

    let xdp = XdpHarness::load("eth0", &cfg, &AegisConfig::default()).unwrap();
    let tc = TcHarness::load(&cfg).unwrap();

    let feed_meta = FeedConfig {
        name: "t07_diff_feed".to_string(),
        url: "https://example.invalid/feed.txt".to_string(),
        category: FeedCategory::Spamhaus,
        enabled: true,
        update_interval_secs: 3600,
    };

    let sync_content = |content: &str| {
        let mut in_v4 = xdp.policy.cidr_blocklist.as_ref().unwrap().lock().unwrap();
        let mut in_v6 = xdp
            .policy
            .cidr_blocklist_v6
            .as_ref()
            .unwrap()
            .lock()
            .unwrap();
        let mut eg_v4 = tc.egress_policy.cidr_v4.as_ref().unwrap().lock().unwrap();
        let mut eg_v6 = tc.egress_policy.cidr_v6.as_ref().unwrap().lock().unwrap();
        let mut targets = FeedTargetMaps {
            ingress_v4: &mut in_v4,
            ingress_v6: Some(&mut in_v6),
            egress_v4: Some(&mut eg_v4),
            egress_v6: Some(&mut eg_v6),
        };
        let parsed = aegis_cli::feeds::parse_result_from_content(&feed_meta, content);
        sync_parsed_feeds_to_maps(&mut targets, &[(FeedCategory::Spamhaus, parsed)])
    };

    let host_v4 = Ipv4Addr::new(192, 0, 2, 10);
    let host_v6: Ipv6Addr = "2001:db8::10".parse().unwrap();
    let v1_v4 = Ipv4Addr::new(198, 51, 100, 5);
    let v1_v6: Ipv6Addr = "2001:db8:c201::5".parse().unwrap();
    let v2_v4 = Ipv4Addr::new(198, 51, 102, 5);
    let v2_v6: Ipv6Addr = "2001:db8:c202::5".parse().unwrap();
    let manual_v4 = Ipv4Addr::new(203, 0, 113, 9);

    // Sync v1
    let stats1 = sync_content("198.51.100.0/24\n2001:db8:c201::/48\n");
    assert_eq!(stats1.total_desired, 2);
    assert_eq!(stats1.errors, 0);

    // Both ingress and egress drop v1
    assert_eq!(
        xdp.run_packet(&build_eth_ipv4_tcp(v1_v4, host_v4, 47100, 443, TCP_SYN))
            .unwrap()
            .retval,
        XDP_DROP
    );
    assert_eq!(
        xdp.run_packet(&build_eth_ipv6_tcp(v1_v6, host_v6, 47101, 443, TCP_SYN))
            .unwrap()
            .retval,
        XDP_DROP
    );
    assert_eq!(
        tc.run_packet(&build_eth_ipv4_tcp(host_v4, v1_v4, 47102, 443, TCP_SYN))
            .unwrap()
            .retval,
        TC_ACT_SHOT
    );
    assert_eq!(
        tc.run_packet(&build_eth_ipv6_tcp(host_v6, v1_v6, 47103, 443, TCP_SYN))
            .unwrap()
            .retval,
        TC_ACT_SHOT
    );

    // Sync v2: evicts v1, inserts v2, preserves manual CAT_MANUAL CIDR
    let stats2 = sync_content("198.51.102.0/24\n2001:db8:c202::/48\n");
    assert_eq!(stats2.total_desired, 2);
    assert_eq!(stats2.errors, 0);
    assert!(stats2.removed >= 4, "expected v1 removed from all 4 maps");

    // Stale v1 now passes both ingress and egress
    assert_eq!(
        xdp.run_packet(&build_eth_ipv4_tcp(v1_v4, host_v4, 47110, 443, TCP_SYN))
            .unwrap()
            .retval,
        XDP_PASS
    );
    assert_eq!(
        xdp.run_packet(&build_eth_ipv6_tcp(v1_v6, host_v6, 47111, 443, TCP_SYN))
            .unwrap()
            .retval,
        XDP_PASS
    );
    assert_eq!(
        tc.run_packet(&build_eth_ipv4_tcp(host_v4, v1_v4, 47112, 443, TCP_SYN))
            .unwrap()
            .retval,
        TC_ACT_OK
    );
    assert_eq!(
        tc.run_packet(&build_eth_ipv6_tcp(host_v6, v1_v6, 47113, 443, TCP_SYN))
            .unwrap()
            .retval,
        TC_ACT_OK
    );

    // New v2 drops both ingress and egress
    assert_eq!(
        xdp.run_packet(&build_eth_ipv4_tcp(v2_v4, host_v4, 47120, 443, TCP_SYN))
            .unwrap()
            .retval,
        XDP_DROP
    );
    assert_eq!(
        xdp.run_packet(&build_eth_ipv6_tcp(v2_v6, host_v6, 47121, 443, TCP_SYN))
            .unwrap()
            .retval,
        XDP_DROP
    );
    assert_eq!(
        tc.run_packet(&build_eth_ipv4_tcp(host_v4, v2_v4, 47122, 443, TCP_SYN))
            .unwrap()
            .retval,
        TC_ACT_SHOT
    );
    assert_eq!(
        tc.run_packet(&build_eth_ipv6_tcp(host_v6, v2_v6, 47123, 443, TCP_SYN))
            .unwrap()
            .retval,
        TC_ACT_SHOT
    );

    // Manual CIDR survives diff eviction on both ingress and egress
    assert_eq!(
        xdp.run_packet(&build_eth_ipv4_tcp(manual_v4, host_v4, 47130, 443, TCP_SYN))
            .unwrap()
            .retval,
        XDP_DROP
    );
    assert_eq!(
        tc.run_packet(&build_eth_ipv4_tcp(host_v4, manual_v4, 47131, 443, TCP_SYN))
            .unwrap()
            .retval,
        TC_ACT_SHOT
    );

    // Missing pinned maps must fail explicitly (R1)
    let rt = tokio::runtime::Runtime::new().unwrap();
    assert!(rt
        .block_on(run_feeds_load_command_in_dir(
            Path::new("/sys/fs/bpf/aegis-nonexistent-t07"),
            &[feed_meta],
            1024 * 1024,
        ))
        .is_err());
}

/// M11c (T07 regressions): Verify against real XDP + TC bytecode that:
/// 1. Manual IPv4/IPv6 CIDRs live in separate maps (`MANUAL_CIDR_BLOCKLIST*` /
///    `EGRESS_MANUAL_CIDR_BLOCKLIST*`) and survive feed listing & delisting.
/// 2. With `CFG_THREAT_FEEDS = 0` (TUI keys 3/0), a narrower feed prefix inside a
///    manual CIDR cannot shadow the manual block on ingress or egress.
/// 3. An empty/HTML captive-portal response does not wipe existing feed CIDRs.
/// 4. Hot-reloading `aegis.yaml` preserves runtime CLI/API CIDR bans (`BLOCK_TAG_DYNAMIC`).
#[test]
#[ignore = "T00 acceptance matrix: run in disposable VM with CAP_BPF via ./scripts/run-t00-matrix.sh"]
fn matrix_11c_t07_manual_cidr_isolated_from_feed_overwrite_shadowing_and_hot_reload() {
    let mut cfg = empty_config();
    cfg.rules.push(Rule {
        ip: "203.0.113.0/24".parse().unwrap(),
        port: 0,
        proto: String::new(),
        advanced: Default::default(),
        webhooks: Default::default(),
        action: "drop".to_string(),
    });
    cfg.rules.push(Rule {
        ip: "2001:db8:aaaa::/48".parse().unwrap(),
        port: 0,
        proto: String::new(),
        advanced: Default::default(),
        webhooks: Default::default(),
        action: "drop".to_string(),
    });
    cfg.egress_cidrs.push(EgressCidrRule {
        cidr: "203.0.113.0/24".to_string(),
        action: "drop".to_string(),
    });
    cfg.egress_cidrs.push(EgressCidrRule {
        cidr: "2001:db8:aaaa::/48".to_string(),
        action: "drop".to_string(),
    });

    let mut sys_cfg = AegisConfig::default();
    sys_cfg.modules.threat_feeds = true;

    let xdp = XdpHarness::load("eth0", &cfg, &sys_cfg).unwrap();
    let tc = TcHarness::load_with_config("eth0", &cfg, &sys_cfg).unwrap();

    let feed_meta = FeedConfig {
        name: "t07_isolation_feed".to_string(),
        url: "https://example.invalid/feed.txt".to_string(),
        category: FeedCategory::Spamhaus,
        enabled: true,
        update_interval_secs: 3600,
    };

    let sync_content = |content: &str| {
        let mut in_v4 = xdp.policy.cidr_blocklist.as_ref().unwrap().lock().unwrap();
        let mut in_v6 = xdp
            .policy
            .cidr_blocklist_v6
            .as_ref()
            .unwrap()
            .lock()
            .unwrap();
        let mut eg_v4 = tc.egress_policy.cidr_v4.as_ref().unwrap().lock().unwrap();
        let mut eg_v6 = tc.egress_policy.cidr_v6.as_ref().unwrap().lock().unwrap();
        let mut targets = FeedTargetMaps {
            ingress_v4: &mut in_v4,
            ingress_v6: Some(&mut in_v6),
            egress_v4: Some(&mut eg_v4),
            egress_v6: Some(&mut eg_v6),
        };
        let parsed = aegis_cli::feeds::parse_result_from_content(&feed_meta, content);
        sync_parsed_feeds_to_maps(&mut targets, &[(FeedCategory::Spamhaus, parsed)])
    };

    let host_v4 = Ipv4Addr::new(192, 0, 2, 10);
    let host_v6: Ipv6Addr = "2001:db8::10".parse().unwrap();
    let manual_v4_exact = Ipv4Addr::new(203, 0, 113, 10);
    let manual_v4_other = Ipv4Addr::new(203, 0, 113, 99);
    let manual_v6_exact: Ipv6Addr = "2001:db8:aaaa::10".parse().unwrap();
    let manual_v6_other: Ipv6Addr = "2001:db8:aaaa::99".parse().unwrap();
    let feed_only_v4 = Ipv4Addr::new(198, 51, 105, 5);
    let feed_only_v6: Ipv6Addr = "2001:db8:f00d::5".parse().unwrap();

    // (1) Feed lists the exact same manual prefixes + narrower /32 and /128 + feed-only CIDRs.
    let s1 = sync_content(
        "203.0.113.0/24\n203.0.113.10/32\n198.51.105.0/24\n\
         2001:db8:aaaa::/48\n2001:db8:aaaa::10/128\n2001:db8:f00d::/48\n",
    );
    assert_eq!(s1.errors, 0);

    // (2) Disable CFG_THREAT_FEEDS (simulates TUI keys 3/0): narrower feed entries
    // must NOT shadow manual /24 or /48 blocks on ingress or egress.
    {
        let mut xdp_cfg = xdp.policy.config.lock().unwrap();
        xdp_cfg
            .insert(aegis_common::CFG_THREAT_FEEDS, 0u32, 0)
            .unwrap();
    }
    {
        let mut tc_cfg = tc.config.as_ref().unwrap().lock().unwrap();
        tc_cfg
            .insert(aegis_common::CFG_THREAT_FEEDS, 0u32, 0)
            .unwrap();
    }
    assert_eq!(
        xdp.run_packet(&build_eth_ipv4_tcp(
            manual_v4_exact,
            host_v4,
            48001,
            443,
            TCP_SYN
        ))
        .unwrap()
        .retval,
        XDP_DROP,
        "M11c: narrower feed /32 must not shadow manual IPv4 /24 on XDP when feeds are off"
    );
    assert_eq!(
        xdp.run_packet(&build_eth_ipv6_tcp(
            manual_v6_exact,
            host_v6,
            48002,
            443,
            TCP_SYN
        ))
        .unwrap()
        .retval,
        XDP_DROP,
        "M11c: narrower feed /128 must not shadow manual IPv6 /48 on XDP when feeds are off"
    );
    assert_eq!(
        tc.run_packet(&build_eth_ipv4_tcp(
            host_v4,
            manual_v4_exact,
            48003,
            443,
            TCP_SYN
        ))
        .unwrap()
        .retval,
        TC_ACT_SHOT,
        "M11c: narrower feed /32 must not shadow manual IPv4 /24 on TC when feeds are off"
    );
    assert_eq!(
        tc.run_packet(&build_eth_ipv6_tcp(
            host_v6,
            manual_v6_exact,
            48004,
            443,
            TCP_SYN
        ))
        .unwrap()
        .retval,
        TC_ACT_SHOT,
        "M11c: narrower feed /128 must not shadow manual IPv6 /48 on TC when feeds are off"
    );
    // Feed-only entries must PASS while CFG_THREAT_FEEDS == 0.
    assert_eq!(
        xdp.run_packet(&build_eth_ipv4_tcp(
            feed_only_v4,
            host_v4,
            48005,
            443,
            TCP_SYN
        ))
        .unwrap()
        .retval,
        XDP_PASS
    );
    assert_eq!(
        tc.run_packet(&build_eth_ipv6_tcp(
            host_v6,
            feed_only_v6,
            48006,
            443,
            TCP_SYN
        ))
        .unwrap()
        .retval,
        TC_ACT_OK
    );

    // Re-enable CFG_THREAT_FEEDS.
    {
        let mut xdp_cfg = xdp.policy.config.lock().unwrap();
        xdp_cfg
            .insert(aegis_common::CFG_THREAT_FEEDS, 1u32, 0)
            .unwrap();
    }
    {
        let mut tc_cfg = tc.config.as_ref().unwrap().lock().unwrap();
        tc_cfg
            .insert(aegis_common::CFG_THREAT_FEEDS, 1u32, 0)
            .unwrap();
    }

    // (3) Captive-portal garbage HTTP 200 response must not wipe existing feed CIDRs.
    let s_garbage = sync_content("<html><body>Please log in to Wi-Fi</body></html>");
    assert_eq!(s_garbage.removed, 0);
    assert_eq!(
        xdp.run_packet(&build_eth_ipv4_tcp(
            feed_only_v4,
            host_v4,
            48007,
            443,
            TCP_SYN
        ))
        .unwrap()
        .retval,
        XDP_DROP,
        "M11c: garbage HTML feed response must not wipe IPv4 feed entry"
    );
    assert_eq!(
        tc.run_packet(&build_eth_ipv6_tcp(
            host_v6,
            feed_only_v6,
            48008,
            443,
            TCP_SYN
        ))
        .unwrap()
        .retval,
        TC_ACT_SHOT,
        "M11c: garbage HTML feed response must not wipe IPv6 feed entry"
    );

    // Feed delists manual prefixes -> manual rules MUST still drop.
    let s_delist = sync_content("198.51.105.0/24\n2001:db8:f00d::/48\n");
    assert_eq!(s_delist.errors, 0);
    assert_eq!(
        xdp.run_packet(&build_eth_ipv4_tcp(
            manual_v4_other,
            host_v4,
            48009,
            443,
            TCP_SYN
        ))
        .unwrap()
        .retval,
        XDP_DROP
    );
    assert_eq!(
        xdp.run_packet(&build_eth_ipv6_tcp(
            manual_v6_other,
            host_v6,
            48010,
            443,
            TCP_SYN
        ))
        .unwrap()
        .retval,
        XDP_DROP
    );
    assert_eq!(
        tc.run_packet(&build_eth_ipv4_tcp(
            host_v4,
            manual_v4_other,
            48011,
            443,
            TCP_SYN
        ))
        .unwrap()
        .retval,
        TC_ACT_SHOT
    );
    assert_eq!(
        tc.run_packet(&build_eth_ipv6_tcp(
            host_v6,
            manual_v6_other,
            48012,
            443,
            TCP_SYN
        ))
        .unwrap()
        .retval,
        TC_ACT_SHOT
    );

    // (4) Runtime CLI/API CIDR bans (`BLOCK_TAG_DYNAMIC`) survive YAML hot-reload.
    {
        let mut v4 = xdp.policy.blocklist.lock().unwrap();
        let mut v6 = xdp.policy.blocklist_v6.lock().unwrap();
        let mut mc4 = xdp
            .policy
            .manual_cidr_blocklist
            .as_ref()
            .unwrap()
            .lock()
            .unwrap();
        let mut mc6 = xdp
            .policy
            .manual_cidr_blocklist_v6
            .as_ref()
            .unwrap()
            .lock()
            .unwrap();
        let mut maps = BlocklistMaps {
            v4: &mut v4,
            v6: Some(&mut v6),
            cidr_v4: Some(&mut mc4),
            cidr_v6: Some(&mut mc6),
        };
        assert_eq!(
            execute_repl_line_all(&mut maps, "block 198.51.100.0/24").unwrap(),
            ReplOutcome::Handled
        );
        assert_eq!(
            execute_repl_line_all(&mut maps, "block 2001:db8:d1::/48").unwrap(),
            ReplOutcome::Handled
        );
    }

    let yaml_path = unique_temp_path("m11c-hot-reload.yaml");
    fs::write(
        &yaml_path,
        "rules:\n  - ip: 198.51.200.0/24\n  - ip: 2001:db8:bbbb::/48\n",
    )
    .unwrap();
    let reload_res = aegis_cli::hot_reload::apply_yaml_rules(
        yaml_path.to_str().unwrap(),
        &xdp.policy.blocklist,
        &xdp.policy.blocklist_v6,
        xdp.policy.manual_cidr_blocklist.as_ref(),
        xdp.policy.manual_cidr_blocklist_v6.as_ref(),
    );
    let _ = fs::remove_file(&yaml_path);
    reload_res.expect("M11c: hot_reload::apply_yaml_rules must succeed");

    // Removed static YAML CIDRs now PASS.
    assert_eq!(
        xdp.run_packet(&build_eth_ipv4_tcp(
            manual_v4_other,
            host_v4,
            48020,
            443,
            TCP_SYN
        ))
        .unwrap()
        .retval,
        XDP_PASS,
        "M11c: removed static IPv4 YAML CIDR must stop dropping after hot-reload"
    );
    assert_eq!(
        xdp.run_packet(&build_eth_ipv6_tcp(
            manual_v6_other,
            host_v6,
            48021,
            443,
            TCP_SYN
        ))
        .unwrap()
        .retval,
        XDP_PASS,
        "M11c: removed static IPv6 YAML CIDR must stop dropping after hot-reload"
    );
    // Newly added static YAML CIDRs DROP.
    assert_eq!(
        xdp.run_packet(&build_eth_ipv4_tcp(
            Ipv4Addr::new(198, 51, 200, 7),
            host_v4,
            48022,
            443,
            TCP_SYN
        ))
        .unwrap()
        .retval,
        XDP_DROP
    );
    assert_eq!(
        xdp.run_packet(&build_eth_ipv6_tcp(
            "2001:db8:bbbb::7".parse().unwrap(),
            host_v6,
            48023,
            443,
            TCP_SYN
        ))
        .unwrap()
        .retval,
        XDP_DROP
    );
    // Runtime CLI CIDRs MUST still DROP after YAML hot-reload.
    assert_eq!(
        xdp.run_packet(&build_eth_ipv4_tcp(
            Ipv4Addr::new(198, 51, 100, 44),
            host_v4,
            48024,
            443,
            TCP_SYN
        ))
        .unwrap()
        .retval,
        XDP_DROP,
        "M11c: runtime CLI IPv4 CIDR must survive YAML hot-reload"
    );
    assert_eq!(
        xdp.run_packet(&build_eth_ipv6_tcp(
            "2001:db8:d1::44".parse().unwrap(),
            host_v6,
            48025,
            443,
            TCP_SYN
        ))
        .unwrap()
        .retval,
        XDP_DROP,
        "M11c: runtime CLI IPv6 CIDR must survive YAML hot-reload"
    );
}

/// M12 (T11): `kill -9` survival behavior must be explicitly documented and backed by link pinning.
/// Expected to FAIL on baseline 843b6d3 (no pinned link lifecycle in `aegis-cli`).
#[test]
#[ignore = "T00 acceptance matrix: run in disposable VM with CAP_BPF via ./scripts/run-t00-matrix.sh"]
fn matrix_12_t11_kill_9_behavior_documented_and_verified() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
    let troubleshooting = fs::read_to_string(root.join("docs/TROUBLESHOOTING.md")).unwrap();
    assert!(
        troubleshooting.contains("SIGKILL") || troubleshooting.contains("kill -9"),
        "M12/T11: docs/TROUBLESHOOTING.md must document SIGKILL / kill -9 behavior"
    );

    let main_src = fs::read_to_string(root.join("aegis-cli/src/main.rs")).unwrap();
    let has_pinned_link = main_src.contains("PinnedLink") || main_src.contains(".pin(");
    assert!(
        has_pinned_link && main_src.contains("links"),
        "M12/T11: daemon must pin BPF links so SIGKILL behavior is deterministic"
    );
}

/// M12b (T11/R6): Inside an isolated throwaway network namespace (`CLONE_NEWNET`),
/// verify: (1) load & populate happen before attach, (2) pinned BPF links survive
/// dropping all userspace handles (simulating SIGKILL / `kill -9`), (3) restarting
/// atomically updates the pinned links via `bpf_link_update` (new XDP prog id), and
/// (4) graceful detach unpins and removes both attachments cleanly.
#[test]
#[ignore = "T00 acceptance matrix: run in disposable VM with CAP_BPF via ./scripts/run-t00-matrix.sh"]
fn matrix_12b_t11_r6_populate_before_attach_pinned_link_survives_drop_and_atomic_update() {
    use aegis_cli::bpf_harness::PinDirGuard;
    use aegis_cli::loader::{
        attach_or_replace_tc_link, attach_or_replace_xdp_link, detach_tc_link, detach_xdp_link,
        load_tc_only, load_xdp_only, tc_link_pin_path, xdp_link_pin_path, ActiveTcLink,
        ActiveXdpLink,
    };
    use aegis_cli::map_manager;
    use aya::programs::links::PinnedLink;
    use aya::EbpfLoader;
    use std::process::Command;

    fn run_ip(args: &[&str]) -> String {
        let out = Command::new("ip")
            .args(args)
            .output()
            .expect("failed to execute `ip`");
        assert!(
            out.status.success(),
            "`ip {}` failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).to_string()
    }

    fn run_tc(args: &[&str]) -> String {
        let out = Command::new("tc")
            .args(args)
            .output()
            .expect("failed to execute `tc`");
        assert!(
            out.status.success(),
            "`tc {}` failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).to_string()
    }

    fn parse_xdp_prog_id(ip_details_out: &str) -> Option<u32> {
        let marker = "prog/xdp id ";
        let idx = ip_details_out.find(marker)?;
        let rest = &ip_details_out[idx + marker.len()..];
        let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
        digits.parse().ok()
    }

    let handle = std::thread::spawn(|| {
        let rc = unsafe { libc::unshare(libc::CLONE_NEWNET) };
        assert_eq!(
            rc,
            0,
            "unshare(CLONE_NEWNET) failed: {}",
            std::io::Error::last_os_error()
        );

        let iface = "veth-t11";
        let peer = "veth-t11p";
        run_ip(&["link", "add", iface, "type", "veth", "peer", "name", peer]);
        run_ip(&["link", "set", iface, "up"]);
        run_ip(&["link", "set", peer, "up"]);

        let pin_guard = PinDirGuard::create().unwrap();
        let pin_dir = pin_guard.path();
        let sysfs_dir = std::env::temp_dir().join(format!(
            "aegis-t11-sysfs-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(sysfs_dir.join(iface)).unwrap();
        fs::write(sysfs_dir.join(iface).join("type"), "1\n").unwrap();
        struct SysfsGuard(std::path::PathBuf);
        impl Drop for SysfsGuard {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }
        let _sysfs_guard = SysfsGuard(sysfs_dir.clone());

        let xdp_obj = resolve_xdp_object_path();
        let tc_obj = resolve_tc_object_path();
        let tc_obj_str = tc_obj.to_string_lossy().to_string();
        let mut cfg = empty_config();
        cfg.rules
            .push(drop_rule_v4(Ipv4Addr::new(203, 0, 113, 11), 0, ""));
        let sys_cfg = AegisConfig::default();

        // 1. R6: load + populate BEFORE attaching.
        let mut bpf1 = EbpfLoader::new()
            .map_pin_path(pin_dir)
            .load_file(&xdp_obj)
            .unwrap();
        load_xdp_only(&mut bpf1).unwrap();
        for name in [
            "BLOCKLIST",
            "ALLOWLIST",
            "STATS",
            "CONFIG",
            "BLOCKLIST_IPV6",
            "ALLOWLIST_IPV6",
            "CIDR_BLOCKLIST",
            "CIDR_BLOCKLIST_IPV6",
            "MANUAL_CIDR_BLOCKLIST",
            "MANUAL_CIDR_BLOCKLIST_IPV6",
        ] {
            if let Some(map) = bpf1.map_mut(name) {
                let p = pin_dir.join(name);
                let _ = fs::remove_file(&p);
                map.pin(&p).unwrap();
            }
        }
        let _pol1 = map_manager::populate_xdp_policy_with_sysfs(
            &mut bpf1, iface, &cfg, &sys_cfg, &sysfs_dir,
        )
        .unwrap();
        let mut tc1 = load_tc_only(iface, &tc_obj_str, pin_dir).unwrap();
        let _eg1 = map_manager::setup_egress_blocklists(&mut tc1, &cfg).unwrap();

        let pre_attach = run_ip(&["-details", "link", "show", "dev", iface]);
        assert!(
            parse_xdp_prog_id(&pre_attach).is_none(),
            "R6/T11: XDP must NOT be attached before policy population completes"
        );
        assert!(!xdp_link_pin_path(pin_dir).exists());

        // Attach both links (TCX pinned on kernel >= 6.6; legacy netlink clsact on < 6.6).
        let tcx_supported = aegis_cli::compat::KernelCaps::detect().supports_tcx_bpf_link();
        let tc1_out = attach_or_replace_tc_link(&mut tc1, iface, pin_dir).unwrap();
        assert!(!tc1_out.replaced_existing);
        let xdp1_out = attach_or_replace_xdp_link(&mut bpf1, iface, pin_dir).unwrap();
        assert!(!xdp1_out.replaced_existing);
        assert!(matches!(xdp1_out.link, ActiveXdpLink::Pinned(_)));

        let xdp_pin = xdp_link_pin_path(pin_dir);
        let tc_pin = tc_link_pin_path(pin_dir);
        assert!(xdp_pin.exists(), "T11: XDP link pin must exist");
        if tcx_supported {
            assert!(matches!(tc1_out.link, ActiveTcLink::Pinned(_)));
            assert!(tc_pin.exists(), "T11: TC link pin must exist on >= 6.6");
        } else {
            assert!(matches!(tc1_out.link, ActiveTcLink::Unpinned(_)));
            assert_eq!(tc1_out.mode, "netlink");
            assert!(
                !tc_pin.exists(),
                "T11: legacy netlink TC must not create a pinned link file on < 6.6"
            );
            let tc_out = run_tc(&["filter", "show", "dev", iface, "egress"]);
            assert!(
                tc_out.contains("tc_egress"),
                "T11: expected tc_egress attached on netlink clsact: {tc_out}"
            );
        }

        let attached_1 = run_ip(&["-details", "link", "show", "dev", iface]);
        let id1 = parse_xdp_prog_id(&attached_1)
            .expect("T11: expected prog/xdp id after fresh pinned attach");

        // 2. Simulate SIGKILL: drop all userspace handles without calling detach.
        drop(xdp1_out);
        drop(tc1_out);
        drop(_pol1);
        drop(_eg1);
        drop(tc1);
        drop(bpf1);

        assert!(
            xdp_pin.exists(),
            "T11: pinned XDP link must remain after dropping all userspace FDs"
        );
        let _ = PinnedLink::from_pin(&xdp_pin).expect("XDP pin must reopen after drop");
        if tcx_supported {
            assert!(
                tc_pin.exists(),
                "T11: pinned TC link must remain after dropping all userspace FDs on >= 6.6"
            );
            let _ = PinnedLink::from_pin(&tc_pin).expect("TC pin must reopen after drop");
        }
        let after_drop = run_ip(&["-details", "link", "show", "dev", iface]);
        assert_eq!(
            parse_xdp_prog_id(&after_drop),
            Some(id1),
            "T11: XDP program id {id1} must stay attached after simulated SIGKILL"
        );

        // 3. Restart & atomic in-place replacement via bpf_link_update.
        let mut bpf2 = EbpfLoader::new()
            .map_pin_path(pin_dir)
            .load_file(&xdp_obj)
            .unwrap();
        load_xdp_only(&mut bpf2).unwrap();
        let _pol2 = map_manager::populate_xdp_policy_with_sysfs(
            &mut bpf2, iface, &cfg, &sys_cfg, &sysfs_dir,
        )
        .unwrap();
        let mut tc2 = load_tc_only(iface, &tc_obj_str, pin_dir).unwrap();
        let _eg2 = map_manager::setup_egress_blocklists(&mut tc2, &cfg).unwrap();

        let tc2_out = attach_or_replace_tc_link(&mut tc2, iface, pin_dir).unwrap();
        if tcx_supported {
            assert!(
                tc2_out.replaced_existing,
                "T11: restart must atomically replace pinned TCX link"
            );
            assert_eq!(tc2_out.mode, "tcx_link_update");
        } else {
            assert!(matches!(tc2_out.link, ActiveTcLink::Unpinned(_)));
            assert_eq!(tc2_out.mode, "netlink");
            let tc_out = run_tc(&["filter", "show", "dev", iface, "egress"]);
            assert!(
                tc_out.contains("tc_egress"),
                "T11: expected tc_egress attached on netlink restart: {tc_out}"
            );
        }

        let xdp2_out = attach_or_replace_xdp_link(&mut bpf2, iface, pin_dir).unwrap();
        assert!(
            xdp2_out.replaced_existing,
            "T11: restart must atomically replace pinned XDP link"
        );
        assert_eq!(xdp2_out.mode, "bpf_link_update");

        let attached_2 = run_ip(&["-details", "link", "show", "dev", iface]);
        let id2 = parse_xdp_prog_id(&attached_2)
            .expect("T11: expected prog/xdp id after atomic bpf_link_update");
        assert_ne!(
            id1, id2,
            "T11: atomic bpf_link_update must switch to the new XDP program id"
        );

        // 4. Graceful detach unpins and removes both attachments cleanly (zero leaked filters).
        let mut tc2_link = Some(tc2_out.link);
        let mut xdp2_link = Some(xdp2_out.link);
        detach_tc_link(Some(&mut tc2), &mut tc2_link);
        detach_xdp_link(&mut bpf2, &mut xdp2_link);
        drop(tc2);
        assert!(
            !xdp_pin.exists(),
            "T11: graceful detach must unpin XDP link"
        );
        assert!(!tc_pin.exists(), "T11: graceful detach must unpin TC link");
        let after_detach = run_ip(&["-details", "link", "show", "dev", iface]);
        assert!(
            parse_xdp_prog_id(&after_detach).is_none(),
            "T11: graceful detach must remove XDP from veth"
        );
        if !tcx_supported {
            let tc_after = run_tc(&["filter", "show", "dev", iface, "egress"]);
            assert!(
                !tc_after.contains("tc_egress"),
                "T11: legacy netlink TC detach leaked tc_egress filter: {tc_after}"
            );
        }
    });

    handle
        .join()
        .expect("isolated netns T11 lifecycle test panicked");
}

/// M12c (T11/v4.3.2):
/// 1. On legacy netlink TC attach (simulating `< 6.6` after `kill -9`), `detach_stale_tc_program`
///    removes ONLY the `tc_egress` filter and keeps `clsact` intact.
/// 2. Standalone `save_pinned_blocklists_in_dir` persists static + dynamic (`BLOCK_TAG_DYNAMIC`)
///    IPv4/IPv6 host and manual CIDR rules from pinned maps, excludes external tag `3` and threat
///    feeds, and preserves `(gid, mode)` under root.
#[test]
#[ignore = "T00 acceptance matrix: run in disposable VM with CAP_BPF via ./scripts/run-t00-matrix.sh"]
fn matrix_12c_t11_netlink_tc_stale_filter_detach_preserves_clsact_and_standalone_save() {
    use aegis_cli::bpf_harness::PinDirGuard;
    use aegis_cli::loader::{detach_stale_tc_program, is_existing_clsact_error, load_tc_only};
    use aegis_cli::map_manager::{save_pinned_blocklists_in_dir, BLOCK_TAG_DYNAMIC};
    use aya::programs::tc::{self, NlOptions, TcAttachOptions};
    use aya::programs::{SchedClassifier, TcAttachType};
    use std::process::Command;

    fn run_ip(args: &[&str]) {
        let out = Command::new("ip")
            .args(args)
            .output()
            .expect("failed to execute `ip`");
        assert!(
            out.status.success(),
            "`ip {}` failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&out.stderr)
        );
    }

    // Part 1: Netlink TC stale filter detach preserves clsact in isolated netns.
    let handle = std::thread::spawn(|| {
        let rc = unsafe { libc::unshare(libc::CLONE_NEWNET) };
        assert_eq!(
            rc,
            0,
            "unshare(CLONE_NEWNET) failed: {}",
            std::io::Error::last_os_error()
        );

        let iface = "veth-t11c";
        let peer = "veth-t11cp";
        run_ip(&["link", "add", iface, "type", "veth", "peer", "name", peer]);
        run_ip(&["link", "set", iface, "up"]);
        run_ip(&["link", "set", peer, "up"]);

        let pin_guard = PinDirGuard::create().unwrap();
        let tc_obj = resolve_tc_object_path();
        let tc_obj_str = tc_obj.to_string_lossy().to_string();
        let mut tc_ebpf = load_tc_only(iface, &tc_obj_str, pin_guard.path()).unwrap();
        {
            let tc_prog: &mut SchedClassifier = tc_ebpf
                .program_mut("tc_egress")
                .unwrap()
                .try_into()
                .unwrap();
            let link_id = tc_prog
                .attach_with_options(
                    iface,
                    TcAttachType::Egress,
                    TcAttachOptions::Netlink(NlOptions::default()),
                )
                .unwrap();
            // Simulate kill -9: leak the netlink attachment without detaching.
            let _ = link_id;
        }
        std::mem::forget(tc_ebpf);

        assert!(
            detach_stale_tc_program(iface).unwrap(),
            "M12c: expected stale netlink tc_egress filter to be detached"
        );
        assert!(
            !detach_stale_tc_program(iface).unwrap(),
            "M12c: second detach must report no remaining tc_egress filter"
        );
        let qdisc_err = tc::qdisc_add_clsact(iface)
            .expect_err("M12c: clsact qdisc must remain intact after detach_stale_tc_program");
        assert!(
            is_existing_clsact_error(&qdisc_err.to_string()),
            "M12c: expected clsact 'exists' error, got: {qdisc_err}"
        );
    });
    handle
        .join()
        .expect("isolated netns M12c netlink TC cleanup test panicked");

    // Part 2: Standalone save reads real pinned maps and preserves (gid, mode).
    let yaml_path = unique_temp_path("m12c-standalone-save.yaml");
    let static_v4 = Ipv4Addr::new(198, 51, 100, 41);
    let dyn_v4 = Ipv4Addr::new(198, 51, 100, 42);
    let ext_v4 = Ipv4Addr::new(198, 51, 100, 43);
    let dyn_v6: Ipv6Addr = "2001:db8:c1::42".parse().unwrap();
    let dyn_cidr_v4: [u8; 4] = [203, 0, 113, 0];
    let dyn_cidr_v6: [u8; 16] = "2001:db8:c2::".parse::<Ipv6Addr>().unwrap().octets();

    let mut initial = empty_config();
    initial.rules.push(drop_rule_v4(static_v4, 0, ""));
    initial.save(yaml_path.to_str().unwrap()).unwrap();
    #[cfg(unix)]
    let before_meta = {
        use std::os::unix::fs::{chown, MetadataExt, PermissionsExt};
        fs::set_permissions(&yaml_path, fs::Permissions::from_mode(0o640)).unwrap();
        let _ = chown(&yaml_path, None, Some(65534));
        let m = fs::metadata(&yaml_path).unwrap();
        (m.gid(), m.mode() & 0o777)
    };

    let cfg = load_startup_rules_config(yaml_path.to_str().unwrap()).unwrap();
    let harness = XdpHarness::load("eth0", &cfg, &AegisConfig::default()).unwrap();
    {
        let mut bl = harness.policy.blocklist.lock().unwrap();
        bl.insert(
            FlowKey {
                src_ip: u32::from(dyn_v4).to_be(),
                dst_port: 0,
                proto: 0,
                _pad: 0,
            },
            BLOCK_TAG_DYNAMIC,
            0,
        )
        .unwrap();
        bl.insert(
            FlowKey {
                src_ip: u32::from(ext_v4).to_be(),
                dst_port: 0,
                proto: 0,
                _pad: 0,
            },
            3u32,
            0,
        )
        .unwrap();
    }
    {
        let mut bl6 = harness.policy.blocklist_v6.lock().unwrap();
        bl6.insert(
            FlowKeyIpv6 {
                src_ip: dyn_v6.octets(),
                dst_port: 22,
                proto: 6,
                _pad: 0,
            },
            BLOCK_TAG_DYNAMIC,
            0,
        )
        .unwrap();
    }
    {
        let mut c4 = harness
            .policy
            .manual_cidr_blocklist
            .as_ref()
            .unwrap()
            .lock()
            .unwrap();
        let key = aya::maps::lpm_trie::Key::new(24, aegis_common::LpmKeyIpv4 { addr: dyn_cidr_v4 });
        c4.insert(&key, BLOCK_TAG_DYNAMIC, 0).unwrap();
    }
    {
        let mut c6 = harness
            .policy
            .manual_cidr_blocklist_v6
            .as_ref()
            .unwrap()
            .lock()
            .unwrap();
        let key = aya::maps::lpm_trie::Key::new(48, aegis_common::LpmKeyIpv6 { addr: dyn_cidr_v6 });
        c6.insert(&key, BLOCK_TAG_DYNAMIC, 0).unwrap();
    }

    let saved_count =
        save_pinned_blocklists_in_dir(harness.pin_dir(), yaml_path.to_str().unwrap()).unwrap();
    assert_eq!(saved_count, 5);

    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let after = fs::metadata(&yaml_path).unwrap();
        assert_eq!((after.gid(), after.mode() & 0o777), before_meta);
    }

    let reloaded = Config::load(yaml_path.to_str().unwrap()).unwrap();
    let _ = fs::remove_file(&yaml_path);
    let targets: Vec<String> = reloaded.rules.iter().map(|r| r.ip.to_string()).collect();
    assert!(targets.contains(&static_v4.to_string()));
    assert!(targets.contains(&dyn_v4.to_string()));
    assert!(targets.contains(&dyn_v6.to_string()));
    assert!(targets.contains(&"203.0.113.0/24".to_string()));
    assert!(targets.contains(&"2001:db8:c2::/48".to_string()));
    assert!(!targets.contains(&ext_v4.to_string()));
}

/// T09: Port-scan detection must NOT run/drop on TC egress (prevents self-DoS),
/// must run on XDP ingress for IPv4 & IPv6 with collision-free 16-bit port tracking,
/// emit `ACTION_ALERT` + increment `stats.portscan_hits` once per window, and never drop or ban.
#[test]
#[ignore = "T00 acceptance matrix: run in disposable VM with CAP_BPF via ./scripts/run-t00-matrix.sh"]
fn matrix_t09_portscan_ingress_v4_v6_detect_only_and_no_egress_drop() {
    let mut sys_cfg = AegisConfig::default();
    sys_cfg.modules.port_scan = true;
    sys_cfg.modules.rate_limit = false; // isolate port-scan behavior from SYN rate limiting
    sys_cfg.autoban.enabled = true;

    // 1. TC egress must NEVER self-DoS outbound multi-port SYNs.
    let tc = TcHarness::load_with_config("eth0", &empty_config(), &sys_cfg).unwrap();
    let host_ip = Ipv4Addr::new(192, 0, 2, 10);
    let peer_ip = Ipv4Addr::new(198, 51, 100, 10);
    for port in 1000u16..1060 {
        let pkt = build_eth_ipv4_tcp(host_ip, peer_ip, 50000, port, TCP_SYN);
        assert_eq!(
            tc.run_packet(&pkt).unwrap().retval,
            TC_ACT_OK,
            "T09: TC egress must NOT drop outbound SYN to port {port}"
        );
    }

    // 2. XDP IPv4 repeated same-port SYNs produce 0 alerts and 0 portscan_hits.
    let mut xdp = XdpHarness::load("eth0", &empty_config(), &sys_cfg).unwrap();
    let dst_v4 = Ipv4Addr::new(192, 0, 2, 1);
    let same_port_src = Ipv4Addr::new(198, 51, 100, 91);
    for i in 0u16..60 {
        let pkt = build_eth_ipv4_tcp(same_port_src, dst_v4, 40000 + i, 443, TCP_SYN);
        assert_eq!(xdp.run_packet(&pkt).unwrap().retval, XDP_PASS);
    }
    assert!(
        xdp.drain_v4_events()
            .iter()
            .all(|e| e.threat_type != THREAT_SCAN_PORT),
        "T09: repeated SYNs to the same port must not trigger THREAT_SCAN_PORT"
    );
    assert_eq!(xdp.read_stats().unwrap().portscan_hits, 0);

    // 3. XDP IPv4 collision-resistant (all ports have `port & 0xFF == 80`), detect-only, no ban.
    let scanner_v4 = Ipv4Addr::new(198, 51, 100, 92);
    for k in 0u16..51 {
        let port = 80 + 256 * k;
        let pkt = build_eth_ipv4_tcp(scanner_v4, dst_v4, 41000 + k, port, TCP_SYN);
        assert_eq!(
            xdp.run_packet(&pkt).unwrap().retval,
            XDP_PASS,
            "T09: XDP IPv4 port-scan detection must be detect-only (port={port})"
        );
    }
    let v4_events = xdp.drain_v4_events();
    let v4_scan_events: Vec<_> = v4_events
        .iter()
        .filter(|e| e.threat_type == THREAT_SCAN_PORT)
        .collect();
    assert_eq!(
        v4_scan_events.len(),
        1,
        "T09: expected exactly 1 IPv4 THREAT_SCAN_PORT alert on 51 colliding ports (low byte 80)"
    );
    assert_eq!(v4_scan_events[0].hook, HOOK_XDP);
    assert_eq!(v4_scan_events[0].action, ACTION_ALERT);
    assert_eq!(v4_scan_events[0].reason, REASON_PORTSCAN);
    assert_eq!(v4_scan_events[0].src_ip, u32::from(scanner_v4).to_be());
    assert_eq!(xdp.read_stats().unwrap().portscan_hits, 1);

    let ban_count = AtomicUsize::new(0);
    {
        let mut bl = xdp.policy.blocklist.lock().unwrap();
        for ev in &v4_events {
            assert!(
                !maybe_autoban_on_event(ev, &sys_cfg.autoban, &mut bl, &ban_count).unwrap(),
                "T09: port-scan alert must never auto-ban"
            );
        }
        assert_eq!(bl.iter().count(), 0);
    }

    // 52nd distinct port in same window: still PASS and no duplicate alert.
    let pkt52 = build_eth_ipv4_tcp(scanner_v4, dst_v4, 41051, 80 + 256 * 51, TCP_SYN);
    assert_eq!(xdp.run_packet(&pkt52).unwrap().retval, XDP_PASS);
    assert!(
        xdp.drain_v4_events()
            .iter()
            .all(|e| e.threat_type != THREAT_SCAN_PORT),
        "T09: must not emit duplicate IPv4 port-scan alert within same window"
    );
    assert_eq!(xdp.read_stats().unwrap().portscan_hits, 1);

    // 4. XDP IPv6 parity (all ports have `port & 0xFF == 80`), detect-only, EVENTS_IPV6.
    let scanner_v6: Ipv6Addr = "2001:db8:5ca1::92".parse().unwrap();
    let dst_v6: Ipv6Addr = "2001:db8::1".parse().unwrap();
    for k in 0u16..51 {
        let port = 80 + 256 * k;
        let pkt = build_eth_ipv6_tcp(scanner_v6, dst_v6, 42000 + k, port, TCP_SYN);
        assert_eq!(
            xdp.run_packet(&pkt).unwrap().retval,
            XDP_PASS,
            "T09: XDP IPv6 port-scan detection must be detect-only (port={port})"
        );
    }
    let v6_events = xdp.drain_v6_events();
    let v6_scan_events: Vec<_> = v6_events
        .iter()
        .filter(|e| e.threat_type == THREAT_SCAN_PORT)
        .collect();
    assert_eq!(
        v6_scan_events.len(),
        1,
        "T09: expected exactly 1 IPv6 THREAT_SCAN_PORT alert on 51 colliding ports (low byte 80)"
    );
    assert_eq!(v6_scan_events[0].hook, HOOK_XDP);
    assert_eq!(v6_scan_events[0].action, ACTION_ALERT);
    assert_eq!(v6_scan_events[0].reason, REASON_PORTSCAN);
    assert_eq!(v6_scan_events[0].src_ip, scanner_v6.octets());
    assert_eq!(xdp.read_stats().unwrap().portscan_hits, 2);

    // 5. Toggle off: modules.port_scan = false emits 0 alerts and 0 portscan_hits.
    let mut disabled_cfg = AegisConfig::default();
    disabled_cfg.modules.port_scan = false;
    disabled_cfg.modules.rate_limit = false;
    let mut xdp_off = XdpHarness::load("eth0", &empty_config(), &disabled_cfg).unwrap();
    for k in 0u16..55 {
        let port = 100 + 256 * k;
        assert_eq!(
            xdp_off
                .run_packet(&build_eth_ipv4_tcp(
                    scanner_v4,
                    dst_v4,
                    43000 + k,
                    port,
                    TCP_SYN
                ))
                .unwrap()
                .retval,
            XDP_PASS
        );
        assert_eq!(
            xdp_off
                .run_packet(&build_eth_ipv6_tcp(
                    scanner_v6,
                    dst_v6,
                    44000 + k,
                    port,
                    TCP_SYN
                ))
                .unwrap()
                .retval,
            XDP_PASS
        );
    }
    assert!(xdp_off
        .drain_v4_events()
        .iter()
        .all(|e| e.threat_type != THREAT_SCAN_PORT));
    assert!(xdp_off
        .drain_v6_events()
        .iter()
        .all(|e| e.threat_type != THREAT_SCAN_PORT));
    assert_eq!(xdp_off.read_stats().unwrap().portscan_hits, 0);
}

/// T12: Verify single-threaded privilege drop BEFORE Tokio runtime yields identical
/// `/proc/<pid>/task/*/status` credentials on every worker thread, ignores poisoned
/// `SUDO_UID=1000`, and allows real BPF map ops + pin cleanup from worker threads.
/// Uses the `harness = false` `t12_privdrop_probe` binary so the child starts with 1 OS thread.
#[test]
#[ignore = "T00 acceptance matrix: run in disposable VM with CAP_BPF via ./scripts/run-t00-matrix.sh"]
fn matrix_t12_privdrop_all_tokio_threads_identical_and_bpf_ops_succeed() {
    use aegis_cli::privilege;
    use std::os::unix::fs::PermissionsExt;
    use std::path::PathBuf;
    use std::process::Command;

    struct FileCleanup(PathBuf);
    impl Drop for FileCleanup {
        fn drop(&mut self) {
            let _ = fs::remove_file(&self.0);
        }
    }

    struct ModeRestore {
        path: PathBuf,
        mode: u32,
    }
    impl Drop for ModeRestore {
        fn drop(&mut self) {
            let _ = fs::set_permissions(&self.path, fs::Permissions::from_mode(self.mode));
        }
    }

    fn locate_t12_probe_bin() -> PathBuf {
        if let Some(p) = std::env::var_os("AEGIS_T12_PROBE_BIN") {
            let path = PathBuf::from(p);
            if path.is_file() {
                return path;
            }
            panic!(
                "AEGIS_T12_PROBE_BIN points to missing file: {}",
                path.display()
            );
        }
        let exe = std::env::current_exe().unwrap();
        let deps_dir = exe.parent().expect("test binary must have parent dir");
        let mut candidates: Vec<(std::time::SystemTime, PathBuf)> = Vec::new();
        for entry in fs::read_dir(deps_dir).expect("failed to read deps dir") {
            let entry = entry.unwrap();
            let path = entry.path();
            let name = entry.file_name().to_string_lossy().to_string();
            if !name.starts_with("t12_privdrop_probe-")
                || name.ends_with(".d")
                || name.ends_with(".rmeta")
            {
                continue;
            }
            let Ok(meta) = entry.metadata() else {
                continue;
            };
            if !meta.is_file() || (meta.permissions().mode() & 0o111) == 0 {
                continue;
            }
            let modified = meta.modified().unwrap_or(UNIX_EPOCH);
            candidates.push((modified, path));
        }
        candidates.sort_by_key(|(m, _)| *m);
        candidates
            .pop()
            .map(|(_, p)| p)
            .expect("could not locate t12_privdrop_probe binary; set AEGIS_T12_PROBE_BIN")
    }

    let (uid, gid) = privilege::resolve_service_account();
    assert_ne!(uid, 0, "T12: dedicated service UID must be non-root");
    assert_ne!(uid, 1000, "T12: test requires service UID != 1000");

    let probe_bin = locate_t12_probe_bin();

    // Stage a world-readable XDP ELF copy in /tmp because /home/<user> is commonly mode 0700.
    let src_xdp = resolve_xdp_object_path();
    let staged_xdp = PathBuf::from(format!("/tmp/aegis-t12-xdp-{}.o", std::process::id()));
    fs::copy(&src_xdp, &staged_xdp).expect("failed to stage XDP ELF for T12 probe");
    fs::set_permissions(&staged_xdp, fs::Permissions::from_mode(0o644))
        .expect("failed to chmod staged XDP ELF");
    let _xdp_cleanup = FileCleanup(staged_xdp.clone());

    // Preserve host /sys/fs/bpf mode across the test while still exercising prepare_owned_pin_dir.
    let bpffs_root = PathBuf::from("/sys/fs/bpf");
    let orig_bpffs_mode = fs::metadata(&bpffs_root).unwrap().permissions().mode();
    let _bpffs_restore = ModeRestore {
        path: bpffs_root,
        mode: orig_bpffs_mode,
    };

    // Nested pin path exercises multi-level ancestor ownership under /sys/fs/bpf.
    let pin_root_parent = PathBuf::from(format!("/sys/fs/bpf/aegis-t12-{}", std::process::id()));
    let pin_dir = pin_root_parent
        .join("eth0")
        .join(format!("abi-v{}", aegis_common::MAP_ABI_VERSION));
    let _ = fs::remove_dir_all(&pin_root_parent);
    privilege::prepare_owned_pin_dir(&pin_dir, uid, gid).unwrap();

    let out = Command::new(&probe_bin)
        .env("AEGIS_T12_CHILD", "1")
        .env("AEGIS_T12_PIN_DIR", &pin_dir)
        .env("AEGIS_T12_XDP_OBJ", &staged_xdp)
        .env("SUDO_UID", "1000")
        .env("SUDO_GID", "1000")
        .output()
        .expect("failed to spawn T12 probe binary");

    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    print!("{stdout}");
    if !out.status.success() {
        eprint!("{stderr}");
    }
    let child_removed_pin = !pin_dir.exists();
    // Ensure cleanup of throwaway parent dir even on failure.
    let _ = fs::remove_dir_all(&pin_root_parent);

    assert!(
        out.status.success(),
        "T12 probe failed with status {}",
        out.status
    );
    assert!(
        child_removed_pin,
        "T12: unprivileged daemon must have cleaned up its own owned pin directory"
    );
}

/// T13: Verify dead maps (`DPI_EVENTS`, `CONN_TRACK*`), unused `Stats::conntrack_hits`,
/// dead config sections (`[dpi]`, `[fleet]`, `[pcap]`, `[modules].conn_track`), dead HTTP
/// endpoints (`/api/ja3`, `/api/reputation/*`), dead crates (`aegis-cni`, `aegis-tower`),
/// and root junk files are all removed.
#[test]
#[ignore = "T00 acceptance matrix: run in disposable VM with CAP_BPF via ./scripts/run-t00-matrix.sh"]
fn matrix_t13_dead_maps_endpoints_and_config_removed() {
    use aegis_cli::map_manager::SharedHandles;
    use aegis_cli::metrics;
    use aya::maps::PerCpuArray;
    use std::sync::{Arc, Mutex};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;

    assert_eq!(std::mem::size_of::<aegis_common::Stats>(), 104);
    assert_eq!(aegis_common::MAP_ABI_VERSION, 5);

    // Dead config sections and conn_track toggle must be rejected under deny_unknown_fields.
    for snippet in [
        "[dpi]\nenabled = true\n",
        "[fleet]\nenabled = true\n",
        "[pcap]\nenabled = true\n",
        "[modules]\nconn_track = true\n",
    ] {
        assert!(
            toml::from_str::<AegisConfig>(snippet).is_err(),
            "T13: dead config snippet must be rejected: {snippet:?}"
        );
    }

    // Dead crates, proto, CNI config, and root junk files must be gone.
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
    for rel in [
        "aegis-cni",
        "aegis-tower",
        "proto",
        "deploy/kubernetes/cni-config.json",
        "file_info.txt",
        "ldd_info.txt",
        "extract_events.py",
        "run_firewall.sh",
        "stress_test.py",
        "stress_test.sh",
        "microbench.rs",
    ] {
        assert!(
            !root.join(rel).exists(),
            "T13: removed path still exists: {rel}"
        );
    }

    // Real compiled eBPF bytecode must not declare DPI_EVENTS or CONN_TRACK* maps.
    let mut xdp = XdpHarness::load("eth0", &empty_config(), &AegisConfig::default()).unwrap();
    let xdp_map_names: Vec<String> = xdp.bpf.maps().map(|(n, _)| n.to_string()).collect();
    assert!(
        !xdp_map_names.iter().any(|n| n == "DPI_EVENTS"),
        "T13: XDP bytecode must not contain DPI_EVENTS, got {xdp_map_names:?}"
    );
    let tc = TcHarness::load(&empty_config()).unwrap();
    let tc_map_names: Vec<String> = tc.bpf.maps().map(|(n, _)| n.to_string()).collect();
    assert!(
        !tc_map_names
            .iter()
            .any(|n| n == "CONN_TRACK" || n == "CONN_TRACK_IPV6"),
        "T13: TC bytecode must not contain CONN_TRACK*, got {tc_map_names:?}"
    );

    // Real HTTP metrics server must 404 on /api/ja3 and /api/reputation/* and omit conntrack.
    let stats_map = xdp.bpf.take_map("STATS").expect("STATS map not found");
    let stats_arr: PerCpuArray<_, aegis_common::Stats> = PerCpuArray::try_from(stats_map).unwrap();
    let handles = Arc::new(SharedHandles {
        stats: Arc::new(Mutex::new(stats_arr)),
        blocklist: xdp.policy.blocklist.clone(),
        blocklist_v6: xdp.policy.blocklist_v6.clone(),
        config: xdp.policy.config.clone(),
        allowlist: xdp.policy.allowlist.clone(),
        manual_cidr_blocklist: xdp.policy.manual_cidr_blocklist.clone(),
        manual_cidr_blocklist_v6: xdp.policy.manual_cidr_blocklist_v6.clone(),
        geo_db: None,
        api_token: None,
        attach_health: None,
    });

    let rt = tokio::runtime::Runtime::new().unwrap();
    rt.block_on(async move {
        let addr = metrics::spawn_metrics_server(Some("127.0.0.1:0"), handles)
            .await
            .expect("T13: metrics server failed to bind");

        async fn http_get(addr: std::net::SocketAddr, path: &str) -> String {
            let mut stream = TcpStream::connect(addr).await.unwrap();
            let req = format!("GET {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n");
            stream.write_all(req.as_bytes()).await.unwrap();
            let mut buf = String::new();
            stream.read_to_string(&mut buf).await.unwrap();
            buf
        }

        let ja3 = http_get(addr, "/api/ja3").await;
        assert!(
            ja3.starts_with("HTTP/1.1 404"),
            "T13: /api/ja3 must return 404, got: {ja3:?}"
        );
        let rep = http_get(addr, "/api/reputation/1.2.3.4").await;
        assert!(
            rep.starts_with("HTTP/1.1 404"),
            "T13: /api/reputation/1.2.3.4 must return 404, got: {rep:?}"
        );
        let prom = http_get(addr, "/metrics").await;
        assert!(prom.starts_with("HTTP/1.1 200"));
        assert!(
            !prom.to_ascii_lowercase().contains("conntrack"),
            "T13: /metrics must not export conntrack metrics: {prom}"
        );
        let api_stats = http_get(addr, "/api/stats").await;
        assert!(api_stats.starts_with("HTTP/1.1 200"));
        assert!(
            !api_stats.contains("conntrack_hits"),
            "T13: /api/stats must not contain conntrack_hits: {api_stats}"
        );
    });
}

/// T14: End-to-end observability & API hardening verification against real eBPF bytecode:
/// (a) TC IPv6 egress drops emit full `PacketLogIpv6` into `EVENTS_IPV6` (zero garbage IPv4 on `EVENTS`).
/// (b) IPv6 XDP event triggers real UDP CEF syslog + real HTTP JSON webhook with full IPv6 addresses.
/// (c) R10 stats (`portscan_hits`, `ipv6_seen`, `ipv6_drop`, `block_manual`, `events_ok`, exec time) are non-zero.
/// (d) `Host` header blocks DNS rebinding on ALL GET routes (`403` evil, `400` missing); `/health`
///     tracks live pinned XDP/TC link attachment inside an isolated `CLONE_NEWNET` namespace.
/// (e) `status` without `-i` discovers active non-`lo` instance from bpffs (never defaults to `lo`).
#[test]
#[ignore = "T00 acceptance matrix: run in disposable VM with CAP_BPF via ./scripts/run-t00-matrix.sh"]
fn matrix_t14_observability_ipv6_cef_webhook_egress_health_host_status() {
    use aegis_cli::bpf_harness::PinDirGuard;
    use aegis_cli::cef_export;
    use aegis_cli::command_handler::collect_status_in_root;
    use aegis_cli::config::{LoggingConfig, WebhooksConfig};
    use aegis_cli::event_loop::{spawn_event_loops, EventLoopContext};
    use aegis_cli::loader::{
        attach_or_replace_tc_link, attach_or_replace_xdp_link, detach_tc_link, detach_xdp_link,
        load_tc_only, load_xdp_only, ActiveTcLink, ActiveXdpLink,
    };
    use aegis_cli::map_manager::{self, AttachHealthProbe, SharedHandles};
    use aegis_cli::metrics;
    use aegis_common::{
        HOOK_TC_EGRESS, MAP_ABI_VERSION, REASON_CIDR_FEED, REASON_EGRESS_BLOCK, REASON_IPV6_POLICY,
        THREAT_BLOCKLIST, THREAT_EGRESS_BLOCKED, THREAT_IPV6_ROUTING_TYPE0,
    };
    use aya::maps::PerCpuArray;
    use aya::EbpfLoader;
    use std::collections::VecDeque;
    use std::net::UdpSocket;
    use std::process::Command;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};

    // --- (a) TC IPv6 egress emits full PacketLogIpv6 on EVENTS_IPV6, zero garbage IPv4 ---
    let src_v6: Ipv6Addr = "2001:db8:10::1".parse().unwrap();
    let dst_exact_v6: Ipv6Addr = "2001:db8:bad:1::42".parse().unwrap();
    let dst_cidr_v6: Ipv6Addr = "2001:db8:c200::99".parse().unwrap();
    let dst_ok_v6: Ipv6Addr = "2001:db8:20::2".parse().unwrap();

    let mut tc_cfg = empty_config();
    tc_cfg.egress_rules.push(EgressRule {
        ip: dst_exact_v6.into(),
        action: "drop".to_string(),
    });
    let mut tc = TcHarness::load(&tc_cfg).unwrap();
    {
        let mut cidr_v6 = tc.egress_policy.cidr_v6.as_ref().unwrap().lock().unwrap();
        let key = aya::maps::lpm_trie::Key::new(
            48,
            aegis_common::LpmKeyIpv6 {
                addr: "2001:db8:c200::".parse::<Ipv6Addr>().unwrap().octets(),
            },
        );
        cidr_v6
            .insert(
                &key,
                aegis_common::CidrBlockEntry {
                    category: aegis_common::CAT_SPAMHAUS,
                    _pad: [0; 3],
                },
                0,
            )
            .unwrap();
    }

    assert_eq!(
        tc.run_packet(&build_eth_ipv6_tcp(
            src_v6,
            dst_exact_v6,
            51001,
            443,
            TCP_SYN
        ))
        .unwrap()
        .retval,
        TC_ACT_SHOT
    );
    assert_eq!(
        tc.run_packet(&build_eth_ipv6_tcp(
            src_v6,
            dst_cidr_v6,
            51002,
            443,
            TCP_SYN
        ))
        .unwrap()
        .retval,
        TC_ACT_SHOT
    );
    assert_eq!(
        tc.run_packet(&build_eth_ipv6_ext_chain(
            src_v6,
            dst_ok_v6,
            NEXTHDR_ROUTING,
            &[NEXTHDR_TCP, 0, 0, 0, 0, 0, 0, 0],
            &build_tcp_header_bytes(51003, 443, TCP_SYN),
        ))
        .unwrap()
        .retval,
        TC_ACT_SHOT
    );

    let tc_v4_events = tc.drain_v4_events();
    assert!(
        tc_v4_events.is_empty(),
        "T14(a): TC IPv6 drops must NOT write garbage IPv4 records into EVENTS, got: {tc_v4_events:?}"
    );
    let tc_v6_events = tc.drain_v6_events();
    assert_eq!(
        tc_v6_events.len(),
        3,
        "T14(a): expected 3 full PacketLogIpv6 events from TC, got: {tc_v6_events:?}"
    );
    assert_eq!(tc_v6_events[0].src_ip, src_v6.octets());
    assert_eq!(tc_v6_events[0].dst_ip, dst_exact_v6.octets());
    assert_eq!(tc_v6_events[0].hook, HOOK_TC_EGRESS);
    assert_eq!(tc_v6_events[0].reason, REASON_EGRESS_BLOCK);
    assert_eq!(tc_v6_events[0].threat_type, THREAT_EGRESS_BLOCKED);

    assert_eq!(tc_v6_events[1].src_ip, src_v6.octets());
    assert_eq!(tc_v6_events[1].dst_ip, dst_cidr_v6.octets());
    assert_eq!(tc_v6_events[1].reason, REASON_CIDR_FEED);
    assert_eq!(tc_v6_events[1].threat_type, THREAT_EGRESS_BLOCKED);

    assert_eq!(tc_v6_events[2].src_ip, src_v6.octets());
    assert_eq!(tc_v6_events[2].dst_ip, dst_ok_v6.octets());
    assert_eq!(tc_v6_events[2].reason, REASON_IPV6_POLICY);
    assert_eq!(tc_v6_events[2].threat_type, THREAT_IPV6_ROUTING_TYPE0);
    assert_eq!(tc_v6_events[2].ext_hdr_count, 1);

    // --- (b) IPv6 XDP drop -> EVENTS_IPV6 -> event_loop -> UDP CEF + HTTP Webhook ---
    let bad_v6: Ipv6Addr = "2001:db8:bad::77".parse().unwrap();
    let victim_v6: Ipv6Addr = "2001:db8::1".parse().unwrap();
    let mut xdp_cfg = empty_config();
    xdp_cfg.rules.push(Rule {
        ip: bad_v6.to_string().parse().unwrap(),
        port: 0,
        proto: String::new(),
        advanced: Default::default(),
        webhooks: Default::default(),
        action: "drop".to_string(),
    });
    let mut xdp_sys_cfg = AegisConfig::default();
    xdp_sys_cfg.modules.port_scan = true;
    xdp_sys_cfg.modules.rate_limit = false;

    let mut xdp = XdpHarness::load("eth0", &xdp_cfg, &xdp_sys_cfg).unwrap();
    // Run 1 banned IPv6 packet + 51 IPv6 SYN ports from a second IPv6 scanner to exercise R10 stats.
    assert_eq!(
        xdp.run_packet(&build_eth_ipv6_tcp(bad_v6, victim_v6, 40001, 443, TCP_SYN))
            .unwrap()
            .retval,
        XDP_DROP
    );
    let scanner_v6: Ipv6Addr = "2001:db8:cafe::55".parse().unwrap();
    for k in 0u16..51 {
        assert_eq!(
            xdp.run_packet(&build_eth_ipv6_tcp(
                scanner_v6,
                victim_v6,
                42000 + k,
                80 + 256 * k,
                TCP_SYN
            ))
            .unwrap()
            .retval,
            XDP_PASS
        );
    }

    // --- (c) Verify R10 live stats on real bytecode ---
    let live_stats = xdp.read_stats().unwrap();
    assert!(live_stats.ipv6_seen >= 52, "expected ipv6_seen >= 52");
    assert!(live_stats.ipv6_drop >= 1, "expected ipv6_drop >= 1");
    assert!(live_stats.block_manual >= 1, "expected block_manual >= 1");
    assert!(live_stats.portscan_hits >= 1, "expected portscan_hits >= 1");
    assert!(live_stats.events_ok >= 1, "expected events_ok >= 1");
    assert!(
        live_stats.xdp_exec_time_sum_ns > 0,
        "expected xdp_exec_time_sum_ns > 0"
    );

    // --- (e) `status` without -i discovers active non-`lo` instance ---
    let status_base = std::path::PathBuf::from(format!(
        "/sys/fs/bpf/aegis-t14-status-{}",
        std::process::id()
    ));
    let status_eth0 = status_base
        .join("eth0")
        .join(format!("abi-v{MAP_ABI_VERSION}"));
    let _ = fs::remove_dir_all(&status_base);
    fs::create_dir_all(&status_eth0).unwrap();
    for map_name in ["STATS", "BLOCKLIST", "BLOCKLIST_IPV6"] {
        let dst = status_eth0.join(map_name);
        let _ = fs::remove_file(&dst);
        aya::maps::MapData::from_pin(xdp.pin_dir().join(map_name))
            .unwrap()
            .pin(&dst)
            .unwrap();
    }
    let prev_inst = std::env::var_os(INSTANCE_ENV);
    std::env::remove_var(INSTANCE_ENV);
    let discovered = collect_status_in_root(&status_base, None).unwrap();
    if let Some(v) = prev_inst {
        std::env::set_var(INSTANCE_ENV, v);
    }
    let _ = fs::remove_dir_all(&status_base);
    assert_eq!(
        discovered.len(),
        1,
        "T14(e): expected 1 discovered instance"
    );
    assert_eq!(
        discovered[0].iface, "eth0",
        "T14(e): must discover eth0, not lo"
    );
    assert!(discovered[0].stats.ipv6_drop >= 1);
    assert!(discovered[0].stats.portscan_hits >= 1);
    assert_eq!(discovered[0].blocklist_count, 1);

    // Wire real UDP CEF collector + real HTTP webhook collector to `event_loop::spawn_event_loops`.
    let syslog_rx = UdpSocket::bind("127.0.0.1:0").unwrap();
    syslog_rx
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    let syslog_addr = syslog_rx.local_addr().unwrap();
    let _ = cef_export::init_syslog(&syslog_addr.to_string());

    let rt = tokio::runtime::Runtime::new().unwrap();
    let webhook_body = rt.block_on(async move {
        let wh_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let wh_addr = wh_listener.local_addr().unwrap();
        let wh_task = tokio::spawn(async move {
            let (mut sock, _) = wh_listener.accept().await.unwrap();
            let mut buf = Vec::with_capacity(4096);
            let mut tmp = [0u8; 1024];
            let mut header_end: Option<usize> = None;
            let mut content_length: usize = 0;
            loop {
                let n = sock.read(&mut tmp).await.unwrap();
                if n == 0 {
                    break;
                }
                buf.extend_from_slice(&tmp[..n]);
                if header_end.is_none() {
                    let s = String::from_utf8_lossy(&buf);
                    if let Some(pos) = s.find("\r\n\r\n") {
                        header_end = Some(pos);
                        for line in s[..pos].lines().skip(1) {
                            let lower = line.to_ascii_lowercase();
                            if let Some(v) = lower.strip_prefix("content-length:") {
                                content_length = v.trim().parse().unwrap_or(0);
                            }
                        }
                    }
                }
                if let Some(pos) = header_end {
                    if buf.len() >= pos + 4 + content_length {
                        break;
                    }
                }
            }
            let _ = sock
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                .await;
            String::from_utf8_lossy(&buf).to_string()
        });

        let ev_pin_guard = PinDirGuard::create().unwrap();
        let ev_sysfs = std::env::temp_dir().join(format!(
            "aegis-t14-ev-sysfs-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(ev_sysfs.join("eth0")).unwrap();
        fs::write(ev_sysfs.join("eth0").join("type"), "1\n").unwrap();
        struct EvSysfsCleanup(std::path::PathBuf);
        impl Drop for EvSysfsCleanup {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }
        let _ev_sc = EvSysfsCleanup(ev_sysfs.clone());

        let mut bpf_fresh = EbpfLoader::new()
            .map_pin_path(ev_pin_guard.path())
            .load_file(resolve_xdp_object_path())
            .unwrap();
        let fd = {
            let prog: &mut aya::programs::Xdp = bpf_fresh
                .program_mut("xdp_firewall")
                .unwrap()
                .try_into()
                .unwrap();
            prog.load().unwrap();
            prog.fd().unwrap().try_clone().unwrap()
        };
        let policy_fresh = aegis_cli::map_manager::populate_xdp_policy_with_sysfs(
            &mut bpf_fresh,
            "eth0",
            &xdp_cfg,
            &xdp_sys_cfg,
            &ev_sysfs,
        )
        .unwrap();
        let logs2 = Arc::new(Mutex::new(VecDeque::new()));
        let ctx2 = EventLoopContext {
            logs_arc: logs2,
            blocklist_arc: policy_fresh.blocklist.clone(),
            remote_log_base: None,
            logging_cfg: LoggingConfig::default(),
            webhooks_cfg: WebhooksConfig {
                enabled: true,
                slack_url: String::new(),
                pagerduty_key: String::new(),
                generic_url: format!("http://{wh_addr}/hook"),
                min_severity: "low".to_string(),
            },
            autoban_cfg: Default::default(),
            stdout_tx: None,
        };
        spawn_event_loops(&mut bpf_fresh, ctx2).unwrap();

        use std::os::fd::{AsFd, AsRawFd};
        let pkt = build_eth_ipv6_tcp(bad_v6, victim_v6, 40099, 443, TCP_SYN);
        let res =
            aegis_cli::bpf_harness::bpf_prog_test_run(fd.as_fd().as_raw_fd(), &pkt, 1).unwrap();
        assert_eq!(res.retval, XDP_DROP);

        let body = tokio::time::timeout(Duration::from_secs(3), wh_task)
            .await
            .expect("T14(b): timed out waiting for IPv6 webhook")
            .unwrap();

        // Also verify unattached SharedHandles return 503 on /health and enforce Host on ALL GET routes.
        let stats_map = xdp.bpf.take_map("STATS").unwrap();
        let stats_arr: PerCpuArray<_, aegis_common::Stats> =
            PerCpuArray::try_from(stats_map).unwrap();
        let unattached = Arc::new(SharedHandles {
            stats: Arc::new(Mutex::new(stats_arr)),
            blocklist: xdp.policy.blocklist.clone(),
            blocklist_v6: xdp.policy.blocklist_v6.clone(),
            config: xdp.policy.config.clone(),
            allowlist: xdp.policy.allowlist.clone(),
            manual_cidr_blocklist: xdp.policy.manual_cidr_blocklist.clone(),
            manual_cidr_blocklist_v6: xdp.policy.manual_cidr_blocklist_v6.clone(),
            geo_db: None,
            api_token: None,
            attach_health: None,
        });
        let addr = metrics::spawn_metrics_server(Some("127.0.0.1:0"), unattached)
            .await
            .unwrap();

        async fn raw_get(addr: std::net::SocketAddr, path: &str, host: Option<&str>) -> String {
            let mut s = TcpStream::connect(addr).await.unwrap();
            let host_hdr = match host {
                Some(h) => format!("Host: {h}\r\n"),
                None => String::new(),
            };
            let req = format!("GET {path} HTTP/1.1\r\n{host_hdr}Connection: close\r\n\r\n");
            s.write_all(req.as_bytes()).await.unwrap();
            let mut out = String::new();
            s.read_to_string(&mut out).await.unwrap();
            out
        }

        let health_unattached = raw_get(addr, "/health", Some(&addr.to_string())).await;
        assert!(
            health_unattached.starts_with("HTTP/1.1 503"),
            "T14(d): unattached /health must return 503, got: {health_unattached}"
        );
        let evil_host = format!("evil.com:{}", addr.port());
        let local_host = format!("localhost:{}", addr.port());
        for route in [
            "/",
            "/metrics",
            "/health",
            "/api/stats",
            "/api/blocklist",
            "/api/config",
            "/api/feeds",
            "/api/geo/1.2.3.4",
            "/api/history",
        ] {
            let bad = raw_get(addr, route, Some(&evil_host)).await;
            assert!(
                bad.starts_with("HTTP/1.1 403"),
                "T14(d): {route} must reject evil Host with 403, got: {bad}"
            );
            let missing = raw_get(addr, route, None).await;
            assert!(
                missing.starts_with("HTTP/1.1 400"),
                "T14(d): {route} must reject missing Host with 400, got: {missing}"
            );
            if route != "/health" {
                let good = raw_get(addr, route, Some(&local_host)).await;
                assert!(
                    good.starts_with("HTTP/1.1 200"),
                    "T14(d): {route} must allow localhost Host, got: {good}"
                );
            }
        }

        let _ = THREAT_BLOCKLIST;
        body
    });

    assert!(
        webhook_body.contains("2001:db8:bad::77"),
        "T14(b): IPv6 webhook must carry full IPv6 source IP, got: {webhook_body}"
    );
    let mut cef_buf = [0u8; 2048];
    let (n, _) = syslog_rx
        .recv_from(&mut cef_buf)
        .expect("T14(b): expected real UDP CEF event for IPv6 DROP");
    let cef_str = String::from_utf8_lossy(&cef_buf[..n]);
    assert!(
        cef_str.contains("CEF:0|") && cef_str.contains("src=2001:db8:bad::77"),
        "T14(b): CEF UDP packet must contain full IPv6 source IP, got: {cef_str}"
    );

    // --- (d) Live `/health` flips 200 -> 503 on real TC / XDP detach inside isolated netns ---
    let netns_res = std::thread::spawn(|| {
        let rc = unsafe { libc::unshare(libc::CLONE_NEWNET) };
        assert_eq!(
            rc,
            0,
            "unshare(CLONE_NEWNET) failed: {}",
            std::io::Error::last_os_error()
        );
        fn run_ip(args: &[&str]) {
            let out = Command::new("ip").args(args).output().unwrap();
            assert!(
                out.status.success(),
                "`ip {}` failed: {}",
                args.join(" "),
                String::from_utf8_lossy(&out.stderr)
            );
        }
        let iface = "veth-t14";
        run_ip(&["link", "set", "lo", "up"]);
        run_ip(&[
            "link",
            "add",
            iface,
            "type",
            "veth",
            "peer",
            "name",
            "veth-t14p",
        ]);
        run_ip(&["link", "set", iface, "up"]);
        run_ip(&["link", "set", "veth-t14p", "up"]);

        let pin_guard = PinDirGuard::create().unwrap();
        let pin_dir = pin_guard.path();
        let sysfs_dir = std::env::temp_dir().join(format!(
            "aegis-t14-sysfs-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(sysfs_dir.join(iface)).unwrap();
        fs::write(sysfs_dir.join(iface).join("type"), "1\n").unwrap();
        struct SysfsCleanup(std::path::PathBuf);
        impl Drop for SysfsCleanup {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }
        let _sc = SysfsCleanup(sysfs_dir.clone());

        let mut xdp_bpf = EbpfLoader::new()
            .map_pin_path(pin_dir)
            .load_file(resolve_xdp_object_path())
            .unwrap();
        load_xdp_only(&mut xdp_bpf).unwrap();
        let policy = map_manager::populate_xdp_policy_with_sysfs(
            &mut xdp_bpf,
            iface,
            &empty_config(),
            &AegisConfig::default(),
            &sysfs_dir,
        )
        .unwrap();
        let mut tc_bpf =
            load_tc_only(iface, resolve_tc_object_path().to_str().unwrap(), pin_dir).unwrap();
        let tc_outcome = attach_or_replace_tc_link(&mut tc_bpf, iface, pin_dir).unwrap();
        let tc_pinned = matches!(tc_outcome.link, ActiveTcLink::Pinned(_));
        let mut tc_link = Some(tc_outcome.link);
        let xdp_outcome = attach_or_replace_xdp_link(&mut xdp_bpf, iface, pin_dir).unwrap();
        let xdp_pinned = matches!(xdp_outcome.link, ActiveXdpLink::Pinned(_));
        let mut xdp_link = Some(xdp_outcome.link);
        let xdp_active = Arc::new(AtomicBool::new(true));
        let tc_active = Arc::new(AtomicBool::new(true));

        let stats_map = xdp_bpf.take_map("STATS").unwrap();
        let stats_arr: PerCpuArray<_, aegis_common::Stats> =
            PerCpuArray::try_from(stats_map).unwrap();
        let handles = Arc::new(SharedHandles {
            stats: Arc::new(Mutex::new(stats_arr)),
            blocklist: policy.blocklist,
            blocklist_v6: policy.blocklist_v6,
            config: policy.config,
            allowlist: policy.allowlist,
            manual_cidr_blocklist: policy.manual_cidr_blocklist,
            manual_cidr_blocklist_v6: policy.manual_cidr_blocklist_v6,
            geo_db: None,
            api_token: None,
            attach_health: Some(AttachHealthProbe::live(
                iface.to_string(),
                pin_dir.to_path_buf(),
                xdp_pinned,
                true,
                tc_pinned,
                xdp_active.clone(),
                tc_active.clone(),
            )),
        });

        let cur_rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        cur_rt.block_on(async move {
            let addr = metrics::spawn_metrics_server(Some("127.0.0.1:0"), handles)
                .await
                .unwrap();

            async fn get_health(addr: std::net::SocketAddr) -> String {
                let mut s = TcpStream::connect(addr).await.unwrap();
                let req =
                    format!("GET /health HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n");
                s.write_all(req.as_bytes()).await.unwrap();
                let mut out = String::new();
                s.read_to_string(&mut out).await.unwrap();
                out
            }

            let h_ok = get_health(addr).await;
            assert!(
                h_ok.starts_with("HTTP/1.1 200")
                    && h_ok.contains(r#""xdp_attached":true"#)
                    && h_ok.contains(r#""tc_attached":true"#),
                "T14(d): attached /health must return 200, got: {h_ok}"
            );

            detach_tc_link(Some(&mut tc_bpf), &mut tc_link);
            tc_active.store(false, Ordering::Release);
            let h_no_tc = get_health(addr).await;
            assert!(
                h_no_tc.starts_with("HTTP/1.1 503") && h_no_tc.contains(r#""tc_attached":false"#),
                "T14(d): /health after TC detach must return 503, got: {h_no_tc}"
            );

            detach_xdp_link(&mut xdp_bpf, &mut xdp_link);
            xdp_active.store(false, Ordering::Release);
            let h_no_xdp = get_health(addr).await;
            assert!(
                h_no_xdp.starts_with("HTTP/1.1 503")
                    && h_no_xdp.contains(r#""xdp_attached":false"#),
                "T14(d): /health after XDP detach must return 503, got: {h_no_xdp}"
            );
        });
    })
    .join();
    netns_res.unwrap();
}

/// R8/T15: Verify every feature bullet in `README.md` links to real-bytecode `matrix_*` tests
/// that actually exist in `aegis-cli/tests/bpf_matrix.rs`, no removed/unproven claims remain,
/// and minimum kernel requirements match `compat::MIN_KERNEL_VERSION` (`>= 5.8`).
#[test]
fn test_t15_readme_features_link_to_real_bytecode_tests_and_kernel_5_8() {
    use std::collections::HashSet;

    assert_eq!(aegis_cli::compat::MIN_KERNEL_VERSION, (5, 8));

    let root = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
    let readme = fs::read_to_string(root.join("README.md")).unwrap();
    let portability = fs::read_to_string(root.join("docs/PORTABILITY.md")).unwrap();
    let installer = fs::read_to_string(root.join("install.sh")).unwrap();
    let matrix_src = fs::read_to_string(root.join("aegis-cli/tests/bpf_matrix.rs")).unwrap();

    // Collect real `fn matrix_...(` test names defined in bpf_matrix.rs.
    let mut defined_tests = HashSet::new();
    for line in matrix_src.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("fn matrix_") {
            let name_tail: String = rest
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                .collect();
            if !name_tail.is_empty() {
                defined_tests.insert(format!("matrix_{name_tail}"));
            }
        }
    }
    assert!(
        defined_tests.len() >= 25,
        "expected >= 25 matrix_* tests in bpf_matrix.rs, got {}",
        defined_tests.len()
    );

    // Reject removed/unproven claims and stale 5.4 kernel minimums.
    for forbidden in [
        "Stateful Connection Tracking",
        "Dynamic Auto-Ban",
        "with auto-ban",
        "TC CONN_TRACK",
        "conntrack_gc.rs",
        "TLS ClientHello Fingerprinting",
        ">= 5.4",
        "5.4+",
    ] {
        assert!(
            !readme.contains(forbidden),
            "T15: README.md still contains removed/stale claim: {forbidden:?}"
        );
    }
    assert!(
        readme.contains(">= 5.8"),
        "T15: README.md must state minimum kernel >= 5.8"
    );
    assert!(
        !portability.contains("5.4"),
        "T15: docs/PORTABILITY.md still mentions stale kernel 5.4"
    );
    assert!(
        portability.contains("5.8"),
        "T15: docs/PORTABILITY.md must state minimum kernel 5.8"
    );
    assert!(
        !installer.contains(">= 5.4"),
        "T15: install.sh still enforces stale kernel >= 5.4"
    );
    assert!(
        installer.contains(">= 5.8"),
        "T15: install.sh must enforce minimum kernel >= 5.8"
    );

    // Extract the `## Features` section and verify every bullet links to real matrix_* tests (R8).
    let features_start = readme
        .find("\n## Features\n")
        .expect("T15: README.md must contain a `## Features` section")
        + "\n## Features\n".len();
    let rest = &readme[features_start..];
    let features_end = rest.find("\n## ").unwrap_or(rest.len());
    let features_section = &rest[..features_end];

    let bullets: Vec<&str> = features_section
        .lines()
        .filter(|l| l.starts_with("- **"))
        .collect();
    assert!(
        bullets.len() >= 10,
        "T15: expected >= 10 feature bullets under `## Features`, got {}",
        bullets.len()
    );

    for bullet in bullets {
        assert!(
            bullet.contains("aegis-cli/tests/bpf_matrix.rs"),
            "R8/T15: feature bullet missing link to aegis-cli/tests/bpf_matrix.rs: {bullet}"
        );
        let mut refs = Vec::new();
        let mut rem = bullet;
        while let Some(idx) = rem.find("`matrix_") {
            let after = &rem[idx + 1..];
            let Some(end) = after.find('`') else {
                break;
            };
            refs.push(&after[..end]);
            rem = &after[end + 1..];
        }
        assert!(
            !refs.is_empty(),
            "R8/T15: feature bullet must cite at least one `matrix_*` test: {bullet}"
        );
        for test_name in refs {
            assert!(
                defined_tests.contains(test_name),
                "R8/T15: feature bullet cites nonexistent test `{test_name}`: {bullet}"
            );
        }
    }
}
