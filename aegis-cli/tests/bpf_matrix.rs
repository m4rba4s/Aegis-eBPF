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
    build_eth_ipv4_tcp, build_eth_ipv4_udp, build_eth_ipv4_udp_fragment,
    build_eth_ipv6_atomic_fragment_tcp, build_eth_ipv6_tcp, build_eth_ipv6_udp, build_raw_ipv4_tcp,
    resolve_tc_object_path, resolve_xdp_object_path, TcHarness, XdpHarness, TCP_ACK, TCP_SYN,
    TC_ACT_OK, TC_ACT_SHOT, XDP_DROP, XDP_PASS,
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
    run_feeds_load_command, run_feeds_load_command_in_dir, BLOCK_TAG_FLEET, BLOCK_TAG_STATIC_YAML,
    INSTANCE_ENV,
};
use aegis_common::{
    FlowKey, FlowKeyIpv6, PacketLog, HOOK_XDP, THREAT_FLOOD_SYN, THREAT_INCOMING_SYN,
    THREAT_SCAN_NULL, THREAT_SCAN_PORT, THREAT_SCAN_SYNFIN, THREAT_SCAN_XMAS,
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
            .cidr_blocklist
            .as_ref()
            .unwrap()
            .lock()
            .unwrap();
        let mut cidr_v6 = harness
            .policy
            .cidr_blocklist_v6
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
            .cidr_blocklist
            .as_ref()
            .unwrap()
            .lock()
            .unwrap();
        let mut cidr_v6 = harness
            .policy
            .cidr_blocklist_v6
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

/// M10b (T06): `save` preserves non-ingress YAML sections and excludes dynamic/fleet bans;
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
        blocklist.insert(fleet_key, BLOCK_TAG_FLEET, 0).unwrap();

        let save_cmd = format!("save {}", yaml_path.display());
        assert_eq!(
            execute_repl_line(&mut blocklist, &save_cmd).unwrap(),
            ReplOutcome::Handled
        );
    }

    let reloaded = Config::load(yaml_path.to_str().unwrap()).unwrap();
    let _ = fs::remove_file(&yaml_path);

    assert_eq!(reloaded.rules.len(), 1);
    assert_eq!(reloaded.rules[0].ip, static_ip);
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
