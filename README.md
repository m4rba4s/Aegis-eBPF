# Aegis: eBPF Security Matrix
![Logo](https://i.ibb.co/xS3StSws/000aqaqaqaqaqaq.png)
> **Stateless Rust/Aya XDP + TC host firewall.**
> *Evidence-bound ingress and egress filtering; every claimed feature links directly to a real-bytecode acceptance test.*

![License](https://img.shields.io/badge/license-MIT-blue.svg)
![Rust](https://img.shields.io/badge/built_with-Rust-red.svg)
![eBPF](https://img.shields.io/badge/tech-eBPF%2FXDP%2FTC-green.svg)

## Screenshot

![Preview](https://i.ibb.co/nqssBwBC/111111111111111111111111.png)

![Preview](https://i.ibb.co/Y7rRSymR/aegis2.png)

![Preview](https://i.ibb.co/4gF0MLMp/aegis1.png)

## Overview

**Aegis** is a Rust/Aya stateless host firewall built on **eBPF**, **XDP (ingress)**, and **TC (egress)**. It enforces IPv4/IPv6 IP, CIDR, port, and protocol rules, threat feeds, SYN rate limiting, detect-only ingress port-scan alerting, and explicit LPM allowlists, with runtime support bounded by the matrix in [`docs/PORTABILITY.md`](docs/PORTABILITY.md).

> *No measured throughput claim is made for this release. Benchmark results require archived kernel, NIC/driver, XDP mode, CPU, packet-size, rule-count, and raw command output evidence.*

## Current Release Status

- **Release version**: `4.3.2` (`MAP_ABI_VERSION = 5` unchanged; zero `.rs` diff in `aegis-common/src/`, `aegis-ebpf/src/`, and `aegis-tc/src/` vs `4.3.0` LTS-validated bytecode; exact commit-bound `4.3.0` raw evidence archived in [`docs/RELEASE_EVIDENCE_INDEX.md`](docs/RELEASE_EVIDENCE_INDEX.md)).
- **Non-privileged gates (`./scripts/release-gates.sh nonpriv`)**: passing (`cargo fmt`, `clippy --all-features -- -D warnings`, `cargo test --workspace --all-features`, `verification` tests, fuzz builds, `xtask build-all --profile release`, `cargo build --locked --release`, `cargo audit -D warnings` across all 6 lockfiles, `cargo deny check`, `systemd-analyze verify`, `deployment-contract.sh`, `installer-sandbox-smoke.sh`, `deploy-sandbox-smoke.sh`).
- **Kernel validation**: `29 passed; 0 failed` real-bytecode acceptance matrix verified on Fedora Linux `7.3.11-300.fc45.x86_64` for `4.3.2` (including `matrix_12c` stale netlink `tc_egress` detach preserving `clsact` and standalone `save` preserving `(gid=65534, mode=0o640)` and operator `BLOCK_TAG_DYNAMIC` rules); full `28/28` matrix, 23-case privileged packet replay lab (`cleanup_verified: true`), and live `install.sh` + `systemd` (`User=aegis`) verified on **Ubuntu 22.04.5 LTS (`5.15.0-208-generic`)** and **Debian 12 bookworm (`6.1.0-60-amd64`)** on identical `MAP_ABI_VERSION = 5` bytecode.

## Features

Every feature listed below is verified by real compiled eBPF bytecode tests in [`aegis-cli/tests/bpf_matrix.rs`](aegis-cli/tests/bpf_matrix.rs) executed via `BPF_PROG_TEST_RUN` (or isolated `CLONE_NEWNET` `veth` namespaces):

- **XDP Ingress Exact IP/Port/Protocol Blocklist (IPv4 & IPv6)** — [`matrix_02_t02_block_port_and_proto_variants_drop`](aegis-cli/tests/bpf_matrix.rs), [`matrix_02b_t02_all_four_combinations_v4_v6_and_strict_rejection`](aegis-cli/tests/bpf_matrix.rs), [`matrix_03_t03_ipv6_ingress_host_and_cidr_drop`](aegis-cli/tests/bpf_matrix.rs), [`matrix_03b_t03_ipv6_cli_yaml_cidr_and_feed_parity`](aegis-cli/tests/bpf_matrix.rs)
- **XDP Ingress CIDR Blocklists (LPM Trie, IPv4 & IPv6)** — [`matrix_03_t03_ipv6_ingress_host_and_cidr_drop`](aegis-cli/tests/bpf_matrix.rs), [`matrix_03b_t03_ipv6_cli_yaml_cidr_and_feed_parity`](aegis-cli/tests/bpf_matrix.rs), [`matrix_11_t07_feeds_load_updates_pinned_active_policy`](aegis-cli/tests/bpf_matrix.rs), [`matrix_11c_t07_manual_cidr_isolated_from_feed_overwrite_shadowing_and_hot_reload`](aegis-cli/tests/bpf_matrix.rs)
- **Explicit LPM Allowlist (IPv4 & IPv6, Zero Implicit Whitelist)** — [`matrix_01_t04_banned_203_0_113_10_on_veth_drops`](aegis-cli/tests/bpf_matrix.rs), [`matrix_01b_t04_explicit_lpm_allowlist_v4_and_v6_and_no_implicit_whitelist`](aegis-cli/tests/bpf_matrix.rs)
- **TC Egress Destination & C2 CIDR Filtering (IPv4 & IPv6)** — [`matrix_11b_t07_feeds_diff_eviction_preserves_manual_and_blocks_egress_c2`](aegis-cli/tests/bpf_matrix.rs), [`matrix_07b_t08_ipv4_fragments_options_and_verdict_table_xdp_and_tc`](aegis-cli/tests/bpf_matrix.rs), [`matrix_t14_observability_ipv6_cef_webhook_egress_health_host_status`](aegis-cli/tests/bpf_matrix.rs)
- **Threat Feed Live Sync with Diff Eviction & Cache Fallback** — [`matrix_11_t07_feeds_load_updates_pinned_active_policy`](aegis-cli/tests/bpf_matrix.rs), [`matrix_11b_t07_feeds_diff_eviction_preserves_manual_and_blocks_egress_c2`](aegis-cli/tests/bpf_matrix.rs), [`matrix_11c_t07_manual_cidr_isolated_from_feed_overwrite_shadowing_and_hot_reload`](aegis-cli/tests/bpf_matrix.rs)
- **Per-Source SYN Rate Limiting (IPv4 & IPv6, Zero Pre-Handshake Auto-Ban)** — [`matrix_05_t01_spoofed_syn_flood_causes_zero_autobans`](aegis-cli/tests/bpf_matrix.rs), [`matrix_05b_t01_rate_limit_active_and_zero_autobans_even_when_enabled`](aegis-cli/tests/bpf_matrix.rs), [`matrix_06_t10_ipv6_syn_flood_is_rate_limited`](aegis-cli/tests/bpf_matrix.rs), [`matrix_06b_t10_ipv6_ratelimit_parity_and_global_counter_no_collateral_drop`](aegis-cli/tests/bpf_matrix.rs)
- **Collision-Free Ingress Port Scan Detection (Detect-Only Alerting, IPv4 & IPv6)** — [`matrix_t09_portscan_ingress_v4_v6_detect_only_and_no_egress_drop`](aegis-cli/tests/bpf_matrix.rs)
- **Documented Fragmentation, IPv4 Options & IPv6 Extension-Header Policy (`docs/VERDICT_TABLE.md`)** — [`matrix_04_t08_ipv6_atomic_fragment_to_blocked_port_drops`](aegis-cli/tests/bpf_matrix.rs), [`matrix_04b_t08_ipv6_fragments_ext_chains_and_upper_protos_xdp`](aegis-cli/tests/bpf_matrix.rs), [`matrix_07_t08_fragmented_legitimate_udp_passes_by_default`](aegis-cli/tests/bpf_matrix.rs), [`matrix_07b_t08_ipv4_fragments_options_and_verdict_table_xdp_and_tc`](aegis-cli/tests/bpf_matrix.rs)
- **Strict Sysfs `ARPHRD_*` L2/L3 Interface Detection (Ethernet, Loopback, WireGuard, Tailscale, PPP)** — [`matrix_08_t05_tailscale0_l3_rule_drops`](aegis-cli/tests/bpf_matrix.rs), [`matrix_08b_t05_sysfs_arphrd_modes_and_unknown_type_refuses_startup`](aegis-cli/tests/bpf_matrix.rs)
- **Fail-Closed Config Validation (`deny_unknown_fields`) & Resilient REPL** — [`matrix_09_t06_broken_yaml_refuses_startup`](aegis-cli/tests/bpf_matrix.rs), [`matrix_10_t06_unblock_nonexistent_errors_without_fatal_exit`](aegis-cli/tests/bpf_matrix.rs), [`matrix_10b_t06_save_preserves_policy_and_repl_survives_errors`](aegis-cli/tests/bpf_matrix.rs), [`matrix_t13_dead_maps_endpoints_and_config_removed`](aegis-cli/tests/bpf_matrix.rs)
- **Populate-Before-Attach Lifecycle & Pinned BPF Links (`SIGKILL` Survival & Atomic `bpf_link_update`)** — [`matrix_12_t11_kill_9_behavior_documented_and_verified`](aegis-cli/tests/bpf_matrix.rs), [`matrix_12b_t11_r6_populate_before_attach_pinned_link_survives_drop_and_atomic_update`](aegis-cli/tests/bpf_matrix.rs), [`matrix_12c_t11_netlink_tc_stale_filter_detach_preserves_clsact_and_standalone_save`](aegis-cli/tests/bpf_matrix.rs)
- **Single-Threaded Privilege Drop Before Async Runtime & Minimal Systemd Capabilities (`User=aegis`, `CAP_BPF` + `CAP_NET_ADMIN` + `CAP_PERFMON`)** — [`matrix_t12_privdrop_all_tokio_threads_identical_and_bpf_ops_succeed`](aegis-cli/tests/bpf_matrix.rs)
- **Dual-Stack Observability (IPv6 `EVENTS_IPV6` Egress Logging, IPv6 CEF/Webhooks, Live `/health` Attach Probe, Loopback `Host` Guard, Auto-Discovering `status`)** — [`matrix_t14_observability_ipv6_cef_webhook_egress_health_host_status`](aegis-cli/tests/bpf_matrix.rs)

## Out of Scope / Not Included

The following capabilities are **not** implemented and were removed from the codebase:

- Stateful connection tracking (`CONN_TRACK` / `CONN_TRACK_IPV6`)
- Pre-handshake dynamic auto-ban (disabled unconditionally under invariant R7)
- Deep Packet Inspection (DPI), YARA rule scanning, and JA3 TLS fingerprinting
- Kubernetes CNI plugin (`aegis-cni`)
- Fleet controller (`aegis-tower`)
- IP reputation lookup API (`/api/reputation/*`)
- PCAP forensic capture
- VLAN / QinQ forwarding (`802.1Q` / `802.1ad` frames drop fail-closed)

## Documentation

- Verdict table (unparsed/fragment/extension-header policy): [`docs/VERDICT_TABLE.md`](docs/VERDICT_TABLE.md)
- Portability matrix: [`docs/PORTABILITY.md`](docs/PORTABILITY.md)
- Release validation: [`docs/RELEASE_VALIDATION.md`](docs/RELEASE_VALIDATION.md)
- Troubleshooting and rollback: [`docs/TROUBLESHOOTING.md`](docs/TROUBLESHOOTING.md)

## Installation

### Prerequisites
- Linux Kernel **>= 5.8** (required for BPF RingBuf and `CAP_BPF`, matching `aegis-cli/src/compat.rs`; `>= 5.9` for pinned XDP BPF links, `>= 6.6` for pinned TCX BPF links)
- Root privileges or `User=aegis` with `CAP_BPF`, `CAP_NET_ADMIN`, and `CAP_PERFMON`

### One-Line Install (SSH/Remote)
```bash
curl -sSfL https://github.com/m4rba4s/Aegis-eBPF/releases/download/v4.3.2/install.sh -o install.sh
sha256sum install.sh
sudo bash install.sh --check
```

### Manual Install
```bash
git clone https://github.com/m4rba4s/Aegis-eBPF.git
cd Aegis-eBPF
sudo ./install.sh
```

TC egress is required by default. `--no-tc` is an explicit ingress-only waiver.

### Run Without Installing

```bash
# Build
cargo run -p xtask -- build-all --profile release
cargo build --locked --release -p aegis-cli -p xtask

# Run (eBPF is embedded in binary)
sudo ./target/release/aegis-cli -i eth0 tui
```

### Docker Build (Portable Static Binary)

```bash
# Build fully static musl binary for the documented x86_64 Linux release matrix
docker build --output=dist .

# Outputs:
# dist/aegis-cli     - Static binary (eBPF embedded, no glibc dependency)
# dist/aegis.o       - Standalone XDP object (optional)
# dist/aegis-tc.o    - Standalone TC object (optional)
```

## Usage

### TUI Mode
```bash
sudo aegis-cli -i eth0 tui
sudo aegis-cli -i wg0 tui           # VPN (L3) interface
sudo aegis-cli -i eth0 --no-tc tui  # XDP only, explicit ingress-only waiver
```

**Controls:**
| Key | Action |
|-----|--------|
| `Tab` | Switch tabs (Connections / Stats / Logs) |
| `↑/↓` or `j/k` | Navigate list |
| `Space` | Block/Unblock selected IP |
| `1,2,3,5` | Toggle modules (PortScan, RateLimit, Threats, ScanDetect) |
| `6,7` | Toggle verbose logging / entropy flag |
| `0` | Toggle active modules (`1,2,3,5`) |
| `q` | Quit |

### Daemon Mode & Status
```bash
# Start as hardened systemd service (User=aegis, CAP_BPF/CAP_NET_ADMIN/CAP_PERFMON)
sudo systemctl start aegis@eth0

# Query all discovered active instances (no -i needed)
sudo aegis-cli status

# Or run directly
sudo aegis-cli -i eth0 daemon
```

### CLI Mode
```bash
sudo aegis-cli -i eth0 load
# Interactive commands:
# block <IP|CIDR> [port] [proto]
# unblock <IP|CIDR> [port] [proto]
# list | save [file] | restore [file]
```

### Runtime vs. Persistent Policy
Runtime bans added via CLI `block`, TUI `Space`, or HTTP API `POST /api/block` (`BLOCK_TAG_DYNAMIC`) live in active kernel BPF maps and **do not survive a daemon restart** (including systemd `Restart=on-failure` or post-`SIGKILL` recovery) **unless persisted via `save` or added to `/etc/aegis/aegis.yaml`**. Under systemd, `User=aegis` intentionally cannot write `/etc/aegis` (`ProtectSystem=strict`), so persist runtime bans from the host with `sudo aegis-cli save` (or `sudo aegis-cli -i <iface> save -f /etc/aegis/aegis.yaml`), which reads the running daemon's pinned maps and atomically updates YAML while preserving `root:aegis 0640`. Pinned BPF links keep the previous kernel policy active across `SIGKILL` only until the daemon restarts, at which point fresh maps are populated from `/etc/aegis/aegis.yaml`, `/etc/aegis/config.toml`, and threat feeds. Running `save` (standalone or inside `load`) persists both static YAML rules and operator runtime rules (`BLOCK_TAG_DYNAMIC`) while excluding threat feeds and unknown external tags (manual CIDR rules live in dedicated `MANUAL_CIDR_BLOCKLIST*` / `EGRESS_MANUAL_CIDR_BLOCKLIST*` maps, isolated from threat feeds).

### Rule File
`aegis.yaml` supports IPv4/IPv6 ingress source blocks and TC egress destination blocks:
```yaml
rules:
  - ip: 198.51.100.10
    port: 443
    proto: tcp
  - ip: 2001:db8:dead::/48

egress_rules:
  - ip: 203.0.113.20
  - ip: 2001:db8::20

egress_cidrs:
  - cidr: 203.0.113.0/24
  - cidr: 2001:db8:bad::/48
```

### Override Embedded eBPF (Advanced)
```bash
sudo aegis-cli \
  --ebpf-path /custom/path/aegis.o \
  --tc-path /custom/path/aegis-tc.o \
  -i eth0 tui
```

## Architecture

```
┌─────────────────────────────────────────────────────────────┐
│                      KERNEL SPACE                            │
├─────────────────────────────────────────────────────────────┤
│  ┌─────────────┐           ┌─────────────┐                  │
│  │  aegis-ebpf │           │  aegis-tc   │                  │
│  │   (XDP)     │           │ (TC Egress) │                  │
│  │  INGRESS    │           │  EGRESS     │                  │
│  └──────┬──────┘           └──────┬──────┘                  │
│         │                         │                          │
│         └──────────┬──────────────┘                          │
│                    ▼                                         │
│  ┌─────────────────────────────────────────────────────┐    │
│  │                BPF MAPS / RING BUFFERS               │    │
│  │  BLOCKLIST | ALLOWLIST | CONFIG | STATS | CIDR FEEDS │    │
│  │              EVENTS | EVENTS_IPV6                    │    │
│  └─────────────────────────────────────────────────────┘    │
└─────────────────────────────────────────────────────────────┘
                           │
                           ▼ BPF RingBuf
┌─────────────────────────────────────────────────────────────┐
│                      USER SPACE                              │
├─────────────────────────────────────────────────────────────┤
│  ┌─────────────────────────────────────────────────────┐    │
│  │            aegis-cli (Rust/Tokio)                    │    │
│  │  ┌──────────────────────────────────────────────┐   │    │
│  │  │  EMBEDDED eBPF BYTECODE (XDP + TC objects)   │   │    │
│  │  └──────────────────────────────────────────────┘   │    │
│  │  ┌─────────┐  ┌─────────┐  ┌─────────────────┐     │    │
│  │  │   TUI   │  │  Event  │  │  Map Management │     │    │
│  │  │(ratatui)│  │  Loop   │  │  (aya)          │     │    │
│  │  └─────────┘  └─────────┘  └─────────────────┘     │    │
│  └─────────────────────────────────────────────────────┘    │
└─────────────────────────────────────────────────────────────┘
```

## Project Structure

```
Aegis-eBPF/
├── aegis-common/       # Shared types (Single Source of Truth, MAP_ABI_VERSION = 5)
│   └── src/lib.rs      # PacketLog, PacketLogIpv6, Stats, FlowKey, constants
├── aegis-ebpf/         # XDP ingress program (no_std, eBPF target)
│   └── src/main.rs     # Filtering, rate limiting, scan & port-scan detection
├── aegis-tc/           # TC egress program
│   └── src/main.rs     # Outbound IPv4/IPv6 destination & CIDR blocking
├── aegis-cli/          # Userspace controller
│   ├── build.rs        # Embeds eBPF bytecode at compile time
│   ├── src/main.rs     # Single-threaded privdrop bootstrapper
│   ├── src/event_loop.rs # Dual-stack RingBuf consumers (CEF, webhooks, JSON)
│   ├── src/loader.rs   # Populate-before-attach & pinned BPF link lifecycle
│   ├── src/map_manager.rs # Map pinning, sysfs ARPHRD detection, feeds, health
│   ├── src/metrics.rs  # Prometheus, /health attach probe, Host guard
│   ├── src/privilege.rs # Service-account privdrop & thread parity checks
│   ├── src/tui/        # Terminal UI (ratatui, fd-isolated)
│   ├── src/config.rs   # Strict TOML/YAML config parser (deny_unknown_fields)
│   ├── src/geo.rs      # Offline GeoIP (MaxMind GeoLite2)
│   ├── src/compat.rs   # Kernel capability detection (>= 5.8)
│   ├── src/feeds/      # Threat feed parser/downloader with diff sync
│   └── tests/bpf_matrix.rs # Real-bytecode acceptance matrix (28 tests)
├── docs/               # Verdict table, portability, validation, troubleshooting
├── deploy/             # Hardened systemd unit and default configs
├── scripts/            # Matrix runner and release gates
├── Dockerfile          # Static musl build
└── install.sh          # Multi-distro installer
```

## Contributing

1. `cargo fmt --check` passes
2. `cargo clippy --workspace --all-targets -- -D warnings` has no warnings
3. `cargo test --workspace` passes (including `test_t15_readme_features_link_to_real_bytecode_tests_and_kernel_5_8`)
4. eBPF programs compile with `cargo run -p xtask -- build-all --profile release`
5. Real-bytecode acceptance matrix passes via `sudo ./scripts/run-t00-matrix.sh`

## Disclaimer

This tool is intended for **defensive security research** and **system hardening**. The author is not responsible for any misuse.

## License

MIT

---
*Crafted with Rust & eBPF*
