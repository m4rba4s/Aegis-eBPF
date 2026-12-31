# Aegis-eBPF Packet Parsing & Unparsed-Traffic Verdict Table (R5 / T08)

This document defines the explicit verdict table for both active eBPF hooks
(`xdp_firewall` ingress and `tc_egress` egress) covering malformed, optioned,
fragmented, extension-header, VLAN, non-IP, and non-TCP/UDP packets.

Every row maps to real-bytecode tests in
[`aegis-cli/tests/bpf_matrix.rs`](../aegis-cli/tests/bpf_matrix.rs) executed
via `BPF_PROG_TEST_RUN` (`./scripts/run-t00-matrix.sh`).

## Policy Configuration (`config.toml` `[policy]` → BPF `CONFIG` Map)

| `config.toml` field | BPF `CONFIG` key | Default | Effect |
| --- | --- | --- | --- |
| `policy.drop_fragments` | `CFG_DROP_FRAGMENTS` (`10`) | `false` (`0`) | When `false`, first fragments are L4-inspected and non-atomic fragments pass after policy checks so kernel reassembly works. When `true`, non-atomic fragments are dropped (RFC 6946 atomic IPv6 fragments are treated as normal packets regardless of this setting). |
| `policy.drop_ipv4_options` | `CFG_DROP_IPV4_OPTIONS` (`11`) | `false` (`0`) | When `false`, IPv4 headers with `IHL > 5` (24–60 bytes, e.g. IGMP Router Alert) are bounds-checked and parsed at `l4_offset = ip_offset + IHL * 4`. When `true`, they are dropped. |
| `policy.drop_unknown_ipv6_next_header` | `CFG_DROP_UNKNOWN_IPV6_NEXTHDR` (`12`) | `true` (`1`) | Controls IPv6 packets whose upper-layer `Next Header` is not in the recognized set after valid extension-header traversal. When `true`, dropped fail-closed. |

> Missing keys in `CONFIG` behave identically to the defaults above:
> `is_policy_enabled` defaults to `false` (`0`) for `CFG_DROP_FRAGMENTS` and
> `CFG_DROP_IPV4_OPTIONS`, while `is_module_enabled` defaults to `true` (`1`)
> for `CFG_DROP_UNKNOWN_IPV6_NEXTHDR`.

## XDP Ingress (`xdp_firewall`)

| Condition / Case | Default Verdict | Config Override | Reason / Threat Constant | Covering Test |
| --- | --- | --- | --- | --- |
| Non-IP L2 EtherType (e.g. ARP `0x0806`, LLDP) | `XDP_PASS` | — | — | `matrix_07b_t08_*` |
| 802.1Q (`0x8100`) / 802.1AD (`0x88A8`) VLAN frame | `XDP_DROP` | — | — | `matrix_07b_t08_*` |
| Malformed IPv4 (`version != 4`, `IHL < 5`, `total_len < IHL*4`) | `XDP_DROP` | — | — | `matrix_07b_t08_*` |
| Truncated IPv4 option bytes (`ip_offset + IHL*4 > data_end`) | `XDP_DROP` | — | — | `matrix_07b_t08_*` |
| IPv4 with options (`IHL = 6..=15`, e.g. IGMP Router Alert / TCP+opts) | `XDP_PASS` (after L4 checks) | `policy.drop_ipv4_options = true` → `XDP_DROP` | `REASON_MALFORMED` / `THREAT_NONE` | `matrix_07b_t08_*` |
| IPv4 first fragment (`offset = 0, MF = 1`), allowed L4 | `XDP_PASS` (after L4 checks) | `policy.drop_fragments = true` → `XDP_DROP` | `REASON_MALFORMED` / `THREAT_NONE` | `matrix_07_t08_*`, `matrix_07b_t08_*` |
| IPv4 first fragment (`offset = 0, MF = 1`) to blocked port/proto | `XDP_DROP` | Always enforced | `REASON_MANUAL_BLOCK` / `THREAT_BLOCKLIST` | `matrix_07b_t08_*` |
| IPv4 tiny first fragment (TCP `< 20B`, UDP `< 8B`, SCTP `< 12B`) | `XDP_DROP` | Always enforced | — | `matrix_07b_t08_*` |
| IPv4 non-first fragment (`offset > 0`, non-overlap) | `XDP_PASS` (after IP/CIDR/proto checks) | `policy.drop_fragments = true` → `XDP_DROP` | `REASON_MALFORMED` / `THREAT_NONE` | `matrix_07b_t08_*` |
| IPv4 TCP overlapping fragment (`proto = 6, offset = 1`) | `XDP_DROP` | Always enforced (RFC 1858) | `REASON_MALFORMED` / `THREAT_NONE` | `matrix_07b_t08_*` |
| Malformed IPv6 (`version != 6`) | `XDP_DROP` | Always enforced | — | `aegis-ebpf/src/main.rs` |
| IPv6 atomic fragment (`offset = 0, MF = 0`) | Treated as normal packet (`XDP_PASS` / `XDP_DROP` by L4 rules & scan detection) | Ignored by `policy.drop_fragments` (RFC 6946) | L4 rule / `REASON_TCP_ANOMALY` | `matrix_04_t08_*`, `matrix_04b_t08_*` |
| IPv6 first fragment (`offset = 0, MF = 1`), allowed L4 | `XDP_PASS` (after L4 checks) | `policy.drop_fragments = true` → `XDP_DROP` | `REASON_IPV6_POLICY` / `THREAT_IPV6_FRAGMENT` | `matrix_04b_t08_*` |
| IPv6 first fragment (`offset = 0, MF = 1`) to blocked port/proto | `XDP_DROP` | Always enforced | `REASON_MANUAL_BLOCK` / `THREAT_BLOCKLIST` | `matrix_04b_t08_*` |
| IPv6 tiny first fragment (TCP `< 20B`, UDP `< 8B`, SCTP `< 12B`) | `XDP_DROP` | Always enforced | `REASON_IPV6_POLICY` / `THREAT_IPV6_FRAGMENT` | `matrix_04b_t08_*` |
| IPv6 non-first fragment (`offset > 0`, non-overlap) | `XDP_PASS` (after IP/CIDR/proto checks) | `policy.drop_fragments = true` → `XDP_DROP` | `REASON_IPV6_POLICY` / `THREAT_IPV6_FRAGMENT` | `matrix_04b_t08_*` |
| IPv6 TCP overlapping fragment (`NH = 6, offset = 1`) | `XDP_DROP` | Always enforced | `REASON_IPV6_POLICY` / `THREAT_IPV6_FRAGMENT` | `matrix_04b_t08_*` |
| IPv6 nested Fragment header | `XDP_DROP` | Always enforced | `REASON_IPV6_POLICY` / `THREAT_IPV6_FRAGMENT` | `matrix_04b_t08_*` |
| IPv6 Hop-by-Hop at hop `0` | Continue chain | — | — | `matrix_04b_t08_*` |
| IPv6 Hop-by-Hop at hop `> 0` | `XDP_DROP` | Always enforced | `REASON_IPV6_POLICY` / `THREAT_IPV6_HOP_BY_HOP` | `matrix_04b_t08_*` |
| IPv6 Routing Header Type `0` | `XDP_DROP` | Always enforced (RFC 5095) | `REASON_IPV6_POLICY` / `THREAT_IPV6_ROUTING_TYPE0` | `matrix_04b_t08_*` |
| IPv6 extension chain `> 4` hops or truncated / OOB `hdr_ext_len` | `XDP_DROP` | Always enforced | `REASON_IPV6_POLICY` / `THREAT_IPV6_EXT_CHAIN` | `matrix_04b_t08_*` |
| IPv6 recognized upper-layer protos (`TCP=6`, `UDP=17`, `ICMPv6=58`, `ESP=50`, `GRE=47`, `SCTP=132`, `OSPF=89`, `ICMP=1`, `IPIP=4`, `IPV6=41`, `NONE=59`) | `XDP_PASS` (after IP/CIDR/proto checks, plus port checks for TCP/UDP/SCTP) | Blocked by rule if matching | `REASON_MANUAL_BLOCK` / `THREAT_BLOCKLIST` | `matrix_04b_t08_*` |
| IPv6 unrecognized `Next Header` (e.g. `253`) | `XDP_DROP` | `policy.drop_unknown_ipv6_next_header = false` → `XDP_PASS` | `REASON_IPV6_POLICY` / `THREAT_IPV6_UNKNOWN_EXT` | `matrix_04b_t08_*` |

## TC Egress (`tc_egress`)

Destination IP/CIDR egress blocklists (`EGRESS_BLOCKLIST`, `EGRESS_CIDR_BLOCKLIST`,
`EGRESS_BLOCKLIST_IPV6`, `EGRESS_CIDR_BLOCKLIST_IPV6`) are evaluated **before**
IPv4 options, fragmentation, and extension-header parsing, so traffic to a
blocked destination is dropped (`TC_ACT_SHOT`) even when optioned, fragmented,
or truncated.

| Condition / Case | Default Verdict | Config Override | Reason / Threat Constant | Covering Test |
| --- | --- | --- | --- | --- |
| Non-IP L2 EtherType (e.g. ARP `0x0806`) | `TC_ACT_OK` | — | — | `matrix_07b_t08_*` |
| 802.1Q (`0x8100`) / 802.1AD (`0x88A8`) VLAN frame | `TC_ACT_SHOT` | — | — | `matrix_07b_t08_*` |
| Malformed IPv4 (`version != 4`, `IHL < 5`, `total_len < IHL*4`, truncated options) | `TC_ACT_SHOT` | — | — | `matrix_07b_t08_*` |
| IPv4 with options (`IHL = 6..=15`, e.g. IGMP Router Alert) | `TC_ACT_OK` | `policy.drop_ipv4_options = true` → `TC_ACT_SHOT` | — | `matrix_07b_t08_*` |
| IPv4 first fragment (`offset = 0, MF = 1`) to allowed destination | `TC_ACT_OK` (after L4 len check) | `policy.drop_fragments = true` → `TC_ACT_SHOT` | — | `matrix_07b_t08_*` |
| IPv4 fragment to blocked egress destination | `TC_ACT_SHOT` | Always enforced | `REASON_EGRESS_BLOCK` / `THREAT_EGRESS_BLOCKED` | `matrix_07b_t08_*` |
| IPv4 tiny first fragment (TCP `< 20B`, UDP `< 8B`, SCTP `< 12B`) | `TC_ACT_SHOT` | Always enforced | — | `matrix_07b_t08_*` |
| IPv4 non-first fragment (`offset > 0`, non-overlap) | `TC_ACT_OK` | `policy.drop_fragments = true` → `TC_ACT_SHOT` | — | `matrix_07b_t08_*` |
| IPv4 TCP overlapping fragment (`proto = 6, offset = 1`) | `TC_ACT_SHOT` | Always enforced | — | `matrix_07b_t08_*` |
| IPv6 malformed (`version != 6`) | `TC_ACT_SHOT` | Always enforced | — | `aegis-tc/src/main.rs` |
| IPv6 atomic fragment (`offset = 0, MF = 0`) | Treated as normal packet (`TC_ACT_OK` / `TC_ACT_SHOT` by destination & L4 rules) | Ignored by `policy.drop_fragments` (RFC 6946) | `REASON_EGRESS_BLOCK` | `matrix_07b_t08_*` |
| IPv6 first / non-first fragment (`offset = 0, MF = 1` or `offset > 0`) | `TC_ACT_OK` | `policy.drop_fragments = true` → `TC_ACT_SHOT` | `REASON_IPV6_POLICY` / `THREAT_IPV6_FRAGMENT` | `matrix_07b_t08_*` |
| IPv6 TCP overlap (`NH = 6, offset = 1`) or nested Fragment header | `TC_ACT_SHOT` | Always enforced | `REASON_IPV6_POLICY` / `THREAT_IPV6_FRAGMENT` | `matrix_07b_t08_*` |
| IPv6 Hop-by-Hop at hop `> 0`, Routing Type `0`, chain `> 4` hops, OOB `hdr_ext_len` | `TC_ACT_SHOT` | Always enforced | `REASON_IPV6_POLICY` / `THREAT_IPV6_*` | `matrix_07b_t08_*` |
| IPv6 recognized upper-layer protos (`TCP`, `UDP`, `ICMPv6`, `ESP`, `GRE`, `SCTP`, `OSPF`, `ICMP`, `IPIP`, `IPV6`, `NONE`) | `TC_ACT_OK` (after egress destination checks) | Blocked by egress destination rules | `REASON_EGRESS_BLOCK` | `matrix_07b_t08_*` |
| IPv6 unrecognized `Next Header` (e.g. `253`) | `TC_ACT_SHOT` | `policy.drop_unknown_ipv6_next_header = false` → `TC_ACT_OK` | `REASON_IPV6_POLICY` / `THREAT_IPV6_UNKNOWN_EXT` | `matrix_07b_t08_*` |
| Unexpected `ptr_at` error on non-linear skb after policy checks | `TC_ACT_OK` (fail-open safety) | — | — | `tc_egress` wrapper |

## SYN Flood Rate Limiting (T10)

| Mechanism | Scope | Default Behavior | Reason / Threat Constant | Covering Test |
| --- | --- | --- | --- | --- |
| Per-source token bucket (`RATE_LIMIT` / `RATE_LIMIT_IPV6`) | XDP ingress IPv4 & IPv6 TCP `SYN` (`!ACK`) | `TOKENS_PER_SEC = 100`, `MAX_TOKENS = 200`; drops **only** the offending source IP when exhausted (`modules.rate_limit = false` disables) | `ACTION_DROP` / `REASON_RATELIMIT` / `THREAT_FLOOD_SYN` | `matrix_06_t10_*`, `matrix_06b_t10_*` |
| Cross-CPU aggregate counter (`GLOBAL_SYN_CTR` `Array<u64>`) | XDP ingress IPv4 + IPv6 combined | Atomic increment; emits **one advisory alert** per 1s window above `GLOBAL_SYN_RATE_THRESHOLD = 10000`. **Never** blanket-drops legitimate clients. | `ACTION_ALERT` / `REASON_RATELIMIT` / `THREAT_FLOOD_SYN` | `matrix_06b_t10_*` |

### XDP SYN Cookies Evaluation (`bpf_tcp_raw_gen_syncookie_*`)

XDP-level SYN cookie generation (`bpf_tcp_raw_gen_syncookie_ipv4` / `_ipv6`,
Linux 6.0+) is intentionally deferred. The host kernel's built-in
`net.ipv4.tcp_syncookies` handles both IPv4 and IPv6 listening sockets across
all supported 5.8+ LTS kernels without requiring a static listening-port map or
`XDP_TX` driver support.
