//! Real-bytecode eBPF test harness using Aya and `BPF_PROG_TEST_RUN`.
//!
//! Loads the compiled `aegis` (XDP) and `aegis-tc` (TC egress) ELF objects
//! into an isolated per-test bpffs pin directory, populates maps via the exact
//! production helpers in [`crate::map_manager`], and executes packets via
//! the Linux `BPF_PROG_TEST_RUN` syscall directly on the program fd.

use crate::config::{AegisConfig, Config};
use crate::map_manager::{self, XdpPolicyHandles};
use aegis_common::PacketLog;
use aya::maps::{MapData, RingBuf};
use aya::programs::{ProgramFd, SchedClassifier, Xdp};
use aya::{Ebpf, EbpfLoader};
use std::fs;
use std::io;
use std::mem;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::os::fd::{AsFd, AsRawFd, RawFd};
use std::path::{Path, PathBuf};
use std::ptr;
use std::sync::atomic::{AtomicU64, Ordering};

/// `enum bpf_cmd::BPF_PROG_TEST_RUN` from `<linux/bpf.h>`.
pub const BPF_PROG_TEST_RUN: libc::c_long = 10;

/// XDP verdict constants from `<linux/bpf.h>`.
pub const XDP_ABORTED: u32 = 0;
pub const XDP_DROP: u32 = 1;
pub const XDP_PASS: u32 = 2;

/// TC classifier verdict constants from `<linux/pkt_cls.h>`.
pub const TC_ACT_OK: u32 = 0;
pub const TC_ACT_SHOT: u32 = 2;

/// TCP flag constants used by wire packet builders.
pub const TCP_FIN: u8 = 0x01;
pub const TCP_SYN: u8 = 0x02;
pub const TCP_ACK: u8 = 0x10;

const ETH_HEADER_LEN: usize = 14;
const IPV4_HEADER_LEN: usize = 20;
const IPV6_HEADER_LEN: usize = 40;
const IPV6_FRAG_HEADER_LEN: usize = 8;
const TCP_HEADER_LEN: usize = 20;
const UDP_HEADER_LEN: usize = 8;
const ETH_P_IP: u16 = 0x0800;
const ETH_P_IPV6: u16 = 0x86DD;
const PROTO_TCP: u8 = 6;
const PROTO_UDP: u8 = 17;
const NEXTHDR_FRAGMENT: u8 = 44;

static PIN_DIR_SEQ: AtomicU64 = AtomicU64::new(0);

/// Layout-verified mirror of `union bpf_attr::test` from `<linux/bpf.h>`.
#[repr(C, align(8))]
#[derive(Clone, Copy, Debug, Default)]
pub struct BpfProgTestRunAttr {
    pub prog_fd: u32,
    pub retval: u32,
    pub data_size_in: u32,
    pub data_size_out: u32,
    pub data_in: u64,
    pub data_out: u64,
    pub repeat: u32,
    pub duration: u32,
    pub ctx_size_in: u32,
    pub ctx_size_out: u32,
    pub ctx_in: u64,
    pub ctx_out: u64,
    pub flags: u32,
    pub cpu: u32,
    pub batch_size: u32,
    pub _pad: u32,
}

/// Output captured from a `BPF_PROG_TEST_RUN` syscall.
#[derive(Clone, Debug)]
pub struct ProgTestRunResult {
    pub retval: u32,
    pub duration_ns: u32,
    pub data_out: Vec<u8>,
}

/// Execute `BPF_PROG_TEST_RUN` directly on a loaded eBPF program fd.
pub fn bpf_prog_test_run(
    prog_fd: RawFd,
    data_in: &[u8],
    repeat: u32,
) -> io::Result<ProgTestRunResult> {
    if prog_fd < 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid BPF program file descriptor",
        ));
    }

    let out_len = data_in.len().max(256);
    let mut data_out = vec![0u8; out_len];
    let mut attr = BpfProgTestRunAttr {
        prog_fd: prog_fd as u32,
        data_size_in: u32::try_from(data_in.len())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "packet too large"))?,
        data_size_out: u32::try_from(data_out.len())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "output buffer too large"))?,
        data_in: data_in.as_ptr() as usize as u64,
        data_out: data_out.as_mut_ptr() as usize as u64,
        repeat,
        ..BpfProgTestRunAttr::default()
    };

    let rc = unsafe {
        libc::syscall(
            libc::SYS_bpf,
            BPF_PROG_TEST_RUN,
            &mut attr as *mut BpfProgTestRunAttr,
            mem::size_of::<BpfProgTestRunAttr>(),
        )
    };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }

    let actual_out = (attr.data_size_out as usize).min(data_out.len());
    data_out.truncate(actual_out);
    Ok(ProgTestRunResult {
        retval: attr.retval,
        duration_ns: attr.duration,
        data_out,
    })
}

/// Isolated bpffs pin directory guard for a single test run.
///
/// Only removes files inside its own `/sys/fs/bpf/aegis-t00-<pid>-<seq>`
/// directory and never touches `/sys/fs/bpf/aegis/`.
pub struct PinDirGuard {
    path: PathBuf,
}

impl PinDirGuard {
    pub fn create() -> io::Result<Self> {
        let seq = PIN_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let path = PathBuf::from(format!(
            "/sys/fs/bpf/aegis-t00-{}-{}",
            std::process::id(),
            seq
        ));
        fs::create_dir_all(&path)?;
        Ok(Self { path })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for PinDirGuard {
    fn drop(&mut self) {
        if let Ok(entries) = fs::read_dir(&self.path) {
            for entry in entries.flatten() {
                let _ = fs::remove_file(entry.path());
            }
        }
        let _ = fs::remove_dir(&self.path);
    }
}

fn resolve_bpf_object(env_key: &str, bin_name: &str) -> PathBuf {
    if let Some(path) = std::env::var_os(env_key) {
        return PathBuf::from(path);
    }
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .join("target")
        .join("bpfel-unknown-none")
        .join("release")
        .join(bin_name)
}

/// Resolve the compiled XDP ELF path (`AEGIS_XDP_OBJ` override or workspace target).
pub fn resolve_xdp_object_path() -> PathBuf {
    resolve_bpf_object("AEGIS_XDP_OBJ", "aegis")
}

/// Resolve the compiled TC ELF path (`AEGIS_TC_OBJ` override or workspace target).
pub fn resolve_tc_object_path() -> PathBuf {
    resolve_bpf_object("AEGIS_TC_OBJ", "aegis-tc")
}

/// Loaded XDP program wired to isolated pinned maps populated by production code.
pub struct XdpHarness {
    _pin_guard: PinDirGuard,
    pub bpf: Ebpf,
    pub policy: XdpPolicyHandles,
    pub events: Option<RingBuf<MapData>>,
    prog_fd: ProgramFd,
}

struct TempSysfsGuard {
    root: PathBuf,
}

impl TempSysfsGuard {
    fn create_single(iface: &str, arphrd_type: u16) -> io::Result<Self> {
        let seq = PIN_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!(
            "aegis-t05-harness-sysfs-{}-{}",
            std::process::id(),
            seq
        ));
        let dir = root.join(iface);
        fs::create_dir_all(&dir)?;
        fs::write(dir.join("type"), format!("{arphrd_type}\n"))?;
        Ok(Self { root })
    }
}

impl Drop for TempSysfsGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

impl XdpHarness {
    /// Load the real XDP bytecode using the host `/sys/class/net` tree when
    /// `<iface>/type` exists; for the three legacy synthetic matrix names
    /// (`eth0`, `veth0`, `tailscale0`), create an isolated temp sysfs fixture
    /// when absent so tests still exercise 100% of production sysfs detection.
    pub fn load(iface: &str, cfg: &Config, sys_cfg: &AegisConfig) -> anyhow::Result<Self> {
        let real_root = Path::new(map_manager::DEFAULT_SYSFS_NET_ROOT);
        if real_root.join(iface).join("type").exists() {
            return Self::load_with_sysfs(iface, cfg, sys_cfg, real_root);
        }

        let fixture_arphrd = match iface {
            "eth0" | "veth0" => Some(map_manager::ARPHRD_ETHER),
            "tailscale0" => Some(map_manager::ARPHRD_NONE),
            _ => None,
        };
        if let Some(arphrd) = fixture_arphrd {
            let guard = TempSysfsGuard::create_single(iface, arphrd)?;
            return Self::load_with_sysfs(iface, cfg, sys_cfg, &guard.root);
        }

        Self::load_with_sysfs(iface, cfg, sys_cfg, real_root)
    }

    /// Load the real XDP bytecode and populate maps using `sysfs_net_root` directly
    /// with no fixture fallback.
    pub fn load_with_sysfs(
        iface: &str,
        cfg: &Config,
        sys_cfg: &AegisConfig,
        sysfs_net_root: &Path,
    ) -> anyhow::Result<Self> {
        let pin_guard = PinDirGuard::create()?;
        let obj_path = resolve_xdp_object_path();
        let mut bpf = EbpfLoader::new()
            .map_pin_path(pin_guard.path())
            .load_file(&obj_path)?;

        let prog_fd = {
            let xdp: &mut Xdp = bpf
                .program_mut("xdp_firewall")
                .ok_or_else(|| anyhow::anyhow!("xdp_firewall program not found"))?
                .try_into()?;
            xdp.load()?;
            xdp.fd()?.try_clone()?
        };

        // Pin XDP maps into our isolated pin directory before `populate_xdp_policy`
        // calls `take_map` (matching production startup order in `main.rs`).
        let maps_to_pin = [
            "BLOCKLIST",
            "ALLOWLIST",
            "STATS",
            "BLOCKLIST_IPV6",
            "ALLOWLIST_IPV6",
            "CIDR_BLOCKLIST",
            "CIDR_BLOCKLIST_IPV6",
        ];
        for name in maps_to_pin {
            if let Some(map) = bpf.map_mut(name) {
                let path = pin_guard.path().join(name);
                let _ = fs::remove_file(&path);
                map.pin(&path)?;
            }
        }

        let policy = map_manager::populate_xdp_policy_with_sysfs(
            &mut bpf,
            iface,
            cfg,
            sys_cfg,
            sysfs_net_root,
        )?;
        let events = bpf
            .take_map("EVENTS")
            .and_then(|map| RingBuf::try_from(map).ok());

        Ok(Self {
            _pin_guard: pin_guard,
            bpf,
            policy,
            events,
            prog_fd,
        })
    }

    /// Return the isolated bpffs pin directory owned by this harness instance.
    pub fn pin_dir(&self) -> &Path {
        self._pin_guard.path()
    }

    /// Pin a map retained inside `self.bpf` into this harness's isolated pin dir.
    pub fn pin_map(&mut self, name: &str) -> anyhow::Result<PathBuf> {
        let path = self._pin_guard.path().join(name);
        let map = self
            .bpf
            .map_mut(name)
            .ok_or_else(|| anyhow::anyhow!("map '{name}' not found"))?;
        let _ = fs::remove_file(&path);
        map.pin(&path)?;
        Ok(path)
    }

    /// Execute one packet against the loaded `xdp_firewall` bytecode.
    pub fn run_packet(&self, packet: &[u8]) -> io::Result<ProgTestRunResult> {
        bpf_prog_test_run(self.prog_fd.as_fd().as_raw_fd(), packet, 1)
    }

    /// Drain all pending IPv4 `PacketLog` events from the `EVENTS` ring buffer.
    pub fn drain_v4_events(&mut self) -> Vec<PacketLog> {
        let mut out = Vec::new();
        let Some(ref mut ring) = self.events else {
            return out;
        };
        while let Some(item) = ring.next() {
            if item.len() >= mem::size_of::<PacketLog>() {
                let entry = unsafe { ptr::read_unaligned(item.as_ptr() as *const PacketLog) };
                out.push(entry);
            }
        }
        out
    }
}

/// Loaded TC egress program wired to an isolated bpffs pin directory.
pub struct TcHarness {
    _pin_guard: PinDirGuard,
    pub bpf: Ebpf,
    pub egress_policy: map_manager::EgressPolicyHandles,
    prog_fd: ProgramFd,
}

impl TcHarness {
    /// Load the real TC egress bytecode and populate egress blocklists via production code.
    pub fn load(cfg: &Config) -> anyhow::Result<Self> {
        let pin_guard = PinDirGuard::create()?;
        let obj_path = resolve_tc_object_path();
        let mut bpf = EbpfLoader::new()
            .map_pin_path(pin_guard.path())
            .load_file(&obj_path)?;

        let prog_fd = {
            let tc_prog: &mut SchedClassifier = bpf
                .program_mut("tc_egress")
                .ok_or_else(|| anyhow::anyhow!("tc_egress program not found"))?
                .try_into()?;
            tc_prog.load()?;
            tc_prog.fd()?.try_clone()?
        };

        for name in [
            "EGRESS_BLOCKLIST",
            "EGRESS_BLOCKLIST_IPV6",
            "EGRESS_CIDR_BLOCKLIST",
            "EGRESS_CIDR_BLOCKLIST_IPV6",
        ] {
            if let Some(map) = bpf.map_mut(name) {
                let path = pin_guard.path().join(name);
                let _ = fs::remove_file(&path);
                map.pin(&path)?;
            }
        }

        let egress_policy = map_manager::setup_egress_blocklists(&mut bpf, cfg)?;
        Ok(Self {
            _pin_guard: pin_guard,
            bpf,
            egress_policy,
            prog_fd,
        })
    }

    /// Return the isolated bpffs pin directory owned by this harness instance.
    pub fn pin_dir(&self) -> &Path {
        self._pin_guard.path()
    }

    /// Execute one packet against the loaded `tc_egress` bytecode.
    pub fn run_packet(&self, packet: &[u8]) -> io::Result<ProgTestRunResult> {
        bpf_prog_test_run(self.prog_fd.as_fd().as_raw_fd(), packet, 1)
    }
}

fn internet_checksum(bytes: &[u8]) -> u16 {
    let mut sum = 0u32;
    let mut chunks = bytes.chunks_exact(2);
    for chunk in &mut chunks {
        sum += u16::from_be_bytes([chunk[0], chunk[1]]) as u32;
    }
    if let Some(&rem) = chunks.remainder().first() {
        sum += (rem as u32) << 8;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}

fn write_eth_header(buf: &mut Vec<u8>, ether_type: u16) {
    // Deterministic lab MACs: dst=02:00:00:00:00:01, src=02:00:00:00:00:02
    buf.extend_from_slice(&[0x02, 0x00, 0x00, 0x00, 0x00, 0x01]);
    buf.extend_from_slice(&[0x02, 0x00, 0x00, 0x00, 0x00, 0x02]);
    buf.extend_from_slice(&ether_type.to_be_bytes());
}

fn build_ipv4_header(
    src_ip: Ipv4Addr,
    dst_ip: Ipv4Addr,
    proto: u8,
    payload_len: usize,
    frag_off_field: u16,
) -> [u8; IPV4_HEADER_LEN] {
    let mut hdr = [0u8; IPV4_HEADER_LEN];
    let total_len = (IPV4_HEADER_LEN + payload_len) as u16;
    hdr[0] = 0x45; // version=4, IHL=5
    hdr[2..4].copy_from_slice(&total_len.to_be_bytes());
    hdr[6..8].copy_from_slice(&frag_off_field.to_be_bytes());
    hdr[8] = 64; // TTL
    hdr[9] = proto;
    hdr[12..16].copy_from_slice(&src_ip.octets());
    hdr[16..20].copy_from_slice(&dst_ip.octets());
    let csum = internet_checksum(&hdr);
    hdr[10..12].copy_from_slice(&csum.to_be_bytes());
    hdr
}

fn build_tcp_header(src_port: u16, dst_port: u16, tcp_flags: u8) -> [u8; TCP_HEADER_LEN] {
    let mut tcp = [0u8; TCP_HEADER_LEN];
    tcp[0..2].copy_from_slice(&src_port.to_be_bytes());
    tcp[2..4].copy_from_slice(&dst_port.to_be_bytes());
    tcp[12] = 0x50; // data offset = 5 (20 bytes)
    tcp[13] = tcp_flags;
    tcp[14..16].copy_from_slice(&65535u16.to_be_bytes());
    tcp
}

fn build_ipv6_header(
    src_ip: Ipv6Addr,
    dst_ip: Ipv6Addr,
    next_header: u8,
    payload_len: usize,
) -> [u8; IPV6_HEADER_LEN] {
    let mut hdr = [0u8; IPV6_HEADER_LEN];
    hdr[0] = 0x60; // version=6
    hdr[4..6].copy_from_slice(&(payload_len as u16).to_be_bytes());
    hdr[6] = next_header;
    hdr[7] = 64; // hop limit
    hdr[8..24].copy_from_slice(&src_ip.octets());
    hdr[24..40].copy_from_slice(&dst_ip.octets());
    hdr
}

/// Build a raw L3 IPv4 TCP packet (no Ethernet header).
pub fn build_raw_ipv4_tcp(
    src_ip: Ipv4Addr,
    dst_ip: Ipv4Addr,
    src_port: u16,
    dst_port: u16,
    tcp_flags: u8,
) -> Vec<u8> {
    let mut pkt = Vec::with_capacity(IPV4_HEADER_LEN + TCP_HEADER_LEN);
    pkt.extend_from_slice(&build_ipv4_header(
        src_ip,
        dst_ip,
        PROTO_TCP,
        TCP_HEADER_LEN,
        0,
    ));
    pkt.extend_from_slice(&build_tcp_header(src_port, dst_port, tcp_flags));
    pkt
}

/// Build an Ethernet + IPv4 + TCP frame.
pub fn build_eth_ipv4_tcp(
    src_ip: Ipv4Addr,
    dst_ip: Ipv4Addr,
    src_port: u16,
    dst_port: u16,
    tcp_flags: u8,
) -> Vec<u8> {
    let mut pkt = Vec::with_capacity(ETH_HEADER_LEN + IPV4_HEADER_LEN + TCP_HEADER_LEN);
    write_eth_header(&mut pkt, ETH_P_IP);
    pkt.extend_from_slice(&build_raw_ipv4_tcp(
        src_ip, dst_ip, src_port, dst_port, tcp_flags,
    ));
    pkt
}

/// Build an Ethernet + IPv4 + UDP frame.
pub fn build_eth_ipv4_udp(
    src_ip: Ipv4Addr,
    dst_ip: Ipv4Addr,
    src_port: u16,
    dst_port: u16,
    payload: &[u8],
) -> Vec<u8> {
    let mut l4 = Vec::with_capacity(UDP_HEADER_LEN + payload.len());
    let udp_len = (UDP_HEADER_LEN + payload.len()) as u16;
    l4.extend_from_slice(&src_port.to_be_bytes());
    l4.extend_from_slice(&dst_port.to_be_bytes());
    l4.extend_from_slice(&udp_len.to_be_bytes());
    l4.extend_from_slice(&0u16.to_be_bytes()); // checksum optional on IPv4 UDP
    l4.extend_from_slice(payload);

    let mut pkt = Vec::with_capacity(ETH_HEADER_LEN + IPV4_HEADER_LEN + l4.len());
    write_eth_header(&mut pkt, ETH_P_IP);
    pkt.extend_from_slice(&build_ipv4_header(src_ip, dst_ip, PROTO_UDP, l4.len(), 0));
    pkt.extend_from_slice(&l4);
    pkt
}

/// Build an Ethernet + IPv4 fragmented UDP frame.
pub fn build_eth_ipv4_udp_fragment(
    src_ip: Ipv4Addr,
    dst_ip: Ipv4Addr,
    src_port: u16,
    dst_port: u16,
    frag_offset_8b: u16,
    more_fragments: bool,
    payload: &[u8],
) -> Vec<u8> {
    let mut l4 = Vec::with_capacity(UDP_HEADER_LEN + payload.len());
    if frag_offset_8b == 0 {
        let udp_len = (UDP_HEADER_LEN + payload.len()) as u16;
        l4.extend_from_slice(&src_port.to_be_bytes());
        l4.extend_from_slice(&dst_port.to_be_bytes());
        l4.extend_from_slice(&udp_len.to_be_bytes());
        l4.extend_from_slice(&0u16.to_be_bytes()); // checksum optional on IPv4 UDP
    }
    l4.extend_from_slice(payload);

    let frag_off_field = (frag_offset_8b & 0x1FFF) | if more_fragments { 0x2000 } else { 0 };
    let mut pkt = Vec::with_capacity(ETH_HEADER_LEN + IPV4_HEADER_LEN + l4.len());
    write_eth_header(&mut pkt, ETH_P_IP);
    pkt.extend_from_slice(&build_ipv4_header(
        src_ip,
        dst_ip,
        PROTO_UDP,
        l4.len(),
        frag_off_field,
    ));
    pkt.extend_from_slice(&l4);
    pkt
}

/// Build an Ethernet + IPv6 + TCP frame.
pub fn build_eth_ipv6_tcp(
    src_ip: Ipv6Addr,
    dst_ip: Ipv6Addr,
    src_port: u16,
    dst_port: u16,
    tcp_flags: u8,
) -> Vec<u8> {
    let mut pkt = Vec::with_capacity(ETH_HEADER_LEN + IPV6_HEADER_LEN + TCP_HEADER_LEN);
    write_eth_header(&mut pkt, ETH_P_IPV6);
    pkt.extend_from_slice(&build_ipv6_header(
        src_ip,
        dst_ip,
        PROTO_TCP,
        TCP_HEADER_LEN,
    ));
    pkt.extend_from_slice(&build_tcp_header(src_port, dst_port, tcp_flags));
    pkt
}

/// Build an Ethernet + IPv6 + UDP frame.
pub fn build_eth_ipv6_udp(
    src_ip: Ipv6Addr,
    dst_ip: Ipv6Addr,
    src_port: u16,
    dst_port: u16,
    payload: &[u8],
) -> Vec<u8> {
    let mut l4 = Vec::with_capacity(UDP_HEADER_LEN + payload.len());
    let udp_len = (UDP_HEADER_LEN + payload.len()) as u16;
    l4.extend_from_slice(&src_port.to_be_bytes());
    l4.extend_from_slice(&dst_port.to_be_bytes());
    l4.extend_from_slice(&udp_len.to_be_bytes());
    l4.extend_from_slice(&0u16.to_be_bytes());
    l4.extend_from_slice(payload);

    let mut pkt = Vec::with_capacity(ETH_HEADER_LEN + IPV6_HEADER_LEN + l4.len());
    write_eth_header(&mut pkt, ETH_P_IPV6);
    pkt.extend_from_slice(&build_ipv6_header(src_ip, dst_ip, PROTO_UDP, l4.len()));
    pkt.extend_from_slice(&l4);
    pkt
}

/// Build an Ethernet + IPv6 + Fragment Header (atomic: offset=0, M=0) + TCP frame.
pub fn build_eth_ipv6_atomic_fragment_tcp(
    src_ip: Ipv6Addr,
    dst_ip: Ipv6Addr,
    src_port: u16,
    dst_port: u16,
    tcp_flags: u8,
) -> Vec<u8> {
    let mut frag = [0u8; IPV6_FRAG_HEADER_LEN];
    frag[0] = PROTO_TCP; // Next Header = TCP
    frag[2..4].copy_from_slice(&0u16.to_be_bytes()); // offset=0, M=0 (atomic fragment)
    frag[4..8].copy_from_slice(&0x01020304u32.to_be_bytes()); // identification

    let mut pkt = Vec::with_capacity(
        ETH_HEADER_LEN + IPV6_HEADER_LEN + IPV6_FRAG_HEADER_LEN + TCP_HEADER_LEN,
    );
    write_eth_header(&mut pkt, ETH_P_IPV6);
    pkt.extend_from_slice(&build_ipv6_header(
        src_ip,
        dst_ip,
        NEXTHDR_FRAGMENT,
        IPV6_FRAG_HEADER_LEN + TCP_HEADER_LEN,
    ));
    pkt.extend_from_slice(&frag);
    pkt.extend_from_slice(&build_tcp_header(src_port, dst_port, tcp_flags));
    pkt
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::offset_of;

    #[test]
    fn test_bpf_prog_test_run_attr_uapi_layout() {
        assert_eq!(mem::size_of::<BpfProgTestRunAttr>(), 80);
        assert_eq!(mem::align_of::<BpfProgTestRunAttr>(), 8);
        assert_eq!(offset_of!(BpfProgTestRunAttr, prog_fd), 0);
        assert_eq!(offset_of!(BpfProgTestRunAttr, retval), 4);
        assert_eq!(offset_of!(BpfProgTestRunAttr, data_size_in), 8);
        assert_eq!(offset_of!(BpfProgTestRunAttr, data_size_out), 12);
        assert_eq!(offset_of!(BpfProgTestRunAttr, data_in), 16);
        assert_eq!(offset_of!(BpfProgTestRunAttr, data_out), 24);
        assert_eq!(offset_of!(BpfProgTestRunAttr, repeat), 32);
        assert_eq!(offset_of!(BpfProgTestRunAttr, duration), 36);
        assert_eq!(offset_of!(BpfProgTestRunAttr, ctx_size_in), 40);
        assert_eq!(offset_of!(BpfProgTestRunAttr, ctx_size_out), 44);
        assert_eq!(offset_of!(BpfProgTestRunAttr, ctx_in), 48);
        assert_eq!(offset_of!(BpfProgTestRunAttr, ctx_out), 56);
        assert_eq!(offset_of!(BpfProgTestRunAttr, flags), 64);
        assert_eq!(offset_of!(BpfProgTestRunAttr, cpu), 68);
        assert_eq!(offset_of!(BpfProgTestRunAttr, batch_size), 72);
    }

    #[test]
    fn test_eth_ipv4_tcp_packet_wire_format() {
        let pkt = build_eth_ipv4_tcp(
            Ipv4Addr::new(203, 0, 113, 10),
            Ipv4Addr::new(192, 0, 2, 1),
            45678,
            22,
            TCP_SYN,
        );
        assert_eq!(pkt.len(), 54);
        assert_eq!(&pkt[12..14], &ETH_P_IP.to_be_bytes());
        assert_eq!(pkt[14], 0x45);
        assert_eq!(internet_checksum(&pkt[14..34]), 0);
        assert_eq!(&pkt[26..30], &[203, 0, 113, 10]);
        assert_eq!(&pkt[30..34], &[192, 0, 2, 1]);
        assert_eq!(u16::from_be_bytes([pkt[34], pkt[35]]), 45678);
        assert_eq!(u16::from_be_bytes([pkt[36], pkt[37]]), 22);
        assert_eq!(pkt[47], TCP_SYN);
    }

    #[test]
    fn test_raw_ipv4_tcp_packet_wire_format() {
        let pkt = build_raw_ipv4_tcp(
            Ipv4Addr::new(198, 51, 100, 88),
            Ipv4Addr::new(10, 0, 0, 1),
            12345,
            443,
            TCP_SYN,
        );
        assert_eq!(pkt.len(), 40);
        assert_eq!(pkt[0] >> 4, 4);
        assert_eq!(pkt[0] & 0x0F, 5);
        assert_eq!(internet_checksum(&pkt[0..20]), 0);
    }

    #[test]
    fn test_eth_ipv4_udp_fragment_wire_format() {
        let pkt = build_eth_ipv4_udp_fragment(
            Ipv4Addr::new(198, 51, 100, 1),
            Ipv4Addr::new(192, 0, 2, 1),
            50000,
            53,
            0,
            true,
            &[0xAA; 16],
        );
        assert_eq!(pkt[14], 0x45);
        assert_eq!(u16::from_be_bytes([pkt[20], pkt[21]]), 0x2000);
        assert_eq!(internet_checksum(&pkt[14..34]), 0);
        assert_eq!(u16::from_be_bytes([pkt[34], pkt[35]]), 50000);
        assert_eq!(u16::from_be_bytes([pkt[36], pkt[37]]), 53);
    }

    #[test]
    fn test_eth_ipv6_tcp_and_atomic_fragment_wire_format() {
        let src: Ipv6Addr = "2001:db8:cafe::5".parse().unwrap();
        let dst: Ipv6Addr = "2001:db8::1".parse().unwrap();

        let plain = build_eth_ipv6_tcp(src, dst, 40000, 22, TCP_SYN);
        assert_eq!(plain.len(), 74);
        assert_eq!(&plain[12..14], &ETH_P_IPV6.to_be_bytes());
        assert_eq!(plain[20], PROTO_TCP);

        let frag = build_eth_ipv6_atomic_fragment_tcp(src, dst, 40000, 22, TCP_SYN);
        assert_eq!(frag.len(), 82);
        assert_eq!(&frag[12..14], &ETH_P_IPV6.to_be_bytes());
        assert_eq!(frag[20], NEXTHDR_FRAGMENT);
        assert_eq!(frag[54], PROTO_TCP);
        assert_eq!(&frag[56..58], &[0, 0]);
        assert_eq!(u16::from_be_bytes([frag[64], frag[65]]), 22);
        assert_eq!(frag[75], TCP_SYN);
    }
}
