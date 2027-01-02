use aegis_common::{
    CidrBlockEntry, FlowKey, FlowKeyIpv6, LpmKeyIpv4, LpmKeyIpv6, Stats, MAP_ABI_VERSION,
};
use aya::maps::lpm_trie::{Key, LpmTrie};
use aya::maps::{HashMap, MapData, PerCpuArray};
use aya::Ebpf;
use std::env;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

/// Type alias to reduce type complexity (clippy::type_complexity)
pub type ConfigMap = Arc<Mutex<HashMap<MapData, u32, u32>>>;
pub type BlocklistMap = Arc<Mutex<HashMap<MapData, FlowKey, u32>>>;
pub type BlocklistV6Map = Arc<Mutex<HashMap<MapData, FlowKeyIpv6, u32>>>;
pub type AllowlistMap = Arc<Mutex<LpmTrie<MapData, LpmKeyIpv4, u32>>>;
pub type AllowlistV6Map = Arc<Mutex<LpmTrie<MapData, LpmKeyIpv6, u32>>>;
pub type CidrBlocklistMap = Arc<Mutex<LpmTrie<MapData, LpmKeyIpv4, CidrBlockEntry>>>;
pub type CidrBlocklistV6Map = Arc<Mutex<LpmTrie<MapData, LpmKeyIpv6, CidrBlockEntry>>>;
pub type ManualCidrBlocklistMap = Arc<Mutex<LpmTrie<MapData, LpmKeyIpv4, u32>>>;
pub type ManualCidrBlocklistV6Map = Arc<Mutex<LpmTrie<MapData, LpmKeyIpv6, u32>>>;
pub type EgressBlocklistMap = Arc<Mutex<HashMap<MapData, u32, u32>>>;
pub type EgressBlocklistV6Map = Arc<Mutex<HashMap<MapData, [u8; 16], u32>>>;

/// Live attachment health snapshot returned by `/health` (T14).
#[derive(Debug, Clone, serde::Serialize)]
pub struct AttachHealthStatus {
    pub iface: String,
    pub iface_present: bool,
    pub xdp_attached: bool,
    pub tc_expected: bool,
    pub tc_attached: bool,
    pub detail: String,
}

impl AttachHealthStatus {
    pub fn is_healthy(&self) -> bool {
        self.iface_present && self.xdp_attached && (!self.tc_expected || self.tc_attached)
    }
}

/// Live probe verifying that the interface exists and XDP/TC links remain attached (T14).
#[derive(Clone)]
pub struct AttachHealthProbe {
    iface: String,
    pin_root: PathBuf,
    xdp_pinned: bool,
    tc_expected: bool,
    tc_pinned: bool,
    xdp_active: Arc<std::sync::atomic::AtomicBool>,
    tc_active: Arc<std::sync::atomic::AtomicBool>,
}

impl AttachHealthProbe {
    pub fn live(
        iface: String,
        pin_root: PathBuf,
        xdp_pinned: bool,
        tc_expected: bool,
        tc_pinned: bool,
        xdp_active: Arc<std::sync::atomic::AtomicBool>,
        tc_active: Arc<std::sync::atomic::AtomicBool>,
    ) -> Self {
        Self {
            iface,
            pin_root,
            xdp_pinned,
            tc_expected,
            tc_pinned,
            xdp_active,
            tc_active,
        }
    }

    pub fn check(&self) -> AttachHealthStatus {
        use std::sync::atomic::Ordering;

        let iface_present = std::ffi::CString::new(self.iface.as_str())
            .map(|c| unsafe { libc::if_nametoindex(c.as_ptr()) != 0 })
            .unwrap_or(false);
        let xdp_attached = iface_present
            && if self.xdp_pinned {
                aya::programs::links::PinnedLink::from_pin(crate::loader::xdp_link_pin_path(
                    &self.pin_root,
                ))
                .is_ok()
            } else {
                self.xdp_active.load(Ordering::Acquire)
            };
        let tc_attached = if !self.tc_expected {
            false
        } else {
            iface_present
                && if self.tc_pinned {
                    aya::programs::links::PinnedLink::from_pin(crate::loader::tc_link_pin_path(
                        &self.pin_root,
                    ))
                    .is_ok()
                } else {
                    self.tc_active.load(Ordering::Acquire)
                }
        };

        let mut problems = Vec::new();
        if !iface_present {
            problems.push("interface missing");
        }
        if !xdp_attached {
            problems.push("xdp link detached");
        }
        if self.tc_expected && !tc_attached {
            problems.push("tc link detached");
        }
        let detail = if problems.is_empty() {
            "ok".to_string()
        } else {
            problems.join(", ")
        };

        AttachHealthStatus {
            iface: self.iface.clone(),
            iface_present,
            xdp_attached,
            tc_expected: self.tc_expected,
            tc_attached,
            detail,
        }
    }
}

/// Pre-opened BPF map handles and runtime resources acquired before privilege drop.
/// Avoids post-privdrop `MapData::from_pin` / root-only file reads failing with EACCES.
#[allow(dead_code)] // config kept alive for future metrics/API endpoints
pub struct SharedHandles {
    pub stats: Arc<Mutex<PerCpuArray<MapData, Stats>>>,
    pub blocklist: BlocklistMap,
    pub blocklist_v6: BlocklistV6Map,
    pub config: ConfigMap,
    pub allowlist: Option<AllowlistMap>,
    pub manual_cidr_blocklist: Option<ManualCidrBlocklistMap>,
    pub manual_cidr_blocklist_v6: Option<ManualCidrBlocklistV6Map>,
    pub geo_db: crate::geo::SharedGeoLookup,
    pub api_token: Option<String>,
    pub attach_health: Option<AttachHealthProbe>,
}

/// Tag values stored in BLOCKLIST so hot-reload only removes static YAML rules.
pub const BLOCK_TAG_STATIC_YAML: u32 = 1;
pub const BLOCK_TAG_DYNAMIC: u32 = 2;

/// Load the HTTP API write token from env or `/etc/aegis/api_token` (call before privdrop).
pub fn load_api_token() -> Option<String> {
    std::env::var("AEGIS_API_TOKEN")
        .ok()
        .or_else(|| std::fs::read_to_string("/etc/aegis/api_token").ok())
        .map(|t| t.trim().to_string())
        .filter(|t| !t.is_empty())
}

/// Check whether an IPv4 address is safe to auto-block dynamically (rejects local/protected ranges).
pub fn is_safe_dynamic_ban_ipv4(ip: Ipv4Addr) -> bool {
    let octets = ip.octets();
    !(ip.is_unspecified()
        || ip.is_loopback()
        || ip.is_broadcast()
        || ip.is_multicast()
        || ip.is_link_local()
        || ip.is_private()
        || (octets[0] == 100 && (octets[1] & 0xC0) == 64))
}

/// Insert a wildcard IPv4 block entry into the shared pre-opened BLOCKLIST map.
pub fn block_ipv4_in_map(blocklist: &BlocklistMap, ip_nbo: u32, source_tag: u32) -> bool {
    let key = FlowKey {
        src_ip: ip_nbo,
        dst_port: 0,
        proto: 0,
        _pad: 0,
    };
    blocklist
        .lock()
        .map(|mut hm| hm.insert(key, source_tag, 0).is_ok())
        .unwrap_or(false)
}

pub const PIN_ROOT: &str = "/sys/fs/bpf/aegis";
pub const INSTANCE_ENV: &str = "AEGIS_INSTANCE_ID";

pub fn instance_id_for_interface(iface: &str) -> String {
    iface.to_string()
}

pub fn current_instance_id() -> anyhow::Result<String> {
    env::var(INSTANCE_ENV).map_err(|_| {
        anyhow::anyhow!(
            "missing {} environment variable for Aegis instance identity",
            INSTANCE_ENV
        )
    })
}

pub fn instance_pin_dir(instance_id: &str) -> PathBuf {
    Path::new(PIN_ROOT)
        .join(instance_id)
        .join(format!("abi-v{}", MAP_ABI_VERSION))
}

/// Resolve the pin directory for the current instance identity.
///
/// The hot path uses this to keep map pins scoped to a single interface
/// instance and map ABI version.
pub fn current_pin_dir() -> anyhow::Result<PathBuf> {
    Ok(instance_pin_dir(&current_instance_id()?))
}

/// Resolve a pinned map path under the current instance directory.
pub fn current_map_path(name: &str) -> anyhow::Result<PathBuf> {
    Ok(current_pin_dir()?.join(name))
}

/// Best-effort compatibility shim for legacy call sites that still expect a
/// direct `PathBuf`. If the instance identity is not available, fall back to
/// the historical shared root path instead of panicking.
pub fn map_path(name: &str) -> PathBuf {
    current_map_path(name).unwrap_or_else(|_| Path::new(PIN_ROOT).join(name))
}

pub fn ensure_instance_pin_dir(iface: &str) -> anyhow::Result<PathBuf> {
    let instance_id = instance_id_for_interface(iface);
    let pin_dir = instance_pin_dir(&instance_id);
    fs::create_dir_all(&pin_dir)?;
    Ok(pin_dir)
}

pub fn verify_instance_marker(_pin_dir: &Path, _iface: &str) -> anyhow::Result<()> {
    // The BPF filesystem does not support regular files, so we removed ownership.json.
    // Ownership is implicitly tied to the interface identity in the pin_dir path.
    Ok(())
}

/// Remove only the pins owned by the current instance directory.
///
/// This intentionally leaves sibling instance directories and unrelated bpffs
/// state untouched.
pub fn cleanup_instance_pin_dir(pin_dir: &Path, _iface: &str) -> anyhow::Result<()> {
    // verify_instance_marker(pin_dir, _iface)?;
    if pin_dir.exists() {
        for entry in fs::read_dir(pin_dir)? {
            let entry = entry?;
            let path = entry.path();
            if path.is_file() {
                let _ = fs::remove_file(&path);
            } else if path.is_dir() {
                let _ = fs::remove_dir_all(&path);
            }
        }
    }
    let _ = fs::remove_dir(pin_dir);
    if let Some(parent) = pin_dir.parent() {
        let _ = fs::remove_dir(parent);
    }
    Ok(())
}

pub struct XdpPolicyHandles {
    pub blocklist: BlocklistMap,
    pub blocklist_v6: BlocklistV6Map,
    pub config: ConfigMap,
    pub allowlist: Option<AllowlistMap>,
    pub allowlist_v6: Option<AllowlistV6Map>,
    pub cidr_blocklist: Option<CidrBlocklistMap>,
    pub cidr_blocklist_v6: Option<CidrBlocklistV6Map>,
    pub manual_cidr_blocklist: Option<ManualCidrBlocklistMap>,
    pub manual_cidr_blocklist_v6: Option<ManualCidrBlocklistV6Map>,
}

/// Populate the exact-match IPv4 BLOCKLIST from static YAML IPv4 host rules.
/// Validates protocols strictly via `parse_proto_strict`.
pub fn populate_static_blocklist<T>(
    blocklist: &mut HashMap<T, FlowKey, u32>,
    cfg: &crate::config::Config,
) -> Result<usize, anyhow::Error>
where
    T: std::borrow::BorrowMut<MapData>,
{
    let mut inserted = 0usize;
    for rule in &cfg.rules {
        if !rule.action.eq_ignore_ascii_case("drop") {
            continue;
        }
        let proto = crate::config::parse_proto_strict(&rule.proto)?;
        let parsed = crate::config::ParsedFlowRule {
            target: rule.ip,
            dst_port: rule.port,
            proto,
        };
        if let Some(key) = parsed.to_v4_flow_key() {
            blocklist.insert(key, BLOCK_TAG_STATIC_YAML, 0)?;
            inserted += 1;
        }
    }
    Ok(inserted)
}

/// Populate all static ingress rules (IPv4/IPv6 hosts and CIDRs) into their
/// respective XDP maps, failing explicitly on unsupported combinations or errors (R1/R3).
pub fn populate_static_ingress_rules<T1, T2, T3, T4>(
    blocklist_v4: &mut HashMap<T1, FlowKey, u32>,
    blocklist_v6: &mut HashMap<T2, FlowKeyIpv6, u32>,
    mut manual_cidr_v4: Option<&mut LpmTrie<T3, LpmKeyIpv4, u32>>,
    mut manual_cidr_v6: Option<&mut LpmTrie<T4, LpmKeyIpv6, u32>>,
    cfg: &crate::config::Config,
) -> Result<usize, anyhow::Error>
where
    T1: std::borrow::BorrowMut<MapData>,
    T2: std::borrow::BorrowMut<MapData>,
    T3: std::borrow::BorrowMut<MapData>,
    T4: std::borrow::BorrowMut<MapData>,
{
    let mut inserted = 0usize;
    for (idx, rule) in cfg.rules.iter().enumerate() {
        if !rule.action.eq_ignore_ascii_case("drop") {
            continue;
        }
        let proto = crate::config::parse_proto_strict(&rule.proto)
            .map_err(|e| anyhow::anyhow!("rules[{idx}].proto: {e}"))?;
        if rule.ip.is_cidr() && (rule.port != 0 || proto != 0) {
            anyhow::bail!(
                "rules[{idx}]: CIDR target '{}' cannot specify port or proto",
                rule.ip
            );
        }

        match rule.ip {
            crate::config::RuleTarget::V4Host(ip) => {
                let key = FlowKey {
                    src_ip: u32::from(ip).to_be(),
                    dst_port: rule.port,
                    proto,
                    _pad: 0,
                };
                blocklist_v4.insert(key, BLOCK_TAG_STATIC_YAML, 0)?;
                inserted += 1;
            }
            crate::config::RuleTarget::V6Host(ip) => {
                let key = FlowKeyIpv6 {
                    src_ip: ip.octets(),
                    dst_port: rule.port,
                    proto,
                    _pad: 0,
                };
                blocklist_v6.insert(key, BLOCK_TAG_STATIC_YAML, 0)?;
                inserted += 1;
            }
            crate::config::RuleTarget::V4Cidr { addr, prefix } => {
                let map = manual_cidr_v4.as_deref_mut().ok_or_else(|| {
                    anyhow::anyhow!(
                        "MANUAL_CIDR_BLOCKLIST map missing for IPv4 CIDR rule '{addr}/{prefix}'"
                    )
                })?;
                let key = Key::new(
                    u32::from(prefix),
                    LpmKeyIpv4 {
                        addr: addr.octets(),
                    },
                );
                map.insert(&key, BLOCK_TAG_STATIC_YAML, 0)?;
                inserted += 1;
            }
            crate::config::RuleTarget::V6Cidr { addr, prefix } => {
                let map = manual_cidr_v6.as_deref_mut().ok_or_else(|| {
                    anyhow::anyhow!(
                        "MANUAL_CIDR_BLOCKLIST_IPV6 map missing for IPv6 CIDR rule '{addr}/{prefix}'"
                    )
                })?;
                let key = Key::new(
                    u32::from(prefix),
                    LpmKeyIpv6 {
                        addr: addr.octets(),
                    },
                );
                map.insert(&key, BLOCK_TAG_STATIC_YAML, 0)?;
                inserted += 1;
            }
        }
    }
    Ok(inserted)
}

/// Take ownership of the `BLOCKLIST` map from an XDP `Ebpf` object and populate static YAML rules.
pub fn setup_blocklist(
    bpf: &mut Ebpf,
    cfg: &crate::config::Config,
) -> Result<BlocklistMap, anyhow::Error> {
    let blocklist_map = bpf
        .take_map("BLOCKLIST")
        .ok_or_else(|| anyhow::anyhow!("BLOCKLIST not found"))?;
    let mut blocklist: HashMap<_, FlowKey, u32> = HashMap::try_from(blocklist_map)?;
    let _ = populate_static_blocklist(&mut blocklist, cfg)?;
    Ok(Arc::new(Mutex::new(blocklist)))
}

pub const DEFAULT_SYSFS_NET_ROOT: &str = "/sys/class/net";

// Linux `<linux/if_arp.h>` hardware type constants used to determine L2 vs L3 framing.
pub const ARPHRD_ETHER: u16 = 1;
pub const ARPHRD_PPP: u16 = 512;
pub const ARPHRD_RAWIP: u16 = 519;
pub const ARPHRD_TUNNEL: u16 = 768;
pub const ARPHRD_TUNNEL6: u16 = 769;
pub const ARPHRD_LOOPBACK: u16 = 772;
pub const ARPHRD_SIT: u16 = 776;
pub const ARPHRD_IPGRE: u16 = 778;
pub const ARPHRD_IP6GRE: u16 = 823;
pub const ARPHRD_NONE: u16 = 65534;

/// Link-layer framing mode written into `CONFIG[CFG_INTERFACE_MODE]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum InterfaceLinkMode {
    /// Ethernet-framed interface (14-byte L2 header before L3 IP).
    L2Ethernet = 0,
    /// Raw L3 IP interface (no L2 header: WireGuard, TUN, Tailscale, PPP, tunnels).
    L3RawIp = 1,
}

/// Classify a Linux `ARPHRD_*` value from `/sys/class/net/<if>/type`.
/// Refuses unknown hardware types instead of guessing L2 vs L3 framing (R2/T05).
pub fn classify_arphrd_type(arphrd_type: u16) -> anyhow::Result<InterfaceLinkMode> {
    match arphrd_type {
        ARPHRD_ETHER | ARPHRD_LOOPBACK => Ok(InterfaceLinkMode::L2Ethernet),
        ARPHRD_NONE | ARPHRD_PPP | ARPHRD_RAWIP | ARPHRD_TUNNEL | ARPHRD_TUNNEL6 | ARPHRD_SIT
        | ARPHRD_IPGRE | ARPHRD_IP6GRE => Ok(InterfaceLinkMode::L3RawIp),
        other => anyhow::bail!(
            "unsupported interface hardware type ARPHRD={} (refusing to guess L2/L3 mode)",
            other
        ),
    }
}

/// Detect L2/L3 framing strictly from `<sysfs_net_root>/<iface>/type` (R2/T05).
pub fn detect_interface_mode_from_sysfs(
    sysfs_net_root: &Path,
    iface: &str,
) -> anyhow::Result<InterfaceLinkMode> {
    if iface.is_empty()
        || iface == "."
        || iface == ".."
        || iface.contains('/')
        || iface.contains('\\')
        || iface.contains('\0')
    {
        anyhow::bail!("invalid interface name '{}' for sysfs lookup", iface);
    }

    let type_path = sysfs_net_root.join(iface).join("type");
    let raw = fs::read_to_string(&type_path).map_err(|e| {
        anyhow::anyhow!(
            "failed to read interface type from '{}': {}",
            type_path.display(),
            e
        )
    })?;
    let trimmed = raw.trim();
    let arphrd: u16 = trimmed.parse().map_err(|e| {
        anyhow::anyhow!(
            "invalid ARPHRD value '{}' in '{}': {}",
            trimmed,
            type_path.display(),
            e
        )
    })?;
    classify_arphrd_type(arphrd).map_err(|e| anyhow::anyhow!("interface '{}': {}", iface, e))
}

/// Detect L2/L3 framing strictly from `/sys/class/net/<iface>/type` (R2/T05).
pub fn detect_interface_mode(iface: &str) -> anyhow::Result<InterfaceLinkMode> {
    detect_interface_mode_from_sysfs(Path::new(DEFAULT_SYSFS_NET_ROOT), iface)
}

/// Populate all XDP policy maps using the exact production startup sequence.
pub fn populate_xdp_policy(
    bpf: &mut Ebpf,
    iface: &str,
    cfg: &crate::config::Config,
    sys_cfg: &crate::config::AegisConfig,
) -> Result<XdpPolicyHandles, anyhow::Error> {
    populate_xdp_policy_with_sysfs(bpf, iface, cfg, sys_cfg, Path::new(DEFAULT_SYSFS_NET_ROOT))
}

/// Populate all XDP policy maps using a specified sysfs network root directory.
pub fn populate_xdp_policy_with_sysfs(
    bpf: &mut Ebpf,
    iface: &str,
    cfg: &crate::config::Config,
    sys_cfg: &crate::config::AegisConfig,
    sysfs_net_root: &Path,
) -> Result<XdpPolicyHandles, anyhow::Error> {
    let blocklist_v4_map = bpf
        .take_map("BLOCKLIST")
        .ok_or_else(|| anyhow::anyhow!("BLOCKLIST not found"))?;
    let mut blocklist_v4: HashMap<_, FlowKey, u32> = HashMap::try_from(blocklist_v4_map)?;

    let blocklist_v6_map = bpf
        .take_map("BLOCKLIST_IPV6")
        .ok_or_else(|| anyhow::anyhow!("BLOCKLIST_IPV6 not found"))?;
    let mut blocklist_v6: HashMap<_, FlowKeyIpv6, u32> = HashMap::try_from(blocklist_v6_map)?;

    let cidr_v4 = bpf
        .take_map("CIDR_BLOCKLIST")
        .map(LpmTrie::<_, LpmKeyIpv4, CidrBlockEntry>::try_from)
        .transpose()?;
    let cidr_v6 = bpf
        .take_map("CIDR_BLOCKLIST_IPV6")
        .map(LpmTrie::<_, LpmKeyIpv6, CidrBlockEntry>::try_from)
        .transpose()?;
    let mut manual_cidr_v4 = bpf
        .take_map("MANUAL_CIDR_BLOCKLIST")
        .map(LpmTrie::<_, LpmKeyIpv4, u32>::try_from)
        .transpose()?;
    let mut manual_cidr_v6 = bpf
        .take_map("MANUAL_CIDR_BLOCKLIST_IPV6")
        .map(LpmTrie::<_, LpmKeyIpv6, u32>::try_from)
        .transpose()?;

    let _ = populate_static_ingress_rules(
        &mut blocklist_v4,
        &mut blocklist_v6,
        manual_cidr_v4.as_mut(),
        manual_cidr_v6.as_mut(),
        cfg,
    )?;

    let config = setup_config_map_with_sysfs(bpf, iface, sys_cfg, sysfs_net_root)?;
    let (allowlist, allowlist_v6) = setup_allowlists(bpf, sys_cfg)?;

    Ok(XdpPolicyHandles {
        blocklist: Arc::new(Mutex::new(blocklist_v4)),
        blocklist_v6: Arc::new(Mutex::new(blocklist_v6)),
        config,
        allowlist,
        allowlist_v6,
        cidr_blocklist: cidr_v4.map(|m| Arc::new(Mutex::new(m))),
        cidr_blocklist_v6: cidr_v6.map(|m| Arc::new(Mutex::new(m))),
        manual_cidr_blocklist: manual_cidr_v4.map(|m| Arc::new(Mutex::new(m))),
        manual_cidr_blocklist_v6: manual_cidr_v6.map(|m| Arc::new(Mutex::new(m))),
    })
}

/// Resolve the active pin directory for an instance identifier.
/// Accepts either an absolute existing pin directory path (used by isolated test
/// harnesses) or a standard interface instance name under `PIN_ROOT`.
pub fn resolve_pin_dir_for_instance(instance_id: &str) -> PathBuf {
    let as_path = Path::new(instance_id);
    if as_path.is_absolute() {
        as_path.to_path_buf()
    } else {
        instance_pin_dir(instance_id)
    }
}

/// Resolve the active pin directory from `AEGIS_INSTANCE_ID`.
pub fn resolve_active_pin_dir() -> anyhow::Result<PathBuf> {
    Ok(resolve_pin_dir_for_instance(&current_instance_id()?))
}

/// Discover all active Aegis instances under `pin_base` for the current `MAP_ABI_VERSION`
/// (directories `<pin_base>/<iface>/abi-v<N>` containing a pinned `STATS` map).
pub fn discover_active_instances_in(pin_base: &Path) -> anyhow::Result<Vec<(String, PathBuf)>> {
    if !pin_base.exists() {
        return Ok(Vec::new());
    }
    let abi_dir_name = format!("abi-v{}", MAP_ABI_VERSION);
    let mut found = Vec::new();
    for entry in fs::read_dir(pin_base)? {
        let entry = entry?;
        let path = entry.path();
        if !path.is_dir() {
            continue;
        }
        let Some(iface) = entry.file_name().to_str().map(|s| s.to_string()) else {
            continue;
        };
        let abi_dir = path.join(&abi_dir_name);
        if abi_dir.join("STATS").exists() {
            found.push((iface, abi_dir));
        }
    }
    found.sort_by(|(a, _), (b, _)| a.cmp(b));
    Ok(found)
}

/// Discover all active Aegis instances under the default `/sys/fs/bpf/aegis` root.
pub fn discover_active_instances() -> anyhow::Result<Vec<(String, PathBuf)>> {
    discover_active_instances_in(Path::new(PIN_ROOT))
}

/// Pre-opened TC egress policy handles retained for startup, hot-reload, and feed refresh.
#[derive(Default)]
pub struct EgressPolicyHandles {
    pub exact_v4: Option<EgressBlocklistMap>,
    pub exact_v6: Option<EgressBlocklistV6Map>,
    pub cidr_v4: Option<CidrBlocklistMap>,
    pub cidr_v6: Option<CidrBlocklistV6Map>,
    pub manual_cidr_v4: Option<ManualCidrBlocklistMap>,
    pub manual_cidr_v6: Option<ManualCidrBlocklistV6Map>,
}

/// Open a pinned LPM trie map, failing explicitly if missing or wrong type (R1/T07).
fn open_pinned_lpm_v4(
    pin_dir: &Path,
    name: &str,
) -> anyhow::Result<LpmTrie<MapData, LpmKeyIpv4, CidrBlockEntry>> {
    let path = pin_dir.join(name);
    let md = MapData::from_pin(&path).map_err(|e| {
        anyhow::anyhow!(
            "failed to open pinned map '{}' at '{}': {} (is the Aegis daemon running?)",
            name,
            path.display(),
            e
        )
    })?;
    let map = aya::maps::Map::LpmTrie(md);
    LpmTrie::try_from(map)
        .map_err(|e| anyhow::anyhow!("pinned map '{}' has unexpected type: {}", name, e))
}

fn open_pinned_lpm_v6_opt(
    pin_dir: &Path,
    name: &str,
) -> Option<LpmTrie<MapData, LpmKeyIpv6, CidrBlockEntry>> {
    let path = pin_dir.join(name);
    if !path.exists() {
        return None;
    }
    let md = MapData::from_pin(&path).ok()?;
    let map = aya::maps::Map::LpmTrie(md);
    LpmTrie::try_from(map).ok()
}

fn open_pinned_lpm_v4_opt(
    pin_dir: &Path,
    name: &str,
) -> Option<LpmTrie<MapData, LpmKeyIpv4, CidrBlockEntry>> {
    let path = pin_dir.join(name);
    if !path.exists() {
        return None;
    }
    open_pinned_lpm_v4(pin_dir, name).ok()
}

/// Read pinned manual blocklist maps from `pin_dir` and atomically save static +
/// operator runtime (`BLOCK_TAG_DYNAMIC`) rules into `file`, preserving existing
/// non-ingress YAML sections and file `(uid, gid, mode)`.
pub fn save_pinned_blocklists_in_dir(pin_dir: &Path, file: &str) -> Result<usize, anyhow::Error> {
    let bl_path = pin_dir.join("BLOCKLIST");
    let bl_md = MapData::from_pin(&bl_path).map_err(|e| {
        anyhow::anyhow!(
            "failed to open pinned map 'BLOCKLIST' at '{}': {} (is the Aegis daemon running?)",
            bl_path.display(),
            e
        )
    })?;
    let bl_v4: HashMap<MapData, FlowKey, u32> =
        HashMap::try_from(aya::maps::Map::HashMap(bl_md))
            .map_err(|e| anyhow::anyhow!("pinned map 'BLOCKLIST' has unexpected type: {}", e))?;
    let mut v4_entries = Vec::new();
    for item in bl_v4.iter() {
        v4_entries.push(item?);
    }

    let mut v6_entries = Vec::new();
    let bl6_path = pin_dir.join("BLOCKLIST_IPV6");
    if bl6_path.exists() {
        let md = MapData::from_pin(&bl6_path).map_err(|e| {
            anyhow::anyhow!(
                "failed to open pinned map 'BLOCKLIST_IPV6' at '{}': {}",
                bl6_path.display(),
                e
            )
        })?;
        let bl_v6: HashMap<MapData, FlowKeyIpv6, u32> =
            HashMap::try_from(aya::maps::Map::HashMap(md)).map_err(|e| {
                anyhow::anyhow!("pinned map 'BLOCKLIST_IPV6' has unexpected type: {}", e)
            })?;
        for item in bl_v6.iter() {
            v6_entries.push(item?);
        }
    }

    let mut cidr_v4_entries = Vec::new();
    let cidr4_path = pin_dir.join("MANUAL_CIDR_BLOCKLIST");
    if cidr4_path.exists() {
        let md = MapData::from_pin(&cidr4_path).map_err(|e| {
            anyhow::anyhow!(
                "failed to open pinned map 'MANUAL_CIDR_BLOCKLIST' at '{}': {}",
                cidr4_path.display(),
                e
            )
        })?;
        let trie_v4: LpmTrie<MapData, LpmKeyIpv4, u32> =
            LpmTrie::try_from(aya::maps::Map::LpmTrie(md)).map_err(|e| {
                anyhow::anyhow!(
                    "pinned map 'MANUAL_CIDR_BLOCKLIST' has unexpected type: {}",
                    e
                )
            })?;
        for item in trie_v4.iter() {
            cidr_v4_entries.push(item?);
        }
    }

    let mut cidr_v6_entries = Vec::new();
    let cidr6_path = pin_dir.join("MANUAL_CIDR_BLOCKLIST_IPV6");
    if cidr6_path.exists() {
        let md = MapData::from_pin(&cidr6_path).map_err(|e| {
            anyhow::anyhow!(
                "failed to open pinned map 'MANUAL_CIDR_BLOCKLIST_IPV6' at '{}': {}",
                cidr6_path.display(),
                e
            )
        })?;
        let trie_v6: LpmTrie<MapData, LpmKeyIpv6, u32> =
            LpmTrie::try_from(aya::maps::Map::LpmTrie(md)).map_err(|e| {
                anyhow::anyhow!(
                    "pinned map 'MANUAL_CIDR_BLOCKLIST_IPV6' has unexpected type: {}",
                    e
                )
            })?;
        for item in trie_v6.iter() {
            cidr_v6_entries.push(item?);
        }
    }

    let cfg = crate::command_handler::build_saved_config_all(
        file,
        &v4_entries,
        &v6_entries,
        &cidr_v4_entries,
        &cidr_v6_entries,
    )?;
    let count = cfg.rules.len();
    cfg.save(file)?;
    Ok(count)
}

/// Execute `feeds load` directly against the pinned maps in `pin_dir` (R1/T07),
/// honoring `AEGIS_FEED_ALLOW_SHRINK=1`.
pub async fn run_feeds_load_command_in_dir(
    pin_dir: &Path,
    configs: &[crate::feeds::FeedConfig],
    max_download_bytes: u64,
) -> Result<usize, anyhow::Error> {
    run_feeds_load_command_in_dir_with_options(
        pin_dir,
        configs,
        max_download_bytes,
        crate::feeds::env_allows_feed_shrink(),
    )
    .await
}

/// Same as [`run_feeds_load_command_in_dir`], with explicit `allow_shrink` override.
pub async fn run_feeds_load_command_in_dir_with_options(
    pin_dir: &Path,
    configs: &[crate::feeds::FeedConfig],
    max_download_bytes: u64,
    allow_shrink: bool,
) -> Result<usize, anyhow::Error> {
    let mut ingress_v4 = open_pinned_lpm_v4(pin_dir, "CIDR_BLOCKLIST")?;
    let mut ingress_v6 = open_pinned_lpm_v6_opt(pin_dir, "CIDR_BLOCKLIST_IPV6");
    let mut egress_v4 = open_pinned_lpm_v4_opt(pin_dir, "EGRESS_CIDR_BLOCKLIST");
    let mut egress_v6 = open_pinned_lpm_v6_opt(pin_dir, "EGRESS_CIDR_BLOCKLIST_IPV6");

    let mut targets = crate::feeds::FeedTargetMaps {
        ingress_v4: &mut ingress_v4,
        ingress_v6: ingress_v6.as_mut(),
        egress_v4: egress_v4.as_mut(),
        egress_v6: egress_v6.as_mut(),
    };
    let stats = crate::feeds::sync_feeds_to_maps_with_options(
        &mut targets,
        configs,
        max_download_bytes,
        allow_shrink,
    )
    .await
    .map_err(|e| anyhow::anyhow!("Failed to load feeds: {}", e))?;
    Ok(stats.total_desired)
}

/// Execute the `feeds load` command against the active daemon's pinned maps (T07),
/// honoring `AEGIS_FEED_ALLOW_SHRINK=1`.
pub async fn run_feeds_load_command(
    _ebpf_path: &str,
    configs: &[crate::feeds::FeedConfig],
    max_download_bytes: u64,
) -> Result<usize, anyhow::Error> {
    run_feeds_load_command_with_options(
        _ebpf_path,
        configs,
        max_download_bytes,
        crate::feeds::env_allows_feed_shrink(),
    )
    .await
}

/// Same as [`run_feeds_load_command`], with explicit `allow_shrink` override.
pub async fn run_feeds_load_command_with_options(
    _ebpf_path: &str,
    configs: &[crate::feeds::FeedConfig],
    max_download_bytes: u64,
    allow_shrink: bool,
) -> Result<usize, anyhow::Error> {
    let pin_dir = resolve_active_pin_dir()?;
    run_feeds_load_command_in_dir_with_options(&pin_dir, configs, max_download_bytes, allow_shrink)
        .await
}

pub fn setup_config_map(
    bpf: &mut Ebpf,
    iface: &str,
    sys_cfg: &crate::config::AegisConfig,
) -> Result<ConfigMap, anyhow::Error> {
    setup_config_map_with_sysfs(bpf, iface, sys_cfg, Path::new(DEFAULT_SYSFS_NET_ROOT))
}

pub fn setup_config_map_with_sysfs(
    bpf: &mut Ebpf,
    iface: &str,
    sys_cfg: &crate::config::AegisConfig,
    sysfs_net_root: &Path,
) -> Result<ConfigMap, anyhow::Error> {
    let link_mode = detect_interface_mode_from_sysfs(sysfs_net_root, iface)?;
    let config_map = bpf
        .take_map("CONFIG")
        .ok_or_else(|| anyhow::anyhow!("CONFIG map not found"))?;
    let mut config: HashMap<_, u32, u32> = HashMap::try_from(config_map)?;

    // Key 0: Interface mode detected strictly from /sys/class/net/<if>/type (T05).
    match link_mode {
        InterfaceLinkMode::L3RawIp => {
            println!("ℹ️  Setting L3 mode (raw IP) for interface: {}", iface);
        }
        InterfaceLinkMode::L2Ethernet => {
            println!("ℹ️  Setting L2 mode (Ethernet) for interface: {}", iface);
        }
    }
    config.insert(aegis_common::CFG_INTERFACE_MODE, link_mode as u32, 0)?;

    // Keys 1-7: Defense modules (from config.toml)
    config.insert(
        aegis_common::CFG_PORT_SCAN,
        sys_cfg.modules.port_scan as u32,
        0,
    )?;
    config.insert(
        aegis_common::CFG_RATE_LIMIT,
        sys_cfg.modules.rate_limit as u32,
        0,
    )?;
    config.insert(
        aegis_common::CFG_THREAT_FEEDS,
        sys_cfg.modules.threat_feeds as u32,
        0,
    )?;
    config.insert(
        aegis_common::CFG_SCAN_DETECT,
        sys_cfg.modules.scan_detect as u32,
        0,
    )?;

    // Logging and Entropy
    config.insert(aegis_common::CFG_VERBOSE, sys_cfg.modules.verbose as u32, 0)?;
    config.insert(aegis_common::CFG_ENTROPY, sys_cfg.modules.entropy as u32, 0)?;

    // Key 4 reserved: unused conntrack removed in T13.
    // Key 8 reserved: built-in RFC1918/loopback whitelist removed in T04.
    // Key 9 reserved: unused DPI queue removed in T13.

    // Keys 10-12: Explicit packet-parsing policy toggles (R5/T08)
    config.insert(
        aegis_common::CFG_DROP_FRAGMENTS,
        sys_cfg.policy.drop_fragments as u32,
        0,
    )?;
    config.insert(
        aegis_common::CFG_DROP_IPV4_OPTIONS,
        sys_cfg.policy.drop_ipv4_options as u32,
        0,
    )?;
    config.insert(
        aegis_common::CFG_DROP_UNKNOWN_IPV6_NEXTHDR,
        sys_cfg.policy.drop_unknown_ipv6_next_header as u32,
        0,
    )?;

    Ok(Arc::new(Mutex::new(config)))
}

pub fn setup_allowlists(
    bpf: &mut Ebpf,
    sys_cfg: &crate::config::AegisConfig,
) -> Result<(Option<AllowlistMap>, Option<AllowlistV6Map>), anyhow::Error> {
    let mut parsed_entries = Vec::with_capacity(sys_cfg.allowlist.ips.len());
    for entry_str in &sys_cfg.allowlist.ips {
        parsed_entries.push(parse_allowlist_entry(entry_str)?);
    }

    let allowlist_arc = if let Some(map) = bpf.take_map("ALLOWLIST") {
        let mut allowlist: LpmTrie<_, LpmKeyIpv4, u32> = LpmTrie::try_from(map)?;
        for entry in &parsed_entries {
            if let ParsedCidr::V4 { addr, prefix } = entry {
                let key = Key::new(
                    *prefix,
                    LpmKeyIpv4 {
                        addr: addr.octets(),
                    },
                );
                allowlist.insert(&key, 0, 0)?;
                println!("✅ Allowed IPv4: {}/{}", addr, prefix);
            }
        }
        Some(Arc::new(Mutex::new(allowlist)))
    } else {
        None
    };

    let allowlist_v6_arc = if let Some(map) = bpf.take_map("ALLOWLIST_IPV6") {
        let mut allowlist6: LpmTrie<_, LpmKeyIpv6, u32> = LpmTrie::try_from(map)?;
        for entry in &parsed_entries {
            if let ParsedCidr::V6 { addr, prefix } = entry {
                let key = Key::new(
                    *prefix,
                    LpmKeyIpv6 {
                        addr: addr.octets(),
                    },
                );
                allowlist6.insert(&key, 0, 0)?;
                println!("✅ Allowed IPv6: {}/{}", addr, prefix);
            }
        }
        Some(Arc::new(Mutex::new(allowlist6)))
    } else {
        None
    };
    Ok((allowlist_arc, allowlist_v6_arc))
}

pub async fn load_threat_feeds(
    cidr_arc: &CidrBlocklistMap,
    cidr_v6_arc: Option<&CidrBlocklistV6Map>,
    egress_cidr_v4_arc: Option<&CidrBlocklistMap>,
    egress_cidr_v6_arc: Option<&CidrBlocklistV6Map>,
    cfg: &crate::config::Config,
    max_download_bytes: u64,
) -> Result<crate::feeds::FeedDiffStats, anyhow::Error> {
    println!("📡 Loading threat feeds into ingress & egress CIDR blocklists...");
    let configs = crate::feeds::FeedConfig::from_config(cfg);
    // Download feeds asynchronously with cache fallback before locking any BPF map mutex.
    let fetched = crate::feeds::fetch_feeds_with_cache(&configs, max_download_bytes)
        .await
        .map_err(|e| anyhow::anyhow!("{}", e))?;
    let pairs: Vec<_> = fetched
        .entries
        .into_iter()
        .map(|(category, _name, res)| (category, res))
        .collect();

    let mut cidr_v4 = cidr_arc
        .lock()
        .map_err(|_| anyhow::anyhow!("CIDR_BLOCKLIST mutex poisoned"))?;
    let mut cidr_v6 = match cidr_v6_arc {
        Some(arc) => Some(
            arc.lock()
                .map_err(|_| anyhow::anyhow!("CIDR_BLOCKLIST_IPV6 mutex poisoned"))?,
        ),
        None => None,
    };
    let mut egress_v4 = match egress_cidr_v4_arc {
        Some(arc) => Some(
            arc.lock()
                .map_err(|_| anyhow::anyhow!("EGRESS_CIDR_BLOCKLIST mutex poisoned"))?,
        ),
        None => None,
    };
    let mut egress_v6 = match egress_cidr_v6_arc {
        Some(arc) => Some(
            arc.lock()
                .map_err(|_| anyhow::anyhow!("EGRESS_CIDR_BLOCKLIST_IPV6 mutex poisoned"))?,
        ),
        None => None,
    };

    let mut targets = crate::feeds::FeedTargetMaps {
        ingress_v4: &mut cidr_v4,
        ingress_v6: cidr_v6.as_deref_mut(),
        egress_v4: egress_v4.as_deref_mut(),
        egress_v6: egress_v6.as_deref_mut(),
    };
    let stats = crate::feeds::sync_parsed_feeds_to_maps_with_incomplete(
        &mut targets,
        &pairs,
        &fetched.incomplete_categories,
    );
    if stats.errors > 0 {
        println!(
            "  ⚠ {} entries failed to insert (map may be full)",
            stats.errors
        );
    }
    println!(
        "✅ Threat feeds synced: desired={} inserted={} removed={}",
        stats.total_desired, stats.inserted, stats.removed
    );
    Ok(stats)
}

/// Spawn a periodic background feed refresher using pre-opened ingress & egress handles.
pub fn spawn_feed_refresher(
    cidr_v4: CidrBlocklistMap,
    cidr_v6: Option<CidrBlocklistV6Map>,
    egress_cidr_v4: Option<CidrBlocklistMap>,
    egress_cidr_v6: Option<CidrBlocklistV6Map>,
    blocked_countries: Vec<String>,
    max_download_bytes: u64,
    refresh_interval_secs: u64,
) {
    let interval_secs = refresh_interval_secs.max(60);
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(std::time::Duration::from_secs(interval_secs));
        interval.tick().await; // Skip immediate tick; startup already loaded feeds.
        let cfg = crate::config::Config {
            blocked_countries,
            ..crate::config::Config::default()
        };
        loop {
            interval.tick().await;
            match load_threat_feeds(
                &cidr_v4,
                cidr_v6.as_ref(),
                egress_cidr_v4.as_ref(),
                egress_cidr_v6.as_ref(),
                &cfg,
                max_download_bytes,
            )
            .await
            {
                Ok(stats) => {
                    tracing::info!(
                        desired = stats.total_desired,
                        inserted = stats.inserted,
                        removed = stats.removed,
                        errors = stats.errors,
                        "periodic threat feed refresh completed"
                    );
                }
                Err(e) => {
                    tracing::warn!(error = %e, "periodic threat feed refresh failed");
                }
            }
        }
    });
}

pub enum ParsedCidr {
    V4 { addr: Ipv4Addr, prefix: u32 },
    V6 { addr: Ipv6Addr, prefix: u32 },
}

/// Parse an allowlist entry accepting either a bare IP (`10.0.0.1`, `::1`)
/// or a CIDR prefix (`10.0.0.0/8`, `fe80::/10`), normalizing host bits.
pub fn parse_allowlist_entry(input: &str) -> Result<ParsedCidr, anyhow::Error> {
    let trimmed = input.trim();
    if trimmed.contains('/') {
        return parse_egress_cidr(trimmed)
            .map_err(|e| anyhow::anyhow!("invalid allowlist entry '{trimmed}': {e}"));
    }
    let ip: IpAddr = trimmed
        .parse()
        .map_err(|e| anyhow::anyhow!("invalid allowlist IP '{trimmed}': {e}"))?;
    match ip {
        IpAddr::V4(addr) => Ok(ParsedCidr::V4 { addr, prefix: 32 }),
        IpAddr::V6(addr) => Ok(ParsedCidr::V6 { addr, prefix: 128 }),
    }
}

fn normalize_ipv4_cidr(addr: Ipv4Addr, prefix: u32) -> Ipv4Addr {
    let addr = u32::from(addr);
    let mask = if prefix == 0 {
        0
    } else {
        u32::MAX << (32 - prefix)
    };
    Ipv4Addr::from(addr & mask)
}

fn normalize_ipv6_cidr(addr: Ipv6Addr, prefix: u32) -> Ipv6Addr {
    let mut bytes = addr.octets();
    let full_bytes = (prefix / 8) as usize;
    let remaining_bits = (prefix % 8) as u8;

    if full_bytes < bytes.len() {
        if remaining_bits == 0 {
            bytes[full_bytes] = 0;
        } else {
            bytes[full_bytes] &= u8::MAX << (8 - remaining_bits);
        }
        let mut i = full_bytes + 1;
        while i < bytes.len() {
            bytes[i] = 0;
            i += 1;
        }
    }

    Ipv6Addr::from(bytes)
}

pub fn parse_egress_cidr(cidr: &str) -> Result<ParsedCidr, anyhow::Error> {
    let (addr, prefix) = cidr
        .split_once('/')
        .ok_or_else(|| anyhow::anyhow!("egress CIDR '{cidr}' is missing '/' prefix length"))?;
    let prefix: u32 = prefix
        .parse()
        .map_err(|e| anyhow::anyhow!("invalid egress CIDR prefix in '{cidr}': {e}"))?;
    let ip: IpAddr = addr
        .parse()
        .map_err(|e| anyhow::anyhow!("invalid egress CIDR address in '{cidr}': {e}"))?;

    match ip {
        IpAddr::V4(addr) if prefix <= 32 => Ok(ParsedCidr::V4 {
            addr: normalize_ipv4_cidr(addr, prefix),
            prefix,
        }),
        IpAddr::V6(addr) if prefix <= 128 => Ok(ParsedCidr::V6 {
            addr: normalize_ipv6_cidr(addr, prefix),
            prefix,
        }),
        IpAddr::V4(_) => Err(anyhow::anyhow!(
            "invalid IPv4 egress CIDR prefix in '{cidr}': {prefix}"
        )),
        IpAddr::V6(_) => Err(anyhow::anyhow!(
            "invalid IPv6 egress CIDR prefix in '{cidr}': {prefix}"
        )),
    }
}

pub fn setup_egress_blocklists(
    tc_bpf: &mut Ebpf,
    cfg: &crate::config::Config,
) -> Result<EgressPolicyHandles, anyhow::Error> {
    let drop_exact: Vec<IpAddr> = cfg
        .egress_rules
        .iter()
        .filter(|rule| rule.action.eq_ignore_ascii_case("drop"))
        .map(|rule| rule.ip)
        .collect();
    let drop_cidrs: Vec<ParsedCidr> = cfg
        .egress_cidrs
        .iter()
        .filter(|rule| rule.action.eq_ignore_ascii_case("drop"))
        .map(|rule| parse_egress_cidr(&rule.cidr))
        .collect::<Result<_, _>>()?;

    let has_v4_exact = drop_exact.iter().any(|ip| matches!(ip, IpAddr::V4(_)));
    let has_v6_exact = drop_exact.iter().any(|ip| matches!(ip, IpAddr::V6(_)));
    let has_v4_cidr = drop_cidrs
        .iter()
        .any(|cidr| matches!(cidr, ParsedCidr::V4 { .. }));
    let has_v6_cidr = drop_cidrs
        .iter()
        .any(|cidr| matches!(cidr, ParsedCidr::V6 { .. }));

    let mut exact_v4 = tc_bpf
        .take_map("EGRESS_BLOCKLIST")
        .map(HashMap::<_, u32, u32>::try_from)
        .transpose()?;
    if has_v4_exact {
        let egress = exact_v4
            .as_mut()
            .ok_or_else(|| anyhow::anyhow!("EGRESS_BLOCKLIST map not found"))?;
        for ip in &drop_exact {
            if let IpAddr::V4(ipv4) = ip {
                egress.insert(u32::from(*ipv4).to_be(), BLOCK_TAG_STATIC_YAML, 0)?;
            }
        }
    }

    let mut exact_v6 = tc_bpf
        .take_map("EGRESS_BLOCKLIST_IPV6")
        .map(HashMap::<_, [u8; 16], u32>::try_from)
        .transpose()?;
    if has_v6_exact {
        let egress6 = exact_v6
            .as_mut()
            .ok_or_else(|| anyhow::anyhow!("EGRESS_BLOCKLIST_IPV6 map not found"))?;
        for ip in &drop_exact {
            if let IpAddr::V6(ipv6) = ip {
                egress6.insert(ipv6.octets(), BLOCK_TAG_STATIC_YAML, 0)?;
            }
        }
    }

    let cidr_v4 = tc_bpf
        .take_map("EGRESS_CIDR_BLOCKLIST")
        .map(LpmTrie::<_, LpmKeyIpv4, CidrBlockEntry>::try_from)
        .transpose()?;
    let cidr_v6 = tc_bpf
        .take_map("EGRESS_CIDR_BLOCKLIST_IPV6")
        .map(LpmTrie::<_, LpmKeyIpv6, CidrBlockEntry>::try_from)
        .transpose()?;

    let mut manual_cidr_v4 = tc_bpf
        .take_map("EGRESS_MANUAL_CIDR_BLOCKLIST")
        .map(LpmTrie::<_, LpmKeyIpv4, u32>::try_from)
        .transpose()?;
    if has_v4_cidr {
        let cidr = manual_cidr_v4
            .as_mut()
            .ok_or_else(|| anyhow::anyhow!("EGRESS_MANUAL_CIDR_BLOCKLIST map not found"))?;
        for cidr_rule in &drop_cidrs {
            if let ParsedCidr::V4 { addr, prefix } = cidr_rule {
                let key = Key::new(
                    *prefix,
                    LpmKeyIpv4 {
                        addr: addr.octets(),
                    },
                );
                cidr.insert(&key, BLOCK_TAG_STATIC_YAML, 0)?;
            }
        }
    }

    let mut manual_cidr_v6 = tc_bpf
        .take_map("EGRESS_MANUAL_CIDR_BLOCKLIST_IPV6")
        .map(LpmTrie::<_, LpmKeyIpv6, u32>::try_from)
        .transpose()?;
    if has_v6_cidr {
        let cidr6 = manual_cidr_v6
            .as_mut()
            .ok_or_else(|| anyhow::anyhow!("EGRESS_MANUAL_CIDR_BLOCKLIST_IPV6 map not found"))?;
        for cidr_rule in &drop_cidrs {
            if let ParsedCidr::V6 { addr, prefix } = cidr_rule {
                let key = Key::new(
                    *prefix,
                    LpmKeyIpv6 {
                        addr: addr.octets(),
                    },
                );
                cidr6.insert(&key, BLOCK_TAG_STATIC_YAML, 0)?;
            }
        }
    }

    let loaded = drop_exact.len() + drop_cidrs.len();
    if loaded > 0 {
        tracing::info!(rules = loaded, "loaded TC egress blocklist policy");
    }

    Ok(EgressPolicyHandles {
        exact_v4: exact_v4.map(|m| Arc::new(Mutex::new(m))),
        exact_v6: exact_v6.map(|m| Arc::new(Mutex::new(m))),
        cidr_v4: cidr_v4.map(|m| Arc::new(Mutex::new(m))),
        cidr_v6: cidr_v6.map(|m| Arc::new(Mutex::new(m))),
        manual_cidr_v4: manual_cidr_v4.map(|m| Arc::new(Mutex::new(m))),
        manual_cidr_v6: manual_cidr_v6.map(|m| Arc::new(Mutex::new(m))),
    })
}

#[cfg(test)]
mod tests {
    use super::{
        classify_arphrd_type, detect_interface_mode, detect_interface_mode_from_sysfs,
        instance_pin_dir, parse_egress_cidr, InterfaceLinkMode, ParsedCidr, ARPHRD_ETHER,
        ARPHRD_IP6GRE, ARPHRD_IPGRE, ARPHRD_LOOPBACK, ARPHRD_NONE, ARPHRD_PPP, ARPHRD_RAWIP,
        ARPHRD_SIT, ARPHRD_TUNNEL, ARPHRD_TUNNEL6,
    };
    use crate::map_manager::MAP_ABI_VERSION;
    use std::fs;
    use std::net::{Ipv4Addr, Ipv6Addr};

    #[test]
    fn test_parse_egress_cidr_ipv4() {
        match parse_egress_cidr("203.0.113.0/24").unwrap() {
            ParsedCidr::V4 { addr, prefix } => {
                assert_eq!(addr, Ipv4Addr::new(203, 0, 113, 0));
                assert_eq!(prefix, 24);
            }
            ParsedCidr::V6 { .. } => panic!("expected IPv4 CIDR"),
        }
    }

    #[test]
    fn test_parse_egress_cidr_ipv6() {
        match parse_egress_cidr("2001:db8::/32").unwrap() {
            ParsedCidr::V6 { addr, prefix } => {
                assert_eq!(addr, "2001:db8::".parse::<Ipv6Addr>().unwrap());
                assert_eq!(prefix, 32);
            }
            ParsedCidr::V4 { .. } => panic!("expected IPv6 CIDR"),
        }
    }

    #[test]
    fn test_instance_pin_dir_is_scoped_by_interface_and_abi() {
        let pin_dir = instance_pin_dir("eth0");
        let pin_dir_text = pin_dir.to_string_lossy();
        assert!(pin_dir_text.ends_with("/sys/fs/bpf/aegis/eth0/abi-v5"));
        assert!(pin_dir_text.contains("/aegis/eth0/"));
        assert_eq!(MAP_ABI_VERSION, 5);
    }

    #[test]
    fn test_discover_active_instances_finds_non_lo_and_ignores_other_abi() {
        let base = std::env::temp_dir().join(format!(
            "aegis_t14_discover_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let abi = format!("abi-v{}", MAP_ABI_VERSION);
        let eth0_dir = base.join("eth0").join(&abi);
        let wg0_dir = base.join("wg0").join(&abi);
        let old_abi = base.join("enp1s0").join("abi-v1");
        let empty_dir = base.join("empty0").join(&abi);
        std::fs::create_dir_all(&eth0_dir).unwrap();
        std::fs::create_dir_all(&wg0_dir).unwrap();
        std::fs::create_dir_all(&old_abi).unwrap();
        std::fs::create_dir_all(&empty_dir).unwrap();
        std::fs::write(eth0_dir.join("STATS"), b"").unwrap();
        std::fs::write(wg0_dir.join("STATS"), b"").unwrap();
        std::fs::write(old_abi.join("STATS"), b"").unwrap();

        let found = super::discover_active_instances_in(&base).unwrap();
        let _ = std::fs::remove_dir_all(&base);
        assert_eq!(
            found,
            vec![("eth0".to_string(), eth0_dir), ("wg0".to_string(), wg0_dir),]
        );
    }

    #[test]
    fn test_parse_allowlist_entry_hosts_and_cidrs() {
        match super::parse_allowlist_entry("10.1.2.3").unwrap() {
            ParsedCidr::V4 { addr, prefix } => {
                assert_eq!(addr, Ipv4Addr::new(10, 1, 2, 3));
                assert_eq!(prefix, 32);
            }
            ParsedCidr::V6 { .. } => panic!("expected IPv4 host"),
        }
        match super::parse_allowlist_entry("10.1.2.3/8").unwrap() {
            ParsedCidr::V4 { addr, prefix } => {
                assert_eq!(addr, Ipv4Addr::new(10, 0, 0, 0));
                assert_eq!(prefix, 8);
            }
            ParsedCidr::V6 { .. } => panic!("expected IPv4 CIDR"),
        }
        match super::parse_allowlist_entry("2001:db8::42").unwrap() {
            ParsedCidr::V6 { addr, prefix } => {
                assert_eq!(addr, "2001:db8::42".parse::<Ipv6Addr>().unwrap());
                assert_eq!(prefix, 128);
            }
            ParsedCidr::V4 { .. } => panic!("expected IPv6 host"),
        }
        match super::parse_allowlist_entry("fe80::1234/10").unwrap() {
            ParsedCidr::V6 { addr, prefix } => {
                assert_eq!(addr, "fe80::".parse::<Ipv6Addr>().unwrap());
                assert_eq!(prefix, 10);
            }
            ParsedCidr::V4 { .. } => panic!("expected IPv6 CIDR"),
        }
        assert!(super::parse_allowlist_entry("not-an-ip").is_err());
        assert!(super::parse_allowlist_entry("10.0.0.0/33").is_err());
        assert!(super::parse_allowlist_entry("fe80::/129").is_err());
    }

    #[test]
    fn test_parse_egress_cidr_rejects_bad_prefix() {
        assert!(parse_egress_cidr("203.0.113.0/33").is_err());
        assert!(parse_egress_cidr("2001:db8::/129").is_err());
    }

    #[test]
    fn test_parse_egress_cidr_normalizes_host_bits() {
        match parse_egress_cidr("198.51.100.20/24").unwrap() {
            ParsedCidr::V4 { addr, prefix } => {
                assert_eq!(addr, Ipv4Addr::new(198, 51, 100, 0));
                assert_eq!(prefix, 24);
            }
            ParsedCidr::V6 { .. } => panic!("expected IPv4 CIDR"),
        }

        match parse_egress_cidr("2001:db8:dead:beef::20/48").unwrap() {
            ParsedCidr::V6 { addr, prefix } => {
                assert_eq!(addr, "2001:db8:dead::".parse::<Ipv6Addr>().unwrap());
                assert_eq!(prefix, 48);
            }
            ParsedCidr::V4 { .. } => panic!("expected IPv6 CIDR"),
        }
    }

    #[test]
    fn test_classify_arphrd_type_l2_l3_and_unknown() {
        assert_eq!(
            classify_arphrd_type(ARPHRD_ETHER).unwrap(),
            InterfaceLinkMode::L2Ethernet
        );
        assert_eq!(
            classify_arphrd_type(ARPHRD_LOOPBACK).unwrap(),
            InterfaceLinkMode::L2Ethernet
        );
        for l3 in [
            ARPHRD_NONE,
            ARPHRD_PPP,
            ARPHRD_RAWIP,
            ARPHRD_TUNNEL,
            ARPHRD_TUNNEL6,
            ARPHRD_SIT,
            ARPHRD_IPGRE,
            ARPHRD_IP6GRE,
        ] {
            assert_eq!(
                classify_arphrd_type(l3).unwrap(),
                InterfaceLinkMode::L3RawIp,
                "expected ARPHRD={l3} to map to L3RawIp"
            );
        }
        for unknown in [0u16, 32, 280, 801, 9999] {
            assert!(
                classify_arphrd_type(unknown).is_err(),
                "expected ARPHRD={unknown} to be rejected"
            );
        }
    }

    #[test]
    fn test_detect_interface_mode_from_sysfs_reads_type_and_rejects_invalid() {
        struct DirGuard(std::path::PathBuf);
        impl Drop for DirGuard {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }

        let root = std::env::temp_dir().join(format!("aegis_t05_sysfs_{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        let _guard = DirGuard(root.clone());

        let cases = [
            ("tailscale0", "65534\n"),
            ("ppp0", "512\n"),
            ("vpn-corp0", "65534\n"),
            ("eno1", "1\n"),
            ("lo", "772\n"),
            ("ib0", "32\n"),
            ("bad0", "abc\n"),
        ];
        for (name, content) in cases {
            let dir = root.join(name);
            fs::create_dir_all(&dir).unwrap();
            fs::write(dir.join("type"), content).unwrap();
        }

        assert_eq!(
            detect_interface_mode_from_sysfs(&root, "tailscale0").unwrap(),
            InterfaceLinkMode::L3RawIp
        );
        assert_eq!(
            detect_interface_mode_from_sysfs(&root, "ppp0").unwrap(),
            InterfaceLinkMode::L3RawIp
        );
        assert_eq!(
            detect_interface_mode_from_sysfs(&root, "vpn-corp0").unwrap(),
            InterfaceLinkMode::L3RawIp
        );
        assert_eq!(
            detect_interface_mode_from_sysfs(&root, "eno1").unwrap(),
            InterfaceLinkMode::L2Ethernet
        );
        assert_eq!(
            detect_interface_mode_from_sysfs(&root, "lo").unwrap(),
            InterfaceLinkMode::L2Ethernet
        );
        assert!(detect_interface_mode_from_sysfs(&root, "ib0").is_err());
        assert!(detect_interface_mode_from_sysfs(&root, "bad0").is_err());
        assert!(detect_interface_mode_from_sysfs(&root, "missing0").is_err());
        assert!(detect_interface_mode_from_sysfs(&root, "../etc").is_err());
        assert!(detect_interface_mode_from_sysfs(&root, "").is_err());
    }

    #[test]
    fn test_detect_interface_mode_real_loopback() {
        assert_eq!(
            detect_interface_mode("lo").unwrap(),
            InterfaceLinkMode::L2Ethernet
        );
    }

    #[test]
    fn test_resolve_active_pin_dir_handles_relative_and_absolute() {
        assert_eq!(
            super::resolve_pin_dir_for_instance("eth0"),
            instance_pin_dir("eth0")
        );
        assert_eq!(
            super::resolve_pin_dir_for_instance("/sys/fs/bpf/aegis-t00-123-0"),
            std::path::PathBuf::from("/sys/fs/bpf/aegis-t00-123-0")
        );
    }
}
