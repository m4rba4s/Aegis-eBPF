use crate::config::{self, RuleTarget};
use crate::map_manager::{BLOCK_TAG_DYNAMIC, BLOCK_TAG_STATIC_YAML};
use aegis_common::{FlowKey, FlowKeyIpv6, LpmKeyIpv4, LpmKeyIpv6, Stats};
use anyhow::Context;
use aya::maps::lpm_trie::{Key, LpmTrie};
use aya::maps::{HashMap, Map, MapData};
use clap::Subcommand;
use std::collections::HashMap as StdHashMap;
use std::net::{Ipv4Addr, Ipv6Addr};

#[derive(Subcommand, Debug, Clone)]
pub enum AllowAction {
    /// Add IP or CIDR to allowlist
    Add {
        /// IP address or CIDR prefix to allow (e.g. 10.0.0.1, 10.0.0.0/8, fe80::/10)
        ip: String,
    },
    /// Remove IP or CIDR from allowlist
    Remove {
        /// IP address or CIDR prefix to remove
        ip: String,
    },
    /// List allowed IPs and CIDRs
    List,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReplOutcome {
    Empty,
    Handled,
    CommandError(String),
}

/// Borrowed dual-stack blocklist map handles for CLI/REPL commands.
pub struct BlocklistMaps<'a, T1, T2 = MapData, T3 = MapData, T4 = MapData>
where
    T1: std::borrow::BorrowMut<MapData>,
    T2: std::borrow::BorrowMut<MapData>,
    T3: std::borrow::BorrowMut<MapData>,
    T4: std::borrow::BorrowMut<MapData>,
{
    pub v4: &'a mut HashMap<T1, FlowKey, u32>,
    pub v6: Option<&'a mut HashMap<T2, FlowKeyIpv6, u32>>,
    pub cidr_v4: Option<&'a mut LpmTrie<T3, LpmKeyIpv4, u32>>,
    pub cidr_v6: Option<&'a mut LpmTrie<T4, LpmKeyIpv6, u32>>,
}

/// Execute one interactive REPL line against all dual-stack ingress maps.
/// Command errors are reported without terminating the process or detaching eBPF programs.
pub fn execute_repl_line_all<T1, T2, T3, T4>(
    maps: &mut BlocklistMaps<'_, T1, T2, T3, T4>,
    line: &str,
) -> Result<ReplOutcome, anyhow::Error>
where
    T1: std::borrow::BorrowMut<MapData>,
    T2: std::borrow::BorrowMut<MapData>,
    T3: std::borrow::BorrowMut<MapData>,
    T4: std::borrow::BorrowMut<MapData>,
{
    let parts: Vec<&str> = line.split_whitespace().collect();
    if parts.is_empty() {
        return Ok(ReplOutcome::Empty);
    }
    match handle_command_all(maps, parts) {
        Ok(()) => Ok(ReplOutcome::Handled),
        Err(e) => {
            eprintln!("❌ Command error: {e}");
            Ok(ReplOutcome::CommandError(e.to_string()))
        }
    }
}

/// Execute one interactive REPL line using the IPv4 exact-match blocklist handle.
pub fn execute_repl_line<T>(
    blocklist: &mut HashMap<T, FlowKey, u32>,
    line: &str,
) -> Result<ReplOutcome, anyhow::Error>
where
    T: std::borrow::BorrowMut<MapData>,
{
    let mut maps = BlocklistMaps {
        v4: blocklist,
        v6: None::<&mut HashMap<MapData, FlowKeyIpv6, u32>>,
        cidr_v4: None::<&mut LpmTrie<MapData, LpmKeyIpv4, u32>>,
        cidr_v6: None::<&mut LpmTrie<MapData, LpmKeyIpv6, u32>>,
    };
    execute_repl_line_all(&mut maps, line)
}

fn is_persistable_manual_tag(tag: u32) -> bool {
    tag == BLOCK_TAG_STATIC_YAML || tag == BLOCK_TAG_DYNAMIC
}

/// Build the YAML config to persist on `save`: preserves non-ingress sections
/// from an existing file (failing if it is malformed) and saves both static YAML
/// rules and operator runtime rules (`BLOCK_TAG_STATIC_YAML` / `BLOCK_TAG_DYNAMIC`)
/// from the manual blocklist maps, excluding unknown/external tags. Threat-feed
/// entries live in separate `CIDR_BLOCKLIST*` maps and are never passed here.
pub fn build_saved_config_all(
    file: &str,
    v4_entries: &[(FlowKey, u32)],
    v6_entries: &[(FlowKeyIpv6, u32)],
    cidr_v4_entries: &[(Key<LpmKeyIpv4>, u32)],
    cidr_v6_entries: &[(Key<LpmKeyIpv6>, u32)],
) -> anyhow::Result<config::Config> {
    let mut cfg = config::load_startup_rules_config(file)?;
    let mut meta: StdHashMap<
        (RuleTarget, u16, u8),
        (config::AdvancedConfig, config::WebhooksConfig),
    > = StdHashMap::new();
    for rule in cfg.rules.drain(..) {
        let proto = config::parse_proto_strict(&rule.proto)?;
        meta.insert((rule.ip, rule.port, proto), (rule.advanced, rule.webhooks));
    }

    let mut rules: Vec<(u8, RuleTarget, u16, u8)> = Vec::new();
    for (key, tag) in v4_entries {
        if is_persistable_manual_tag(*tag) {
            let ip = Ipv4Addr::from(u32::from_be(key.src_ip));
            rules.push((0, RuleTarget::V4Host(ip), key.dst_port, key.proto));
        }
    }
    for (key, tag) in v6_entries {
        if is_persistable_manual_tag(*tag) {
            let ip = Ipv6Addr::from(key.src_ip);
            rules.push((1, RuleTarget::V6Host(ip), key.dst_port, key.proto));
        }
    }
    for (key, tag) in cidr_v4_entries {
        if is_persistable_manual_tag(*tag) {
            let addr = Ipv4Addr::from(key.data().addr);
            let target = RuleTarget::V4Cidr {
                addr,
                prefix: key.prefix_len() as u8,
            };
            rules.push((2, target, 0, 0));
        }
    }
    for (key, tag) in cidr_v6_entries {
        if is_persistable_manual_tag(*tag) {
            let addr = Ipv6Addr::from(key.data().addr);
            let target = RuleTarget::V6Cidr {
                addr,
                prefix: key.prefix_len() as u8,
            };
            rules.push((3, target, 0, 0));
        }
    }

    rules.sort_by_key(|(kind, target, port, proto)| (*kind, target.to_string(), *port, *proto));

    cfg.rules = rules
        .into_iter()
        .map(|(_, target, port, proto)| {
            let (advanced, webhooks) = meta.remove(&(target, port, proto)).unwrap_or_default();
            config::Rule {
                ip: target,
                port,
                proto: config::proto_to_str(proto),
                action: "drop".to_string(),
                advanced,
                webhooks,
            }
        })
        .collect();

    Ok(cfg)
}

/// Resolve the target YAML path for standalone `aegis-cli save`:
/// explicit `-f`/`--file` → `./aegis.yaml` if present → `/etc/aegis/aegis.yaml` if present → `aegis.yaml`.
pub fn resolve_save_file_path(
    explicit: Option<&str>,
    cwd_yaml_exists: bool,
    etc_yaml_exists: bool,
) -> String {
    if let Some(path) = explicit.map(str::trim).filter(|s| !s.is_empty()) {
        return path.to_string();
    }
    if cwd_yaml_exists {
        return "aegis.yaml".to_string();
    }
    if etc_yaml_exists {
        return "/etc/aegis/aegis.yaml".to_string();
    }
    "aegis.yaml".to_string()
}

/// Build the YAML config from IPv4 exact-match entries only.
pub fn build_saved_config(
    file: &str,
    entries: &[(FlowKey, u32)],
) -> anyhow::Result<config::Config> {
    build_saved_config_all(file, entries, &[], &[], &[])
}

pub fn handle_command<T>(
    blocklist: &mut HashMap<T, FlowKey, u32>,
    parts: Vec<&str>,
) -> Result<(), anyhow::Error>
where
    T: std::borrow::BorrowMut<MapData>,
{
    let mut maps = BlocklistMaps {
        v4: blocklist,
        v6: None::<&mut HashMap<MapData, FlowKeyIpv6, u32>>,
        cidr_v4: None::<&mut LpmTrie<MapData, LpmKeyIpv4, u32>>,
        cidr_v6: None::<&mut LpmTrie<MapData, LpmKeyIpv6, u32>>,
    };
    handle_command_all(&mut maps, parts)
}

pub fn handle_command_all<T1, T2, T3, T4>(
    maps: &mut BlocklistMaps<'_, T1, T2, T3, T4>,
    parts: Vec<&str>,
) -> Result<(), anyhow::Error>
where
    T1: std::borrow::BorrowMut<MapData>,
    T2: std::borrow::BorrowMut<MapData>,
    T3: std::borrow::BorrowMut<MapData>,
    T4: std::borrow::BorrowMut<MapData>,
{
    let cmd = parts[0];
    match cmd {
        "block" | "unblock" => {
            if parts.len() < 2 || parts.len() > 4 {
                anyhow::bail!("usage: {} <ip|cidr> [port|*] [proto|*]", cmd);
            }
            let parsed = config::parse_flow_rule_parts(
                parts[1],
                parts.get(2).copied(),
                parts.get(3).copied(),
            )?;
            let is_block = cmd == "block";
            match parsed.target {
                RuleTarget::V4Host(ip) => {
                    let key = parsed.to_v4_flow_key().expect("V4Host");
                    if is_block {
                        maps.v4.insert(key, BLOCK_TAG_DYNAMIC, 0)?;
                        println!(
                            "Blocked {} Port: {} Proto: {}",
                            ip, parsed.dst_port, parsed.proto
                        );
                    } else {
                        maps.v4.remove(&key).with_context(|| {
                            format!(
                                "rule not found for {} port {} proto {}",
                                ip, parsed.dst_port, parsed.proto
                            )
                        })?;
                        println!(
                            "Unblocked {} Port: {} Proto: {}",
                            ip, parsed.dst_port, parsed.proto
                        );
                    }
                }
                RuleTarget::V6Host(ip) => {
                    let v6_map = maps
                        .v6
                        .as_deref_mut()
                        .ok_or_else(|| anyhow::anyhow!("BLOCKLIST_IPV6 map unavailable"))?;
                    let key = parsed.to_v6_flow_key().expect("V6Host");
                    if is_block {
                        v6_map.insert(key, BLOCK_TAG_DYNAMIC, 0)?;
                        println!(
                            "Blocked {} Port: {} Proto: {}",
                            ip, parsed.dst_port, parsed.proto
                        );
                    } else {
                        v6_map.remove(&key).with_context(|| {
                            format!(
                                "rule not found for {} port {} proto {}",
                                ip, parsed.dst_port, parsed.proto
                            )
                        })?;
                        println!(
                            "Unblocked {} Port: {} Proto: {}",
                            ip, parsed.dst_port, parsed.proto
                        );
                    }
                }
                RuleTarget::V4Cidr { addr, prefix } => {
                    let cidr_map = maps
                        .cidr_v4
                        .as_deref_mut()
                        .ok_or_else(|| anyhow::anyhow!("MANUAL_CIDR_BLOCKLIST map unavailable"))?;
                    let key = Key::new(
                        u32::from(prefix),
                        LpmKeyIpv4 {
                            addr: addr.octets(),
                        },
                    );
                    if is_block {
                        cidr_map.insert(&key, BLOCK_TAG_DYNAMIC, 0)?;
                        println!("Blocked {}/{}", addr, prefix);
                    } else {
                        cidr_map
                            .remove(&key)
                            .with_context(|| format!("CIDR rule not found for {addr}/{prefix}"))?;
                        println!("Unblocked {}/{}", addr, prefix);
                    }
                }
                RuleTarget::V6Cidr { addr, prefix } => {
                    let cidr_map = maps.cidr_v6.as_deref_mut().ok_or_else(|| {
                        anyhow::anyhow!("MANUAL_CIDR_BLOCKLIST_IPV6 map unavailable")
                    })?;
                    let key = Key::new(
                        u32::from(prefix),
                        LpmKeyIpv6 {
                            addr: addr.octets(),
                        },
                    );
                    if is_block {
                        cidr_map.insert(&key, BLOCK_TAG_DYNAMIC, 0)?;
                        println!("Blocked {}/{}", addr, prefix);
                    } else {
                        cidr_map
                            .remove(&key)
                            .with_context(|| format!("CIDR rule not found for {addr}/{prefix}"))?;
                        println!("Unblocked {}/{}", addr, prefix);
                    }
                }
            }
        }
        "save" => {
            let file = parts.get(1).unwrap_or(&"aegis.yaml");
            let mut v4_entries = Vec::new();
            for item in maps.v4.iter() {
                v4_entries.push(item?);
            }
            let mut v6_entries = Vec::new();
            if let Some(ref v6_map) = maps.v6 {
                for item in v6_map.iter() {
                    v6_entries.push(item?);
                }
            }
            let mut cidr_v4_entries = Vec::new();
            if let Some(ref cidr_map) = maps.cidr_v4 {
                for item in cidr_map.iter() {
                    cidr_v4_entries.push(item?);
                }
            }
            let mut cidr_v6_entries = Vec::new();
            if let Some(ref cidr_map) = maps.cidr_v6 {
                for item in cidr_map.iter() {
                    cidr_v6_entries.push(item?);
                }
            }
            let cfg = build_saved_config_all(
                file,
                &v4_entries,
                &v6_entries,
                &cidr_v4_entries,
                &cidr_v6_entries,
            )?;
            cfg.save(file)?;
            println!("Saved rules to {}", file);
        }
        "list" => {
            println!("Active Rules:");
            println!(
                "{:<40} {:<6} {:<6} {:<6}",
                "Target", "Port", "Proto", "Action"
            );
            for item in maps.v4.iter() {
                match item {
                    Ok((key, _action)) => {
                        let ip = Ipv4Addr::from(u32::from_be(key.src_ip));
                        let proto = config::proto_to_str(key.proto);
                        println!("{:<40} {:<6} {:<6} DROP", ip, key.dst_port, proto);
                    }
                    Err(e) => println!("Error reading map: {}", e),
                }
            }
            if let Some(ref v6_map) = maps.v6 {
                for item in v6_map.iter() {
                    match item {
                        Ok((key, _action)) => {
                            let ip = Ipv6Addr::from(key.src_ip);
                            let proto = config::proto_to_str(key.proto);
                            println!("{:<40} {:<6} {:<6} DROP", ip, key.dst_port, proto);
                        }
                        Err(e) => println!("Error reading IPv6 map: {}", e),
                    }
                }
            }
            if let Some(ref cidr_map) = maps.cidr_v4 {
                for (key, _tag) in cidr_map.iter().flatten() {
                    let addr = Ipv4Addr::from(key.data().addr);
                    let target = format!("{}/{}", addr, key.prefix_len());
                    println!("{:<40} {:<6} {:<6} DROP", target, 0, "0");
                }
            }
            if let Some(ref cidr_map) = maps.cidr_v6 {
                for (key, _tag) in cidr_map.iter().flatten() {
                    let addr = Ipv6Addr::from(key.data().addr);
                    let target = format!("{}/{}", addr, key.prefix_len());
                    println!("{:<40} {:<6} {:<6} DROP", target, 0, "0");
                }
            }
        }
        "restore" => {
            let file = parts.get(1).unwrap_or(&"aegis.yaml");
            let cfg = config::Config::load(file)?;
            for rule in cfg.rules {
                if !rule.action.eq_ignore_ascii_case("drop") {
                    continue;
                }
                let proto = config::parse_proto_strict(&rule.proto)?;
                if rule.ip.is_cidr() && (rule.port != 0 || proto != 0) {
                    anyhow::bail!("CIDR target '{}' cannot specify port or proto", rule.ip);
                }
                match rule.ip {
                    RuleTarget::V4Host(ip) => {
                        let key = FlowKey {
                            src_ip: u32::from(ip).to_be(),
                            dst_port: rule.port,
                            proto,
                            _pad: 0,
                        };
                        maps.v4.insert(key, BLOCK_TAG_STATIC_YAML, 0)?;
                    }
                    RuleTarget::V6Host(ip) => {
                        let v6_map = maps
                            .v6
                            .as_deref_mut()
                            .ok_or_else(|| anyhow::anyhow!("BLOCKLIST_IPV6 map unavailable"))?;
                        let key = FlowKeyIpv6 {
                            src_ip: ip.octets(),
                            dst_port: rule.port,
                            proto,
                            _pad: 0,
                        };
                        v6_map.insert(key, BLOCK_TAG_STATIC_YAML, 0)?;
                    }
                    RuleTarget::V4Cidr { addr, prefix } => {
                        let cidr_map = maps.cidr_v4.as_deref_mut().ok_or_else(|| {
                            anyhow::anyhow!("MANUAL_CIDR_BLOCKLIST map unavailable")
                        })?;
                        let key = Key::new(
                            u32::from(prefix),
                            LpmKeyIpv4 {
                                addr: addr.octets(),
                            },
                        );
                        cidr_map.insert(&key, BLOCK_TAG_STATIC_YAML, 0)?;
                    }
                    RuleTarget::V6Cidr { addr, prefix } => {
                        let cidr_map = maps.cidr_v6.as_deref_mut().ok_or_else(|| {
                            anyhow::anyhow!("MANUAL_CIDR_BLOCKLIST_IPV6 map unavailable")
                        })?;
                        let key = Key::new(
                            u32::from(prefix),
                            LpmKeyIpv6 {
                                addr: addr.octets(),
                            },
                        );
                        cidr_map.insert(&key, BLOCK_TAG_STATIC_YAML, 0)?;
                    }
                }
                println!("Loaded rule: {} {} {}", rule.ip, rule.port, rule.proto);
            }
            println!("Restored configuration from {}", file);
        }
        _ => anyhow::bail!("unknown command: {}", cmd),
    }
    Ok(())
}

pub fn handle_allow_command(action: &AllowAction) -> anyhow::Result<()> {
    handle_allow_command_with_config(action, None)
}

pub fn handle_allow_command_with_config(
    action: &AllowAction,
    config_path: Option<&str>,
) -> anyhow::Result<()> {
    use crate::map_manager::{parse_allowlist_entry, ParsedCidr};

    // 1. Validate input strictly before touching config or maps (R1).
    let parsed = match action {
        AllowAction::Add { ip } | AllowAction::Remove { ip } => Some(parse_allowlist_entry(ip)?),
        AllowAction::List => None,
    };

    // 2. Load config strictly (R2/T06): never overwrite a broken config with defaults.
    let mut cfg = config::AegisConfig::load(config_path)?;
    let mut updated = false;

    match action {
        AllowAction::Add { ip } => {
            let ip_str = ip.trim().to_string();
            if !cfg.allowlist.ips.contains(&ip_str) {
                cfg.allowlist.ips.push(ip_str);
                updated = true;
                println!("✅ Added {} to config allowlist", ip.trim());
            } else {
                println!("ℹ️  {} already in config allowlist", ip.trim());
            }
        }
        AllowAction::Remove { ip } => {
            let ip_str = ip.trim();
            if let Some(pos) = cfg.allowlist.ips.iter().position(|x| x.trim() == ip_str) {
                cfg.allowlist.ips.remove(pos);
                updated = true;
                println!("✅ Removed {} from config allowlist", ip_str);
            } else {
                println!("ℹ️  {} not found in config allowlist", ip_str);
            }
        }
        AllowAction::List => {
            if cfg.allowlist.ips.is_empty() {
                println!("Allowlist is empty.");
            } else {
                println!("Allowed IPs/CIDRs (Config):");
                for ip in &cfg.allowlist.ips {
                    println!("  - {}", ip);
                }
            }
            return Ok(()); // List doesn't update map
        }
    }

    if updated {
        cfg.save(config_path)?;
        println!(
            "💾 Config saved to {}",
            config_path.unwrap_or("/etc/aegis/config.toml")
        );
    }

    // 3. Update runtime pinned LPM allowlist maps (Dynamic)
    let Some(entry) = parsed else {
        return Ok(());
    };
    let is_add = matches!(action, AllowAction::Add { .. });

    match entry {
        ParsedCidr::V4 { addr, prefix } => {
            let map_path = crate::map_manager::map_path("ALLOWLIST");
            if let Ok(md) = MapData::from_pin(&map_path) {
                let map = Map::LpmTrie(md);
                if let Ok(mut trie) = LpmTrie::<_, LpmKeyIpv4, u32>::try_from(map) {
                    let key = Key::new(
                        prefix,
                        LpmKeyIpv4 {
                            addr: addr.octets(),
                        },
                    );
                    if is_add {
                        trie.insert(&key, 0, 0)?;
                        println!("⚡ Runtime map updated (IPv4 {}/{} allowed)", addr, prefix);
                    } else {
                        trie.remove(&key)?;
                    }
                }
            }
        }
        ParsedCidr::V6 { addr, prefix } => {
            let map_path_v6 = crate::map_manager::map_path("ALLOWLIST_IPV6");
            if let Ok(md) = MapData::from_pin(map_path_v6) {
                let map = Map::LpmTrie(md);
                if let Ok(mut trie) = LpmTrie::<_, LpmKeyIpv6, u32>::try_from(map) {
                    let key = Key::new(
                        prefix,
                        LpmKeyIpv6 {
                            addr: addr.octets(),
                        },
                    );
                    if is_add {
                        trie.insert(&key, 0, 0)?;
                        println!("⚡ Runtime map updated (IPv6 {}/{} allowed)", addr, prefix);
                    } else {
                        trie.remove(&key)?;
                    }
                }
            }
        }
    }

    Ok(())
}

/// Aggregated status snapshot for a single active Aegis interface instance (T14).
#[derive(Debug, Clone)]
pub struct InstanceStatus {
    pub iface: String,
    pub pin_dir: std::path::PathBuf,
    pub stats: Stats,
    pub blocklist_count: u64,
}

fn read_instance_status(iface: &str, pin_dir: &std::path::Path) -> anyhow::Result<InstanceStatus> {
    use aya::maps::PerCpuArray;

    let map_path = pin_dir.join("STATS");
    let map = aya::maps::MapData::from_pin(&map_path)
        .map(aya::maps::Map::PerCpuArray)
        .map_err(|e| {
            anyhow::anyhow!(
                "Aegis instance '{}' not running (STATS map unavailable at {}): {}",
                iface,
                map_path.display(),
                e
            )
        })?;
    let array = PerCpuArray::<_, Stats>::try_from(map)
        .map_err(|e| anyhow::anyhow!("Failed into PerCpuArray: {}", e))?;

    let mut total = Stats::default();
    if let Ok(values) = array.get(&0, 0) {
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
    }

    let block_path = pin_dir.join("BLOCKLIST");
    let mut block_count = if let Ok(md) = aya::maps::MapData::from_pin(block_path) {
        let map = aya::maps::Map::HashMap(md);
        if let Ok(hm) = HashMap::<_, aegis_common::FlowKey, u32>::try_from(map) {
            hm.keys().count() as u64
        } else {
            0
        }
    } else {
        0
    };
    let block_v6_path = pin_dir.join("BLOCKLIST_IPV6");
    if let Ok(md) = aya::maps::MapData::from_pin(block_v6_path) {
        let map = aya::maps::Map::HashMap(md);
        if let Ok(hm) = HashMap::<_, aegis_common::FlowKeyIpv6, u32>::try_from(map) {
            block_count += hm.keys().count() as u64;
        }
    }

    Ok(InstanceStatus {
        iface: iface.to_string(),
        pin_dir: pin_dir.to_path_buf(),
        stats: total,
        blocklist_count: block_count,
    })
}

/// Collect status for either an explicit interface or all discovered active instances (T14).
pub fn collect_status_in_root(
    pin_base: &std::path::Path,
    explicit_iface: Option<&str>,
) -> anyhow::Result<Vec<InstanceStatus>> {
    let abi_dir = format!("abi-v{}", aegis_common::MAP_ABI_VERSION);
    let targets: Vec<(String, std::path::PathBuf)> = if let Some(iface) = explicit_iface {
        vec![(iface.to_string(), pin_base.join(iface).join(&abi_dir))]
    } else if pin_base == std::path::Path::new(crate::map_manager::PIN_ROOT)
        && std::env::var_os(crate::map_manager::INSTANCE_ENV).is_some()
    {
        let id = crate::map_manager::current_instance_id()?;
        let pin_dir = crate::map_manager::resolve_pin_dir_for_instance(&id);
        vec![(id, pin_dir)]
    } else {
        let found = crate::map_manager::discover_active_instances_in(pin_base)?;
        if found.is_empty() {
            anyhow::bail!(
                "Aegis is not running: no active instances found under {} (ABI v{}). \
                 Pass -i <iface> to query a specific interface.",
                pin_base.display(),
                aegis_common::MAP_ABI_VERSION
            );
        }
        found
    };

    let mut statuses = Vec::with_capacity(targets.len());
    for (iface, pin_dir) in targets {
        statuses.push(read_instance_status(&iface, &pin_dir)?);
    }
    Ok(statuses)
}

pub fn handle_status_command(explicit_iface: Option<&str>) -> anyhow::Result<()> {
    let statuses = collect_status_in_root(
        std::path::Path::new(crate::map_manager::PIN_ROOT),
        explicit_iface,
    )?;

    for (idx, st) in statuses.iter().enumerate() {
        if idx > 0 {
            println!();
        }
        let total = &st.stats;
        println!("🔥 Aegis Firewall Status 🔥");
        println!("---------------------------");
        println!("Interface:       {}", st.iface);
        println!("Pin Dir:         {}", st.pin_dir.display());
        println!("Packets Seen:    {}", total.pkts_seen);
        println!("Packets Dropped: {}", total.pkts_drop);
        println!("Packets Passed:  {}", total.pkts_pass);
        println!("IPv6 Seen:       {}", total.ipv6_seen);
        println!("IPv6 Dropped:    {}", total.ipv6_drop);
        println!("IPv6 Passed:     {}", total.ipv6_pass);
        println!("Blocklist Size:  {}", st.blocklist_count);
        println!("Manual Blocks:   {}", total.block_manual);
        println!("CIDR Blocks:     {}", total.block_cidr);
        println!("Port Scans:      {}", total.portscan_hits);
        println!(
            "Events (OK/Fail): {}/{}",
            total.events_ok, total.events_fail
        );
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::IpAddr;

    const NON_STATIC_TAG_EXTERNAL: u32 = 3;

    fn temp_path(name: &str) -> String {
        std::env::temp_dir()
            .join(format!("aegis_t06_{}_{}", name, std::process::id()))
            .to_string_lossy()
            .to_string()
    }

    #[test]
    fn test_build_saved_config_preserves_sections_and_operator_blocks_excludes_external() {
        let path = temp_path("save_preserve.yaml");
        let existing = config::Config {
            rules: vec![config::Rule {
                ip: RuleTarget::V4Host(Ipv4Addr::new(198, 51, 100, 10)),
                port: 22,
                proto: "tcp".to_string(),
                action: "drop".to_string(),
                advanced: config::AdvancedConfig {
                    allow_all: false,
                    rate_limit: Some(42),
                },
                webhooks: config::WebhooksConfig::default(),
            }],
            egress_rules: vec![config::EgressRule {
                ip: IpAddr::V4(Ipv4Addr::new(203, 0, 113, 5)),
                action: "drop".to_string(),
            }],
            egress_cidrs: vec![config::EgressCidrRule {
                cidr: "203.0.113.0/24".to_string(),
                action: "drop".to_string(),
            }],
            remote_log: Some("10.0.0.5:514".to_string()),
            blocked_countries: vec!["ZZ".to_string()],
        };
        existing.save(&path).unwrap();

        let entries = vec![
            (
                FlowKey {
                    src_ip: u32::from(Ipv4Addr::new(198, 51, 100, 10)).to_be(),
                    dst_port: 22,
                    proto: 6,
                    _pad: 0,
                },
                BLOCK_TAG_STATIC_YAML,
            ),
            (
                FlowKey {
                    src_ip: u32::from(Ipv4Addr::new(198, 51, 100, 11)).to_be(),
                    dst_port: 0,
                    proto: 0,
                    _pad: 0,
                },
                BLOCK_TAG_DYNAMIC,
            ),
            (
                FlowKey {
                    src_ip: u32::from(Ipv4Addr::new(198, 51, 100, 12)).to_be(),
                    dst_port: 0,
                    proto: 0,
                    _pad: 0,
                },
                NON_STATIC_TAG_EXTERNAL,
            ),
        ];

        let saved = build_saved_config(&path, &entries).unwrap();
        let _ = std::fs::remove_file(&path);

        assert_eq!(saved.rules.len(), 2);
        assert_eq!(saved.rules[0].ip, Ipv4Addr::new(198, 51, 100, 10));
        assert_eq!(saved.rules[0].advanced.rate_limit, Some(42));
        assert_eq!(saved.rules[1].ip, Ipv4Addr::new(198, 51, 100, 11));
        assert_eq!(saved.egress_rules.len(), 1);
        assert_eq!(saved.egress_cidrs.len(), 1);
        assert_eq!(saved.remote_log.as_deref(), Some("10.0.0.5:514"));
        assert_eq!(saved.blocked_countries, vec!["ZZ".to_string()]);
    }

    #[test]
    fn test_build_saved_config_refuses_malformed_existing_yaml() {
        let path = temp_path("save_broken.yaml");
        let raw = "rules: [broken_yaml\n";
        std::fs::write(&path, raw).unwrap();
        let res = build_saved_config(&path, &[]);
        let after = std::fs::read_to_string(&path).unwrap();
        let _ = std::fs::remove_file(&path);

        assert!(res.is_err());
        assert_eq!(after, raw);
    }

    #[test]
    fn test_allow_add_refuses_broken_toml_without_overwriting() {
        for (label, raw) in [
            ("broken", "[modules\nport_scan = bad\n"),
            ("unknown", "interface = \"eth0\"\nbogus = 1\n"),
        ] {
            let path = temp_path(&format!("allow_{label}.toml"));
            std::fs::write(&path, raw).unwrap();
            let res = handle_allow_command_with_config(
                &AllowAction::Add {
                    ip: "10.0.0.1".to_string(),
                },
                Some(&path),
            );
            let after = std::fs::read_to_string(&path).unwrap();
            let _ = std::fs::remove_file(&path);

            assert!(res.is_err(), "expected error for {label} TOML");
            assert_eq!(after, raw, "{label} TOML must not be overwritten");
        }
    }

    #[test]
    fn test_allow_add_preserves_valid_toml_fields() {
        let path = temp_path("allow_valid.toml");
        let raw = "interface = \"eth7\"\n\n[modules]\nport_scan = false\n";
        std::fs::write(&path, raw).unwrap();
        handle_allow_command_with_config(
            &AllowAction::Add {
                ip: "10.0.0.1".to_string(),
            },
            Some(&path),
        )
        .unwrap();
        let reloaded = config::AegisConfig::load_strict(Some(&path)).unwrap();
        let _ = std::fs::remove_file(&path);

        assert_eq!(reloaded.interface, "eth7");
        assert!(!reloaded.modules.port_scan);
        assert_eq!(reloaded.allowlist.ips, vec!["10.0.0.1".to_string()]);
    }

    #[test]
    fn test_build_saved_config_all_includes_v6_and_manual_cidrs_and_excludes_feeds() {
        let path = temp_path("save_dual_stack.yaml");
        let v6_host: Ipv6Addr = "2001:db8:dead::10".parse().unwrap();
        let v4_cidr = Key::new(
            24,
            LpmKeyIpv4 {
                addr: [198, 51, 100, 0],
            },
        );
        let v4_dyn = Key::new(
            24,
            LpmKeyIpv4 {
                addr: [203, 0, 113, 0],
            },
        );
        let v4_external = Key::new(
            24,
            LpmKeyIpv4 {
                addr: [192, 0, 2, 0],
            },
        );
        let v6_cidr = Key::new(
            48,
            LpmKeyIpv6 {
                addr: "2001:db8:beef::".parse::<Ipv6Addr>().unwrap().octets(),
            },
        );
        let v6_dyn = Key::new(
            48,
            LpmKeyIpv6 {
                addr: "2001:db8:d1a1::".parse::<Ipv6Addr>().unwrap().octets(),
            },
        );
        let v6_external = Key::new(
            48,
            LpmKeyIpv6 {
                addr: "2001:db8:e110::".parse::<Ipv6Addr>().unwrap().octets(),
            },
        );
        let saved = build_saved_config_all(
            &path,
            &[],
            &[(
                FlowKeyIpv6 {
                    src_ip: v6_host.octets(),
                    dst_port: 22,
                    proto: 6,
                    _pad: 0,
                },
                BLOCK_TAG_STATIC_YAML,
            )],
            &[
                (v4_cidr, BLOCK_TAG_STATIC_YAML),
                (v4_dyn, BLOCK_TAG_DYNAMIC),
                (v4_external, NON_STATIC_TAG_EXTERNAL),
            ],
            &[
                (v6_cidr, BLOCK_TAG_STATIC_YAML),
                (v6_dyn, BLOCK_TAG_DYNAMIC),
                (v6_external, NON_STATIC_TAG_EXTERNAL),
            ],
        )
        .unwrap();

        assert_eq!(saved.rules.len(), 5);
        assert_eq!(saved.rules[0].ip, "2001:db8:dead::10");
        assert_eq!(saved.rules[1].ip, "198.51.100.0/24");
        assert_eq!(saved.rules[2].ip, "203.0.113.0/24");
        assert_eq!(saved.rules[3].ip, "2001:db8:beef::/48");
        assert_eq!(saved.rules[4].ip, "2001:db8:d1a1::/48");
    }

    #[test]
    fn test_resolve_save_file_path() {
        assert_eq!(
            resolve_save_file_path(Some("/tmp/custom.yaml"), true, true),
            "/tmp/custom.yaml"
        );
        assert_eq!(resolve_save_file_path(None, true, true), "aegis.yaml");
        assert_eq!(
            resolve_save_file_path(None, false, true),
            "/etc/aegis/aegis.yaml"
        );
        assert_eq!(resolve_save_file_path(None, false, false), "aegis.yaml");
    }
}

#[cfg(test)]
mod save_regressions {
    use super::*;

    /// `block X` followed by `save` must either persist X or fail loudly.
    #[test]
    fn save_persists_operator_blocks() {
        let path = std::env::temp_dir().join(format!("aegis-save-{}.yaml", std::process::id()));
        std::fs::write(&path, "rules: []\n").unwrap();
        let key = FlowKey {
            src_ip: u32::from(Ipv4Addr::new(203, 0, 113, 10)).to_be(),
            dst_port: 0,
            proto: 0,
            _pad: 0,
        };
        let cfg = build_saved_config(path.to_str().unwrap(), &[(key, BLOCK_TAG_DYNAMIC)]).unwrap();
        let _ = std::fs::remove_file(&path);
        assert_eq!(cfg.rules.len(), 1, "runtime block was not saved");
    }
}
