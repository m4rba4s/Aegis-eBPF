use crate::config;
use crate::map_manager::{BLOCK_TAG_DYNAMIC, BLOCK_TAG_STATIC_YAML};
use aegis_common::{FlowKey, LpmKeyIpv4, LpmKeyIpv6, Stats};
use anyhow::Context;
use aya::maps::lpm_trie::{Key, LpmTrie};
use aya::maps::{HashMap, Map, MapData};
use clap::Subcommand;
use std::collections::HashMap as StdHashMap;
use std::net::Ipv4Addr;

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

/// Execute one interactive REPL line using the exact production handler.
/// Command errors are reported without terminating the process or detaching eBPF programs.
pub fn execute_repl_line<T>(
    blocklist: &mut HashMap<T, FlowKey, u32>,
    line: &str,
) -> Result<ReplOutcome, anyhow::Error>
where
    T: std::borrow::BorrowMut<MapData>,
{
    let parts: Vec<&str> = line.split_whitespace().collect();
    if parts.is_empty() {
        return Ok(ReplOutcome::Empty);
    }
    match handle_command(blocklist, parts) {
        Ok(()) => Ok(ReplOutcome::Handled),
        Err(e) => {
            eprintln!("❌ Command error: {e}");
            Ok(ReplOutcome::CommandError(e.to_string()))
        }
    }
}

/// Build the YAML config to persist on `save`: preserves non-ingress sections
/// from an existing file (failing if it is malformed) and saves only static YAML
/// rules (`BLOCK_TAG_STATIC_YAML`), never promoting dynamic or fleet bans.
pub fn build_saved_config(
    file: &str,
    entries: &[(FlowKey, u32)],
) -> anyhow::Result<config::Config> {
    let mut cfg = config::load_startup_rules_config(file)?;
    let mut meta: StdHashMap<
        (Ipv4Addr, u16, u8),
        (config::AdvancedConfig, config::WebhooksConfig),
    > = StdHashMap::new();
    for rule in cfg.rules.drain(..) {
        let proto = config::parse_proto_strict(&rule.proto)?;
        meta.insert((rule.ip, rule.port, proto), (rule.advanced, rule.webhooks));
    }

    let mut static_entries: Vec<(Ipv4Addr, u16, u8)> = entries
        .iter()
        .filter(|(_, tag)| *tag == BLOCK_TAG_STATIC_YAML)
        .map(|(key, _)| {
            (
                Ipv4Addr::from(u32::from_be(key.src_ip)),
                key.dst_port,
                key.proto,
            )
        })
        .collect();
    static_entries.sort_by_key(|(ip, port, proto)| (u32::from(*ip), *port, *proto));

    cfg.rules = static_entries
        .into_iter()
        .map(|(ip, port, proto)| {
            let (advanced, webhooks) = meta.remove(&(ip, port, proto)).unwrap_or_default();
            config::Rule {
                ip,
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

pub fn handle_command<T>(
    blocklist: &mut HashMap<T, FlowKey, u32>,
    parts: Vec<&str>,
) -> Result<(), anyhow::Error>
where
    T: std::borrow::BorrowMut<MapData>,
{
    let cmd = parts[0];
    match cmd {
        "block" | "unblock" => {
            if parts.len() < 2 || parts.len() > 4 {
                anyhow::bail!("usage: {} <ip> [port|*] [proto|*]", cmd);
            }
            let parsed = config::parse_flow_rule_parts(
                parts[1],
                parts.get(2).copied(),
                parts.get(3).copied(),
            )?;
            let key = parsed.to_flow_key();

            if cmd == "block" {
                blocklist.insert(key, BLOCK_TAG_DYNAMIC, 0)?;
                println!(
                    "Blocked {} Port: {} Proto: {}",
                    parsed.ip, parsed.dst_port, parsed.proto
                );
            } else {
                blocklist.remove(&key).with_context(|| {
                    format!(
                        "rule not found for {} port {} proto {}",
                        parsed.ip, parsed.dst_port, parsed.proto
                    )
                })?;
                println!(
                    "Unblocked {} Port: {} Proto: {}",
                    parsed.ip, parsed.dst_port, parsed.proto
                );
            }
        }
        "save" => {
            let file = parts.get(1).unwrap_or(&"aegis.yaml");
            let mut entries = Vec::new();
            for item in blocklist.iter() {
                entries.push(item?);
            }
            let cfg = build_saved_config(file, &entries)?;
            cfg.save(file)?;
            println!("Saved rules to {}", file);
        }
        "list" => {
            println!("Active Rules:");
            println!("{:<16} {:<6} {:<6} {:<6}", "IP", "Port", "Proto", "Action");
            for item in blocklist.iter() {
                match item {
                    Ok((key, _action)) => {
                        let ip = Ipv4Addr::from(u32::from_be(key.src_ip));
                        let port = key.dst_port;
                        let proto = config::proto_to_str(key.proto);
                        println!("{:<16} {:<6} {:<6} DROP", ip, port, proto);
                    }
                    Err(e) => println!("Error reading map: {}", e),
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
                let key = config::ParsedFlowRule {
                    ip: rule.ip,
                    dst_port: rule.port,
                    proto,
                }
                .to_flow_key();
                blocklist.insert(key, BLOCK_TAG_STATIC_YAML, 0)?;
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

pub fn handle_status_command() -> anyhow::Result<()> {
    // 1. Read STATS map (pinned)
    let map_path = crate::map_manager::map_path("STATS");
    use aya::maps::PerCpuArray;

    // Load map from path
    let map = match aya::maps::MapData::from_pin(&map_path) {
        Ok(md) => aya::maps::Map::PerCpuArray(md),
        Err(_) => {
            println!(
                "❌ Aegis is not running (maps not found at {})",
                map_path.display()
            );
            return Ok(());
        }
    };
    let array = PerCpuArray::<_, Stats>::try_from(map)
        .map_err(|e| anyhow::anyhow!("Failed into PerCpuArray: {}", e))?;

    // Aggregate stats
    let mut total = Stats::default();

    // Get values at index 0 from the PERCPU_ARRAY.
    // This returns a collection of values, one for each CPU.
    if let Ok(values) = array.get(&0, 0) {
        for stat in values.iter() {
            total.pkts_seen += stat.pkts_seen;
            total.pkts_drop += stat.pkts_drop;
            total.pkts_pass += stat.pkts_pass;
            total.events_ok += stat.events_ok;
            total.events_fail += stat.events_fail;
            total.block_manual += stat.block_manual;
            total.block_cidr += stat.block_cidr;
            total.portscan_hits += stat.portscan_hits;
            total.conntrack_hits += stat.conntrack_hits;
        }
    }

    // 2. Read BLOCKLIST count
    let block_path = crate::map_manager::map_path("BLOCKLIST");
    let block_count = if let Ok(md) = aya::maps::MapData::from_pin(block_path) {
        let map = aya::maps::Map::HashMap(md);
        if let Ok(hm) = HashMap::<_, aegis_common::FlowKey, u32>::try_from(map) {
            hm.keys().count()
        } else {
            0
        }
    } else {
        0
    };

    // 3. Display
    println!("🔥 Aegis Firewall Status 🔥");
    println!("---------------------------");
    println!("Packets Seen:    {}", total.pkts_seen);
    println!("Packets Dropped: {}", total.pkts_drop);
    println!("Packets Passed:  {}", total.pkts_pass);
    println!("Blocklist Size:  {}", block_count);
    println!("Manual Blocks:   {}", total.block_manual);
    println!("CIDR Blocks:     {}", total.block_cidr);
    println!("Port Scans:      {}", total.portscan_hits);
    println!("Conntrack Hits:  {}", total.conntrack_hits);
    println!(
        "Events (OK/Fail): {}/{}",
        total.events_ok, total.events_fail
    );

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::map_manager::BLOCK_TAG_FLEET;
    use std::net::IpAddr;

    fn temp_path(name: &str) -> String {
        std::env::temp_dir()
            .join(format!("aegis_t06_{}_{}", name, std::process::id()))
            .to_string_lossy()
            .to_string()
    }

    #[test]
    fn test_build_saved_config_preserves_sections_and_excludes_dynamic_and_fleet() {
        let path = temp_path("save_preserve.yaml");
        let existing = config::Config {
            rules: vec![config::Rule {
                ip: Ipv4Addr::new(198, 51, 100, 10),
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
                BLOCK_TAG_FLEET,
            ),
        ];

        let saved = build_saved_config(&path, &entries).unwrap();
        let _ = std::fs::remove_file(&path);

        assert_eq!(saved.rules.len(), 1);
        assert_eq!(saved.rules[0].ip, Ipv4Addr::new(198, 51, 100, 10));
        assert_eq!(saved.rules[0].advanced.rate_limit, Some(42));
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
}
