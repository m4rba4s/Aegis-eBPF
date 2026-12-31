use crate::config;
use aegis_common::{FlowKey, LpmKeyIpv4, LpmKeyIpv6, Stats};
use aya::maps::lpm_trie::{Key, LpmTrie};
use aya::maps::{HashMap, Map, MapData};
use clap::Subcommand;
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
/// NOTE (T06 baseline): currently propagates `handle_command` errors via `?`.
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
    handle_command(blocklist, parts)?;
    Ok(ReplOutcome::Handled)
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
            if let Some(ip_str) = parts.get(1) {
                if let Ok(ip) = ip_str.parse::<Ipv4Addr>() {
                    let port = parts
                        .get(2)
                        .and_then(|s| s.parse::<u16>().ok())
                        .unwrap_or(0);
                    let proto = parts.get(3).and_then(|s| s.parse::<u8>().ok()).unwrap_or(0);

                    let key = FlowKey {
                        src_ip: u32::from(ip).to_be(), // Network Byte Order
                        dst_port: port,                // Host Byte Order
                        proto,
                        _pad: 0,
                    };

                    if cmd == "block" {
                        blocklist.insert(key, 2, 0)?; // 2 = XDP_DROP
                        println!("Blocked {} Port: {} Proto: {}", ip, port, proto);
                    } else {
                        blocklist.remove(&key)?;
                        println!("Unblocked {} Port: {} Proto: {}", ip, port, proto);
                    }
                } else {
                    println!("Invalid IP");
                }
            }
        }
        "save" => {
            let file = parts.get(1).unwrap_or(&"aegis.yaml");
            let mut rules = Vec::new();
            // Iterate over map
            for item in blocklist.iter() {
                let (key, _action) = item?;
                rules.push(config::Rule {
                    ip: Ipv4Addr::from(u32::from_be(key.src_ip)),
                    port: key.dst_port,
                    proto: config::proto_to_str(key.proto),
                    action: "drop".to_string(),
                    advanced: config::AdvancedConfig::default(),
                    webhooks: config::WebhooksConfig::default(),
                });
            }
            let cfg = config::Config {
                rules,
                egress_rules: vec![],
                egress_cidrs: vec![],
                remote_log: None,
                blocked_countries: vec![],
            };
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
            match config::Config::load(file) {
                Ok(cfg) => {
                    // Strategy: Insert new rules.
                    // Ideally we should clear old ones, but HashMap doesn't support clear().
                    // We would need to iterate and delete.
                    // For now, let's just Upsert.
                    for rule in cfg.rules {
                        let key = FlowKey {
                            src_ip: u32::from(rule.ip).to_be(),
                            dst_port: rule.port,
                            proto: config::parse_proto(&rule.proto),
                            _pad: 0,
                        };
                        blocklist.insert(key, 2, 0)?;
                        println!("Loaded rule: {} {} {}", rule.ip, rule.port, rule.proto);
                    }
                    println!("Restored configuration from {}", file);
                }
                Err(e) => println!("Failed to load config: {}", e),
            }
        }
        _ => println!("Unknown command"),
    }
    Ok(())
}

pub fn handle_allow_command(action: &AllowAction) -> anyhow::Result<()> {
    use crate::map_manager::{parse_allowlist_entry, ParsedCidr};

    // 1. Validate input strictly before touching config or maps (R1).
    let parsed = match action {
        AllowAction::Add { ip } | AllowAction::Remove { ip } => Some(parse_allowlist_entry(ip)?),
        AllowAction::List => None,
    };

    // 2. Update config file (Persistent)
    let mut cfg = config::AegisConfig::load(None);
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
        if let Err(e) = cfg.save(None) {
            eprintln!("❌ Failed to save config: {}", e);
        } else {
            println!("💾 Config saved to /etc/aegis/config.toml");
        }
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
