//! Config Hot-Reload for Aegis eBPF Firewall
//!
//! Watches the active `config.toml` (honoring `AEGIS_CONFIG`) and `aegis.yaml` for changes.
//! On change: re-parses config, validates strictly before mutating any map, and applies
//! using pre-opened BPF handles:
//!   - Module/policy toggles → BPF CONFIG map updates (zero downtime, rollback on failure)
//!   - Allowlist entries → diff-based BPF ALLOWLIST / ALLOWLIST_IPV6 updates
//!   - Ingress & egress rules/CIDRs → diff-based updates (preserves dynamic CLI/API bans)
//!
//! Uses tokio filesystem polling (portable across Linux kernels).

use aegis_common::{FlowKey, FlowKeyIpv6, LpmKeyIpv4, LpmKeyIpv6};
use aya::maps::lpm_trie::Key;
use std::collections::HashSet;
use std::net::IpAddr;
use std::path::Path;
use std::time::Duration;
use tokio::time;
use tracing::{error, info, warn};

use crate::config::{AegisConfig, RuleTarget};
use crate::map_manager::{
    parse_allowlist_entry, parse_egress_cidr, AllowlistMap, AllowlistV6Map, BlocklistMap,
    BlocklistV6Map, ConfigMap, EgressBlocklistMap, EgressBlocklistV6Map, ManualCidrBlocklistMap,
    ManualCidrBlocklistV6Map, ParsedCidr, BLOCK_TAG_STATIC_YAML,
};

/// Interval between filesystem polls (seconds)
const POLL_INTERVAL_SECS: u64 = 5;

/// Pre-opened BPF map handles updated by config hot-reload.
#[derive(Clone)]
pub struct HotReloadHandles {
    pub config: ConfigMap,
    pub allowlist_v4: Option<AllowlistMap>,
    pub allowlist_v6: Option<AllowlistV6Map>,
    pub blocklist_v4: BlocklistMap,
    pub blocklist_v6: BlocklistV6Map,
    pub manual_cidr_v4: Option<ManualCidrBlocklistMap>,
    pub manual_cidr_v6: Option<ManualCidrBlocklistV6Map>,
    pub egress_v4: Option<EgressBlocklistMap>,
    pub egress_v6: Option<EgressBlocklistV6Map>,
    pub egress_manual_cidr_v4: Option<ManualCidrBlocklistMap>,
    pub egress_manual_cidr_v6: Option<ManualCidrBlocklistV6Map>,
}

/// Spawn the config hot-reload watcher as a background tokio task.
pub fn spawn_config_watcher(toml_path: &str, yaml_path: &str, handles: HotReloadHandles) {
    if std::env::var("AEGIS_ENABLE_HOT_RELOAD").ok().as_deref() != Some("1") {
        info!("hot reload disabled by default; set AEGIS_ENABLE_HOT_RELOAD=1 to enable");
        return;
    }
    let toml_path = toml_path.to_string();
    let yaml_path = yaml_path.to_string();

    info!(
        toml = %toml_path,
        yaml = %yaml_path,
        "🔄 Config hot-reload watcher active (poll {}s)",
        POLL_INTERVAL_SECS
    );

    tokio::spawn(async move {
        let mut last_toml_modified = get_modified(&toml_path);
        let mut last_yaml_modified = get_modified(&yaml_path);

        let mut interval = time::interval(Duration::from_secs(POLL_INTERVAL_SECS));

        loop {
            interval.tick().await;

            // Check TOML config
            let current_toml = get_modified(&toml_path);
            if current_toml != last_toml_modified {
                info!(path = %toml_path, "config change detected — reloading");
                last_toml_modified = current_toml;
                if let Err(e) = apply_toml_config(&toml_path, &handles) {
                    error!(error = %e, "TOML reload rejected; preserving last-known-good policy");
                }
            }

            // Check YAML rules
            let current_yaml = get_modified(&yaml_path);
            if current_yaml != last_yaml_modified {
                info!(path = %yaml_path, "rules change detected — reloading");
                last_yaml_modified = current_yaml;
                if let Err(e) = apply_yaml_rules_all(&yaml_path, &handles) {
                    error!(error = %e, "YAML reload rejected; preserving last-known-good policy");
                }
            }
        }
    });
}

/// Get file modification timestamp (returns 0 if file doesn't exist)
fn get_modified(path: &str) -> u64 {
    Path::new(path)
        .metadata()
        .ok()
        .and_then(|m| m.modified().ok())
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Compute `(to_insert, to_remove)` for diff-based set reloads (e.g. allowlists).
pub fn compute_set_diff<T: Copy + Eq + std::hash::Hash>(
    existing: &[T],
    desired: &[T],
) -> (Vec<T>, Vec<T>) {
    let existing_set: HashSet<T> = existing.iter().copied().collect();
    let desired_set: HashSet<T> = desired.iter().copied().collect();
    let mut seen_insert = HashSet::new();
    let to_insert: Vec<T> = desired
        .iter()
        .copied()
        .filter(|item| !existing_set.contains(item) && seen_insert.insert(*item))
        .collect();
    let mut seen_remove = HashSet::new();
    let to_remove: Vec<T> = existing
        .iter()
        .copied()
        .filter(|item| !desired_set.contains(item) && seen_remove.insert(*item))
        .collect();
    (to_insert, to_remove)
}

/// Apply TOML config changes (modules, policy, and allowlists) to pre-opened BPF maps
/// with strict pre-validation and rollback on error.
fn apply_toml_config(path: &str, handles: &HotReloadHandles) -> anyhow::Result<()> {
    let cfg = AegisConfig::load_strict(Some(path))?;

    // Validate all allowlist entries before mutating any BPF map (R2).
    let mut desired_allow_v4: Vec<([u8; 4], u32)> = Vec::new();
    let mut desired_allow_v6: Vec<([u8; 16], u32)> = Vec::new();
    for entry_str in &cfg.allowlist.ips {
        match parse_allowlist_entry(entry_str)? {
            ParsedCidr::V4 { addr, prefix } => desired_allow_v4.push((addr.octets(), prefix)),
            ParsedCidr::V6 { addr, prefix } => desired_allow_v6.push((addr.octets(), prefix)),
        }
    }

    use aegis_common::{
        CFG_DROP_FRAGMENTS, CFG_DROP_IPV4_OPTIONS, CFG_DROP_UNKNOWN_IPV6_NEXTHDR, CFG_ENTROPY,
        CFG_PORT_SCAN, CFG_RATE_LIMIT, CFG_SCAN_DETECT, CFG_THREAT_FEEDS, CFG_VERBOSE,
    };

    let mut hm = handles
        .config
        .lock()
        .map_err(|_| anyhow::anyhow!("CONFIG map mutex poisoned"))?;

    // Snapshot the current state before any mutation so a failed reload can
    // restore the prior policy instead of leaving a partially applied update.
    let snapshot: Vec<(u32, u32)> = hm.iter().filter_map(|result| result.ok()).collect();

    let toggles: [(u32, bool); 9] = [
        (CFG_PORT_SCAN, cfg.modules.port_scan),
        (CFG_RATE_LIMIT, cfg.modules.rate_limit),
        (CFG_THREAT_FEEDS, cfg.modules.threat_feeds),
        (CFG_SCAN_DETECT, cfg.modules.scan_detect),
        (CFG_VERBOSE, cfg.modules.verbose),
        (CFG_ENTROPY, cfg.modules.entropy),
        (CFG_DROP_FRAGMENTS, cfg.policy.drop_fragments),
        (CFG_DROP_IPV4_OPTIONS, cfg.policy.drop_ipv4_options),
        (
            CFG_DROP_UNKNOWN_IPV6_NEXTHDR,
            cfg.policy.drop_unknown_ipv6_next_header,
        ),
    ];

    let mut updated = 0u32;
    for (key, enabled) in toggles {
        let val = if enabled { 1u32 } else { 0u32 };
        if let Err(e) = hm.insert(key, val, 0) {
            for (restore_key, restore_val) in snapshot.iter().copied() {
                let _ = hm.insert(restore_key, restore_val, 0);
            }
            return Err(e.into());
        }
        updated += 1;
    }
    drop(hm);

    if let Some(ref arc) = handles.allowlist_v4 {
        let mut trie = arc
            .lock()
            .map_err(|_| anyhow::anyhow!("ALLOWLIST map mutex poisoned"))?;
        let existing: Vec<([u8; 4], u32)> = trie
            .iter()
            .filter_map(|r| r.ok())
            .map(|(k, _)| (k.data().addr, k.prefix_len()))
            .collect();
        let (to_insert, to_remove) = compute_set_diff(&existing, &desired_allow_v4);
        let mut inserted: Vec<Key<LpmKeyIpv4>> = Vec::with_capacity(to_insert.len());
        for (addr, prefix) in to_insert {
            let key = Key::new(prefix, LpmKeyIpv4 { addr });
            if let Err(e) = trie.insert(&key, 0u32, 0) {
                for k in inserted.iter().rev() {
                    let _ = trie.remove(k);
                }
                return Err(e.into());
            }
            inserted.push(key);
        }
        for (addr, prefix) in to_remove {
            let key = Key::new(prefix, LpmKeyIpv4 { addr });
            let _ = trie.remove(&key);
        }
    }

    if let Some(ref arc) = handles.allowlist_v6 {
        let mut trie = arc
            .lock()
            .map_err(|_| anyhow::anyhow!("ALLOWLIST_IPV6 map mutex poisoned"))?;
        let existing: Vec<([u8; 16], u32)> = trie
            .iter()
            .filter_map(|r| r.ok())
            .map(|(k, _)| (k.data().addr, k.prefix_len()))
            .collect();
        let (to_insert, to_remove) = compute_set_diff(&existing, &desired_allow_v6);
        let mut inserted: Vec<Key<LpmKeyIpv6>> = Vec::with_capacity(to_insert.len());
        for (addr, prefix) in to_insert {
            let key = Key::new(prefix, LpmKeyIpv6 { addr });
            if let Err(e) = trie.insert(&key, 0u32, 0) {
                for k in inserted.iter().rev() {
                    let _ = trie.remove(k);
                }
                return Err(e.into());
            }
            inserted.push(key);
        }
        for (addr, prefix) in to_remove {
            let key = Key::new(prefix, LpmKeyIpv6 { addr });
            let _ = trie.remove(&key);
        }
    }

    info!(
        updated = updated,
        allow_v4 = desired_allow_v4.len(),
        allow_v6 = desired_allow_v6.len(),
        "BPF CONFIG and ALLOWLIST maps reloaded"
    );
    Ok(())
}

fn flow_key_id(k: &FlowKey) -> (u32, u16, u8) {
    (k.src_ip, k.dst_port, k.proto)
}

fn flow_key_v6_id(k: &FlowKeyIpv6) -> ([u8; 16], u16, u8) {
    (k.src_ip, k.dst_port, k.proto)
}

/// Compute `(to_insert, to_remove)` for diff-based static rule reloads.
/// Dynamic/CLI/OODA (`2`) and Fleet (`3`) entries are never removed.
fn compute_rule_diff(
    existing: &[(FlowKey, u32)],
    desired: &[FlowKey],
) -> (Vec<FlowKey>, Vec<FlowKey>) {
    let existing_ids: HashSet<(u32, u16, u8)> =
        existing.iter().map(|(k, _)| flow_key_id(k)).collect();
    let desired_ids: HashSet<(u32, u16, u8)> = desired.iter().map(flow_key_id).collect();
    let to_insert: Vec<FlowKey> = desired
        .iter()
        .filter(|k| !existing_ids.contains(&flow_key_id(k)))
        .copied()
        .collect();
    let to_remove: Vec<FlowKey> = existing
        .iter()
        .filter(|(k, tag)| *tag == BLOCK_TAG_STATIC_YAML && !desired_ids.contains(&flow_key_id(k)))
        .map(|(k, _)| *k)
        .collect();
    (to_insert, to_remove)
}

fn compute_rule_diff_v6(
    existing: &[(FlowKeyIpv6, u32)],
    desired: &[FlowKeyIpv6],
) -> (Vec<FlowKeyIpv6>, Vec<FlowKeyIpv6>) {
    let existing_ids: HashSet<([u8; 16], u16, u8)> =
        existing.iter().map(|(k, _)| flow_key_v6_id(k)).collect();
    let desired_ids: HashSet<([u8; 16], u16, u8)> = desired.iter().map(flow_key_v6_id).collect();
    let to_insert: Vec<FlowKeyIpv6> = desired
        .iter()
        .filter(|k| !existing_ids.contains(&flow_key_v6_id(k)))
        .copied()
        .collect();
    let to_remove: Vec<FlowKeyIpv6> = existing
        .iter()
        .filter(|(k, tag)| {
            *tag == BLOCK_TAG_STATIC_YAML && !desired_ids.contains(&flow_key_v6_id(k))
        })
        .map(|(k, _)| *k)
        .collect();
    (to_insert, to_remove)
}

/// `(to_insert, to_remove)` prefix pairs returned by [`compute_cidr_diff`].
pub type CidrPrefixDiff<A> = (Vec<(A, u32)>, Vec<(A, u32)>);

/// Compute `(to_insert, to_remove)` for diff-based static manual CIDR reloads.
/// Dynamic CLI/API CIDR bans (`BLOCK_TAG_DYNAMIC`) are never removed or overwritten.
pub fn compute_cidr_diff<A: Copy + Eq + std::hash::Hash>(
    existing: &[(A, u32, u32)],
    desired: &[(A, u32)],
) -> CidrPrefixDiff<A> {
    let existing_ids: HashSet<(A, u32)> = existing
        .iter()
        .map(|(addr, pfx, _)| (*addr, *pfx))
        .collect();
    let desired_ids: HashSet<(A, u32)> = desired.iter().copied().collect();
    let mut seen_insert = HashSet::new();
    let to_insert: Vec<(A, u32)> = desired
        .iter()
        .copied()
        .filter(|id| !existing_ids.contains(id) && seen_insert.insert(*id))
        .collect();
    let to_remove: Vec<(A, u32)> = existing
        .iter()
        .filter(|(addr, pfx, tag)| {
            *tag == BLOCK_TAG_STATIC_YAML && !desired_ids.contains(&(*addr, *pfx))
        })
        .map(|(addr, pfx, _)| (*addr, *pfx))
        .collect();
    (to_insert, to_remove)
}

/// Apply YAML rule changes via diff-based update on pre-opened dual-stack maps.
/// Inserts new rules BEFORE removing stale static rules (zero unprotected window),
/// and preserves dynamic (tag=2) CLI/API exact and CIDR bans. Threat-feed LPM maps
/// are completely separate and untouched by YAML reloads.
pub fn apply_yaml_rules(
    path: &str,
    blocklist_map: &BlocklistMap,
    blocklist_v6_map: &BlocklistV6Map,
    manual_cidr_v4_map: Option<&ManualCidrBlocklistMap>,
    manual_cidr_v6_map: Option<&ManualCidrBlocklistV6Map>,
) -> anyhow::Result<()> {
    let cfg = match crate::config::Config::load(path) {
        Ok(c) => c,
        Err(e) => {
            error!(error = %e, "failed to parse YAML rules on reload");
            return Err(e);
        }
    };

    let mut seen_v4 = HashSet::new();
    let mut seen_v6 = HashSet::new();
    let mut seen_cidr_v4 = HashSet::new();
    let mut seen_cidr_v6 = HashSet::new();
    let mut desired_v4: Vec<FlowKey> = Vec::new();
    let mut desired_v6: Vec<FlowKeyIpv6> = Vec::new();
    let mut desired_cidr_v4: Vec<([u8; 4], u32)> = Vec::new();
    let mut desired_cidr_v6: Vec<([u8; 16], u32)> = Vec::new();

    for rule in &cfg.rules {
        if !rule.action.eq_ignore_ascii_case("drop") {
            continue;
        }
        let proto = crate::config::parse_proto_strict(&rule.proto)?;
        match rule.ip {
            RuleTarget::V4Host(ip) => {
                let key = FlowKey {
                    src_ip: u32::from(ip).to_be(),
                    dst_port: rule.port,
                    proto,
                    _pad: 0,
                };
                if seen_v4.insert(flow_key_id(&key)) {
                    desired_v4.push(key);
                }
            }
            RuleTarget::V6Host(ip) => {
                let key = FlowKeyIpv6 {
                    src_ip: ip.octets(),
                    dst_port: rule.port,
                    proto,
                    _pad: 0,
                };
                if seen_v6.insert(flow_key_v6_id(&key)) {
                    desired_v6.push(key);
                }
            }
            RuleTarget::V4Cidr { addr, prefix } => {
                let entry = (addr.octets(), u32::from(prefix));
                if seen_cidr_v4.insert(entry) {
                    desired_cidr_v4.push(entry);
                }
            }
            RuleTarget::V6Cidr { addr, prefix } => {
                let entry = (addr.octets(), u32::from(prefix));
                if seen_cidr_v6.insert(entry) {
                    desired_cidr_v6.push(entry);
                }
            }
        }
    }

    // 1. IPv4 exact blocklist diff reload
    let (added_v4, removed_v4) = {
        let mut hm = blocklist_map
            .lock()
            .map_err(|_| anyhow::anyhow!("BLOCKLIST map mutex poisoned"))?;
        let existing: Vec<(FlowKey, u32)> = hm.iter().filter_map(|result| result.ok()).collect();
        let (to_insert, to_remove) = compute_rule_diff(&existing, &desired_v4);
        let mut inserted: Vec<FlowKey> = Vec::with_capacity(to_insert.len());
        for key in &to_insert {
            if let Err(e) = hm.insert(*key, BLOCK_TAG_STATIC_YAML, 0) {
                for inserted_key in inserted.iter().rev() {
                    let _ = hm.remove(inserted_key);
                }
                warn!(error = %e, "BLOCKLIST reload insert failed; rolled back new entries");
                return Err(e.into());
            }
            inserted.push(*key);
        }
        let mut removed = 0usize;
        for key in &to_remove {
            if hm.remove(key).is_ok() {
                removed += 1;
            }
        }
        (inserted.len(), removed)
    };

    // 2. IPv6 exact blocklist diff reload
    let (added_v6, removed_v6) = {
        let mut hm6 = blocklist_v6_map
            .lock()
            .map_err(|_| anyhow::anyhow!("BLOCKLIST_IPV6 map mutex poisoned"))?;
        let existing: Vec<(FlowKeyIpv6, u32)> =
            hm6.iter().filter_map(|result| result.ok()).collect();
        let (to_insert, to_remove) = compute_rule_diff_v6(&existing, &desired_v6);
        let mut inserted: Vec<FlowKeyIpv6> = Vec::with_capacity(to_insert.len());
        for key in &to_insert {
            if let Err(e) = hm6.insert(*key, BLOCK_TAG_STATIC_YAML, 0) {
                for inserted_key in inserted.iter().rev() {
                    let _ = hm6.remove(inserted_key);
                }
                warn!(error = %e, "BLOCKLIST_IPV6 reload insert failed; rolled back new entries");
                return Err(e.into());
            }
            inserted.push(*key);
        }
        let mut removed = 0usize;
        for key in &to_remove {
            if hm6.remove(key).is_ok() {
                removed += 1;
            }
        }
        (inserted.len(), removed)
    };

    // 3. IPv4 manual CIDR diff reload (preserves dynamic CLI/API CIDRs where tag != BLOCK_TAG_STATIC_YAML)
    if let Some(arc) = manual_cidr_v4_map {
        let mut trie = arc
            .lock()
            .map_err(|_| anyhow::anyhow!("MANUAL_CIDR_BLOCKLIST map mutex poisoned"))?;
        let existing: Vec<([u8; 4], u32, u32)> = trie
            .iter()
            .filter_map(|r| r.ok())
            .map(|(k, tag)| (k.data().addr, k.prefix_len(), tag))
            .collect();
        let (to_insert, to_remove) = compute_cidr_diff(&existing, &desired_cidr_v4);
        let mut inserted: Vec<Key<LpmKeyIpv4>> = Vec::with_capacity(to_insert.len());
        for (addr, prefix) in to_insert {
            let key = Key::new(prefix, LpmKeyIpv4 { addr });
            if let Err(e) = trie.insert(&key, BLOCK_TAG_STATIC_YAML, 0) {
                for inserted_key in inserted.iter().rev() {
                    let _ = trie.remove(inserted_key);
                }
                warn!(error = %e, "MANUAL_CIDR_BLOCKLIST reload insert failed; rolled back new entries");
                return Err(e.into());
            }
            inserted.push(key);
        }
        for (addr, prefix) in to_remove {
            let key = Key::new(prefix, LpmKeyIpv4 { addr });
            let _ = trie.remove(&key);
        }
    }

    // 4. IPv6 manual CIDR diff reload (preserves dynamic CLI/API CIDRs where tag != BLOCK_TAG_STATIC_YAML)
    if let Some(arc) = manual_cidr_v6_map {
        let mut trie = arc
            .lock()
            .map_err(|_| anyhow::anyhow!("MANUAL_CIDR_BLOCKLIST_IPV6 map mutex poisoned"))?;
        let existing: Vec<([u8; 16], u32, u32)> = trie
            .iter()
            .filter_map(|r| r.ok())
            .map(|(k, tag)| (k.data().addr, k.prefix_len(), tag))
            .collect();
        let (to_insert, to_remove) = compute_cidr_diff(&existing, &desired_cidr_v6);
        let mut inserted: Vec<Key<LpmKeyIpv6>> = Vec::with_capacity(to_insert.len());
        for (addr, prefix) in to_insert {
            let key = Key::new(prefix, LpmKeyIpv6 { addr });
            if let Err(e) = trie.insert(&key, BLOCK_TAG_STATIC_YAML, 0) {
                for inserted_key in inserted.iter().rev() {
                    let _ = trie.remove(inserted_key);
                }
                warn!(error = %e, "MANUAL_CIDR_BLOCKLIST_IPV6 reload insert failed; rolled back new entries");
                return Err(e.into());
            }
            inserted.push(key);
        }
        for (addr, prefix) in to_remove {
            let key = Key::new(prefix, LpmKeyIpv6 { addr });
            let _ = trie.remove(&key);
        }
    }

    info!(
        added_v4,
        removed_v4,
        added_v6,
        removed_v6,
        total_static_v4 = desired_v4.len(),
        total_static_v6 = desired_v6.len(),
        "BLOCKLIST / MANUAL_CIDR maps reloaded via diff (dynamic CLI/API bans preserved)"
    );
    Ok(())
}

/// Apply all YAML rule changes (ingress + egress exact & manual CIDRs) via diff-based
/// reload with strict pre-validation before any map mutation (R1/R2).
pub fn apply_yaml_rules_all(path: &str, handles: &HotReloadHandles) -> anyhow::Result<()> {
    let cfg = match crate::config::Config::load(path) {
        Ok(c) => c,
        Err(e) => {
            error!(error = %e, "failed to parse YAML rules on reload");
            return Err(e);
        }
    };

    // Pre-validate egress rules & CIDRs before touching any ingress or egress map.
    let mut desired_egress_v4: Vec<u32> = Vec::new();
    let mut desired_egress_v6: Vec<[u8; 16]> = Vec::new();
    for rule in &cfg.egress_rules {
        if !rule.action.eq_ignore_ascii_case("drop") {
            continue;
        }
        match rule.ip {
            IpAddr::V4(ip) => desired_egress_v4.push(u32::from(ip).to_be()),
            IpAddr::V6(ip) => desired_egress_v6.push(ip.octets()),
        }
    }
    let mut desired_egress_cidr_v4: Vec<([u8; 4], u32)> = Vec::new();
    let mut desired_egress_cidr_v6: Vec<([u8; 16], u32)> = Vec::new();
    for rule in &cfg.egress_cidrs {
        if !rule.action.eq_ignore_ascii_case("drop") {
            continue;
        }
        match parse_egress_cidr(&rule.cidr)? {
            ParsedCidr::V4 { addr, prefix } => desired_egress_cidr_v4.push((addr.octets(), prefix)),
            ParsedCidr::V6 { addr, prefix } => desired_egress_cidr_v6.push((addr.octets(), prefix)),
        }
    }

    // 1-4. Reload ingress maps (validates ingress rules before mutating maps).
    apply_yaml_rules(
        path,
        &handles.blocklist_v4,
        &handles.blocklist_v6,
        handles.manual_cidr_v4.as_ref(),
        handles.manual_cidr_v6.as_ref(),
    )?;

    // 5. Egress exact IPv4 diff reload
    if let Some(ref arc) = handles.egress_v4 {
        let mut hm = arc
            .lock()
            .map_err(|_| anyhow::anyhow!("EGRESS_BLOCKLIST map mutex poisoned"))?;
        let existing: Vec<u32> = hm
            .iter()
            .filter_map(|r| r.ok())
            .filter(|(_, tag)| *tag == BLOCK_TAG_STATIC_YAML)
            .map(|(k, _)| k)
            .collect();
        let (to_insert, to_remove) = compute_set_diff(&existing, &desired_egress_v4);
        let mut inserted: Vec<u32> = Vec::with_capacity(to_insert.len());
        for key in to_insert {
            if let Err(e) = hm.insert(key, BLOCK_TAG_STATIC_YAML, 0) {
                for k in inserted.iter().rev() {
                    let _ = hm.remove(k);
                }
                return Err(e.into());
            }
            inserted.push(key);
        }
        for key in to_remove {
            let _ = hm.remove(&key);
        }
    }

    // 6. Egress exact IPv6 diff reload
    if let Some(ref arc) = handles.egress_v6 {
        let mut hm6 = arc
            .lock()
            .map_err(|_| anyhow::anyhow!("EGRESS_BLOCKLIST_IPV6 map mutex poisoned"))?;
        let existing: Vec<[u8; 16]> = hm6
            .iter()
            .filter_map(|r| r.ok())
            .filter(|(_, tag)| *tag == BLOCK_TAG_STATIC_YAML)
            .map(|(k, _)| k)
            .collect();
        let (to_insert, to_remove) = compute_set_diff(&existing, &desired_egress_v6);
        let mut inserted: Vec<[u8; 16]> = Vec::with_capacity(to_insert.len());
        for key in to_insert {
            if let Err(e) = hm6.insert(key, BLOCK_TAG_STATIC_YAML, 0) {
                for k in inserted.iter().rev() {
                    let _ = hm6.remove(k);
                }
                return Err(e.into());
            }
            inserted.push(key);
        }
        for key in to_remove {
            let _ = hm6.remove(&key);
        }
    }

    // 7. Egress manual CIDR IPv4 diff reload
    if let Some(ref arc) = handles.egress_manual_cidr_v4 {
        let mut trie = arc
            .lock()
            .map_err(|_| anyhow::anyhow!("EGRESS_MANUAL_CIDR_BLOCKLIST map mutex poisoned"))?;
        let existing: Vec<([u8; 4], u32, u32)> = trie
            .iter()
            .filter_map(|r| r.ok())
            .map(|(k, tag)| (k.data().addr, k.prefix_len(), tag))
            .collect();
        let (to_insert, to_remove) = compute_cidr_diff(&existing, &desired_egress_cidr_v4);
        let mut inserted: Vec<Key<LpmKeyIpv4>> = Vec::with_capacity(to_insert.len());
        for (addr, prefix) in to_insert {
            let key = Key::new(prefix, LpmKeyIpv4 { addr });
            if let Err(e) = trie.insert(&key, BLOCK_TAG_STATIC_YAML, 0) {
                for k in inserted.iter().rev() {
                    let _ = trie.remove(k);
                }
                return Err(e.into());
            }
            inserted.push(key);
        }
        for (addr, prefix) in to_remove {
            let key = Key::new(prefix, LpmKeyIpv4 { addr });
            let _ = trie.remove(&key);
        }
    }

    // 8. Egress manual CIDR IPv6 diff reload
    if let Some(ref arc) = handles.egress_manual_cidr_v6 {
        let mut trie = arc
            .lock()
            .map_err(|_| anyhow::anyhow!("EGRESS_MANUAL_CIDR_BLOCKLIST_IPV6 map mutex poisoned"))?;
        let existing: Vec<([u8; 16], u32, u32)> = trie
            .iter()
            .filter_map(|r| r.ok())
            .map(|(k, tag)| (k.data().addr, k.prefix_len(), tag))
            .collect();
        let (to_insert, to_remove) = compute_cidr_diff(&existing, &desired_egress_cidr_v6);
        let mut inserted: Vec<Key<LpmKeyIpv6>> = Vec::with_capacity(to_insert.len());
        for (addr, prefix) in to_insert {
            let key = Key::new(prefix, LpmKeyIpv6 { addr });
            if let Err(e) = trie.insert(&key, BLOCK_TAG_STATIC_YAML, 0) {
                for k in inserted.iter().rev() {
                    let _ = trie.remove(k);
                }
                return Err(e.into());
            }
            inserted.push(key);
        }
        for (addr, prefix) in to_remove {
            let key = Key::new(prefix, LpmKeyIpv6 { addr });
            let _ = trie.remove(&key);
        }
    }

    info!(
        egress_v4 = desired_egress_v4.len(),
        egress_v6 = desired_egress_v6.len(),
        egress_cidr_v4 = desired_egress_cidr_v4.len(),
        egress_cidr_v6 = desired_egress_cidr_v6.len(),
        "Egress exact & manual CIDR maps reloaded via diff"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{
        compute_cidr_diff, compute_rule_diff, compute_rule_diff_v6, compute_set_diff, flow_key_id,
        flow_key_v6_id,
    };
    use crate::map_manager::{BLOCK_TAG_DYNAMIC, BLOCK_TAG_STATIC_YAML};
    use aegis_common::{FlowKey, FlowKeyIpv6};

    const NON_STATIC_TAG_EXTERNAL: u32 = 3;

    fn fk(ip: u32) -> FlowKey {
        FlowKey {
            src_ip: ip.to_be(),
            dst_port: 0,
            proto: 0,
            _pad: 0,
        }
    }

    fn fk6(last: u8) -> FlowKeyIpv6 {
        let mut src_ip = [0u8; 16];
        src_ip[15] = last;
        FlowKeyIpv6 {
            src_ip,
            dst_port: 0,
            proto: 0,
            _pad: 0,
        }
    }

    #[test]
    fn test_diff_preserves_dynamic_and_fleet_bans() {
        let old_static = fk(0x01010101);
        let kept_static = fk(0x02020202);
        let new_static = fk(0x03030303);
        let dynamic_ban = fk(0x04040404);
        let fleet_ban = fk(0x05050505);

        let existing = vec![
            (old_static, BLOCK_TAG_STATIC_YAML),
            (kept_static, BLOCK_TAG_STATIC_YAML),
            (dynamic_ban, BLOCK_TAG_DYNAMIC),
            (fleet_ban, NON_STATIC_TAG_EXTERNAL),
        ];
        let desired = vec![kept_static, new_static];

        let (to_insert, to_remove) = compute_rule_diff(&existing, &desired);
        assert_eq!(
            to_insert.iter().map(flow_key_id).collect::<Vec<_>>(),
            vec![flow_key_id(&new_static)]
        );
        assert_eq!(
            to_remove.iter().map(flow_key_id).collect::<Vec<_>>(),
            vec![flow_key_id(&old_static)]
        );
    }

    #[test]
    fn test_diff_v6_preserves_dynamic_and_fleet_bans() {
        let old_static = fk6(1);
        let kept_static = fk6(2);
        let new_static = fk6(3);
        let dynamic_ban = fk6(4);
        let fleet_ban = fk6(5);

        let existing = vec![
            (old_static, BLOCK_TAG_STATIC_YAML),
            (kept_static, BLOCK_TAG_STATIC_YAML),
            (dynamic_ban, BLOCK_TAG_DYNAMIC),
            (fleet_ban, NON_STATIC_TAG_EXTERNAL),
        ];
        let desired = vec![kept_static, new_static];

        let (to_insert, to_remove) = compute_rule_diff_v6(&existing, &desired);
        assert_eq!(
            to_insert.iter().map(flow_key_v6_id).collect::<Vec<_>>(),
            vec![flow_key_v6_id(&new_static)]
        );
        assert_eq!(
            to_remove.iter().map(flow_key_v6_id).collect::<Vec<_>>(),
            vec![flow_key_v6_id(&old_static)]
        );
    }

    #[test]
    fn test_cidr_diff_v4_preserves_dynamic_cli_api_bans() {
        let old_static = ([198, 51, 100, 0], 24u32);
        let kept_static = ([198, 51, 101, 0], 24u32);
        let new_static = ([198, 51, 102, 0], 24u32);
        let dynamic_cli = ([203, 0, 113, 0], 24u32);
        let dynamic_also_in_yaml = ([192, 0, 2, 0], 24u32);

        let existing = vec![
            (old_static.0, old_static.1, BLOCK_TAG_STATIC_YAML),
            (kept_static.0, kept_static.1, BLOCK_TAG_STATIC_YAML),
            (dynamic_cli.0, dynamic_cli.1, BLOCK_TAG_DYNAMIC),
            (
                dynamic_also_in_yaml.0,
                dynamic_also_in_yaml.1,
                BLOCK_TAG_DYNAMIC,
            ),
        ];
        let desired = vec![kept_static, new_static, dynamic_also_in_yaml];

        let (to_insert, to_remove) = compute_cidr_diff(&existing, &desired);
        assert_eq!(to_insert, vec![new_static]);
        assert_eq!(to_remove, vec![old_static]);
    }

    #[test]
    fn test_cidr_diff_v6_preserves_dynamic_cli_api_bans() {
        let old_static = (
            [0x20, 0x01, 0x0d, 0xb8, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            48u32,
        );
        let kept_static = (
            [0x20, 0x01, 0x0d, 0xb8, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            48u32,
        );
        let new_static = (
            [0x20, 0x01, 0x0d, 0xb8, 0, 3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            48u32,
        );
        let dynamic_api = (
            [0x20, 0x01, 0x0d, 0xb8, 0, 9, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            48u32,
        );

        let existing = vec![
            (old_static.0, old_static.1, BLOCK_TAG_STATIC_YAML),
            (kept_static.0, kept_static.1, BLOCK_TAG_STATIC_YAML),
            (dynamic_api.0, dynamic_api.1, BLOCK_TAG_DYNAMIC),
        ];
        let desired = vec![kept_static, new_static];

        let (to_insert, to_remove) = compute_cidr_diff(&existing, &desired);
        assert_eq!(to_insert, vec![new_static]);
        assert_eq!(to_remove, vec![old_static]);
    }

    #[test]
    fn test_compute_set_diff_for_allowlist_and_egress() {
        let old = ([10, 0, 0, 0], 8u32);
        let kept = ([192, 168, 0, 0], 16u32);
        let added = ([172, 16, 0, 0], 12u32);
        let (to_insert, to_remove) = compute_set_diff(&[old, kept], &[kept, added, added]);
        assert_eq!(to_insert, vec![added]);
        assert_eq!(to_remove, vec![old]);
    }
}
