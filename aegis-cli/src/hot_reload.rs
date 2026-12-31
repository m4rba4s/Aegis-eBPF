//! Config Hot-Reload for Aegis eBPF Firewall
//!
//! Watches `/etc/aegis/config.toml` and `aegis.yaml` for changes.
//! On change: re-parses config, validates, and applies using pre-opened BPF handles:
//!   - Module toggles → BPF CONFIG map updates (zero downtime, rollback on failure)
//!   - Blocklist rules → diff-based BPF BLOCKLIST updates (preserves dynamic/fleet bans)
//!
//! Uses tokio filesystem polling (portable across Linux kernels).

use aegis_common::FlowKey;
use std::collections::HashSet;
use std::path::Path;
use std::time::Duration;
use tokio::time;
use tracing::{error, info, warn};

use crate::config::AegisConfig;
use crate::map_manager::{BlocklistMap, ConfigMap, BLOCK_TAG_STATIC_YAML};

/// Interval between filesystem polls (seconds)
const POLL_INTERVAL_SECS: u64 = 5;

/// Spawn the config hot-reload watcher as a background tokio task.
pub fn spawn_config_watcher(
    toml_path: &str,
    yaml_path: &str,
    config_map: ConfigMap,
    blocklist_map: BlocklistMap,
) {
    if std::env::var("AEGIS_ENABLE_HOT_RELOAD").ok().as_deref() != Some("1") {
        info!("hot reload disabled by default; set AEGIS_ENABLE_HOT_RELOAD=1 to enable");
        return;
    }
    let toml_path = toml_path.to_string();
    let yaml_path = yaml_path.to_string();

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
                if let Err(e) = apply_toml_config(&toml_path, &config_map) {
                    error!(error = %e, "TOML reload rejected; preserving last-known-good policy");
                }
            }

            // Check YAML rules
            let current_yaml = get_modified(&yaml_path);
            if current_yaml != last_yaml_modified {
                info!(path = %yaml_path, "rules change detected — reloading");
                last_yaml_modified = current_yaml;
                if let Err(e) = apply_yaml_rules(&yaml_path, &blocklist_map) {
                    error!(error = %e, "YAML reload rejected; preserving last-known-good policy");
                }
            }
        }
    });

    info!(
        "🔄 Config hot-reload watcher active (poll {}s)",
        POLL_INTERVAL_SECS
    );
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

/// Apply TOML config changes to pre-opened BPF CONFIG map with rollback on error.
fn apply_toml_config(path: &str, config_map: &ConfigMap) -> anyhow::Result<()> {
    let cfg = AegisConfig::load_strict(Some(path))?;

    use aegis_common::{
        CFG_CONN_TRACK, CFG_DPI_ENABLED, CFG_ENTROPY, CFG_PORT_SCAN, CFG_RATE_LIMIT,
        CFG_SCAN_DETECT, CFG_THREAT_FEEDS, CFG_VERBOSE,
    };

    let mut hm = config_map
        .lock()
        .map_err(|_| anyhow::anyhow!("CONFIG map mutex poisoned"))?;

    // Snapshot the current state before any mutation so a failed reload can
    // restore the prior policy instead of leaving a partially applied update.
    let snapshot: Vec<(u32, u32)> = hm.iter().filter_map(|result| result.ok()).collect();

    let toggles: [(u32, bool); 8] = [
        (CFG_PORT_SCAN, cfg.modules.port_scan),
        (CFG_RATE_LIMIT, cfg.modules.rate_limit),
        (CFG_THREAT_FEEDS, cfg.modules.threat_feeds),
        (CFG_CONN_TRACK, cfg.modules.conn_track),
        (CFG_SCAN_DETECT, cfg.modules.scan_detect),
        (CFG_VERBOSE, cfg.modules.verbose),
        (CFG_ENTROPY, cfg.modules.entropy),
        (CFG_DPI_ENABLED, cfg.dpi.enabled),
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

    info!(
        updated = updated,
        "BPF CONFIG map reloaded — {} module toggles applied", updated
    );
    Ok(())
}

fn flow_key_id(k: &FlowKey) -> (u32, u16, u8) {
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

/// Apply YAML rule changes via diff-based update on pre-opened BLOCKLIST map.
/// Inserts new rules BEFORE removing stale static rules (zero unprotected window),
/// and preserves dynamic (tag=2) and fleet (tag=3) bans.
fn apply_yaml_rules(path: &str, blocklist_map: &BlocklistMap) -> anyhow::Result<()> {
    let cfg = match crate::config::Config::load(path) {
        Ok(c) => c,
        Err(e) => {
            error!(error = %e, "failed to parse YAML rules on reload");
            return Err(e);
        }
    };

    let mut seen_ids = HashSet::new();
    let mut desired: Vec<FlowKey> = Vec::with_capacity(cfg.rules.len());
    for rule in &cfg.rules {
        if !rule.action.eq_ignore_ascii_case("drop") {
            continue;
        }
        let proto = crate::config::parse_proto_strict(&rule.proto)?;
        let key = crate::config::ParsedFlowRule {
            ip: rule.ip,
            dst_port: rule.port,
            proto,
        }
        .to_flow_key();
        if seen_ids.insert(flow_key_id(&key)) {
            desired.push(key);
        }
    }

    let mut hm = blocklist_map
        .lock()
        .map_err(|_| anyhow::anyhow!("BLOCKLIST map mutex poisoned"))?;

    let existing: Vec<(FlowKey, u32)> = hm.iter().filter_map(|result| result.ok()).collect();
    let (to_insert, to_remove) = compute_rule_diff(&existing, &desired);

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

    info!(
        added = inserted.len(),
        removed = removed,
        total_static = desired.len(),
        "BLOCKLIST reloaded via diff (dynamic/fleet bans preserved)"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{compute_rule_diff, flow_key_id};
    use crate::map_manager::{BLOCK_TAG_DYNAMIC, BLOCK_TAG_FLEET, BLOCK_TAG_STATIC_YAML};
    use aegis_common::FlowKey;

    fn fk(ip: u32) -> FlowKey {
        FlowKey {
            src_ip: ip.to_be(),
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
            (fleet_ban, BLOCK_TAG_FLEET),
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
}
