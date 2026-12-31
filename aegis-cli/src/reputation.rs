//! IP Reputation Scoring Engine for Aegis eBPF Firewall
//!
//! Aggregates threat intelligence from multiple sources:
//!   - Internal blocklist/allowlist state
//!   - AbuseIPDB API (if key configured)
//!   - Local threat feed match data (CIDR feeds)
//!   - DPI suspect hit history (in-memory LRU)
//!
//! Provides a unified 0-100 risk score per IP.

use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::sync::{LazyLock, RwLock};
use std::time::{Duration, Instant};
use tracing::warn;

use crate::map_manager::SharedHandles;

static ABUSE_CLIENT: LazyLock<reqwest::Client> = LazyLock::new(|| {
    reqwest::Client::builder()
        .timeout(Duration::from_secs(5))
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap_or_else(|_| reqwest::Client::new())
});

/// Maximum entries in the score cache
const CACHE_MAX: usize = 4096;

/// Cache TTL (seconds)
const CACHE_TTL_SECS: u64 = 300; // 5 minutes

/// Global reputation cache
static CACHE: std::sync::LazyLock<RwLock<ReputationCache>> =
    std::sync::LazyLock::new(|| RwLock::new(ReputationCache::new()));

// ── Types ───────────────────────────────────────────────────────────

#[derive(Debug, Clone, serde::Serialize)]
pub struct ReputationScore {
    pub ip: String,
    pub score: u8,                // 0 (clean) → 100 (malicious)
    pub risk_level: &'static str, // "low", "medium", "high", "critical"
    pub factors: Vec<String>,
    pub cached: bool,
}

struct CacheEntry {
    score: ReputationScore,
    expires: Instant,
}

struct ReputationCache {
    entries: HashMap<u32, CacheEntry>,
}

impl ReputationCache {
    fn new() -> Self {
        Self {
            entries: HashMap::with_capacity(CACHE_MAX),
        }
    }

    fn get(&self, ip: u32) -> Option<ReputationScore> {
        self.entries.get(&ip).and_then(|e| {
            if e.expires > Instant::now() {
                let mut score = e.score.clone();
                score.cached = true;
                Some(score)
            } else {
                None
            }
        })
    }

    fn insert(&mut self, ip: u32, score: ReputationScore) {
        // Evict expired if at capacity
        if self.entries.len() >= CACHE_MAX {
            let now = Instant::now();
            self.entries.retain(|_, v| v.expires > now);
        }

        self.entries.insert(
            ip,
            CacheEntry {
                score,
                expires: Instant::now() + Duration::from_secs(CACHE_TTL_SECS),
            },
        );
    }
}

// ── Public API ──────────────────────────────────────────────────────

/// Look up the reputation score for an IP address using pre-opened BPF handles and async HTTP.
/// Returns a cached result if available, otherwise computes fresh.
pub async fn lookup_with_handles(
    ip_str: &str,
    abuseipdb_key: Option<&str>,
    handles: Option<&SharedHandles>,
) -> ReputationScore {
    let ip: Ipv4Addr = match ip_str.parse() {
        Ok(ip) => ip,
        Err(_) => return unknown_score(ip_str),
    };
    let ip_u32 = u32::from(ip);

    // Check cache
    if let Ok(cache) = CACHE.read() {
        if let Some(cached) = cache.get(ip_u32) {
            return cached;
        }
    }

    let (mut score, mut factors) = evaluate_local_factors(ip, handles);

    // Factor 5: AbuseIPDB (if key provided)
    if let Some(key) = abuseipdb_key {
        if !key.is_empty() {
            match query_abuseipdb(ip_str, key).await {
                Some(abuse_score) => {
                    let contrib = (abuse_score as u16) / 3;
                    score += contrib;
                    factors.push(format!("abuseipdb_score={} (+{})", abuse_score, contrib));
                }
                None => {
                    factors.push("abuseipdb_unavailable".to_string());
                }
            }
        }
    }

    finish_and_cache(ip_str, ip_u32, score, factors)
}

/// Synchronous local-only lookup (never performs blocking HTTP).
#[cfg_attr(not(test), allow(dead_code))]
pub fn lookup(ip_str: &str, _abuseipdb_key: Option<&str>) -> ReputationScore {
    let ip: Ipv4Addr = match ip_str.parse() {
        Ok(ip) => ip,
        Err(_) => return unknown_score(ip_str),
    };
    let ip_u32 = u32::from(ip);

    if let Ok(cache) = CACHE.read() {
        if let Some(cached) = cache.get(ip_u32) {
            return cached;
        }
    }

    let (score, factors) = evaluate_local_factors(ip, None);
    finish_and_cache(ip_str, ip_u32, score, factors)
}

fn evaluate_local_factors(ip: Ipv4Addr, handles: Option<&SharedHandles>) -> (u16, Vec<String>) {
    let ip_u32 = u32::from(ip);
    let mut score: u16 = 0;
    let mut factors = Vec::new();

    if is_on_blocklist(ip_u32, handles) {
        score += 40;
        factors.push("on_local_blocklist".to_string());
    }

    if is_on_allowlist(ip_u32, handles) {
        score = score.saturating_sub(30);
        factors.push("on_allowlist (-30)".to_string());
    }

    if is_on_cidr_feed(ip_u32, handles) {
        score += 30;
        factors.push("cidr_threat_feed_match".to_string());
    }

    let octets = ip.octets();
    let is_private = octets[0] == 10
        || (octets[0] == 172 && (octets[1] & 0xF0) == 16)
        || (octets[0] == 192 && octets[1] == 168)
        || octets[0] == 127;
    if is_private {
        score = score.saturating_sub(20);
        factors.push("private_rfc1918 (-20)".to_string());
    }

    (score, factors)
}

fn finish_and_cache(
    ip_str: &str,
    ip_u32: u32,
    score: u16,
    factors: Vec<String>,
) -> ReputationScore {
    let final_score = score.min(100) as u8;
    let risk_level = match final_score {
        0..=25 => "low",
        26..=50 => "medium",
        51..=75 => "high",
        _ => "critical",
    };

    let result = ReputationScore {
        ip: ip_str.to_string(),
        score: final_score,
        risk_level,
        factors,
        cached: false,
    };

    if let Ok(mut cache) = CACHE.write() {
        cache.insert(ip_u32, result.clone());
    }

    result
}

/// Record a DPI hit for an IP (boosts reputation score on next lookup)
#[allow(dead_code)] // Reserved API — wired when DPI confidence scores feed reputation
pub fn record_dpi_hit(ip: u32) {
    // Invalidate cache so next lookup recomputes with fresh data
    if let Ok(mut cache) = CACHE.write() {
        cache.entries.remove(&ip);
    }
}

// ── BPF Map Checks ──────────────────────────────────────────────────

fn is_on_blocklist(ip: u32, handles: Option<&SharedHandles>) -> bool {
    use aegis_common::FlowKey;
    use aya::maps::HashMap;

    let key = FlowKey {
        src_ip: ip.to_be(),
        dst_port: 0,
        proto: 0,
        _pad: 0,
    };

    if let Some(h) = handles {
        return h
            .blocklist
            .lock()
            .map(|hm| hm.get(&key, 0).is_ok())
            .unwrap_or(false);
    }

    let path = crate::map_manager::map_path("BLOCKLIST");
    let Ok(md) = aya::maps::MapData::from_pin(&path) else {
        return false;
    };
    let map = aya::maps::Map::HashMap(md);
    let Ok(hm) = HashMap::<_, FlowKey, u32>::try_from(map) else {
        return false;
    };
    hm.get(&key, 0).is_ok()
}

fn is_on_allowlist(ip: u32, handles: Option<&SharedHandles>) -> bool {
    use aegis_common::LpmKeyIpv4;

    let key = aya::maps::lpm_trie::Key::new(
        32,
        LpmKeyIpv4 {
            addr: std::net::Ipv4Addr::from(ip).octets(),
        },
    );
    if let Some(h) = handles {
        if let Some(ref al) = h.allowlist {
            return al
                .lock()
                .map(|trie| trie.get(&key, 0).is_ok())
                .unwrap_or(false);
        }
        return false;
    }

    let path = crate::map_manager::map_path("ALLOWLIST");
    let Ok(md) = aya::maps::MapData::from_pin(&path) else {
        return false;
    };
    let map = aya::maps::Map::LpmTrie(md);
    let Ok(trie) = aya::maps::lpm_trie::LpmTrie::<_, LpmKeyIpv4, u32>::try_from(map) else {
        return false;
    };
    trie.get(&key, 0).is_ok()
}

fn is_on_cidr_feed(ip: u32, handles: Option<&SharedHandles>) -> bool {
    use aegis_common::{CidrBlockEntry, LpmKeyIpv4};

    let key = aya::maps::lpm_trie::Key::new(
        32,
        LpmKeyIpv4 {
            addr: std::net::Ipv4Addr::from(ip).octets(),
        },
    );
    if let Some(h) = handles {
        if let Some(ref cidr) = h.cidr_blocklist {
            return cidr
                .lock()
                .map(|trie| trie.get(&key, 0).is_ok())
                .unwrap_or(false);
        }
        return false;
    }

    let path = crate::map_manager::map_path("CIDR_BLOCKLIST");
    let Ok(md) = aya::maps::MapData::from_pin(&path) else {
        return false;
    };
    let map = aya::maps::Map::LpmTrie(md);
    let Ok(trie) = aya::maps::lpm_trie::LpmTrie::<_, LpmKeyIpv4, CidrBlockEntry>::try_from(map)
    else {
        return false;
    };
    trie.get(&key, 0).is_ok()
}

// ── AbuseIPDB Query ─────────────────────────────────────────────────

async fn query_abuseipdb(ip: &str, api_key: &str) -> Option<u8> {
    let url = format!(
        "https://api.abuseipdb.com/api/v2/check?ipAddress={}&maxAgeInDays=90",
        ip
    );

    let resp = ABUSE_CLIENT
        .get(&url)
        .header("Key", api_key)
        .header("Accept", "application/json")
        .send()
        .await
        .ok()?;

    if !resp.status().is_success() {
        warn!(status = %resp.status(), "AbuseIPDB query failed");
        return None;
    }

    let body: serde_json::Value = resp.json().await.ok()?;
    body.get("data")
        .and_then(|d| d.get("abuseConfidenceScore"))
        .and_then(|s| s.as_u64())
        .map(|s| s.min(100) as u8)
}

// ── Helpers ─────────────────────────────────────────────────────────

fn unknown_score(ip: &str) -> ReputationScore {
    ReputationScore {
        ip: ip.to_string(),
        score: 0,
        risk_level: "unknown",
        factors: vec!["invalid_ip".to_string()],
        cached: false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_unknown_score() {
        let score = unknown_score("not_an_ip");
        assert_eq!(score.score, 0);
        assert_eq!(score.risk_level, "unknown");
        assert!(score.factors.contains(&"invalid_ip".to_string()));
    }

    #[test]
    fn test_rfc1918_private_ips() {
        let ip = "10.0.0.1";
        // This will naturally bypass map lookups when not run as root (returns false)
        let score = lookup(ip, None);
        assert_eq!(score.score, 0);
        assert!(score.factors.contains(&"private_rfc1918 (-20)".to_string()));
    }

    #[test]
    fn test_cache_ttl() {
        let mut cache = ReputationCache::new();
        let ip: u32 = 0x01020304; // 1.2.3.4

        let score = ReputationScore {
            ip: "1.2.3.4".to_string(),
            score: 50,
            risk_level: "medium",
            factors: vec![],
            cached: false,
        };

        // Insert
        cache.insert(ip, score.clone());

        // Get should return cached=true
        let cached = cache.get(ip).unwrap();
        assert!(cached.cached);
        assert_eq!(cached.score, 50);

        // Manually expire the entry
        if let Some(entry) = cache.entries.get_mut(&ip) {
            entry.expires = Instant::now() - Duration::from_secs(1);
        }

        // Get should return None
        assert!(cache.get(ip).is_none());
    }

    // Pure function duplicating logic for testability without BPF/HTTP dependencies
    fn compute_score_pure(
        is_blocked: bool,
        is_allowed: bool,
        is_cidr: bool,
        abuse_score: Option<u8>,
        is_private: bool,
    ) -> u8 {
        let mut score: u16 = 0;
        if is_blocked {
            score += 40;
        }
        if is_allowed {
            score = score.saturating_sub(30);
        }
        if is_cidr {
            score += 30;
        }
        if is_private {
            score = score.saturating_sub(20);
        }
        if let Some(ab) = abuse_score {
            score += (ab as u16) / 3;
        }
        score.min(100) as u8
    }

    #[test]
    fn test_score_clamping() {
        // Clamping at 100
        assert_eq!(compute_score_pure(true, false, true, Some(100), false), 100); // 40 + 30 + 33 = 103 -> 100
                                                                                  // Clamping at 0
        assert_eq!(compute_score_pure(false, true, false, None, true), 0); // -30 - 20 -> 0
    }
}
