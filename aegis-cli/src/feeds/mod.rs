//! Threat Feed Integration Module
//!
//! Downloads and parses external threat intelligence feeds:
//! - Spamhaus DROP/EDROP
//! - Abuse.ch Feodo Tracker
//! - Firehol Level1

mod downloader;
mod loader;
mod parser;

// Re-export used items
pub use downloader::{
    cache_dir, download_feed, env_allows_feed_shrink, load_from_cache, parse_result_from_content,
    resolve_cache_dir_with_system, save_to_cache, validate_feed_update,
    validate_feed_update_with_options, DEFAULT_SYSTEM_CACHE_DIR, FEED_ALLOW_SHRINK_ENV,
    FEED_SHRINK_GUARD_MIN_BASELINE, FEED_SHRINK_GUARD_MIN_RETENTION_PERCENT,
};
pub use loader::{
    apply_feed_content_to_maps, compute_feed_cidr_diff, compute_feed_cidr_diff_with_options,
    fetch_feeds_with_cache, fetch_feeds_with_cache_with_options, load_feeds_to_map,
    load_feeds_to_maps, sync_feeds_to_maps, sync_feeds_to_maps_with_options,
    sync_parsed_feeds_to_maps, sync_parsed_feeds_to_maps_with_incomplete,
    sync_parsed_feeds_to_maps_with_options, FeedDiffStats, FeedTargetMaps, FetchedFeeds,
};

use std::net::Ipv4Addr;

/// Feed categories for classification
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(dead_code)]
pub enum FeedCategory {
    None = 0,
    Spamhaus = 1,
    AbuseCh = 2,
    Firehol = 3,
    Tracker = 4,
    Manual = 5,
    CountryBlock = 6,
}

/// A blocked IP entry with metadata (for future use)
#[allow(dead_code)]
#[derive(Debug, Clone)]
pub struct BlockedIp {
    pub ip: Ipv4Addr,
    pub category: FeedCategory,
    pub source: String,
}

/// Feed definition
#[derive(Debug, Clone)]
pub struct FeedConfig {
    pub name: String,
    pub url: String,
    pub category: FeedCategory,
    pub enabled: bool,
    pub update_interval_secs: u64,
}

impl FeedConfig {
    /// Default feeds
    pub fn defaults() -> Vec<FeedConfig> {
        vec![
            FeedConfig {
                name: "spamhaus_drop".to_string(),
                url: "https://www.spamhaus.org/drop/drop.txt".to_string(),
                category: FeedCategory::Spamhaus,
                enabled: true,
                update_interval_secs: 86400, // 24h
            },
            // Note: Spamhaus merged EDROP into DROP in April 2024; edrop.txt is deprecated.
            // Upstream Feodo Tracker has been effectively stagnant (~5 entries since March 2026);
            // keep definition available for explicit opt-in but disabled by default.
            FeedConfig {
                name: "abuse_ch_feodo".to_string(),
                url: "https://feodotracker.abuse.ch/downloads/ipblocklist.txt".to_string(),
                category: FeedCategory::AbuseCh,
                enabled: false,
                update_interval_secs: 3600, // 1h
            },
            FeedConfig {
                name: "firehol_level1".to_string(),
                url: "https://iplists.firehol.org/files/firehol_level1.netset".to_string(),
                category: FeedCategory::Firehol,
                enabled: true,
                update_interval_secs: 86400,
            },
        ]
    }

    /// Build feed configs including dynamic country blocks
    pub fn from_config(config: &crate::config::Config) -> Vec<FeedConfig> {
        let mut feeds = Self::defaults();

        for country in &config.blocked_countries {
            // Validate country code (e.g., "cn", "ru")
            let code = country.to_lowercase();
            if code.len() == 2 && code.chars().all(|c| c.is_ascii_alphabetic()) {
                feeds.push(FeedConfig {
                    name: format!("country_block_{}", code),
                    url: format!(
                        "https://www.ipdeny.com/ipblocks/data/countries/{}.zone",
                        code
                    ),
                    category: FeedCategory::CountryBlock,
                    enabled: true,
                    update_interval_secs: 86400, // Daily
                });
            }
        }

        feeds
    }
}

/// Feed manager for loading and updating feeds (for future use)
#[allow(dead_code)]
pub struct FeedManager {
    pub feeds: Vec<FeedConfig>,
    pub blocked_ips: std::collections::HashSet<u32>, // IPs in network byte order
}

#[allow(dead_code)]
impl Default for FeedManager {
    fn default() -> Self {
        Self::new()
    }
}

#[allow(dead_code)]
impl FeedManager {
    pub fn new() -> Self {
        Self {
            feeds: FeedConfig::defaults(),
            blocked_ips: std::collections::HashSet::new(),
        }
    }

    /// Get total blocked IP count
    pub fn blocked_count(&self) -> usize {
        self.blocked_ips.len()
    }
}
