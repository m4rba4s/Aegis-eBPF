//! Loader for CIDR blocklist into eBPF map

use aegis_common::{CidrBlockEntry, LpmKeyIpv4, CAT_ABUSE_CH, CAT_FIREHOL, CAT_SPAMHAUS};
use aya::maps::lpm_trie::LpmTrie;
use aya::maps::MapData;

use super::downloader::{download_feed, load_from_cache, parse_result_from_content, save_to_cache};
use super::{FeedCategory, FeedConfig};

/// Load all enabled feeds into the CIDR blocklist eBPF map asynchronously.
/// Saves successful downloads to cache and falls back to cached data on network errors.
pub async fn load_feeds_to_map<T: std::borrow::BorrowMut<MapData>>(
    cidr_map: &mut LpmTrie<T, LpmKeyIpv4, CidrBlockEntry>,
    configs: &[FeedConfig],
    max_download_bytes: u64,
) -> Result<usize, String> {
    let mut total_loaded = 0usize;
    let mut errors = 0usize;

    for config in configs.iter().filter(|c| c.enabled) {
        let result = match download_feed(config, max_download_bytes).await {
            Ok((res, raw)) => {
                let _ = save_to_cache(&config.name, &raw);
                res
            }
            Err(e) => {
                if let Some(cached) = load_from_cache(&config.name) {
                    println!(
                        "  ⚠ {} download failed ({}), using cached copy",
                        config.name, e
                    );
                    parse_result_from_content(config, &cached)
                } else {
                    println!("  ✗ {} failed: {}", config.name, e);
                    continue;
                }
            }
        };

        let category = match config.category {
            FeedCategory::Spamhaus => CAT_SPAMHAUS,
            FeedCategory::AbuseCh => CAT_ABUSE_CH,
            FeedCategory::Firehol => CAT_FIREHOL,
            FeedCategory::CountryBlock => 6, // Dedicated category ID
            _ => 0,
        };

        for entry in result.entries.iter() {
            // Use real prefix_len from the feed
            let key = aya::maps::lpm_trie::Key::new(
                entry.prefix_len as u32,
                LpmKeyIpv4 {
                    addr: entry.addr, // Already in network byte order
                },
            );

            let bpf_entry = CidrBlockEntry {
                category,
                _pad: [0u8; 3],
            };

            // Insert, count errors (map might be full)
            if cidr_map.insert(&key, bpf_entry, 0).is_ok() {
                total_loaded += 1;
            } else {
                errors += 1;
            }
        }

        println!(
            "  ✓ {} {} entries (prefix ranges preserved)",
            config.name,
            result.entry_count()
        );
    }

    if errors > 0 {
        println!("  ⚠ {} entries failed to insert (map may be full)", errors);
    }

    Ok(total_loaded)
}
