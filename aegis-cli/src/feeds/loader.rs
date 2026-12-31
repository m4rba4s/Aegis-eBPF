//! Loader for CIDR blocklist into eBPF map

use aegis_common::{
    CidrBlockEntry, LpmKeyIpv4, LpmKeyIpv6, CAT_ABUSE_CH, CAT_FIREHOL, CAT_SPAMHAUS,
};
use aya::maps::lpm_trie::LpmTrie;
use aya::maps::MapData;

use super::downloader::{download_feed, load_from_cache, parse_result_from_content, save_to_cache};
use super::{FeedCategory, FeedConfig};

fn feed_category_id(category: FeedCategory) -> u8 {
    match category {
        FeedCategory::Spamhaus => CAT_SPAMHAUS,
        FeedCategory::AbuseCh => CAT_ABUSE_CH,
        FeedCategory::Firehol => CAT_FIREHOL,
        FeedCategory::CountryBlock => 6,
        _ => 0,
    }
}

/// Parse raw feed text and insert IPv4 and IPv6 CIDR entries into the active LPM maps.
/// Returns `(inserted_count, error_count)`.
pub fn apply_feed_content_to_maps<T4, T6>(
    cidr_v4: &mut LpmTrie<T4, LpmKeyIpv4, CidrBlockEntry>,
    mut cidr_v6: Option<&mut LpmTrie<T6, LpmKeyIpv6, CidrBlockEntry>>,
    config: &FeedConfig,
    content: &str,
) -> (usize, usize)
where
    T4: std::borrow::BorrowMut<MapData>,
    T6: std::borrow::BorrowMut<MapData>,
{
    let result = parse_result_from_content(config, content);
    let bpf_entry = CidrBlockEntry {
        category: feed_category_id(config.category),
        _pad: [0u8; 3],
    };
    let mut loaded = 0usize;
    let mut errors = 0usize;

    for entry in &result.entries {
        let key =
            aya::maps::lpm_trie::Key::new(entry.prefix_len as u32, LpmKeyIpv4 { addr: entry.addr });
        if cidr_v4.insert(&key, bpf_entry, 0).is_ok() {
            loaded += 1;
        } else {
            errors += 1;
        }
    }

    if let Some(ref mut v6_map) = cidr_v6 {
        for entry in &result.entries_v6 {
            let key = aya::maps::lpm_trie::Key::new(
                entry.prefix_len as u32,
                LpmKeyIpv6 { addr: entry.addr },
            );
            if v6_map.insert(&key, bpf_entry, 0).is_ok() {
                loaded += 1;
            } else {
                errors += 1;
            }
        }
    }

    (loaded, errors)
}

/// Load all enabled feeds into both IPv4 and optional IPv6 CIDR LPM maps.
pub async fn load_feeds_to_maps<T4, T6>(
    cidr_v4: &mut LpmTrie<T4, LpmKeyIpv4, CidrBlockEntry>,
    mut cidr_v6: Option<&mut LpmTrie<T6, LpmKeyIpv6, CidrBlockEntry>>,
    configs: &[FeedConfig],
    max_download_bytes: u64,
) -> Result<usize, String>
where
    T4: std::borrow::BorrowMut<MapData>,
    T6: std::borrow::BorrowMut<MapData>,
{
    let mut total_loaded = 0usize;
    let mut total_errors = 0usize;

    for config in configs.iter().filter(|c| c.enabled) {
        let content = match download_feed(config, max_download_bytes).await {
            Ok((_res, raw)) => {
                let _ = save_to_cache(&config.name, &raw);
                raw
            }
            Err(e) => {
                if let Some(cached) = load_from_cache(&config.name) {
                    println!(
                        "  ⚠ {} download failed ({}), using cached copy",
                        config.name, e
                    );
                    cached
                } else {
                    println!("  ✗ {} failed: {}", config.name, e);
                    continue;
                }
            }
        };

        let (loaded, errors) =
            apply_feed_content_to_maps(cidr_v4, cidr_v6.as_deref_mut(), config, &content);
        total_loaded += loaded;
        total_errors += errors;

        println!(
            "  ✓ {} {} entries (prefix ranges preserved)",
            config.name, loaded
        );
    }

    if total_errors > 0 {
        println!(
            "  ⚠ {} entries failed to insert (map may be full)",
            total_errors
        );
    }

    Ok(total_loaded)
}

/// Load all enabled feeds into the IPv4 CIDR blocklist eBPF map asynchronously.
pub async fn load_feeds_to_map<T: std::borrow::BorrowMut<MapData>>(
    cidr_map: &mut LpmTrie<T, LpmKeyIpv4, CidrBlockEntry>,
    configs: &[FeedConfig],
    max_download_bytes: u64,
) -> Result<usize, String> {
    load_feeds_to_maps(
        cidr_map,
        None::<&mut LpmTrie<MapData, LpmKeyIpv6, CidrBlockEntry>>,
        configs,
        max_download_bytes,
    )
    .await
}
