//! Loader for CIDR blocklist into eBPF map

use aegis_common::{
    CidrBlockEntry, LpmKeyIpv4, LpmKeyIpv6, CAT_ABUSE_CH, CAT_FIREHOL, CAT_MANUAL, CAT_SPAMHAUS,
};
use aya::maps::lpm_trie::{Key, LpmTrie};
use aya::maps::MapData;
use std::collections::HashSet;

#[cfg(test)]
use super::downloader::validate_feed_update;
use super::downloader::{
    download_feed, env_allows_feed_shrink, load_from_cache, parse_result_from_content,
    save_to_cache, validate_feed_update_with_options, DownloadResult,
};
use super::{FeedCategory, FeedConfig};

pub fn feed_category_id(category: FeedCategory) -> u8 {
    match category {
        FeedCategory::Spamhaus => CAT_SPAMHAUS,
        FeedCategory::AbuseCh => CAT_ABUSE_CH,
        FeedCategory::Firehol => CAT_FIREHOL,
        FeedCategory::CountryBlock => 6,
        _ => 0,
    }
}

/// Summary of a diff-based threat-feed synchronization across active BPF LPM maps.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct FeedDiffStats {
    pub inserted: usize,
    pub removed: usize,
    pub errors: usize,
    pub total_desired: usize,
}

/// Borrowed target LPM maps updated atomically via insert-before-remove diff sync.
pub struct FeedTargetMaps<'a, T1, T2 = MapData, T3 = MapData, T4 = MapData>
where
    T1: std::borrow::BorrowMut<MapData>,
    T2: std::borrow::BorrowMut<MapData>,
    T3: std::borrow::BorrowMut<MapData>,
    T4: std::borrow::BorrowMut<MapData>,
{
    pub ingress_v4: &'a mut LpmTrie<T1, LpmKeyIpv4, CidrBlockEntry>,
    pub ingress_v6: Option<&'a mut LpmTrie<T2, LpmKeyIpv6, CidrBlockEntry>>,
    pub egress_v4: Option<&'a mut LpmTrie<T3, LpmKeyIpv4, CidrBlockEntry>>,
    pub egress_v6: Option<&'a mut LpmTrie<T4, LpmKeyIpv6, CidrBlockEntry>>,
}

/// `(entries_to_insert, prefixes_to_remove)` returned by [`compute_feed_cidr_diff`].
pub type CidrDiff<A> = (Vec<(A, u32, u8)>, Vec<(A, u32)>);

/// Result of fetching enabled feeds with cache fallback and per-category completeness tracking.
pub struct FetchedFeeds {
    pub entries: Vec<(FeedCategory, String, DownloadResult)>,
    pub incomplete_categories: HashSet<u8>,
}

/// Compute `(to_insert, to_remove)` for diff-based threat-feed LPM updates.
///
/// - Never overwrites or removes `CAT_MANUAL` entries (defense-in-depth even if
///   called on a shared trie).
/// - For categories in `refreshed_categories`, rejects empty refreshes and, unless
///   `allow_shrink` is true, abruptly shrunk (>50% drop from >=10 entries) refreshes,
///   preserving all existing entries of that category.
/// - For categories NOT in `refreshed_categories` (e.g. a multi-feed category such
///   as `CountryBlock` where one sibling feed failed without cache), still inserts
///   healthy sibling entries while never evicting existing entries.
/// - Inserts entries before removing stale ones for zero unprotected window.
pub fn compute_feed_cidr_diff_with_options<A: Copy + Eq + std::hash::Hash>(
    existing: &[(A, u32, u8)],
    desired: &[(A, u32, u8)],
    refreshed_categories: &HashSet<u8>,
    allow_shrink: bool,
) -> CidrDiff<A> {
    let manual_prefixes: HashSet<(A, u32)> = existing
        .iter()
        .filter(|(_, _, cat)| *cat == CAT_MANUAL)
        .map(|(addr, pfx, _)| (*addr, *pfx))
        .collect();

    let mut existing_counts: std::collections::HashMap<u8, usize> =
        std::collections::HashMap::new();
    let mut existing_full: HashSet<(A, u32, u8)> = HashSet::new();
    for &entry @ (addr, pfx, cat) in existing {
        if existing_full.insert(entry) && cat != CAT_MANUAL {
            *existing_counts.entry(cat).or_insert(0) += 1;
        }
        let _ = (addr, pfx);
    }

    let mut desired_by_cat: std::collections::HashMap<u8, HashSet<(A, u32)>> =
        std::collections::HashMap::new();
    for &(addr, pfx, cat) in desired {
        if cat != CAT_MANUAL {
            desired_by_cat.entry(cat).or_default().insert((addr, pfx));
        }
    }

    let mut valid_categories: HashSet<u8> = HashSet::new();
    let mut rejected_categories: HashSet<u8> = HashSet::new();
    for &cat in refreshed_categories {
        if cat == CAT_MANUAL {
            continue;
        }
        let prev = existing_counts.get(&cat).copied();
        let next = desired_by_cat.get(&cat).map(|s| s.len()).unwrap_or(0);
        if validate_feed_update_with_options("feed_category", next, prev, allow_shrink).is_ok() {
            valid_categories.insert(cat);
        } else {
            rejected_categories.insert(cat);
        }
    }

    let valid_desired_prefixes: HashSet<(A, u32)> = valid_categories
        .iter()
        .filter_map(|cat| desired_by_cat.get(cat))
        .flat_map(|s| s.iter().copied())
        .collect();

    let mut seen_insert = HashSet::new();
    let to_insert: Vec<(A, u32, u8)> = desired
        .iter()
        .copied()
        .filter(|entry @ (addr, pfx, cat)| {
            *cat != CAT_MANUAL
                && !rejected_categories.contains(cat)
                && !manual_prefixes.contains(&(*addr, *pfx))
                && !existing_full.contains(entry)
                && seen_insert.insert(*entry)
        })
        .collect();

    let to_remove: Vec<(A, u32)> = existing
        .iter()
        .filter(|(addr, pfx, cat)| {
            *cat != CAT_MANUAL
                && valid_categories.contains(cat)
                && !valid_desired_prefixes.contains(&(*addr, *pfx))
        })
        .map(|(addr, pfx, _)| (*addr, *pfx))
        .collect();

    (to_insert, to_remove)
}

/// Same as [`compute_feed_cidr_diff_with_options`] with `allow_shrink = false`.
pub fn compute_feed_cidr_diff<A: Copy + Eq + std::hash::Hash>(
    existing: &[(A, u32, u8)],
    desired: &[(A, u32, u8)],
    refreshed_categories: &HashSet<u8>,
) -> CidrDiff<A> {
    compute_feed_cidr_diff_with_options(existing, desired, refreshed_categories, false)
}

fn diff_sync_v4<T: std::borrow::BorrowMut<MapData>>(
    trie: &mut LpmTrie<T, LpmKeyIpv4, CidrBlockEntry>,
    desired: &[([u8; 4], u32, u8)],
    refreshed_categories: &HashSet<u8>,
    allow_shrink: bool,
    stats: &mut FeedDiffStats,
) {
    let existing: Vec<([u8; 4], u32, u8)> = trie
        .iter()
        .flatten()
        .map(|(k, e)| (k.data().addr, k.prefix_len(), e.category))
        .collect();
    let (to_insert, to_remove) =
        compute_feed_cidr_diff_with_options(&existing, desired, refreshed_categories, allow_shrink);

    for (addr, prefix, category) in to_insert {
        let key = Key::new(prefix, LpmKeyIpv4 { addr });
        let entry = CidrBlockEntry {
            category,
            _pad: [0u8; 3],
        };
        if trie.insert(&key, entry, 0).is_ok() {
            stats.inserted += 1;
        } else {
            stats.errors += 1;
        }
    }
    for (addr, prefix) in to_remove {
        let key = Key::new(prefix, LpmKeyIpv4 { addr });
        if trie.remove(&key).is_ok() {
            stats.removed += 1;
        }
    }
}

fn diff_sync_v6<T: std::borrow::BorrowMut<MapData>>(
    trie: &mut LpmTrie<T, LpmKeyIpv6, CidrBlockEntry>,
    desired: &[([u8; 16], u32, u8)],
    refreshed_categories: &HashSet<u8>,
    allow_shrink: bool,
    stats: &mut FeedDiffStats,
) {
    let existing: Vec<([u8; 16], u32, u8)> = trie
        .iter()
        .flatten()
        .map(|(k, e)| (k.data().addr, k.prefix_len(), e.category))
        .collect();
    let (to_insert, to_remove) =
        compute_feed_cidr_diff_with_options(&existing, desired, refreshed_categories, allow_shrink);

    for (addr, prefix, category) in to_insert {
        let key = Key::new(prefix, LpmKeyIpv6 { addr });
        let entry = CidrBlockEntry {
            category,
            _pad: [0u8; 3],
        };
        if trie.insert(&key, entry, 0).is_ok() {
            stats.inserted += 1;
        } else {
            stats.errors += 1;
        }
    }
    for (addr, prefix) in to_remove {
        let key = Key::new(prefix, LpmKeyIpv6 { addr });
        if trie.remove(&key).is_ok() {
            stats.removed += 1;
        }
    }
}

/// Apply already-parsed threat feeds across all available ingress & egress LPM maps
/// using insert-before-remove diff synchronization.
pub fn sync_parsed_feeds_to_maps<T1, T2, T3, T4>(
    targets: &mut FeedTargetMaps<'_, T1, T2, T3, T4>,
    fetched: &[(FeedCategory, DownloadResult)],
) -> FeedDiffStats
where
    T1: std::borrow::BorrowMut<MapData>,
    T2: std::borrow::BorrowMut<MapData>,
    T3: std::borrow::BorrowMut<MapData>,
    T4: std::borrow::BorrowMut<MapData>,
{
    sync_parsed_feeds_to_maps_with_incomplete(targets, fetched, &HashSet::new())
}

/// Same as [`sync_parsed_feeds_to_maps`], except categories present in
/// `incomplete_categories` (partial multi-feed failure, e.g. one country zone
/// failed without cache) still receive healthy sibling inserts while never
/// evicting existing entries of that category.
pub fn sync_parsed_feeds_to_maps_with_incomplete<T1, T2, T3, T4>(
    targets: &mut FeedTargetMaps<'_, T1, T2, T3, T4>,
    fetched: &[(FeedCategory, DownloadResult)],
    incomplete_categories: &HashSet<u8>,
) -> FeedDiffStats
where
    T1: std::borrow::BorrowMut<MapData>,
    T2: std::borrow::BorrowMut<MapData>,
    T3: std::borrow::BorrowMut<MapData>,
    T4: std::borrow::BorrowMut<MapData>,
{
    sync_parsed_feeds_to_maps_with_options(targets, fetched, incomplete_categories, false)
}

/// Same as [`sync_parsed_feeds_to_maps_with_incomplete`], with explicit `allow_shrink`
/// control for accepting legitimate >50% feed contractions.
pub fn sync_parsed_feeds_to_maps_with_options<T1, T2, T3, T4>(
    targets: &mut FeedTargetMaps<'_, T1, T2, T3, T4>,
    fetched: &[(FeedCategory, DownloadResult)],
    incomplete_categories: &HashSet<u8>,
    allow_shrink: bool,
) -> FeedDiffStats
where
    T1: std::borrow::BorrowMut<MapData>,
    T2: std::borrow::BorrowMut<MapData>,
    T3: std::borrow::BorrowMut<MapData>,
    T4: std::borrow::BorrowMut<MapData>,
{
    let mut refreshed_categories = HashSet::new();
    let mut desired_v4: Vec<([u8; 4], u32, u8)> = Vec::new();
    let mut desired_v6: Vec<([u8; 16], u32, u8)> = Vec::new();
    let mut seen_v4 = HashSet::new();
    let mut seen_v6 = HashSet::new();

    for (category, result) in fetched {
        let cat_id = feed_category_id(*category);
        if cat_id != CAT_MANUAL && !incomplete_categories.contains(&cat_id) {
            refreshed_categories.insert(cat_id);
        }
        for entry in &result.entries {
            let item = (entry.addr, entry.prefix_len as u32, cat_id);
            if seen_v4.insert((entry.addr, entry.prefix_len)) {
                desired_v4.push(item);
            }
        }
        for entry in &result.entries_v6 {
            let item = (entry.addr, entry.prefix_len as u32, cat_id);
            if seen_v6.insert((entry.addr, entry.prefix_len)) {
                desired_v6.push(item);
            }
        }
    }

    let mut stats = FeedDiffStats {
        total_desired: desired_v4.len() + desired_v6.len(),
        ..FeedDiffStats::default()
    };

    diff_sync_v4(
        targets.ingress_v4,
        &desired_v4,
        &refreshed_categories,
        allow_shrink,
        &mut stats,
    );
    if let Some(ref mut v6_map) = targets.ingress_v6 {
        diff_sync_v6(
            v6_map,
            &desired_v6,
            &refreshed_categories,
            allow_shrink,
            &mut stats,
        );
    }
    if let Some(ref mut e4_map) = targets.egress_v4 {
        diff_sync_v4(
            e4_map,
            &desired_v4,
            &refreshed_categories,
            allow_shrink,
            &mut stats,
        );
    }
    if let Some(ref mut e6_map) = targets.egress_v6 {
        diff_sync_v6(
            e6_map,
            &desired_v6,
            &refreshed_categories,
            allow_shrink,
            &mut stats,
        );
    }

    stats
}

/// Download all enabled feeds with disk-cache fallback on download failure,
/// honoring `AEGIS_FEED_ALLOW_SHRINK=1`.
pub async fn fetch_feeds_with_cache(
    configs: &[FeedConfig],
    max_download_bytes: u64,
) -> Result<FetchedFeeds, String> {
    fetch_feeds_with_cache_with_options(configs, max_download_bytes, env_allows_feed_shrink()).await
}

/// Download all enabled feeds with disk-cache fallback on download failure.
/// Tracks categories where at least one enabled feed failed without a valid cache
/// so partial multi-feed failures never evict sibling prefixes.
/// Returns `Err` if enabled feeds are configured and every single one failed with no cache.
pub async fn fetch_feeds_with_cache_with_options(
    configs: &[FeedConfig],
    max_download_bytes: u64,
    allow_shrink: bool,
) -> Result<FetchedFeeds, String> {
    let enabled: Vec<&FeedConfig> = configs.iter().filter(|c| c.enabled).collect();
    if enabled.is_empty() {
        return Ok(FetchedFeeds {
            entries: Vec::new(),
            incomplete_categories: HashSet::new(),
        });
    }

    let mut fetched = Vec::new();
    let mut incomplete_categories = HashSet::new();
    for config in &enabled {
        let cat_id = feed_category_id(config.category);
        let cached_res = load_from_cache(&config.name)
            .map(|cached| parse_result_from_content(config, &cached))
            .filter(|res| res.entry_count() > 0);
        let cached_count = cached_res.as_ref().map(|r| r.entry_count());

        let result = match download_feed(config, max_download_bytes).await {
            Ok((res, raw)) => {
                if let Err(reason) = validate_feed_update_with_options(
                    &config.name,
                    res.entry_count(),
                    cached_count,
                    allow_shrink,
                ) {
                    println!(
                        "  ⚠ {} update rejected ({}), keeping previous cache/policy",
                        config.name, reason
                    );
                    match cached_res {
                        Some(prev) => prev,
                        None => {
                            incomplete_categories.insert(cat_id);
                            continue;
                        }
                    }
                } else {
                    if let Err(e) = save_to_cache(&config.name, &raw) {
                        println!("  ⚠ {} cache write failed ({})", config.name, e);
                    }
                    res
                }
            }
            Err(e) => {
                if let Some(prev) = cached_res {
                    println!(
                        "  ⚠ {} download failed ({}), using cached copy",
                        config.name, e
                    );
                    prev
                } else {
                    println!(
                        "  ✗ {} failed (no valid cache available): {}",
                        config.name, e
                    );
                    incomplete_categories.insert(cat_id);
                    continue;
                }
            }
        };
        println!(
            "  ✓ {} {} entries (prefix ranges preserved)",
            config.name,
            result.entry_count()
        );
        fetched.push((config.category, config.name.clone(), result));
    }

    if fetched.is_empty() {
        return Err(
            "all enabled feeds failed to download and no cached copies are available".to_string(),
        );
    }

    Ok(FetchedFeeds {
        entries: fetched,
        incomplete_categories,
    })
}

/// Fetch enabled feeds (with cache fallback) and diff-sync them into all target maps,
/// honoring `AEGIS_FEED_ALLOW_SHRINK=1`.
pub async fn sync_feeds_to_maps<T1, T2, T3, T4>(
    targets: &mut FeedTargetMaps<'_, T1, T2, T3, T4>,
    configs: &[FeedConfig],
    max_download_bytes: u64,
) -> Result<FeedDiffStats, String>
where
    T1: std::borrow::BorrowMut<MapData>,
    T2: std::borrow::BorrowMut<MapData>,
    T3: std::borrow::BorrowMut<MapData>,
    T4: std::borrow::BorrowMut<MapData>,
{
    sync_feeds_to_maps_with_options(
        targets,
        configs,
        max_download_bytes,
        env_allows_feed_shrink(),
    )
    .await
}

/// Same as [`sync_feeds_to_maps`], with explicit `allow_shrink` override.
pub async fn sync_feeds_to_maps_with_options<T1, T2, T3, T4>(
    targets: &mut FeedTargetMaps<'_, T1, T2, T3, T4>,
    configs: &[FeedConfig],
    max_download_bytes: u64,
    allow_shrink: bool,
) -> Result<FeedDiffStats, String>
where
    T1: std::borrow::BorrowMut<MapData>,
    T2: std::borrow::BorrowMut<MapData>,
    T3: std::borrow::BorrowMut<MapData>,
    T4: std::borrow::BorrowMut<MapData>,
{
    let fetched =
        fetch_feeds_with_cache_with_options(configs, max_download_bytes, allow_shrink).await?;
    let pairs: Vec<(FeedCategory, DownloadResult)> = fetched
        .entries
        .into_iter()
        .map(|(cat, _name, res)| (cat, res))
        .collect();
    let stats = sync_parsed_feeds_to_maps_with_options(
        targets,
        &pairs,
        &fetched.incomplete_categories,
        allow_shrink,
    );
    if stats.errors > 0 {
        println!(
            "  ⚠ {} entries failed to insert (map may be full)",
            stats.errors
        );
    }
    Ok(stats)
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
        let key = Key::new(entry.prefix_len as u32, LpmKeyIpv4 { addr: entry.addr });
        if cidr_v4.insert(&key, bpf_entry, 0).is_ok() {
            loaded += 1;
        } else {
            errors += 1;
        }
    }

    if let Some(ref mut v6_map) = cidr_v6 {
        for entry in &result.entries_v6 {
            let key = Key::new(entry.prefix_len as u32, LpmKeyIpv6 { addr: entry.addr });
            if v6_map.insert(&key, bpf_entry, 0).is_ok() {
                loaded += 1;
            } else {
                errors += 1;
            }
        }
    }

    (loaded, errors)
}

/// Load all enabled feeds into both IPv4 and optional IPv6 CIDR LPM maps via diff sync.
pub async fn load_feeds_to_maps<T4, T6>(
    cidr_v4: &mut LpmTrie<T4, LpmKeyIpv4, CidrBlockEntry>,
    cidr_v6: Option<&mut LpmTrie<T6, LpmKeyIpv6, CidrBlockEntry>>,
    configs: &[FeedConfig],
    max_download_bytes: u64,
) -> Result<usize, String>
where
    T4: std::borrow::BorrowMut<MapData>,
    T6: std::borrow::BorrowMut<MapData>,
{
    let mut targets = FeedTargetMaps {
        ingress_v4: cidr_v4,
        ingress_v6: cidr_v6,
        egress_v4: None::<&mut LpmTrie<MapData, LpmKeyIpv4, CidrBlockEntry>>,
        egress_v6: None::<&mut LpmTrie<MapData, LpmKeyIpv6, CidrBlockEntry>>,
    };
    let stats = sync_feeds_to_maps(&mut targets, configs, max_download_bytes).await?;
    Ok(stats.total_desired)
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

#[cfg(test)]
mod tests {
    use super::*;
    use aegis_common::CAT_ABUSE_CH;

    #[test]
    fn test_compute_feed_cidr_diff_evicts_stale_and_preserves_manual_and_unfetched() {
        let mut refreshed = HashSet::new();
        refreshed.insert(CAT_SPAMHAUS);

        let existing = vec![
            ([198, 51, 100, 0], 24, CAT_SPAMHAUS), // stale -> remove
            ([198, 51, 101, 0], 24, CAT_SPAMHAUS), // kept -> neither insert nor remove
            ([203, 0, 113, 0], 24, CAT_MANUAL),    // manual -> preserve
            ([192, 0, 2, 0], 24, CAT_ABUSE_CH),    // unfetched category -> preserve
        ];
        let desired = vec![
            ([198, 51, 101, 0], 24, CAT_SPAMHAUS),
            ([198, 51, 102, 0], 24, CAT_SPAMHAUS), // new -> insert
        ];

        let (to_insert, to_remove) = compute_feed_cidr_diff(&existing, &desired, &refreshed);
        assert_eq!(to_insert, vec![([198, 51, 102, 0], 24, CAT_SPAMHAUS)]);
        assert_eq!(to_remove, vec![([198, 51, 100, 0], 24)]);
    }
}

#[cfg(test)]
mod feed_regressions {
    use super::*;
    use std::collections::{BTreeMap, HashSet};

    type Trie = BTreeMap<([u8; 4], u32), u8>;

    /// Same steps as `diff_sync_v4`, with a BTreeMap standing in for the LPM map
    /// (insert overwrites, like BPF_ANY).
    fn sync(trie: &mut Trie, body: &str) {
        let cfg = FeedConfig::defaults().remove(0); // spamhaus_drop
        let cat = feed_category_id(cfg.category);
        let parsed = parse_result_from_content(&cfg, body);
        let desired: Vec<_> = parsed
            .entries
            .iter()
            .map(|e| (e.addr, e.prefix_len as u32, cat))
            .collect();
        let existing: Vec<_> = trie.iter().map(|(&(a, p), &c)| (a, p, c)).collect();
        let (ins, rem) = compute_feed_cidr_diff(&existing, &desired, &HashSet::from([cat]));
        for (a, p, c) in ins {
            trie.insert((a, p), c);
        }
        for (a, p) in rem {
            trie.remove(&(a, p));
        }
    }

    #[test]
    fn manual_rule_survives_feed_listing_and_delisting() {
        let key = ([203, 0, 113, 0], 24);
        let mut trie = Trie::from([(key, CAT_MANUAL)]);
        sync(&mut trie, "203.0.113.0/24\n198.51.100.0/24\n");
        let after_listing = trie.get(&key).copied();
        sync(&mut trie, "198.51.100.0/24\n");
        assert_eq!(
            (after_listing, trie.get(&key).copied()),
            (Some(CAT_MANUAL), Some(CAT_MANUAL)),
            "(category after listing, category after delisting)"
        );
    }

    #[test]
    fn garbage_200_response_does_not_wipe_the_feed() {
        let mut trie = Trie::new();
        sync(&mut trie, "198.51.100.0/24\n");
        sync(
            &mut trie,
            "<html><body>Please log in to the Wi-Fi</body></html>",
        );
        assert_eq!(trie.len(), 1, "feed entries were removed");
    }

    #[test]
    fn abrupt_shrinkage_rejects_refresh_and_preserves_existing_feed() {
        let mut trie = Trie::new();
        let initial: String = (1..=20).map(|i| format!("198.51.{i}.0/24\n")).collect();
        sync(&mut trie, &initial);
        assert_eq!(trie.len(), 20);

        let shrunk: String = (1..=4).map(|i| format!("198.51.{i}.0/24\n")).collect();
        sync(&mut trie, &shrunk);
        assert_eq!(
            trie.len(),
            20,
            "abrupt >50% shrink must leave previous feed entries intact"
        );
    }

    #[test]
    fn validate_feed_update_rejects_empty_html_and_shrinkage_but_allows_normal_churn() {
        assert!(validate_feed_update("spamhaus_drop", 0, None).is_err());
        assert!(validate_feed_update("spamhaus_drop", 0, Some(20)).is_err());
        assert!(validate_feed_update("spamhaus_drop", 9, Some(20)).is_err());
        assert!(validate_feed_update("spamhaus_drop", 10, Some(20)).is_ok());
        assert!(validate_feed_update("spamhaus_drop", 18, Some(20)).is_ok());
        // Small baseline (< 10) permits normal updates as long as non-empty.
        assert!(validate_feed_update("tiny_feed", 2, Some(5)).is_ok());
    }

    #[test]
    fn partial_category_failure_inserts_healthy_sibling_without_evicting_failed_sibling() {
        let country_cat = feed_category_id(FeedCategory::CountryBlock);
        let cn_old = ([198, 51, 10, 0], 24u32, country_cat);
        let cn_new = ([198, 51, 11, 0], 24u32, country_cat);
        let kp_existing = ([203, 0, 113, 0], 24u32, country_cat);

        // Existing map has entries from both `cn` and `kp` sharing CountryBlock (6).
        let existing = vec![cn_old, kp_existing];
        // `kp` failed without cache so only `cn` is in `desired`, and CountryBlock
        // is NOT in `refreshed_categories` (marked incomplete).
        let desired = vec![cn_old, cn_new];
        let (to_insert, to_remove) = compute_feed_cidr_diff(&existing, &desired, &HashSet::new());

        assert_eq!(
            to_insert,
            vec![cn_new],
            "healthy sibling feed updates must still be inserted"
        );
        assert!(
            to_remove.is_empty(),
            "failed sibling feed entries must NOT be evicted when category is incomplete"
        );
    }

    #[test]
    fn validate_feed_shrink_message_and_force_override() {
        let err = validate_feed_update("spamhaus_drop", 9, Some(20)).unwrap_err();
        assert!(
            err.contains("from 20 to 9 entries"),
            "unexpected shrink error message: {err}"
        );
        assert!(validate_feed_update_with_options("spamhaus_drop", 9, Some(20), true).is_ok());
        assert!(validate_feed_update_with_options("spamhaus_drop", 0, Some(20), true).is_err());

        let cat = feed_category_id(FeedCategory::Spamhaus);
        let existing: Vec<([u8; 4], u32, u8)> =
            (1..=20).map(|i| ([198, 51, i as u8, 0], 24, cat)).collect();
        let desired: Vec<([u8; 4], u32, u8)> =
            (1..=4).map(|i| ([198, 51, i as u8, 0], 24, cat)).collect();
        let refreshed = HashSet::from([cat]);

        let (_, removed_strict) =
            compute_feed_cidr_diff_with_options(&existing, &desired, &refreshed, false);
        assert!(
            removed_strict.is_empty(),
            "strict shrink guard must preserve all 20 entries"
        );

        let (_, removed_forced) =
            compute_feed_cidr_diff_with_options(&existing, &desired, &refreshed, true);
        assert_eq!(
            removed_forced.len(),
            16,
            "allow_shrink=true must permit 20 -> 4 contraction"
        );
    }

    #[test]
    fn default_feeds_disable_stagnant_feodo() {
        let defaults = FeedConfig::defaults();
        let is_enabled = |name: &str| {
            defaults
                .iter()
                .find(|f| f.name == name)
                .map(|f| f.enabled)
                .unwrap_or_else(|| panic!("missing default feed {name}"))
        };
        assert!(is_enabled("spamhaus_drop"));
        assert!(is_enabled("firehol_level1"));
        assert!(!is_enabled("abuse_ch_feodo"));
    }
}
