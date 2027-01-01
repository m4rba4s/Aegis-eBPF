//! Async Feed Downloader

#![allow(dead_code)]

use reqwest::Client;
use std::fs;
use std::path::PathBuf;
use std::sync::LazyLock;
use std::time::Duration;

use super::parser::parse_feed_cidr_dual;
use super::{FeedCategory, FeedConfig};

/// Default maximum feed download size (10 MB) — prevents OOM from malicious responses
pub const DEFAULT_MAX_FEED_SIZE: u64 = 10 * 1024 * 1024;
/// Minimum baseline entry count before shrink guard activates.
pub const FEED_SHRINK_GUARD_MIN_BASELINE: usize = 10;
/// Minimum percentage of baseline entries that a refreshed feed must retain.
pub const FEED_SHRINK_GUARD_MIN_RETENTION_PERCENT: usize = 50;

/// Reject empty/garbage feed responses and abrupt >50% shrinkages vs a prior baseline.
pub fn validate_feed_update(
    feed_name: &str,
    new_count: usize,
    previous_count: Option<usize>,
) -> Result<(), String> {
    if new_count == 0 {
        return Err(format!(
            "Feed '{}' returned 0 valid CIDR entries (empty or non-CIDR response)",
            feed_name
        ));
    }
    if let Some(prev) = previous_count {
        if prev >= FEED_SHRINK_GUARD_MIN_BASELINE
            && new_count.saturating_mul(100)
                < prev.saturating_mul(FEED_SHRINK_GUARD_MIN_RETENTION_PERCENT)
        {
            return Err(format!(
                "Feed '{}' shrank abruptly from {} to {} entries (< {}% retained)",
                feed_name, new_count, prev, FEED_SHRINK_GUARD_MIN_RETENTION_PERCENT
            ));
        }
    }
    Ok(())
}

static FEED_CLIENT: LazyLock<Client> = LazyLock::new(|| {
    Client::builder()
        .timeout(Duration::from_secs(30))
        .user_agent(concat!("Aegis-Firewall/", env!("CARGO_PKG_VERSION")))
        .redirect(reqwest::redirect::Policy::limited(3))
        .build()
        .unwrap_or_else(|_| Client::new())
});

/// CIDR entry ready for eBPF (network byte order bytes)
pub struct CidrEntryBpf {
    pub addr: [u8; 4], // Network byte order octets (R4)
    pub prefix_len: u8,
}

/// IPv6 CIDR entry ready for eBPF (network byte order bytes).
pub struct CidrEntryV6Bpf {
    pub addr: [u8; 16],
    pub prefix_len: u8,
}

/// Download result with dual-stack CIDR entries
pub struct DownloadResult {
    pub feed_name: String,
    pub category: FeedCategory,
    pub entries: Vec<CidrEntryBpf>,
    pub entries_v6: Vec<CidrEntryV6Bpf>,
}

impl DownloadResult {
    pub fn entry_count(&self) -> usize {
        self.entries.len() + self.entries_v6.len()
    }
}

pub fn parse_result_from_content(config: &FeedConfig, content: &str) -> DownloadResult {
    let (v4, v6) = parse_feed_cidr_dual(content);
    let entries: Vec<CidrEntryBpf> = v4
        .iter()
        .map(|e| CidrEntryBpf {
            addr: e.addr.octets(),
            prefix_len: e.prefix_len,
        })
        .collect();
    let entries_v6: Vec<CidrEntryV6Bpf> = v6
        .iter()
        .map(|e| CidrEntryV6Bpf {
            addr: e.addr.octets(),
            prefix_len: e.prefix_len,
        })
        .collect();

    DownloadResult {
        feed_name: config.name.clone(),
        category: config.category,
        entries,
        entries_v6,
    }
}

/// Download a single feed asynchronously with strict streaming size cap.
/// Returns `(parsed_result, raw_content)`.
pub async fn download_feed(
    config: &FeedConfig,
    max_bytes: u64,
) -> Result<(DownloadResult, String), String> {
    if !config.url.starts_with("https://") {
        return Err(format!("Refusing non-HTTPS feed URL: {}", config.url));
    }

    let mut response = FEED_CLIENT
        .get(&config.url)
        .send()
        .await
        .map_err(|e| format!("Request failed: {}", e))?;

    if !response.status().is_success() {
        return Err(format!("HTTP {}", response.status()));
    }

    // Check Content-Length before reading body
    if let Some(len) = response.content_length() {
        if len > max_bytes {
            return Err(format!(
                "Feed too large: {} bytes (limit: {} bytes)",
                len, max_bytes
            ));
        }
    }

    // Stream chunks with a hard memory cap (defends against chunked transfer OOM)
    let limit = max_bytes as usize;
    let mut buf: Vec<u8> = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|e| format!("Stream read error: {}", e))?
    {
        if buf.len().saturating_add(chunk.len()) > limit {
            return Err(format!("Feed body exceeded limit: {} bytes", max_bytes));
        }
        buf.extend_from_slice(&chunk);
    }

    let content = String::from_utf8_lossy(&buf).into_owned();
    let result = parse_result_from_content(config, &content);
    validate_feed_update(&config.name, result.entry_count(), None)?;
    Ok((result, content))
}

/// Validate feed name to prevent path traversal in cache files.
fn sanitize_feed_name(name: &str) -> Option<&str> {
    if name.is_empty()
        || !name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
    {
        return None;
    }
    Some(name)
}

/// Resolve feed cache directory, honoring `AEGIS_CACHE_DIR` over `$HOME/.cache/aegis/feeds`.
pub fn resolve_cache_dir(env_override: Option<&str>, home: Option<&str>) -> PathBuf {
    if let Some(dir) = env_override.map(str::trim).filter(|s| !s.is_empty()) {
        return PathBuf::from(dir);
    }
    let home = home.filter(|s| !s.is_empty()).unwrap_or("/tmp");
    PathBuf::from(home)
        .join(".cache")
        .join("aegis")
        .join("feeds")
}

/// Cache directory for feeds
pub fn cache_dir() -> PathBuf {
    let env_override = std::env::var("AEGIS_CACHE_DIR").ok();
    let home = std::env::var("HOME").ok();
    resolve_cache_dir(env_override.as_deref(), home.as_deref())
}

/// Save feed to cache atomically so a partial write never corrupts the cached file.
pub fn save_to_cache(feed_name: &str, content: &str) -> Result<(), String> {
    let safe_name =
        sanitize_feed_name(feed_name).ok_or_else(|| format!("Invalid feed name: {}", feed_name))?;
    let dir = cache_dir();
    fs::create_dir_all(&dir).map_err(|e| format!("Cache dir error: {}", e))?;

    let path = dir.join(format!("{}.txt", safe_name));
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let tmp_path = dir.join(format!(
        ".{}.tmp.{}.{}",
        safe_name,
        std::process::id(),
        nanos
    ));
    fs::write(&tmp_path, content).map_err(|e| format!("Write error: {}", e))?;
    if let Err(e) = fs::rename(&tmp_path, &path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!("Cache rename error: {}", e));
    }

    Ok(())
}

/// Load feed from cache
pub fn load_from_cache(feed_name: &str) -> Option<String> {
    let safe_name = sanitize_feed_name(feed_name)?;
    let path = cache_dir().join(format!("{}.txt", safe_name));
    fs::read_to_string(path).ok()
}

#[cfg(test)]
mod tests {
    use super::sanitize_feed_name;

    #[test]
    fn test_sanitize_feed_name() {
        assert_eq!(sanitize_feed_name("spamhaus_drop"), Some("spamhaus_drop"));
        assert_eq!(
            sanitize_feed_name("country-block-de"),
            Some("country-block-de")
        );
        assert_eq!(sanitize_feed_name("../etc/passwd"), None);
        assert_eq!(sanitize_feed_name("foo/bar"), None);
        assert_eq!(sanitize_feed_name(""), None);
    }

    #[test]
    fn test_cache_dir_prefers_aegis_cache_dir_override() {
        assert_eq!(
            super::resolve_cache_dir(Some("/var/lib/aegis/feeds"), Some("/root")),
            std::path::PathBuf::from("/var/lib/aegis/feeds")
        );
        assert_eq!(
            super::resolve_cache_dir(Some("  "), Some("/var/lib/aegis")),
            std::path::PathBuf::from("/var/lib/aegis/.cache/aegis/feeds")
        );
        assert_eq!(
            super::resolve_cache_dir(None, Some("/home/tester")),
            std::path::PathBuf::from("/home/tester/.cache/aegis/feeds")
        );
        assert_eq!(
            super::resolve_cache_dir(None, None),
            std::path::PathBuf::from("/tmp/.cache/aegis/feeds")
        );
    }
}
