//! Connection Tracking Garbage Collector for Aegis eBPF Firewall
//!
//! Periodically scans pre-opened CONN_TRACK and CONN_TRACK_IPV6 BPF maps,
//! removing entries that have exceeded their timeout.
//!
//! Uses `clock_gettime(CLOCK_MONOTONIC)` to match `bpf_ktime_get_ns()` exactly
//! without `/proc/uptime` (CLOCK_BOOTTIME) drift across suspend/resume.

use std::time::Duration;
use tracing::{debug, info, warn};

use aegis_common::{
    ConnTrackKey, ConnTrackKeyIpv6, CONN_ESTABLISHED, CONN_TIMEOUT_ESTABLISHED_NS,
    CONN_TIMEOUT_OTHER_NS,
};

use crate::map_manager::{ConnTrackV4Map, ConnTrackV6Map};

/// GC interval — how often we scan for expired entries
const GC_INTERVAL_SECS: u64 = 30;

/// Maximum entries to remove per GC cycle (prevent stalls)
const MAX_REMOVALS_PER_CYCLE: usize = 4096;

/// Spawn the ConnTrack GC as a background tokio task using pre-opened map handles.
pub fn spawn_gc_task(ct_v4: Option<ConnTrackV4Map>, ct_v6: Option<ConnTrackV6Map>) {
    if ct_v4.is_none() && ct_v6.is_none() {
        info!("ConnTrack GC skipped (no pre-opened conntrack handles)");
        return;
    }

    tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(GC_INTERVAL_SECS));
        loop {
            interval.tick().await;
            let v4_handle = ct_v4.clone();
            let v6_handle = ct_v6.clone();
            let result = tokio::task::spawn_blocking(move || {
                let v4_removed = v4_handle.as_ref().map(gc_conntrack_v4).unwrap_or(0);
                let v6_removed = v6_handle.as_ref().map(gc_conntrack_v6).unwrap_or(0);
                (v4_removed, v6_removed)
            })
            .await;

            if let Ok((v4_removed, v6_removed)) = result {
                if v4_removed > 0 || v6_removed > 0 {
                    debug!(
                        v4 = v4_removed,
                        v6 = v6_removed,
                        "ConnTrack GC cycle complete"
                    );
                }
            }
        }
    });
    info!(
        "🧹 ConnTrack GC task started ({}s interval)",
        GC_INTERVAL_SECS
    );
}

/// Get monotonic clock nanoseconds matching `bpf_ktime_get_ns()`.
#[cfg(unix)]
fn get_ktime_ns() -> u64 {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    let rc = unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts) };
    if rc != 0 || ts.tv_sec < 0 || ts.tv_nsec < 0 {
        return 0;
    }
    (ts.tv_sec as u64)
        .saturating_mul(1_000_000_000)
        .saturating_add(ts.tv_nsec as u64)
}

#[cfg(not(unix))]
fn get_ktime_ns() -> u64 {
    0
}

/// GC for IPv4 connection tracking map
fn gc_conntrack_v4(ct_map: &ConnTrackV4Map) -> u32 {
    let Ok(mut hm) = ct_map.lock() else {
        return 0;
    };

    let now_ns = get_ktime_ns();
    if now_ns == 0 {
        warn!("ConnTrack GC: clock_gettime(CLOCK_MONOTONIC) failed");
        return 0;
    }

    let mut keys_to_remove: Vec<ConnTrackKey> = Vec::with_capacity(256);

    for result in hm.iter() {
        if keys_to_remove.len() >= MAX_REMOVALS_PER_CYCLE {
            break;
        }
        if let Ok((key, state)) = result {
            let timeout = if state.state == CONN_ESTABLISHED {
                CONN_TIMEOUT_ESTABLISHED_NS
            } else {
                CONN_TIMEOUT_OTHER_NS
            };
            if now_ns.saturating_sub(state.last_seen) > timeout {
                keys_to_remove.push(key);
            }
        }
    }

    let mut removed = 0u32;
    for key in &keys_to_remove {
        if hm.remove(key).is_ok() {
            removed += 1;
        }
    }

    removed
}

/// GC for IPv6 connection tracking map
fn gc_conntrack_v6(ct_map: &ConnTrackV6Map) -> u32 {
    let Ok(mut hm) = ct_map.lock() else {
        return 0;
    };

    let now_ns = get_ktime_ns();
    if now_ns == 0 {
        return 0;
    }

    let mut keys_to_remove: Vec<ConnTrackKeyIpv6> = Vec::with_capacity(256);

    for result in hm.iter() {
        if keys_to_remove.len() >= MAX_REMOVALS_PER_CYCLE {
            break;
        }
        if let Ok((key, state)) = result {
            let timeout = if state.state == CONN_ESTABLISHED {
                CONN_TIMEOUT_ESTABLISHED_NS
            } else {
                CONN_TIMEOUT_OTHER_NS
            };
            if now_ns.saturating_sub(state.last_seen) > timeout {
                keys_to_remove.push(key);
            }
        }
    }

    let mut removed = 0u32;
    for key in &keys_to_remove {
        if hm.remove(key).is_ok() {
            removed += 1;
        }
    }

    removed
}

#[cfg(test)]
mod tests {
    use super::get_ktime_ns;

    #[test]
    fn test_ktime_monotonic() {
        let t1 = get_ktime_ns();
        let t2 = get_ktime_ns();
        assert!(t1 > 0);
        assert!(t2 >= t1);
    }
}
