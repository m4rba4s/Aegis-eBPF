//! Kernel Compatibility Detection Module
//!
//! Probes the running kernel for features required by Aegis.
//! Provides clear error messages when requirements aren't met.

#![allow(dead_code)]

use std::fs;
use std::path::Path;

/// Minimum supported kernel version (BPF_MAP_TYPE_RINGBUF and CAP_BPF require >= 5.8)
pub const MIN_KERNEL_VERSION: (u32, u32) = (5, 8);

/// Kernel capabilities detected at runtime
#[derive(Debug, Clone)]
pub struct KernelCaps {
    /// Parsed kernel version (major, minor, patch)
    pub version: (u32, u32, u32),
    /// Raw kernel version string
    pub version_string: String,
    /// BPF filesystem available at /sys/fs/bpf
    pub has_bpf_fs: bool,
    /// XDP support (kernel >= 4.8)
    pub has_xdp: bool,
    /// XDP driver mode (kernel >= 4.12)
    pub has_xdp_driver: bool,
    /// LPM Trie maps (kernel >= 4.11)
    pub has_lpm_trie: bool,
    /// LRU Hash maps (kernel >= 4.10) — used by RATE_LIMIT, PORT_SCAN
    pub has_lru_hash: bool,
    /// Per-CPU arrays (kernel >= 4.6)
    pub has_percpu_array: bool,
    /// TC classifier (kernel >= 4.1)
    pub has_tc_clsact: bool,
    /// BPF RingBuf maps (kernel >= 5.8) — used by EVENTS, EVENTS_IPV6
    pub has_ringbuf: bool,
    /// CAP_BPF separate cap (kernel >= 5.8) — without this, needs CAP_SYS_ADMIN
    pub has_cap_bpf: bool,
    /// Memory lock unlimited or kernel >= 5.11
    pub memlock_ok: bool,
}

impl KernelCaps {
    /// XDP BPF links (`BPF_LINK_CREATE` / pinning) require kernel >= 5.9.
    pub fn supports_xdp_bpf_link(&self) -> bool {
        self.version >= (5, 9, 0)
    }

    /// TCX BPF links (`BPF_TCX_EGRESS` / pinning) require kernel >= 6.6.
    pub fn supports_tcx_bpf_link(&self) -> bool {
        self.version >= (6, 6, 0)
    }

    /// Detect kernel capabilities
    pub fn detect() -> Self {
        let version_string = Self::read_kernel_version();
        let version = Self::parse_version(&version_string);

        KernelCaps {
            version,
            version_string: version_string.clone(),
            has_bpf_fs: Path::new("/sys/fs/bpf").exists(),
            has_xdp: version >= (4, 8, 0),
            has_xdp_driver: version >= (4, 12, 0),
            has_lpm_trie: version >= (4, 11, 0),
            has_lru_hash: version >= (4, 10, 0),
            has_percpu_array: version >= (4, 6, 0),
            has_tc_clsact: version >= (4, 1, 0),
            has_ringbuf: version >= (5, 8, 0),
            has_cap_bpf: version >= (5, 8, 0),
            memlock_ok: version >= (5, 11, 0) || Self::check_memlock(),
        }
    }

    /// Validate that all required features are available
    pub fn validate(&self) -> Result<(), String> {
        let mut errors = Vec::new();

        // Check minimum kernel version
        if (self.version.0, self.version.1) < MIN_KERNEL_VERSION {
            errors.push(format!(
                "Kernel {}.{}.{} is too old. Aegis requires >= {}.{}",
                self.version.0,
                self.version.1,
                self.version.2,
                MIN_KERNEL_VERSION.0,
                MIN_KERNEL_VERSION.1
            ));
        }

        // Check BPF filesystem
        if !self.has_bpf_fs {
            errors.push("BPF filesystem not mounted at /sys/fs/bpf".to_string());
        }

        // Check XDP support
        if !self.has_xdp {
            errors.push("XDP not supported (requires kernel >= 4.8)".to_string());
        }

        // Check LPM Trie (needed for CIDR blocklists)
        if !self.has_lpm_trie {
            errors.push("LPM Trie maps not supported (requires kernel >= 4.11)".to_string());
        }

        // Check LRU Hash (needed for RATE_LIMIT and PORT_SCAN maps)
        if !self.has_lru_hash {
            errors.push("LRU Hash maps not supported (requires kernel >= 4.10)".to_string());
        }

        // Check BPF RingBuf (needed for EVENTS / EVENTS_IPV6)
        if !self.has_ringbuf {
            errors.push("BPF RingBuf maps not supported (requires kernel >= 5.8)".to_string());
        }

        // Check memlock
        if !self.memlock_ok {
            errors.push("Insufficient locked memory. Run with: ulimit -l unlimited".to_string());
        }

        if errors.is_empty() {
            Ok(())
        } else {
            Err(errors.join("\n"))
        }
    }

    /// Print detected capabilities
    pub fn print_summary(&self) {
        println!(
            "🔍 Kernel: {} ({}.{}.{})",
            self.version_string, self.version.0, self.version.1, self.version.2
        );

        let check = |ok: bool| if ok { "✅" } else { "❌" };

        println!("   {} BPF filesystem", check(self.has_bpf_fs));
        println!("   {} XDP support", check(self.has_xdp));
        println!("   {} XDP driver mode", check(self.has_xdp_driver));
        println!("   {} LPM Trie maps", check(self.has_lpm_trie));
        println!("   {} LRU Hash maps", check(self.has_lru_hash));
        println!("   {} TC clsact qdisc", check(self.has_tc_clsact));
        println!("   {} BPF RingBuf (5.8+)", check(self.has_ringbuf));
        println!("   {} CAP_BPF (5.8+)", check(self.has_cap_bpf));
        println!("   {} Memory lock", check(self.memlock_ok));
    }

    /// Read kernel version from /proc/version or uname
    fn read_kernel_version() -> String {
        // Try /proc/version first
        if let Ok(content) = fs::read_to_string("/proc/version") {
            // Format: "Linux version X.Y.Z-..."
            if let Some(ver) = content.split_whitespace().nth(2) {
                return ver.to_string();
            }
        }

        // Fallback to uname -r via /proc/sys/kernel/osrelease
        fs::read_to_string("/proc/sys/kernel/osrelease")
            .map(|s| s.trim().to_string())
            .unwrap_or_else(|_| "unknown".to_string())
    }

    /// Parse version string like "5.15.0-generic" into (5, 15, 0)
    fn parse_version(version_str: &str) -> (u32, u32, u32) {
        let parts: Vec<&str> = version_str
            .split(|c: char| !c.is_ascii_digit())
            .filter(|s| !s.is_empty())
            .take(3)
            .collect();

        let major = parts.first().and_then(|s| s.parse().ok()).unwrap_or(0);
        let minor = parts.get(1).and_then(|s| s.parse().ok()).unwrap_or(0);
        let patch = parts.get(2).and_then(|s| s.parse().ok()).unwrap_or(0);

        (major, minor, patch)
    }

    /// Check if memlock rlimit is sufficient
    fn check_memlock() -> bool {
        // Try to read current limits
        // If unlimited or >= 64MB, we're good
        unsafe {
            let mut rlim = libc::rlimit {
                rlim_cur: 0,
                rlim_max: 0,
            };
            if libc::getrlimit(libc::RLIMIT_MEMLOCK, &mut rlim) == 0 {
                // RLIM_INFINITY or at least 64MB
                rlim.rlim_cur == libc::RLIM_INFINITY || rlim.rlim_cur >= 64 * 1024 * 1024
            } else {
                false
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_version() {
        assert_eq!(KernelCaps::parse_version("5.15.0-generic"), (5, 15, 0));
        assert_eq!(KernelCaps::parse_version("6.1.0"), (6, 1, 0));
        assert_eq!(
            KernelCaps::parse_version("4.18.0-372.el8.x86_64"),
            (4, 18, 0)
        );
        assert_eq!(KernelCaps::parse_version("5.4"), (5, 4, 0));
    }

    #[test]
    fn test_detect() {
        let caps = KernelCaps::detect();
        // Should at least parse something
        assert!(caps.version.0 > 0);
    }

    #[test]
    fn test_ringbuf_and_min_kernel_validation() {
        let old_caps = KernelCaps {
            version: (5, 4, 0),
            version_string: "5.4.0".to_string(),
            has_bpf_fs: true,
            has_xdp: true,
            has_xdp_driver: true,
            has_lpm_trie: true,
            has_lru_hash: true,
            has_percpu_array: true,
            has_tc_clsact: true,
            has_ringbuf: false,
            has_cap_bpf: false,
            memlock_ok: true,
        };
        let err = old_caps.validate().unwrap_err();
        assert!(err.contains("5.8"));
        assert!(err.contains("RingBuf"));

        let new_caps = KernelCaps {
            version: (5, 8, 0),
            version_string: "5.8.0".to_string(),
            has_ringbuf: true,
            has_cap_bpf: true,
            ..old_caps
        };
        assert!(new_caps.validate().is_ok());
    }

    #[test]
    fn test_bpf_link_kernel_version_gates() {
        let base = KernelCaps::detect();
        let make = |version| KernelCaps {
            version,
            ..base.clone()
        };
        assert!(!make((5, 8, 0)).supports_xdp_bpf_link());
        assert!(make((5, 9, 0)).supports_xdp_bpf_link());
        assert!(!make((5, 15, 0)).supports_tcx_bpf_link());
        assert!(!make((6, 1, 0)).supports_tcx_bpf_link());
        assert!(make((6, 6, 0)).supports_tcx_bpf_link());
    }
}
