//! Aegis CLI library target.
//!
//! Exposes production map-population, config, command-handling, event-loop,
//! and real-bytecode `BPF_PROG_TEST_RUN` harness primitives so integration
//! tests execute the exact same code paths as the daemon.

mod alerts;
mod api_ratelimit;
pub mod bpf_harness;
pub mod cef_export;
pub mod command_handler;
pub mod compat;
pub mod config;
pub mod conntrack_gc;
mod dashboard;
pub mod dpi;
pub mod event_loop;
pub mod feeds;
pub mod fleet_client;
mod format;
pub mod geo;
pub mod hot_reload;
pub mod loader;
pub mod map_manager;
pub mod metrics;
pub mod pcap;
pub mod privilege;
mod reputation;
pub mod stats_history;
mod tls_fingerprint;
pub mod tui;
pub mod yara_engine;

pub use command_handler::AllowAction;

// ============================================================
// EMBEDDED eBPF BYTECODE (Single Binary Distribution)
// ============================================================
// If compiled with eBPF objects present, they are embedded directly.
// Use --ebpf-path / --tc-path to override with external files.

#[cfg(embedded_xdp)]
pub static EMBEDDED_XDP: &[u8] = include_bytes!(env!("AEGIS_XDP_OBJ"));

#[cfg(embedded_tc)]
pub static EMBEDDED_TC: &[u8] = include_bytes!(env!("AEGIS_TC_OBJ"));

/// Default path for external eBPF objects
pub const DEFAULT_XDP_PATH: &str = "/usr/local/share/aegis/aegis.o";
pub const DEFAULT_TC_PATH: &str = "/usr/local/share/aegis/aegis-tc.o";

#[cfg(test)]
mod tests {
    #[cfg(embedded_xdp)]
    use super::EMBEDDED_XDP;

    #[test]
    #[cfg(embedded_xdp)]
    fn test_embedded_xdp_elf_valid() {
        assert!(EMBEDDED_XDP.len() >= 4, "Embedded XDP too small");
        assert_eq!(
            &EMBEDDED_XDP[0..4],
            &[0x7f, b'E', b'L', b'F'],
            "Invalid ELF magic"
        );

        let result = object::read::File::parse(EMBEDDED_XDP);
        assert!(
            result.is_ok(),
            "Failed to parse embedded XDP: {:?}",
            result.err()
        );

        let obj = result.unwrap();
        assert_eq!(obj.format(), object::BinaryFormat::Elf, "Not an ELF file");
    }

    #[test]
    #[cfg(embedded_tc)]
    fn test_embedded_tc_elf_valid() {
        use super::EMBEDDED_TC;
        assert!(EMBEDDED_TC.len() >= 4, "Embedded TC too small");
        assert_eq!(
            &EMBEDDED_TC[0..4],
            &[0x7f, b'E', b'L', b'F'],
            "Invalid ELF magic"
        );

        let result = object::read::File::parse(EMBEDDED_TC);
        assert!(
            result.is_ok(),
            "Failed to parse embedded TC: {:?}",
            result.err()
        );
    }

    #[test]
    #[cfg(embedded_xdp)]
    fn test_aya_parse_embedded_xdp() {
        use aya::EbpfLoader;
        let result = EbpfLoader::new().btf(None).load(EMBEDDED_XDP);
        match &result {
            Ok(_) => println!("Aya parse succeeded"),
            Err(e) => {
                let err_str = format!("{:?}", e);
                assert!(
                    !err_str.contains("error parsing ELF data"),
                    "ELF parsing failed: {}",
                    err_str
                );
                println!("Aya load failed (expected in tests without root): {}", e);
            }
        }
    }
}
