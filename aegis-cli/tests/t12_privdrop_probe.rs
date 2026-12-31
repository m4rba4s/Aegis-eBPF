//! Single-threaded probe binary (`harness = false`) for T12 privilege-drop verification.
//!
//! Rust's `libtest` harness spawns a second OS thread even under `--test-threads=1`,
//! so `privilege::drop_privileges_single_threaded()` (which strictly requires
//! `thread_count == 1`) is exercised from a raw `fn main()`.
//!
//! Returns immediately with exit code 0 when `AEGIS_T12_CHILD` is unset so ordinary
//! non-privileged `cargo test` runs perform no privileged operations.

use aegis_cli::bpf_harness::resolve_xdp_object_path;
use aegis_cli::map_manager::BLOCK_TAG_STATIC_YAML;
use aegis_cli::privilege;
use aegis_common::FlowKey;
use aya::maps::HashMap;
use aya::programs::Xdp;
use aya::EbpfLoader;
use std::fs;
use std::net::Ipv4Addr;
use std::path::PathBuf;

fn main() {
    if std::env::var_os("AEGIS_T12_CHILD").is_none() {
        return;
    }

    let pid = std::process::id();
    assert_eq!(
        privilege::thread_count(pid).unwrap(),
        1,
        "T12 probe must start strictly single-threaded"
    );

    privilege::drop_privileges_single_threaded().unwrap();

    let pin_dir = PathBuf::from(std::env::var("AEGIS_T12_PIN_DIR").expect("AEGIS_T12_PIN_DIR"));
    let xdp_obj = std::env::var_os("AEGIS_T12_XDP_OBJ")
        .map(PathBuf::from)
        .unwrap_or_else(resolve_xdp_object_path);

    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all()
        .build()
        .unwrap();

    rt.block_on(async move {
        // Touch all 4 Tokio worker threads concurrently so they are spawned before reading /proc.
        let barrier = std::sync::Arc::new(tokio::sync::Barrier::new(4));
        let mut waiters = Vec::new();
        for _ in 0..4 {
            let b = barrier.clone();
            waiters.push(tokio::spawn(async move {
                b.wait().await;
            }));
        }
        for w in waiters {
            w.await.unwrap();
        }

        let states = privilege::read_all_thread_security_states(pid).unwrap();
        assert!(
            states.len() >= 5,
            "T12: expected main + 4 Tokio worker threads (>= 5), got {}",
            states.len()
        );
        let baseline = privilege::assert_all_threads_identical(pid).unwrap();
        println!(
            "T12 verified {} identical threads: uid=[{}] gid=[{}] NoNewPrivs={} CapEff={:#x} CapPrm={:#x} CapBnd={:#x} CapInh={:#x} CapAmb={:#x}",
            states.len(),
            baseline.uid,
            baseline.gid,
            baseline.no_new_privs,
            baseline.cap_eff,
            baseline.cap_prm,
            baseline.cap_bnd,
            baseline.cap_inh,
            baseline.cap_amb
        );

        let uid_parts: Vec<&str> = baseline.uid.split_whitespace().collect();
        assert_eq!(uid_parts.len(), 4);
        for u in uid_parts {
            assert_ne!(u, "0", "T12: thread must not remain root");
            assert_ne!(u, "1000", "T12: poisoned SUDO_UID=1000 must be ignored");
        }
        assert_eq!(baseline.no_new_privs, 1);
        assert_eq!(baseline.cap_inh, 0);
        assert_eq!(baseline.cap_amb, 0);
        assert_eq!(baseline.cap_eff, baseline.cap_prm);
        assert_ne!(baseline.cap_eff & (1u64 << 39), 0, "CAP_BPF must be set");
        assert_ne!(
            baseline.cap_eff & (1u64 << 12),
            0,
            "CAP_NET_ADMIN must be set"
        );
        assert_eq!(baseline.cap_bnd & (1u64 << 21), 0, "CAP_SYS_ADMIN dropped");
        assert_eq!(baseline.cap_bnd & (1u64 << 7), 0, "CAP_SETUID dropped");
        assert_eq!(baseline.cap_bnd & (1u64 << 6), 0, "CAP_SETGID dropped");
        assert_eq!(baseline.cap_bnd & (1u64 << 8), 0, "CAP_SETPCAP dropped");

        // Verify real eBPF load + map insert/delete + pin + freeze + cleanup work from a worker thread.
        let pin_dir_worker = pin_dir.clone();
        tokio::spawn(async move {
            let mut bpf = EbpfLoader::new()
                .map_pin_path(&pin_dir_worker)
                .load_file(&xdp_obj)
                .expect("T12 worker: EbpfLoader::load_file failed after privdrop");
            {
                let xdp: &mut Xdp = bpf
                    .program_mut("xdp_firewall")
                    .unwrap()
                    .try_into()
                    .unwrap();
                xdp.load()
                    .expect("T12 worker: Xdp::load failed after privdrop");
            }
            let blocklist_pin = pin_dir_worker.join("BLOCKLIST");
            let mut bl: HashMap<_, FlowKey, u32> =
                HashMap::try_from(bpf.take_map("BLOCKLIST").unwrap()).unwrap();
            let key = FlowKey {
                src_ip: u32::from(Ipv4Addr::new(198, 51, 100, 12)).to_be(),
                dst_port: 443,
                proto: 6,
                _pad: 0,
            };
            bl.insert(key, BLOCK_TAG_STATIC_YAML, 0)
                .expect("T12 worker: BPF map insert failed after privdrop");
            bl.remove(&key)
                .expect("T12 worker: BPF map remove failed after privdrop");
            bl.pin(&blocklist_pin)
                .expect("T12 worker: BPF map pin failed after privdrop");
            privilege::freeze_map(blocklist_pin.to_string_lossy().as_ref());

            // Non-root service user must be able to clean up its own owned pin directory
            // (including any BPF_PIN_BY_NAME maps auto-pinned by EbpfLoader::map_pin_path).
            fs::remove_file(&blocklist_pin)
                .expect("T12 worker: failed to remove owned BLOCKLIST pin");
            fs::remove_dir_all(&pin_dir_worker)
                .expect("T12 worker: failed to remove owned pin dir");
        })
        .await
        .unwrap();
    });
}
