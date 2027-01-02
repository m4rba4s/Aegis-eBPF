use aya::programs::links::{FdLink, PinnedLink};
use aya::programs::tc::{SchedClassifierLink, SchedClassifierLinkId};
use aya::programs::xdp::{XdpLink, XdpLinkId};
use aya::programs::{tc, SchedClassifier, TcAttachType, Xdp, XdpFlags};
use aya::{Ebpf, EbpfLoader};
use std::convert::{TryFrom, TryInto};
use std::fs;
use std::path::{Path, PathBuf};

/// Directory under the instance bpffs pin root that holds pinned BPF links.
pub fn links_dir(pin_root: &Path) -> PathBuf {
    pin_root.join("links")
}

/// Pinned bpffs path for the `xdp_firewall` link.
pub fn xdp_link_pin_path(pin_root: &Path) -> PathBuf {
    links_dir(pin_root).join("xdp_firewall")
}

/// Pinned bpffs path for the `tc_egress` link.
pub fn tc_link_pin_path(pin_root: &Path) -> PathBuf {
    links_dir(pin_root).join("tc_egress")
}

/// Handle for an attached XDP link (pinned `FdLink` on kernels >= 5.9, legacy id otherwise).
pub enum ActiveXdpLink {
    Pinned(PinnedLink),
    Unpinned(XdpLinkId),
}

/// Handle for an attached TC egress link (pinned TCX `FdLink` on kernels >= 6.6, legacy id otherwise).
pub enum ActiveTcLink {
    Pinned(PinnedLink),
    Unpinned(SchedClassifierLinkId),
}

/// Result of attaching or atomically updating a BPF link.
pub struct AttachOutcome<L> {
    pub link: L,
    pub replaced_existing: bool,
    pub mode: &'static str,
}

/// Format an explicit error when required TC egress setup fails.
pub fn required_tc_error(
    iface: &str,
    operation: &str,
    error: impl std::fmt::Display,
) -> anyhow::Error {
    anyhow::anyhow!(
        "TC egress is required by default; {operation} failed on interface '{iface}': {error}. \
         Use --no-tc only as an explicit ingress-only waiver."
    )
}

/// Name of Aegis's TC egress classifier program used for netlink filter cleanup on kernels < 6.6.
pub const TC_EGRESS_PROG_NAME: &str = "tc_egress";

/// Detach any stale netlink `tc_egress` filter attached to `iface` without deleting `clsact`.
///
/// Returns `Ok(true)` if matching filter(s) were detached, `Ok(false)` if none were found.
pub fn detach_stale_tc_program(iface: &str) -> Result<bool, std::io::Error> {
    match tc::qdisc_detach_program(iface, TcAttachType::Egress, TC_EGRESS_PROG_NAME) {
        Ok(()) => Ok(true),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e),
    }
}

/// Detach stale netlink `tc_egress` filters across all interfaces listed under `/sys/class/net`.
///
/// Treats `NotFound` and `InvalidInput` (no `clsact` qdisc present on interface) as `Ok(false)`.
pub fn detach_stale_tc_programs_all_interfaces() -> Vec<(String, Result<bool, String>)> {
    let mut results = Vec::new();
    let Ok(entries) = fs::read_dir("/sys/class/net") else {
        return results;
    };
    let mut ifaces: Vec<String> = entries
        .flatten()
        .filter_map(|e| e.file_name().into_string().ok())
        .collect();
    ifaces.sort();

    for iface in ifaces {
        match detach_stale_tc_program(&iface) {
            Ok(detached) => results.push((iface, Ok(detached))),
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::NotFound | std::io::ErrorKind::InvalidInput
                ) =>
            {
                results.push((iface, Ok(false)));
            }
            Err(e) => results.push((iface, Err(e.to_string()))),
        }
    }
    results
}

/// Return true when `qdisc_add_clsact` failed only because `clsact` already exists.
pub fn is_existing_clsact_error(error: &str) -> bool {
    error.to_ascii_lowercase().contains("exists")
}

/// Load XDP eBPF program - uses embedded bytecode if available and path is default
pub fn load_xdp_program(path: &str, pin_root: &str) -> Result<Ebpf, anyhow::Error> {
    // If embedded and using default path, use embedded bytecode
    #[cfg(embedded_xdp)]
    if path == crate::DEFAULT_XDP_PATH {
        log::debug!(
            "Loading embedded XDP program ({} bytes)",
            crate::EMBEDDED_XDP.len()
        );
        println!("📦 Loading embedded XDP program");
        return Ok(EbpfLoader::new()
            .map_pin_path(pin_root)
            .load(crate::EMBEDDED_XDP)?);
    }

    // Otherwise load from file
    if Path::new(path).exists() {
        println!("📁 Loading XDP program from: {}", path);
        Ok(EbpfLoader::new().map_pin_path(pin_root).load_file(path)?)
    } else {
        #[cfg(embedded_xdp)]
        {
            println!("⚠️  File {} not found, using embedded XDP", path);
            return Ok(EbpfLoader::new()
                .map_pin_path(pin_root)
                .load(crate::EMBEDDED_XDP)?);
        }
        #[cfg(not(embedded_xdp))]
        {
            anyhow::bail!(
                "XDP program not found at {} and no embedded bytecode available",
                path
            );
        }
    }
}

/// Load TC eBPF program - uses embedded bytecode if available and path is default.
/// Uses map_pin_path to reuse pinned maps/ring buffers such as CONFIG and EVENTS.
pub fn load_tc_program(path: &str, pin_root: &str) -> Result<Ebpf, anyhow::Error> {
    // If embedded and using default path, use embedded bytecode
    #[cfg(embedded_tc)]
    if path == crate::DEFAULT_TC_PATH {
        println!(
            "📦 Loading embedded TC program ({} bytes)",
            crate::EMBEDDED_TC.len()
        );
        // Reuse pinned maps so TC shares CONFIG/EVENTS with XDP.
        return Ok(EbpfLoader::new()
            .map_pin_path(pin_root)
            .load(crate::EMBEDDED_TC)?);
    }

    // Otherwise load from file
    if Path::new(path).exists() {
        println!("📁 Loading TC program from: {}", path);
        Ok(EbpfLoader::new().map_pin_path(pin_root).load_file(path)?)
    } else {
        #[cfg(embedded_tc)]
        {
            println!("⚠️  File {} not found, using embedded TC", path);
            return Ok(EbpfLoader::new()
                .map_pin_path(pin_root)
                .load(crate::EMBEDDED_TC)?);
        }
        #[cfg(not(embedded_tc))]
        {
            anyhow::bail!(
                "TC program not found at {} and no embedded bytecode available",
                path
            );
        }
    }
}

/// Verify and load `xdp_firewall` into the kernel WITHOUT attaching it (R6).
pub fn load_xdp_only(bpf: &mut Ebpf) -> anyhow::Result<()> {
    let program: &mut Xdp = bpf
        .program_mut("xdp_firewall")
        .ok_or_else(|| anyhow::anyhow!("xdp_firewall program not found"))?
        .try_into()?;
    program.load()?;
    Ok(())
}

/// Load and verify `tc_egress` (and ensure `clsact` qdisc) WITHOUT attaching it (R6).
pub fn load_tc_only(iface: &str, tc_path: &str, pin_root: &Path) -> anyhow::Result<Ebpf> {
    let pin_root_str = pin_root.to_string_lossy();
    let mut tc = load_tc_program(tc_path, &pin_root_str)
        .map_err(|e| required_tc_error(iface, "TC object load", e))?;

    if let Err(e) = tc::qdisc_add_clsact(iface) {
        let err_text = e.to_string();
        if !is_existing_clsact_error(&err_text) {
            return Err(required_tc_error(iface, "TC clsact qdisc setup", err_text));
        }
    }

    {
        let program = tc
            .program_mut("tc_egress")
            .ok_or_else(|| required_tc_error(iface, "TC program lookup", "tc_egress not found"))?;
        let tc_prog: &mut SchedClassifier = program
            .try_into()
            .map_err(|e| required_tc_error(iface, "TC program type conversion", e))?;
        tc_prog
            .load()
            .map_err(|e| required_tc_error(iface, "TC program load", e))?;
    }

    Ok(tc)
}

/// Attach `xdp_firewall` to `iface` and pin the BPF link under `<pin_root>/links/xdp_firewall`,
/// or atomically replace an existing pinned link via `bpf_link_update` (R6/T11).
pub fn attach_or_replace_xdp_link(
    bpf: &mut Ebpf,
    iface: &str,
    pin_root: &Path,
) -> anyhow::Result<AttachOutcome<ActiveXdpLink>> {
    let dir = links_dir(pin_root);
    fs::create_dir_all(&dir)?;
    let link_path = xdp_link_pin_path(pin_root);

    let xdp: &mut Xdp = bpf
        .program_mut("xdp_firewall")
        .ok_or_else(|| anyhow::anyhow!("xdp_firewall program not found"))?
        .try_into()?;

    let xdp_link_supported = crate::compat::KernelCaps::detect().supports_xdp_bpf_link();
    if link_path.exists() {
        if xdp_link_supported {
            let replace_res: anyhow::Result<PinnedLink> = (|| {
                let pinned = PinnedLink::from_pin(&link_path)?;
                let existing = XdpLink::try_from(FdLink::from(pinned))?;
                let link_id = xdp.attach_to_link(existing)?;
                let updated = xdp.take_link(link_id)?;
                drop(updated);
                Ok(PinnedLink::from_pin(&link_path)?)
            })();
            match replace_res {
                Ok(pinned) => {
                    return Ok(AttachOutcome {
                        link: ActiveXdpLink::Pinned(pinned),
                        replaced_existing: true,
                        mode: "bpf_link_update",
                    });
                }
                Err(e) => {
                    tracing::warn!(
                        iface = %iface,
                        path = %link_path.display(),
                        error = %e,
                        "stale XDP pinned link could not be atomically updated; removing and re-attaching"
                    );
                    let _ = fs::remove_file(&link_path);
                }
            }
        } else {
            tracing::warn!(
                iface = %iface,
                path = %link_path.display(),
                "removing stale XDP link pin on kernel < 5.9 (no BPF link pinning)"
            );
            let _ = fs::remove_file(&link_path);
        }
    }

    // Fresh attach: driver mode first, fallback to SKB/generic mode.
    let (link_id, mode, _flags) = match xdp.attach(iface, XdpFlags::default()) {
        Ok(id) => (id, "driver", XdpFlags::default()),
        Err(driver_err) => {
            tracing::info!(iface = %iface, "driver mode unavailable, falling back to SKB");
            match xdp.attach(iface, XdpFlags::SKB_MODE) {
                Ok(id) => (id, "skb", XdpFlags::SKB_MODE),
                Err(skb_err) => {
                    tracing::error!(
                        iface = %iface,
                        driver_err = %driver_err,
                        skb_err = %skb_err,
                        "XDP attach failed on both modes"
                    );
                    return Err(skb_err.into());
                }
            }
        }
    };

    if !xdp_link_supported {
        // Legacy kernels (< 5.9) return NlLink which cannot be pinned.
        // Keep the original link id directly so we never leak an attachment.
        return Ok(AttachOutcome {
            link: ActiveXdpLink::Unpinned(link_id),
            replaced_existing: false,
            mode,
        });
    }

    let owned = xdp.take_link(link_id)?;
    let fd_link = FdLink::try_from(owned)
        .map_err(|err| anyhow::anyhow!("failed to convert XDP link to FdLink: {err}"))?;
    let pinned = fd_link.pin(&link_path)?;
    Ok(AttachOutcome {
        link: ActiveXdpLink::Pinned(pinned),
        replaced_existing: false,
        mode,
    })
}

/// Attach `tc_egress` to `iface` and pin the TCX BPF link under `<pin_root>/links/tc_egress`,
/// or atomically replace an existing pinned link via `bpf_link_update` (R6/T11).
pub fn attach_or_replace_tc_link(
    tc: &mut Ebpf,
    iface: &str,
    pin_root: &Path,
) -> anyhow::Result<AttachOutcome<ActiveTcLink>> {
    let dir = links_dir(pin_root);
    fs::create_dir_all(&dir)?;
    let link_path = tc_link_pin_path(pin_root);

    let tc_prog: &mut SchedClassifier = tc
        .program_mut("tc_egress")
        .ok_or_else(|| required_tc_error(iface, "TC program lookup", "tc_egress not found"))?
        .try_into()
        .map_err(|e| required_tc_error(iface, "TC program type conversion", e))?;

    let tcx_supported = crate::compat::KernelCaps::detect().supports_tcx_bpf_link();
    if link_path.exists() {
        if tcx_supported {
            let replace_res: anyhow::Result<PinnedLink> = (|| {
                let pinned = PinnedLink::from_pin(&link_path)?;
                let existing = SchedClassifierLink::try_from(FdLink::from(pinned))?;
                let link_id = tc_prog.attach_to_link(existing)?;
                let updated = tc_prog.take_link(link_id)?;
                drop(updated);
                Ok(PinnedLink::from_pin(&link_path)?)
            })();
            match replace_res {
                Ok(pinned) => {
                    return Ok(AttachOutcome {
                        link: ActiveTcLink::Pinned(pinned),
                        replaced_existing: true,
                        mode: "tcx_link_update",
                    });
                }
                Err(e) => {
                    tracing::warn!(
                        iface = %iface,
                        path = %link_path.display(),
                        error = %e,
                        "stale TC pinned link could not be atomically updated; removing and re-attaching"
                    );
                    let _ = fs::remove_file(&link_path);
                }
            }
        } else {
            tracing::warn!(
                iface = %iface,
                path = %link_path.display(),
                "removing stale TC link pin on kernel < 6.6 (no TCX BPF link pinning)"
            );
            let _ = fs::remove_file(&link_path);
        }
    }

    if !tcx_supported {
        // Legacy kernels (< 6.6) attach via netlink clsact filter, which survives `kill -9`
        // and bpffs pin removal. Detach only our own `tc_egress` filter before re-attaching
        // so we never accumulate duplicate filters or disturb unrelated clsact filters.
        match detach_stale_tc_program(iface) {
            Ok(true) => tracing::info!(
                iface = %iface,
                "detached stale netlink tc_egress filter prior to attach"
            ),
            Ok(false) => {}
            Err(e) if e.kind() == std::io::ErrorKind::InvalidInput => {}
            Err(e) => tracing::warn!(
                iface = %iface,
                error = %e,
                "failed to check/detach stale netlink tc_egress filter prior to attach"
            ),
        }
    }

    let link_id = tc_prog
        .attach(iface, TcAttachType::Egress)
        .map_err(|e| required_tc_error(iface, "TC egress attach", e))?;

    if !tcx_supported {
        // Legacy kernels (< 6.6) use netlink clsact attachment (not FdLink).
        // Keep the original link id directly so take_link/FdLink never leaks a duplicate filter.
        tracing::info!(
            iface = %iface,
            "kernel < 6.6 has no TCX BPF link support; holding unpinned netlink TC attachment"
        );
        return Ok(AttachOutcome {
            link: ActiveTcLink::Unpinned(link_id),
            replaced_existing: false,
            mode: "netlink",
        });
    }

    let owned = tc_prog
        .take_link(link_id)
        .map_err(|e| required_tc_error(iface, "TC take_link", e))?;
    let fd_link = FdLink::try_from(owned)
        .map_err(|err| required_tc_error(iface, "TC link FdLink conversion", err))?;
    let pinned = fd_link
        .pin(&link_path)
        .map_err(|e| required_tc_error(iface, "TC link pin", e))?;
    Ok(AttachOutcome {
        link: ActiveTcLink::Pinned(pinned),
        replaced_existing: false,
        mode: "tcx",
    })
}

/// Gracefully unpin and detach an active XDP link.
pub fn detach_xdp_link(bpf: &mut Ebpf, link: &mut Option<ActiveXdpLink>) {
    match link.take() {
        Some(ActiveXdpLink::Pinned(pinned)) => match pinned.unpin() {
            Ok(fd_link) => drop(fd_link),
            Err(e) => tracing::warn!(error = %e, "failed to unpin XDP BPF link"),
        },
        Some(ActiveXdpLink::Unpinned(link_id)) => {
            if let Some(program) = bpf.program_mut("xdp_firewall") {
                if let Ok(xdp) = <&mut Xdp>::try_from(program) {
                    if let Err(e) = xdp.detach(link_id) {
                        tracing::warn!(error = %e, "failed to detach XDP link");
                    }
                }
            }
        }
        None => {}
    }
}

/// Gracefully unpin and detach an active TC egress link.
pub fn detach_tc_link(tc_bpf: Option<&mut Ebpf>, link: &mut Option<ActiveTcLink>) {
    match link.take() {
        Some(ActiveTcLink::Pinned(pinned)) => match pinned.unpin() {
            Ok(fd_link) => drop(fd_link),
            Err(e) => tracing::warn!(error = %e, "failed to unpin TC BPF link"),
        },
        Some(ActiveTcLink::Unpinned(link_id)) => {
            if let Some(tc) = tc_bpf {
                if let Some(program) = tc.program_mut("tc_egress") {
                    if let Ok(classifier) = <&mut SchedClassifier>::try_from(program) {
                        if let Err(e) = classifier.detach(link_id) {
                            tracing::warn!(error = %e, "failed to detach TC egress link");
                        }
                    }
                }
            }
        }
        None => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_link_pin_paths_under_links_dir() {
        let root = Path::new("/sys/fs/bpf/aegis/eth0/abi-v5");
        assert_eq!(links_dir(root), root.join("links"));
        assert_eq!(
            xdp_link_pin_path(root),
            root.join("links").join("xdp_firewall")
        );
        assert_eq!(tc_link_pin_path(root), root.join("links").join("tc_egress"));
    }

    #[test]
    fn test_required_tc_error_mentions_explicit_waiver() {
        let message = required_tc_error("eth0", "TC object load", "missing object").to_string();
        assert!(message.contains("TC egress is required by default"));
        assert!(message.contains("eth0"));
        assert!(message.contains("--no-tc"));
        assert!(message.contains("explicit ingress-only waiver"));
    }

    #[test]
    fn test_existing_clsact_error_detection() {
        assert!(is_existing_clsact_error("RTNETLINK answers: File exists"));
        assert!(is_existing_clsact_error("already exists"));
        assert!(!is_existing_clsact_error("operation not permitted"));
    }
}
