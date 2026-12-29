#[cfg(unix)]
pub fn freeze_map(path: &str) {
    #[repr(C, align(8))]
    struct BpfAttrObjGet {
        pathname: u64,
        bpf_fd: u32,
        file_flags: u32,
    }
    #[repr(C, align(8))]
    struct BpfAttrMapFreeze {
        map_fd: u32,
    }

    let bpf_path = match std::ffi::CString::new(path) {
        Ok(p) => p,
        Err(_) => return,
    };

    let mut attr_obj_get: BpfAttrObjGet = unsafe { std::mem::zeroed() };
    attr_obj_get.pathname = bpf_path.as_ptr() as u64;

    let fd = unsafe {
        libc::syscall(
            libc::SYS_bpf,
            7, /* BPF_OBJ_GET */
            &attr_obj_get,
            std::mem::size_of::<BpfAttrObjGet>(),
        )
    };

    if fd < 0 {
        return; // Map probably doesn't exist, ignore
    }

    let mut attr_freeze: BpfAttrMapFreeze = unsafe { std::mem::zeroed() };
    attr_freeze.map_fd = fd as u32;

    let ret = unsafe {
        libc::syscall(
            libc::SYS_bpf,
            22, /* BPF_MAP_FREEZE */
            &attr_freeze,
            std::mem::size_of::<BpfAttrMapFreeze>(),
        )
    };

    if ret == 0 {
        tracing::info!("🔒 eBPF Map {} frozen (read-only from userspace)", path);
    }
    unsafe {
        libc::close(fd as i32);
    }
}

const NOBODY_ID: u32 = 65534;

fn parse_drop_id(raw: Option<&str>, env_key: &str) -> u32 {
    match raw {
        Some(value) => match value.trim().parse::<u32>() {
            Ok(0) => {
                tracing::warn!(
                    env = env_key,
                    "Refusing to drop privileges to ID 0; falling back to {}",
                    NOBODY_ID
                );
                NOBODY_ID
            }
            Ok(id) => id,
            Err(_) => {
                tracing::warn!(
                    env = env_key,
                    value = value,
                    "Invalid numeric ID; falling back to {}",
                    NOBODY_ID
                );
                NOBODY_ID
            }
        },
        None => NOBODY_ID,
    }
}

fn resolve_drop_id(env_key: &str) -> u32 {
    let val = std::env::var(env_key).ok();
    parse_drop_id(val.as_deref(), env_key)
}

#[cfg(unix)]
pub fn drop_privileges() -> anyhow::Result<()> {
    use caps::{CapSet, Capability, CapsHashSet};

    let uid = resolve_drop_id("SUDO_UID");
    let gid = resolve_drop_id("SUDO_GID");

    // NOTE: Do NOT chown BPF maps to non-root — writable BPF maps allow
    // unprivileged modification of firewall state. Maps remain root-owned.

    caps::securebits::set_keepcaps(true)?;

    let mut keep = CapsHashSet::new();
    keep.insert(Capability::CAP_BPF);
    keep.insert(Capability::CAP_NET_ADMIN);

    // Reduce bounding set BEFORE uid change (requires CAP_SETPCAP as root)
    // Keep CAP_SETPCAP temporarily so we can modify caps after setresuid
    for cap in caps::all() {
        if !keep.contains(&cap) && cap != Capability::CAP_SETPCAP {
            let _ = caps::drop(None, CapSet::Bounding, cap);
        }
    }

    // Clear supplementary groups (fail-closed to prevent group-based access leaks)
    unsafe {
        if libc::setgroups(0, std::ptr::null()) != 0 {
            anyhow::bail!(
                "Failed to clear supplementary groups: {}",
                std::io::Error::last_os_error()
            );
        }
        if libc::setresgid(gid, gid, gid) != 0 {
            anyhow::bail!(
                "Failed to drop to GID {}: {}",
                gid,
                std::io::Error::last_os_error()
            );
        }
        if libc::setresuid(uid, uid, uid) != 0 {
            anyhow::bail!(
                "Failed to drop to UID {}: {}",
                uid,
                std::io::Error::last_os_error()
            );
        }
        if libc::getuid() != uid || libc::geteuid() != uid {
            anyhow::bail!(
                "UID verification failed after setresuid (expected {}, got uid={}, euid={})",
                uid,
                libc::getuid(),
                libc::geteuid()
            );
        }
    }

    // Set effective + permitted to minimum needed
    caps::set(None, CapSet::Effective, &keep)?;
    caps::set(None, CapSet::Permitted, &keep)?;

    // Clear inheritable (no caps pass to child processes)
    caps::set(None, CapSet::Inheritable, &CapsHashSet::new())?;

    // Now drop CAP_SETPCAP from bounding set (no longer needed)
    let _ = caps::drop(None, CapSet::Bounding, Capability::CAP_SETPCAP);

    // Prevent regaining caps via execve
    if let Err(e) = caps::securebits::set_keepcaps(false) {
        anyhow::bail!("Failed to clear keepcaps securebit: {}", e);
    }

    let prctl_ret = unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) };
    if prctl_ret != 0 {
        anyhow::bail!(
            "Failed to enable PR_SET_NO_NEW_PRIVS: {}",
            std::io::Error::last_os_error()
        );
    }

    tracing::info!(
        uid = uid,
        gid = gid,
        "🛡️ Privileges dropped. Retained CAP_BPF & CAP_NET_ADMIN with NO_NEW_PRIVS."
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{parse_drop_id, NOBODY_ID};

    #[test]
    fn test_resolve_drop_id_rejects_root() {
        assert_eq!(parse_drop_id(Some("0"), "SUDO_UID"), NOBODY_ID);
        assert_eq!(parse_drop_id(Some(" 0 "), "SUDO_GID"), NOBODY_ID);
    }

    #[test]
    fn test_resolve_drop_id_valid_and_fallback() {
        assert_eq!(parse_drop_id(Some("1000"), "SUDO_UID"), 1000);
        assert_eq!(parse_drop_id(Some("995"), "SUDO_GID"), 995);
        assert_eq!(parse_drop_id(None, "SUDO_UID"), NOBODY_ID);
        assert_eq!(parse_drop_id(Some("not_a_number"), "SUDO_UID"), NOBODY_ID);
    }
}
