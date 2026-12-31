use std::ffi::CString;
use std::fs;
use std::path::Path;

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

    let bpf_path = match CString::new(path) {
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

pub const DEFAULT_SERVICE_USER: &str = "aegis";
pub const NOBODY_ID: u32 = 65534;

/// Parse a numeric UID/GID from env, rejecting `0` (root), empty strings, and garbage.
pub fn parse_non_root_id(raw: Option<&str>, env_key: &str) -> Option<u32> {
    let value = raw?.trim();
    if value.is_empty() {
        return None;
    }
    match value.parse::<u32>() {
        Ok(0) => {
            tracing::warn!(env = env_key, "Refusing to drop privileges to ID 0");
            None
        }
        Ok(id) => Some(id),
        Err(_) => {
            tracing::warn!(env = env_key, value = value, "Invalid numeric ID");
            None
        }
    }
}

/// Look up a dedicated non-root system account via `getpwnam(3)`.
#[cfg(unix)]
pub fn lookup_passwd_user(username: &str) -> Option<(u32, u32)> {
    let trimmed = username.trim();
    if trimmed.is_empty() || trimmed == "root" {
        return None;
    }
    let cname = CString::new(trimmed).ok()?;
    let pw = unsafe { libc::getpwnam(cname.as_ptr()) };
    if pw.is_null() {
        return None;
    }
    let uid = unsafe { (*pw).pw_uid };
    let gid = unsafe { (*pw).pw_gid };
    if uid == 0 || gid == 0 {
        tracing::warn!(
            user = trimmed,
            uid = uid,
            gid = gid,
            "Refusing passwd account with root UID/GID"
        );
        return None;
    }
    Some((uid, gid))
}

/// Resolve the dedicated service account `(uid, gid)` without ever reading `SUDO_UID`/`SUDO_GID` (T12).
///
/// Precedence:
/// 1. Explicit non-zero `AEGIS_UID` and `AEGIS_GID`
/// 2. `getpwnam(AEGIS_USER)` (defaults to `"aegis"`)
/// 3. `nobody:nobody` (`65534:65534`) fallback
pub fn resolve_service_account_from(
    aegis_uid: Option<&str>,
    aegis_gid: Option<&str>,
    aegis_user: Option<&str>,
) -> (u32, u32) {
    if let (Some(uid), Some(gid)) = (
        parse_non_root_id(aegis_uid, "AEGIS_UID"),
        parse_non_root_id(aegis_gid, "AEGIS_GID"),
    ) {
        return (uid, gid);
    }

    let user = aegis_user
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(DEFAULT_SERVICE_USER);
    #[cfg(unix)]
    if let Some(pair) = lookup_passwd_user(user) {
        return pair;
    }

    tracing::warn!(
        user = user,
        "Dedicated service account unavailable; falling back to nobody ({}:{})",
        NOBODY_ID,
        NOBODY_ID
    );
    (NOBODY_ID, NOBODY_ID)
}

/// Resolve the dedicated service account from process environment / passwd database.
pub fn resolve_service_account() -> (u32, u32) {
    let uid = std::env::var("AEGIS_UID").ok();
    let gid = std::env::var("AEGIS_GID").ok();
    let user = std::env::var("AEGIS_USER").ok();
    resolve_service_account_from(uid.as_deref(), gid.as_deref(), user.as_deref())
}

#[cfg(unix)]
fn chown_and_chmod(path: &Path, uid: u32, gid: u32, mode: u32) -> anyhow::Result<()> {
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::PermissionsExt;

    let cpath = CString::new(path.as_os_str().as_bytes())
        .map_err(|_| anyhow::anyhow!("Invalid NUL byte in path '{}'", path.display()))?;
    if unsafe { libc::chown(cpath.as_ptr(), uid, gid) } != 0 {
        anyhow::bail!(
            "Failed to chown '{}' to {}:{}: {}",
            path.display(),
            uid,
            gid,
            std::io::Error::last_os_error()
        );
    }
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).map_err(|e| {
        anyhow::anyhow!("Failed to chmod '{}' to {:o}: {}", path.display(), mode, e)
    })?;
    Ok(())
}

/// Prepare the instance bpffs pin directory (and `links/` subdir) owned by the
/// dedicated service account so the non-root daemon can pin and clean up its own
/// maps and links on shutdown (T12).
#[cfg(unix)]
pub fn prepare_owned_pin_dir(pin_root: &Path, uid: u32, gid: u32) -> anyhow::Result<()> {
    use std::os::unix::fs::PermissionsExt;

    let links = pin_root.join("links");
    fs::create_dir_all(&links)?;
    if unsafe { libc::geteuid() } == 0 {
        let bpffs_root = Path::new("/sys/fs/bpf");
        if pin_root.starts_with(bpffs_root) {
            let meta = fs::metadata(bpffs_root)?;
            let mode = meta.permissions().mode();
            if (mode & 0o001) == 0 {
                // Grant search/traverse-only (g+x,o+x) without adding read/write.
                fs::set_permissions(bpffs_root, fs::Permissions::from_mode(mode | 0o011)).map_err(
                    |e| {
                        anyhow::anyhow!(
                            "Failed to set traverse bit on '{}': {e}",
                            bpffs_root.display()
                        )
                    },
                )?;
            }

            let mut cur = pin_root.parent();
            while let Some(dir) = cur {
                if dir == bpffs_root || dir == Path::new("/") {
                    break;
                }
                chown_and_chmod(dir, uid, gid, 0o750)?;
                cur = dir.parent();
            }
        } else if let Some(parent) = pin_root.parent() {
            if parent != bpffs_root && parent != Path::new("/") {
                chown_and_chmod(parent, uid, gid, 0o750)?;
            }
        }
        chown_and_chmod(pin_root, uid, gid, 0o700)?;
        chown_and_chmod(&links, uid, gid, 0o700)?;
    }
    Ok(())
}

/// Snapshot of security-relevant credential fields from `/proc/<pid>/task/<tid>/status`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ThreadSecurityState {
    pub uid: String,
    pub gid: String,
    pub no_new_privs: u8,
    pub cap_inh: u64,
    pub cap_prm: u64,
    pub cap_eff: u64,
    pub cap_bnd: u64,
    pub cap_amb: u64,
}

fn parse_proc_status_str(content: &str) -> anyhow::Result<ThreadSecurityState> {
    let mut uid = None;
    let mut gid = None;
    let mut no_new_privs = None;
    let mut cap_inh = None;
    let mut cap_prm = None;
    let mut cap_eff = None;
    let mut cap_bnd = None;
    let mut cap_amb = None;

    for line in content.lines() {
        if let Some(v) = line.strip_prefix("Uid:") {
            uid = Some(v.split_whitespace().collect::<Vec<_>>().join(" "));
        } else if let Some(v) = line.strip_prefix("Gid:") {
            gid = Some(v.split_whitespace().collect::<Vec<_>>().join(" "));
        } else if let Some(v) = line.strip_prefix("NoNewPrivs:") {
            no_new_privs = Some(v.trim().parse::<u8>()?);
        } else if let Some(v) = line.strip_prefix("CapInh:") {
            cap_inh = Some(u64::from_str_radix(v.trim(), 16)?);
        } else if let Some(v) = line.strip_prefix("CapPrm:") {
            cap_prm = Some(u64::from_str_radix(v.trim(), 16)?);
        } else if let Some(v) = line.strip_prefix("CapEff:") {
            cap_eff = Some(u64::from_str_radix(v.trim(), 16)?);
        } else if let Some(v) = line.strip_prefix("CapBnd:") {
            cap_bnd = Some(u64::from_str_radix(v.trim(), 16)?);
        } else if let Some(v) = line.strip_prefix("CapAmb:") {
            cap_amb = Some(u64::from_str_radix(v.trim(), 16)?);
        }
    }

    Ok(ThreadSecurityState {
        uid: uid.ok_or_else(|| anyhow::anyhow!("missing Uid in proc status"))?,
        gid: gid.ok_or_else(|| anyhow::anyhow!("missing Gid in proc status"))?,
        no_new_privs: no_new_privs
            .ok_or_else(|| anyhow::anyhow!("missing NoNewPrivs in proc status"))?,
        cap_inh: cap_inh.ok_or_else(|| anyhow::anyhow!("missing CapInh in proc status"))?,
        cap_prm: cap_prm.ok_or_else(|| anyhow::anyhow!("missing CapPrm in proc status"))?,
        cap_eff: cap_eff.ok_or_else(|| anyhow::anyhow!("missing CapEff in proc status"))?,
        cap_bnd: cap_bnd.ok_or_else(|| anyhow::anyhow!("missing CapBnd in proc status"))?,
        cap_amb: cap_amb.ok_or_else(|| anyhow::anyhow!("missing CapAmb in proc status"))?,
    })
}

/// Count active OS threads in `pid` via `/proc/<pid>/task`.
pub fn thread_count(pid: u32) -> anyhow::Result<usize> {
    let task_dir = format!("/proc/{pid}/task");
    let count = fs::read_dir(&task_dir)
        .map_err(|e| anyhow::anyhow!("Failed to read {task_dir}: {e}"))?
        .count();
    Ok(count)
}

/// Read security credentials from `/proc/<pid>/task/<tid>/status` for every thread.
pub fn read_all_thread_security_states(
    pid: u32,
) -> anyhow::Result<Vec<(u32, ThreadSecurityState)>> {
    let task_dir = format!("/proc/{pid}/task");
    let mut states = Vec::new();
    for entry in fs::read_dir(&task_dir)? {
        let entry = entry?;
        let tid_str = entry.file_name().to_string_lossy().to_string();
        let tid: u32 = match tid_str.parse() {
            Ok(id) => id,
            Err(_) => continue,
        };
        let status_path = entry.path().join("status");
        let content = fs::read_to_string(&status_path)
            .map_err(|e| anyhow::anyhow!("Failed to read {}: {e}", status_path.display()))?;
        let state = parse_proc_status_str(&content)
            .map_err(|e| anyhow::anyhow!("Failed to parse {}: {e}", status_path.display()))?;
        states.push((tid, state));
    }
    states.sort_by_key(|(tid, _)| *tid);
    Ok(states)
}

fn check_thread_states_identical(
    states: &[(u32, ThreadSecurityState)],
) -> anyhow::Result<ThreadSecurityState> {
    let Some((first_tid, first)) = states.first() else {
        anyhow::bail!("no threads found in /proc/<pid>/task");
    };
    for (tid, state) in &states[1..] {
        if state != first {
            anyhow::bail!(
                "thread security state mismatch between tid {first_tid} ({first:?}) and tid {tid} ({state:?})"
            );
        }
    }
    Ok(first.clone())
}

/// Assert that every thread in `pid` shares identical UID/GID/NoNewPrivs/capability masks.
pub fn assert_all_threads_identical(pid: u32) -> anyhow::Result<ThreadSecurityState> {
    let states = read_all_thread_security_states(pid)?;
    check_thread_states_identical(&states)
}

/// Drop privileges **strictly while single-threaded** (before creating Tokio runtime, T12).
///
/// - Fails immediately if `thread_count(pid) != 1` so capabilities/NoNewPrivs can never
///   diverge across worker threads.
/// - Never reads `SUDO_UID` or `SUDO_GID`.
/// - When started as root: drops to the dedicated `aegis` system account keeping only
///   `CAP_BPF`, `CAP_NET_ADMIN` (and `CAP_PERFMON` if held), clears ambient/inheritable/bounding,
///   and sets `PR_SET_NO_NEW_PRIVS`.
/// - When already started non-root (e.g., systemd `User=aegis` + `AmbientCapabilities`):
///   verifies `CAP_BPF` and `CAP_NET_ADMIN` are effective, trims excess caps, clears
///   ambient/inheritable, and ensures `PR_SET_NO_NEW_PRIVS`.
#[cfg(unix)]
pub fn drop_privileges_single_threaded() -> anyhow::Result<()> {
    use caps::{CapSet, Capability, CapsHashSet};

    let pid = std::process::id();
    let threads = thread_count(pid)?;
    if threads != 1 {
        anyhow::bail!(
            "Refusing to drop privileges in multi-threaded process ({threads} threads); \
             call drop_privileges_single_threaded() before creating the async runtime"
        );
    }

    let mut keep = CapsHashSet::new();
    keep.insert(Capability::CAP_BPF);
    keep.insert(Capability::CAP_NET_ADMIN);
    if caps::has_cap(None, CapSet::Permitted, Capability::CAP_PERFMON).unwrap_or(false) {
        keep.insert(Capability::CAP_PERFMON);
    }

    let euid = unsafe { libc::geteuid() };
    if euid == 0 {
        let (uid, gid) = resolve_service_account();
        if uid == 0 || gid == 0 {
            anyhow::bail!("Refusing to drop privileges to root ({uid}:{gid})");
        }

        // NOTE: Do NOT chown BPF maps to arbitrary users. Pin directories are owned
        // exclusively by the dedicated service account via prepare_owned_pin_dir().
        caps::securebits::set_keepcaps(true)?;

        // Reduce bounding set BEFORE uid change (keep CAP_SETPCAP briefly for capset).
        for cap in caps::all() {
            if !keep.contains(&cap) && cap != Capability::CAP_SETPCAP {
                let _ = caps::drop(None, CapSet::Bounding, cap);
            }
        }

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
            if libc::getuid() != uid || libc::geteuid() != uid || libc::getuid() == 0 {
                anyhow::bail!(
                    "UID verification failed after setresuid (expected {}, got uid={}, euid={})",
                    uid,
                    libc::getuid(),
                    libc::geteuid()
                );
            }
        }

        let mut keep_with_setpcap = keep.clone();
        keep_with_setpcap.insert(Capability::CAP_SETPCAP);
        caps::set(None, CapSet::Effective, &keep_with_setpcap)?;
        caps::drop(None, CapSet::Bounding, Capability::CAP_SETPCAP)
            .map_err(|e| anyhow::anyhow!("Failed to drop CAP_SETPCAP from bounding set: {e}"))?;
        caps::securebits::set_keepcaps(false)
            .map_err(|e| anyhow::anyhow!("Failed to clear keepcaps securebit: {e}"))?;

        caps::set(None, CapSet::Effective, &keep)?;
        caps::set(None, CapSet::Permitted, &keep)?;
        caps::set(None, CapSet::Inheritable, &CapsHashSet::new())?;
        let _ = caps::clear(None, CapSet::Ambient);

        if unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) } != 0 {
            anyhow::bail!(
                "Failed to enable PR_SET_NO_NEW_PRIVS: {}",
                std::io::Error::last_os_error()
            );
        }

        tracing::info!(
            uid = uid,
            gid = gid,
            "🛡️ Single-threaded privilege drop complete (CAP_BPF + CAP_NET_ADMIN, NO_NEW_PRIVS)."
        );
    } else {
        let uid = unsafe { libc::getuid() };
        if uid == 0 || euid == 0 {
            anyhow::bail!("Mixed root/non-root credentials detected (uid={uid}, euid={euid})");
        }
        if !caps::has_cap(None, CapSet::Effective, Capability::CAP_BPF).unwrap_or(false)
            || !caps::has_cap(None, CapSet::Effective, Capability::CAP_NET_ADMIN).unwrap_or(false)
        {
            anyhow::bail!(
                "Non-root execution (uid={uid}) lacks required effective CAP_BPF / CAP_NET_ADMIN capabilities"
            );
        }

        let _ = caps::clear(None, CapSet::Ambient);
        let _ = caps::set(None, CapSet::Inheritable, &CapsHashSet::new());
        caps::set(None, CapSet::Effective, &keep)?;
        caps::set(None, CapSet::Permitted, &keep)?;

        if unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) } != 0 {
            anyhow::bail!(
                "Failed to enable PR_SET_NO_NEW_PRIVS: {}",
                std::io::Error::last_os_error()
            );
        }

        tracing::info!(
            uid = uid,
            gid = unsafe { libc::getgid() },
            "🛡️ Running pre-dropped as dedicated service user with minimal BPF capabilities."
        );
    }

    Ok(())
}

/// Legacy entrypoint delegating to [`drop_privileges_single_threaded`].
#[cfg(unix)]
pub fn drop_privileges() -> anyhow::Result<()> {
    drop_privileges_single_threaded()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_non_root_id_rejects_root_and_invalid() {
        assert_eq!(parse_non_root_id(Some("0"), "AEGIS_UID"), None);
        assert_eq!(parse_non_root_id(Some(" 0 "), "AEGIS_GID"), None);
        assert_eq!(parse_non_root_id(Some(""), "AEGIS_UID"), None);
        assert_eq!(parse_non_root_id(Some("not_a_number"), "AEGIS_UID"), None);
        assert_eq!(parse_non_root_id(None, "AEGIS_UID"), None);
        assert_eq!(parse_non_root_id(Some("949"), "AEGIS_UID"), Some(949));
        assert_eq!(parse_non_root_id(Some("948"), "AEGIS_GID"), Some(948));
    }

    #[test]
    fn test_resolve_service_account_ignores_sudo_uid() {
        // Explicit AEGIS_UID/AEGIS_GID wins regardless of SUDO_UID/SUDO_GID in env.
        assert_eq!(
            resolve_service_account_from(Some("949"), Some("948"), None),
            (949, 948)
        );
        // Unknown user falls back to nobody:nobody (never root, never SUDO_UID).
        assert_eq!(
            resolve_service_account_from(None, None, Some("nonexistent_aegis_user_t12")),
            (NOBODY_ID, NOBODY_ID)
        );
        // Root user explicitly refused.
        assert_eq!(
            resolve_service_account_from(Some("0"), Some("0"), Some("root")),
            (NOBODY_ID, NOBODY_ID)
        );
    }

    #[test]
    fn test_parse_proc_status_and_detect_thread_mismatch() {
        let sample = "\
Name:\taegis-cli
Uid:\t949\t949\t949\t949
Gid:\t948\t948\t948\t948
NoNewPrivs:\t1
CapInh:\t0000000000000000
CapPrm:\t0000008000001000
CapEff:\t0000008000001000
CapBnd:\t0000008000001000
CapAmb:\t0000000000000000
";
        let a = parse_proc_status_str(sample).unwrap();
        assert_eq!(a.uid, "949 949 949 949");
        assert_eq!(a.gid, "948 948 948 948");
        assert_eq!(a.no_new_privs, 1);
        assert_eq!(a.cap_eff, (1u64 << 39) | (1u64 << 12));
        assert_eq!(a.cap_inh, 0);
        assert_eq!(a.cap_amb, 0);

        let mut b = a.clone();
        b.no_new_privs = 0;
        assert!(check_thread_states_identical(&[(1, a.clone()), (2, a.clone())]).is_ok());
        assert!(check_thread_states_identical(&[(1, a), (2, b)]).is_err());
    }

    #[test]
    fn test_drop_privileges_refuses_multi_threaded_process() {
        // Under default multi-threaded `cargo test`, a second thread exists;
        // verify our guard catches it cleanly without mutating credentials.
        let (tx, rx) = std::sync::mpsc::channel();
        let handle = std::thread::spawn(move || {
            rx.recv().ok();
        });
        let count = thread_count(std::process::id()).unwrap();
        assert!(count >= 2);
        let err = drop_privileges_single_threaded().unwrap_err();
        assert!(err.to_string().contains("multi-threaded"));
        let _ = tx.send(());
        let _ = handle.join();
    }
}
