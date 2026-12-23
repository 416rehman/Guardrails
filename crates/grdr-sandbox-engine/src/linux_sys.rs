// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

#![deny(clippy::arithmetic_side_effects)]

#[cfg(target_os = "linux")]
use std::os::unix::process::CommandExt;
use std::process::Command;

use crate::SandboxError;
#[cfg(target_os = "linux")]
use crate::linux_landlock::apply_landlock_pre_exec;
pub use crate::linux_landlock::{
    LANDLOCK_ACCESS_NET_BIND_TCP, LANDLOCK_ACCESS_NET_CONNECT_TCP, LANDLOCK_FILE_ONLY_MASK,
    LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET, LANDLOCK_SCOPE_SIGNAL, LandlockCoverage, LandlockEntry,
    collect_landlock_c_paths, compute_landlock_coverage, probe_landlock_abi,
};
use crate::linux_notify::NotifyInstall;
use crate::linux_seccomp::BpfFilterInsn;

/// What the child gives up about its privileges before exec.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChildPrivilegeStep {
    /// The child keeps what it inherits.
    Keep,
    /// `PR_SET_NO_NEW_PRIVS`: exec cannot gain privileges through set-user-ID or file
    /// capabilities.
    NoNewPrivs,
    /// No new privileges, and every capability dropped: ambient, bounding (when the process
    /// may change it) and the effective, permitted and inheritable sets.
    DropCapabilities,
}

impl ChildPrivilegeStep {
    /// The step for a launch that does or does not set no-new-privileges.
    pub fn no_new_privs(enabled: bool) -> Self {
        if enabled {
            Self::NoNewPrivs
        } else {
            Self::Keep
        }
    }
}

#[cfg(target_os = "linux")]
pub struct SeccompPipeGuard {
    read_fd: libc::c_int,
}

#[cfg(not(target_os = "linux"))]
pub struct SeccompPipeGuard;

#[cfg(target_os = "linux")]
impl Drop for SeccompPipeGuard {
    #[allow(unsafe_code, reason = "close inherited bwrap seccomp pipe descriptor")]
    fn drop(&mut self) {
        if self.read_fd >= 0 {
            // SAFETY: read_fd is an owned open pipe descriptor created by create_bwrap_seccomp_pipe.
            unsafe {
                libc::close(self.read_fd);
            }
        }
    }
}

#[cfg(target_os = "linux")]
#[allow(
    unsafe_code,
    reason = "create pipe carrying seccomp-BPF filter bytes for bwrap --seccomp fd"
)]
pub fn create_bwrap_seccomp_pipe(
    insns: &[BpfFilterInsn],
) -> Result<(SeccompPipeGuard, libc::c_int), SandboxError> {
    let mut raw_bytes = Vec::with_capacity(insns.len().saturating_mul(8));
    for insn in insns {
        raw_bytes.extend_from_slice(&insn.code.to_ne_bytes());
        raw_bytes.push(insn.jt);
        raw_bytes.push(insn.jf);
        raw_bytes.extend_from_slice(&insn.k.to_ne_bytes());
    }
    let mut fds: [libc::c_int; 2] = [-1, -1];
    // SAFETY: fds points to stack [c_int; 2] initialized atomically with O_CLOEXEC by pipe2.
    if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
        return Err(SandboxError::ContainmentSetup(format!(
            "pipe2 failed: {}",
            std::io::Error::last_os_error()
        )));
    }
    let [read_fd, write_fd] = fds;
    let mut written = 0usize;
    while let Some(rem) = raw_bytes.get(written..) {
        if rem.is_empty() {
            break;
        }
        // SAFETY: write_fd is open pipe write end and rem is valid initialized byte slice.
        let n = unsafe { libc::write(write_fd, rem.as_ptr().cast::<libc::c_void>(), rem.len()) };
        if n < 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            // SAFETY: close both pipe descriptors before returning write error.
            unsafe {
                libc::close(write_fd);
                libc::close(read_fd);
            }
            return Err(SandboxError::ContainmentSetup(format!(
                "write seccomp pipe: {err}"
            )));
        }
        written = written.saturating_add(usize::try_from(n).unwrap_or(0));
    }
    // SAFETY: close write_fd so bwrap observes EOF after consuming full BPF program.
    unsafe {
        libc::close(write_fd);
    }
    Ok((SeccompPipeGuard { read_fd }, read_fd))
}

#[cfg(not(target_os = "linux"))]
pub fn create_bwrap_seccomp_pipe(
    _insns: &[BpfFilterInsn],
) -> Result<(SeccompPipeGuard, i32), SandboxError> {
    let _ = BpfFilterInsn {
        code: 0,
        jt: 0,
        jf: 0,
        k: 0,
    };
    Err(SandboxError::ContainmentSetup(
        "bwrap seccomp pipe unavailable on non-Linux target".into(),
    ))
}

#[allow(clippy::too_many_arguments)]
#[allow(
    unsafe_code,
    reason = "register fork pre_exec hook applying child containment before exec"
)]
pub fn install_linux_pre_exec(
    cmd: &mut Command,
    privileges: ChildPrivilegeStep,
    landlock_abi: Option<u32>,
    landlock_entries: Vec<LandlockEntry>,
    allowed_tcp_ports: Vec<u16>,
    enforce_net_ports: bool,
    enforce_abi6_scope: bool,
    seccomp_insns: Option<Vec<BpfFilterInsn>>,
    bwrap_seccomp_fd: Option<i32>,
    notify: Option<NotifyInstall>,
) -> Result<(), SandboxError> {
    #[cfg(target_os = "linux")]
    {
        let to_sock_filters = |insns: Vec<BpfFilterInsn>| -> Vec<libc::sock_filter> {
            insns
                .into_iter()
                .map(|i| libc::sock_filter {
                    code: i.code,
                    jt: i.jt,
                    jf: i.jf,
                    k: i.k,
                })
                .collect()
        };
        let sock_filters = seccomp_insns.map(to_sock_filters);
        let notify = notify.map(|install| (to_sock_filters(install.insns), install.socket_fd));
        // SAFETY: closure runs post-fork pre-exec in child; allocations occur pre-fork and only async-signal-safe syscalls execute in run_child_pre_exec.
        unsafe {
            cmd.pre_exec(move || {
                run_child_pre_exec(
                    privileges,
                    landlock_abi,
                    &landlock_entries,
                    &allowed_tcp_ports,
                    enforce_net_ports,
                    enforce_abi6_scope,
                    sock_filters.as_deref(),
                    bwrap_seccomp_fd,
                    notify
                        .as_ref()
                        .map(|(filters, fd)| (filters.as_slice(), *fd)),
                )
            });
        }
        Ok(())
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (
            cmd,
            privileges,
            landlock_abi,
            landlock_entries,
            allowed_tcp_ports,
            enforce_net_ports,
            enforce_abi6_scope,
            seccomp_insns,
            bwrap_seccomp_fd,
            notify,
        );
        Err(SandboxError::ContainmentSetup(
            "Linux pre_exec unavailable on non-Linux target".into(),
        ))
    }
}

#[cfg(target_os = "linux")]
#[allow(clippy::too_many_arguments)]
#[allow(
    unsafe_code,
    reason = "apply FD_CLOEXEC clear, PR_SET_NO_NEW_PRIVS, Landlock ABI 1-6, and seccomp-BPF in pre_exec child"
)]
fn run_child_pre_exec(
    privileges: ChildPrivilegeStep,
    landlock_abi: Option<u32>,
    landlock_entries: &[LandlockEntry],
    allowed_tcp_ports: &[u16],
    enforce_net_ports: bool,
    enforce_abi6_scope: bool,
    sock_filters: Option<&[libc::sock_filter]>,
    bwrap_seccomp_fd: Option<libc::c_int>,
    notify: Option<(&[libc::sock_filter], libc::c_int)>,
) -> std::io::Result<()> {
    if let Some(fd) = bwrap_seccomp_fd {
        // SAFETY: fd is child copy of O_CLOEXEC seccomp pipe read end inside forked child.
        if unsafe { libc::fcntl(fd, libc::F_SETFD, 0) } != 0 {
            return Err(std::io::Error::last_os_error());
        }
    }
    if privileges != ChildPrivilegeStep::Keep {
        // SAFETY: PR_SET_NO_NEW_PRIVS takes fixed constants (1, 0, 0, 0).
        if unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) } != 0 {
            return Err(std::io::Error::last_os_error());
        }
    }
    if privileges == ChildPrivilegeStep::DropCapabilities {
        // SAFETY: PR_SET_DUMPABLE takes scalar zero arguments to block same-UID ptrace/proc reads.
        if unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) } != 0 {
            return Err(std::io::Error::last_os_error());
        }
        drop_all_capabilities()?;
    }
    if let Some(abi) = landlock_abi
        && !landlock_entries.is_empty()
    {
        apply_landlock_pre_exec(
            abi,
            landlock_entries,
            allowed_tcp_ports,
            enforce_net_ports,
            enforce_abi6_scope,
        )?;
    }
    if let Some((filters, socket_fd)) = notify {
        crate::linux_notify::install_in_child(filters, socket_fd)?;
    }
    if let Some(filters) = sock_filters {
        let len = u16::try_from(filters.len())
            .map_err(|_| std::io::Error::from_raw_os_error(libc::EINVAL))?;
        let prog = libc::sock_fprog {
            len,
            filter: filters.as_ptr().cast_mut(),
        };
        // SAFETY: PR_SET_SECCOMP with SECCOMP_MODE_FILTER passes valid stack sock_fprog under NNP.
        if unsafe {
            libc::prctl(
                libc::PR_SET_SECCOMP,
                libc::SECCOMP_MODE_FILTER as libc::c_ulong,
                (&raw const prog) as usize as libc::c_ulong,
                0,
                0,
            )
        } != 0
        {
            return Err(std::io::Error::last_os_error());
        }
    }
    Ok(())
}

/// The kernel ABI of `capset(2)`: `_LINUX_CAPABILITY_VERSION_3` with two 32-bit words.
#[cfg(target_os = "linux")]
const LINUX_CAPABILITY_VERSION_3: u32 = 0x2008_0522;
/// The highest capability number any kernel defines; `PR_CAPBSET_DROP` answers `EINVAL` past the
/// running kernel's last one.
#[cfg(target_os = "linux")]
const CAP_NUMBER_MAX: libc::c_ulong = 63;

#[cfg(target_os = "linux")]
#[repr(C)]
struct CapHeader {
    version: u32,
    pid: libc::c_int,
}

#[cfg(target_os = "linux")]
#[repr(C)]
#[derive(Clone, Copy)]
struct CapData {
    effective: u32,
    permitted: u32,
    inheritable: u32,
}

/// Drops every capability of the calling (forked, single-threaded) child. The bounding set is
/// cleared first, while the child may still hold `CAP_SETPCAP`; a child without it answers
/// `EPERM`, and has no capability for exec to keep, because no-new-privileges is already set
/// and exec then keeps at most the permitted set, which `capset` empties last.
#[cfg(target_os = "linux")]
#[allow(
    unsafe_code,
    reason = "prctl and capset in the forked child before exec; no allocation"
)]
fn drop_all_capabilities() -> std::io::Result<()> {
    let ambient = libc::c_ulong::from(libc::PR_CAP_AMBIENT_CLEAR_ALL.unsigned_abs());
    // SAFETY: PR_CAP_AMBIENT with PR_CAP_AMBIENT_CLEAR_ALL takes integer arguments only.
    if unsafe { libc::prctl(libc::PR_CAP_AMBIENT, ambient, 0, 0, 0) } != 0 {
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() != Some(libc::EINVAL) {
            return Err(err);
        }
    }
    for cap in 0..=CAP_NUMBER_MAX {
        // SAFETY: PR_CAPBSET_DROP takes the capability number and no pointers.
        if unsafe { libc::prctl(libc::PR_CAPBSET_DROP, cap, 0, 0, 0) } != 0 {
            let err = std::io::Error::last_os_error();
            match err.raw_os_error() {
                Some(libc::EINVAL | libc::EPERM) => break,
                _ => return Err(err),
            }
        }
    }
    let mut header = CapHeader {
        version: LINUX_CAPABILITY_VERSION_3,
        pid: 0,
    };
    let data = [CapData {
        effective: 0,
        permitted: 0,
        inheritable: 0,
    }; 2];
    // SAFETY: header and data are live stack values in the layout capset(2) defines for version 3.
    if unsafe { libc::syscall(libc::SYS_capset, &raw mut header, data.as_ptr()) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

/// Makes this process undumpable, so another process of the same user cannot read its memory or
/// descriptors through ptrace or `/proc`. A supervisor that holds sockets of the tree it launched
/// needs it: the tree is its child and runs as the same user.
#[cfg(target_os = "linux")]
#[allow(
    unsafe_code,
    reason = "prctl(PR_SET_DUMPABLE) takes constant arguments and no pointers"
)]
pub fn set_process_not_dumpable() -> Result<(), SandboxError> {
    // SAFETY: PR_SET_DUMPABLE takes the value 0 and three unused zero arguments.
    if unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) } != 0 {
        return Err(SandboxError::ContainmentSetup(format!(
            "PR_SET_DUMPABLE failed: {}",
            std::io::Error::last_os_error()
        )));
    }
    Ok(())
}

#[cfg(unix)]
#[allow(
    unsafe_code,
    reason = "query effective uid and writable permission via POSIX libc"
)]
pub(crate) fn current_euid() -> u32 {
    // SAFETY: geteuid takes no arguments and returns effective uid of current process.
    unsafe { libc::geteuid() }
}

#[cfg(unix)]
#[allow(
    unsafe_code,
    reason = "check directory writability via POSIX access(W_OK)"
)]
pub fn path_writable_os(dir: &std::path::Path) -> bool {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    let Ok(c_path) = CString::new(dir.as_os_str().as_bytes()) else {
        return false;
    };
    // SAFETY: c_path is NUL-terminated and W_OK checks writability without modifying fs.
    unsafe { libc::access(c_path.as_ptr(), libc::W_OK) == 0 }
}

#[cfg(not(unix))]
pub fn path_writable_os(_dir: &std::path::Path) -> bool {
    false
}

#[cfg(unix)]
pub fn open_nofollow_nonblock_ro(path: &std::path::Path) -> std::io::Result<std::fs::File> {
    use std::os::unix::fs::OpenOptionsExt;
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    opts.open(path)
}

#[cfg(not(unix))]
pub fn open_nofollow_nonblock_ro(path: &std::path::Path) -> std::io::Result<std::fs::File> {
    std::fs::File::open(path)
}
