// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

#![deny(clippy::arithmetic_side_effects)]

#[cfg(target_os = "linux")]
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

use crate::probe_parse::parse_sysctl_i32;
use crate::probe_profile::{
    BpfTokenSupport, KprobeOverrideSupport, ProbeAttempt, SysProbeReader, UsernsSupport,
};

#[cfg(target_os = "linux")]
use crate::bpf_uapi::{
    BPF_CGROUP_INET4_CONNECT, BPF_LSM_MAC, BPF_MODIFY_RETURN, BPF_PROG_GET_NEXT_ID, BPF_PROG_LOAD,
    BPF_PROG_TYPE_CGROUP_SOCK_ADDR, BPF_PROG_TYPE_KPROBE, BPF_PROG_TYPE_LSM, BPF_PROG_TYPE_TRACING,
    BPF_RAW_TRACEPOINT_OPEN, BPF_TOKEN_CREATE, BpfGetIdAttr, BpfProgLoadAttr, BpfRawInsn,
    BpfRawTracepointAttr, BpfTokenCreateAttr,
};
#[cfg(target_os = "linux")]
use crate::probe_profile::{KprobeOverrideMethod, ProbeAttempt as SyscallProbeAttempt};

#[cfg(target_os = "linux")]
const DUAL_LICENSE: &[u8] = b"Dual BSD/GPL\0";

pub(crate) fn probe_userns_support(reader: &dyn SysProbeReader) -> UsernsSupport {
    let bwrap_path = ["/usr/bin/bwrap", "/bin/bwrap"]
        .iter()
        .find(|p| reader.path_exists(p))
        .map(|p| (*p).to_string());
    let net_bridge_path = [
        "/usr/bin/pasta",
        "/usr/bin/slirp4netns",
        "/usr/bin/socat",
        "/bin/socat",
    ]
    .iter()
    .find(|p| reader.path_exists(p))
    .map(|p| (*p).to_string());

    let max_userns = parse_sysctl_i32(reader, "/proc/sys/user/max_user_namespaces");
    let unpriv_clone = parse_sysctl_i32(reader, "/proc/sys/kernel/unprivileged_userns_clone");
    let apparmor_restrict = parse_sysctl_i32(
        reader,
        "/proc/sys/kernel/apparmor_restrict_unprivileged_userns",
    );

    if max_userns == Some(0) {
        return UsernsSupport::Restricted {
            reason: "max_user_namespaces=0".into(),
            bwrap_path,
        };
    }
    if unpriv_clone == Some(0) {
        return UsernsSupport::Restricted {
            reason: "unprivileged_userns_clone=0".into(),
            bwrap_path,
        };
    }
    if apparmor_restrict == Some(1) && bwrap_path.is_none() {
        return UsernsSupport::Restricted {
            reason: "apparmor_restrict_unprivileged_userns=1 without bwrap".into(),
            bwrap_path,
        };
    }
    if !cfg!(target_os = "linux") {
        return UsernsSupport::Unavailable;
    }

    let live_unshare_ok = test_live_unshare_user_os();
    UsernsSupport::Available {
        bwrap_path,
        net_bridge_path,
        live_unshare_ok,
    }
}

#[cfg(target_os = "linux")]
fn test_live_unshare_user_os() -> bool {
    let true_bin = if std::path::Path::new("/bin/true").is_file() {
        "/bin/true"
    } else if std::path::Path::new("/usr/bin/true").is_file() {
        "/usr/bin/true"
    } else {
        return false;
    };
    let mut cmd = std::process::Command::new(true_bin);
    install_userns_unshare_pre_exec(&mut cmd);
    cmd.status().is_ok_and(|s| s.success())
}

#[cfg(not(target_os = "linux"))]
fn test_live_unshare_user_os() -> bool {
    false
}

#[cfg(target_os = "linux")]
#[allow(
    unsafe_code,
    reason = "run trial CLONE_NEWUSER unshare inside short-lived /bin/true child"
)]
fn install_userns_unshare_pre_exec(cmd: &mut std::process::Command) {
    use std::os::unix::process::CommandExt;
    // SAFETY: invokes async-signal-safe unshare(CLONE_NEWUSER) in freshly forked child prior to exec.
    unsafe {
        cmd.pre_exec(|| {
            if libc::unshare(libc::CLONE_NEWUSER) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
}

#[cfg(target_os = "linux")]
#[allow(
    unsafe_code,
    reason = "issue no-op BPF_PROG_LOAD trial syscall to probe kernel program type readiness"
)]
fn trial_bpf_prog_load(
    prog_type: u32,
    expected_attach_type: u32,
    attach_btf_id: u32,
) -> Result<OwnedFd, i32> {
    let insns = if prog_type == BPF_PROG_TYPE_LSM {
        BpfRawInsn::bprm_verdict_passthrough()
    } else {
        BpfRawInsn::noop_exit(0)
    };
    // SAFETY: zeroed POD attr initialized with fixed 2-insn trial program and static NUL license.
    let mut attr: BpfProgLoadAttr = unsafe { core::mem::zeroed() };
    attr.prog_type = prog_type;
    attr.insn_cnt = 2;
    attr.insns = insns.as_ptr() as usize as u64;
    attr.license = DUAL_LICENSE.as_ptr() as usize as u64;
    attr.expected_attach_type = expected_attach_type;
    attr.attach_btf_id = attach_btf_id;
    // SAFETY: passes complete stack attr struct of exact size to sys_bpf without attaching.
    let fd = unsafe {
        libc::syscall(
            libc::SYS_bpf,
            BPF_PROG_LOAD,
            (&raw mut attr) as usize as libc::c_long,
            core::mem::size_of::<BpfProgLoadAttr>() as libc::c_long,
        )
    };
    if fd < 0 {
        return Err(std::io::Error::last_os_error()
            .raw_os_error()
            .unwrap_or(libc::EPERM));
    }
    let fd = libc::c_int::try_from(fd).map_err(|_| libc::EOVERFLOW)?;
    // SAFETY: BPF_PROG_LOAD returned a new owned descriptor.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

#[cfg(target_os = "linux")]
#[allow(
    unsafe_code,
    reason = "attach and immediately drop a verdict-preserving LSM probe"
)]
pub(crate) fn probe_bpf_lsm_os(attach_btf_id: u32) -> ProbeAttempt {
    let Ok(program) = trial_bpf_prog_load(BPF_PROG_TYPE_LSM, BPF_LSM_MAC, attach_btf_id) else {
        return ProbeAttempt::NotSupported;
    };
    let Ok(prog_fd) = u32::try_from(program.as_raw_fd()) else {
        return ProbeAttempt::NotSupported;
    };
    let mut attr = BpfRawTracepointAttr {
        name: 0,
        prog_fd,
        pad: 0,
    };
    // SAFETY: attr contains a live LSM program fd. A null name uses its BTF attach point.
    let fd = unsafe {
        libc::syscall(
            libc::SYS_bpf,
            BPF_RAW_TRACEPOINT_OPEN,
            &raw mut attr,
            core::mem::size_of::<BpfRawTracepointAttr>(),
        )
    };
    let Ok(link_fd) = libc::c_int::try_from(fd) else {
        return ProbeAttempt::NotSupported;
    };
    if link_fd < 0 {
        return ProbeAttempt::NotSupported;
    }
    // SAFETY: BPF_RAW_TRACEPOINT_OPEN returned a new owned descriptor.
    drop(unsafe { OwnedFd::from_raw_fd(link_fd) });
    ProbeAttempt::Executed
}

#[cfg(not(target_os = "linux"))]
pub(crate) fn probe_bpf_lsm_os(_attach_btf_id: u32) -> ProbeAttempt {
    ProbeAttempt::NotSupported
}

#[cfg(target_os = "linux")]
pub(crate) fn probe_fmodret_load_os(attach_btf_id: u32) -> SyscallProbeAttempt {
    if attach_btf_id == 0 {
        return SyscallProbeAttempt::Skipped;
    }
    match trial_bpf_prog_load(BPF_PROG_TYPE_TRACING, BPF_MODIFY_RETURN, attach_btf_id) {
        Ok(_) => SyscallProbeAttempt::Executed,
        Err(_) => SyscallProbeAttempt::NotSupported,
    }
}

#[cfg(not(target_os = "linux"))]
pub(crate) fn probe_fmodret_load_os(_attach_btf_id: u32) -> ProbeAttempt {
    ProbeAttempt::NotSupported
}

#[cfg(target_os = "linux")]
pub(crate) fn probe_cgroup_sock_load_os() -> SyscallProbeAttempt {
    match trial_bpf_prog_load(BPF_PROG_TYPE_CGROUP_SOCK_ADDR, BPF_CGROUP_INET4_CONNECT, 0) {
        Ok(_) => SyscallProbeAttempt::Executed,
        Err(_) => SyscallProbeAttempt::NotSupported,
    }
}

#[cfg(not(target_os = "linux"))]
pub(crate) fn probe_cgroup_sock_load_os() -> ProbeAttempt {
    ProbeAttempt::NotSupported
}

#[cfg(target_os = "linux")]
pub(crate) fn probe_kprobe_load_os() -> KprobeOverrideSupport {
    match trial_bpf_prog_load(BPF_PROG_TYPE_KPROBE, 0, 0) {
        Ok(_) => KprobeOverrideSupport::Supported {
            method: KprobeOverrideMethod::TrialKprobeLoad,
        },
        Err(errno) => KprobeOverrideSupport::Unsupported { errno },
    }
}

#[cfg(not(target_os = "linux"))]
pub(crate) fn probe_kprobe_load_os() -> KprobeOverrideSupport {
    KprobeOverrideSupport::Unavailable
}

#[cfg(target_os = "linux")]
#[allow(
    unsafe_code,
    reason = "probe BPF_TOKEN_CREATE UAPI support with invalid fd without mutating bpffs"
)]
pub(crate) fn probe_bpf_token_os(delegated_mount: bool) -> BpfTokenSupport {
    // SAFETY: zeroed BpfTokenCreateAttr probes kernel UAPI recognition safely with invalid fd.
    let mut attr: BpfTokenCreateAttr = unsafe { core::mem::zeroed() };
    attr.bpffs_fd = u32::MAX;
    // SAFETY: passes stack attr pointer to BPF_TOKEN_CREATE returning EBADF when UAPI exists.
    let rc = unsafe {
        libc::syscall(
            libc::SYS_bpf,
            BPF_TOKEN_CREATE,
            (&raw mut attr) as usize as libc::c_long,
            core::mem::size_of::<BpfTokenCreateAttr>() as libc::c_long,
        )
    };
    let errno = if rc >= 0 {
        if let Ok(c_fd) = libc::c_int::try_from(rc) {
            // SAFETY: closes unexpected descriptor if returned.
            unsafe {
                libc::close(c_fd);
            }
        }
        return BpfTokenSupport::Supported { delegated_mount };
    } else {
        std::io::Error::last_os_error()
            .raw_os_error()
            .unwrap_or(libc::ENOSYS)
    };
    if errno == libc::EBADF {
        BpfTokenSupport::Supported { delegated_mount }
    } else {
        BpfTokenSupport::Unsupported { errno }
    }
}

#[cfg(not(target_os = "linux"))]
pub(crate) fn probe_bpf_token_os(_delegated_mount: bool) -> BpfTokenSupport {
    BpfTokenSupport::Unsupported { errno: 38 }
}

#[cfg(target_os = "linux")]
#[allow(
    unsafe_code,
    reason = "enumerate loaded BPF program IDs via BPF_PROG_GET_NEXT_ID"
)]
pub(crate) fn count_bpf_progs_os() -> Option<u16> {
    let mut start_id: u32 = 0;
    let mut count: u16 = 0;
    for _ in 0..4096 {
        // SAFETY: zeroed POD attr containing start_id for BPF_PROG_GET_NEXT_ID.
        let mut attr: BpfGetIdAttr = unsafe { core::mem::zeroed() };
        attr.start_id = start_id;
        // SAFETY: reads next kernel BPF program ID without opening program fds.
        let rc = unsafe {
            libc::syscall(
                libc::SYS_bpf,
                BPF_PROG_GET_NEXT_ID,
                (&raw mut attr) as usize as libc::c_long,
                core::mem::size_of::<BpfGetIdAttr>() as libc::c_long,
            )
        };
        if rc != 0 {
            let err = std::io::Error::last_os_error()
                .raw_os_error()
                .unwrap_or(libc::EINVAL);
            if err != libc::ENOENT {
                return None;
            }
            return Some(count);
        }
        count = count.saturating_add(1);
        start_id = attr.next_id;
    }
    Some(count)
}

#[cfg(not(target_os = "linux"))]
pub(crate) fn count_bpf_progs_os() -> Option<u16> {
    None
}
