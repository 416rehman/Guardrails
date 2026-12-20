// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! OS parent-death signal and process resource-limit containment (`PR_SET_PDEATHSIG`, `setrlimit`).

use std::io;
use std::process::Command;

/// Kernel caps applied inside a supervised plugin child before `exec`. Total CPU time, address
/// space and per-user process count are left uncapped: they kill healthy long-lived connectors
/// (`RLIMIT_CPU` is lifetime CPU, `RLIMIT_NPROC` counts every task of the server's user, and
/// `RLIMIT_AS` stops runtimes that reserve large address ranges).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChildProcessLimits {
    pub nofile: u64,
    pub unshare_network: bool,
}

#[cfg(all(target_os = "linux", target_env = "gnu"))]
type RlimitResource = libc::__rlimit_resource_t;
#[cfg(all(unix, not(all(target_os = "linux", target_env = "gnu"))))]
type RlimitResource = libc::c_int;

/// Arms `PR_SET_PDEATHSIG(SIGKILL)` in the forked child on Linux before `exec` and checks `getppid`
/// against the spawning process ID so an ungraceful parent exit never leaves an orphan process.
pub fn install_parent_death_signal(cmd: &mut Command) -> io::Result<()> {
    #[cfg(target_os = "linux")]
    {
        install_parent_death_signal_for_pid(cmd, std::process::id())
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = cmd;
        Ok(())
    }
}

/// Arms the Unix open-file cap (`RLIMIT_NOFILE`) and Linux
/// `PR_SET_PDEATHSIG(SIGKILL)` plus optional network-namespace isolation in a supervised child.
pub fn install_child_containment(cmd: &mut Command, limits: ChildProcessLimits) -> io::Result<()> {
    #[cfg(unix)]
    {
        install_child_containment_for_pid(cmd, limits, std::process::id())
    }
    #[cfg(not(unix))]
    {
        let _ = (cmd, limits);
        Ok(())
    }
}

#[cfg(target_os = "linux")]
fn install_parent_death_signal_for_pid(
    cmd: &mut Command,
    expected_parent_pid: u32,
) -> io::Result<()> {
    use std::os::unix::process::CommandExt;

    #[allow(
        unsafe_code,
        reason = "register fork pre_exec hook to arm PR_SET_PDEATHSIG in supervised child"
    )]
    // SAFETY: closure runs post-fork pre-exec in child and invokes only async-signal-safe syscalls with zero-allocation error paths.
    unsafe {
        cmd.pre_exec(move || apply_linux_parent_death_signal(expected_parent_pid));
    }
    Ok(())
}

#[cfg(unix)]
fn install_child_containment_for_pid(
    cmd: &mut Command,
    limits: ChildProcessLimits,
    expected_parent_pid: u32,
) -> io::Result<()> {
    use std::os::unix::process::CommandExt;

    #[allow(
        unsafe_code,
        reason = "register fork pre_exec hook to apply Unix rlimits and parent-death containment"
    )]
    // SAFETY: closure runs post-fork pre-exec in child and invokes only async-signal-safe syscalls without allocation.
    unsafe {
        cmd.pre_exec(move || apply_unix_child_containment(limits, expected_parent_pid));
    }
    Ok(())
}

#[cfg(target_os = "linux")]
#[allow(
    unsafe_code,
    reason = "async-signal-safe prctl(PR_SET_PDEATHSIG, SIGKILL) and getppid fork-race check"
)]
fn apply_linux_parent_death_signal(expected_parent_pid: u32) -> io::Result<()> {
    // SAFETY: prctl(PR_SET_PDEATHSIG, SIGKILL) and getppid() take scalar arguments and are async-signal-safe.
    let (prctl_rc, current_ppid) = unsafe {
        (
            libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL, 0, 0, 0),
            libc::getppid(),
        )
    };
    if prctl_rc != 0 {
        return Err(io::Error::last_os_error());
    }
    verify_parent_pid_match(current_ppid, expected_parent_pid)
}

#[cfg(unix)]
#[allow(
    unsafe_code,
    reason = "apply clamped POSIX getrlimit/setrlimit bounds and optional Linux CLONE_NEWNET unshare in pre_exec child"
)]
fn apply_unix_child_containment(
    limits: ChildProcessLimits,
    expected_parent_pid: u32,
) -> io::Result<()> {
    #[cfg(target_os = "linux")]
    {
        apply_linux_parent_death_signal(expected_parent_pid)?;
        if limits.unshare_network {
            // SAFETY: unshare with scalar namespace flag in freshly forked child process.
            if unsafe { libc::unshare(libc::CLONE_NEWNET) } != 0 {
                return Err(io::Error::last_os_error());
            }
        }
    }
    #[cfg(not(target_os = "linux"))]
    let _ = expected_parent_pid;

    set_rlimit_clamped(libc::RLIMIT_NOFILE, limits.nofile)?;
    Ok(())
}

#[cfg(unix)]
#[allow(
    unsafe_code,
    reason = "query and set POSIX resource limit inside freshly forked pre_exec child"
)]
fn set_rlimit_clamped(resource: RlimitResource, desired: u64) -> io::Result<()> {
    if desired == 0 {
        return Ok(());
    }
    let mut cur = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: `cur` is a valid stack-allocated `libc::rlimit` struct for this child process.
    if unsafe { libc::getrlimit(resource, &raw mut cur) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let target = libc::rlim_t::try_from(desired).unwrap_or(cur.rlim_max);
    cur.rlim_cur = target.min(cur.rlim_max);
    // SAFETY: `cur` holds clamped rlim_cur <= rlim_max on stack.
    if unsafe { libc::setrlimit(resource, &raw const cur) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Returns `true` when Unix process `pid` still exists in the OS process table (`kill(pid, 0)`).
#[cfg(unix)]
#[allow(
    unsafe_code,
    reason = "probe POSIX process existence portably via kill(pid, 0)"
)]
pub fn is_unix_process_alive(pid: u32) -> io::Result<bool> {
    let pid_i32 = libc::pid_t::try_from(pid)
        .ok()
        .filter(|&p| p > 0)
        .ok_or_else(|| io::Error::from_raw_os_error(libc::EINVAL))?;
    // SAFETY: kill(pid, 0) sends no signal and only checks process existence/permission.
    if unsafe { libc::kill(pid_i32, 0) } == 0 {
        return Ok(true);
    }
    let err = io::Error::last_os_error();
    match err.raw_os_error() {
        Some(libc::ESRCH) => Ok(false),
        Some(libc::EPERM) => Ok(true),
        _ => Err(err),
    }
}

/// Sends `SIGKILL` to Unix process group `pgid` so a plugin and its descendants exit together.
#[cfg(unix)]
#[allow(
    unsafe_code,
    reason = "send SIGKILL to an isolated child process group via POSIX kill(-pgid, SIGKILL)"
)]
pub fn kill_unix_process_group(pgid: u32) -> io::Result<()> {
    let pgid_i32 = libc::pid_t::try_from(pgid)
        .ok()
        .filter(|&p| p > 0)
        .ok_or_else(|| io::Error::from_raw_os_error(libc::EINVAL))?;
    let neg_pgid = pgid_i32
        .checked_neg()
        .ok_or_else(|| io::Error::from_raw_os_error(libc::EINVAL))?;
    // SAFETY: `neg_pgid` is strictly negative (targeting only the child's dedicated process group).
    if unsafe { libc::kill(neg_pgid, libc::SIGKILL) } == 0 {
        return Ok(());
    }
    let err = io::Error::last_os_error();
    if err.raw_os_error() == Some(libc::ESRCH) {
        Ok(())
    } else {
        Err(err)
    }
}

#[cfg(target_os = "linux")]
fn verify_parent_pid_match(current_ppid: libc::pid_t, expected_parent_pid: u32) -> io::Result<()> {
    if u32::try_from(current_ppid).ok() != Some(expected_parent_pid) {
        return Err(io::Error::from_raw_os_error(libc::EPIPE));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::process::Command;

    use super::{ChildProcessLimits, install_child_containment, install_parent_death_signal};

    #[test]
    fn install_parent_death_signal_prepares_child_command() {
        #[cfg(windows)]
        let mut cmd = Command::new("cmd");
        #[cfg(not(windows))]
        let mut cmd = Command::new("sh");
        #[cfg(windows)]
        cmd.args(["/C", "exit", "0"]);
        #[cfg(not(windows))]
        cmd.args(["-c", "exit 0"]);

        install_parent_death_signal(&mut cmd).expect("arm parent-death signal");
        let status = cmd.status().expect("spawn child after arming parent-death");
        assert!(status.success(), "child status: {status}");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn install_child_containment_unshare_network_isolates_or_fails_explicitly() {
        let parent_ns = std::fs::read_link("/proc/self/ns/net").expect("read parent netns");
        let mut cmd = Command::new("readlink");
        cmd.arg("/proc/self/ns/net");
        install_child_containment(
            &mut cmd,
            ChildProcessLimits {
                nofile: 256,
                unshare_network: true,
            },
        )
        .expect("arm child containment with unshare_network");
        match cmd.output() {
            Ok(out) if out.status.success() => {
                let child_ns = String::from_utf8_lossy(&out.stdout).trim().to_owned();
                assert_ne!(
                    child_ns,
                    parent_ns.display().to_string(),
                    "unshare_network: true must isolate child from parent netns"
                );
            }
            Ok(out) => panic!(
                "expected either new netns or explicit spawn error, got child exit {:?} stderr={}",
                out.status.code(),
                String::from_utf8_lossy(&out.stderr)
            ),
            Err(err) => assert!(
                matches!(
                    err.kind(),
                    std::io::ErrorKind::PermissionDenied | std::io::ErrorKind::Unsupported
                ),
                "unshare_network failure must surface PermissionDenied/Unsupported explicitly, got: {err}"
            ),
        }
    }

    #[test]
    fn install_child_containment_prepares_bounded_command() {
        #[cfg(windows)]
        let mut cmd = Command::new("cmd");
        #[cfg(not(windows))]
        let mut cmd = Command::new("sh");
        #[cfg(windows)]
        cmd.args(["/C", "exit", "0"]);
        #[cfg(not(windows))]
        cmd.args(["-c", "exit 0"]);

        install_child_containment(
            &mut cmd,
            ChildProcessLimits {
                nofile: 256,
                unshare_network: false,
            },
        )
        .expect("arm child containment");
        let status = cmd.status().expect("spawn child after containment");
        assert!(status.success(), "child status: {status}");
    }

    #[cfg(unix)]
    #[test]
    fn is_unix_process_alive_tracks_running_and_reaped_child() {
        assert!(super::is_unix_process_alive(std::process::id()).expect("self pid alive"));
        let mut cmd = Command::new("sh");
        cmd.args(["-c", "exit 0"]);
        let mut child = cmd.spawn().expect("spawn short unix child");
        let pid = child.id();
        let status = child.wait().expect("wait short unix child");
        assert!(status.success());
        assert!(
            !super::is_unix_process_alive(pid).expect("probe reaped pid"),
            "reaped pid {pid} must report not alive"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn verify_parent_pid_match_returns_zero_alloc_epipe_on_mismatch() {
        use std::io::ErrorKind;

        assert!(super::verify_parent_pid_match(4242, 4242).is_ok());

        for (ppid, expected) in [(1, 4242), (-1, 4242), (4243, 4242)] {
            let err = super::verify_parent_pid_match(ppid, expected)
                .expect_err("mismatched parent pid must fail");
            assert_eq!(err.kind(), ErrorKind::BrokenPipe);
            assert_eq!(err.raw_os_error(), Some(libc::EPIPE));
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn pre_exec_parent_death_signal_fails_with_epipe_when_parent_pid_mismatches() {
        use std::io::ErrorKind;

        let mut cmd = Command::new("sh");
        cmd.args(["-c", "exit 0"]);
        super::install_parent_death_signal_for_pid(&mut cmd, 0)
            .expect("arm parent-death signal with mismatched parent pid");
        let err = cmd
            .status()
            .expect_err("mismatched expected parent pid must fail in pre_exec");
        assert_eq!(err.kind(), ErrorKind::BrokenPipe);
        assert_eq!(err.raw_os_error(), Some(libc::EPIPE));
    }
}
