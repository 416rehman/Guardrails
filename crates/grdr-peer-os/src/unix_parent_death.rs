// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! OS parent-death signal wiring for supervised child commands on Linux (`PR_SET_PDEATHSIG`).

use std::io;
use std::process::Command;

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

    use super::install_parent_death_signal;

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
