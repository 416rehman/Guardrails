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
        use std::os::unix::process::CommandExt;

        let expected_parent_pid = std::process::id();
        #[allow(
            unsafe_code,
            reason = "register fork pre_exec hook to arm PR_SET_PDEATHSIG in supervised child"
        )]
        // SAFETY: closure runs post-fork pre-exec in child and invokes only async-signal-safe prctl/getppid.
        unsafe {
            cmd.pre_exec(move || apply_linux_parent_death_signal(expected_parent_pid));
        }
        Ok(())
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = cmd;
        Ok(())
    }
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
    if u32::try_from(current_ppid).ok() != Some(expected_parent_pid) {
        return Err(io::Error::new(
            io::ErrorKind::BrokenPipe,
            "parent exited before PR_SET_PDEATHSIG was armed",
        ));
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
}
