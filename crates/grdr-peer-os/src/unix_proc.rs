// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Safe wrapper around POSIX process-group signalling.

use std::io;

/// Sends `SIGKILL` to every process in the Unix process group `pgid`.
///
/// Rejects `pgid <= 1` so `kill(-pgid, SIGKILL)` can never target group `0`
/// (the caller's own group) or `-1` (every process owned by the user).
pub fn kill_process_group(pgid: u32) -> io::Result<()> {
    let raw = libc::pid_t::try_from(pgid)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "pgid exceeds pid_t"))?;
    if raw <= 1 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "refusing to signal process group 0 or 1",
        ));
    }
    let neg = raw
        .checked_neg()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "pgid negation overflow"))?;
    #[allow(
        unsafe_code,
        reason = "Sends SIGKILL to a validated child process group pgid > 1"
    )]
    // SAFETY: `neg` is strictly less than -1, so POSIX `kill` targets only group `raw`.
    let rc = unsafe { libc::kill(neg, libc::SIGKILL) };
    if rc == 0 {
        return Ok(());
    }
    let err = io::Error::last_os_error();
    if err.raw_os_error() == Some(libc::ESRCH) {
        return Ok(());
    }
    Err(err)
}

#[cfg(test)]
mod tests {
    use std::io::ErrorKind;
    use std::os::unix::process::CommandExt as _;
    use std::process::{Command, Stdio};

    use super::kill_process_group;

    #[test]
    fn rejects_zero_one_and_overflow_pgid() {
        for bad in [0, 1, u32::MAX] {
            let err = kill_process_group(bad).unwrap_err();
            assert_eq!(err.kind(), ErrorKind::InvalidInput);
        }
    }

    #[test]
    fn kills_spawned_process_group_and_ignores_exited_group() {
        let mut cmd = Command::new("/bin/sh");
        cmd.env_clear()
            .args(["-c", "/bin/sh -c 'read _' & wait"])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .process_group(0);
        let mut child = cmd.spawn().expect("spawn sh in own process group");
        let _stdin = child.stdin.take();
        let pid = child.id();
        kill_process_group(pid).expect("signal spawned process group");
        let status = child.wait().expect("wait for killed group leader");
        assert!(!status.success());
        kill_process_group(pid).expect("ESRCH after reap is a no-op");
    }
}
