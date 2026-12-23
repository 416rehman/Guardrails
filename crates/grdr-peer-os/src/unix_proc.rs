// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Safe wrapper around POSIX process-group signalling.

#[cfg(target_os = "macos")]
mod macos_group;

use std::io;

/// Sends `SIGKILL` to every process in the Unix process group `pgid`.
///
/// A group with no live member (it is gone, or holds only exited processes awaiting reaping) is
/// not an error. Every other failure is returned, `EPERM` for a live member included.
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
    match err.raw_os_error() {
        Some(libc::ESRCH) => Ok(()),
        #[cfg(target_os = "macos")]
        Some(libc::EPERM) if macos_group::has_no_live_member(raw) => Ok(()),
        _ => Err(err),
    }
}

#[cfg(test)]
mod tests {
    use std::io::{BufRead as _, BufReader, ErrorKind};
    use std::mem::MaybeUninit;
    use std::os::unix::process::CommandExt as _;
    use std::process::{Child, Command, Stdio};

    use super::kill_process_group;

    /// A group leader that has exited but is not yet reaped, so its group holds only a zombie.
    fn spawn_unreaped_exited_leader() -> Child {
        let child = Command::new("/bin/sh")
            .env_clear()
            .args(["-c", "exit 0"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .process_group(0)
            .spawn()
            .expect("spawn sh in own process group");
        let mut info = MaybeUninit::<libc::siginfo_t>::zeroed();
        #[allow(unsafe_code, reason = "Waits for the child to exit without reaping it")]
        // SAFETY: `info` is writable for one `siginfo_t`, and `child.id()` is our own child.
        let rc = unsafe {
            libc::waitid(
                libc::P_PID,
                child.id(),
                info.as_mut_ptr(),
                libc::WEXITED | libc::WNOWAIT,
            )
        };
        assert_eq!(rc, 0, "waitid: {}", std::io::Error::last_os_error());
        child
    }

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
            .args([
                "-c",
                "exec 3<&0; /bin/sh -c 'echo ready; read _ <&3' & wait",
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .process_group(0);
        let mut child = cmd.spawn().expect("spawn sh in own process group");
        let stdin = child.stdin.take().expect("capture stdin pipe");
        let stdout = child.stdout.take().expect("capture stdout pipe");
        let mut ready = String::new();
        BufReader::new(stdout)
            .read_line(&mut ready)
            .expect("read child ready line");
        assert_eq!(ready, "ready\n");
        let pid = child.id();
        kill_process_group(pid).expect("signal spawned process group");
        let status = child.wait().expect("wait for killed group leader");
        assert!(!status.success());
        drop(stdin);
        kill_process_group(pid).expect("ESRCH after reap is a no-op");
    }

    #[test]
    fn group_holding_only_an_unreaped_exited_process_is_not_an_error() {
        let mut leader = spawn_unreaped_exited_leader();
        let pid = leader.id();
        kill_process_group(pid).expect("a zombie-only group has nothing left to signal");
        leader.wait().expect("reap exited group leader");
        kill_process_group(pid).expect("a reaped group is gone");
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_tells_zombie_only_group_from_live_group() {
        let mut leader = spawn_unreaped_exited_leader();
        let pgid = libc::pid_t::try_from(leader.id()).expect("pid fits pid_t");
        assert!(super::macos_group::has_no_live_member(pgid));
        leader.wait().expect("reap exited group leader");
        assert!(super::macos_group::has_no_live_member(pgid));
        #[allow(unsafe_code, reason = "Reads the test process's own group id")]
        // SAFETY: `getpgrp` takes no arguments and cannot fail.
        let own = unsafe { libc::getpgrp() };
        assert!(!super::macos_group::has_no_live_member(own));
    }
}
