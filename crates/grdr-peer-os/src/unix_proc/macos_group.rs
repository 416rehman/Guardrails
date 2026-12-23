// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! macOS `kill(-pgid)` skips exited processes that still await reaping, so a group holding only
//! those fails with `EPERM`, not `ESRCH`. This module tells that case from a real denial.

use std::mem::{MaybeUninit, size_of};

/// True when every member of group `pgid` has exited or left the group, so there is nothing to
/// signal. Any listing failure answers false: the caller then reports the original `EPERM`.
pub(super) fn has_no_live_member(pgid: libc::pid_t) -> bool {
    let Some(members) = list_members(pgid) else {
        return false;
    };
    members.into_iter().all(|pid| !is_live_member(pid, pgid))
}

/// Lists the pids of group `pgid`, exited ones included. The kernel truncates to the buffer, so a
/// buffer whose last slot is filled may be short: it is doubled until a slot stays zero.
fn list_members(pgid: libc::pid_t) -> Option<Vec<libc::pid_t>> {
    let mut slots = 1_usize;
    loop {
        let mut pids: Vec<libc::pid_t> = vec![0; slots];
        let bytes = libc::c_int::try_from(slots.checked_mul(size_of::<libc::pid_t>())?).ok()?;
        #[allow(
            unsafe_code,
            reason = "libproc fills a buffer this function owns and sizes in bytes"
        )]
        // SAFETY: `pids` holds `bytes` writable bytes and outlives the call.
        let listed = unsafe { libc::proc_listpgrppids(pgid, pids.as_mut_ptr().cast(), bytes) };
        if listed < 0 {
            return None;
        }
        if pids.last() == Some(&0) {
            pids.retain(|pid| *pid != 0);
            return Some(pids);
        }
        slots = slots.checked_mul(2)?;
    }
}

/// A member counts as live unless it is gone, left the group, or is a zombie. A lookup that fails
/// for any other reason counts as live so a real permission denial is never hidden.
fn is_live_member(pid: libc::pid_t, pgid: libc::pid_t) -> bool {
    let Ok(size) = libc::c_int::try_from(size_of::<libc::proc_bsdshortinfo>()) else {
        return true;
    };
    let mut info = MaybeUninit::<libc::proc_bsdshortinfo>::zeroed();
    // A non-zero `arg` makes the kernel look up zombies as well as live processes.
    #[allow(
        unsafe_code,
        reason = "libproc fills a struct this function owns and sizes in bytes"
    )]
    // SAFETY: `info` is writable for `size` bytes, the size of `proc_bsdshortinfo`.
    let copied = unsafe {
        libc::proc_pidinfo(
            pid,
            libc::PROC_PIDT_SHORTBSDINFO,
            1,
            info.as_mut_ptr().cast(),
            size,
        )
    };
    if copied != size {
        return std::io::Error::last_os_error().raw_os_error() != Some(libc::ESRCH);
    }
    #[allow(
        unsafe_code,
        reason = "The kernel filled the whole struct, which also accepts all-zero bytes"
    )]
    // SAFETY: `copied == size` means `proc_pidinfo` wrote every byte, and the struct holds only
    // integers and a character array.
    let info = unsafe { info.assume_init() };
    u32::try_from(pgid).is_ok_and(|group| info.pbsi_pgid == group)
        && info.pbsi_status != libc::SZOMB
}
