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
/// buffer the listing fills completely may be short: it is doubled until the listing fits.
fn list_members(pgid: libc::pid_t) -> Option<Vec<libc::pid_t>> {
    let mut slots = 1_usize;
    loop {
        let mut pids: Vec<libc::pid_t> = vec![0; slots];
        let bytes = libc::c_int::try_from(slots.checked_mul(size_of::<libc::pid_t>())?).ok()?;
        clear_errno();
        #[allow(
            unsafe_code,
            reason = "libproc fills a buffer this function owns and sizes in bytes"
        )]
        // SAFETY: `pids` holds `bytes` writable bytes and outlives the call.
        let listed = unsafe { libc::proc_listpgrppids(pgid, pids.as_mut_ptr().cast(), bytes) };
        let count = listed_count(listed, last_errno())?;
        if count < slots {
            pids.truncate(count);
            return Some(pids);
        }
        slots = slots.checked_mul(2)?;
    }
}

/// Reads the member count out of a `proc_listpgrppids` return value, or `None` when the call
/// failed. libproc reports failure as 0 with the cause in `errno`, never as -1, so a 0 counts as
/// an empty group only when `errno` stayed clear.
fn listed_count(listed: libc::c_int, errno: Option<i32>) -> Option<usize> {
    if listed < 0 || (listed == 0 && errno != Some(0)) {
        return None;
    }
    usize::try_from(listed)
        .ok()?
        .checked_div(size_of::<libc::pid_t>())
}

/// A member counts as live while a process with that pid is still in group `pgid`. A lookup that
/// fails for any reason but `ESRCH` counts as live so a real permission denial is never hidden.
fn is_live_member(pid: libc::pid_t, pgid: libc::pid_t) -> bool {
    let Ok(size) = libc::c_int::try_from(size_of::<libc::proc_bsdshortinfo>()) else {
        return true;
    };
    let mut info = MaybeUninit::<libc::proc_bsdshortinfo>::zeroed();
    clear_errno();
    // `arg` 0 looks up live processes only: an exited process awaiting reaping is not found.
    #[allow(
        unsafe_code,
        reason = "libproc fills a struct this function owns and sizes in bytes"
    )]
    // SAFETY: `info` is writable for `size` bytes, the size of `proc_bsdshortinfo`.
    let copied = unsafe {
        libc::proc_pidinfo(
            pid,
            libc::PROC_PIDT_SHORTBSDINFO,
            0,
            info.as_mut_ptr().cast(),
            size,
        )
    };
    if copied == 0 {
        return last_errno() != Some(libc::ESRCH);
    }
    if copied != size {
        return true;
    }
    #[allow(
        unsafe_code,
        reason = "The kernel filled the whole struct, which also accepts all-zero bytes"
    )]
    // SAFETY: `copied == size` means `proc_pidinfo` wrote every byte, and the struct holds only
    // integers and a character array.
    let info = unsafe { info.assume_init() };
    u32::try_from(pgid).is_ok_and(|group| info.pbsi_pgid == group)
}

/// libproc reports a failure only through `errno`, which a success leaves untouched, so a stale
/// value would be misread unless it is cleared first.
fn clear_errno() {
    #[allow(unsafe_code, reason = "errno is a thread-local integer owned by libc")]
    // SAFETY: `__error` returns the calling thread's valid `errno` pointer.
    unsafe {
        *libc::__error() = 0;
    }
}

fn last_errno() -> Option<i32> {
    std::io::Error::last_os_error().raw_os_error()
}

#[cfg(test)]
mod tests {
    use std::mem::size_of;

    use super::listed_count;

    #[test]
    fn failed_listing_is_not_an_empty_group() {
        assert_eq!(listed_count(0, Some(libc::EPERM)), None);
        assert_eq!(listed_count(0, Some(libc::ENOMEM)), None);
        assert_eq!(listed_count(0, None), None);
        assert_eq!(listed_count(-1, Some(0)), None);
    }

    #[test]
    fn zero_return_with_clear_errno_is_an_empty_group() {
        assert_eq!(listed_count(0, Some(0)), Some(0));
    }

    #[test]
    fn count_comes_from_the_returned_bytes() {
        let pid = i32::try_from(size_of::<libc::pid_t>()).expect("pid_t size fits i32");
        assert_eq!(listed_count(3 * pid, Some(0)), Some(3));
        assert_eq!(listed_count(2 * pid, Some(libc::ESRCH)), Some(2));
    }
}
