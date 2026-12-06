// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Darwin process instance identity: the kernel pid version and the process start time on the
//! monotonic Mach absolute clock, so a reused pid or a changed wall clock cannot pass for the
//! original peer.

use crate::PeerError;

const PROC_PIDUNIQIDENTIFIERINFO: libc::c_int = 17;
const NANOS_PER_MICRO: u128 = 1_000;

#[repr(C)]
#[allow(dead_code, reason = "mirrors the C layout of proc_uniqidentifierinfo")]
struct ProcUniqIdentifierInfo {
    p_uuid: [u8; 16],
    p_uniqueid: u64,
    p_puniqueid: u64,
    p_idversion: i32,
    p_orig_ppidversion: i32,
    p_reserve2: u64,
    p_reserve3: u64,
}

#[repr(C)]
struct MachTimebaseInfo {
    numer: u32,
    denom: u32,
}

#[allow(unsafe_code, reason = "libSystem Mach clock entry points")]
unsafe extern "C" {
    fn mach_absolute_time() -> u64;
    fn mach_timebase_info(info: *mut MachTimebaseInfo) -> libc::c_int;
}

/// One live process instance: a pid is reused only with a new `pidversion`, and the start time is
/// read on the Mach clock rather than the settable wall clock.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct MacProcessInstance {
    pub(crate) pidversion: u32,
    pub(crate) start_abstime: u64,
}

#[allow(
    unsafe_code,
    reason = "libproc PROC_PIDUNIQIDENTIFIERINFO and proc_pid_rusage FFI"
)]
pub(crate) fn read_process_instance(pid: libc::c_int) -> std::io::Result<MacProcessInstance> {
    let mut uniq = std::mem::MaybeUninit::<ProcUniqIdentifierInfo>::zeroed();
    let size = libc::c_int::try_from(std::mem::size_of::<ProcUniqIdentifierInfo>())
        .map_err(std::io::Error::other)?;
    // SAFETY: `uniq` is writable, aligned storage of `size` bytes for PROC_PIDUNIQIDENTIFIERINFO.
    let written = unsafe {
        libc::proc_pidinfo(
            pid,
            PROC_PIDUNIQIDENTIFIERINFO,
            0,
            uniq.as_mut_ptr().cast(),
            size,
        )
    };
    if written != size {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: libproc filled the whole struct, which holds only integers and bytes.
    let uniq = unsafe { uniq.assume_init() };

    let mut usage = std::mem::MaybeUninit::<libc::rusage_info_v2>::zeroed();
    // SAFETY: `usage` is writable storage for the RUSAGE_INFO_V2 flavour; libproc takes it as
    // `rusage_info_t *` even though it writes the struct itself.
    let rc = unsafe { libc::proc_pid_rusage(pid, libc::RUSAGE_INFO_V2, usage.as_mut_ptr().cast()) };
    if rc != 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: proc_pid_rusage returned success and filled the integer-only struct.
    let usage = unsafe { usage.assume_init() };
    let pidversion = u32::try_from(uniq.p_idversion).map_err(std::io::Error::other)?;
    Ok(MacProcessInstance {
        pidversion,
        start_abstime: usage.ri_proc_start_abstime,
    })
}

/// The Mach absolute clock: monotonic, immune to wall-clock changes, and the clock
/// `ri_proc_start_abstime` is read on.
#[allow(unsafe_code, reason = "Mach absolute clock read")]
pub(crate) fn mach_now_abstime() -> u64 {
    // SAFETY: mach_absolute_time takes no arguments and reads the kernel clock.
    unsafe { mach_absolute_time() }
}

/// How long ago, in microseconds, a process with this Mach start time began. Both ends are on
/// the absolute clock, so sleep and wall-clock changes cannot move the age, and a start time
/// after now is a reused pid.
#[allow(unsafe_code, reason = "Mach timebase read")]
pub(crate) fn process_age_us(start_abstime: u64) -> Result<u64, PeerError> {
    let mut timebase = MachTimebaseInfo { numer: 0, denom: 0 };
    // SAFETY: `timebase` is a valid out pointer for mach_timebase_info.
    if unsafe { mach_timebase_info(&raw mut timebase) } != 0 || timebase.denom == 0 {
        return Err(PeerError::Unverifiable(
            "mach_timebase_info unavailable".to_string(),
        ));
    }
    let now = mach_now_abstime();
    let ticks = now.checked_sub(start_abstime).ok_or(PeerError::PidReuse)?;
    let micros = u128::from(ticks)
        .checked_mul(u128::from(timebase.numer))
        .and_then(|ns| ns.checked_div(u128::from(timebase.denom)))
        .and_then(|ns| ns.checked_div(NANOS_PER_MICRO))
        .ok_or_else(|| PeerError::Unverifiable("Mach clock overflow".to_string()))?;
    u64::try_from(micros).map_err(|_| PeerError::Unverifiable("Mach clock overflow".to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn own_process_has_a_pid_version_and_a_monotonic_age() {
        let pid = libc::c_int::try_from(std::process::id()).expect("pid");
        let instance = read_process_instance(pid).expect("own process instance");
        assert_ne!(instance.pidversion, 0);
        assert_ne!(instance.start_abstime, 0);
        assert!(process_age_us(instance.start_abstime).is_ok());
        assert_eq!(read_process_instance(pid).expect("again"), instance);
        assert!(matches!(process_age_us(u64::MAX), Err(PeerError::PidReuse)));
        let after_now = mach_now_abstime().saturating_add(1_000_000_000);
        assert!(matches!(
            process_age_us(after_now),
            Err(PeerError::PidReuse)
        ));
        assert!(instance.start_abstime <= mach_now_abstime());
    }
}
