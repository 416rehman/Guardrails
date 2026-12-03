// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! The clock the kernel programs stamp expiries with. `bpf_ktime_get_ns` counts
//! `CLOCK_MONOTONIC`, which stops during suspend, so `/proc/uptime` (`CLOCK_BOOTTIME`) would put a
//! DNS or policy expiry off by the time the host spent asleep.

use crate::SensorError;
use crate::kernel_object::kernel_failure;

const NANOS_PER_SECOND: u64 = 1_000_000_000;

#[allow(
    unsafe_code,
    reason = "clock_gettime(2) fills a timespec on this stack"
)]
pub fn monotonic_ns() -> Result<u64, SensorError> {
    let mut now = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: `now` is valid, writable stack storage and CLOCK_MONOTONIC is a clock every Linux
    // kernel supports.
    let status = unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut now) };
    if status != 0 {
        return Err(kernel_failure(
            "clock_gettime",
            std::io::Error::last_os_error(),
        ));
    }
    let seconds = u64::try_from(now.tv_sec)
        .map_err(|_| kernel_failure("clock_gettime", "negative seconds"))?;
    let nanos = u64::try_from(now.tv_nsec)
        .map_err(|_| kernel_failure("clock_gettime", "negative nanoseconds"))?;
    Ok(seconds
        .saturating_mul(NANOS_PER_SECOND)
        .saturating_add(nanos))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_monotonic_clock_never_runs_backwards() {
        let first = monotonic_ns().expect("clock reads");
        let second = monotonic_ns().expect("clock reads");
        assert!(first > 0);
        assert!(second >= first);
    }
}
