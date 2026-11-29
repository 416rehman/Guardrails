// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

use std::time::{SystemTime, UNIX_EPOCH};

const FILETIME_UNIX_EPOCH_100NS: u64 = 116_444_736_000_000_000;

type ClockFn = Box<dyn Fn() -> u64 + Send + Sync>;

/// The sensor's own clocks. Nothing an event carries can move either of them.
///
/// `elapsed` is monotonic and does not run while the machine sleeps, so a wall-clock step (a
/// time service, a VM resume, an administrator) never ages anything; ETW buffers do not fill
/// while it sleeps either. `wall` is a FILETIME, only for comparing with event timestamps.
pub(crate) struct SensorClocks {
    elapsed: ClockFn,
    wall: ClockFn,
}

impl SensorClocks {
    pub(crate) fn system() -> Self {
        Self {
            elapsed: Box::new(unbiased_elapsed_100ns),
            wall: Box::new(wall_100ns),
        }
    }

    pub(crate) fn elapsed_100ns(&self) -> u64 {
        (self.elapsed)()
    }

    pub(crate) fn wall_100ns(&self) -> u64 {
        (self.wall)()
    }
}

impl std::fmt::Debug for SensorClocks {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SensorClocks")
    }
}

fn wall_100ns() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| {
            u64::try_from(elapsed.as_nanos() / 100)
                .unwrap_or(u64::MAX)
                .saturating_add(FILETIME_UNIX_EPOCH_100NS)
        })
}

/// Interrupt time without sleep. The call only fails for a bad pointer, which a stack local
/// cannot be, so a failed read returns 0 rather than a made-up time.
#[cfg(windows)]
fn unbiased_elapsed_100ns() -> u64 {
    use windows_sys::Win32::System::WindowsProgramming::QueryUnbiasedInterruptTime;

    let mut elapsed: u64 = 0;
    #[allow(unsafe_code, reason = "Read the interrupt time that excludes sleep.")]
    // SAFETY: elapsed is a stack u64 the call fills in.
    let read = unsafe { QueryUnbiasedInterruptTime(&mut elapsed) };
    if read == 0 { 0 } else { elapsed }
}

#[cfg(not(windows))]
fn unbiased_elapsed_100ns() -> u64 {
    use std::sync::OnceLock;
    use std::time::Instant;

    static START: OnceLock<Instant> = OnceLock::new();
    let start = START.get_or_init(Instant::now);
    u64::try_from(start.elapsed().as_nanos() / 100).unwrap_or(u64::MAX)
}

#[cfg(test)]
impl SensorClocks {
    pub(crate) fn scripted(elapsed: ClockFn, wall: ClockFn) -> Self {
        Self { elapsed, wall }
    }
}
