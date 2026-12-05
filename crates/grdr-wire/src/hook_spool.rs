// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! The hook shim's offline spool as both of its users see it: the shim appends to it while the
//! daemon is unreachable and the daemon seals and clears it (`docs/design/07` offline spool).

use std::fs::{File, TryLockError};
use std::time::{Duration, Instant};

/// The offline spool file in a state directory.
pub const HOOK_OFFLINE_SPOOL_FILE: &str = "hook-offline-spool.jsonl";
/// The lock the shim and the daemon both hold while they change the offline spool.
pub const HOOK_OFFLINE_SPOOL_LOCK_FILE: &str = "hook-offline-spool.lock";
/// How many offline spool records the shim dropped to stay under its size cap.
pub const HOOK_OFFLINE_DROPS_FILE: &str = "hook-offline-drops.count";
/// How far past `endpoint.hook.offline_spool_cap_bytes` the spool may be read: room for the line
/// the shim appends while it rotates a full spool.
pub const HOOK_OFFLINE_ROTATE_OVERHEAD_BYTES: u64 = 64 * 1024;
/// The drop counter is one decimal `u64`.
pub const HOOK_OFFLINE_DROPS_MAX_BYTES: u64 = 64;

const LOCK_POLL: Duration = Duration::from_millis(5);

/// Takes the exclusive spool lock, polling until `wait` has passed. `Ok(false)` means another
/// process still holds it.
pub fn lock_spool_within(lock: &File, wait: Duration) -> std::io::Result<bool> {
    let started = Instant::now();
    loop {
        match lock.try_lock() {
            Ok(()) => return Ok(true),
            Err(TryLockError::WouldBlock) => {
                if started.elapsed() >= wait {
                    return Ok(false);
                }
                std::thread::sleep(LOCK_POLL);
            }
            Err(TryLockError::Error(err)) => return Err(err),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_held_lock_is_reported_busy_after_the_wait() {
        let path = std::env::temp_dir().join(format!(
            "grdr-wire-spool-lock-{}-{}",
            std::process::id(),
            Instant::now().elapsed().as_nanos()
        ));
        let holder = File::create(&path).expect("create lock");
        let other = File::options()
            .read(true)
            .write(true)
            .open(&path)
            .expect("open lock");
        assert!(lock_spool_within(&holder, Duration::ZERO).expect("lock"));
        assert!(!lock_spool_within(&other, Duration::from_millis(20)).expect("busy"));
        drop(holder);
        assert!(lock_spool_within(&other, Duration::from_millis(20)).expect("free"));
        drop(other);
        let _ = std::fs::remove_file(&path);
    }
}
