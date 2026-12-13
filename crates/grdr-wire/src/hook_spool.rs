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
/// Subdirectory under the Protected state directory holding per-principal offline spool drops.
pub const HOOK_OFFLINE_DROPBOX_DIR: &str = "hook-spool";
/// How far past `endpoint.hook.offline_spool_cap_bytes` the spool may be read: room for the line
/// the shim appends while it rotates a full spool.
pub const HOOK_OFFLINE_ROTATE_OVERHEAD_BYTES: u64 = 64 * 1024;
/// The drop counter is one decimal `u64`.
pub const HOOK_OFFLINE_DROPS_MAX_BYTES: u64 = 64;

const MAX_PRINCIPAL_SEGMENT_CHARS: usize = 192;
const LOCK_POLL: Duration = Duration::from_millis(5);

/// Returns the offline spool root under `state_dir` for `profile`.
#[must_use]
pub fn offline_spool_root(
    profile: crate::peer_auth::Profile,
    state_dir: &std::path::Path,
) -> std::path::PathBuf {
    match profile {
        crate::peer_auth::Profile::Protected => state_dir.join(HOOK_OFFLINE_DROPBOX_DIR),
        crate::peer_auth::Profile::User | crate::peer_auth::Profile::Inherited => {
            state_dir.to_path_buf()
        }
    }
}

/// Returns the Protected-profile dropbox root when `protected` is set and `spool_dir` is either
/// the dropbox root itself or a principal bucket directly beneath it.
#[must_use]
pub fn protected_dropbox_dir_for(
    protected: bool,
    spool_dir: &std::path::Path,
) -> Option<&std::path::Path> {
    if !protected {
        return None;
    }
    if spool_dir
        .file_name()
        .is_some_and(|name| name == HOOK_OFFLINE_DROPBOX_DIR)
    {
        return Some(spool_dir);
    }
    spool_dir.parent().filter(|parent| {
        parent
            .file_name()
            .is_some_and(|name| name == HOOK_OFFLINE_DROPBOX_DIR)
    })
}

/// Normalizes a caller identity token into a single path-safe directory segment.
#[must_use]
pub fn sanitize_spool_principal(raw: &str) -> String {
    let cleaned: String = raw
        .chars()
        .map(|ch| {
            if ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' {
                ch
            } else {
                '_'
            }
        })
        .take(MAX_PRINCIPAL_SEGMENT_CHARS)
        .collect();
    let trimmed = cleaned.trim_matches('_');
    if trimmed.is_empty() || trimmed == "." || trimmed == ".." {
        "default".to_owned()
    } else {
        trimmed.to_owned()
    }
}

/// Returns the effective offline spool directory for `profile` under `state_dir`.
///
/// Protected installs use a dedicated per-principal bucket below `HOOK_OFFLINE_DROPBOX_DIR`
/// when `principal` is provided, isolating local users from each other's lock and spool files.
#[must_use]
pub fn offline_spool_dir(
    profile: crate::peer_auth::Profile,
    state_dir: &std::path::Path,
    principal: Option<&str>,
) -> std::path::PathBuf {
    let root = offline_spool_root(profile, state_dir);
    match (profile, principal) {
        (crate::peer_auth::Profile::Protected, Some(raw)) => {
            root.join(sanitize_spool_principal(raw))
        }
        _ => root,
    }
}

/// Returns the branded Windows daemon service name from the embedded manifest.
#[must_use]
pub fn daemon_windows_service_name() -> Option<String> {
    grdr_schema::brand::embedded()
        .ok()
        .map(|brand| brand.os_identity.windows_daemon_service.clone())
        .filter(|name| !name.is_empty())
}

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

    #[test]
    fn offline_spool_layout_resolves_shared_protected_dropbox_and_sanitizes_principal() {
        let base = std::path::Path::new("/var/lib/grdr/state");
        assert_eq!(
            offline_spool_root(crate::peer_auth::Profile::User, base),
            base
        );
        assert_eq!(
            offline_spool_root(crate::peer_auth::Profile::Inherited, base),
            base
        );
        assert_eq!(
            offline_spool_root(crate::peer_auth::Profile::Protected, base),
            base.join(HOOK_OFFLINE_DROPBOX_DIR)
        );
        assert_eq!(
            offline_spool_dir(
                crate::peer_auth::Profile::Protected,
                base,
                Some("u:1000/../etc")
            ),
            base.join(HOOK_OFFLINE_DROPBOX_DIR).join("u_1000____etc")
        );
        assert_eq!(
            offline_spool_dir(crate::peer_auth::Profile::Protected, base, Some("..")),
            base.join(HOOK_OFFLINE_DROPBOX_DIR).join("default")
        );
        assert_eq!(
            offline_spool_dir(crate::peer_auth::Profile::User, base, Some("u-1000")),
            base
        );
        assert_eq!(
            protected_dropbox_dir_for(true, &base.join(HOOK_OFFLINE_DROPBOX_DIR).join("u-1000")),
            Some(base.join(HOOK_OFFLINE_DROPBOX_DIR).as_path())
        );
        assert_eq!(
            protected_dropbox_dir_for(true, &base.join(HOOK_OFFLINE_DROPBOX_DIR)),
            Some(base.join(HOOK_OFFLINE_DROPBOX_DIR).as_path())
        );
        assert_eq!(
            protected_dropbox_dir_for(false, &base.join(HOOK_OFFLINE_DROPBOX_DIR).join("u-1000")),
            None
        );
        let long_sid = format!("s-S-1-5-21-{}-1001-admin", "1234567890-".repeat(12));
        assert_eq!(sanitize_spool_principal(&long_sid), long_sid);
        assert_eq!(
            daemon_windows_service_name().as_deref(),
            Some("grdr-daemon")
        );
    }
}
