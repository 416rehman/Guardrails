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
/// Caller-private file inside the user state directory caching an allocated Protected fallback
/// bucket name across offline hook invocations.
pub const HOOK_OFFLINE_BUCKET_POINTER_FILE: &str = "protected-spool-bucket.name";
/// How far past `endpoint.hook.offline_spool_cap_bytes` the spool may be read: room for the line
/// the shim appends while it rotates a full spool.
pub const HOOK_OFFLINE_ROTATE_OVERHEAD_BYTES: u64 = 64 * 1024;
/// The drop counter is one decimal `u64`.
pub const HOOK_OFFLINE_DROPS_MAX_BYTES: u64 = 64;

const MAX_PRINCIPAL_SEGMENT_CHARS: usize = 192;
const FALLBACK_ENTROPY_BYTES: usize = 16;
const FALLBACK_HEX_CHARS: usize = 32;
const FILENAME_SEGMENT_BYTES: usize = 255;
const WINDOWS_SID_SEGMENTS: usize = 16;

/// Local account identity encoded in a Protected dropbox subdirectory name.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SpoolBucketOwner {
    UnixUid(u32),
    WindowsSid { sid: String, elevated_admin: bool },
}

/// Parsed Protected dropbox bucket directory name.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedProtectedBucket {
    pub principal_key: String,
    pub owner: SpoolBucketOwner,
    pub is_fallback: bool,
}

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

/// Parses a Protected dropbox subdirectory name into its canonical principal key, OS owner
/// binding, and whether it is a randomized `<principal>-<32hex>` fallback bucket.
#[must_use]
pub fn parse_protected_bucket_name(name: &str) -> Option<ParsedProtectedBucket> {
    if name.is_empty()
        || name.len() > FILENAME_SEGMENT_BYTES
        || name == "."
        || name == ".."
        || name.contains('/')
        || name.contains('\\')
        || name.contains('\0')
    {
        return None;
    }
    if let Some(split_at) = name.len().checked_sub(FALLBACK_HEX_CHARS.saturating_add(1))
        && name.as_bytes().get(split_at) == Some(&b'-')
    {
        let prefix = name.get(..split_at)?;
        let suffix = name.get(split_at.saturating_add(1)..)?;
        if is_lower_hex_32(suffix) {
            let owner = parse_canonical_principal(prefix)?;
            return Some(ParsedProtectedBucket {
                principal_key: prefix.to_owned(),
                owner,
                is_fallback: true,
            });
        }
    }
    let owner = parse_canonical_principal(name)?;
    Some(ParsedProtectedBucket {
        principal_key: name.to_owned(),
        owner,
        is_fallback: false,
    })
}

/// Formats an unguessable fallback bucket name `<principal>-<32hex>` from 128-bit entropy.
#[must_use]
pub fn format_protected_fallback_bucket_name(
    principal_key: &str,
    entropy: &[u8; FALLBACK_ENTROPY_BYTES],
) -> Option<String> {
    let parsed = parse_protected_bucket_name(principal_key)?;
    if parsed.is_fallback {
        return None;
    }
    let hex = grdr_crypto::encode_lower_hex(entropy);
    let candidate = format!("{principal_key}-{hex}");
    (candidate.len() <= FILENAME_SEGMENT_BYTES).then_some(candidate)
}

/// Allocates a fresh CSPRNG fallback bucket name `<principal>-<32hex>` for a canonical principal.
pub fn generate_protected_fallback_bucket_name(principal_key: &str) -> Result<String, String> {
    let mut entropy = [0u8; FALLBACK_ENTROPY_BYTES];
    grdr_crypto::fill_random(&mut entropy)
        .map_err(|err| format!("generate protected spool bucket entropy failed: {err}"))?;
    format_protected_fallback_bucket_name(principal_key, &entropy).ok_or_else(|| {
        "protected spool principal key is invalid or exceeds segment limit".to_owned()
    })
}

fn is_lower_hex_32(raw: &str) -> bool {
    raw.len() == FALLBACK_HEX_CHARS && raw.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn parse_canonical_principal(raw: &str) -> Option<SpoolBucketOwner> {
    if let Some(uid_str) = raw.strip_prefix("u-") {
        if uid_str.is_empty() || !uid_str.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let uid = uid_str.parse::<u32>().ok()?;
        return (uid.to_string() == uid_str).then_some(SpoolBucketOwner::UnixUid(uid));
    }
    if let Some(rest) = raw.strip_prefix("s-") {
        let (sid, elevated_admin) = match rest.strip_suffix("-admin") {
            Some(base) => (base, true),
            None => (rest, false),
        };
        if !is_canonical_windows_sid(sid) {
            return None;
        }
        return Some(SpoolBucketOwner::WindowsSid {
            sid: sid.to_owned(),
            elevated_admin,
        });
    }
    None
}

fn is_canonical_windows_sid(sid: &str) -> bool {
    let Some(body) = sid.strip_prefix("S-1-") else {
        return false;
    };
    let mut segments = body.split('-');
    let Some(authority) = segments.next() else {
        return false;
    };
    if !is_canonical_decimal_segment(authority) || authority.parse::<u64>().is_err() {
        return false;
    }
    let mut count = 1usize;
    for sub in segments {
        count = count.saturating_add(1);
        if count > WINDOWS_SID_SEGMENTS
            || !is_canonical_decimal_segment(sub)
            || sub.parse::<u32>().is_err()
        {
            return false;
        }
    }
    true
}

fn is_canonical_decimal_segment(seg: &str) -> bool {
    seg == "0"
        || (!seg.is_empty() && !seg.starts_with('0') && seg.bytes().all(|b| b.is_ascii_digit()))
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
    let poll = Duration::from_millis(
        crate::limits::embedded_limits()
            .map_err(|err| std::io::Error::other(err.to_string()))?
            .hook_offline_lock_poll_ms,
    );
    let started = Instant::now();
    loop {
        match lock.try_lock() {
            Ok(()) => return Ok(true),
            Err(TryLockError::WouldBlock) => {
                let remaining = wait.saturating_sub(started.elapsed());
                if remaining.is_zero() {
                    return Ok(false);
                }
                std::thread::sleep(poll.min(remaining));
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

    #[test]
    fn protected_bucket_parser_accepts_canonical_and_fallback_and_rejects_invalid() {
        assert_eq!(
            parse_protected_bucket_name("u-0"),
            Some(ParsedProtectedBucket {
                principal_key: "u-0".to_owned(),
                owner: SpoolBucketOwner::UnixUid(0),
                is_fallback: false,
            })
        );
        assert_eq!(
            parse_protected_bucket_name("u-1000"),
            Some(ParsedProtectedBucket {
                principal_key: "u-1000".to_owned(),
                owner: SpoolBucketOwner::UnixUid(1000),
                is_fallback: false,
            })
        );
        assert_eq!(
            parse_protected_bucket_name("s-S-1-5-21-100-200-300-1001"),
            Some(ParsedProtectedBucket {
                principal_key: "s-S-1-5-21-100-200-300-1001".to_owned(),
                owner: SpoolBucketOwner::WindowsSid {
                    sid: "S-1-5-21-100-200-300-1001".to_owned(),
                    elevated_admin: false,
                },
                is_fallback: false,
            })
        );
        assert_eq!(
            parse_protected_bucket_name("s-S-1-5-21-100-200-300-1001-admin"),
            Some(ParsedProtectedBucket {
                principal_key: "s-S-1-5-21-100-200-300-1001-admin".to_owned(),
                owner: SpoolBucketOwner::WindowsSid {
                    sid: "S-1-5-21-100-200-300-1001".to_owned(),
                    elevated_admin: true,
                },
                is_fallback: false,
            })
        );

        let entropy = [0xab; 16];
        let unix_fb = format_protected_fallback_bucket_name("u-1000", &entropy).expect("unix fb");
        assert_eq!(unix_fb, "u-1000-abababababababababababababababab");
        assert_eq!(
            parse_protected_bucket_name(&unix_fb),
            Some(ParsedProtectedBucket {
                principal_key: "u-1000".to_owned(),
                owner: SpoolBucketOwner::UnixUid(1000),
                is_fallback: true,
            })
        );

        let win_gen =
            generate_protected_fallback_bucket_name("s-S-1-5-21-1-2-3-1001-admin").expect("win fb");
        let parsed_win = parse_protected_bucket_name(&win_gen).expect("parse win fb");
        assert!(parsed_win.is_fallback);
        assert_eq!(parsed_win.principal_key, "s-S-1-5-21-1-2-3-1001-admin");
        assert_eq!(
            parsed_win.owner,
            SpoolBucketOwner::WindowsSid {
                sid: "S-1-5-21-1-2-3-1001".to_owned(),
                elevated_admin: true,
            }
        );

        assert!(format_protected_fallback_bucket_name(&unix_fb, &entropy).is_none());
        assert!(format_protected_fallback_bucket_name("u-second", &entropy).is_none());

        for bad in [
            "",
            ".",
            "..",
            "default",
            "hook-spool",
            "u-",
            "u-00",
            "u-01",
            "u-+1",
            "u-4294967296",
            "u-second",
            "aaa-hostile",
            "zzz-valid",
            "u-1000-0123456789abcdef0123456789abcde",
            "u-1000-0123456789abcdef0123456789abcdef0",
            "u-1000-0123456789ABCDEF0123456789ABCDEF",
            "u-1000-0123456789abcdef0123456789abcdeg",
            &format!("{unix_fb}-0123456789abcdef0123456789abcdef"),
            "s-S-1-",
            "s-S-1-5--18",
            "s-S-1-5-018",
            "s-S-1-5-18-0123456789abcdef0123456789abcdef-admin",
            "u-1000/sub",
            "u-1000\\sub",
            "u-1000\0",
        ] {
            assert_eq!(
                parse_protected_bucket_name(bad),
                None,
                "must reject {bad:?}"
            );
        }
    }
}
