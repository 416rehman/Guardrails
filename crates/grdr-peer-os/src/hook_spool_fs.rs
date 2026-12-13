// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

#![deny(clippy::arithmetic_side_effects)]

use std::fs::{self, File};
use std::path::{Path, PathBuf};

use grdr_wire::hook_spool::{
    SpoolBucketOwner, generate_protected_fallback_bucket_name, parse_protected_bucket_name,
    protected_dropbox_dir_for, sanitize_spool_principal,
};

use crate::PeerError;
use crate::fs_open::{
    check_no_ancestor_symlinks, create_private_dir_all, io_open_error, is_reparse_or_symlink,
    open_nofollow_dir, open_nofollow_dir_for_inspection, reject_dot_segments,
    set_private_file_mode,
};
use crate::fs_open_trust::verify_open_file_trust;
pub use crate::hook_spool_claim::{
    claim_spool_dir_entries, claim_spool_dir_entries_for_bucket, verify_open_lock_file_linked,
};

const UNIX_DROPBOX_DIR_MODE: u32 = 0o1733;
const UNIX_PRIVATE_BUCKET_MODE: u32 = 0o700;

fn create_dir_with_mode(dir: &Path, unix_mode: u32) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt as _;
        fs::DirBuilder::new().mode(unix_mode).create(dir)
    }
    #[cfg(not(unix))]
    {
        let _ = unix_mode;
        fs::create_dir(dir)
    }
}

/// Stable filesystem-safe token identifying the current caller's Protected offline spool bucket.
pub fn current_spool_principal_key() -> Result<String, PeerError> {
    #[cfg(unix)]
    {
        let (uid, _) = crate::unix_path::current_effective_ids()
            .ok_or_else(|| PeerError::Unverifiable("effective uid unavailable".to_string()))?;
        Ok(sanitize_spool_principal(&format!("u-{uid}")))
    }
    #[cfg(windows)]
    {
        let sid = crate::win_peer::current_process_sid()?;
        let suffix = if crate::win_peer::windows_pid_is_elevated_admin(std::process::id())
            .unwrap_or(false)
        {
            "-admin"
        } else {
            ""
        };
        Ok(sanitize_spool_principal(&format!("s-{sid}{suffix}")))
    }
    #[cfg(not(any(unix, windows)))]
    {
        Ok("default".to_owned())
    }
}

/// Ensures `dropbox_root` exists with Protected dropbox permissions (sticky `0o1733` on Unix,
/// explicit service + creator-owner + append-only `AU` DACL on Windows).
pub fn ensure_protected_spool_dropbox_dir(dropbox_root: &Path) -> Result<(), PeerError> {
    reject_dot_segments(dropbox_root)?;
    check_no_ancestor_symlinks(dropbox_root)?;
    match create_dir_with_mode(dropbox_root, UNIX_DROPBOX_DIR_MODE) {
        Ok(()) => {}
        Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(err) => return Err(io_open_error("create dropbox dir", dropbox_root, err)),
    }
    harden_dropbox_dir(dropbox_root)
}

#[cfg(unix)]
fn harden_dropbox_dir(dropbox_root: &Path) -> Result<(), PeerError> {
    use std::os::unix::fs::MetadataExt as _;

    let handle = open_nofollow_dir(dropbox_root)?;
    let meta = handle.metadata().map_err(|e| {
        PeerError::PathUnsafe(format!(
            "metadata dropbox dir {} failed: {e}",
            dropbox_root.display()
        ))
    })?;
    let (my_uid, _) = crate::unix_path::current_effective_ids()
        .ok_or_else(|| PeerError::Unverifiable("effective uid unavailable".to_string()))?;
    if meta.uid() != my_uid {
        return Err(PeerError::PathForeign);
    }
    crate::fs_open::restrict_dir_mode_value(&handle, UNIX_DROPBOX_DIR_MODE)?;
    verify_unix_dropbox_dir(dropbox_root, None)
}

#[cfg(windows)]
fn harden_dropbox_dir(dropbox_root: &Path) -> Result<(), PeerError> {
    use std::os::windows::io::AsHandle as _;

    let dac_handle = crate::fs_open::open_nofollow_dir_write_dac(dropbox_root)?;
    crate::win_spool_acl::set_windows_dropbox_dir_acl(dac_handle.as_handle())?;
    let inspect = open_nofollow_dir_for_inspection(dropbox_root)?;
    let _ = crate::win_spool_acl::verify_windows_dropbox_dir_acl(inspect.as_handle())?;
    Ok(())
}

#[cfg(not(any(unix, windows)))]
fn harden_dropbox_dir(_dropbox_root: &Path) -> Result<(), PeerError> {
    Ok(())
}

/// Prepares `spool_dir` for offline spool writes under User (`!protected`) or Protected profiles.
///
/// In Protected mode, `dropbox_root` holds per-principal subdirectories so local users do not
/// contend on or lock out one another's `0o600` spool/lock files, and unprivileged callers never
/// try to `chmod` or strip DACLs from daemon-owned parent directories.
pub fn prepare_hook_offline_spool_dir(
    protected: bool,
    dropbox_root: Option<&Path>,
    spool_dir: &Path,
) -> Result<File, PeerError> {
    if !protected {
        return create_private_dir_all(spool_dir);
    }
    reject_dot_segments(spool_dir)?;
    check_no_ancestor_symlinks(spool_dir)?;

    let effective_dropbox = dropbox_root
        .or_else(|| protected_dropbox_dir_for(true, spool_dir).filter(|dir| *dir != spool_dir));
    let service_sids = prepare_dropbox_root_if_present(effective_dropbox)?;
    let create_mode = if effective_dropbox.is_some_and(|d| d == spool_dir) {
        UNIX_DROPBOX_DIR_MODE
    } else {
        UNIX_PRIVATE_BUCKET_MODE
    };
    match create_dir_with_mode(spool_dir, create_mode) {
        Ok(()) => {}
        Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(err) => return Err(io_open_error("create spool bucket", spool_dir, err)),
    }

    if effective_dropbox.is_some_and(|d| d == spool_dir) {
        return open_nofollow_dir_for_inspection(spool_dir);
    }
    prepare_protected_bucket_dir(spool_dir, &service_sids)
}

/// Verifies `dropbox_root` exists safely (creating it if missing) and returns any Windows service
/// SIDs authorized to read bucket entries.
pub fn verify_protected_dropbox_root(dropbox_root: &Path) -> Result<Vec<String>, PeerError> {
    reject_dot_segments(dropbox_root)?;
    check_no_ancestor_symlinks(dropbox_root)?;
    prepare_dropbox_root_if_present(Some(dropbox_root))
}

/// Allocates a fresh randomized fallback bucket `<principal>-<32hex>` under `dropbox_root`,
/// hardening and verifying ownership before returning the bucket name, path, and open handle.
pub fn allocate_protected_fallback_bucket_dir(
    dropbox_root: &Path,
    principal: &str,
) -> Result<(String, PathBuf, File), PeerError> {
    if !parse_protected_bucket_name(principal).is_some_and(|p| !p.is_fallback) {
        return Err(PeerError::PathUnsafe(
            "invalid canonical spool principal key".to_string(),
        ));
    }
    let service_sids = verify_protected_dropbox_root(dropbox_root)?;
    let alloc_rounds = grdr_wire::limits::embedded_limits()
        .map_err(|e| PeerError::Unverifiable(e.to_string()))?
        .hook_offline_fallback_alloc_rounds
        .max(1);
    for _ in 0..alloc_rounds {
        let bucket_name =
            generate_protected_fallback_bucket_name(principal).map_err(PeerError::Unverifiable)?;
        let candidate = dropbox_root.join(&bucket_name);
        match create_dir_with_mode(&candidate, UNIX_PRIVATE_BUCKET_MODE) {
            Ok(()) => {
                let handle = prepare_protected_bucket_dir(&candidate, &service_sids)?;
                return Ok((bucket_name, candidate, handle));
            }
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(err) => {
                return Err(io_open_error(
                    "create fallback spool bucket",
                    &candidate,
                    err,
                ));
            }
        }
    }
    Err(PeerError::PathUnsafe(
        "exhausted fallback spool bucket allocation rounds".to_string(),
    ))
}

/// Verifies that `bucket_dir` is owned by the OS principal encoded in `expected` (or privileged
/// root / SYSTEM / Builtin Administrators) and returns a canonical verified OS owner key.
pub fn inspect_protected_bucket_owner(
    bucket_dir: &Path,
    expected: &SpoolBucketOwner,
) -> Result<String, PeerError> {
    reject_dot_segments(bucket_dir)?;
    check_no_ancestor_symlinks(bucket_dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;

        let SpoolBucketOwner::UnixUid(expected_uid) = expected else {
            return Err(PeerError::PathForeign);
        };
        let handle = open_nofollow_dir_for_inspection(bucket_dir)?;
        let meta = handle.metadata().map_err(|e| {
            PeerError::PathUnsafe(format!("stat bucket {} failed: {e}", bucket_dir.display()))
        })?;
        if is_reparse_or_symlink(&meta) || !meta.is_dir() {
            return Err(PeerError::PathUnsafe(format!(
                "spool bucket {} is not a regular directory",
                bucket_dir.display()
            )));
        }
        let owner_uid = meta.uid();
        if owner_uid != *expected_uid && owner_uid != 0 {
            return Err(PeerError::PathForeign);
        }
        if (meta.mode() & 0o022) != 0 {
            return Err(PeerError::PathUnsafe(format!(
                "spool bucket {} has group/world write permissions {:04o}",
                bucket_dir.display(),
                meta.mode() & 0o7777
            )));
        }
        Ok(format!("u-{owner_uid}"))
    }
    #[cfg(windows)]
    {
        use std::os::windows::io::AsHandle as _;

        let SpoolBucketOwner::WindowsSid { sid, .. } = expected else {
            return Err(PeerError::PathForeign);
        };
        let handle = open_nofollow_dir_for_inspection(bucket_dir)?;
        let owner_sid =
            crate::win_spool_acl::inspect_windows_bucket_owner(handle.as_handle(), sid)?;
        Ok(format!("s-{owner_sid}"))
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = (bucket_dir, expected);
        Ok("default".to_owned())
    }
}

#[cfg(windows)]
fn prepare_dropbox_root_if_present(dropbox: Option<&Path>) -> Result<Vec<String>, PeerError> {
    use std::os::windows::io::AsHandle as _;

    let Some(dropbox) = dropbox else {
        return Ok(Vec::new());
    };
    match fs::symlink_metadata(dropbox) {
        Ok(meta) => {
            if is_reparse_or_symlink(&meta) || !meta.is_dir() {
                return Err(PeerError::PathUnsafe(format!(
                    "dropbox {} is a symlink, reparse point, or non-directory",
                    dropbox.display()
                )));
            }
            let inspect = open_nofollow_dir_for_inspection(dropbox)?;
            crate::win_spool_acl::verify_windows_dropbox_dir_acl(inspect.as_handle())
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            ensure_protected_spool_dropbox_dir(dropbox)?;
            let inspect = open_nofollow_dir_for_inspection(dropbox)?;
            crate::win_spool_acl::verify_windows_dropbox_dir_acl(inspect.as_handle())
        }
        Err(err) => Err(io_open_error("stat dropbox", dropbox, err)),
    }
}

#[cfg(unix)]
fn prepare_dropbox_root_if_present(dropbox: Option<&Path>) -> Result<Vec<String>, PeerError> {
    let Some(dropbox) = dropbox else {
        return Ok(Vec::new());
    };
    match fs::symlink_metadata(dropbox) {
        Ok(meta) => verify_unix_dropbox_dir(dropbox, Some(&meta)).map(|()| Vec::new()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            ensure_protected_spool_dropbox_dir(dropbox).map(|()| Vec::new())
        }
        Err(err) => Err(io_open_error("stat dropbox", dropbox, err)),
    }
}

#[cfg(not(any(unix, windows)))]
fn prepare_dropbox_root_if_present(_dropbox: Option<&Path>) -> Result<Vec<String>, PeerError> {
    Ok(Vec::new())
}

#[cfg(unix)]
fn verify_unix_dropbox_dir(
    dropbox: &Path,
    pre_meta: Option<&fs::Metadata>,
) -> Result<(), PeerError> {
    use std::os::unix::fs::MetadataExt as _;

    let owned_meta;
    let meta = match pre_meta {
        Some(m) => m,
        None => {
            owned_meta = fs::symlink_metadata(dropbox)
                .map_err(|e| io_open_error("stat dropbox", dropbox, e))?;
            &owned_meta
        }
    };
    if is_reparse_or_symlink(meta) || !meta.is_dir() {
        return Err(PeerError::PathUnsafe(format!(
            "dropbox {} is a symlink or non-directory",
            dropbox.display()
        )));
    }
    let (my_uid, _) = crate::unix_path::current_effective_ids()
        .ok_or_else(|| PeerError::Unverifiable("effective uid unavailable".to_string()))?;
    if meta.uid() != 0 && meta.uid() != my_uid {
        return Err(PeerError::PathForeign);
    }
    let mode = meta.mode() & 0o7777;
    if (mode & 0o044) != 0 || ((mode & 0o022) != 0 && (mode & 0o1000) == 0) {
        return Err(PeerError::PathUnsafe(format!(
            "dropbox {} has unsafe permissions {:04o}",
            dropbox.display(),
            mode
        )));
    }
    Ok(())
}

fn prepare_protected_bucket_dir(
    spool_dir: &Path,
    service_sids: &[String],
) -> Result<File, PeerError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;

        let _ = service_sids;
        let bucket = open_nofollow_dir(spool_dir)?;
        let meta = bucket.metadata().map_err(|e| {
            PeerError::PathUnsafe(format!("stat bucket {} failed: {e}", spool_dir.display()))
        })?;
        let (my_uid, _) = crate::unix_path::current_effective_ids()
            .ok_or_else(|| PeerError::Unverifiable("effective uid unavailable".to_string()))?;
        if meta.uid() != my_uid {
            return Err(PeerError::PathForeign);
        }
        crate::fs_open::restrict_dir_mode_value(&bucket, UNIX_PRIVATE_BUCKET_MODE)?;
        let post = bucket.metadata().map_err(|e| {
            PeerError::PathUnsafe(format!("stat bucket {} failed: {e}", spool_dir.display()))
        })?;
        if (post.mode() & 0o077) != 0 || !post.is_dir() || post.uid() != my_uid {
            return Err(PeerError::PathUnsafe(format!(
                "spool bucket {} failed private permission check",
                spool_dir.display()
            )));
        }
        Ok(bucket)
    }
    #[cfg(windows)]
    {
        use std::os::windows::io::AsHandle as _;

        let dac_handle = crate::fs_open::open_nofollow_dir_write_dac(spool_dir)?;
        crate::win_spool_acl::set_windows_protected_spool_acl(
            dac_handle.as_handle(),
            true,
            service_sids,
        )?;
        let bucket = open_nofollow_dir(spool_dir)?;
        crate::win_spool_acl::verify_windows_bucket_dir_acl(bucket.as_handle())?;
        Ok(bucket)
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = service_sids;
        open_nofollow_dir(spool_dir)
    }
}

/// Applies spool file permissions matching `protected`:
/// - User profile (and Unix Protected): `0o600` / User private DACL
/// - Windows Protected: grants `SYSTEM`, `Administrators`, daemon `NT SERVICE` SID, and caller.
pub fn set_offline_spool_file_mode(
    file: &File,
    protected: bool,
    dropbox_dir: Option<&Path>,
) -> Result<(), PeerError> {
    if !protected {
        return set_private_file_mode(file);
    }
    #[cfg(unix)]
    {
        let _ = dropbox_dir;
        set_private_file_mode(file)
    }
    #[cfg(windows)]
    {
        use std::os::windows::io::AsHandle as _;

        let extra_sids = match dropbox_dir {
            Some(dir) if fs::symlink_metadata(dir).is_ok() => {
                let inspect = open_nofollow_dir_for_inspection(dir)?;
                crate::win_spool_acl::verify_windows_dropbox_dir_acl(inspect.as_handle())?
            }
            _ => Vec::new(),
        };
        crate::win_spool_acl::set_windows_protected_spool_acl(file.as_handle(), false, &extra_sids)
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = (file, dropbox_dir);
        Ok(())
    }
}

/// Verifies that an open claimed offline spool file is safe for the daemon to ingest.
///
/// In User mode (`!protected`), enforces strict daemon-owner file trust.
/// In Protected mode (`protected`), accepts local user-owned regular files with link count 1 and
/// no group/world or broad write permissions, rejecting symlinks, reparse points, hardlinks, and
/// broad/foreign-writer ACLs.
pub fn verify_open_dropbox_claim_file_trust(file: &File, protected: bool) -> Result<(), PeerError> {
    if !protected {
        return verify_open_file_trust(file, false);
    }
    let meta = file
        .metadata()
        .map_err(|e| PeerError::PathUnsafe(format!("stat claim file failed: {e}")))?;
    if is_reparse_or_symlink(&meta) || !meta.is_file() {
        return Err(PeerError::PathUnsafe(
            "spool claim target is not a regular file".to_string(),
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;

        if meta.nlink() != 1 {
            return Err(PeerError::PathUnsafe(format!(
                "spool claim file has link count {}, expected 1",
                meta.nlink()
            )));
        }
        let mode = meta.mode();
        if (mode & 0o022) != 0 {
            return Err(PeerError::PathUnsafe(format!(
                "spool claim file mode {:04o} is group/world writable",
                mode & 0o7777
            )));
        }
        if meta.uid() == u32::MAX {
            return Err(PeerError::PathForeign);
        }
        Ok(())
    }
    #[cfg(windows)]
    {
        use std::os::windows::io::AsHandle as _;
        crate::win_spool_acl::verify_windows_dropbox_claim_file(file.as_handle())
    }
    #[cfg(not(any(unix, windows)))]
    {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fs_open::{OpenNofollowAccess, open_nofollow_file};
    use grdr_wire::hook_spool::HOOK_OFFLINE_DROPBOX_DIR;

    fn scratch_dir(label: &str) -> std::path::PathBuf {
        let base = std::env::temp_dir();
        #[cfg(unix)]
        let base = fs::canonicalize(&base).unwrap_or(base);
        let dir = base.join(format!(
            "grdr-hook-spool-fs-{label}-{}-{}",
            std::process::id(),
            uuid::Uuid::now_v7()
        ));
        fs::create_dir_all(&dir).expect("create scratch");
        dir
    }

    #[test]
    fn protected_dropbox_and_bucket_accept_valid_claim_and_reject_hardlink() {
        let root = scratch_dir("claim");
        let dropbox = root.join(HOOK_OFFLINE_DROPBOX_DIR);
        ensure_protected_spool_dropbox_dir(&dropbox).expect("init dropbox");
        let key = current_spool_principal_key().expect("principal key");
        let bucket = dropbox.join(&key);
        let _dir =
            prepare_hook_offline_spool_dir(true, Some(&dropbox), &bucket).expect("prep bucket");

        let spool = bucket.join("hook-offline-spool.jsonl");
        let file = open_nofollow_file(&spool, OpenNofollowAccess::AppendCreate, 0o600)
            .expect("create spool");
        set_offline_spool_file_mode(&file, true, Some(&dropbox)).expect("set spool file acl");
        verify_open_dropbox_claim_file_trust(&file, true).expect("trust valid claim");
        drop(file);

        let hardlink = root.join("extra-link.jsonl");
        fs::hard_link(&spool, &hardlink).expect("create hardlink");
        let linked =
            open_nofollow_file(&spool, OpenNofollowAccess::ReadOnly, 0o600).expect("open spool");
        assert!(matches!(
            verify_open_dropbox_claim_file_trust(&linked, true),
            Err(PeerError::PathUnsafe(_))
        ));

        let _ = fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[test]
    fn unix_protected_claim_rejects_group_or_world_writable() {
        use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};

        let root = scratch_dir("unix-perms");
        let dropbox = root.join(HOOK_OFFLINE_DROPBOX_DIR);
        ensure_protected_spool_dropbox_dir(&dropbox).expect("init dropbox");
        let db_mode = fs::metadata(&dropbox).expect("dropbox meta").mode() & 0o7777;
        assert_eq!(db_mode, 0o1733);

        let path = dropbox.join("hook-offline-spool.jsonl");
        let file =
            open_nofollow_file(&path, OpenNofollowAccess::AppendCreate, 0o600).expect("create");
        file.set_permissions(fs::Permissions::from_mode(0o666))
            .expect("chmod 0666");
        assert!(matches!(
            verify_open_dropbox_claim_file_trust(&file, true),
            Err(PeerError::PathUnsafe(_))
        ));
        let _ = fs::remove_dir_all(&root);
    }

    #[cfg(windows)]
    #[test]
    fn windows_protected_claim_rejects_broad_writer_dacl_on_live_handle() {
        use std::os::windows::io::AsHandle as _;

        let root = scratch_dir("win-broad-dacl");
        let dropbox = root.join(HOOK_OFFLINE_DROPBOX_DIR);
        ensure_protected_spool_dropbox_dir(&dropbox).expect("init dropbox");
        let path = dropbox.join("hook-offline-spool.jsonl");
        let file =
            open_nofollow_file(&path, OpenNofollowAccess::AppendCreate, 0o600).expect("create");
        let unsafe_sddl = "D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;OW)(A;;FW;;;WD)";
        crate::win_acl::apply_handle_protected_sddl_dacl(file.as_handle(), unsafe_sddl, "file")
            .expect("apply unsafe sddl for negative test");
        assert!(matches!(
            verify_open_dropbox_claim_file_trust(&file, true),
            Err(PeerError::PathUnsafe(_))
        ));
        drop(file);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn protected_fallback_bucket_allocates_verifies_owner_and_rejects_mismatch() {
        let root = scratch_dir("fallback-owner");
        let dropbox = root.join(HOOK_OFFLINE_DROPBOX_DIR);
        ensure_protected_spool_dropbox_dir(&dropbox).expect("init dropbox");
        let principal = current_spool_principal_key().expect("principal");

        let (fb_name, fb_path, fb_handle) =
            allocate_protected_fallback_bucket_dir(&dropbox, &principal)
                .expect("allocate fallback bucket");
        drop(fb_handle);
        let parsed = parse_protected_bucket_name(&fb_name).expect("parse fallback bucket");
        assert!(parsed.is_fallback);
        assert_eq!(parsed.principal_key, principal);

        let verified_owner =
            inspect_protected_bucket_owner(&fb_path, &parsed.owner).expect("verify own bucket");
        assert!(!verified_owner.is_empty());

        let foreign_owner = if cfg!(unix) {
            SpoolBucketOwner::UnixUid(u32::MAX - 1)
        } else {
            SpoolBucketOwner::WindowsSid {
                sid: "S-1-5-21-999-888-777-4242".to_owned(),
                elevated_admin: false,
            }
        };
        assert_eq!(
            inspect_protected_bucket_owner(&fb_path, &foreign_owner),
            Err(PeerError::PathForeign)
        );

        let cross_os_owner = if cfg!(unix) {
            SpoolBucketOwner::WindowsSid {
                sid: "S-1-5-18".to_owned(),
                elevated_admin: false,
            }
        } else {
            SpoolBucketOwner::UnixUid(1000)
        };
        assert_eq!(
            inspect_protected_bucket_owner(&fb_path, &cross_os_owner),
            Err(PeerError::PathForeign)
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn open_nofollow_and_bucket_creation_preserve_path_not_found() {
        let root = scratch_dir("not-found");
        let missing_file = root.join("missing.jsonl");
        assert!(matches!(
            open_nofollow_file(&missing_file, OpenNofollowAccess::ReadOnly, 0o600),
            Err(PeerError::PathNotFound(_))
        ));
        let missing_dir = root.join("missing-dir");
        assert!(matches!(
            open_nofollow_dir(&missing_dir),
            Err(PeerError::PathNotFound(_))
        ));
        let missing_parent_bucket = root.join("gone-dropbox").join("u-1000");
        assert!(matches!(
            ensure_protected_spool_dropbox_dir(&missing_parent_bucket),
            Err(PeerError::PathNotFound(_))
        ));
        let _ = fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[test]
    fn unix_bucket_dir_created_atomically_without_group_or_world_bits() {
        use std::os::unix::fs::MetadataExt as _;

        let root = scratch_dir("unix-atomic-mode");
        let bucket = root.join("u-test-bucket");
        create_dir_with_mode(&bucket, UNIX_PRIVATE_BUCKET_MODE).expect("create bucket 0o700");
        let mode = fs::symlink_metadata(&bucket).expect("stat bucket").mode() & 0o777;
        assert_eq!(
            mode & 0o077,
            0,
            "bucket exposed group/world bits: {mode:04o}"
        );
        let _ = fs::remove_dir_all(&root);
    }
}
