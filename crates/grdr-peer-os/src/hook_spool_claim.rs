// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

#![deny(clippy::arithmetic_side_effects)]

use std::fs;
#[cfg(any(unix, windows))]
use std::fs::File;
use std::path::Path;
use std::time::Duration;

use grdr_wire::hook_spool::{
    HOOK_OFFLINE_DROPS_FILE, HOOK_OFFLINE_SPOOL_FILE, HOOK_OFFLINE_SPOOL_LOCK_FILE,
    lock_spool_within,
};

use crate::PeerError;
#[cfg(unix)]
use crate::fs_open::open_nofollow_dir;
#[cfg(windows)]
use crate::fs_open::{
    ClaimHandleAccess, OpenNofollowAccess, WinHandleIdentity, is_valid_single_entry_name,
    open_nofollow_claim_file_exclusive, open_nofollow_dir_pinned, open_nofollow_file,
    windows_dispose_handle, windows_handle_identity, windows_rename_handle_into_dir,
};
use crate::fs_open::{check_no_ancestor_symlinks, is_reparse_or_symlink};
#[cfg(windows)]
use crate::hook_spool_fs::verify_open_dropbox_claim_file_trust;

/// Claims `hook-offline-spool.jsonl` (and optional `hook-offline-drops.count`) from `source_dir`
/// into `state_dir` under the spool lock without following symlinks or reparse points.
/// On Unix, file operations are pinned to open `O_NOFOLLOW` directory file descriptors via
/// `openat`, `fstatat`, and `renameat`. On Windows, source and destination directories are
/// pinned without `FILE_SHARE_DELETE`, candidate files are opened exclusively with
/// `FILE_FLAG_OPEN_REPARSE_POINT`, verified by handle attributes, final kernel path, and
/// open-handle trust (`verify_open_dropbox_claim_file_trust`), and relocated via
/// `SetFileInformationByHandle(FileRenameInfo)`.
pub fn claim_spool_dir_entries(
    source_dir: &Path,
    state_dir: &Path,
    lock_wait: Duration,
    pending_spool_name: &str,
    pending_drops_name: &str,
    protected: bool,
) -> Result<bool, PeerError> {
    check_no_ancestor_symlinks(source_dir)?;
    check_no_ancestor_symlinks(state_dir)?;
    match fs::symlink_metadata(source_dir) {
        Ok(meta) => {
            if is_reparse_or_symlink(&meta) || !meta.is_dir() {
                return Err(PeerError::PathUnsafe(format!(
                    "spool source {} is a symlink, reparse point, or non-directory",
                    source_dir.display()
                )));
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(err) => {
            return Err(PeerError::PathUnsafe(format!(
                "stat spool source {} failed: {err}",
                source_dir.display()
            )));
        }
    }
    claim_spool_pinned(
        source_dir,
        state_dir,
        lock_wait,
        pending_spool_name,
        pending_drops_name,
        protected,
    )
}

#[cfg(unix)]
fn c_entry_name(name: &str) -> Result<std::ffi::CString, PeerError> {
    std::ffi::CString::new(name)
        .map_err(|_| PeerError::PathUnsafe("spool entry name contains NUL".to_string()))
}

#[cfg(unix)]
#[allow(
    unsafe_code,
    reason = "Unix directory-fd pinned openat/fstatat/renameat prevent directory swap races on shared spool buckets"
)]
fn claim_spool_pinned(
    source_dir: &Path,
    state_dir: &Path,
    lock_wait: Duration,
    pending_spool_name: &str,
    pending_drops_name: &str,
    protected: bool,
) -> Result<bool, PeerError> {
    use std::os::unix::io::{AsRawFd as _, FromRawFd as _};
    let _ = protected;

    let src_dir = open_nofollow_dir(source_dir)?;
    let dst_dir = open_nofollow_dir(state_dir)?;
    let (src_fd, dst_fd) = (src_dir.as_raw_fd(), dst_dir.as_raw_fd());

    let spool_c = c_entry_name(HOOK_OFFLINE_SPOOL_FILE)?;
    let lock_c = c_entry_name(HOOK_OFFLINE_SPOOL_LOCK_FILE)?;
    let drops_c = c_entry_name(HOOK_OFFLINE_DROPS_FILE)?;
    let p_spool_c = c_entry_name(pending_spool_name)?;
    let p_drops_c = c_entry_name(pending_drops_name)?;

    let mut st: libc::stat = {
        // SAFETY: `libc::stat` is plain C POD data safe to zero-initialize before `fstatat`.
        unsafe { std::mem::zeroed() }
    };
    let pre_rc = {
        // SAFETY: `src_fd` is an open directory fd and `spool_c` is NUL-terminated.
        unsafe { libc::fstatat(src_fd, spool_c.as_ptr(), &mut st, libc::AT_SYMLINK_NOFOLLOW) }
    };
    if pre_rc != 0 {
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::ENOENT) {
            return Ok(false);
        }
        return Err(PeerError::PathUnsafe(format!(
            "inspect spool entry failed: {err}"
        )));
    }

    let lock_mode: libc::c_uint = 0o600;
    // SAFETY: `src_fd` is an open directory fd and `lock_c` is NUL-terminated.
    let lock_fd = unsafe {
        libc::openat(
            src_fd,
            lock_c.as_ptr(),
            libc::O_RDWR | libc::O_CREAT | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            lock_mode,
        )
    };
    if lock_fd < 0 {
        let err = std::io::Error::last_os_error();
        return Err(PeerError::PathUnsafe(format!(
            "open offline hook spool lock: {err}"
        )));
    }
    // SAFETY: `lock_fd` was just returned by `openat` and is uniquely owned here.
    let lock = unsafe { File::from_raw_fd(lock_fd) };
    let lock_meta = lock
        .metadata()
        .map_err(|e| PeerError::PathUnsafe(format!("stat offline hook spool lock: {e}")))?;
    if is_reparse_or_symlink(&lock_meta) || !lock_meta.is_file() {
        return Err(PeerError::PathUnsafe(
            "offline hook spool lock is not a regular file".to_string(),
        ));
    }
    if !lock_spool_within(&lock, lock_wait)
        .map_err(|e| PeerError::PathUnsafe(format!("lock offline hook spool: {e}")))?
    {
        return Ok(false);
    }

    let post_rc = {
        // SAFETY: `src_fd` and `spool_c` remain valid while `src_dir` is open.
        unsafe { libc::fstatat(src_fd, spool_c.as_ptr(), &mut st, libc::AT_SYMLINK_NOFOLLOW) }
    };
    if post_rc != 0 {
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::ENOENT) {
            return Ok(false);
        }
        return Err(PeerError::PathUnsafe(format!(
            "re-stat spool entry failed: {err}"
        )));
    }

    // Clear any stale drop counter left without a spool so a drop-less claim cannot inherit it.
    // SAFETY: `dst_fd` is open and `p_drops_c` is NUL-terminated.
    let _ = unsafe { libc::unlinkat(dst_fd, p_drops_c.as_ptr(), 0) };

    // SAFETY: both fds and C strings are valid and remain open across `renameat`.
    if unsafe { libc::renameat(src_fd, spool_c.as_ptr(), dst_fd, p_spool_c.as_ptr()) } != 0 {
        let err = std::io::Error::last_os_error();
        return Err(PeerError::PathUnsafe(format!(
            "claim offline hook spool: {err}"
        )));
    }
    // SAFETY: `src_fd` and `drops_c` are valid.
    if unsafe { libc::fstatat(src_fd, drops_c.as_ptr(), &mut st, libc::AT_SYMLINK_NOFOLLOW) } == 0 {
        // SAFETY: both fds and C strings are valid.
        if unsafe { libc::renameat(src_fd, drops_c.as_ptr(), dst_fd, p_drops_c.as_ptr()) } != 0 {
            let err = std::io::Error::last_os_error();
            return Err(PeerError::PathUnsafe(format!(
                "claim offline hook drop count: {err}"
            )));
        }
    }
    if source_dir != state_dir {
        src_dir.sync_all().map_err(|e| {
            PeerError::PathUnsafe(format!("fsync dir {} failed: {e}", source_dir.display()))
        })?;
    }
    dst_dir.sync_all().map_err(|e| {
        PeerError::PathUnsafe(format!("fsync dir {} failed: {e}", state_dir.display()))
    })?;
    Ok(true)
}

#[cfg(windows)]
fn claim_spool_pinned(
    source_dir: &Path,
    state_dir: &Path,
    lock_wait: Duration,
    pending_spool_name: &str,
    pending_drops_name: &str,
    protected: bool,
) -> Result<bool, PeerError> {
    if !is_valid_single_entry_name(pending_spool_name)
        || !is_valid_single_entry_name(pending_drops_name)
    {
        return Err(PeerError::PathUnsafe(
            "pending spool entry name must be a single filename".to_string(),
        ));
    }

    check_no_ancestor_symlinks(source_dir)?;
    check_no_ancestor_symlinks(state_dir)?;
    let src_handle = open_nofollow_dir_pinned(source_dir)?;
    let src_pre = verify_pinned_dir_handle(&src_handle, "spool source")?;
    let dst_handle = open_nofollow_dir_pinned(state_dir)?;
    let dst_pre = verify_pinned_dir_handle(&dst_handle, "spool destination")?;

    let spool = source_dir.join(HOOK_OFFLINE_SPOOL_FILE);
    if !precheck_optional_regular_file(&spool, false)? {
        return Ok(false);
    }
    let drops = source_dir.join(HOOK_OFFLINE_DROPS_FILE);
    let _ = precheck_optional_regular_file(&drops, true)?;

    let lock = open_nofollow_file(
        &source_dir.join(HOOK_OFFLINE_SPOOL_LOCK_FILE),
        OpenNofollowAccess::ReadWriteCreate,
        0o600,
    )?;
    if !lock_spool_within(&lock, lock_wait)
        .map_err(|e| PeerError::PathUnsafe(format!("lock offline hook spool: {e}")))?
    {
        return Ok(false);
    }

    check_no_ancestor_symlinks(source_dir)?;
    check_no_ancestor_symlinks(state_dir)?;
    let src_post = verify_pinned_dir_handle(&src_handle, "spool source")?;
    if src_post != src_pre {
        return Err(PeerError::PathUnsafe(
            "spool source identity changed while pinned".to_string(),
        ));
    }
    let dst_post = verify_pinned_dir_handle(&dst_handle, "spool destination")?;
    if dst_post != dst_pre {
        return Err(PeerError::PathUnsafe(
            "spool destination identity changed while pinned".to_string(),
        ));
    }

    let Some(spool_handle) =
        open_and_verify_claim_file(&spool, &src_post, HOOK_OFFLINE_SPOOL_FILE, protected)?
    else {
        return Ok(false);
    };
    let drops_handle =
        open_and_verify_claim_file(&drops, &src_post, HOOK_OFFLINE_DROPS_FILE, protected)?;

    if drops_handle.is_none() {
        clear_stale_pending_file(
            &state_dir.join(pending_drops_name),
            &dst_post,
            pending_drops_name,
        )?;
    }

    windows_rename_handle_into_dir(&spool_handle, &dst_handle, pending_spool_name)?;
    if let Some(drops_file) = drops_handle {
        windows_rename_handle_into_dir(&drops_file, &dst_handle, pending_drops_name)?;
        drop(drops_file);
    }
    drop(spool_handle);
    Ok(true)
}

#[cfg(windows)]
fn verify_pinned_dir_handle(dir: &File, label: &str) -> Result<WinHandleIdentity, PeerError> {
    let meta = dir
        .metadata()
        .map_err(|e| PeerError::PathUnsafe(format!("stat {label} failed: {e}")))?;
    if is_reparse_or_symlink(&meta) || !meta.is_dir() {
        return Err(PeerError::PathUnsafe(format!(
            "{label} is a symlink, reparse point, or non-directory"
        )));
    }
    let id = windows_handle_identity(dir)?;
    if !id.is_non_reparse_dir() {
        return Err(PeerError::PathUnsafe(format!(
            "{label} handle failed directory or reparse verification"
        )));
    }
    Ok(id)
}

#[cfg(windows)]
fn precheck_optional_regular_file(path: &Path, optional: bool) -> Result<bool, PeerError> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if is_reparse_or_symlink(&meta) || !meta.is_file() {
                return Err(PeerError::PathUnsafe(format!(
                    "spool entry {} is a symlink, reparse point, or non-regular file",
                    path.display()
                )));
            }
            Ok(true)
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(optional),
        Err(err) => Err(PeerError::PathUnsafe(format!(
            "stat spool entry {}: {err}",
            path.display()
        ))),
    }
}

#[cfg(windows)]
fn open_verified_regular_handle(
    path: &Path,
    access: ClaimHandleAccess,
    dir_id: &WinHandleIdentity,
    expected_leaf: &str,
) -> Result<Option<File>, PeerError> {
    let Some(file) = open_nofollow_claim_file_exclusive(path, access)? else {
        return Ok(None);
    };
    let meta = file
        .metadata()
        .map_err(|e| PeerError::PathUnsafe(format!("stat claim handle failed: {e}")))?;
    if is_reparse_or_symlink(&meta) || !meta.is_file() {
        return Err(PeerError::PathUnsafe(
            "spool claim entry is a directory, symlink, or reparse point".to_string(),
        ));
    }
    let id = windows_handle_identity(&file)?;
    if !id.is_regular_non_reparse_file() {
        return Err(PeerError::PathUnsafe(
            "spool claim handle is a directory or reparse point".to_string(),
        ));
    }
    if !id.matches_parent_and_leaf(dir_id, expected_leaf) {
        return Err(PeerError::PathUnsafe(
            "spool claim handle final path disagrees with pinned directory".to_string(),
        ));
    }
    Ok(Some(file))
}

#[cfg(windows)]
fn open_and_verify_claim_file(
    path: &Path,
    src_dir_id: &WinHandleIdentity,
    expected_leaf: &str,
    protected: bool,
) -> Result<Option<File>, PeerError> {
    let Some(file) = open_verified_regular_handle(
        path,
        ClaimHandleAccess::ReadClaim,
        src_dir_id,
        expected_leaf,
    )?
    else {
        return Ok(None);
    };
    verify_open_dropbox_claim_file_trust(&file, protected)?;
    Ok(Some(file))
}

#[cfg(windows)]
fn clear_stale_pending_file(
    path: &Path,
    dst_dir_id: &WinHandleIdentity,
    expected_leaf: &str,
) -> Result<(), PeerError> {
    let Some(file) = open_verified_regular_handle(
        path,
        ClaimHandleAccess::DisposeOnly,
        dst_dir_id,
        expected_leaf,
    )?
    else {
        return Ok(());
    };
    windows_dispose_handle(&file)?;
    drop(file);
    Ok(())
}

#[cfg(not(any(unix, windows)))]
fn claim_spool_pinned(
    _source_dir: &Path,
    _state_dir: &Path,
    _lock_wait: Duration,
    _pending_spool_name: &str,
    _pending_drops_name: &str,
    _protected: bool,
) -> Result<bool, PeerError> {
    Err(PeerError::Unverifiable(
        "pinned spool claim unsupported on this platform".to_string(),
    ))
}

#[cfg(test)]
mod tests {
    #[cfg(windows)]
    mod win_tests {
        use super::super::*;
        use std::io::Write as _;
        use std::path::PathBuf;
        use std::process::Command;

        use grdr_wire::hook_spool::HOOK_OFFLINE_DROPBOX_DIR;

        use crate::fs_open::{create_private_dir_all, open_nofollow_dir, verify_open_dir_trust};
        use crate::hook_spool_fs::{
            current_spool_principal_key, ensure_protected_spool_dropbox_dir,
            prepare_hook_offline_spool_dir, set_offline_spool_file_mode,
        };

        struct ScratchRoot(PathBuf);

        impl ScratchRoot {
            fn new(label: &str) -> Self {
                let base = private_test_base_dir();
                let dir = base.join(format!(
                    "grdr-spool-claim-{label}-{}-{}",
                    std::process::id(),
                    uuid::Uuid::now_v7()
                ));
                fs::create_dir_all(&dir).expect("create scratch root");
                Self(dir)
            }

            fn path(&self) -> &Path {
                &self.0
            }
        }

        fn private_test_base_dir() -> PathBuf {
            for key in ["LOCALAPPDATA", "USERPROFILE"] {
                if let Some(val) = std::env::var_os(key) {
                    let candidate = PathBuf::from(val);
                    if candidate.is_absolute()
                        && check_no_ancestor_symlinks(&candidate).is_ok()
                        && open_nofollow_dir(&candidate)
                            .and_then(|dir| verify_open_dir_trust(&dir, &candidate, false))
                            .is_ok()
                    {
                        return candidate;
                    }
                }
            }
            std::env::temp_dir()
        }

        impl Drop for ScratchRoot {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }

        fn setup_protected_layout(label: &str) -> (ScratchRoot, PathBuf, PathBuf, PathBuf) {
            let scratch = ScratchRoot::new(label);
            let state_dir = scratch.path().join("state");
            create_private_dir_all(&state_dir).expect("create state dir");
            let dropbox = state_dir.join(HOOK_OFFLINE_DROPBOX_DIR);
            ensure_protected_spool_dropbox_dir(&dropbox).expect("create dropbox");
            let principal = current_spool_principal_key().expect("principal key");
            let bucket = dropbox.join(principal);
            let _dir =
                prepare_hook_offline_spool_dir(true, Some(&dropbox), &bucket).expect("prep bucket");
            (scratch, state_dir, dropbox, bucket)
        }

        fn write_protected_file(dropbox: &Path, path: &Path, body: &str) {
            let mut f = open_nofollow_file(path, OpenNofollowAccess::AppendCreate, 0o600)
                .expect("create protected entry");
            set_offline_spool_file_mode(&f, true, Some(dropbox)).expect("set protected acl");
            f.write_all(body.as_bytes()).expect("write entry");
        }

        fn create_junction(link: &Path, target: &Path) {
            fs::create_dir_all(target).expect("create junction target");
            let status = Command::new("cmd")
                .args(["/C", "mklink", "/J"])
                .arg(link)
                .arg(target)
                .status()
                .expect("run mklink /J");
            assert!(status.success(), "mklink /J failed: {status}");
        }

        #[test]
        fn windows_pinned_claim_claims_protected_spool_and_drops_and_clears_stale_drops() {
            let (_scratch, state_dir, dropbox, bucket) = setup_protected_layout("valid");
            let spool = bucket.join(HOOK_OFFLINE_SPOOL_FILE);
            let drops = bucket.join(HOOK_OFFLINE_DROPS_FILE);
            write_protected_file(&dropbox, &spool, "{\"ts_ms\":1}\n");
            write_protected_file(&dropbox, &drops, "4");

            let pending_spool = format!("{HOOK_OFFLINE_SPOOL_FILE}.ingest");
            let pending_drops = format!("{HOOK_OFFLINE_DROPS_FILE}.ingest");
            fs::write(state_dir.join(&pending_drops), "99").expect("seed stale pending drops");

            assert!(
                claim_spool_dir_entries(
                    &bucket,
                    &state_dir,
                    Duration::from_millis(200),
                    &pending_spool,
                    &pending_drops,
                    true,
                )
                .expect("claim valid spool + drops")
            );
            assert!(!spool.exists());
            assert!(!drops.exists());
            assert_eq!(
                fs::read_to_string(state_dir.join(&pending_spool)).expect("read claimed spool"),
                "{\"ts_ms\":1}\n"
            );
            assert_eq!(
                fs::read_to_string(state_dir.join(&pending_drops)).expect("read claimed drops"),
                "4"
            );

            let reopened_spool = open_nofollow_file(
                &state_dir.join(&pending_spool),
                OpenNofollowAccess::ReadOnly,
                0o600,
            )
            .expect("reopen claimed spool");
            verify_open_dropbox_claim_file_trust(&reopened_spool, true)
                .expect("trust claimed spool");
            drop(reopened_spool);

            write_protected_file(&dropbox, &spool, "{\"ts_ms\":2}\n");
            assert!(
                claim_spool_dir_entries(
                    &bucket,
                    &state_dir,
                    Duration::from_millis(200),
                    &pending_spool,
                    &pending_drops,
                    true,
                )
                .expect("claim drop-less spool")
            );
            assert!(!state_dir.join(&pending_drops).exists());
            assert_eq!(
                fs::read_to_string(state_dir.join(&pending_spool)).expect("read replaced spool"),
                "{\"ts_ms\":2}\n"
            );
        }

        #[test]
        fn windows_pinned_dir_handle_blocks_rename_and_rejects_junction_source() {
            let (scratch, state_dir, _dropbox, bucket) = setup_protected_layout("pin-dir");
            let pinned = open_nofollow_dir_pinned(&bucket).expect("pin source dir");
            let renamed = scratch.path().join("renamed-bucket");
            assert!(
                fs::rename(&bucket, &renamed).is_err(),
                "FILE_SHARE_DELETE omission must block directory rename while pinned"
            );
            drop(pinned);
            fs::rename(&bucket, &renamed).expect("rename succeeds after unpinning");

            create_junction(&bucket, &renamed);
            let err = claim_spool_dir_entries(
                &bucket,
                &state_dir,
                Duration::from_millis(200),
                "pending-spool",
                "pending-drops",
                true,
            )
            .expect_err("junction source dir must fail closed");
            assert!(matches!(err, PeerError::PathUnsafe(_)));
            assert!(!bucket.join(HOOK_OFFLINE_SPOOL_LOCK_FILE).exists());
        }

        #[test]
        fn windows_pinned_claim_rejects_dir_or_reparse_entries_before_state_dir_mutation() {
            let (scratch, state_dir, dropbox, bucket) = setup_protected_layout("dir-reparse");
            let pending_spool = format!("{HOOK_OFFLINE_SPOOL_FILE}.ingest");
            let pending_drops = format!("{HOOK_OFFLINE_DROPS_FILE}.ingest");
            let sentinel = state_dir.join(&pending_drops);
            fs::write(&sentinel, "keep-sentinel").expect("seed sentinel");

            let spool = bucket.join(HOOK_OFFLINE_SPOOL_FILE);
            fs::create_dir(&spool).expect("plant dir at spool");
            let err = claim_spool_dir_entries(
                &bucket,
                &state_dir,
                Duration::from_millis(200),
                &pending_spool,
                &pending_drops,
                true,
            )
            .expect_err("directory at spool must fail");
            assert!(matches!(err, PeerError::PathUnsafe(_)));
            assert!(!state_dir.join(&pending_spool).exists());
            assert_eq!(
                fs::read_to_string(&sentinel).expect("sentinel"),
                "keep-sentinel"
            );
            fs::remove_dir(&spool).expect("remove dir spool");

            let j_target = scratch.path().join("j-spool-target");
            create_junction(&spool, &j_target);
            let err = claim_spool_dir_entries(
                &bucket,
                &state_dir,
                Duration::from_millis(200),
                &pending_spool,
                &pending_drops,
                true,
            )
            .expect_err("junction at spool must fail");
            assert!(matches!(err, PeerError::PathUnsafe(_)));
            assert!(!state_dir.join(&pending_spool).exists());
            assert_eq!(
                fs::read_to_string(&sentinel).expect("sentinel"),
                "keep-sentinel"
            );
            fs::remove_dir(&spool).expect("remove junction spool");

            write_protected_file(&dropbox, &spool, "{\"ts_ms\":9}\n");
            let drops = bucket.join(HOOK_OFFLINE_DROPS_FILE);
            fs::create_dir(&drops).expect("plant dir at drops");
            let err = claim_spool_dir_entries(
                &bucket,
                &state_dir,
                Duration::from_millis(200),
                &pending_spool,
                &pending_drops,
                true,
            )
            .expect_err("directory at drops must fail before spool relocation");
            assert!(matches!(err, PeerError::PathUnsafe(_)));
            assert!(spool.exists());
            assert!(!state_dir.join(&pending_spool).exists());
            assert_eq!(
                fs::read_to_string(&sentinel).expect("sentinel"),
                "keep-sentinel"
            );
            fs::remove_dir(&drops).expect("remove dir drops");

            let j_drops_target = scratch.path().join("j-drops-target");
            create_junction(&drops, &j_drops_target);
            let err = claim_spool_dir_entries(
                &bucket,
                &state_dir,
                Duration::from_millis(200),
                &pending_spool,
                &pending_drops,
                true,
            )
            .expect_err("junction at drops must fail before spool relocation");
            assert!(matches!(err, PeerError::PathUnsafe(_)));
            assert!(spool.exists());
            assert!(!state_dir.join(&pending_spool).exists());
            assert_eq!(
                fs::read_to_string(&sentinel).expect("sentinel"),
                "keep-sentinel"
            );
        }

        #[test]
        fn windows_pinned_claim_rejects_broad_writer_hardlink_and_handle_mismatch_before_relocation()
         {
            use std::os::windows::io::AsHandle as _;

            let (scratch, state_dir, dropbox, bucket) = setup_protected_layout("untrusted");
            let pending_spool = format!("{HOOK_OFFLINE_SPOOL_FILE}.ingest");
            let pending_drops = format!("{HOOK_OFFLINE_DROPS_FILE}.ingest");
            let sentinel = state_dir.join(&pending_drops);
            fs::write(&sentinel, "keep-sentinel").expect("seed sentinel");

            let spool = bucket.join(HOOK_OFFLINE_SPOOL_FILE);
            let broad_file = open_nofollow_file(&spool, OpenNofollowAccess::AppendCreate, 0o600)
                .expect("create spool");
            crate::win_acl::apply_handle_protected_sddl_dacl(
                broad_file.as_handle(),
                "D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;OW)(A;;FW;;;WD)",
                "file",
            )
            .expect("apply broad-writer DACL");
            drop(broad_file);

            let err = claim_spool_dir_entries(
                &bucket,
                &state_dir,
                Duration::from_millis(200),
                &pending_spool,
                &pending_drops,
                true,
            )
            .expect_err("broad-writer spool must fail before relocation");
            assert!(matches!(err, PeerError::PathUnsafe(_)));
            assert!(spool.exists());
            assert!(!state_dir.join(&pending_spool).exists());
            assert_eq!(
                fs::read_to_string(&sentinel).expect("sentinel"),
                "keep-sentinel"
            );
            fs::remove_file(&spool).expect("remove broad spool");

            write_protected_file(&dropbox, &spool, "{\"ts_ms\":10}\n");
            let drops = bucket.join(HOOK_OFFLINE_DROPS_FILE);
            let broad_drops = open_nofollow_file(&drops, OpenNofollowAccess::AppendCreate, 0o600)
                .expect("create drops");
            crate::win_acl::apply_handle_protected_sddl_dacl(
                broad_drops.as_handle(),
                "D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;OW)(A;;FW;;;WD)",
                "file",
            )
            .expect("apply broad-writer DACL to drops");
            drop(broad_drops);

            let err = claim_spool_dir_entries(
                &bucket,
                &state_dir,
                Duration::from_millis(200),
                &pending_spool,
                &pending_drops,
                true,
            )
            .expect_err("broad-writer drops must fail before spool relocation");
            assert!(matches!(err, PeerError::PathUnsafe(_)));
            assert!(spool.exists());
            assert!(drops.exists());
            assert!(!state_dir.join(&pending_spool).exists());
            assert_eq!(
                fs::read_to_string(&sentinel).expect("sentinel"),
                "keep-sentinel"
            );
            fs::remove_file(&drops).expect("remove broad drops");
            fs::remove_file(&spool).expect("remove valid spool");

            let outside = scratch.path().join("outside-target.jsonl");
            fs::write(&outside, "{\"ts_ms\":11}\n").expect("write outside");
            fs::hard_link(&outside, &spool).expect("create hardlink");
            let err = claim_spool_dir_entries(
                &bucket,
                &state_dir,
                Duration::from_millis(200),
                &pending_spool,
                &pending_drops,
                true,
            )
            .expect_err("hardlink spool must fail before relocation");
            assert!(matches!(err, PeerError::PathUnsafe(_)));
            assert!(spool.exists());
            assert!(!state_dir.join(&pending_spool).exists());

            let bucket_handle = open_nofollow_dir_pinned(&bucket).expect("pin bucket");
            let bucket_id = windows_handle_identity(&bucket_handle).expect("bucket id");
            let outside_handle =
                open_and_verify_claim_file(&outside, &bucket_id, HOOK_OFFLINE_SPOOL_FILE, false);
            assert!(matches!(outside_handle, Err(PeerError::PathUnsafe(_))));
            let same_dir_other = bucket.join("other-entry.jsonl");
            fs::write(&same_dir_other, "{\"ts_ms\":12}\n").expect("write other entry");
            let wrong_leaf = open_and_verify_claim_file(
                &same_dir_other,
                &bucket_id,
                HOOK_OFFLINE_SPOOL_FILE,
                false,
            );
            assert!(matches!(wrong_leaf, Err(PeerError::PathUnsafe(_))));

            // User mode (`protected = false`, `source_dir == state_dir`) claims private spool cleanly.
            let user_state = scratch.path().join("user-state");
            create_private_dir_all(&user_state).expect("create user state dir");
            let user_spool = user_state.join(HOOK_OFFLINE_SPOOL_FILE);
            fs::write(&user_spool, "{\"ts_ms\":13}\n").expect("write user spool");
            assert!(
                claim_spool_dir_entries(
                    &user_state,
                    &user_state,
                    Duration::from_millis(200),
                    &pending_spool,
                    &pending_drops,
                    false,
                )
                .expect("claim user spool")
            );
            assert!(!user_spool.exists());
            assert_eq!(
                fs::read_to_string(user_state.join(&pending_spool)).expect("user claimed"),
                "{\"ts_ms\":13}\n"
            );
        }
    }
}
