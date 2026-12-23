// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

#![deny(clippy::arithmetic_side_effects)]

use std::fs::{self, File};
use std::os::windows::io::AsHandle as _;
use std::path::Path;
use std::time::Duration;

use grdr_wire::hook_spool::{
    HOOK_OFFLINE_DROPS_FILE, HOOK_OFFLINE_SPOOL_FILE, HOOK_OFFLINE_SPOOL_LOCK_FILE,
    lock_spool_within,
};
use grdr_wire::windows_identity::DeclaredWindowsIdentities;

use crate::PeerError;
use crate::fs_open::{
    check_no_ancestor_symlinks, is_reparse_or_symlink, open_nofollow_dir_for_inspection,
    open_nofollow_dir_pinned,
};
use crate::fs_open_win::{
    ClaimLockAccess, ClaimLockOrigin, FileDisposition, MissingLockPolicy, WinHandleIdentity,
    is_valid_single_entry_name, open_nofollow_claim_lock_with_policy, windows_file_id_if_linked,
    windows_final_dos_path, windows_handle_identity, windows_rename_handle_into_dir,
    windows_set_dispose_on_close,
};
use crate::hook_spool_claim::bucket_has_only_lock_or_empty;
use crate::hook_spool_claim_owner::{
    ClaimOwnerExpectation, verify_windows_claim_file_owner_matches,
    verify_windows_dir_for_expectation,
};
use crate::hook_spool_claim_win_copy::{
    check_optional_regular_file, clear_stale_pending_file, commit_protected_ingest_copies,
    open_and_verify_claim_file, precheck_required_regular_file,
};
use crate::win_acl::query_handle_security_sddl;
use crate::win_acl_sddl::is_foreign_daemon_lock_owner_for;

struct WinClaimRequest<'a> {
    source_dir: &'a Path,
    state_dir: &'a Path,
    lock_wait: Duration,
    pending_spool_name: &'a str,
    pending_drops_name: &'a str,
    protected: bool,
    remove_empty_after_claim: bool,
    owner_expectation: &'a ClaimOwnerExpectation<'a>,
}

enum WinClaimExit {
    Keep(Option<String>),
    ReapBucket(Option<String>),
}

pub(crate) fn windows_lock_file_id_and_pending(
    file: &File,
    path: &Path,
) -> Result<Option<(u32, u32, u32)>, PeerError> {
    windows_file_id_if_linked(file, path)
}

fn reap_dir_if_empty_no_lock(source_dir: &Path) {
    if bucket_has_only_lock_or_empty(source_dir)
        && let Ok(meta) = fs::symlink_metadata(source_dir)
        && !is_reparse_or_symlink(&meta)
        && meta.is_dir()
    {
        let _ = fs::remove_dir(source_dir);
    }
}

fn reap_empty_windows_bucket(
    lock: File,
    lock_deletable: bool,
    src_handle: File,
    source_dir: &Path,
) {
    if lock_deletable {
        let _ = windows_set_dispose_on_close(&lock, FileDisposition::DeletePosix);
    }
    drop(lock);
    drop(src_handle);
    if let Ok(meta) = fs::symlink_metadata(source_dir)
        && !is_reparse_or_symlink(&meta)
        && meta.is_dir()
    {
        let _ = fs::remove_dir(source_dir);
    }
}

fn check_windows_foreign_daemon_lock(
    lock_handle: &File,
    src_handle: &File,
) -> Result<bool, PeerError> {
    let lock_sec = query_handle_security_sddl(lock_handle.as_handle())?;
    let src_sec = query_handle_security_sddl(src_handle.as_handle())?;
    let identities = DeclaredWindowsIdentities::embedded().map_err(PeerError::Unverifiable)?;
    Ok(is_foreign_daemon_lock_owner_for(
        &lock_sec.owner_sid,
        &src_sec.owner_sid,
        identities,
    ))
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn claim_spool_pinned(
    source_dir: &Path,
    state_dir: &Path,
    lock_wait: Duration,
    pending_spool_name: &str,
    pending_drops_name: &str,
    protected: bool,
    remove_empty_after_claim: bool,
    owner_expectation: &ClaimOwnerExpectation<'_>,
) -> Result<Option<String>, PeerError> {
    claim_spool_pinned_with_lock_check(
        &WinClaimRequest {
            source_dir,
            state_dir,
            lock_wait,
            pending_spool_name,
            pending_drops_name,
            protected,
            remove_empty_after_claim,
            owner_expectation,
        },
        check_windows_foreign_daemon_lock,
    )
}

fn claim_spool_pinned_with_lock_check<F>(
    req: &WinClaimRequest<'_>,
    is_foreign_daemon_lock: F,
) -> Result<Option<String>, PeerError>
where
    F: FnOnce(&File, &File) -> Result<bool, PeerError>,
{
    if !is_valid_single_entry_name(req.pending_spool_name)
        || !is_valid_single_entry_name(req.pending_drops_name)
        || req
            .pending_spool_name
            .eq_ignore_ascii_case(req.pending_drops_name)
    {
        return Err(PeerError::PathUnsafe(
            "pending spool entry names must be distinct single filenames".to_string(),
        ));
    }

    let src_handle = match open_nofollow_dir_pinned(req.source_dir) {
        Ok(handle) => handle,
        Err(PeerError::PathNotFound(_)) => return Ok(None),
        Err(err) => return Err(err),
    };
    let src_pre = verify_pinned_dir_handle(&src_handle, req.source_dir, "spool source")?;
    if req.protected {
        let _ = verify_windows_dir_for_expectation(&src_handle, req.owner_expectation)?;
    }
    let dst_handle = open_nofollow_dir_pinned(req.state_dir)?;
    let dst_pre = verify_pinned_dir_handle(&dst_handle, req.state_dir, "spool destination")?;

    let can_reap = req.remove_empty_after_claim
        && req.source_dir != req.state_dir
        && !src_pre
            .final_nt_path
            .eq_ignore_ascii_case(&dst_pre.final_nt_path);

    let spool = req.source_dir.join(HOOK_OFFLINE_SPOOL_FILE);
    let spool_preexists = precheck_required_regular_file(&spool)?;
    let lock_path = req.source_dir.join(HOOK_OFFLINE_SPOOL_LOCK_FILE);
    let has_protected_lock = req.protected && fs::symlink_metadata(&lock_path).is_ok();
    if !spool_preexists
        && !(can_reap && bucket_has_only_lock_or_empty(req.source_dir))
        && !has_protected_lock
    {
        return Ok(None);
    }
    let drops = req.source_dir.join(HOOK_OFFLINE_DROPS_FILE);
    check_optional_regular_file(&drops)?;

    let lock_access = if can_reap || req.protected {
        ClaimLockAccess::LockAndDelete
    } else {
        ClaimLockAccess::LockOnly
    };
    let missing_policy = if !spool_preexists {
        MissingLockPolicy::DoNotCreate
    } else if req.protected {
        MissingLockPolicy::CreateExclusiveDeletable
    } else {
        MissingLockPolicy::CreateShared
    };
    let Some(opened_lock) =
        open_nofollow_claim_lock_with_policy(&lock_path, lock_access, missing_policy)?
    else {
        if !spool_preexists && can_reap {
            drop(dst_handle);
            drop(src_handle);
            reap_dir_if_empty_no_lock(req.source_dir);
        }
        return Ok(None);
    };

    let mut lock_acquired = false;
    let mut foreign_daemon_lock = false;

    let outcome = (|| -> Result<WinClaimExit, PeerError> {
        verify_lock_handle(&opened_lock.file, &lock_path, &src_pre)?;
        if req.protected && opened_lock.origin == ClaimLockOrigin::Existing {
            foreign_daemon_lock = is_foreign_daemon_lock(&opened_lock.file, &src_handle)?;
        }
        if !spool_preexists && !can_reap && !foreign_daemon_lock {
            return Ok(WinClaimExit::Keep(None));
        }
        if !lock_spool_within(&opened_lock.file, req.lock_wait)
            .map_err(|e| PeerError::PathUnsafe(format!("lock offline hook spool: {e}")))?
        {
            return Ok(WinClaimExit::Keep(None));
        }
        lock_acquired = true;

        let src_post = verify_pinned_dir_handle(&src_handle, req.source_dir, "spool source")?;
        if src_post != src_pre {
            return Err(PeerError::PathUnsafe(
                "spool source identity changed while pinned".to_string(),
            ));
        }
        let dir_owner_sid = if req.protected {
            verify_windows_dir_for_expectation(&src_handle, req.owner_expectation)?
        } else {
            None
        };
        let dst_post = verify_pinned_dir_handle(&dst_handle, req.state_dir, "spool destination")?;
        if dst_post != dst_pre {
            return Err(PeerError::PathUnsafe(
                "spool destination identity changed while pinned".to_string(),
            ));
        }
        verify_lock_handle(&opened_lock.file, &lock_path, &src_post)?;

        let Some((spool_handle, spool_owner_key)) =
            open_and_verify_claim_file(&spool, &src_post, HOOK_OFFLINE_SPOOL_FILE, req.protected)?
        else {
            if can_reap && bucket_has_only_lock_or_empty(req.source_dir) {
                return Ok(WinClaimExit::ReapBucket(None));
            }
            return Ok(WinClaimExit::Keep(None));
        };
        let verified_owner = if req.protected {
            verify_windows_claim_file_owner_matches(
                &spool_owner_key,
                dir_owner_sid.as_deref(),
                req.owner_expectation,
                None,
            )?
        } else {
            String::new()
        };
        let drops_pair =
            open_and_verify_claim_file(&drops, &src_post, HOOK_OFFLINE_DROPS_FILE, req.protected)?;
        if req.protected
            && let Some((_, ref drops_owner_key)) = drops_pair
        {
            let _ = verify_windows_claim_file_owner_matches(
                drops_owner_key,
                dir_owner_sid.as_deref(),
                req.owner_expectation,
                Some(&spool_owner_key),
            )?;
        }
        let drops_handle = drops_pair.map(|(file, _)| file);

        check_optional_regular_file(&req.state_dir.join(req.pending_spool_name))?;
        clear_stale_pending_file(
            &req.state_dir.join(req.pending_drops_name),
            &dst_post,
            req.pending_drops_name,
        )?;

        if req.protected {
            commit_protected_ingest_copies(
                req.state_dir,
                &dst_handle,
                &dst_post,
                &spool_handle,
                drops_handle.as_ref(),
                req.pending_spool_name,
                req.pending_drops_name,
            )?;
        } else {
            windows_rename_handle_into_dir(&spool_handle, &dst_handle, req.pending_spool_name)?;
            if let Some(ref drops_file) = drops_handle {
                windows_rename_handle_into_dir(drops_file, &dst_handle, req.pending_drops_name)?;
            }
        }
        drop(drops_handle);
        drop(spool_handle);
        if can_reap && bucket_has_only_lock_or_empty(req.source_dir) {
            return Ok(WinClaimExit::ReapBucket(Some(verified_owner)));
        }
        Ok(WinClaimExit::Keep(Some(verified_owner)))
    })();

    let should_unlink_lock = req.protected
        && opened_lock.deletable
        && (opened_lock.origin == ClaimLockOrigin::Created
            || (lock_acquired && foreign_daemon_lock));
    if !matches!(outcome, Ok(WinClaimExit::ReapBucket(_))) && should_unlink_lock {
        let _ = windows_set_dispose_on_close(&opened_lock.file, FileDisposition::DeletePosix);
    }
    match outcome {
        Ok(WinClaimExit::ReapBucket(claimed)) => {
            reap_empty_windows_bucket(
                opened_lock.file,
                opened_lock.deletable,
                src_handle,
                req.source_dir,
            );
            Ok(claimed)
        }
        Ok(WinClaimExit::Keep(claimed)) => Ok(claimed),
        Err(err) => Err(err),
    }
}

fn verify_pinned_dir_handle(
    dir: &File,
    expected_path: &Path,
    label: &str,
) -> Result<WinHandleIdentity, PeerError> {
    if expected_path.as_os_str().is_empty() || !expected_path.is_absolute() {
        return Err(PeerError::PathUnsafe(format!(
            "{label} path must be absolute: {}",
            expected_path.display()
        )));
    }
    check_no_ancestor_symlinks(expected_path)?;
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
    let handle_dos = windows_final_dos_path(dir)?;
    let expected_canon = fs::canonicalize(expected_path).map_err(|e| {
        PeerError::PathUnsafe(format!(
            "canonicalize {label} {} failed: {e}",
            expected_path.display()
        ))
    })?;
    let expected_lossy = expected_canon.to_string_lossy();
    if !handle_dos
        .trim_end_matches('\\')
        .eq_ignore_ascii_case(expected_lossy.trim_end_matches('\\'))
    {
        return Err(PeerError::PathUnsafe(format!(
            "{label} handle target disagrees with canonical path {}",
            expected_path.display()
        )));
    }
    check_no_ancestor_symlinks(expected_path)?;
    check_no_ancestor_symlinks(Path::new(&handle_dos))?;
    for anc in Path::new(&handle_dos).ancestors().skip(1) {
        if anc.as_os_str().is_empty() || anc.parent().is_none() {
            continue;
        }
        let anc_handle = open_nofollow_dir_for_inspection(anc)?;
        if !windows_handle_identity(&anc_handle)?.is_non_reparse_dir() {
            return Err(PeerError::PathUnsafe(format!(
                "{label} ancestor {} is a reparse point or non-directory",
                anc.display()
            )));
        }
    }
    Ok(id)
}

fn verify_lock_handle(
    lock: &File,
    lock_path: &Path,
    dir_id: &WinHandleIdentity,
) -> Result<(), PeerError> {
    let meta = lock
        .metadata()
        .map_err(|e| PeerError::PathUnsafe(format!("stat offline hook spool lock: {e}")))?;
    if is_reparse_or_symlink(&meta) || !meta.is_file() {
        return Err(PeerError::PathUnsafe(
            "offline hook spool lock is not a regular file".to_string(),
        ));
    }
    if windows_lock_file_id_and_pending(lock, lock_path)?.is_none() {
        return Err(PeerError::PathUnsafe(
            "offline hook spool lock is unlinked or delete-pending".to_string(),
        ));
    }
    let id = windows_handle_identity(lock)?;
    if !id.is_regular_non_reparse_file() {
        return Err(PeerError::PathUnsafe(
            "offline hook spool lock handle is a directory or reparse point".to_string(),
        ));
    }
    if id.n_number_of_links != 1 {
        return Err(PeerError::PathUnsafe(format!(
            "offline hook spool lock has link count {}, expected 1",
            id.n_number_of_links
        )));
    }
    if !id.matches_parent_and_leaf(dir_id, HOOK_OFFLINE_SPOOL_LOCK_FILE) {
        return Err(PeerError::PathUnsafe(
            "offline hook spool lock final path disagrees with pinned directory".to_string(),
        ));
    }
    Ok(())
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::io::Write as _;
    use std::path::PathBuf;
    use std::process::Command;

    use grdr_wire::hook_spool::HOOK_OFFLINE_DROPBOX_DIR;

    use crate::fs_open::{
        OpenNofollowAccess, create_private_dir_all, open_nofollow_dir, open_nofollow_file,
        verify_open_dir_trust, verify_open_file_trust,
    };
    use crate::fs_open_win::{open_nofollow_claim_lock, open_nofollow_reparse_delete_handle};
    use crate::hook_spool_claim::{claim_spool_dir_entries, claim_spool_dir_entries_for_bucket};
    use crate::hook_spool_fs::{
        current_spool_principal_key, ensure_protected_spool_dropbox_dir,
        prepare_hook_offline_spool_dir, set_offline_spool_file_mode,
        verify_open_dropbox_claim_file_trust,
    };

    pub(crate) fn unlink_windows_lock_file_posix(lock_path: &Path, lock: &File) {
        let Ok(meta) = fs::symlink_metadata(lock_path) else {
            return;
        };
        if is_reparse_or_symlink(&meta) || !meta.is_file() {
            return;
        }
        let Ok(Some(lock_id)) = windows_lock_file_id_and_pending(lock, lock_path) else {
            return;
        };
        let Ok(del_handle) = open_nofollow_reparse_delete_handle(lock_path) else {
            let _ = fs::remove_file(lock_path);
            return;
        };
        if windows_lock_file_id_and_pending(&del_handle, lock_path)
            .ok()
            .flatten()
            != Some(lock_id)
        {
            return;
        }
        if windows_set_dispose_on_close(&del_handle, FileDisposition::DeletePosix).is_err() {
            drop(del_handle);
            let _ = fs::remove_file(lock_path);
        }
    }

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
        verify_open_dropbox_claim_file_trust(&reopened_spool, true).expect("trust claimed spool");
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
    fn windows_pinned_claim_rejects_broad_writer_hardlink_and_handle_mismatch_before_relocation() {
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
        let wrong_leaf =
            open_and_verify_claim_file(&same_dir_other, &bucket_id, HOOK_OFFLINE_SPOOL_FILE, false);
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

    #[test]
    fn windows_pinned_dir_handle_rejects_canonical_mismatch_and_ancestor_junctions() {
        let (scratch, state_dir, dropbox, bucket) = setup_protected_layout("canon-anc");
        let other_dir = scratch.path().join("other-dir");
        fs::create_dir_all(&other_dir).expect("create other dir");
        let pinned_other = open_nofollow_dir_pinned(&other_dir).expect("pin other dir");
        let mismatch = verify_pinned_dir_handle(&pinned_other, &bucket, "spool source");
        assert!(
            matches!(mismatch, Err(PeerError::PathUnsafe(_))),
            "pinned handle pointing to different canonical dir must fail: {mismatch:?}"
        );
        let rel_err =
            verify_pinned_dir_handle(&pinned_other, Path::new("other-dir"), "spool source");
        assert!(
            matches!(rel_err, Err(PeerError::PathUnsafe(_))),
            "relative directory path must fail: {rel_err:?}"
        );
        drop(pinned_other);

        let spool = bucket.join(HOOK_OFFLINE_SPOOL_FILE);
        write_protected_file(&dropbox, &spool, "{\"ts_ms\":14}\n");

        let anc_junction = scratch.path().join("anc-dropbox-junction");
        let status = Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .arg(&anc_junction)
            .arg(&dropbox)
            .status()
            .expect("run mklink /J");
        assert!(status.success(), "mklink /J failed: {status}");
        let principal = bucket
            .file_name()
            .expect("bucket leaf")
            .to_string_lossy()
            .into_owned();
        let err = claim_spool_dir_entries(
            &anc_junction.join(&principal),
            &state_dir,
            Duration::from_millis(200),
            "pending-spool",
            "pending-drops",
            true,
        )
        .expect_err("ancestor junction on source_dir must fail");
        assert!(matches!(err, PeerError::PathUnsafe(_)));
        assert!(!state_dir.join("pending-spool").exists());

        let state_junction = scratch.path().join("anc-state-junction");
        let status = Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .arg(&state_junction)
            .arg(scratch.path())
            .status()
            .expect("run mklink /J");
        assert!(status.success(), "mklink /J failed: {status}");
        let err = claim_spool_dir_entries(
            &bucket,
            &state_junction.join("state"),
            Duration::from_millis(200),
            "pending-spool",
            "pending-drops",
            true,
        )
        .expect_err("ancestor junction on state_dir must fail");
        assert!(matches!(err, PeerError::PathUnsafe(_)));
        assert!(spool.exists());
        assert!(!state_dir.join("pending-spool").exists());
    }

    #[test]
    fn windows_pinned_claim_rejects_obstructed_pending_drops_and_hardlinked_drops() {
        use std::os::windows::fs::OpenOptionsExt as _;

        let (scratch, state_dir, dropbox, bucket) = setup_protected_layout("obstruct-drops");
        let pending_spool = format!("{HOOK_OFFLINE_SPOOL_FILE}.ingest");
        let pending_drops = format!("{HOOK_OFFLINE_DROPS_FILE}.ingest");
        let spool = bucket.join(HOOK_OFFLINE_SPOOL_FILE);
        let drops = bucket.join(HOOK_OFFLINE_DROPS_FILE);
        write_protected_file(&dropbox, &spool, "{\"ts_ms\":15}\n");
        write_protected_file(&dropbox, &drops, "3");

        let obstructed = state_dir.join(&pending_drops);

        fs::create_dir(&obstructed).expect("create dir at pending_drops");
        let err = claim_spool_dir_entries(
            &bucket,
            &state_dir,
            Duration::from_millis(200),
            &pending_spool,
            &pending_drops,
            true,
        )
        .expect_err("directory at pending_drops must fail before spool claim");
        assert!(matches!(err, PeerError::PathUnsafe(_)));
        assert!(spool.exists());
        assert!(drops.exists());
        assert!(!state_dir.join(&pending_spool).exists());
        fs::remove_dir(&obstructed).expect("remove pending_drops dir");

        let j_target = scratch.path().join("pending-drops-j-target");
        create_junction(&obstructed, &j_target);
        let err = claim_spool_dir_entries(
            &bucket,
            &state_dir,
            Duration::from_millis(200),
            &pending_spool,
            &pending_drops,
            true,
        )
        .expect_err("junction at pending_drops must fail before spool claim");
        assert!(matches!(err, PeerError::PathUnsafe(_)));
        assert!(spool.exists());
        assert!(drops.exists());
        assert!(!state_dir.join(&pending_spool).exists());
        fs::remove_dir(&obstructed).expect("remove pending_drops junction");

        let locked = fs::OpenOptions::new()
            .create_new(true)
            .read(true)
            .write(true)
            .share_mode(0)
            .open(&obstructed)
            .expect("create locked pending_drops");
        let err = claim_spool_dir_entries(
            &bucket,
            &state_dir,
            Duration::from_millis(200),
            &pending_spool,
            &pending_drops,
            true,
        )
        .expect_err("locked pending_drops must fail before spool claim");
        assert!(matches!(err, PeerError::PathUnsafe(_)));
        assert!(spool.exists());
        assert!(drops.exists());
        assert!(!state_dir.join(&pending_spool).exists());
        drop(locked);
        fs::remove_file(&obstructed).expect("remove locked pending_drops");

        fs::write(&obstructed, "stale-ro").expect("write ro pending_drops");
        let mut perms = fs::metadata(&obstructed).expect("meta").permissions();
        perms.set_readonly(true);
        fs::set_permissions(&obstructed, perms).expect("set readonly");
        let err = claim_spool_dir_entries(
            &bucket,
            &state_dir,
            Duration::from_millis(200),
            &pending_spool,
            &pending_drops,
            true,
        )
        .expect_err("read-only pending_drops must fail before spool claim");
        assert!(matches!(err, PeerError::PathUnsafe(_)));
        assert!(spool.exists());
        assert!(drops.exists());
        assert!(!state_dir.join(&pending_spool).exists());
        let clear_ro = Command::new("attrib")
            .arg("-R")
            .arg(&obstructed)
            .status()
            .expect("clear readonly via attrib");
        assert!(clear_ro.success(), "attrib -R failed: {clear_ro}");
        fs::remove_file(&obstructed).expect("remove ro pending_drops");

        fs::write(&obstructed, "keep-sentinel").expect("seed sentinel");
        fs::remove_file(&drops).expect("remove valid drops");
        let outside_drops = scratch.path().join("outside-drops.count");
        fs::write(&outside_drops, "7").expect("write outside drops");
        fs::hard_link(&outside_drops, &drops).expect("hardlink drops");
        let err = claim_spool_dir_entries(
            &bucket,
            &state_dir,
            Duration::from_millis(200),
            &pending_spool,
            &pending_drops,
            true,
        )
        .expect_err("hardlinked drops must fail before state_dir mutation");
        assert!(matches!(err, PeerError::PathUnsafe(_)));
        assert!(spool.exists());
        assert!(drops.exists());
        assert!(!state_dir.join(&pending_spool).exists());
        assert_eq!(
            fs::read_to_string(&obstructed).expect("sentinel kept"),
            "keep-sentinel"
        );
        fs::remove_file(&drops).expect("remove hardlinked drops");

        let obstructed_spool = state_dir.join(&pending_spool);
        fs::create_dir(&obstructed_spool).expect("create dir at pending_spool");
        let err = claim_spool_dir_entries(
            &bucket,
            &state_dir,
            Duration::from_millis(200),
            &pending_spool,
            &pending_drops,
            true,
        )
        .expect_err("directory at pending_spool must fail before clearing pending_drops");
        assert!(matches!(err, PeerError::PathUnsafe(_)));
        assert!(spool.exists());
        assert_eq!(
            fs::read_to_string(&obstructed).expect("sentinel kept when pending_spool fails"),
            "keep-sentinel"
        );
    }

    #[test]
    fn windows_pinned_claim_lock_blocks_delete_share_and_rejects_hardlink_or_mismatch() {
        let (scratch, state_dir, dropbox, bucket) = setup_protected_layout("lock-hardening");
        let spool = bucket.join(HOOK_OFFLINE_SPOOL_FILE);
        write_protected_file(&dropbox, &spool, "{\"ts_ms\":16}\n");

        let lock_path = bucket.join(HOOK_OFFLINE_SPOOL_LOCK_FILE);
        let lock_handle = open_nofollow_claim_lock(&lock_path).expect("open claim lock");
        assert!(
            fs::remove_file(&lock_path).is_err(),
            "claim lock handle must omit FILE_SHARE_DELETE"
        );
        assert!(
            fs::rename(&lock_path, bucket.join("renamed-lock")).is_err(),
            "claim lock handle must block rename"
        );

        let bucket_handle = open_nofollow_dir_pinned(&bucket).expect("pin bucket");
        let bucket_id = windows_handle_identity(&bucket_handle).expect("bucket id");
        verify_lock_handle(&lock_handle, &lock_path, &bucket_id).expect("valid lock identity");

        let wrong_dir = scratch.path().join("wrong-lock-dir");
        fs::create_dir_all(&wrong_dir).expect("create wrong dir");
        let wrong_handle = open_nofollow_dir_pinned(&wrong_dir).expect("pin wrong dir");
        let wrong_id = windows_handle_identity(&wrong_handle).expect("wrong id");
        assert!(matches!(
            verify_lock_handle(&lock_handle, &lock_path, &wrong_id),
            Err(PeerError::PathUnsafe(_))
        ));
        drop(lock_handle);
        fs::remove_file(&lock_path).expect("remove test lock");

        let outside_lock = scratch.path().join("outside.lock");
        fs::write(&outside_lock, "").expect("write outside lock");
        fs::hard_link(&outside_lock, &lock_path).expect("hardlink lock");
        let err = claim_spool_dir_entries(
            &bucket,
            &state_dir,
            Duration::from_millis(200),
            "pending-spool",
            "pending-drops",
            true,
        )
        .expect_err("hardlinked lock must fail");
        assert!(matches!(err, PeerError::PathUnsafe(_)));
        assert!(spool.exists());
        assert!(!state_dir.join("pending-spool").exists());
        fs::remove_file(&lock_path).expect("remove hardlink lock");

        let shim_lock = open_nofollow_file(&lock_path, OpenNofollowAccess::ReadWriteCreate, 0o600)
            .expect("open shim lock");
        shim_lock.lock().expect("hold shim lock");
        assert!(
            !claim_spool_dir_entries(
                &bucket,
                &state_dir,
                Duration::from_millis(30),
                "pending-spool",
                "pending-drops",
                true,
            )
            .expect("busy lock returns false")
        );
        assert!(spool.exists());
        drop(shim_lock);
    }

    #[test]
    fn windows_protected_claim_copies_to_fresh_daemon_owned_ingest_and_strips_source_aces() {
        let (_scratch, state_dir, _dropbox, bucket) = setup_protected_layout("prot-copy");
        let spool = bucket.join(HOOK_OFFLINE_SPOOL_FILE);
        let drops = bucket.join(HOOK_OFFLINE_DROPS_FILE);
        let custom_source_sddl =
            "D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;OW)(A;;FR;;;S-1-5-21-100-200-300-1002)";

        let mut spool_f = open_nofollow_file(&spool, OpenNofollowAccess::AppendCreate, 0o600)
            .expect("create spool");
        crate::win_acl::apply_handle_protected_sddl_dacl(
            spool_f.as_handle(),
            custom_source_sddl,
            "file",
        )
        .expect("apply custom source spool sddl");
        spool_f.write_all(b"{\"ts_ms\":17}\n").expect("write spool");
        let src_spool_id = windows_handle_identity(&spool_f).expect("source spool id");
        drop(spool_f);

        let mut drops_f = open_nofollow_file(&drops, OpenNofollowAccess::AppendCreate, 0o600)
            .expect("create drops");
        crate::win_acl::apply_handle_protected_sddl_dacl(
            drops_f.as_handle(),
            custom_source_sddl,
            "file",
        )
        .expect("apply custom source drops sddl");
        drops_f.write_all(b"9").expect("write drops");
        let src_drops_id = windows_handle_identity(&drops_f).expect("source drops id");
        drop(drops_f);

        let pending_spool = format!("{HOOK_OFFLINE_SPOOL_FILE}.ingest");
        let pending_drops = format!("{HOOK_OFFLINE_DROPS_FILE}.ingest");
        assert!(
            claim_spool_dir_entries(
                &bucket,
                &state_dir,
                Duration::from_millis(200),
                &pending_spool,
                &pending_drops,
                true,
            )
            .expect("claim protected copy")
        );
        assert!(!spool.exists());
        assert!(!drops.exists());

        for (path, expected_body, src_id) in [
            (
                state_dir.join(&pending_spool),
                "{\"ts_ms\":17}\n",
                &src_spool_id,
            ),
            (state_dir.join(&pending_drops), "9", &src_drops_id),
        ] {
            assert_eq!(
                fs::read_to_string(&path).expect("read ingest"),
                expected_body
            );
            let claimed = open_nofollow_file(&path, OpenNofollowAccess::ReadOnly, 0o600)
                .expect("reopen ingest");
            verify_open_dropbox_claim_file_trust(&claimed, true).expect("dropbox trust");
            verify_open_file_trust(&claimed, false).expect("daemon private trust");
            let dst_id = windows_handle_identity(&claimed).expect("ingest id");
            assert_ne!(
                (dst_id.file_index_high, dst_id.file_index_low),
                (src_id.file_index_high, src_id.file_index_low),
                "Protected mode must create a fresh daemon-owned file instead of renaming source"
            );
            let sec = crate::win_acl::query_handle_security_sddl(claimed.as_handle())
                .expect("query ingest sddl");
            assert!(!sec.dacl_sddl.contains(";;;OW)"), "{}", sec.dacl_sddl);
            assert!(
                !sec.dacl_sddl.contains("S-1-5-21-100-200-300-1002"),
                "{}",
                sec.dacl_sddl
            );
        }
    }

    #[test]
    fn windows_protected_reap_drains_spool_and_drops_and_handles_sharing_conflict() {
        let (_scratch, state_dir, dropbox, _) = setup_protected_layout("prot-reap");
        let principal = current_spool_principal_key().expect("principal");
        let fb_name = grdr_wire::hook_spool::generate_protected_fallback_bucket_name(&principal)
            .expect("fallback name");
        let fb_bucket = dropbox.join(&fb_name);
        let _dir =
            prepare_hook_offline_spool_dir(true, Some(&dropbox), &fb_bucket).expect("prep fb");
        let spool = fb_bucket.join(HOOK_OFFLINE_SPOOL_FILE);
        let drops = fb_bucket.join(HOOK_OFFLINE_DROPS_FILE);
        write_protected_file(&dropbox, &spool, "{\"ts_ms\":18}\n");
        write_protected_file(&dropbox, &drops, "6");

        let pending_spool = format!("{HOOK_OFFLINE_SPOOL_FILE}.ingest");
        let pending_drops = format!("{HOOK_OFFLINE_DROPS_FILE}.ingest");
        assert!(
            claim_spool_dir_entries_for_bucket(
                &fb_bucket,
                &state_dir,
                Duration::ZERO,
                &pending_spool,
                &pending_drops,
                true,
                true,
            )
            .expect("claim and reap protected fallback with drops")
        );
        assert!(
            !fb_bucket.exists(),
            "drained protected fallback with drops must be reaped immediately"
        );
        assert_eq!(
            fs::read_to_string(state_dir.join(&pending_spool)).expect("read claimed spool"),
            "{\"ts_ms\":18}\n"
        );
        assert_eq!(
            fs::read_to_string(state_dir.join(&pending_drops)).expect("read claimed drops"),
            "6"
        );
        let claimed_spool = open_nofollow_file(
            &state_dir.join(&pending_spool),
            OpenNofollowAccess::ReadOnly,
            0o600,
        )
        .expect("open claimed");
        verify_open_file_trust(&claimed_spool, false).expect("daemon owns copied ingest");
        drop(claimed_spool);

        // Concurrent lock without FILE_SHARE_DELETE defers cleanly via LockOnly fallback.
        let lock_only_fb = dropbox.join(
            grdr_wire::hook_spool::generate_protected_fallback_bucket_name(&principal)
                .expect("fallback 2"),
        );
        let _dir2 =
            prepare_hook_offline_spool_dir(true, Some(&dropbox), &lock_only_fb).expect("prep fb 2");
        let held_lock = open_nofollow_claim_lock(&lock_only_fb.join(HOOK_OFFLINE_SPOOL_LOCK_FILE))
            .expect("open no-delete-share lock");
        held_lock.lock().expect("hold byte lock");
        assert!(
            !claim_spool_dir_entries_for_bucket(
                &lock_only_fb,
                &state_dir,
                Duration::ZERO,
                &pending_spool,
                &pending_drops,
                true,
                true,
            )
            .expect("sharing violation on DELETE falls back cleanly to LockOnly and returns false")
        );
        assert!(lock_only_fb.exists(), "locked fallback must remain");
        drop(held_lock);

        assert!(
            !claim_spool_dir_entries_for_bucket(
                &lock_only_fb,
                &state_dir,
                Duration::ZERO,
                &pending_spool,
                &pending_drops,
                true,
                true,
            )
            .expect("unlocked empty fallback reaps cleanly")
        );
        assert!(!lock_only_fb.exists(), "unlocked empty fallback reaped");
    }

    #[test]
    fn windows_protected_claim_does_not_leave_daemon_lock_on_reap_claim_or_error() {
        let (_scratch, state_dir, dropbox, bucket) = setup_protected_layout("no-daemon-lock");
        let principal = current_spool_principal_key().expect("principal");
        let pending_spool = format!("{HOOK_OFFLINE_SPOOL_FILE}.ingest");
        let pending_drops = format!("{HOOK_OFFLINE_DROPS_FILE}.ingest");

        let empty_fb = dropbox.join(
            grdr_wire::hook_spool::generate_protected_fallback_bucket_name(&principal)
                .expect("empty fb name"),
        );
        let _edir =
            prepare_hook_offline_spool_dir(true, Some(&dropbox), &empty_fb).expect("prep empty fb");
        assert!(
            !claim_spool_dir_entries_for_bucket(
                &empty_fb,
                &state_dir,
                Duration::ZERO,
                &pending_spool,
                &pending_drops,
                true,
                true,
            )
            .expect("reap empty fallback without creating lock")
        );
        assert!(!empty_fb.exists(), "empty fallback bucket must be reaped");

        let spool = bucket.join(HOOK_OFFLINE_SPOOL_FILE);
        write_protected_file(&dropbox, &spool, "{\"ts_ms\":19}\n");
        assert!(
            claim_spool_dir_entries_for_bucket(
                &bucket,
                &state_dir,
                Duration::ZERO,
                &pending_spool,
                &pending_drops,
                true,
                false,
            )
            .expect("claim canonical without pre-existing lock")
        );
        assert!(
            !bucket.join(HOOK_OFFLINE_SPOOL_LOCK_FILE).exists(),
            "daemon-created lock must be unlinked on Windows canonical claim"
        );

        let blocked_fb = dropbox.join(
            grdr_wire::hook_spool::generate_protected_fallback_bucket_name(&principal)
                .expect("blocked fb name"),
        );
        let _bdir = prepare_hook_offline_spool_dir(true, Some(&dropbox), &blocked_fb)
            .expect("prep blocked fb");
        write_protected_file(
            &dropbox,
            &blocked_fb.join(HOOK_OFFLINE_SPOOL_FILE),
            "{\"ts_ms\":20}\n",
        );
        write_protected_file(
            &dropbox,
            &blocked_fb.join("hook-offline-spool.jsonl.tmp.1"),
            "tmp",
        );
        assert!(
            claim_spool_dir_entries_for_bucket(
                &blocked_fb,
                &state_dir,
                Duration::ZERO,
                &pending_spool,
                &pending_drops,
                true,
                true,
            )
            .expect("claim fallback with sibling tmp file")
        );
        assert!(blocked_fb.exists(), "fallback with tmp file remains");
        assert!(
            !blocked_fb.join(HOOK_OFFLINE_SPOOL_LOCK_FILE).exists(),
            "daemon-created lock must be unlinked in non-reaped Windows fallback"
        );

        let pre_lock = bucket.join(HOOK_OFFLINE_SPOOL_LOCK_FILE);
        write_protected_file(&dropbox, &pre_lock, "");
        write_protected_file(&dropbox, &spool, "{\"ts_ms\":21}\n");
        assert!(
            claim_spool_dir_entries_for_bucket(
                &bucket,
                &state_dir,
                Duration::ZERO,
                &pending_spool,
                &pending_drops,
                true,
                false,
            )
            .expect("claim canonical with pre-existing lock")
        );
        assert!(
            pre_lock.exists(),
            "pre-existing user lock on canonical must be preserved"
        );

        let err_fb = dropbox.join(
            grdr_wire::hook_spool::generate_protected_fallback_bucket_name(&principal)
                .expect("err fb name"),
        );
        let _err_dir =
            prepare_hook_offline_spool_dir(true, Some(&dropbox), &err_fb).expect("prep err fb");
        let outside = state_dir.join("outside-hardlink-src.jsonl");
        fs::write(&outside, "{\"ts_ms\":22}\n").expect("write outside");
        fs::hard_link(&outside, err_fb.join(HOOK_OFFLINE_SPOOL_FILE)).expect("hardlink spool");
        assert!(
            claim_spool_dir_entries_for_bucket(
                &err_fb,
                &state_dir,
                Duration::ZERO,
                &pending_spool,
                &pending_drops,
                true,
                true,
            )
            .is_err(),
            "hardlinked spool claim must fail"
        );
        assert!(
            !err_fb.join(HOOK_OFFLINE_SPOOL_LOCK_FILE).exists(),
            "daemon-created lock must be unlinked even when Windows claim fails"
        );
    }

    #[test]
    fn windows_protected_claim_cleans_preexisting_daemon_owned_lock_and_preserves_busy_lock() {
        let (_scratch, state_dir, dropbox, bucket) = setup_protected_layout("orphan-daemon-lock");
        let pending_spool = format!("{HOOK_OFFLINE_SPOOL_FILE}.ingest");
        let pending_drops = format!("{HOOK_OFFLINE_DROPS_FILE}.ingest");
        let lock_path = bucket.join(HOOK_OFFLINE_SPOOL_LOCK_FILE);
        let spool = bucket.join(HOOK_OFFLINE_SPOOL_FILE);
        let embedded = DeclaredWindowsIdentities::embedded().expect("embedded windows identities");

        let simulate_foreign_daemon_lock = |lock_handle: &File, src_handle: &File| {
            let lock_sec = query_handle_security_sddl(lock_handle.as_handle())?;
            let src_sec = query_handle_security_sddl(src_handle.as_handle())?;
            assert!(
                !lock_sec.owner_sid.is_empty() && lock_sec.owner_sid == src_sec.owner_sid,
                "live test handles should expose valid owner SIDs"
            );
            Ok(is_foreign_daemon_lock_owner_for(
                grdr_wire::windows_identity::SID_LOCAL_SYSTEM,
                "S-1-5-21-100-200-300-1001",
                embedded,
            ))
        };

        let make_req = |remove_empty| WinClaimRequest {
            source_dir: &bucket,
            state_dir: &state_dir,
            lock_wait: Duration::ZERO,
            pending_spool_name: &pending_spool,
            pending_drops_name: &pending_drops,
            protected: true,
            remove_empty_after_claim: remove_empty,
            owner_expectation: &ClaimOwnerExpectation::ClaimFileOwner,
        };

        write_protected_file(&dropbox, &lock_path, "");
        write_protected_file(&dropbox, &spool, "{\"ts_ms\":30}\n");
        assert!(
            claim_spool_pinned_with_lock_check(&make_req(false), simulate_foreign_daemon_lock)
                .expect("claim canonical with pre-existing daemon lock")
                .is_some()
        );
        assert!(
            !lock_path.exists(),
            "pre-existing daemon-owned lock must be unlinked after canonical claim"
        );

        write_protected_file(&dropbox, &lock_path, "");
        assert!(
            claim_spool_pinned_with_lock_check(&make_req(false), simulate_foreign_daemon_lock)
                .expect("sweep canonical with orphaned daemon lock and no spool")
                .is_none()
        );
        assert!(
            !lock_path.exists(),
            "orphaned daemon-owned lock without spool must be unlinked on canonical sweep"
        );

        write_protected_file(&dropbox, &lock_path, "");
        let outside = state_dir.join("outside-daemon-lock-err.jsonl");
        fs::write(&outside, "{\"ts_ms\":31}\n").expect("write outside");
        fs::hard_link(&outside, &spool).expect("hardlink spool");
        assert!(
            claim_spool_pinned_with_lock_check(&make_req(false), simulate_foreign_daemon_lock)
                .is_err(),
            "hardlinked spool claim must fail"
        );
        assert!(
            !lock_path.exists(),
            "pre-existing daemon-owned lock must be unlinked even when claim errors"
        );
        fs::remove_file(&spool).expect("remove hardlinked spool");

        write_protected_file(&dropbox, &lock_path, "");
        write_protected_file(&dropbox, &spool, "{\"ts_ms\":32}\n");
        let busy_lock = open_nofollow_file(&lock_path, OpenNofollowAccess::ReadWriteCreate, 0o600)
            .expect("open busy lock");
        busy_lock.lock().expect("hold busy byte lock");
        assert!(
            claim_spool_pinned_with_lock_check(&make_req(false), simulate_foreign_daemon_lock)
                .expect("busy lock returns false without unlinking")
                .is_none()
        );
        assert!(
            lock_path.exists(),
            "actively locked pre-existing lock must remain"
        );
        drop(busy_lock);
        fs::remove_file(&lock_path).expect("remove busy lock");

        let no_delete_lock = open_nofollow_claim_lock(&lock_path).expect("open no-delete lock");
        assert!(
            claim_spool_pinned_with_lock_check(&make_req(false), simulate_foreign_daemon_lock)
                .expect("non-deletable sharing conflict claims without failing DeletePosix")
                .is_some()
        );
        assert!(
            lock_path.exists(),
            "non-deletable handle must leave lock untouched"
        );
        drop(no_delete_lock);
        fs::remove_file(&lock_path).expect("remove no-delete lock");

        write_protected_file(&dropbox, &lock_path, "");
        assert!(
            !claim_spool_dir_entries_for_bucket(
                &bucket,
                &state_dir,
                Duration::ZERO,
                &pending_spool,
                &pending_drops,
                true,
                false,
            )
            .expect("empty canonical with user lock returns false")
        );
        assert!(
            lock_path.exists(),
            "pre-existing user-owned lock without spool must be preserved"
        );
    }

    #[test]
    fn windows_verified_claim_enforces_bucket_owner_and_attributes_direct_dropbox() {
        use crate::hook_spool_claim::claim_spool_dir_entries_verified;
        use grdr_wire::hook_spool::SpoolBucketOwner;

        let (_scratch, state_dir, dropbox, bucket) = setup_protected_layout("verified-owner");
        let pending_spool = format!("{HOOK_OFFLINE_SPOOL_FILE}.ingest");
        let pending_drops = format!("{HOOK_OFFLINE_DROPS_FILE}.ingest");
        let spool = bucket.join(HOOK_OFFLINE_SPOOL_FILE);
        write_protected_file(&dropbox, &spool, "{\"ts_ms\":40}\n");

        let foreign_bucket = SpoolBucketOwner::WindowsSid {
            sid: "S-1-5-21-999-888-777-4242".to_owned(),
            elevated_admin: false,
        };
        let err = claim_spool_dir_entries_verified(
            &bucket,
            &state_dir,
            Duration::ZERO,
            &pending_spool,
            &pending_drops,
            true,
            false,
            &ClaimOwnerExpectation::Bucket(&foreign_bucket),
        )
        .expect_err("mismatched bucket owner must be refused before claim");
        assert_eq!(err, PeerError::PathForeign);
        assert!(spool.exists());
        assert!(!state_dir.join(&pending_spool).exists());

        let direct_spool = dropbox.join(HOOK_OFFLINE_SPOOL_FILE);
        write_protected_file(&dropbox, &direct_spool, "{\"ts_ms\":41}\n");
        let owner = claim_spool_dir_entries_verified(
            &dropbox,
            &state_dir,
            Duration::ZERO,
            &pending_spool,
            &pending_drops,
            true,
            false,
            &ClaimOwnerExpectation::ClaimFileOwner,
        )
        .expect("direct dropbox claim succeeds")
        .expect("direct dropbox returns owner");
        assert!(owner.starts_with("s-"), "unexpected owner key: {owner}");
        assert!(!direct_spool.exists());
    }
}
