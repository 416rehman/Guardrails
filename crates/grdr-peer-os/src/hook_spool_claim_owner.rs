// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

#![deny(clippy::arithmetic_side_effects)]

//! Owner binding verification on pinned spool bucket directories and open claim handles.

use std::fs::File;
#[cfg(unix)]
use std::path::Path;

use grdr_wire::hook_spool::SpoolBucketOwner;

use crate::PeerError;

/// Expected OS owner binding enforced on the pinned source directory and its claimed files.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ClaimOwnerExpectation<'a> {
    /// No bucket-name owner binding (User profile).
    Any,
    /// Protected named bucket: pinned dir matches `expected` (or privileged owner), and claimed
    /// files match the verified dir owner (or `expected` when the dir is privileged-owned).
    Bucket(&'a SpoolBucketOwner),
    /// Protected dropbox root: unbucketed drops are attributed to the opened claim file's owner.
    ClaimFileOwner,
}

#[cfg(unix)]
pub(crate) fn unlink_unix_lock_if_same_inode(src_dir: &File, lock_c: &std::ffi::CStr, lock: &File) {
    use std::os::unix::io::AsFd as _;

    let Ok(lock_st) = crate::unix_at_sys::fstat_fd(lock.as_fd()) else {
        return;
    };
    let Ok(st) = crate::unix_at_sys::fstatat_nofollow(src_dir.as_fd(), lock_c) else {
        return;
    };
    if st.st_dev == lock_st.st_dev && st.st_ino == lock_st.st_ino {
        let _ = crate::unix_at_sys::unlinkat_entry(src_dir.as_fd(), lock_c, 0);
    }
}

#[cfg(unix)]
pub(crate) fn inspect_unix_bucket_owner_handle(
    handle: &File,
    bucket_dir: &Path,
    expected: &SpoolBucketOwner,
) -> Result<u32, PeerError> {
    use std::os::unix::fs::MetadataExt as _;

    let SpoolBucketOwner::UnixUid(expected_uid) = expected else {
        return Err(PeerError::PathForeign);
    };
    let meta = handle.metadata().map_err(|e| {
        PeerError::PathUnsafe(format!("stat bucket {} failed: {e}", bucket_dir.display()))
    })?;
    if crate::fs_open::is_reparse_or_symlink(&meta) || !meta.is_dir() {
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
    Ok(owner_uid)
}

#[cfg(unix)]
pub(crate) fn verify_unix_dropbox_dir_handle(
    handle: &File,
    dropbox: &Path,
) -> Result<(), PeerError> {
    let meta = handle
        .metadata()
        .map_err(|e| crate::fs_open::io_open_error("stat dropbox", dropbox, e))?;
    crate::hook_spool_fs::verify_unix_dropbox_meta(&meta, dropbox)
}

#[cfg(unix)]
pub(crate) fn verify_unix_dir_for_expectation(
    src_dir: &File,
    source_dir: &Path,
    expectation: &ClaimOwnerExpectation<'_>,
) -> Result<Option<u32>, PeerError> {
    match expectation {
        ClaimOwnerExpectation::Any => Ok(None),
        ClaimOwnerExpectation::ClaimFileOwner => {
            verify_unix_dropbox_dir_handle(src_dir, source_dir)?;
            Ok(None)
        }
        ClaimOwnerExpectation::Bucket(expected) => {
            let uid = inspect_unix_bucket_owner_handle(src_dir, source_dir, expected)?;
            Ok(Some(uid))
        }
    }
}

#[cfg(unix)]
pub(crate) fn verify_and_prepare_unix_entries(
    src_dir: &File,
    spool_c: &std::ffi::CStr,
    drops_c: &std::ffi::CStr,
    dir_uid: Option<u32>,
    protected: bool,
    expectation: &ClaimOwnerExpectation<'_>,
) -> Result<Option<(String, bool)>, PeerError> {
    use std::os::unix::io::AsFd as _;

    if !protected {
        match crate::unix_at_sys::fstatat_nofollow(src_dir.as_fd(), spool_c) {
            Ok(_) => {}
            Err(err) if err.raw_os_error() == Some(libc::ENOENT) => return Ok(None),
            Err(err) => {
                return Err(PeerError::PathUnsafe(format!(
                    "re-stat spool entry failed: {err}"
                )));
            }
        }
        let drops_exists = match crate::unix_at_sys::fstatat_nofollow(src_dir.as_fd(), drops_c) {
            Ok(_) => true,
            Err(err) if err.raw_os_error() == Some(libc::ENOENT) => false,
            Err(err) => {
                return Err(PeerError::PathUnsafe(format!(
                    "inspect spool drop count failed: {err}"
                )));
            }
        };
        return Ok(Some((String::new(), drops_exists)));
    }
    let (_spool_file, spool_uid, spool_st) =
        match open_and_check_unix_claim_file(src_dir, spool_c, dir_uid, expectation, None) {
            Ok(opened) => opened,
            Err(PeerError::PathNotFound(_)) => return Ok(None),
            Err(err) => return Err(err),
        };
    let drops_guard = match open_and_check_unix_claim_file(
        src_dir,
        drops_c,
        dir_uid,
        expectation,
        Some(spool_uid),
    ) {
        Ok((f, _, st)) => Some((f, st)),
        Err(PeerError::PathNotFound(_)) => None,
        Err(err) => return Err(err),
    };
    verify_unix_entry_unchanged(src_dir, spool_c, &spool_st)?;
    if let Some((_, ref drops_st)) = drops_guard {
        verify_unix_entry_unchanged(src_dir, drops_c, drops_st)?;
    }
    Ok(Some((format!("u-{spool_uid}"), drops_guard.is_some())))
}

#[cfg(unix)]
pub(crate) fn open_and_check_unix_claim_file(
    src_dir: &File,
    name: &std::ffi::CStr,
    dir_uid: Option<u32>,
    expectation: &ClaimOwnerExpectation<'_>,
    required_file_uid: Option<u32>,
) -> Result<(File, u32, libc::stat), PeerError> {
    use std::os::unix::io::AsFd as _;

    let st_pre = crate::unix_at_sys::fstatat_nofollow(src_dir.as_fd(), name).map_err(|e| {
        if e.raw_os_error() == Some(libc::ENOENT) {
            PeerError::PathNotFound(format!("spool entry missing: {e}"))
        } else {
            PeerError::PathUnsafe(format!("inspect spool entry failed: {e}"))
        }
    })?;
    if !crate::unix_at_sys::is_regular_non_symlink(&st_pre) {
        return Err(PeerError::PathUnsafe(
            "spool entry is a symlink or non-regular file".to_string(),
        ));
    }
    let flags = libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK;
    let file = crate::unix_at_sys::openat_file(src_dir.as_fd(), name, flags).map_err(|e| {
        if e.raw_os_error() == Some(libc::ENOENT) {
            PeerError::PathNotFound(format!("spool entry disappeared: {e}"))
        } else {
            PeerError::PathUnsafe(format!("open spool entry failed: {e}"))
        }
    })?;
    let st = crate::unix_at_sys::fstat_fd(file.as_fd())
        .map_err(|e| PeerError::PathUnsafe(format!("fstat spool entry failed: {e}")))?;
    if !crate::unix_at_sys::is_regular_non_symlink(&st) {
        return Err(PeerError::PathUnsafe(
            "opened spool entry is a symlink or non-regular file".to_string(),
        ));
    }
    let file_uid = st.st_uid;
    if file_uid == u32::MAX {
        return Err(PeerError::PathForeign);
    }
    if required_file_uid.is_some_and(|req| req != file_uid) {
        return Err(PeerError::PathForeign);
    }
    match expectation {
        ClaimOwnerExpectation::Any | ClaimOwnerExpectation::ClaimFileOwner => {}
        ClaimOwnerExpectation::Bucket(SpoolBucketOwner::UnixUid(expected_uid)) => {
            let d_uid = dir_uid.ok_or(PeerError::PathForeign)?;
            if file_uid != d_uid && !(d_uid == 0 && file_uid == *expected_uid) {
                return Err(PeerError::PathForeign);
            }
        }
        ClaimOwnerExpectation::Bucket(SpoolBucketOwner::WindowsSid { .. }) => {
            return Err(PeerError::PathForeign);
        }
    }
    Ok((file, file_uid, st))
}

#[cfg(unix)]
pub(crate) fn verify_unix_entry_unchanged(
    src_dir: &File,
    name: &std::ffi::CStr,
    opened_st: &libc::stat,
) -> Result<(), PeerError> {
    use std::os::unix::io::AsFd as _;

    let cur = crate::unix_at_sys::fstatat_nofollow(src_dir.as_fd(), name)
        .map_err(|e| PeerError::PathUnsafe(format!("re-stat spool entry failed: {e}")))?;
    if !crate::unix_at_sys::is_regular_non_symlink(&cur)
        || cur.st_dev != opened_st.st_dev
        || cur.st_ino != opened_st.st_ino
    {
        return Err(PeerError::PathUnsafe(
            "spool entry changed during claim".to_string(),
        ));
    }
    Ok(())
}

#[cfg(windows)]
pub(crate) fn verify_windows_dir_for_expectation(
    src_handle: &File,
    expectation: &ClaimOwnerExpectation<'_>,
) -> Result<Option<String>, PeerError> {
    use std::os::windows::io::AsHandle as _;

    match expectation {
        ClaimOwnerExpectation::Any => Ok(None),
        ClaimOwnerExpectation::ClaimFileOwner => {
            let _ = crate::win_spool_acl::verify_windows_dropbox_dir_acl(src_handle.as_handle())?;
            Ok(None)
        }
        ClaimOwnerExpectation::Bucket(SpoolBucketOwner::WindowsSid { sid, .. }) => {
            let owner_sid =
                crate::win_spool_acl::inspect_windows_bucket_owner(src_handle.as_handle(), sid)?;
            Ok(Some(owner_sid))
        }
        ClaimOwnerExpectation::Bucket(SpoolBucketOwner::UnixUid(_)) => Err(PeerError::PathForeign),
    }
}

#[cfg(windows)]
pub(crate) fn verify_windows_claim_file_owner_matches(
    file_owner_key: &str,
    dir_owner_sid: Option<&str>,
    expectation: &ClaimOwnerExpectation<'_>,
    required_file_owner_key: Option<&str>,
) -> Result<String, PeerError> {
    if required_file_owner_key.is_some_and(|req| req != file_owner_key) {
        return Err(PeerError::PathForeign);
    }
    match expectation {
        ClaimOwnerExpectation::Any => Ok(String::new()),
        ClaimOwnerExpectation::ClaimFileOwner => Ok(file_owner_key.to_owned()),
        ClaimOwnerExpectation::Bucket(SpoolBucketOwner::WindowsSid { sid, .. }) => {
            let d_sid = dir_owner_sid.ok_or(PeerError::PathForeign)?;
            let file_sid = file_owner_key
                .strip_prefix("s-")
                .ok_or(PeerError::PathForeign)?;
            let dir_priv = crate::win_spool_acl::is_bucket_owner_sid_privileged(d_sid)?;
            if file_sid == d_sid || (dir_priv && file_sid == sid) {
                Ok(file_owner_key.to_owned())
            } else {
                Err(PeerError::PathForeign)
            }
        }
        ClaimOwnerExpectation::Bucket(SpoolBucketOwner::UnixUid(_)) => Err(PeerError::PathForeign),
    }
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;

    #[test]
    fn windows_claim_owner_matching_enforces_bucket_and_drops_binding() {
        let user = "S-1-5-21-100-200-300-1001";
        let other = "S-1-5-21-100-200-300-2002";
        let bucket = SpoolBucketOwner::WindowsSid {
            sid: user.to_owned(),
            elevated_admin: false,
        };
        let exp = ClaimOwnerExpectation::Bucket(&bucket);

        assert_eq!(
            verify_windows_claim_file_owner_matches(&format!("s-{user}"), Some(user), &exp, None)
                .expect("matching user"),
            format!("s-{user}")
        );
        assert_eq!(
            verify_windows_claim_file_owner_matches(&format!("s-{other}"), Some(user), &exp, None),
            Err(PeerError::PathForeign)
        );
        assert_eq!(
            verify_windows_claim_file_owner_matches(
                &format!("s-{user}"),
                Some("S-1-5-32-544"),
                &exp,
                None
            )
            .expect("user file in admin-owned bucket"),
            format!("s-{user}")
        );
        assert_eq!(
            verify_windows_claim_file_owner_matches(
                &format!("s-{other}"),
                Some("S-1-5-32-544"),
                &exp,
                None
            ),
            Err(PeerError::PathForeign)
        );
        assert_eq!(
            verify_windows_claim_file_owner_matches(
                &format!("s-{other}"),
                None,
                &ClaimOwnerExpectation::ClaimFileOwner,
                Some(&format!("s-{user}")),
            ),
            Err(PeerError::PathForeign)
        );
        assert_eq!(
            verify_windows_claim_file_owner_matches(
                &format!("s-{user}"),
                None,
                &ClaimOwnerExpectation::ClaimFileOwner,
                None,
            )
            .expect("direct dropbox claim attributes to file owner"),
            format!("s-{user}")
        );
    }
}
