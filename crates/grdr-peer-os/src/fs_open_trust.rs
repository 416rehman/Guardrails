// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Open-handle trust and ownership verification helpers for files and directories.

use std::fs::File;
use std::path::Path;

use grdr_wire::endpoint::{PathExpectation, check_directory_path};
use grdr_wire::peer_auth::Profile;

use crate::PeerError;
use crate::fs_open::{
    OpenNofollowAccess, check_no_ancestor_symlinks, open_nofollow_dir, open_nofollow_file,
};

#[cfg(any(target_os = "macos", test))]
const DARWIN_ADMIN_GROUP_GID: u32 = 80;

#[cfg(unix)]
pub fn verify_open_file_trust(file: &File, protected: bool) -> Result<(), PeerError> {
    use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
    let meta = file
        .metadata()
        .map_err(|e| PeerError::PathUnsafe(e.to_string()))?;
    if meta.file_type().is_symlink() {
        return Err(PeerError::PathUnsafe(
            "regular non-symlink file required".to_string(),
        ));
    }
    let (my_uid, _) = crate::unix_peer::current_effective_ids()
        .ok_or_else(|| PeerError::Unverifiable("effective uid/gid unavailable".to_string()))?;
    let uid = meta.uid();
    let mode = meta.permissions().mode();
    let trusted_owner = if protected {
        uid == 0
    } else {
        uid == my_uid || uid == 0
    };
    if !trusted_owner {
        return Err(PeerError::PathForeign);
    }
    if (mode & 0o022) != 0 {
        return Err(PeerError::PathUnsafe(
            "file must not be group-writable or world-writable".to_string(),
        ));
    }
    Ok(())
}

#[cfg(windows)]
pub fn verify_open_file_trust(file: &File, protected: bool) -> Result<(), PeerError> {
    use std::os::windows::io::AsHandle as _;
    crate::win_peer::verify_windows_path_security(file.as_handle(), protected)
}

#[cfg(unix)]
pub fn verify_open_private_file(file: &File) -> Result<(), PeerError> {
    use std::os::unix::fs::PermissionsExt as _;
    verify_open_file_trust(file, false)?;
    let mode = file
        .metadata()
        .map_err(|e| PeerError::PathUnsafe(e.to_string()))?
        .permissions()
        .mode();
    if (mode & 0o077) != 0 {
        return Err(PeerError::PathUnsafe(
            "private file must not grant group or other access (0600)".to_string(),
        ));
    }
    Ok(())
}

#[cfg(windows)]
pub fn verify_open_private_file(file: &File) -> Result<(), PeerError> {
    use std::os::windows::io::AsHandle as _;
    crate::win_acl::verify_windows_private_file(file.as_handle())
}

#[cfg(unix)]
pub fn verify_open_private_file_for_profile(file: &File, protected: bool) -> Result<(), PeerError> {
    use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
    let meta = file
        .metadata()
        .map_err(|e| PeerError::PathUnsafe(e.to_string()))?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(PeerError::PathUnsafe(
            "regular non-symlink file required".to_string(),
        ));
    }
    let (my_uid, _) = crate::unix_peer::current_effective_ids()
        .ok_or_else(|| PeerError::Unverifiable("effective uid/gid unavailable".to_string()))?;
    let uid = meta.uid();
    let mode = meta.permissions().mode();
    let trusted_owner = if protected {
        uid == 0
    } else {
        uid == my_uid || uid == 0
    };
    if !trusted_owner {
        return Err(PeerError::PathForeign);
    }
    if (mode & 0o077) != 0 {
        return Err(PeerError::PathUnsafe(
            "private file must not have group or world permissions".to_string(),
        ));
    }
    Ok(())
}

#[cfg(windows)]
pub fn verify_open_private_file_for_profile(file: &File, protected: bool) -> Result<(), PeerError> {
    use std::os::windows::io::AsHandle as _;
    crate::win_acl::verify_windows_private_file_with_owner(file.as_handle(), protected)
}

#[cfg(not(any(unix, windows)))]
pub fn verify_open_private_file_for_profile(
    _file: &File,
    _protected: bool,
) -> Result<(), PeerError> {
    Err(PeerError::Unverifiable(
        "unsupported platform for private file trust check".to_string(),
    ))
}

pub fn verify_open_boot_file_trust(file: &File, secret: bool) -> Result<(), PeerError> {
    verify_open_file_trust(file, false)?;
    if secret {
        #[cfg(windows)]
        verify_open_private_file(file)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
            let metadata = file
                .metadata()
                .map_err(|e| PeerError::PathUnsafe(e.to_string()))?;
            let mode = metadata.permissions().mode();
            let (_, service_group) = crate::unix_peer::current_effective_ids()
                .ok_or_else(|| PeerError::Unverifiable("effective uid/gid unavailable".into()))?;
            if (mode & 0o007) != 0 || ((mode & 0o040) != 0 && metadata.gid() != service_group) {
                return Err(PeerError::PathUnsafe(
                    "secret file must keep access limited to the owner or service group"
                        .to_string(),
                ));
            }
        }
    }
    Ok(())
}

pub fn open_private_key_file(path: &Path) -> Result<File, PeerError> {
    let file = open_nofollow_file(path, OpenNofollowAccess::ReadOnly, 0)?;
    verify_open_boot_file_trust(&file, true)?;
    Ok(file)
}

/// Verify `path`'s parent directory is symlink-free and trusted for the requested profile.
pub fn verify_parent_dir_trust(path: &Path, protected: bool) -> Result<(), PeerError> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .ok_or_else(|| {
            PeerError::PathUnsafe(format!("path `{}` has no parent directory", path.display()))
        })?;
    check_no_ancestor_symlinks(parent)?;
    let dir = open_nofollow_dir(parent)?;
    verify_open_dir_trust(&dir, parent, protected)
}

/// Verify ancestor symlinks, parent-directory trust, open `path` with nofollow, and verify file trust.
pub fn open_trusted_nofollow_file(
    path: &Path,
    access: OpenNofollowAccess,
    unix_mode: u32,
    protected: bool,
) -> Result<File, PeerError> {
    check_no_ancestor_symlinks(path)?;
    verify_parent_dir_trust(path, protected)?;
    let file = open_nofollow_file(path, access, unix_mode)?;
    verify_open_file_trust(&file, protected)?;
    Ok(file)
}

/// Verify two open file handles refer to the same underlying filesystem object.
pub fn verify_same_open_file_identity(pinned: &File, current: &File) -> Result<(), PeerError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        let a = pinned
            .metadata()
            .map_err(|e| PeerError::PathUnsafe(format!("stat pinned handle: {e}")))?;
        let b = current
            .metadata()
            .map_err(|e| PeerError::PathUnsafe(format!("stat current handle: {e}")))?;
        if a.dev() != b.dev() || a.ino() != b.ino() {
            return Err(PeerError::PathUnsafe(
                "file identity changed after initial verification".to_string(),
            ));
        }
        Ok(())
    }
    #[cfg(windows)]
    {
        let a = crate::fs_open_win::windows_handle_identity(pinned)?;
        let b = crate::fs_open_win::windows_handle_identity(current)?;
        if a.volume_serial != b.volume_serial
            || a.file_index_high != b.file_index_high
            || a.file_index_low != b.file_index_low
        {
            return Err(PeerError::PathUnsafe(
                "file identity changed after initial verification".to_string(),
            ));
        }
        Ok(())
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = (pinned, current);
        Err(PeerError::Unverifiable(
            "unsupported platform for open file identity comparison".to_string(),
        ))
    }
}

/// Returns true only when `dir` and all of its ancestors pass non-symlink, admin/OS-protected trust.
#[must_use]
pub fn is_admin_protected_dir(dir: &Path) -> bool {
    if !dir.is_absolute() || crate::fs_open::check_no_ancestor_symlinks(dir).is_err() {
        return false;
    }
    for anc in dir.ancestors() {
        if anc.as_os_str().is_empty() || anc.parent().is_none() {
            continue;
        }
        let Ok(handle) = crate::fs_open::open_nofollow_dir(anc) else {
            return false;
        };
        if verify_open_dir_trust(&handle, anc, true).is_err() {
            return false;
        }
    }
    true
}

#[cfg(not(any(unix, windows)))]
pub fn verify_open_private_file(_file: &File) -> Result<(), PeerError> {
    Err(PeerError::Unverifiable(
        "unsupported platform for private file trust check".to_string(),
    ))
}

#[cfg(not(any(unix, windows)))]
pub fn verify_open_file_trust(_file: &File, _protected: bool) -> Result<(), PeerError> {
    Err(PeerError::Unverifiable(
        "unsupported platform for file trust check".to_string(),
    ))
}

#[cfg(target_os = "macos")]
fn macos_admin_group_gid() -> u32 {
    crate::unix_peer::lookup_unix_group_gid(c"admin").unwrap_or(DARWIN_ADMIN_GROUP_GID)
}

#[cfg(any(unix, test))]
fn format_dir_path_error(err: &grdr_wire::peer_types::Refusal) -> PeerError {
    match err {
        grdr_wire::peer_types::Refusal::UnsafeEndpointPath(
            grdr_wire::peer_types::Evidence::PathUnsafe { detail, .. },
        ) => PeerError::PathUnsafe(format!("{err} ({detail})")),
        other => PeerError::PathUnsafe(other.to_string()),
    }
}

#[cfg(any(unix, test))]
fn dir_trust_expectation(
    protected: bool,
    my_uid: u32,
    my_gid: u32,
    extra_user_gids: &[u32],
) -> PathExpectation {
    if protected {
        return PathExpectation {
            profile: Profile::Protected,
            trusted_owner_uids: vec![0],
            trusted_group_gids: vec![0],
            allow_world_writable_socket_leaf: false,
        };
    }
    let mut trusted_group_gids = Vec::with_capacity(2usize.saturating_add(extra_user_gids.len()));
    trusted_group_gids.push(0);
    if !trusted_group_gids.contains(&my_gid) {
        trusted_group_gids.push(my_gid);
    }
    for &gid in extra_user_gids {
        if !trusted_group_gids.contains(&gid) {
            trusted_group_gids.push(gid);
        }
    }
    PathExpectation {
        profile: Profile::User,
        trusted_owner_uids: vec![0, my_uid],
        trusted_group_gids,
        allow_world_writable_socket_leaf: false,
    }
}

#[cfg(unix)]
pub fn verify_open_dir_trust(
    dir: &File,
    dir_path: &Path,
    protected: bool,
) -> Result<(), PeerError> {
    use std::os::unix::fs::MetadataExt as _;
    crate::fs_open::reject_dot_segments(dir_path)?;
    let (my_uid, my_gid) = crate::unix_peer::current_effective_ids()
        .ok_or_else(|| PeerError::Unverifiable("effective uid/gid unavailable".to_string()))?;
    let mut facts = crate::unix_peer::inspect_unix_directory_live(dir_path)?;
    crate::unix_peer::refresh_unix_directory_post_check(&mut facts, dir_path)?;
    let handle_meta = dir
        .metadata()
        .map_err(|e| PeerError::PathUnsafe(format!("stat open dir handle failed: {e}")))?;
    let Some(leaf) = facts.last() else {
        return Err(PeerError::PathUnsafe(format!(
            "empty directory trust path: {}",
            dir_path.display()
        )));
    };
    if leaf.dev != handle_meta.dev()
        || leaf.ino != handle_meta.ino()
        || leaf.post_dev != handle_meta.dev()
        || leaf.post_ino != handle_meta.ino()
    {
        return Err(PeerError::PathUnsafe(format!(
            "open dir handle identity mismatch for {}",
            dir_path.display()
        )));
    }
    #[cfg(target_os = "macos")]
    let extra_gids = [macos_admin_group_gid()];
    #[cfg(not(target_os = "macos"))]
    let extra_gids: [u32; 0] = [];
    let exp = dir_trust_expectation(protected, my_uid, my_gid, &extra_gids);
    check_directory_path(&facts, &exp).map_err(|err| format_dir_path_error(&err))
}

#[cfg(windows)]
pub fn verify_open_dir_trust(
    dir: &File,
    dir_path: &Path,
    protected: bool,
) -> Result<(), PeerError> {
    use std::os::windows::io::{AsHandle as _, AsRawHandle as _};
    let _ = (
        check_directory_path,
        PathExpectation {
            profile: Profile::User,
            trusted_owner_uids: vec![],
            trusted_group_gids: vec![],
            allow_world_writable_socket_leaf: false,
        },
    );
    if dir_path.as_os_str().is_empty() || !dir_path.is_absolute() {
        return Err(PeerError::PathUnsafe(format!(
            "dir path must be absolute: {}",
            dir_path.display()
        )));
    }
    crate::fs_open::check_no_ancestor_symlinks(dir_path)?;
    crate::win_peer::verify_windows_path_security(dir.as_handle(), protected)?;
    let handle_final = crate::win_tcb_trust::final_path_by_handle(dir.as_raw_handle(), 0)
        .ok_or_else(|| {
            PeerError::PathUnsafe(format!(
                "resolve open dir handle path failed: {}",
                dir_path.display()
            ))
        })?;
    let expected_canon = std::fs::canonicalize(dir_path).map_err(|e| {
        PeerError::PathUnsafe(format!(
            "canonicalize dir {} failed: {e}",
            dir_path.display()
        ))
    })?;
    if !handle_final.eq_ignore_ascii_case(&expected_canon.to_string_lossy()) {
        return Err(PeerError::PathUnsafe(format!(
            "open dir handle target mismatch for {}",
            dir_path.display()
        )));
    }
    for anc in Path::new(&handle_final).ancestors().skip(1) {
        if anc.as_os_str().is_empty() || anc.parent().is_none() {
            continue;
        }
        let anc_handle = crate::fs_open::open_nofollow_dir(anc)?;
        crate::win_peer::verify_windows_path_security(anc_handle.as_handle(), protected)?;
    }
    Ok(())
}

#[cfg(not(any(unix, windows)))]
pub fn verify_open_dir_trust(
    _dir: &File,
    _dir_path: &Path,
    _protected: bool,
) -> Result<(), PeerError> {
    let _ = (
        check_directory_path,
        PathExpectation {
            profile: Profile::User,
            trusted_owner_uids: vec![],
            trusted_group_gids: vec![],
            allow_world_writable_socket_leaf: false,
        },
    );
    Err(PeerError::Unverifiable(
        "unsupported platform for directory trust check".to_string(),
    ))
}

#[cfg(test)]
mod tests {
    use grdr_wire::endpoint::{PathComponentFact, PathNodeKind, check_directory_path};
    use grdr_wire::peer_auth::{Evidence, Profile, Refusal};

    use crate::PeerError;

    use super::{DARWIN_ADMIN_GROUP_GID, dir_trust_expectation, format_dir_path_error};

    fn dir_fact(
        path: &str,
        node_kind: PathNodeKind,
        owner_uid: u32,
        gid: u32,
        posix_mode: u32,
    ) -> PathComponentFact {
        PathComponentFact {
            path: path.to_string(),
            is_leaf: false,
            node_kind,
            owner_uid,
            gid,
            posix_mode,
            dev: 1,
            ino: 1,
            post_dev: 1,
            post_ino: 1,
        }
    }

    #[test]
    fn dir_trust_expectation_keeps_protected_strict_and_deduplicates_user_gids() {
        let protected = dir_trust_expectation(true, 501, 20, &[DARWIN_ADMIN_GROUP_GID]);
        assert_eq!(protected.profile, Profile::Protected);
        assert_eq!(protected.trusted_owner_uids, vec![0]);
        assert_eq!(protected.trusted_group_gids, vec![0]);

        let user = dir_trust_expectation(false, 501, 20, &[0, 20, DARWIN_ADMIN_GROUP_GID]);
        assert_eq!(user.profile, Profile::User);
        assert_eq!(user.trusted_owner_uids, vec![0, 501]);
        assert_eq!(user.trusted_group_gids, vec![0, 20, DARWIN_ADMIN_GROUP_GID]);
    }

    #[test]
    fn homebrew_admin_group_chain_allowed_only_in_user_profile_with_trusted_gid() {
        let homebrew_chain = vec![
            dir_fact("/", PathNodeKind::Directory, 0, 0, 0o755),
            dir_fact("/opt", PathNodeKind::Directory, 0, 0, 0o755),
            dir_fact(
                "/opt/homebrew",
                PathNodeKind::Directory,
                501,
                DARWIN_ADMIN_GROUP_GID,
                0o775,
            ),
            dir_fact(
                "/opt/homebrew/Cellar",
                PathNodeKind::Directory,
                501,
                DARWIN_ADMIN_GROUP_GID,
                0o775,
            ),
            dir_fact(
                "/opt/homebrew/Cellar/grdr",
                PathNodeKind::Directory,
                501,
                DARWIN_ADMIN_GROUP_GID,
                0o775,
            ),
            dir_fact(
                "/opt/homebrew/Cellar/grdr/0.1.0",
                PathNodeKind::Directory,
                501,
                DARWIN_ADMIN_GROUP_GID,
                0o775,
            ),
            dir_fact(
                "/opt/homebrew/Cellar/grdr/0.1.0/bin",
                PathNodeKind::Directory,
                501,
                DARWIN_ADMIN_GROUP_GID,
                0o775,
            ),
        ];

        let user_with_admin = dir_trust_expectation(false, 501, 20, &[DARWIN_ADMIN_GROUP_GID]);
        assert!(check_directory_path(&homebrew_chain, &user_with_admin).is_ok());

        let user_without_admin = dir_trust_expectation(false, 501, 20, &[]);
        assert!(check_directory_path(&homebrew_chain, &user_without_admin).is_err());

        let protected = dir_trust_expectation(true, 501, 20, &[DARWIN_ADMIN_GROUP_GID]);
        assert!(check_directory_path(&homebrew_chain, &protected).is_err());

        let mut foreign_group = homebrew_chain.clone();
        if let Some(cellar) = foreign_group.get_mut(3) {
            cellar.gid = 999;
        }
        assert!(check_directory_path(&foreign_group, &user_with_admin).is_err());

        let mut world_writable = homebrew_chain;
        if let Some(bin_dir) = world_writable.last_mut() {
            bin_dir.posix_mode = 0o777;
        }
        assert!(check_directory_path(&world_writable, &user_with_admin).is_err());
    }

    #[test]
    fn format_dir_path_error_preserves_unsafe_path_detail_and_redacted_code() {
        let unsafe_err = Refusal::UnsafeEndpointPath(Evidence::PathUnsafe {
            path: "/opt/homebrew".to_string(),
            detail: "group-writable ancestor gid not trusted".to_string(),
        });
        assert_eq!(
            format_dir_path_error(&unsafe_err),
            PeerError::PathUnsafe(format!(
                "{unsafe_err} (group-writable ancestor gid not trusted)"
            ))
        );

        let foreign_err = Refusal::ForeignPeerUid(Evidence::UidMismatch {
            expected_uids: vec![0],
            actual_uid: 501,
        });
        assert_eq!(
            format_dir_path_error(&foreign_err),
            PeerError::PathUnsafe(foreign_err.to_string())
        );
    }
}
