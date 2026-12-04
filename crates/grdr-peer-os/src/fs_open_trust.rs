// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Open-handle trust and ownership verification helpers for files and directories.

use std::fs::File;
use std::path::Path;

use grdr_wire::endpoint::{PathExpectation, check_directory_path};
use grdr_wire::peer_auth::Profile;

use crate::PeerError;
use crate::fs_open::{OpenNofollowAccess, open_nofollow_file};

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
    let exp = PathExpectation {
        profile: if protected {
            Profile::Protected
        } else {
            Profile::User
        },
        trusted_owner_uids: if protected { vec![0] } else { vec![0, my_uid] },
        trusted_group_gids: if protected { vec![0] } else { vec![0, my_gid] },
        allow_world_writable_socket_leaf: false,
    };
    check_directory_path(&facts, &exp).map_err(|e| PeerError::PathUnsafe(e.to_string()))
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
