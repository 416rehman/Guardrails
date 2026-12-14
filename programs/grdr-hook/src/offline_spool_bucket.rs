// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Protected offline spool bucket resolution, unguessable fallback allocation on canonical
//! collisions, and caller-private pointer file caching (`docs/design/07`).

use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use grdr_peer_os::PeerError;
use grdr_peer_os::fs_open::{
    OpenNofollowAccess, create_private_dir_all, open_nofollow_dir, open_nofollow_file,
    set_private_file_mode, sync_parent_dir, verify_open_dir_trust, verify_open_file_trust,
    verify_open_private_file,
};
use grdr_peer_os::hook_spool_fs::{
    allocate_protected_fallback_bucket_dir, current_spool_principal_key,
    prepare_hook_offline_spool_dir, set_offline_spool_file_mode,
    verify_open_dropbox_claim_file_trust, verify_protected_dropbox_root,
};
use grdr_wire::data_dirs::{DirEnv, brand_data_dirs, current_platform, resolve_data_dirs};
use grdr_wire::endpoint::PlatformKind;
use grdr_wire::hook_spool::{
    HOOK_OFFLINE_BUCKET_POINTER_FILE, HOOK_OFFLINE_SPOOL_FILE, HOOK_OFFLINE_SPOOL_LOCK_FILE,
    parse_protected_bucket_name, protected_dropbox_dir_for,
};
use grdr_wire::limits::embedded_limits;
use grdr_wire::peer_auth::Profile;

use crate::offline_spool::{is_safe_non_temp_candidate, peer_to_io, unique_tmp_path};

pub(crate) struct PreparedSpoolDir {
    pub dir: PathBuf,
    pub handle: File,
    pub newly_allocated_fallback_name: Option<String>,
}

pub(crate) fn user_pointer_state_dir() -> Option<PathBuf> {
    resolve_user_pointer_state_dir(current_platform(), &DirEnv::from_process())
}

pub(crate) fn resolve_user_pointer_state_dir(
    platform: PlatformKind,
    env: &DirEnv,
) -> Option<PathBuf> {
    let has_user_home = match platform {
        PlatformKind::Windows => env
            .local_app_data
            .as_ref()
            .is_some_and(|val| !val.as_os_str().is_empty()),
        _ => env
            .home
            .as_ref()
            .is_some_and(|val| !val.as_os_str().is_empty()),
    };
    if !has_user_home {
        return None;
    }
    let names = brand_data_dirs()?;
    let isolated = DirEnv {
        data_dir_override: None,
        state_dir_override: None,
        ..env.clone()
    };
    let dirs = resolve_data_dirs(Profile::User, platform, &isolated, &names);
    Some(dirs.state_dir).filter(|dir| is_safe_non_temp_candidate(dir))
}

pub(crate) fn prepare_or_fallback_spool_dir(
    protected: bool,
    spool_dir: &Path,
    pointer_dir: Option<&Path>,
    avoid_dirs: &[PathBuf],
) -> std::io::Result<PreparedSpoolDir> {
    let dropbox_dir = protected_dropbox_dir_for(protected, spool_dir);
    let primary_result = if protected && avoid_dirs.iter().any(|p| p.as_path() == spool_dir) {
        Err(PeerError::PathForeign)
    } else {
        prepare_hook_offline_spool_dir(protected, dropbox_dir, spool_dir)
    };
    match primary_result {
        Ok(handle) => Ok(PreparedSpoolDir {
            dir: spool_dir.to_path_buf(),
            handle,
            newly_allocated_fallback_name: None,
        }),
        Err(err @ (PeerError::PathForeign | PeerError::PathUnsafe(_))) if protected => {
            let Some(dropbox) = dropbox_dir.filter(|dir| *dir != spool_dir) else {
                return Err(peer_to_io(err));
            };
            verify_protected_dropbox_root(dropbox).map_err(peer_to_io)?;
            let principal = current_spool_principal_key().map_err(peer_to_io)?;

            if let Some(p_dir) = pointer_dir
                && let Some(cached_name) = read_cached_bucket_name(p_dir, &principal)
            {
                let cached_dir = dropbox.join(&cached_name);
                if cached_dir != spool_dir
                    && !avoid_dirs
                        .iter()
                        .any(|p| p.as_path() == cached_dir.as_path())
                    && let Ok(handle) =
                        prepare_hook_offline_spool_dir(true, Some(dropbox), &cached_dir)
                    && cached_bucket_entries_usable(&cached_dir, dropbox)
                {
                    return Ok(PreparedSpoolDir {
                        dir: cached_dir,
                        handle,
                        newly_allocated_fallback_name: None,
                    });
                }
            }

            let (bucket_name, bucket_dir, handle) =
                allocate_protected_fallback_bucket_dir(dropbox, &principal).map_err(peer_to_io)?;
            Ok(PreparedSpoolDir {
                dir: bucket_dir,
                handle,
                newly_allocated_fallback_name: Some(bucket_name),
            })
        }
        Err(err) => Err(peer_to_io(err)),
    }
}

fn cached_bucket_entries_usable(cached_dir: &Path, dropbox: &Path) -> bool {
    let lock_path = cached_dir.join(HOOK_OFFLINE_SPOOL_LOCK_FILE);
    if fs::symlink_metadata(&lock_path).is_ok() {
        let Ok(lock_file) =
            open_nofollow_file(&lock_path, OpenNofollowAccess::ReadWriteCreate, 0o600)
        else {
            return false;
        };
        if set_offline_spool_file_mode(&lock_file, true, Some(dropbox)).is_err() {
            return false;
        }
    }
    let spool_path = cached_dir.join(HOOK_OFFLINE_SPOOL_FILE);
    if fs::symlink_metadata(&spool_path).is_ok() {
        let Ok(spool_file) =
            open_nofollow_file(&spool_path, OpenNofollowAccess::AppendCreate, 0o600)
        else {
            return false;
        };
        if set_offline_spool_file_mode(&spool_file, true, Some(dropbox)).is_err()
            || verify_open_dropbox_claim_file_trust(&spool_file, true).is_err()
        {
            return false;
        }
    }
    true
}

fn read_cached_bucket_name(pointer_dir: &Path, expected_principal: &str) -> Option<String> {
    if !is_safe_non_temp_candidate(pointer_dir) {
        return None;
    }
    let dir_handle = open_nofollow_dir(pointer_dir).ok()?;
    verify_open_dir_trust(&dir_handle, pointer_dir, false).ok()?;
    let pointer_path = pointer_dir.join(HOOK_OFFLINE_BUCKET_POINTER_FILE);
    let file = open_nofollow_file(&pointer_path, OpenNofollowAccess::ReadOnly, 0o600).ok()?;
    verify_open_file_trust(&file, false).ok()?;
    verify_open_private_file(&file).ok()?;
    let max_bytes = embedded_limits()
        .ok()?
        .hook_offline_bucket_pointer_max_bytes;
    let meta = file.metadata().ok()?;
    if meta.len() > max_bytes {
        return None;
    }
    let mut raw = String::new();
    file.take(max_bytes.saturating_add(1))
        .read_to_string(&mut raw)
        .ok()?;
    let Ok(len) = u64::try_from(raw.len()) else {
        return None;
    };
    if len > max_bytes {
        return None;
    }
    let candidate = raw.trim();
    let parsed = parse_protected_bucket_name(candidate)?;
    if !parsed.is_fallback || parsed.principal_key != expected_principal {
        return None;
    }
    Some(candidate.to_owned())
}

pub(crate) fn write_cached_bucket_name(
    pointer_dir: &Path,
    bucket_name: &str,
) -> std::io::Result<()> {
    if !is_safe_non_temp_candidate(pointer_dir) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "pointer directory failed non-temp path check",
        ));
    }
    let _dir = create_private_dir_all(pointer_dir).map_err(peer_to_io)?;
    let pointer_path = pointer_dir.join(HOOK_OFFLINE_BUCKET_POINTER_FILE);
    let tmp = unique_tmp_path(
        pointer_dir,
        &format!("{HOOK_OFFLINE_BUCKET_POINTER_FILE}.tmp"),
    )?;
    {
        let mut file = open_nofollow_file(&tmp, OpenNofollowAccess::TruncateCreate, 0o600)
            .map_err(peer_to_io)?;
        set_private_file_mode(&file).map_err(peer_to_io)?;
        verify_open_file_trust(&file, false).map_err(peer_to_io)?;
        verify_open_private_file(&file).map_err(peer_to_io)?;
        writeln!(file, "{bucket_name}")?;
        file.sync_all()?;
    }
    fs::rename(&tmp, &pointer_path)?;
    sync_parent_dir(pointer_dir).map_err(peer_to_io)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolve_user_pointer_state_dir_ignores_data_and_state_overrides() {
        let temp_hijack_data = std::env::temp_dir().join("hijack-data");
        let temp_hijack_state = std::env::temp_dir().join("hijack-state");

        #[cfg(target_os = "macos")]
        {
            let mac_env = DirEnv {
                home: Some(PathBuf::from("/Users/isolated-grdr-user")),
                data_dir_override: Some(temp_hijack_data),
                state_dir_override: Some(temp_hijack_state),
                ..DirEnv::default()
            };
            let resolved = resolve_user_pointer_state_dir(PlatformKind::MacOs, &mac_env)
                .expect("macOS pointer state dir");
            assert!(
                resolved.starts_with(Path::new("/Users/isolated-grdr-user")),
                "expected /Users-rooted path, got {}",
                resolved.display()
            );
            assert!(
                resolved
                    .to_string_lossy()
                    .contains("Library/Application Support"),
                "expected Library/Application Support in path, got {}",
                resolved.display()
            );
        }

        #[cfg(all(unix, not(target_os = "macos")))]
        {
            let unix_env = DirEnv {
                home: Some(PathBuf::from("/home/isolated-grdr-user")),
                data_dir_override: Some(temp_hijack_data),
                state_dir_override: Some(temp_hijack_state),
                ..DirEnv::default()
            };
            let resolved = resolve_user_pointer_state_dir(PlatformKind::Linux, &unix_env)
                .expect("unix pointer state dir");
            assert!(
                resolved.starts_with(Path::new("/home/isolated-grdr-user")),
                "expected home-rooted path, got {}",
                resolved.display()
            );
            assert!(
                resolved.to_string_lossy().contains(".local/state"),
                "expected .local/state in path, got {}",
                resolved.display()
            );
        }

        #[cfg(windows)]
        {
            let win_env = DirEnv {
                local_app_data: Some(PathBuf::from(r"C:\Users\isolated-grdr-user\AppData\Local")),
                data_dir_override: Some(temp_hijack_data),
                state_dir_override: Some(temp_hijack_state),
                ..DirEnv::default()
            };
            let resolved_win = resolve_user_pointer_state_dir(PlatformKind::Windows, &win_env)
                .expect("windows pointer state dir");
            assert!(
                resolved_win
                    .to_string_lossy()
                    .contains("isolated-grdr-user"),
                "expected LOCALAPPDATA-rooted path, got {}",
                resolved_win.display()
            );
        }

        assert_eq!(
            resolve_user_pointer_state_dir(current_platform(), &DirEnv::default()),
            None
        );
    }
}
