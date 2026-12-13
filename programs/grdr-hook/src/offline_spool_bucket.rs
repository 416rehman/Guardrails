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
    prepare_hook_offline_spool_dir, verify_protected_dropbox_root,
};
use grdr_wire::hook_spool::{
    HOOK_OFFLINE_BUCKET_POINTER_FILE, HOOK_OFFLINE_BUCKET_POINTER_READ_BYTES,
    parse_protected_bucket_name, protected_dropbox_dir_for,
};
use grdr_wire::peer_auth::Profile;

use crate::offline_spool::{is_safe_non_temp_candidate, peer_to_io, unique_tmp_path};

pub(crate) fn user_pointer_state_dir() -> Option<PathBuf> {
    #[cfg(unix)]
    let has_user_home = std::env::var_os("HOME").is_some_and(|val| !val.is_empty());
    #[cfg(windows)]
    let has_user_home = std::env::var_os("LOCALAPPDATA").is_some_and(|val| !val.is_empty());
    #[cfg(not(any(unix, windows)))]
    let has_user_home = false;

    if !has_user_home {
        return None;
    }
    Some(grdr_wire::data_dirs::state_dir(Profile::User))
        .filter(|dir| is_safe_non_temp_candidate(dir))
}

pub(crate) fn prepare_or_fallback_spool_dir(
    protected: bool,
    spool_dir: &Path,
    pointer_dir: Option<&Path>,
) -> std::io::Result<(PathBuf, File)> {
    let dropbox_dir = protected_dropbox_dir_for(protected, spool_dir);
    match prepare_hook_offline_spool_dir(protected, dropbox_dir, spool_dir) {
        Ok(dir) => Ok((spool_dir.to_path_buf(), dir)),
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
                    && let Ok(dir) =
                        prepare_hook_offline_spool_dir(true, Some(dropbox), &cached_dir)
                {
                    return Ok((cached_dir, dir));
                }
            }

            let (bucket_name, bucket_dir, dir) =
                allocate_protected_fallback_bucket_dir(dropbox, &principal).map_err(peer_to_io)?;
            if let Some(p_dir) = pointer_dir {
                let _ = write_cached_bucket_name(p_dir, &bucket_name);
            }
            Ok((bucket_dir, dir))
        }
        Err(err) => Err(peer_to_io(err)),
    }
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
    let meta = file.metadata().ok()?;
    if meta.len() > HOOK_OFFLINE_BUCKET_POINTER_READ_BYTES {
        return None;
    }
    let mut raw = String::new();
    file.take(HOOK_OFFLINE_BUCKET_POINTER_READ_BYTES.saturating_add(1))
        .read_to_string(&mut raw)
        .ok()?;
    let Ok(len) = u64::try_from(raw.len()) else {
        return None;
    };
    if len > HOOK_OFFLINE_BUCKET_POINTER_READ_BYTES {
        return None;
    }
    let candidate = raw.trim();
    let parsed = parse_protected_bucket_name(candidate)?;
    if !parsed.is_fallback || parsed.principal_key != expected_principal {
        return None;
    }
    Some(candidate.to_owned())
}

fn write_cached_bucket_name(pointer_dir: &Path, bucket_name: &str) -> std::io::Result<()> {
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
