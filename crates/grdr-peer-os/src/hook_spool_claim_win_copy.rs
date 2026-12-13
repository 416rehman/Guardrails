// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

#![deny(clippy::arithmetic_side_effects)]

use std::fs::File;
use std::io::Read as _;
use std::os::windows::io::AsHandle as _;
use std::path::Path;

use grdr_wire::hook_spool::{HOOK_OFFLINE_DROPS_MAX_BYTES, HOOK_OFFLINE_ROTATE_OVERHEAD_BYTES};

use crate::PeerError;
use crate::fs_open_win::{
    FileDisposition, WinHandleIdentity, open_nofollow_new_private_tmp, windows_handle_identity,
    windows_rename_handle_into_dir, windows_set_dispose_on_close,
};
use crate::win_spool_acl::set_windows_protected_spool_acl;

pub(crate) fn commit_protected_ingest_copies(
    state_dir: &Path,
    dst_handle: &File,
    dst_post: &WinHandleIdentity,
    spool_handle: &File,
    drops_handle: Option<&File>,
    pending_spool_name: &str,
    pending_drops_name: &str,
) -> Result<(), PeerError> {
    let limits = grdr_wire::limits::embedded_limits()
        .map_err(|e| PeerError::Unverifiable(format!("load embedded limits: {e}")))?;
    let spool_cap = limits
        .hook_offline_spool_cap_bytes
        .saturating_add(HOOK_OFFLINE_ROTATE_OVERHEAD_BYTES)
        .saturating_add(1);
    let drops_cap = HOOK_OFFLINE_DROPS_MAX_BYTES.saturating_add(1);

    let tmp_spool = copy_to_private_ingest_tmp(state_dir, dst_post, spool_handle, spool_cap)?;
    let tmp_drops = match drops_handle {
        Some(drops) => match copy_to_private_ingest_tmp(state_dir, dst_post, drops, drops_cap) {
            Ok(tmp) => Some(tmp),
            Err(err) => {
                let _ = windows_set_dispose_on_close(&tmp_spool, FileDisposition::DeleteOnClose);
                return Err(err);
            }
        },
        None => None,
    };

    if let Err(err) = mark_claim_sources_for_disposal(spool_handle, drops_handle) {
        dispose_tmp_files(&tmp_spool, tmp_drops.as_ref());
        return Err(err);
    }
    if let Err(err) = windows_rename_handle_into_dir(&tmp_spool, dst_handle, pending_spool_name) {
        clear_claim_sources_disposal(spool_handle, drops_handle);
        dispose_tmp_files(&tmp_spool, tmp_drops.as_ref());
        return Err(err);
    }
    if let Some(ref tmp_drops_file) = tmp_drops
        && let Err(err) =
            windows_rename_handle_into_dir(tmp_drops_file, dst_handle, pending_drops_name)
    {
        clear_claim_sources_disposal(spool_handle, drops_handle);
        dispose_tmp_files(&tmp_spool, Some(tmp_drops_file));
        return Err(err);
    }
    Ok(())
}

fn copy_to_private_ingest_tmp(
    state_dir: &Path,
    dst_post: &WinHandleIdentity,
    source_file: &File,
    max_bytes: u64,
) -> Result<File, PeerError> {
    let tmp_name = format!(
        ".grdr-ingest-{}-{}.tmp",
        std::process::id(),
        uuid::Uuid::now_v7().simple()
    );
    let tmp_path = state_dir.join(&tmp_name);
    let mut tmp = open_nofollow_new_private_tmp(&tmp_path)?;
    let write_res = (|| -> Result<(), PeerError> {
        let id = windows_handle_identity(&tmp)?;
        if !id.is_regular_non_reparse_file() || !id.matches_parent_and_leaf(dst_post, &tmp_name) {
            return Err(PeerError::PathUnsafe(
                "temporary ingest handle failed identity verification".to_string(),
            ));
        }
        set_windows_protected_spool_acl(tmp.as_handle(), false, &[])?;
        let mut reader = source_file.take(max_bytes);
        std::io::copy(&mut reader, &mut tmp)
            .map_err(|e| PeerError::PathUnsafe(format!("copy spool claim into state dir: {e}")))?;
        tmp.sync_all()
            .map_err(|e| PeerError::PathUnsafe(format!("sync temporary ingest file: {e}")))?;
        Ok(())
    })();
    if let Err(err) = write_res {
        let _ = windows_set_dispose_on_close(&tmp, FileDisposition::DeleteOnClose);
        return Err(err);
    }
    Ok(tmp)
}

fn mark_claim_sources_for_disposal(
    spool_handle: &File,
    drops_handle: Option<&File>,
) -> Result<(), PeerError> {
    windows_set_dispose_on_close(spool_handle, FileDisposition::DeleteOnClose)?;
    if let Some(drops) = drops_handle
        && let Err(err) = windows_set_dispose_on_close(drops, FileDisposition::DeleteOnClose)
    {
        let _ = windows_set_dispose_on_close(spool_handle, FileDisposition::Keep);
        return Err(err);
    }
    Ok(())
}

fn clear_claim_sources_disposal(spool_handle: &File, drops_handle: Option<&File>) {
    let _ = windows_set_dispose_on_close(spool_handle, FileDisposition::Keep);
    if let Some(drops) = drops_handle {
        let _ = windows_set_dispose_on_close(drops, FileDisposition::Keep);
    }
}

fn dispose_tmp_files(tmp_spool: &File, tmp_drops: Option<&File>) {
    let _ = windows_set_dispose_on_close(tmp_spool, FileDisposition::DeleteOnClose);
    if let Some(tmp_drops) = tmp_drops {
        let _ = windows_set_dispose_on_close(tmp_drops, FileDisposition::DeleteOnClose);
    }
}
