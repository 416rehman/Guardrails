// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Platform-specific symlink/reparse-safe file helpers for `FilesystemBlobStore`.

use std::fs::{self, File};
use std::io::ErrorKind;
#[cfg(not(unix))]
use std::path::Component;
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

use grdr_model::CodedError;
#[cfg(unix)]
use grdr_peer_os::unix_local_fs::{
    DirPrivacy, FilePrivacy, UnixFsError, ensure_dir_nofollow_checked, inspect_nofollow_checked,
    open_nofollow_read_checked, remove_regular_file_nofollow_checked,
};
#[cfg(unix)]
use grdr_peer_os::unix_staged::UnixTempFile;
use grdr_ports::{
    CODE_BLOB_INVALID_PATH, CODE_BLOB_IO, CODE_TENANT_SCOPE_MISMATCH, RegularEntryKind, SingleCtx,
    TenantCtx, TenantPath,
};

use crate::fs_blob_stream::{PlatformTempFile, read_retrying};

pub(crate) fn list_dir_entries(dir: &Path) -> Result<Vec<PathBuf>, CodedError> {
    #[cfg(unix)]
    {
        grdr_peer_os::unix_local_fs::read_dir_entries(dir)
            .map_err(|msg| CodedError::new(CODE_BLOB_IO, msg, "Verify directory permissions."))
    }
    #[cfg(not(unix))]
    {
        let mut out = Vec::new();
        for entry in fs::read_dir(dir).map_err(|e| blob_io(dir, &e))? {
            out.push(entry.map_err(|e| blob_io(dir, &e))?.path());
        }
        out.sort();
        Ok(out)
    }
}

pub(crate) fn ensure_safe_dir(dir: &Path, private: bool) -> Result<(), CodedError> {
    #[cfg(unix)]
    {
        let privacy = if private {
            DirPrivacy::Private
        } else {
            DirPrivacy::Shared
        };
        ensure_dir_nofollow_checked(dir, privacy).map_err(map_unix_err)
    }
    #[cfg(not(unix))]
    {
        reject_parent_traversal(dir)?;
        let mut acc = PathBuf::new();
        for comp in dir.components() {
            acc.push(comp.as_os_str());
            if matches!(
                comp,
                Component::Prefix(_) | Component::RootDir | Component::CurDir
            ) {
                continue;
            }
            match fs::symlink_metadata(&acc) {
                Ok(meta) => {
                    if grdr_peer_os::fs_open::is_reparse_or_symlink(&meta) || !meta.is_dir() {
                        return Err(invalid_path(
                            "Blob storage ancestor is a symlink, reparse point, or non-directory.",
                        ));
                    }
                }
                Err(err) if err.kind() == ErrorKind::NotFound => match fs::create_dir(&acc) {
                    Ok(()) => {
                        #[cfg(windows)]
                        if private {
                            grdr_peer_os::fs_open::restrict_windows_private_dir(&acc)
                                .map_err(|e| peer_io(&acc, &e.to_string()))?;
                        }
                        #[cfg(not(windows))]
                        let _ = private;
                    }
                    Err(create_err) if create_err.kind() == ErrorKind::AlreadyExists => {
                        let meta = fs::symlink_metadata(&acc).map_err(|e| blob_io(&acc, &e))?;
                        if grdr_peer_os::fs_open::is_reparse_or_symlink(&meta) || !meta.is_dir() {
                            return Err(invalid_path(
                                "Blob storage ancestor is a symlink, reparse point, or non-directory.",
                            ));
                        }
                    }
                    Err(create_err) => return Err(blob_io(&acc, &create_err)),
                },
                Err(err) => return Err(blob_io(&acc, &err)),
            }
        }
        Ok(())
    }
}

pub(crate) fn inspect_entry(path: &Path) -> Result<RegularEntryKind, CodedError> {
    #[cfg(unix)]
    {
        inspect_nofollow_checked(path).map_err(map_unix_err)
    }
    #[cfg(not(unix))]
    {
        match fs::symlink_metadata(path) {
            Ok(meta) => {
                if grdr_peer_os::fs_open::is_reparse_or_symlink(&meta) {
                    Ok(RegularEntryKind::UnsafeOrOther)
                } else if meta.is_file() {
                    Ok(RegularEntryKind::File)
                } else if meta.is_dir() {
                    Ok(RegularEntryKind::Dir)
                } else {
                    Ok(RegularEntryKind::UnsafeOrOther)
                }
            }
            Err(err) if err.kind() == ErrorKind::NotFound => Ok(RegularEntryKind::Missing),
            Err(err) => Err(blob_io(path, &err)),
        }
    }
}

pub(crate) fn open_regular_read_optional(
    path: &Path,
) -> Result<Option<(File, fs::Metadata)>, CodedError> {
    #[cfg(unix)]
    {
        match open_nofollow_read_checked(path) {
            Ok(file) => {
                let meta = file.metadata().map_err(|e| blob_io(path, &e))?;
                Ok(Some((file, meta)))
            }
            Err(UnixFsError::Io {
                kind: ErrorKind::NotFound,
                ..
            }) => Ok(None),
            Err(err) => Err(map_unix_err(err)),
        }
    }
    #[cfg(not(unix))]
    {
        let pre = match fs::symlink_metadata(path) {
            Ok(meta) => meta,
            Err(err) if err.kind() == ErrorKind::NotFound => return Ok(None),
            Err(err) => return Err(blob_io(path, &err)),
        };
        if grdr_peer_os::fs_open::is_reparse_or_symlink(&pre) || !pre.is_file() {
            return Err(invalid_path(
                "Symlink, reparse point, or non-regular target refused in blob storage.",
            ));
        }
        let file = grdr_peer_os::fs_open::open_nofollow_file(
            path,
            grdr_peer_os::fs_open::OpenNofollowAccess::ReadOnly,
            0o600,
        )
        .map_err(|e| peer_io(path, &e.to_string()))?;
        let post = file.metadata().map_err(|e| blob_io(path, &e))?;
        verify_same_file_identity(&pre, &post)?;
        Ok(Some((file, post)))
    }
}

pub(crate) fn read_regular_optional(path: &Path) -> Result<Option<Vec<u8>>, CodedError> {
    let Some((file, _meta)) = open_regular_read_optional(path)? else {
        return Ok(None);
    };
    read_file_retrying(file, path).map(Some)
}

pub(crate) fn read_file_retrying(mut file: File, path: &Path) -> Result<Vec<u8>, CodedError> {
    let mut out = Vec::new();
    let mut buf = [0_u8; 64 * 1024];
    loop {
        let n = read_retrying(&mut file, &mut buf).map_err(|e| blob_io(path, &e))?;
        if n == 0 {
            return Ok(out);
        }
        out.extend_from_slice(buf.get(..n).unwrap_or(&[]));
    }
}

pub(crate) fn remove_regular_optional(target: &Path) -> Result<bool, CodedError> {
    #[cfg(unix)]
    {
        let removed = remove_regular_file_nofollow_checked(target).map_err(map_unix_err)?;
        if removed && let Some(parent) = target.parent() {
            grdr_peer_os::fs_open::sync_parent_dir(parent)
                .map_err(|e| peer_io(parent, &e.to_string()))?;
        }
        Ok(removed)
    }
    #[cfg(not(unix))]
    {
        match inspect_entry(target)? {
            RegularEntryKind::Missing => Ok(false),
            RegularEntryKind::File => {
                fs::remove_file(target).map_err(|e| blob_io(target, &e))?;
                if let Some(parent) = target.parent() {
                    let _ = grdr_peer_os::fs_open::sync_parent_dir(parent);
                }
                Ok(true)
            }
            RegularEntryKind::Dir | RegularEntryKind::UnsafeOrOther => Err(invalid_path(
                "Refusing to delete symlink, reparse point, or non-regular path.",
            )),
        }
    }
}

pub(crate) fn create_temp_file(tmp_dir: &Path) -> Result<(File, PlatformTempFile), CodedError> {
    #[cfg(unix)]
    {
        let (file, temp) = UnixTempFile::create(tmp_dir, DirPrivacy::Private, FilePrivacy::Private)
            .map_err(map_unix_err)?;
        Ok((file, PlatformTempFile::new(temp)))
    }
    #[cfg(not(unix))]
    {
        PlatformTempFile::create_non_unix(tmp_dir)
    }
}

#[cfg(not(unix))]
fn reject_parent_traversal(path: &Path) -> Result<(), CodedError> {
    if path.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(invalid_path("Blob storage path traversal refused."));
    }
    Ok(())
}

#[cfg(not(unix))]
fn verify_same_file_identity(pre: &fs::Metadata, post: &fs::Metadata) -> Result<(), CodedError> {
    if grdr_peer_os::fs_open::is_reparse_or_symlink(post) || !post.is_file() {
        return Err(invalid_path("Opened blob handle is not a regular file."));
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt as _;
        if pre.len() != post.len()
            || pre.creation_time() != post.creation_time()
            || pre.last_write_time() != post.last_write_time()
            || pre.file_attributes() != post.file_attributes()
        {
            return Err(invalid_path("Blob file changed while opening."));
        }
    }
    #[cfg(not(windows))]
    if pre.len() != post.len() {
        return Err(invalid_path("Blob file changed while opening."));
    }
    Ok(())
}

pub(crate) fn check_single_scope(ctx: &SingleCtx, path: &TenantPath) -> Result<(), CodedError> {
    if ctx.organisation_id() != path.organisation_id() {
        return Err(CodedError::new(
            CODE_TENANT_SCOPE_MISMATCH,
            "SingleCtx organisation does not match TenantPath organisation.",
            "Construct TenantPath from the active SingleCtx.",
        ));
    }
    Ok(())
}

pub(crate) fn check_read_scope(ctx: &TenantCtx, path: &TenantPath) -> Result<(), CodedError> {
    if !ctx.contains(path.organisation_id()) {
        return Err(CodedError::new(
            CODE_TENANT_SCOPE_MISMATCH,
            "TenantCtx does not authorise reading this TenantPath.",
            "Pass a TenantCtx covering the target organisation.",
        ));
    }
    Ok(())
}

pub(crate) fn invalid_path(msg: &str) -> CodedError {
    CodedError::new(
        CODE_BLOB_INVALID_PATH,
        msg,
        "Verify blob storage layout and remove symlinks or reparse points.",
    )
}

#[cfg(unix)]
pub(crate) fn map_unix_err(err: UnixFsError) -> CodedError {
    match err {
        UnixFsError::SymlinkOrUnsafe(detail) => invalid_path(&detail),
        UnixFsError::Io { path, detail, .. } => CodedError::new(
            CODE_BLOB_IO,
            format!("Blob filesystem I/O failed at {path}: {detail}"),
            "Verify blob storage directory permissions and disk space.",
        ),
    }
}

pub(crate) fn blob_io(path: &Path, err: &std::io::Error) -> CodedError {
    CodedError::new(
        CODE_BLOB_IO,
        format!("Blob filesystem I/O failed at {}: {err}", path.display()),
        "Verify blob storage directory permissions and disk space.",
    )
}

pub(crate) fn peer_io(path: &Path, detail: &str) -> CodedError {
    CodedError::new(
        CODE_BLOB_IO,
        format!("Blob filesystem I/O failed at {}: {detail}", path.display()),
        "Verify blob storage directory permissions and disk space.",
    )
}

pub(crate) fn file_mtime_ms(path: &Path) -> i64 {
    open_regular_read_optional(path)
        .ok()
        .flatten()
        .map_or(0, |(_, meta)| metadata_mtime_ms(&meta))
}

pub(crate) fn metadata_mtime_ms(meta: &fs::Metadata) -> i64 {
    meta.modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .and_then(|d| i64::try_from(d.as_millis()).ok())
        .unwrap_or(0)
}
