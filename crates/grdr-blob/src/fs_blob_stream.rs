// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Streaming, hashing, and atomic staging operations for `FilesystemBlobStore`.

use std::fs::File;
use std::io::{self, Read, Write};
use std::path::Path;
#[cfg(not(unix))]
use std::path::PathBuf;

use grdr_crypto::Sha256Hasher;
use grdr_model::CodedError;
#[cfg(unix)]
use grdr_peer_os::unix_local_fs::DirPrivacy;
#[cfg(unix)]
use grdr_peer_os::unix_staged::{UnixTempFile, rename_regular_nofollow_checked};
use grdr_ports::{BlobMetadata, SingleCtx, TenantCtx, TenantPath};

#[cfg(unix)]
use crate::fs_blob::map_unix_err;
use crate::fs_blob::{
    FilesystemBlobStore, blob_io, check_read_scope, check_single_scope, create_temp_file,
    file_mtime_ms, open_regular_read_optional,
};
#[cfg(not(unix))]
use crate::fs_blob::{inspect_entry, invalid_path, peer_io};
#[cfg(not(unix))]
use grdr_ports::RegularEntryKind;

/// A fully written temporary object waiting for verification before it appears at `path`.
/// Uncommitted instances delete their temporary file on drop.
pub struct StagedBlob {
    temp: PlatformTempFile,
    path: TenantPath,
    size_bytes: u64,
    etag: String,
}

impl StagedBlob {
    pub fn size_bytes(&self) -> u64 {
        self.size_bytes
    }

    pub fn etag(&self) -> &str {
        &self.etag
    }

    pub fn commit(
        self,
        store: &FilesystemBlobStore,
        ctx: &SingleCtx,
    ) -> Result<BlobMetadata, CodedError> {
        check_single_scope(ctx, &self.path)?;
        let _guard = store.lock_write()?;
        let (_, target) = store.resolve_object_path(&self.path, true)?;
        self.temp.rename_to(&target)?;
        Ok(BlobMetadata {
            path: self.path,
            size_bytes: self.size_bytes,
            version_id: Some(self.etag.clone()),
            etag: self.etag,
            updated_at_ms: file_mtime_ms(&target),
        })
    }

    pub fn discard(self) -> Result<(), CodedError> {
        self.temp.discard()
    }
}

#[cfg(unix)]
pub(crate) struct PlatformTempFile(UnixTempFile);

#[cfg(unix)]
impl PlatformTempFile {
    pub(crate) fn new(temp: UnixTempFile) -> Self {
        Self(temp)
    }

    pub(crate) fn path(&self) -> &Path {
        self.0.path()
    }

    pub(crate) fn rename_to(self, target: &Path) -> Result<(), CodedError> {
        self.0
            .rename_to(target, DirPrivacy::Shared)
            .map_err(map_unix_err)
    }

    pub(crate) fn discard(self) -> Result<(), CodedError> {
        self.0.discard().map_err(map_unix_err)
    }
}

#[cfg(not(unix))]
pub(crate) struct PlatformTempFile {
    tmp_path: PathBuf,
    armed: bool,
}

#[cfg(not(unix))]
impl Drop for PlatformTempFile {
    fn drop(&mut self) {
        if self.armed {
            let _ = std::fs::remove_file(&self.tmp_path);
        }
    }
}

#[cfg(not(unix))]
impl PlatformTempFile {
    pub(crate) fn create_non_unix(tmp_dir: &Path) -> Result<(File, Self), CodedError> {
        let mut rnd = [0_u8; 8];
        grdr_crypto::fill_random(&mut rnd).map_err(|e| peer_io(tmp_dir, &e.to_string()))?;
        let mut hex = String::with_capacity(16);
        for byte in rnd {
            use std::fmt::Write as _;
            let _ = write!(&mut hex, "{byte:02x}");
        }
        let tmp_path = tmp_dir.join(format!(".grdr-{hex}.tmp"));
        let file = grdr_peer_os::fs_open::create_new_nofollow_file(&tmp_path, true)
            .map_err(|e| peer_io(&tmp_path, &e.to_string()))?;
        Ok((
            file,
            Self {
                tmp_path,
                armed: true,
            },
        ))
    }

    pub(crate) fn path(&self) -> &Path {
        &self.tmp_path
    }

    pub(crate) fn rename_to(mut self, target: &Path) -> Result<(), CodedError> {
        match inspect_entry(target)? {
            RegularEntryKind::Missing | RegularEntryKind::File => {}
            RegularEntryKind::Dir | RegularEntryKind::UnsafeOrOther => {
                return Err(invalid_path(
                    "Refusing to overwrite symlink, reparse point, or non-regular path.",
                ));
            }
        }
        std::fs::rename(&self.tmp_path, target).map_err(|e| blob_io(target, &e))?;
        self.armed = false;
        if let Some(parent) = target.parent() {
            let _ = grdr_peer_os::fs_open::sync_parent_dir(parent);
        }
        if let Some(src_parent) = self.tmp_path.parent() {
            let _ = grdr_peer_os::fs_open::sync_parent_dir(src_parent);
        }
        Ok(())
    }

    pub(crate) fn discard(mut self) -> Result<(), CodedError> {
        self.armed = false;
        match std::fs::remove_file(&self.tmp_path) {
            Err(rm) if rm.kind() != io::ErrorKind::NotFound => Err(blob_io(&self.tmp_path, &rm)),
            _ => Ok(()),
        }
    }
}

/// Streaming access that the port's byte-slice calls cannot give: a multi-gigabyte object moves
/// through one copy buffer and is never held in memory.
impl FilesystemBlobStore {
    /// Streams `source` into a private temporary file through a `chunk_bytes` buffer, hashing as
    /// it goes. The object does not appear at `path` until the caller commits the returned handle.
    pub fn stage_stream(
        &self,
        ctx: &SingleCtx,
        path: &TenantPath,
        source: &mut dyn Read,
        chunk_bytes: usize,
    ) -> Result<StagedBlob, CodedError> {
        check_single_scope(ctx, path)?;
        let tmp_dir = {
            let _guard = self.lock_write()?;
            let (org_root, _) = self.resolve_object_path(path, true)?;
            self.tmp_dir_for(&org_root)?
        };
        let (file, temp) = create_temp_file(&tmp_dir)?;
        let (size_bytes, etag) = copy_hashed(source, file, temp.path(), chunk_bytes)?;
        Ok(StagedBlob {
            temp,
            path: path.clone(),
            size_bytes,
            etag,
        })
    }

    /// Copies `source` to `path` through a `chunk_bytes` buffer, hashing as it goes. The object
    /// appears only when the copy finished, so a failed read leaves nothing at `path`.
    pub fn put_stream(
        &self,
        ctx: &SingleCtx,
        path: &TenantPath,
        source: &mut dyn Read,
        chunk_bytes: usize,
    ) -> Result<BlobMetadata, CodedError> {
        self.stage_stream(ctx, path, source, chunk_bytes)?
            .commit(self, ctx)
    }

    /// SHA-256 and length of an object, read through a `chunk_bytes` buffer.
    pub fn digest(
        &self,
        ctx: &TenantCtx,
        path: &TenantPath,
        chunk_bytes: usize,
    ) -> Result<Option<(String, u64)>, CodedError> {
        check_read_scope(ctx, path)?;
        let (_org_root, target) = self.resolve_object_path(path, false)?;
        let Some((mut file, _meta)) = open_regular_read_optional(&target)? else {
            return Ok(None);
        };
        let mut hasher = Sha256Hasher::new();
        let mut buf = vec![0_u8; chunk_bytes.max(1)];
        let mut total: u64 = 0;
        loop {
            let n = read_retrying(&mut file, &mut buf).map_err(|e| blob_io(&target, &e))?;
            if n == 0 {
                break;
            }
            hasher.update(buf.get(..n).unwrap_or(&[]));
            total = total.saturating_add(u64::try_from(n).unwrap_or(u64::MAX));
        }
        Ok(Some((hasher.finalize_hex(), total)))
    }

    /// Moves an object within one organisation. The destination is replaced.
    pub fn rename_object(
        &self,
        ctx: &SingleCtx,
        from: &TenantPath,
        to: &TenantPath,
    ) -> Result<(), CodedError> {
        check_single_scope(ctx, from)?;
        check_single_scope(ctx, to)?;
        let _guard = self.lock_write()?;
        let (_, source) = self.resolve_object_path(from, false)?;
        let (_, target) = self.resolve_object_path(to, true)?;
        #[cfg(unix)]
        {
            rename_regular_nofollow_checked(&source, &target, DirPrivacy::Shared)
                .map_err(map_unix_err)
        }
        #[cfg(not(unix))]
        {
            if inspect_entry(&source)? != RegularEntryKind::File {
                return Err(invalid_path(
                    "Rename source is missing, a symlink, a reparse point, or not a regular file.",
                ));
            }
            if !matches!(
                inspect_entry(&target)?,
                RegularEntryKind::Missing | RegularEntryKind::File
            ) {
                return Err(invalid_path(
                    "Rename destination is a symlink, reparse point, or non-regular path.",
                ));
            }
            std::fs::rename(&source, &target).map_err(|e| blob_io(&target, &e))?;
            if let Some(parent) = target.parent() {
                let _ = grdr_peer_os::fs_open::sync_parent_dir(parent);
            }
            if let Some(src_parent) = source.parent() {
                let _ = grdr_peer_os::fs_open::sync_parent_dir(src_parent);
            }
            Ok(())
        }
    }
}

pub(crate) fn read_retrying(reader: &mut dyn Read, buf: &mut [u8]) -> io::Result<usize> {
    loop {
        match reader.read(buf) {
            Err(err) if err.kind() == io::ErrorKind::Interrupted => {}
            other => return other,
        }
    }
}

fn copy_hashed(
    source: &mut dyn Read,
    mut file: File,
    tmp_path: &Path,
    chunk_bytes: usize,
) -> Result<(u64, String), CodedError> {
    let mut hasher = Sha256Hasher::new();
    let mut buf = vec![0_u8; chunk_bytes.max(1)];
    let mut total: u64 = 0;
    loop {
        let n = read_retrying(source, &mut buf).map_err(|e| blob_io(tmp_path, &e))?;
        if n == 0 {
            break;
        }
        let chunk = buf.get(..n).unwrap_or(&[]);
        hasher.update(chunk);
        file.write_all(chunk).map_err(|e| blob_io(tmp_path, &e))?;
        total = total.saturating_add(u64::try_from(n).unwrap_or(u64::MAX));
    }
    file.sync_all().map_err(|e| blob_io(tmp_path, &e))?;
    Ok((total, hasher.finalize_hex()))
}
