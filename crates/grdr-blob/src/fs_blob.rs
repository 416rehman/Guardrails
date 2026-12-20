// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::fs;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard};

use grdr_crypto::sha256_hex;
use grdr_model::CodedError;
use grdr_ports::{
    BlobMetadata, BlobObject, BlobPort, BlobVersionCondition, ByteRange, CODE_BLOB_ALREADY_EXISTS,
    CODE_BLOB_INVALID_RANGE, CODE_BLOB_IO, CODE_BLOB_VERSION_CONFLICT, OrgId, RegularEntryKind,
    SingleCtx, TenantCtx, TenantPath, TenantRelPath,
};
use uuid::Uuid;

#[cfg(unix)]
pub(crate) use crate::fs_blob_os::map_unix_err;
#[cfg(not(unix))]
pub(crate) use crate::fs_blob_os::peer_io;
pub(crate) use crate::fs_blob_os::{
    blob_io, check_read_scope, check_single_scope, create_temp_file, ensure_safe_dir,
    file_mtime_ms, inspect_entry, invalid_path, list_dir_entries, metadata_mtime_ms,
    open_regular_read_optional, read_file_retrying, read_regular_optional, remove_regular_optional,
};

const INTERNAL_TMP_DIR: &str = ".tmp";
const INTERNAL_VERSIONS_DIR: &str = ".versions";

#[derive(Debug)]
pub struct FilesystemBlobStore {
    root_dir: PathBuf,
    write_lock: Mutex<()>,
}

impl FilesystemBlobStore {
    pub fn open(root_dir: &Path) -> Result<Self, CodedError> {
        ensure_safe_dir(root_dir, false)?;
        let canonical = fs::canonicalize(root_dir).map_err(|e| blob_io(root_dir, &e))?;
        Ok(Self {
            root_dir: canonical,
            write_lock: Mutex::new(()),
        })
    }

    pub fn root_dir(&self) -> &Path {
        &self.root_dir
    }

    pub(crate) fn lock_write(&self) -> Result<MutexGuard<'_, ()>, CodedError> {
        self.write_lock.lock().map_err(|_| {
            CodedError::new(
                CODE_BLOB_IO,
                "Filesystem blob store write lock poisoned.",
                "Recreate FilesystemBlobStore.",
            )
        })
    }

    fn org_root(&self, org: &OrgId, create: bool) -> Result<PathBuf, CodedError> {
        let dir = self.root_dir.join(format!("org={}", org.as_str()));
        if create {
            ensure_safe_dir(&dir, false)?;
        } else {
            match inspect_entry(&dir)? {
                RegularEntryKind::Dir => {}
                RegularEntryKind::Missing => return Ok(dir),
                RegularEntryKind::File | RegularEntryKind::UnsafeOrOther => {
                    return Err(invalid_path(
                        "Organisation blob directory is a symlink or non-directory.",
                    ));
                }
            }
        }
        let canonical = fs::canonicalize(&dir).map_err(|e| blob_io(&dir, &e))?;
        if !canonical.starts_with(&self.root_dir) {
            return Err(invalid_path(
                "Organisation blob directory escaped storage root.",
            ));
        }
        Ok(canonical)
    }

    pub(crate) fn resolve_object_path(
        &self,
        path: &TenantPath,
        create_parents: bool,
    ) -> Result<(PathBuf, PathBuf), CodedError> {
        let org_root = self.org_root(path.organisation_id(), create_parents)?;
        let segs: Vec<&str> = path.relative().segments().collect();
        let mut target = org_root.clone();
        for (idx, seg) in segs.iter().enumerate() {
            let is_leaf = idx.saturating_add(1) == segs.len();
            target.push(seg);
            if !is_leaf {
                if create_parents {
                    ensure_safe_dir(&target, false)?;
                } else {
                    match inspect_entry(&target)? {
                        RegularEntryKind::Dir => {}
                        RegularEntryKind::Missing => {
                            let rest = segs.get(idx.saturating_add(1)..).unwrap_or(&[]);
                            for tail in rest {
                                target.push(tail);
                            }
                            return Ok((org_root, target));
                        }
                        RegularEntryKind::File | RegularEntryKind::UnsafeOrOther => {
                            return Err(invalid_path(
                                "Blob parent path is a symlink, reparse point, or non-directory.",
                            ));
                        }
                    }
                }
            } else {
                match inspect_entry(&target)? {
                    RegularEntryKind::Missing | RegularEntryKind::File => {}
                    RegularEntryKind::Dir | RegularEntryKind::UnsafeOrOther => {
                        return Err(invalid_path(
                            "Symlink, reparse point, or non-regular targets are forbidden in tenant blob storage.",
                        ));
                    }
                }
            }
        }
        Ok((org_root, target))
    }

    pub(crate) fn tmp_dir_for(&self, org_root: &Path) -> Result<PathBuf, CodedError> {
        let tmp_dir = org_root.join(INTERNAL_TMP_DIR);
        ensure_safe_dir(&tmp_dir, true)?;
        Ok(tmp_dir)
    }

    fn write_atomic(&self, org_root: &Path, target: &Path, bytes: &[u8]) -> Result<(), CodedError> {
        let tmp_dir = self.tmp_dir_for(org_root)?;
        let (mut file, temp) = create_temp_file(&tmp_dir)?;
        file.write_all(bytes)
            .map_err(|e| blob_io(temp.path(), &e))?;
        file.sync_all().map_err(|e| blob_io(temp.path(), &e))?;
        drop(file);
        temp.rename_to(target)
    }

    fn archive_previous_version(
        &self,
        org_root: &Path,
        target: &Path,
        path: &TenantPath,
    ) -> Result<(), CodedError> {
        let Some(existing) = read_regular_optional(target)? else {
            return Ok(());
        };
        let ver_dir = org_root.join(INTERNAL_VERSIONS_DIR);
        ensure_safe_dir(&ver_dir, true)?;
        let ver_name = format!(
            "{}__{}.ver",
            path.relative().as_str().replace('/', "__"),
            Uuid::now_v7().simple()
        );
        self.write_atomic(org_root, &ver_dir.join(ver_name), &existing)
    }
}

impl BlobPort for FilesystemBlobStore {
    fn put(
        &self,
        ctx: &SingleCtx,
        path: &TenantPath,
        bytes: &[u8],
    ) -> Result<BlobMetadata, CodedError> {
        check_single_scope(ctx, path)?;
        let _guard = self.lock_write()?;
        let (org_root, target) = self.resolve_object_path(path, true)?;
        self.write_atomic(&org_root, &target, bytes)?;
        let etag = sha256_hex(bytes);
        let updated_at_ms = file_mtime_ms(&target);
        Ok(BlobMetadata {
            path: path.clone(),
            size_bytes: u64::try_from(bytes.len()).unwrap_or(u64::MAX),
            version_id: Some(etag.clone()),
            etag,
            updated_at_ms,
        })
    }

    fn put_versioned(
        &self,
        ctx: &SingleCtx,
        path: &TenantPath,
        bytes: &[u8],
        condition: &BlobVersionCondition,
    ) -> Result<BlobMetadata, CodedError> {
        check_single_scope(ctx, path)?;
        let _guard = self.lock_write()?;
        let (org_root, target) = self.resolve_object_path(path, true)?;

        match condition {
            BlobVersionCondition::CreateOnly => {
                if inspect_entry(&target)? != RegularEntryKind::Missing {
                    return Err(CodedError::new(
                        CODE_BLOB_ALREADY_EXISTS,
                        "Versioned blob already exists.",
                        "Use IfMatch with the current etag or write a new key.",
                    ));
                }
            }
            BlobVersionCondition::IfMatch(expected) => {
                let Some(current_bytes) = read_regular_optional(&target)? else {
                    return Err(CodedError::new(
                        CODE_BLOB_VERSION_CONFLICT,
                        "Cannot satisfy IfMatch for missing blob.",
                        "Use CreateOnly for initial creation.",
                    ));
                };
                let current_etag = sha256_hex(&current_bytes);
                if &current_etag != expected {
                    return Err(CodedError::new(
                        CODE_BLOB_VERSION_CONFLICT,
                        "Blob etag precondition failed.",
                        "Reload object metadata and retry.",
                    ));
                }
                self.archive_previous_version(&org_root, &target, path)?;
            }
        }

        self.write_atomic(&org_root, &target, bytes)?;
        let etag = sha256_hex(bytes);
        let updated_at_ms = file_mtime_ms(&target);
        Ok(BlobMetadata {
            path: path.clone(),
            size_bytes: u64::try_from(bytes.len()).unwrap_or(u64::MAX),
            version_id: Some(etag.clone()),
            etag,
            updated_at_ms,
        })
    }

    fn get(&self, ctx: &TenantCtx, path: &TenantPath) -> Result<Option<BlobObject>, CodedError> {
        check_read_scope(ctx, path)?;
        let (_org_root, target) = self.resolve_object_path(path, false)?;
        let Some((file, meta)) = open_regular_read_optional(&target)? else {
            return Ok(None);
        };
        let updated_at_ms = metadata_mtime_ms(&meta);
        let bytes = read_file_retrying(file, &target)?;
        let etag = sha256_hex(&bytes);
        let metadata = BlobMetadata {
            path: path.clone(),
            size_bytes: u64::try_from(bytes.len()).unwrap_or(u64::MAX),
            version_id: Some(etag.clone()),
            etag,
            updated_at_ms,
        };
        Ok(Some(BlobObject { metadata, bytes }))
    }

    fn get_range(
        &self,
        ctx: &TenantCtx,
        path: &TenantPath,
        range: ByteRange,
    ) -> Result<Option<Vec<u8>>, CodedError> {
        check_read_scope(ctx, path)?;
        let (_org_root, target) = self.resolve_object_path(path, false)?;
        let Some((mut file, meta)) = open_regular_read_optional(&target)? else {
            return Ok(None);
        };
        if range.offset > meta.len() {
            return Err(CodedError::new(
                CODE_BLOB_INVALID_RANGE,
                "Byte range offset exceeds object size.",
                "Request a range within object bounds.",
            ));
        }
        file.seek(SeekFrom::Start(range.offset))
            .map_err(|e| blob_io(&target, &e))?;
        let mut buf = Vec::new();
        file.take(range.length)
            .read_to_end(&mut buf)
            .map_err(|e| blob_io(&target, &e))?;
        Ok(Some(buf))
    }

    fn list(
        &self,
        ctx: &TenantCtx,
        prefix: &TenantRelPath,
    ) -> Result<Vec<BlobMetadata>, CodedError> {
        let mut out = Vec::new();
        for org in ctx.organisation_ids() {
            let org_dir = self.root_dir.join(format!("org={}", org.as_str()));
            if inspect_entry(&org_dir)? != RegularEntryKind::Dir {
                continue;
            }
            let canon_org = fs::canonicalize(&org_dir).map_err(|e| blob_io(&org_dir, &e))?;
            if !canon_org.starts_with(&self.root_dir) {
                continue;
            }
            walk_org_dir(&canon_org, &canon_org, org, prefix.as_str(), &mut out)?;
        }
        out.sort_by(|a, b| a.path.cmp(&b.path));
        Ok(out)
    }

    fn delete(&self, ctx: &SingleCtx, path: &TenantPath) -> Result<bool, CodedError> {
        check_single_scope(ctx, path)?;
        let _guard = self.lock_write()?;
        let (_org_root, target) = self.resolve_object_path(path, false)?;
        remove_regular_optional(&target)
    }
}

fn walk_org_dir(
    org_root: &Path,
    current: &Path,
    org: &OrgId,
    prefix: &str,
    out: &mut Vec<BlobMetadata>,
) -> Result<(), CodedError> {
    for path in list_dir_entries(current)? {
        let Some(name) = path.file_name() else {
            continue;
        };
        if name.to_string_lossy().starts_with('.') {
            continue;
        }
        match inspect_entry(&path)? {
            RegularEntryKind::Dir => walk_org_dir(org_root, &path, org, prefix, out)?,
            RegularEntryKind::File => {
                let Ok(rel) = path.strip_prefix(org_root) else {
                    continue;
                };
                let rel_str = rel
                    .components()
                    .map(|c| c.as_os_str().to_string_lossy().into_owned())
                    .collect::<Vec<_>>()
                    .join("/");
                if !prefix.is_empty() && !rel_str.starts_with(prefix) {
                    continue;
                }
                let Ok(rel_path) = TenantRelPath::parse(&rel_str) else {
                    continue;
                };
                let Some((file, meta)) = open_regular_read_optional(&path)? else {
                    continue;
                };
                let updated_at_ms = metadata_mtime_ms(&meta);
                let bytes = read_file_retrying(file, &path)?;
                let etag = sha256_hex(&bytes);
                out.push(BlobMetadata {
                    path: TenantPath::for_org(org.clone(), rel_path),
                    size_bytes: meta.len(),
                    version_id: Some(etag.clone()),
                    etag,
                    updated_at_ms,
                });
            }
            RegularEntryKind::Missing | RegularEntryKind::UnsafeOrOther => continue,
        }
    }
    Ok(())
}
