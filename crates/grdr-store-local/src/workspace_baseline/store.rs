// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::BTreeSet;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard};

use grdr_crypto::{encode_lower_hex, fill_random};
use grdr_ports::WorkspaceSnapshotRef;
use grdr_schema::limits::{WorkspaceBaselineLimits, validate_workspace_baseline};
use serde::Serialize;
use serde::de::DeserializeOwned;

use super::blobs::{BlobDir, io_error};
use super::clone::populate_session_start_blobs;
use super::error::{BaselineError, redact_id};
use super::fs_safety::{open_staging_lock, open_store_lock, verify_dir_nofollow, verify_root_dir};
use super::git_dirty::git_unrecoverable_keys;
use super::paths::path_key;
use super::records::{BaselineCopyStrategy, Header, Lifecycle, Manifest, PruneReport};
use super::scan::{ScanScope, root_digest, scan_workspace};
use super::session_index::{RecordingSnapshot, SessionIndex};
use crate::fs_hardening::{
    FsCheckError, OpenReadError, atomic_write_private_in_verified_dir_with_sync,
    ensure_private_dir_all_checked, is_symlink_or_reparse, read_bounded_nofollow_checked,
    redact_path_label, sync_parent_dir,
};

#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;
#[cfg(windows)]
use std::os::windows::fs::OpenOptionsExt;

#[cfg(windows)]
const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;

pub(super) const HEADER_FILE: &str = "header.json";
pub(super) const MANIFEST_FILE: &str = "manifest.json";
pub(super) const LIFECYCLE_FILE: &str = "lifecycle.json";
pub(super) const CAPTURES_DIR: &str = "captures";
pub(super) const BLOBS_DIR: &str = "blobs";
pub(super) const RESTORES_DIR: &str = "restores";
pub(super) const STAGING_PREFIX: &str = ".staging-";
pub(super) const SMALL_RECORD_MAX_BYTES: u64 = 65_536;
const MAX_SESSION_ID_BYTES: usize = 128;
pub(super) const SNAPSHOT_ID_PREFIX: &str = "wb_";
const SNAPSHOT_ID_RANDOM_BYTES: usize = 16;

pub(super) struct StoreGuard<'a> {
    pub index: MutexGuard<'a, SessionIndex>,
    _file_lock: File,
}

/// The local store of workspace snapshots: one directory per snapshot under `dir`.
pub struct WorkspaceBaselineStore {
    pub(super) dir: PathBuf,
    pub(super) limits: WorkspaceBaselineLimits,
    pub(super) excluded_keys: BTreeSet<String>,
    index: Mutex<SessionIndex>,
}

impl std::fmt::Debug for WorkspaceBaselineStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WorkspaceBaselineStore")
            .field("dir", &redact_path_label(&self.dir))
            .finish_non_exhaustive()
    }
}

fn map_fs_check_err(err: FsCheckError) -> BaselineError {
    match err {
        FsCheckError::UnsafePath(detail) => BaselineError::UnsafePath(detail),
        FsCheckError::Io(detail) => BaselineError::Io(detail),
    }
}

pub(super) fn validate_session_id(session_id: &str) -> Result<(), BaselineError> {
    if session_id.is_empty()
        || session_id.len() > MAX_SESSION_ID_BYTES
        || session_id
            .chars()
            .any(|c| c == '\0' || c.is_control() || c == '/' || c == '\\')
    {
        return Err(BaselineError::Record(format!(
            "bad session id {}",
            redact_id(session_id)
        )));
    }
    Ok(())
}

impl WorkspaceBaselineStore {
    /// Opens (creating it if needed) the store at `dir`. A file or directory whose name is in
    /// `excluded_components` is outside every snapshot: it is neither recorded nor restored.
    pub fn open(
        dir: &Path,
        limits: WorkspaceBaselineLimits,
        excluded_components: impl IntoIterator<Item = String>,
    ) -> Result<Self, BaselineError> {
        validate_workspace_baseline(&limits)
            .map_err(|err| BaselineError::Record(format!("invalid limits: {err}")))?;
        ensure_private_dir_all_checked(dir).map_err(map_fs_check_err)?;
        let dir = fs::canonicalize(dir).map_err(|err| io_error("resolve", dir, &err))?;
        verify_dir_nofollow(&dir)?;
        Ok(Self {
            dir,
            limits,
            excluded_keys: excluded_components
                .into_iter()
                .map(|s| path_key(&s))
                .collect(),
            index: Mutex::new(SessionIndex::default()),
        })
    }

    /// Records `root_path` as the snapshot of `session_id`'s workspace and starts recording.
    pub fn create(
        &self,
        session_id: &str,
        root_path: &Path,
        now_ms: i64,
    ) -> Result<WorkspaceSnapshotRef, BaselineError> {
        validate_session_id(session_id)?;
        let root = {
            let mut guard = self.lock_store()?;
            let pre_report = self.prune_locked(&mut guard.index, super::freeze::now_ms())?;
            guard.index.record_prune(pre_report);
            self.adopt_recording(&mut guard.index, session_id)?;
            if let Some(existing) = guard.index.recording_id(session_id) {
                return Err(BaselineError::SessionHasSnapshot(existing.to_owned()));
            }
            self.ensure_snapshot_dir_capacity()?;
            verify_root_dir(root_path)?;
            let root = fs::canonicalize(root_path)
                .map_err(|_| BaselineError::Root(redact_path_label(root_path)))?;
            if !root.is_dir() || root.parent().is_none() {
                return Err(BaselineError::Root(redact_path_label(&root)));
            }
            root
        };
        let git_outcome =
            git_unrecoverable_keys(&root, self.limits.manifest_max_bytes, self.limits.files_max);
        verify_root_dir(&root)?;
        let root_text = root
            .to_str()
            .ok_or_else(|| BaselineError::Root(redact_path_label(&root)))?
            .to_owned();
        let mut scanned = scan_workspace(&ScanScope {
            root: &root,
            excluded_keys: &self.excluded_keys,
            store_dir: &self.dir,
            files_max: self.limits.files_max,
            max_hash_bytes: self.limits.file_max_bytes,
        })?;
        let snapshot_id = new_snapshot_id()?;
        let snapshot_dir = self.snapshot_path(&snapshot_id)?;
        let staging_dir = self.dir.join(format!("{STAGING_PREFIX}{snapshot_id}"));
        ensure_private_dir_all_checked(&staging_dir).map_err(map_fs_check_err)?;
        let staging_lock = match open_staging_lock(&staging_dir) {
            Ok(lock) => lock,
            Err(err) => {
                let _ = fs::remove_dir_all(&staging_dir);
                return Err(err);
            }
        };
        let init_res = (|| -> Result<(Header, u64), BaselineError> {
            for sub in [CAPTURES_DIR, BLOBS_DIR, RESTORES_DIR] {
                let sub_path = staging_dir.join(sub);
                ensure_private_dir_all_checked(&sub_path).map_err(map_fs_check_err)?;
            }
            let staging_blobs = self.blobs(&staging_dir);
            let copy_strategy = populate_session_start_blobs(
                &root,
                &staging_blobs,
                &self.limits,
                &mut scanned.files,
                &scanned.identities,
                &git_outcome,
            )?;
            let initial_bytes = self.blob_bytes_tally(&staging_dir)?;
            let header = Header {
                snapshot_id: snapshot_id.clone(),
                session_id: session_id.to_owned(),
                root: root_text,
                created_at_ms: now_ms,
                file_count: u32::try_from(scanned.files.len()).unwrap_or(u32::MAX),
                root_digest_sha256: root_digest(&scanned.files),
                copy_strategy,
            };
            self.write_json(
                &staging_dir.join(MANIFEST_FILE),
                &Manifest {
                    files: scanned.files,
                },
                self.limits.manifest_max_bytes,
            )?;
            self.write_json(
                &staging_dir.join(HEADER_FILE),
                &header,
                self.small_record_max(),
            )?;
            self.write_json(
                &staging_dir.join(LIFECYCLE_FILE),
                &Lifecycle::Recording,
                self.limits.manifest_max_bytes,
            )?;
            sync_parent_dir(&staging_dir.join(LIFECYCLE_FILE)).map_err(BaselineError::Io)?;
            Ok((header, initial_bytes))
        })();
        let (header, initial_bytes) = match init_res {
            Ok(done) => done,
            Err(err) => {
                drop(staging_lock);
                let _ = fs::remove_dir_all(&staging_dir);
                return Err(err);
            }
        };
        let mut guard = match self.lock_store() {
            Ok(guard) => guard,
            Err(err) => {
                drop(staging_lock);
                let _ = fs::remove_dir_all(&staging_dir);
                return Err(err);
            }
        };
        let publish_res = (|| -> Result<(), BaselineError> {
            self.adopt_recording(&mut guard.index, session_id)?;
            if let Some(existing) = guard.index.recording_id(session_id) {
                return Err(BaselineError::SessionHasSnapshot(existing.to_owned()));
            }
            if self.ensure_snapshot_dir_capacity().is_err() {
                let report = self.prune_locked(&mut guard.index, super::freeze::now_ms())?;
                guard.index.record_prune(report);
                self.ensure_snapshot_dir_capacity()?;
            }
            drop(staging_lock);
            let lock_path = staging_dir.join(super::fs_safety::STAGING_LOCK_FILE);
            match fs::remove_file(&lock_path) {
                Ok(()) => {}
                Err(err) if err.kind() == io::ErrorKind::NotFound => {}
                Err(err) => return Err(io_error("remove staging lock", &lock_path, &err)),
            }
            fs::rename(&staging_dir, &snapshot_dir)
                .map_err(|err| io_error("publish", &snapshot_dir, &err))?;
            sync_parent_dir(&snapshot_dir).map_err(BaselineError::Io)?;
            Ok(())
        })();
        if let Err(err) = publish_res {
            let _ = fs::remove_dir_all(&staging_dir);
            return Err(err);
        }
        guard.index.insert(
            session_id,
            RecordingSnapshot {
                snapshot_id: header.snapshot_id.clone(),
                root,
                captured_files: 0,
                captured_bytes: initial_bytes,
            },
        );
        match self.prune_locked(&mut guard.index, super::freeze::now_ms()) {
            Ok(report) => guard.index.record_prune(report),
            Err(err) => guard.index.record_prune_error(err.to_string()),
        }
        Ok(header.snapshot_ref(&Lifecycle::Recording))
    }

    /// The latest retention report recorded by `create` or `freeze`, if any.
    pub fn last_prune_report(&self) -> Result<Option<PruneReport>, BaselineError> {
        let index = self
            .index
            .lock()
            .map_err(|_| BaselineError::Io("snapshot index lock poisoned".to_owned()))?;
        Ok(index.last_prune_report())
    }

    /// The latest P8-safe retention error recorded by `create` or `freeze`, if any.
    pub fn last_prune_error(&self) -> Result<Option<String>, BaselineError> {
        let index = self
            .index
            .lock()
            .map_err(|_| BaselineError::Io("snapshot index lock poisoned".to_owned()))?;
        Ok(index.last_prune_error())
    }

    /// How session-start copies were populated for `snapshot_id`.
    pub fn copy_strategy(&self, snapshot_id: &str) -> Result<BaselineCopyStrategy, BaselineError> {
        let dir = self.snapshot_dir(snapshot_id)?;
        Ok(self.read_header(&dir)?.copy_strategy)
    }

    /// The current record of snapshot `snapshot_id`.
    pub fn snapshot_ref(&self, snapshot_id: &str) -> Result<WorkspaceSnapshotRef, BaselineError> {
        let dir = self.snapshot_dir(snapshot_id)?;
        let header = self.read_header(&dir)?;
        Ok(header.snapshot_ref(&self.read_lifecycle(&dir)?))
    }

    pub(super) fn lock_store(&self) -> Result<StoreGuard<'_>, BaselineError> {
        let index = self
            .index
            .lock()
            .map_err(|_| BaselineError::Io("snapshot index lock poisoned".to_owned()))?;
        let file_lock = open_store_lock(&self.dir)?;
        Ok(StoreGuard {
            index,
            _file_lock: file_lock,
        })
    }

    /// Where a snapshot lives; refuses an id that is not one this store generated.
    fn snapshot_path(&self, snapshot_id: &str) -> Result<PathBuf, BaselineError> {
        if !is_valid_snapshot_id(snapshot_id) {
            return Err(BaselineError::Record(format!(
                "bad snapshot id {}",
                redact_id(snapshot_id)
            )));
        }
        Ok(self.dir.join(snapshot_id))
    }

    /// The directory of an existing non-symlink snapshot.
    pub(super) fn snapshot_dir(&self, snapshot_id: &str) -> Result<PathBuf, BaselineError> {
        let dir = self.snapshot_path(snapshot_id)?;
        match fs::symlink_metadata(&dir) {
            Ok(meta) if !is_symlink_or_reparse(&meta) && meta.is_dir() => Ok(dir),
            Ok(_) => Err(BaselineError::UnsafePath(format!(
                "snapshot {} is not a regular directory",
                redact_id(snapshot_id)
            ))),
            Err(err) if err.kind() == io::ErrorKind::NotFound => Err(BaselineError::Record(
                format!("unknown snapshot {}", redact_id(snapshot_id)),
            )),
            Err(err) => Err(io_error("inspect", &dir, &err)),
        }
    }

    pub(super) fn blobs(&self, snapshot_dir: &Path) -> BlobDir {
        BlobDir::new(snapshot_dir.join(BLOBS_DIR))
    }

    pub(super) fn small_record_max(&self) -> u64 {
        SMALL_RECORD_MAX_BYTES.min(self.limits.manifest_max_bytes)
    }

    pub(super) fn read_header(&self, snapshot_dir: &Path) -> Result<Header, BaselineError> {
        self.read_json(&snapshot_dir.join(HEADER_FILE), self.small_record_max())
    }

    pub(super) fn read_manifest(&self, snapshot_dir: &Path) -> Result<Manifest, BaselineError> {
        self.read_json(
            &snapshot_dir.join(MANIFEST_FILE),
            self.limits.manifest_max_bytes,
        )
    }

    pub(super) fn read_json<T: DeserializeOwned>(
        &self,
        path: &Path,
        max_bytes: u64,
    ) -> Result<T, BaselineError> {
        let max = usize::try_from(max_bytes).unwrap_or(usize::MAX);
        let bytes = read_bounded_nofollow_checked(path, max).map_err(|err| match err {
            OpenReadError::UnsafePath(detail) => BaselineError::UnsafePath(detail),
            OpenReadError::Io(err) => {
                BaselineError::Record(format!("{}: {err}", redact_path_label(path)))
            }
        })?;
        serde_json::from_slice(&bytes)
            .map_err(|err| BaselineError::Record(format!("{}: {err}", redact_path_label(path))))
    }

    pub(super) fn write_json<T: Serialize>(
        &self,
        path: &Path,
        value: &T,
        max_bytes: u64,
    ) -> Result<(), BaselineError> {
        let bytes = encode_bounded_json(value, max_bytes)?;
        atomic_write_private_in_verified_dir_with_sync(path, &bytes, true)
            .map_err(BaselineError::Io)
    }

    pub(super) fn write_json_create_new<T: Serialize>(
        &self,
        path: &Path,
        value: &T,
        max_bytes: u64,
    ) -> Result<(), BaselineError> {
        let bytes = encode_bounded_json(value, max_bytes)?;
        let mut opts = OpenOptions::new();
        opts.create_new(true).write(true);
        #[cfg(unix)]
        {
            opts.mode(0o600);
            opts.custom_flags(libc::O_NOFOLLOW);
        }
        #[cfg(windows)]
        opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
        let mut file = opts
            .open(path)
            .map_err(|err| io_error("create record", path, &err))?;
        let written = file
            .write_all(&bytes)
            .and_then(|()| file.sync_all())
            .map_err(|err| io_error("write record", path, &err));
        drop(file);
        if let Err(err) = written {
            let _ = fs::remove_file(path);
            return Err(err);
        }
        sync_parent_dir(path).map_err(BaselineError::Io)
    }

    pub(super) fn read_lifecycle(&self, snapshot_dir: &Path) -> Result<Lifecycle, BaselineError> {
        self.read_json(
            &snapshot_dir.join(LIFECYCLE_FILE),
            self.limits.manifest_max_bytes,
        )
    }
}

fn encode_bounded_json<T: Serialize>(value: &T, max_bytes: u64) -> Result<Vec<u8>, BaselineError> {
    let bytes = serde_json::to_vec(value)
        .map_err(|err| BaselineError::Record(format!("encode failed: {err}")))?;
    let len = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
    if len > max_bytes {
        return Err(BaselineError::Record(format!(
            "record exceeds {max_bytes} byte cap"
        )));
    }
    Ok(bytes)
}

pub(super) fn is_valid_snapshot_id(snapshot_id: &str) -> bool {
    snapshot_id
        .strip_prefix(SNAPSHOT_ID_PREFIX)
        .filter(|rest| rest.len() == SNAPSHOT_ID_RANDOM_BYTES * 2)
        .is_some_and(is_lower_hex)
}

fn is_lower_hex(text: &str) -> bool {
    text.bytes()
        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn new_snapshot_id() -> Result<String, BaselineError> {
    let mut random = [0u8; SNAPSHOT_ID_RANDOM_BYTES];
    fill_random(&mut random).map_err(|err| BaselineError::Io(format!("entropy failed: {err}")))?;
    Ok(format!("{SNAPSHOT_ID_PREFIX}{}", encode_lower_hex(&random)))
}
