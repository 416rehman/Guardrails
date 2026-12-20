// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard};

use grdr_crypto::{encode_lower_hex, fill_random};
use grdr_ports::WorkspaceSnapshotRef;
use grdr_schema::limits::WorkspaceBaselineLimits;
use serde::Serialize;
use serde::de::DeserializeOwned;

use super::blobs::{BlobDir, io_error};
use super::error::BaselineError;
use super::records::{Header, Lifecycle, Manifest};
use super::scan::{ScanScope, root_digest, scan_workspace};
use super::session_index::{RecordingSnapshot, SessionIndex};
use crate::fs_hardening::{
    atomic_write_private_in_verified_dir_with_sync, ensure_private_dir_all, read_bounded_nofollow,
    redact_path_label,
};

pub(super) const HEADER_FILE: &str = "header.json";
pub(super) const MANIFEST_FILE: &str = "manifest.json";
pub(super) const LIFECYCLE_FILE: &str = "lifecycle.json";
pub(super) const CAPTURES_DIR: &str = "captures";
pub(super) const BLOBS_DIR: &str = "blobs";
pub(super) const RESTORES_DIR: &str = "restores";
const SNAPSHOT_ID_PREFIX: &str = "wb_";
const SNAPSHOT_ID_RANDOM_BYTES: usize = 16;

/// The local store of workspace snapshots: one directory per snapshot under `dir`.
pub struct WorkspaceBaselineStore {
    pub(super) dir: PathBuf,
    pub(super) limits: WorkspaceBaselineLimits,
    pub(super) excluded: BTreeSet<String>,
    index: Mutex<SessionIndex>,
}

impl std::fmt::Debug for WorkspaceBaselineStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WorkspaceBaselineStore")
            .field("dir", &redact_path_label(&self.dir))
            .finish_non_exhaustive()
    }
}

impl WorkspaceBaselineStore {
    /// Opens (creating it if needed) the store at `dir`. A file or directory whose name is in
    /// `excluded_components` is outside every snapshot: it is neither recorded nor restored.
    pub fn open(
        dir: &Path,
        limits: WorkspaceBaselineLimits,
        excluded_components: impl IntoIterator<Item = String>,
    ) -> Result<Self, BaselineError> {
        ensure_private_dir_all(dir).map_err(BaselineError::Io)?;
        let dir = fs::canonicalize(dir).map_err(|err| io_error("resolve", dir, &err))?;
        Ok(Self {
            dir,
            limits,
            excluded: excluded_components.into_iter().collect(),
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
        let mut index = self.lock_index()?;
        self.adopt_recording(&mut index, session_id)?;
        if let Some(existing) = index.recording_id(session_id) {
            return Err(BaselineError::SessionHasSnapshot(existing.to_owned()));
        }
        let root = fs::canonicalize(root_path)
            .map_err(|_| BaselineError::Root(redact_path_label(root_path)))?;
        if !root.is_dir() || root.parent().is_none() {
            return Err(BaselineError::Root(redact_path_label(&root)));
        }
        let root_text = root
            .to_str()
            .ok_or_else(|| BaselineError::Root(redact_path_label(&root)))?
            .to_owned();
        let files = scan_workspace(&ScanScope {
            root: &root,
            excluded: &self.excluded,
            store_dir: &self.dir,
            files_max: self.limits.files_max,
        })?;
        let header = Header {
            snapshot_id: new_snapshot_id()?,
            session_id: session_id.to_owned(),
            root: root_text,
            created_at_ms: now_ms,
            file_count: u32::try_from(files.len()).unwrap_or(u32::MAX),
            root_digest_sha256: root_digest(&files),
        };
        let snapshot_dir = self.snapshot_path(&header.snapshot_id)?;
        for sub in [CAPTURES_DIR, BLOBS_DIR, RESTORES_DIR] {
            ensure_private_dir_all(&snapshot_dir.join(sub)).map_err(BaselineError::Io)?;
        }
        self.write_json(&snapshot_dir.join(MANIFEST_FILE), &Manifest { files })?;
        self.write_json(&snapshot_dir.join(HEADER_FILE), &header)?;
        self.write_json(&snapshot_dir.join(LIFECYCLE_FILE), &Lifecycle::Recording)?;
        index.insert(
            session_id,
            RecordingSnapshot {
                snapshot_id: header.snapshot_id.clone(),
                root,
                captured_files: 0,
                captured_bytes: 0,
            },
        );
        Ok(header.snapshot_ref(&Lifecycle::Recording))
    }

    /// The current record of snapshot `snapshot_id`.
    pub fn snapshot_ref(&self, snapshot_id: &str) -> Result<WorkspaceSnapshotRef, BaselineError> {
        let dir = self.snapshot_dir(snapshot_id)?;
        let header = self.read_json::<Header>(&dir.join(HEADER_FILE))?;
        Ok(header.snapshot_ref(&self.read_lifecycle(&dir)?))
    }

    pub(super) fn lock_index(&self) -> Result<MutexGuard<'_, SessionIndex>, BaselineError> {
        self.index
            .lock()
            .map_err(|_| BaselineError::Io("snapshot index lock poisoned".to_owned()))
    }

    /// Where a snapshot lives; refuses an id that is not one this store generated.
    fn snapshot_path(&self, snapshot_id: &str) -> Result<PathBuf, BaselineError> {
        let random_hex = snapshot_id
            .strip_prefix(SNAPSHOT_ID_PREFIX)
            .filter(|rest| rest.len() == SNAPSHOT_ID_RANDOM_BYTES * 2)
            .filter(|rest| is_lower_hex(rest));
        if random_hex.is_none() {
            return Err(BaselineError::Record(format!(
                "bad snapshot id {snapshot_id}"
            )));
        }
        Ok(self.dir.join(snapshot_id))
    }

    /// The directory of an existing snapshot.
    pub(super) fn snapshot_dir(&self, snapshot_id: &str) -> Result<PathBuf, BaselineError> {
        let dir = self.snapshot_path(snapshot_id)?;
        if !dir.is_dir() {
            return Err(BaselineError::Record(format!(
                "unknown snapshot {snapshot_id}"
            )));
        }
        Ok(dir)
    }

    pub(super) fn blobs(&self, snapshot_dir: &Path) -> BlobDir {
        BlobDir::new(snapshot_dir.join(BLOBS_DIR))
    }

    pub(super) fn read_json<T: DeserializeOwned>(&self, path: &Path) -> Result<T, BaselineError> {
        let max = usize::try_from(self.limits.manifest_max_bytes).unwrap_or(usize::MAX);
        let bytes = read_bounded_nofollow(path, max)
            .map_err(|err| BaselineError::Record(format!("{}: {err}", redact_path_label(path))))?;
        serde_json::from_slice(&bytes)
            .map_err(|err| BaselineError::Record(format!("{}: {err}", redact_path_label(path))))
    }

    pub(super) fn write_json<T: Serialize>(
        &self,
        path: &Path,
        value: &T,
    ) -> Result<(), BaselineError> {
        let bytes = serde_json::to_vec(value)
            .map_err(|err| BaselineError::Record(format!("encode failed: {err}")))?;
        atomic_write_private_in_verified_dir_with_sync(path, &bytes, true)
            .map_err(BaselineError::Io)
    }

    pub(super) fn read_lifecycle(&self, snapshot_dir: &Path) -> Result<Lifecycle, BaselineError> {
        self.read_json(&snapshot_dir.join(LIFECYCLE_FILE))
    }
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
