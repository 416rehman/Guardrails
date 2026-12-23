// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! The last applied runtime settings revision, kept on local disk (`20-O-3`, `D-56`). A server
//! that restarts while the relational store is unreachable starts on it instead of refusing to
//! start. The snapshot holds non-secret operator configuration fields, replaced atomically and
//! wrapped with authenticated encryption through the Keys back end (`KeyPort::root_wrap`, bound to
//! `grdr:server:runtime-settings`), so a torn, edited, cross-purpose or foreign file is refused
//! rather than trusted and no local `signing.key` is created on cluster replicas.

use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};

use grdr_model::CodedError;
use grdr_model::error::{CODE_STORE_CORRUPT, CODE_STORE_IO};
use grdr_peer_os::PeerError;
use grdr_peer_os::fs_open::{OpenNofollowAccess, open_nofollow_file};
use grdr_peer_os::local_fs::atomic_write_private_in_verified_dir;
use grdr_ports::WrappedRootSecret;
use grdr_rel_postgres::CODE_PG_UNREACHABLE;
use serde::{Deserialize, Serialize};

use super::operator_realm::RealmSource;
use super::persistence::{SnapshotKey, SnapshotOpenError};
use super::surfaces_types::{ConfigRevLifecycle, OperatorConfigSnapshot, OperatorGovernanceState};
use super::{AppState, StorageBackend};

pub(crate) const RUNTIME_SETTINGS_FILE: &str = "runtime-settings.json";
const FORMAT_VERSION: u8 = 1;
/// AWS KMS rejects direct `Encrypt` plaintexts over 4,096 bytes.
const MAX_SNAPSHOT_PLAINTEXT_BYTES: usize = 4_096;

/// The revision an operator last applied: what a restart without the relational store runs on.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct AppliedRuntimeSettings {
    pub revision_id: String,
    pub version: u64,
    pub applied_at: String,
    pub config: OperatorConfigSnapshot,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Envelope {
    format: u8,
    wrapped: WrappedRootSecret,
}

/// The snapshot file of one state directory, and the revision it holds, so that recording the
/// revision already on disk writes nothing.
pub(crate) struct RuntimeSnapshotFile {
    path: PathBuf,
    snapshot_key: SnapshotKey,
    max_bytes: u64,
    written: Mutex<Option<AppliedRuntimeSettings>>,
}

/// The revision a server runs on after it started without the relational store, and why.
pub(crate) struct ResumedFromSnapshot {
    pub settings: AppliedRuntimeSettings,
    pub store_error: CodedError,
}

/// Where a server records its applied revision. Only the cluster profiles keep one: the
/// embedded profile has no relational store to lose.
#[derive(Clone)]
pub(crate) enum RuntimeSnapshots {
    Off,
    Local(Arc<RuntimeSnapshotFile>),
}

impl AppState {
    /// The revision this server runs on while it has no relational store.
    pub(crate) fn snapshot_only_revision(&self) -> Option<&str> {
        match self.operator_realm.source() {
            RealmSource::SharedStore => None,
            RealmSource::LocalSnapshot { revision_id } => Some(revision_id),
        }
    }
}

impl AppliedRuntimeSettings {
    /// The applied revision of a governance record, if it has one.
    pub(crate) fn of(governance: &OperatorGovernanceState) -> Option<Self> {
        let applied = governance
            .revisions
            .iter()
            .find(|revision| revision.state == ConfigRevLifecycle::Applied)?;
        Some(Self {
            revision_id: applied.revision_id.clone(),
            version: applied.version,
            applied_at: applied.applied_at.clone().unwrap_or_default(),
            config: applied.config.clone(),
        })
    }
}

impl RuntimeSnapshots {
    pub(in crate::store) fn for_backend(
        backend: &StorageBackend,
        keys_config: Option<&str>,
        snapshot_key: Option<SnapshotKey>,
        max_bytes: u64,
    ) -> Self {
        match backend {
            StorageBackend::Ha { state_dir, .. }
            | StorageBackend::Distributed { state_dir, .. } => {
                let key = snapshot_key
                    .unwrap_or_else(|| SnapshotKey::for_backend(state_dir, keys_config));
                Self::Local(Arc::new(RuntimeSnapshotFile::new(
                    state_dir, key, max_bytes,
                )))
            }
            StorageBackend::Memory | StorageBackend::Disk(_) => Self::Off,
        }
    }

    pub(crate) fn load(&self) -> Result<Option<AppliedRuntimeSettings>, CodedError> {
        match self {
            Self::Off => Ok(None),
            Self::Local(file) => file.load(),
        }
    }

    /// What a start does when the relational store cannot be reached: it runs on the saved
    /// revision. Any other failure, an unreadable snapshot and a server that never saved one
    /// included, stops the start with the store's own error.
    pub(crate) fn resume_without_store(
        &self,
        store_error: CodedError,
    ) -> Result<ResumedFromSnapshot, CodedError> {
        if store_error.code != CODE_PG_UNREACHABLE {
            return Err(store_error);
        }
        match self.load() {
            Ok(Some(settings)) => {
                tracing::warn!(
                    code = %store_error.code,
                    revision = %settings.revision_id,
                    "the relational store is unreachable; running on the last applied runtime settings revision"
                );
                Ok(ResumedFromSnapshot {
                    settings,
                    store_error,
                })
            }
            Ok(None) => Err(store_error),
            Err(snapshot_error) => {
                tracing::error!(
                    code = %snapshot_error.code,
                    "the local runtime settings snapshot cannot be used"
                );
                Err(snapshot_error)
            }
        }
    }

    /// Keeps the applied revision of `governance` on disk. A write that fails leaves the previous
    /// snapshot in place and is logged: the revision is applied either way, and a restart
    /// without the store would then run on the older one.
    pub(crate) fn record(&self, governance: &OperatorGovernanceState) {
        let Self::Local(file) = self else {
            return;
        };
        let Some(applied) = AppliedRuntimeSettings::of(governance) else {
            return;
        };
        log_record_result(&applied.revision_id, file.record(&applied));
    }

    /// Records the applied revision on a blocking thread so async callers never stall on disk I/O.
    pub(crate) async fn record_async(&self, governance: &OperatorGovernanceState) {
        let Self::Local(file) = self else {
            return;
        };
        let Some(applied) = AppliedRuntimeSettings::of(governance) else {
            return;
        };
        let file = Arc::clone(file);
        let revision_id = applied.revision_id.clone();
        match tokio::task::spawn_blocking(move || file.record(&applied)).await {
            Ok(result) => log_record_result(&revision_id, result),
            Err(err) => tracing::error!(
                error = %err,
                revision = %revision_id,
                "the local runtime settings snapshot write task failed"
            ),
        }
    }
}

impl RuntimeSnapshotFile {
    fn new(state_dir: &Path, snapshot_key: SnapshotKey, max_bytes: u64) -> Self {
        Self {
            path: state_dir.join(RUNTIME_SETTINGS_FILE),
            snapshot_key,
            max_bytes,
            written: Mutex::new(None),
        }
    }

    fn load(&self) -> Result<Option<AppliedRuntimeSettings>, CodedError> {
        let Some(raw) = self.read_bounded()? else {
            return Ok(None);
        };
        let envelope: Envelope = serde_json::from_slice(&raw).map_err(|_| self.corrupt())?;
        if envelope.format != FORMAT_VERSION {
            return Err(self.corrupt());
        }
        let applied: AppliedRuntimeSettings = self
            .snapshot_key
            .open_json(&envelope.wrapped)
            .map_err(|err| match err {
                SnapshotOpenError::Corrupt => self.corrupt(),
                SnapshotOpenError::Other(coded) => coded,
            })?;
        if applied.revision_id.is_empty()
            || applied.config.revision_id != applied.revision_id
            || applied.config.version != applied.version
            || applied.applied_at.parse::<jiff::Timestamp>().is_err()
        {
            return Err(self.corrupt());
        }
        Ok(Some(applied))
    }

    // Explicit rollbacks can apply a lower revision version, so record tracks the active revision
    // rather than rejecting version decreases.
    fn record(&self, applied: &AppliedRuntimeSettings) -> Result<(), CodedError> {
        let mut written = self.written.lock().unwrap_or_else(PoisonError::into_inner);
        if written.as_ref() == Some(applied) && self.path.exists() {
            return Ok(());
        }
        let payload = serde_json::to_vec(applied).map_err(|err| self.io(&err.to_string()))?;
        if payload.len() > MAX_SNAPSHOT_PLAINTEXT_BYTES {
            return Err(self.io(&format!(
                "snapshot payload ({} bytes) exceeds {MAX_SNAPSHOT_PLAINTEXT_BYTES}-byte limit",
                payload.len()
            )));
        }
        let wrapped = self.snapshot_key.seal(&payload)?;
        let envelope = Envelope {
            format: FORMAT_VERSION,
            wrapped,
        };
        let bytes = serde_json::to_vec(&envelope).map_err(|err| self.io(&err.to_string()))?;
        if u64::try_from(bytes.len()).is_ok_and(|len| len > self.max_bytes) {
            return Err(self.io(&format!(
                "snapshot envelope ({} bytes) exceeds {}-byte limit",
                bytes.len(),
                self.max_bytes
            )));
        }
        atomic_write_private_in_verified_dir(&self.path, &bytes).map_err(|err| self.io(&err))?;
        *written = Some(applied.clone());
        Ok(())
    }

    fn read_bounded(&self) -> Result<Option<Vec<u8>>, CodedError> {
        let file = match open_nofollow_file(&self.path, OpenNofollowAccess::ReadOnly, 0) {
            Ok(file) => file,
            Err(PeerError::PathNotFound(_)) => return Ok(None),
            Err(err) => return Err(self.io(&err.to_string())),
        };
        let mut raw = Vec::new();
        file.take(self.max_bytes.saturating_add(1))
            .read_to_end(&mut raw)
            .map_err(|err| self.io(&err.to_string()))?;
        if u64::try_from(raw.len()).is_ok_and(|len| len > self.max_bytes) {
            return Err(self.corrupt());
        }
        Ok(Some(raw))
    }

    fn io(&self, detail: &str) -> CodedError {
        CodedError::new(
            CODE_STORE_IO,
            format!(
                "The runtime settings snapshot {} could not be used: {detail}",
                self.path.display()
            ),
            "Check that the state directory is writable by the server account.",
        )
    }

    fn corrupt(&self) -> CodedError {
        CodedError::new(
            CODE_STORE_CORRUPT,
            format!(
                "The runtime settings snapshot {} is damaged, edited or from another server.",
                self.path.display()
            ),
            "Delete the file; the server writes a new one from the relational store.",
        )
    }
}

fn log_record_result(revision_id: &str, result: Result<(), CodedError>) {
    if let Err(err) = result {
        tracing::error!(
            code = %err.code,
            revision = %revision_id,
            "the applied runtime settings revision could not be saved locally"
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::surfaces_types::OperatorRevisionRecord;

    fn config(version: u64) -> OperatorConfigSnapshot {
        OperatorConfigSnapshot {
            revision_id: format!("cfg-rev-{version}"),
            version,
            capture_level: "redacted_arguments".to_owned(),
            privacy_profile: "standard".to_owned(),
            retention_preset: "default".to_owned(),
            hot_days: 30,
            activity_days: 90,
            decision_days: 365,
            audit_days: 365,
            otlp_enabled: false,
            release_channel: "stable".to_owned(),
            summary: "test".to_owned(),
        }
    }

    fn governance(applied_version: u64) -> OperatorGovernanceState {
        let revision = |version: u64, state| OperatorRevisionRecord {
            revision_id: format!("cfg-rev-{version}"),
            version,
            state,
            author: "op".to_owned(),
            summary: "test".to_owned(),
            created_at: "2026-01-01T00:00:00Z".to_owned(),
            applied_at: Some("2026-01-02T00:00:00Z".to_owned()),
            previous_revision_id: None,
            apply_deadline_at: None,
            diff_lines: Vec::new(),
            config: config(version),
        };
        OperatorGovernanceState {
            current: config(applied_version),
            revisions: vec![
                revision(
                    applied_version.saturating_add(1),
                    ConfigRevLifecycle::Validated,
                ),
                revision(applied_version, ConfigRevLifecycle::Applied),
                revision(1, ConfigRevLifecycle::Superseded),
            ],
            target_upgrade_version: "0.1.0".to_owned(),
            targets: Vec::new(),
            drills: Vec::new(),
        }
    }

    fn scratch(name: &str) -> PathBuf {
        let dir = crate::boot_config::private_test_base_dir().join(format!(
            "grdr-runtime-snapshot-{name}-{}",
            std::process::id()
        ));
        crate::boot_config::create_private_scratch_dir(&dir);
        dir
    }

    fn keys_config(dir: &Path, root_name: &str) -> String {
        serde_json::json!({
            "backend": "local",
            "key_file": dir.join(root_name).display().to_string(),
        })
        .to_string()
    }

    fn file(dir: &Path, root_name: &str) -> RuntimeSnapshotFile {
        let config = keys_config(dir, root_name);
        RuntimeSnapshotFile::new(dir, SnapshotKey::for_backend(dir, Some(&config)), 65_536)
    }

    fn flip_ciphertext(dir: &Path) {
        let path = dir.join(RUNTIME_SETTINGS_FILE);
        let mut envelope: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        let ct = envelope["wrapped"]["ciphertext"]
            .as_str()
            .unwrap()
            .to_owned();
        let mut bytes = ct.into_bytes();
        let last = bytes.len() - 1;
        bytes[last] = if bytes[last] == b'A' { b'B' } else { b'A' };
        envelope["wrapped"]["ciphertext"] =
            serde_json::Value::String(String::from_utf8(bytes).unwrap());
        std::fs::write(&path, serde_json::to_vec(&envelope).unwrap()).unwrap();
    }

    #[test]
    fn the_applied_revision_round_trips_and_other_states_are_not_saved() {
        let dir = scratch("round-trip");
        let snapshot = file(&dir, "root.key");
        assert_eq!(snapshot.load().unwrap(), None);
        assert!(!dir.join("root.key").exists());
        let applied = AppliedRuntimeSettings::of(&governance(2)).unwrap();
        assert_eq!(applied.revision_id, "cfg-rev-2");
        snapshot.record(&applied).unwrap();
        let raw = std::fs::read_to_string(dir.join(RUNTIME_SETTINGS_FILE)).unwrap();
        assert!(!raw.contains("redacted_arguments"));
        assert_eq!(snapshot.load().unwrap(), Some(applied));
        let mut no_applied = governance(2);
        no_applied
            .revisions
            .retain(|r| r.state != ConfigRevLifecycle::Applied);
        assert_eq!(AppliedRuntimeSettings::of(&no_applied), None);
    }

    #[test]
    fn an_edited_file_is_refused() {
        let dir = scratch("edited");
        let snapshot = file(&dir, "root.key");
        snapshot
            .record(&AppliedRuntimeSettings::of(&governance(2)).unwrap())
            .unwrap();
        flip_ciphertext(&dir);
        assert_eq!(
            file(&dir, "root.key").load().unwrap_err().code,
            CODE_STORE_CORRUPT
        );
    }

    #[test]
    fn a_file_wrapped_by_another_root_key_is_refused() {
        let dir = scratch("foreign");
        file(&dir, "root-a.key")
            .record(&AppliedRuntimeSettings::of(&governance(2)).unwrap())
            .unwrap();
        let other = file(&dir, "root-b.key");
        other.snapshot_key.init_port_for_test().unwrap();
        assert_eq!(other.load().unwrap_err().code, CODE_STORE_CORRUPT);
    }

    #[test]
    fn a_cross_purpose_wrapped_blob_is_refused() {
        let dir = scratch("cross-purpose");
        let config = keys_config(&dir, "root.key");
        let key = SnapshotKey::for_backend(&dir, Some(&config));
        let applied = AppliedRuntimeSettings::of(&governance(2)).unwrap();
        let payload = serde_json::to_vec(&applied).unwrap();
        let wrong_binding = grdr_ports::RootBinding {
            organisation: "grdr:server:signing-key",
            kek_version: 1,
        };
        let wrapped = key.seal_with_binding(&wrong_binding, &payload).unwrap();
        let envelope = Envelope {
            format: FORMAT_VERSION,
            wrapped,
        };
        std::fs::write(
            dir.join(RUNTIME_SETTINGS_FILE),
            serde_json::to_vec(&envelope).unwrap(),
        )
        .unwrap();
        assert_eq!(
            file(&dir, "root.key").load().unwrap_err().code,
            CODE_STORE_CORRUPT
        );
    }

    #[test]
    fn a_legacy_or_wrong_version_envelope_is_refused() {
        let dir = scratch("version");
        let snapshot = file(&dir, "root.key");
        snapshot
            .record(&AppliedRuntimeSettings::of(&governance(2)).unwrap())
            .unwrap();
        let mut wrong_ver: serde_json::Value =
            serde_json::from_slice(&std::fs::read(dir.join(RUNTIME_SETTINGS_FILE)).unwrap())
                .unwrap();
        wrong_ver["format"] = serde_json::json!(2);
        std::fs::write(
            dir.join(RUNTIME_SETTINGS_FILE),
            serde_json::to_vec(&wrong_ver).unwrap(),
        )
        .unwrap();
        assert_eq!(
            file(&dir, "root.key").load().unwrap_err().code,
            CODE_STORE_CORRUPT
        );

        let legacy = serde_json::json!({
            "format": 1,
            "key_id": "k1",
            "payload": "{}",
            "signature": "sig",
        });
        std::fs::write(
            dir.join(RUNTIME_SETTINGS_FILE),
            serde_json::to_vec(&legacy).unwrap(),
        )
        .unwrap();
        assert_eq!(
            file(&dir, "root.key").load().unwrap_err().code,
            CODE_STORE_CORRUPT
        );
    }

    #[test]
    fn a_missing_root_key_fails_closed_without_creating_one() {
        let dir = scratch("missing-root");
        file(&dir, "root.key")
            .record(&AppliedRuntimeSettings::of(&governance(2)).unwrap())
            .unwrap();
        let root_path = dir.join("root.key");
        std::fs::remove_file(&root_path).unwrap();
        assert!(file(&dir, "root.key").load().is_err());
        assert!(!root_path.exists());
    }

    #[test]
    fn a_truncated_or_oversized_file_is_refused() {
        let dir = scratch("truncated");
        let snapshot = file(&dir, "root.key");
        snapshot
            .record(&AppliedRuntimeSettings::of(&governance(2)).unwrap())
            .unwrap();
        let bytes = std::fs::read(dir.join(RUNTIME_SETTINGS_FILE)).unwrap();
        let half = bytes.len() / 2;
        std::fs::write(dir.join(RUNTIME_SETTINGS_FILE), &bytes[..half]).unwrap();
        assert_eq!(snapshot.load().unwrap_err().code, CODE_STORE_CORRUPT);
        std::fs::write(dir.join(RUNTIME_SETTINGS_FILE), &bytes).unwrap();
        let config = keys_config(&dir, "root.key");
        let small =
            RuntimeSnapshotFile::new(&dir, SnapshotKey::for_backend(&dir, Some(&config)), 16);
        assert_eq!(small.load().unwrap_err().code, CODE_STORE_CORRUPT);
    }

    #[test]
    fn recording_recreates_a_missing_file_and_skips_rewriting_an_existing_one() {
        let dir = scratch("idempotent");
        let snapshot = file(&dir, "root.key");
        let path = dir.join(RUNTIME_SETTINGS_FILE);
        let applied = AppliedRuntimeSettings::of(&governance(2)).unwrap();
        snapshot.record(&applied).unwrap();
        let older =
            std::time::SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(1_000_000_000);
        std::fs::File::options()
            .write(true)
            .open(&path)
            .unwrap()
            .set_modified(older)
            .unwrap();
        snapshot.record(&applied).unwrap();
        assert_eq!(std::fs::metadata(&path).unwrap().modified().unwrap(), older);
        std::fs::remove_file(&path).unwrap();
        snapshot.record(&applied).unwrap();
        assert_eq!(snapshot.load().unwrap(), Some(applied));
        let next = AppliedRuntimeSettings::of(&governance(3)).unwrap();
        snapshot.record(&next).unwrap();
        assert_eq!(snapshot.load().unwrap(), Some(next));
    }

    #[test]
    fn a_wrapped_snapshot_with_mismatched_fields_is_refused() {
        let dir = scratch("inconsistent");
        let snapshot = file(&dir, "root.key");
        let mut bad = AppliedRuntimeSettings::of(&governance(2)).unwrap();
        bad.config.revision_id = "cfg-rev-99".to_owned();
        snapshot.record(&bad).unwrap();
        assert_eq!(snapshot.load().unwrap_err().code, CODE_STORE_CORRUPT);

        let mut bad_ver = AppliedRuntimeSettings::of(&governance(2)).unwrap();
        bad_ver.config.version = 99;
        snapshot.record(&bad_ver).unwrap();
        assert_eq!(snapshot.load().unwrap_err().code, CODE_STORE_CORRUPT);

        let mut bad_ts = AppliedRuntimeSettings::of(&governance(2)).unwrap();
        bad_ts.applied_at = "not-a-timestamp".to_owned();
        snapshot.record(&bad_ts).unwrap();
        assert_eq!(snapshot.load().unwrap_err().code, CODE_STORE_CORRUPT);
    }

    #[test]
    fn an_oversized_payload_or_envelope_is_refused_before_writing() {
        let dir = scratch("oversized-write");
        let snapshot = file(&dir, "root.key");
        let mut big = AppliedRuntimeSettings::of(&governance(2)).unwrap();
        big.config.summary = "x".repeat(MAX_SNAPSHOT_PLAINTEXT_BYTES);
        let err = snapshot.record(&big).unwrap_err();
        assert_eq!(err.code, CODE_STORE_IO);
        assert!(!dir.join(RUNTIME_SETTINGS_FILE).exists());
        assert!(!dir.join("root.key").exists());

        let config = keys_config(&dir, "root.key");
        let small =
            RuntimeSnapshotFile::new(&dir, SnapshotKey::for_backend(&dir, Some(&config)), 16);
        let normal = AppliedRuntimeSettings::of(&governance(2)).unwrap();
        let err = small.record(&normal).unwrap_err();
        assert_eq!(err.code, CODE_STORE_IO);
        assert!(!dir.join(RUNTIME_SETTINGS_FILE).exists());
    }

    #[test]
    fn only_the_cluster_profiles_keep_a_snapshot() {
        let off = RuntimeSnapshots::for_backend(&StorageBackend::Memory, None, None, 65_536);
        assert!(matches!(off, RuntimeSnapshots::Off));
        let ha = StorageBackend::Ha {
            postgres_dsn: grdr_crypto::Zeroizing::new(String::new()),
            operator_postgres_dsn: grdr_crypto::Zeroizing::new(String::new()),
            lake: grdr_server_config::ClusterLake::Dir(PathBuf::from("objects")),
            state_dir: PathBuf::from("state"),
        };
        assert!(matches!(
            RuntimeSnapshots::for_backend(&ha, None, None, 65_536),
            RuntimeSnapshots::Local(_)
        ));
    }
}
