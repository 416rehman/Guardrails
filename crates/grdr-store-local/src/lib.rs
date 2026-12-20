// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

pub mod activity_local;
pub mod checkpoint;
pub mod crc32c;
pub mod daemon_codecs;
pub mod fs_hardening;
mod principal_records;
pub mod recorder;
mod recorder_activity;
mod recorder_retention;
pub mod session_spill;
mod snapshot_hwm;
pub mod snapshot_seal;
pub mod spool;
pub mod spool_io;
mod spool_recover;
mod sqlite_open;
pub mod zstd_frame;

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use grdr_crypto::{SigningKeypair, load_or_create_keypair};
use grdr_model::error::{CODE_STORE_CORRUPT, CODE_STORE_IO};
use grdr_model::{
    ActionAttempt, CodedError, DecisionReceipt, Grant, KillSwitchState, PolicyPack, TrustedKeyInfo,
    Verdict,
};
use grdr_ports::{PORT_SNAPSHOT_VERSION, PortSnapshot, StorePort};
use serde::{Deserialize, Serialize};

use crate::fs_hardening::{
    atomic_write_private, ensure_private_dir_all, ensure_verified_parent_dir,
    open_nofollow_append_create, read_bounded_nofollow, redact_path_label,
};
pub use crate::principal_records::{
    StoredContainment, StoredPrincipal, StoredReceiptOwner, StoredSessionOwner,
};
pub use crate::snapshot_seal::{
    CODE_STORE_MISSING_SEAL, CODE_STORE_ROLLBACK, CODE_STORE_SEAL_INVALID, PersistedSnapshotState,
    SnapshotSealConfig, persisted_snapshot_state,
};

/// The version the store writes. Version 3 introduces AEAD sealing and high-water mark generation binding.
pub const SNAPSHOT_SCHEMA_VERSION: u32 = 3;
const SNAPSHOT_FILE: &str = "state.json";
const DEFAULT_SNAPSHOT_HWM_FILE: &str = "snapshot-hwm.sig";
const DEFAULT_SNAPSHOT_AEAD_DOMAIN: &str = "grdr.local.snapshot.default-aead.v1";
const EPOCH_FILE: &str = "store.epoch";
const SIGNING_KEY_FILE: &str = "signing.key";
const RECEIPT_WAL_FILE: &str = "receipts.wal.jsonl";
const MAX_WAL_BYTES: usize = 32 * 1024 * 1024;
const MAX_EPOCH_BYTES: usize = 128;

#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error("GRDR-LSTORE-0001: local store I/O failed at {path}: {detail}")]
    Io { path: String, detail: String },
    #[error("GRDR-LSTORE-0002: local store JSON codec failed: {0}")]
    Codec(String),
    #[error("GRDR-LSTORE-0003: local store key initialization failed: {0}")]
    Key(String),
    #[error("GRDR-LSTORE-0017: local store snapshot seal invalid: {0}")]
    SealInvalid(String),
    #[error("GRDR-LSTORE-0018: local store snapshot missing required seal: {0}")]
    MissingSeal(String),
    #[error("GRDR-LSTORE-0019: local store snapshot rollback refused: {0}")]
    Rollback(String),
}

/// A key an operator pinned, by id. The daemon keeps the set so that a key pinned once and no
/// longer pinned is removed at the next start, whatever it was trusted for.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OperatorPin {
    pub key_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredApprovalStreak {
    pub count: u32,
    pub updated_at_unix_s: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PersistedDaemonSnapshot {
    pub schema_version: u32,
    pub device_id: String,
    pub hostname: String,
    pub packs: Vec<PolicyPack>,
    pub grants: Vec<Grant>,
    #[serde(default)]
    pub approvals: Vec<StoredLocalApproval>,
    #[serde(default)]
    pub approval_streaks: BTreeMap<String, StoredApprovalStreak>,
    #[serde(default)]
    pub revoked_grant_ids: Vec<String>,
    pub trusted_keys: Vec<TrustedKeyInfo>,
    #[serde(default)]
    pub operator_pins: Vec<OperatorPin>,
    pub kill_switch: KillSwitchState,
    pub attempts: Vec<ActionAttempt>,
    pub receipts: Vec<DecisionReceipt>,
    pub pending_attempts: Vec<ActionAttempt>,
    pub pending_receipts: Vec<DecisionReceipt>,
    /// Server time of the newest accepted check-in reply, kept so a restart cannot replay older ones.
    #[serde(default)]
    pub last_checkin_server_s: Option<i64>,
    /// The local principal each agent session belongs to.
    #[serde(default)]
    pub session_owners: Vec<StoredSessionOwner>,
    /// The local principal each recent Receipt belongs to.
    #[serde(default)]
    pub receipt_owners: Vec<StoredReceiptOwner>,
    /// Id of the last `grdr-daemon --reset-state` request carried out, so it cannot be replayed.
    #[serde(default)]
    pub last_state_reset_id: Option<String>,
    /// Server-delivered signed organisation intel packs for offline continuity.
    #[serde(default)]
    pub org_intel_packs: Vec<grdr_model::SignedOrgIntelPack>,
    /// Persisted highest accepted version and signer role per organisation intel pack id.
    #[serde(default)]
    pub org_intel_watermarks: BTreeMap<String, grdr_model::OrgIntelWatermark>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StoredLocalApproval {
    #[serde(serialize_with = "serialize_approval_without_owner_view")]
    pub approval: grdr_model::LocalApproval,
    /// Who queued the request, account and containment.
    pub owner: StoredPrincipal,
    pub policy_context: Option<String>,
    pub target_fingerprint: String,
}

/// Omit the view-only `requested_by` field so `owner.containment` remains the single stored fact.
fn serialize_approval_without_owner_view<S: serde::Serializer>(
    approval: &grdr_model::LocalApproval,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    let mut value = serde_json::to_value(approval).map_err(serde::ser::Error::custom)?;
    if let Some(map) = value.as_object_mut() {
        map.remove("requested_by");
    }
    value.serialize(serializer)
}

#[derive(Debug, Clone)]
pub struct LocalStore {
    root_dir: PathBuf,
    seal: Option<SnapshotSealConfig>,
    snapshot_generation: Arc<AtomicU64>,
    snapshot_lineage: Arc<Mutex<Option<String>>>,
}

impl StoreError {
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::Io { .. } => "GRDR-LSTORE-0001",
            Self::Codec(_) => "GRDR-LSTORE-0002",
            Self::Key(_) => "GRDR-LSTORE-0003",
            Self::SealInvalid(_) => CODE_STORE_SEAL_INVALID,
            Self::MissingSeal(_) => CODE_STORE_MISSING_SEAL,
            Self::Rollback(_) => CODE_STORE_ROLLBACK,
        }
    }
}

impl LocalStore {
    pub fn open(root_dir: PathBuf) -> Result<Self, StoreError> {
        ensure_private_dir_all(&root_dir).map_err(|detail| StoreError::Io {
            path: redact_path_label(&root_dir),
            detail,
        })?;
        Ok(Self {
            root_dir,
            seal: None,
            snapshot_generation: Arc::new(AtomicU64::new(0)),
            snapshot_lineage: Arc::new(Mutex::new(None)),
        })
    }

    pub fn open_sealed(root_dir: PathBuf, seal: SnapshotSealConfig) -> Result<Self, StoreError> {
        if !seal.read_only {
            ensure_private_dir_all(&root_dir).map_err(|detail| StoreError::Io {
                path: redact_path_label(&root_dir),
                detail,
            })?;
            if let Some(hwm_parent) = seal.hwm_path.parent()
                && !hwm_parent.as_os_str().is_empty()
            {
                ensure_verified_parent_dir(hwm_parent).map_err(|detail| StoreError::Io {
                    path: redact_path_label(hwm_parent),
                    detail,
                })?;
            }
        }
        Ok(Self {
            root_dir,
            seal: Some(seal),
            snapshot_generation: Arc::new(AtomicU64::new(0)),
            snapshot_lineage: Arc::new(Mutex::new(None)),
        })
    }

    /// Clears the in-memory lineage so the next save in an unmarked store starts a new lineage.
    pub fn reset_snapshot_lineage(&self) -> Result<(), StoreError> {
        *self
            .snapshot_lineage
            .lock()
            .map_err(|_| StoreError::Codec("snapshot lineage lock poisoned".to_owned()))? = None;
        Ok(())
    }

    #[must_use]
    pub fn snapshot_generation(&self) -> u64 {
        self.snapshot_generation.load(Ordering::Acquire)
    }

    fn resolve_seal_config(&self) -> Result<SnapshotSealConfig, StoreError> {
        if let Some(cfg) = &self.seal {
            return Ok(cfg.clone());
        }
        let signing_key = self.load_or_create_signing_key()?;
        let sealing_key = signing_key.derive_aead_key(DEFAULT_SNAPSHOT_AEAD_DOMAIN);
        Ok(SnapshotSealConfig {
            sealing_key: Some(sealing_key),
            signing_key,
            hwm_path: self.root_dir.join(DEFAULT_SNAPSHOT_HWM_FILE),
            read_only: false,
        })
    }

    #[must_use]
    pub fn root_dir(&self) -> &Path {
        &self.root_dir
    }

    pub fn load_or_create_signing_key(&self) -> Result<SigningKeypair, StoreError> {
        load_or_create_keypair(&self.root_dir.join(SIGNING_KEY_FILE))
            .map_err(|e| StoreError::Key(e.to_string()))
    }

    pub fn current_epoch(&self) -> Result<u64, StoreError> {
        let path = self.root_dir.join(EPOCH_FILE);
        let raw = match read_bounded_nofollow(&path, MAX_EPOCH_BYTES) {
            Ok(bytes) => bytes,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(0),
            Err(err) => {
                return Err(StoreError::Io {
                    path: redact_path_label(&path),
                    detail: err.to_string(),
                });
            }
        };
        let text = std::str::from_utf8(&raw)
            .map_err(|e| StoreError::Codec(format!("invalid epoch UTF-8: {e}")))?;
        text.trim()
            .parse::<u64>()
            .map_err(|e| StoreError::Codec(format!("corrupt store epoch counter: {e}")))
    }

    pub fn advance_epoch(&self) -> Result<u64, StoreError> {
        let next = self
            .current_epoch()?
            .checked_add(1)
            .ok_or_else(|| StoreError::Codec("epoch counter overflow".to_string()))?;
        self.write_epoch(next)?;
        Ok(next)
    }

    /// Raises the epoch counter to `floor` when it is lower; never lowers it.
    pub fn raise_epoch_to(&self, floor: u64) -> Result<u64, StoreError> {
        let current = self.current_epoch()?;
        if current >= floor {
            return Ok(current);
        }
        self.write_epoch(floor)?;
        Ok(floor)
    }

    fn write_epoch(&self, value: u64) -> Result<(), StoreError> {
        let path = self.root_dir.join(EPOCH_FILE);
        atomic_write_private(&path, format!("{value}\n").as_bytes()).map_err(|detail| {
            StoreError::Io {
                path: redact_path_label(&path),
                detail,
            }
        })
    }

    pub fn load_snapshot(&self) -> Result<Option<PersistedDaemonSnapshot>, StoreError> {
        let path = self.root_dir.join(SNAPSHOT_FILE);
        let cfg = self.resolve_seal_config()?;
        snapshot_seal::load_and_verify_snapshot(
            &path,
            &cfg,
            &self.snapshot_generation,
            &self.snapshot_lineage,
        )
    }

    pub fn save_snapshot(&self, snapshot: &PersistedDaemonSnapshot) -> Result<(), StoreError> {
        let path = self.root_dir.join(SNAPSHOT_FILE);
        let cfg = self.resolve_seal_config()?;
        snapshot_seal::save_sealed_snapshot(
            &path,
            snapshot,
            &cfg,
            &self.snapshot_generation,
            &self.snapshot_lineage,
        )
    }

    /// Raises the next snapshot generation above any the snapshot and mark at these paths may
    /// hold, so state started over under the same keys never reuses a generation of the old one.
    pub fn raise_snapshot_generation_floor(
        &self,
        snapshot_path: &Path,
        hwm_path: &Path,
    ) -> Result<u64, StoreError> {
        let cfg = self.resolve_seal_config()?;
        snapshot_seal::raise_generation_floor(
            snapshot_path,
            hwm_path,
            &cfg,
            &self.snapshot_generation,
        )
    }

    pub fn append_receipt_wal(&self, receipt: &DecisionReceipt) -> Result<(), StoreError> {
        let wal_path = self.root_dir.join(RECEIPT_WAL_FILE);
        let mut line =
            serde_json::to_string(receipt).map_err(|e| StoreError::Codec(e.to_string()))?;
        line.push('\n');
        let line_len = u64::try_from(line.len()).unwrap_or(u64::MAX);
        let mut file = open_nofollow_append_create(&wal_path).map_err(|e| StoreError::Io {
            path: redact_path_label(&wal_path),
            detail: e.to_string(),
        })?;
        let current_len = file
            .metadata()
            .map_err(|e| StoreError::Io {
                path: redact_path_label(&wal_path),
                detail: e.to_string(),
            })?
            .len();
        let next_len = current_len.saturating_add(line_len);
        if next_len > u64::try_from(MAX_WAL_BYTES).unwrap_or(u64::MAX) {
            return Err(StoreError::Io {
                path: redact_path_label(&wal_path),
                detail: "receipt WAL exceeded maximum size cap".to_string(),
            });
        }
        file.write_all(line.as_bytes())
            .map_err(|e| StoreError::Io {
                path: redact_path_label(&wal_path),
                detail: e.to_string(),
            })?;
        if receipt.verdict != Verdict::Allow {
            file.sync_all().map_err(|e| StoreError::Io {
                path: redact_path_label(&wal_path),
                detail: e.to_string(),
            })?;
        }
        Ok(())
    }

    pub fn read_receipt_wal(&self) -> Result<Vec<DecisionReceipt>, StoreError> {
        let wal_path = self.root_dir.join(RECEIPT_WAL_FILE);
        let raw = match read_bounded_nofollow(&wal_path, MAX_WAL_BYTES) {
            Ok(bytes) => bytes,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(err) => {
                return Err(StoreError::Io {
                    path: redact_path_label(&wal_path),
                    detail: err.to_string(),
                });
            }
        };
        let reader = BufReader::new(std::io::Cursor::new(raw));
        let mut out = Vec::new();
        for line_res in reader.lines() {
            let line = line_res.map_err(|e| StoreError::Io {
                path: redact_path_label(&wal_path),
                detail: e.to_string(),
            })?;
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let receipt: DecisionReceipt =
                serde_json::from_str(trimmed).map_err(|e| StoreError::Codec(e.to_string()))?;
            out.push(receipt);
        }
        Ok(out)
    }
}

impl From<StoreError> for CodedError {
    fn from(err: StoreError) -> Self {
        match err {
            StoreError::Codec(detail) => CodedError::new(
                CODE_STORE_CORRUPT,
                detail,
                "Check or remove corrupted store JSON state.",
            ),
            StoreError::Io { path, detail } => CodedError::new(
                CODE_STORE_IO,
                format!("{path}: {detail}"),
                "Verify directory permissions in daemon data dir.",
            ),
            StoreError::Key(detail) => CodedError::new(
                CODE_STORE_IO,
                detail,
                "Verify signing key permissions in daemon data dir.",
            ),
            StoreError::SealInvalid(detail) => CodedError::new(
                CODE_STORE_SEAL_INVALID,
                detail,
                "Snapshot seal verification failed; restore valid sealed state or recover safely.",
            ),
            StoreError::MissingSeal(detail) => CodedError::new(
                CODE_STORE_MISSING_SEAL,
                detail,
                "Unsealed snapshot refused; restore sealed state or re-initialize store.",
            ),
            StoreError::Rollback(detail) => CodedError::new(
                CODE_STORE_ROLLBACK,
                detail,
                "Older snapshot rollback refused against high-water mark.",
            ),
        }
    }
}

impl From<&PortSnapshot> for PersistedDaemonSnapshot {
    fn from(s: &PortSnapshot) -> Self {
        Self {
            schema_version: SNAPSHOT_SCHEMA_VERSION,
            device_id: s.device_id.clone(),
            hostname: s.hostname.clone(),
            packs: s.packs.clone(),
            grants: s.grants.clone(),
            approvals: Vec::new(),
            approval_streaks: BTreeMap::new(),
            revoked_grant_ids: Vec::new(),
            trusted_keys: s.trusted_keys.clone(),
            operator_pins: Vec::new(),
            kill_switch: s.kill_switch.clone(),
            attempts: s.attempts.clone(),
            receipts: s.receipts.clone(),
            pending_attempts: s.pending_attempts.clone(),
            pending_receipts: s.pending_receipts.clone(),
            session_owners: Vec::new(),
            receipt_owners: Vec::new(),
            last_checkin_server_s: None,
            last_state_reset_id: None,
            org_intel_packs: Vec::new(),
            org_intel_watermarks: BTreeMap::new(),
        }
    }
}

impl From<PersistedDaemonSnapshot> for PortSnapshot {
    fn from(s: PersistedDaemonSnapshot) -> Self {
        Self {
            schema_version: PORT_SNAPSHOT_VERSION,
            device_id: s.device_id,
            hostname: s.hostname,
            packs: s.packs,
            grants: s.grants,
            trusted_keys: s.trusted_keys,
            kill_switch: s.kill_switch,
            attempts: s.attempts,
            receipts: s.receipts,
            pending_attempts: s.pending_attempts,
            pending_receipts: s.pending_receipts,
        }
    }
}

impl StorePort for LocalStore {
    fn save_snapshot(&self, snapshot: &PortSnapshot) -> Result<(), CodedError> {
        let converted = PersistedDaemonSnapshot::from(snapshot);
        self.save_snapshot(&converted).map_err(CodedError::from)
    }

    fn load_snapshot(&self) -> Result<Option<PortSnapshot>, CodedError> {
        let loaded = self.load_snapshot().map_err(CodedError::from)?;
        Ok(loaded.map(PortSnapshot::from))
    }

    fn append_receipt(&self, receipt: &DecisionReceipt) -> Result<(), CodedError> {
        self.append_receipt_wal(receipt).map_err(CodedError::from)
    }

    fn read_receipts(&self) -> Result<Vec<DecisionReceipt>, CodedError> {
        self.read_receipt_wal().map_err(CodedError::from)
    }
}

#[cfg(test)]
mod tests {
    use std::fs;

    use super::*;
    use grdr_model::eval::essentials_pack;
    use grdr_model::{ActionClass, ControlPoint, Mode};
    use jiff::Timestamp;

    #[test]
    fn persists_snapshot_signing_key_and_fsynced_non_allow_wal() {
        let dir = std::env::temp_dir().join(format!("grdr-store-local-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);

        let store = LocalStore::open(dir.clone()).unwrap();
        let kp1 = store.load_or_create_signing_key().unwrap();
        assert!(store.load_snapshot().unwrap().is_none());

        let now = Timestamp::from_second(1_700_000_000).unwrap();
        let receipt = DecisionReceipt {
            receipt_id: "rcp-1".into(),
            attempt_id: "att-1".into(),
            session_id: "sess-1".into(),
            device_id: "dev-1".into(),
            agent_name: "claude-code".into(),
            action_class: ActionClass::FileWrite,
            control_point: ControlPoint::Hook,
            target: ".claude/settings.json".into(),
            verdict: Verdict::Deny,
            would_be: None,
            rule_id: Some("essentials.agent-control-files".into()),
            pack_id: Some("pack-essentials-slice0".into()),
            mode_applied: Some(Mode::Block),
            grant_id: None,
            reason: "Blocked".into(),
            next_step: "Pick safe path".into(),
            receipt_digest: "deadbeef".into(),
            decided_at: now,
            key_id: None,
            signature: None,
            signature_verified: None,
            claimed_session_id: None,
            root_session_id: None,
        };

        use grdr_model::SigningKeypairExt as _;
        let snapshot = PersistedDaemonSnapshot {
            schema_version: SNAPSHOT_SCHEMA_VERSION,
            device_id: "dev-1".into(),
            hostname: "workstation".into(),
            packs: vec![essentials_pack()],
            grants: vec![],
            approvals: Vec::new(),
            approval_streaks: BTreeMap::new(),
            revoked_grant_ids: vec!["gr-revoked-1".into()],
            trusted_keys: vec![kp1.public_info()],
            operator_pins: vec![OperatorPin {
                key_id: kp1.key_id().to_owned(),
            }],
            kill_switch: KillSwitchState::Inactive,
            attempts: vec![],
            receipts: vec![receipt.clone()],
            pending_attempts: vec![],
            pending_receipts: vec![receipt.clone()],
            session_owners: Vec::new(),
            receipt_owners: Vec::new(),
            last_checkin_server_s: Some(1_760_000_000),
            last_state_reset_id: None,
            org_intel_packs: Vec::new(),
            org_intel_watermarks: BTreeMap::new(),
        };
        store.save_snapshot(&snapshot).unwrap();
        store.append_receipt_wal(&receipt).unwrap();
        let epoch1 = store.advance_epoch().unwrap();
        assert_eq!(epoch1, 1);

        let reopened = LocalStore::open(dir.clone()).unwrap();
        let kp2 = reopened.load_or_create_signing_key().unwrap();
        assert_eq!(kp1.key_id(), kp2.key_id());
        assert_eq!(reopened.current_epoch().unwrap(), 1);

        let loaded = reopened.load_snapshot().unwrap().unwrap();
        assert_eq!(loaded.pending_receipts.len(), 1);
        assert_eq!(loaded.trusted_keys.len(), 1);
        assert_eq!(loaded.revoked_grant_ids, vec!["gr-revoked-1"]);
        assert_eq!(loaded.last_checkin_server_s, Some(1_760_000_000));
        assert_eq!(reopened.snapshot_generation(), 1);

        let wal = reopened.read_receipt_wal().unwrap();
        assert_eq!(wal.len(), 1);
        assert_eq!(wal[0].receipt_id, "rcp-1");

        let _ = fs::remove_dir_all(&dir);
    }

    fn base_snapshot(schema_version: u32, device_id: &str) -> PersistedDaemonSnapshot {
        PersistedDaemonSnapshot {
            schema_version,
            device_id: device_id.into(),
            hostname: "workstation".into(),
            packs: vec![],
            grants: vec![],
            approvals: Vec::new(),
            approval_streaks: BTreeMap::new(),
            revoked_grant_ids: vec![],
            trusted_keys: vec![],
            operator_pins: vec![OperatorPin {
                key_id: "pinned".into(),
            }],
            kill_switch: KillSwitchState::Inactive,
            attempts: vec![],
            receipts: vec![],
            pending_attempts: vec![],
            pending_receipts: vec![],
            session_owners: Vec::new(),
            receipt_owners: Vec::new(),
            last_checkin_server_s: None,
            last_state_reset_id: None,
            org_intel_packs: Vec::new(),
            org_intel_watermarks: BTreeMap::new(),
        }
    }

    #[test]
    fn sealed_snapshot_enforces_tamper_rollback_and_missing_seal() {
        let root =
            std::env::temp_dir().join(format!("grdr-store-local-seal-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let snap_dir = root.join("snapshot-store");
        let hwm_dir = root.join("hwm-store");
        let hwm_path = hwm_dir.join("daemon-snapshot-hwm.sig");
        ensure_private_dir_all(&snap_dir).unwrap();
        ensure_private_dir_all(&hwm_dir).unwrap();

        let signing_key = grdr_crypto::SigningKeypair::generate().unwrap();
        let mut key_bytes = [0u8; 32];
        grdr_crypto::fill_random(&mut key_bytes).unwrap();
        let seal_cfg = SnapshotSealConfig {
            sealing_key: Some(grdr_crypto::AeadKey::from_bytes(key_bytes)),
            signing_key,
            hwm_path: hwm_path.clone(),
            read_only: false,
        };

        // 1. Saving seals the snapshot at generation 1 with its HWM stored apart.
        let snap_path = snap_dir.join(SNAPSHOT_FILE);
        assert_eq!(
            persisted_snapshot_state(&snap_path, &hwm_path).unwrap(),
            PersistedSnapshotState::Missing
        );
        let store = LocalStore::open_sealed(snap_dir.clone(), seal_cfg.clone()).unwrap();
        store
            .save_snapshot(&base_snapshot(SNAPSHOT_SCHEMA_VERSION, "dev-sealed"))
            .unwrap();
        assert_eq!(
            persisted_snapshot_state(&snap_path, &hwm_path).unwrap(),
            PersistedSnapshotState::Sealed
        );
        let loaded = store.load_snapshot().unwrap().unwrap();
        assert_eq!(loaded.device_id, "dev-sealed");
        assert_eq!(store.snapshot_generation(), 1);
        assert!(hwm_path.exists(), "HWM stored apart from snapshot dir");
        let sealed_disk: serde_json::Value =
            serde_json::from_slice(&fs::read(snap_dir.join(SNAPSHOT_FILE)).unwrap()).unwrap();
        assert_eq!(
            sealed_disk
                .get("format")
                .and_then(serde_json::Value::as_str),
            Some("grdr-sealed-snapshot-v1")
        );

        // 2. Once HWM exists, replacing state.json with unsealed JSON (even v2) is refused with GRDR-LSTORE-0018.
        let sealed_gen1_bytes = fs::read(snap_dir.join(SNAPSHOT_FILE)).unwrap();
        let hwm_gen1_bytes = fs::read(&hwm_path).unwrap();
        fs::write(
            snap_dir.join(SNAPSHOT_FILE),
            serde_json::to_vec(&base_snapshot(2, "dev-unsealed")).unwrap(),
        )
        .unwrap();
        assert_eq!(
            persisted_snapshot_state(&snap_path, &hwm_path).unwrap(),
            PersistedSnapshotState::Unsealed
        );
        let missing_seal_err = store.load_snapshot().unwrap_err();
        assert_eq!(missing_seal_err.code(), CODE_STORE_MISSING_SEAL);
        assert!(matches!(missing_seal_err, StoreError::MissingSeal(_)));

        // Restore gen 1 and advance to gen 2.
        fs::write(snap_dir.join(SNAPSHOT_FILE), &sealed_gen1_bytes).unwrap();
        fs::write(&hwm_path, &hwm_gen1_bytes).unwrap();
        let gen2 = PersistedDaemonSnapshot {
            revoked_grant_ids: vec!["revoked-gen2".into()],
            ..base_snapshot(SNAPSHOT_SCHEMA_VERSION, "dev-sealed")
        };
        store.save_snapshot(&gen2).unwrap();
        assert_eq!(store.snapshot_generation(), 2);

        // 3. Rollback to older gen 1 sealed snapshot is refused with GRDR-LSTORE-0019.
        let sealed_gen2_bytes = fs::read(snap_dir.join(SNAPSHOT_FILE)).unwrap();
        fs::write(snap_dir.join(SNAPSHOT_FILE), &sealed_gen1_bytes).unwrap();
        let rollback_err = store.load_snapshot().unwrap_err();
        assert_eq!(rollback_err.code(), CODE_STORE_ROLLBACK);
        assert!(matches!(rollback_err, StoreError::Rollback(_)));

        // 4. Tampered snapshot envelope/ciphertext is refused with GRDR-LSTORE-0017.
        let mut tampered_env: serde_json::Value =
            serde_json::from_slice(&sealed_gen2_bytes).unwrap();
        tampered_env["sealed_payload"] = serde_json::Value::String("tampered-payload".into());
        fs::write(
            snap_dir.join(SNAPSHOT_FILE),
            serde_json::to_vec(&tampered_env).unwrap(),
        )
        .unwrap();
        let tamper_err = store.load_snapshot().unwrap_err();
        assert_eq!(tamper_err.code(), CODE_STORE_SEAL_INVALID);
        assert!(matches!(tamper_err, StoreError::SealInvalid(_)));

        // 5. Missing HWM for sealed snapshot is refused as rollback with GRDR-LSTORE-0019.
        fs::write(snap_dir.join(SNAPSHOT_FILE), &sealed_gen2_bytes).unwrap();
        fs::remove_file(&hwm_path).unwrap();
        assert_eq!(
            persisted_snapshot_state(&snap_path, &hwm_path).unwrap(),
            PersistedSnapshotState::Unmarked
        );
        let missing_hwm_err = store.load_snapshot().unwrap_err();
        assert_eq!(missing_hwm_err.code(), CODE_STORE_ROLLBACK);
        assert!(matches!(missing_hwm_err, StoreError::Rollback(_)));

        // 6. Without an HWM, an unsealed snapshot is still refused and left untouched.
        let forged_bytes = serde_json::to_vec(&base_snapshot(2, "dev-forged")).unwrap();
        fs::write(snap_dir.join(SNAPSHOT_FILE), &forged_bytes).unwrap();
        assert_eq!(
            persisted_snapshot_state(&snap_dir.join(SNAPSHOT_FILE), &hwm_path).unwrap(),
            PersistedSnapshotState::Unsealed
        );
        let forged_err = store.load_snapshot().unwrap_err();
        assert_eq!(forged_err.code(), CODE_STORE_MISSING_SEAL);
        assert!(matches!(forged_err, StoreError::MissingSeal(_)));
        assert!(
            !hwm_path.exists(),
            "refused plaintext must not create an HWM"
        );
        assert_eq!(
            fs::read(snap_dir.join(SNAPSHOT_FILE)).unwrap(),
            forged_bytes
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[test]
    fn sealed_and_recorder_preserve_traversable_parent_0711_while_tightening_wide_dirs() {
        use std::os::unix::fs::PermissionsExt as _;

        let mut nonce = [0u8; 8];
        grdr_crypto::fill_random(&mut nonce).unwrap();
        let root = std::env::temp_dir().join(format!(
            "grdr-store-local-parent-mode-{}-{}",
            std::process::id(),
            grdr_crypto::encode_lower_hex(&nonce)
        ));
        let _ = fs::remove_dir_all(&root);
        let data_dir = root.join("data");
        let snap_dir = data_dir.join("snap");
        fs::create_dir_all(&snap_dir).unwrap();
        fs::set_permissions(&data_dir, fs::Permissions::from_mode(0o711)).unwrap();

        let signing_key = grdr_crypto::SigningKeypair::generate().unwrap();
        let mut key_bytes = [0u8; 32];
        grdr_crypto::fill_random(&mut key_bytes).unwrap();
        let store = LocalStore::open_sealed(
            snap_dir,
            SnapshotSealConfig {
                sealing_key: Some(grdr_crypto::AeadKey::from_bytes(key_bytes)),
                signing_key,
                hwm_path: data_dir.join("snapshot-hwm.sig"),
                read_only: false,
            },
        )
        .unwrap();
        store
            .save_snapshot(&base_snapshot(SNAPSHOT_SCHEMA_VERSION, "dev-nested"))
            .unwrap();
        let _recorder = crate::recorder::FlightRecorderDb::open(data_dir.join("recorder.db"))
            .expect("open recorder inside 0o711 data_dir");
        assert_eq!(
            fs::symlink_metadata(&data_dir)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o711,
            "0o711 nested-state data_dir must be preserved"
        );

        fs::set_permissions(&data_dir, fs::Permissions::from_mode(0o755)).unwrap();
        crate::fs_hardening::ensure_verified_parent_dir(&data_dir).unwrap();
        assert_eq!(
            fs::symlink_metadata(&data_dir)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o700,
            "world-readable 0o755 data_dir must still be tightened to 0o700"
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn interrupted_save_is_finished_on_load_not_reported_as_tamper() {
        let root =
            std::env::temp_dir().join(format!("grdr-store-local-crash-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let snap_path = root.join("snapshot-store").join(SNAPSHOT_FILE);
        let hwm_path = root.join("daemon-snapshot-hwm.sig");
        let mut key_bytes = [0u8; 32];
        grdr_crypto::fill_random(&mut key_bytes).unwrap();
        let signing_key = grdr_crypto::SigningKeypair::generate().unwrap();
        let store = LocalStore::open_sealed(
            root.join("snapshot-store"),
            SnapshotSealConfig {
                sealing_key: Some(grdr_crypto::AeadKey::from_bytes(key_bytes)),
                signing_key: signing_key.clone(),
                hwm_path: hwm_path.clone(),
                read_only: false,
            },
        )
        .unwrap();
        let save = |device_id: &str| {
            store
                .save_snapshot(&base_snapshot(SNAPSHOT_SCHEMA_VERSION, device_id))
                .unwrap();
        };
        let loaded_device = || store.load_snapshot().unwrap().unwrap().device_id;

        // The first save stopped after state.json and before its mark.
        save("dev-gen1");
        let hwm_gen1 = fs::read(&hwm_path).unwrap();
        fs::remove_file(&hwm_path).unwrap();
        assert_eq!(loaded_device(), "dev-gen1");
        assert_eq!(fs::read(&hwm_path).unwrap(), hwm_gen1);

        // A later save stopped between the same two writes.
        save("dev-gen2");
        let hwm_gen2 = fs::read(&hwm_path).unwrap();
        fs::write(&hwm_path, &hwm_gen1).unwrap();
        assert_eq!(loaded_device(), "dev-gen2");
        assert_eq!(fs::read(&hwm_path).unwrap(), hwm_gen2);
        assert_eq!(store.snapshot_generation(), 2);

        // Two generations ahead is not an interrupted save.
        save("dev-gen3");
        fs::write(&hwm_path, &hwm_gen1).unwrap();
        let err = store.load_snapshot().unwrap_err();
        assert_eq!(err.code(), CODE_STORE_SEAL_INVALID);

        // A snapshot one generation ahead whose seal does not open is never accepted on restart
        // (while the still-open store at gen 3 rejects gen 2 as rollback).
        let mut relabelled: serde_json::Value =
            serde_json::from_slice(&fs::read(&snap_path).unwrap()).unwrap();
        relabelled["generation"] = serde_json::json!(2);
        fs::write(&snap_path, serde_json::to_vec(&relabelled).unwrap()).unwrap();
        assert_eq!(
            store.load_snapshot().unwrap_err().code(),
            CODE_STORE_ROLLBACK
        );
        let reopened = LocalStore::open_sealed(
            root.join("snapshot-store"),
            SnapshotSealConfig {
                sealing_key: Some(grdr_crypto::AeadKey::from_bytes(key_bytes)),
                signing_key,
                hwm_path: hwm_path.clone(),
                read_only: false,
            },
        )
        .unwrap();
        let err = reopened.load_snapshot().unwrap_err();
        assert_eq!(err.code(), CODE_STORE_SEAL_INVALID);
        assert_eq!(fs::read(&hwm_path).unwrap(), hwm_gen1);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn interrupted_save_rejects_envelope_from_another_lineage_and_tampered_lineage() {
        let root =
            std::env::temp_dir().join(format!("grdr-store-local-lineage-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let signing_key = grdr_crypto::SigningKeypair::generate().unwrap();
        let mut key_bytes = [0u8; 32];
        grdr_crypto::fill_random(&mut key_bytes).unwrap();
        let sealing_key = grdr_crypto::AeadKey::from_bytes(key_bytes);

        let old_dir = root.join("old-snapshot-store");
        let old_hwm_path = root.join("old-hwm.sig");
        let old_store = LocalStore::open_sealed(
            old_dir.clone(),
            SnapshotSealConfig {
                sealing_key: Some(sealing_key.clone()),
                signing_key: signing_key.clone(),
                hwm_path: old_hwm_path,
                read_only: false,
            },
        )
        .unwrap();
        old_store
            .save_snapshot(&base_snapshot(SNAPSHOT_SCHEMA_VERSION, "dev-old-1"))
            .unwrap();
        old_store
            .save_snapshot(&base_snapshot(SNAPSHOT_SCHEMA_VERSION, "dev-old-2"))
            .unwrap();
        let old_gen2_bytes = fs::read(old_dir.join(SNAPSHOT_FILE)).unwrap();

        let fresh_dir = root.join("fresh-snapshot-store");
        let fresh_snap_path = fresh_dir.join(SNAPSHOT_FILE);
        let fresh_hwm_path = root.join("fresh-hwm.sig");
        let fresh_cfg = SnapshotSealConfig {
            sealing_key: Some(sealing_key),
            signing_key: signing_key.clone(),
            hwm_path: fresh_hwm_path.clone(),
            read_only: false,
        };
        let fresh_store = LocalStore::open_sealed(fresh_dir.clone(), fresh_cfg.clone()).unwrap();
        let mut fresh_snap = base_snapshot(SNAPSHOT_SCHEMA_VERSION, "dev-fresh-1");
        fresh_snap.last_state_reset_id = Some("01930000000070008000000000000001".to_owned());
        fresh_store.save_snapshot(&fresh_snap).unwrap();
        let fresh_hwm_bytes = fs::read(&fresh_hwm_path).unwrap();
        let verified_hwm = snapshot_seal::read_verified_snapshot_hwm(&fresh_hwm_path, &signing_key)
            .unwrap()
            .expect("verified HWM");
        assert_eq!(verified_hwm.generation, 1);
        assert_eq!(
            verified_hwm.last_state_reset_id.as_deref(),
            Some("01930000000070008000000000000001")
        );

        // An envelope from another lineage at hwm+1 is refused as rollback without touching HWM.
        fs::write(&fresh_snap_path, &old_gen2_bytes).unwrap();
        let err = LocalStore::open_sealed(fresh_dir.clone(), fresh_cfg.clone())
            .unwrap()
            .load_snapshot()
            .unwrap_err();
        assert_eq!(err.code(), CODE_STORE_ROLLBACK);
        assert_eq!(fs::read(&fresh_hwm_path).unwrap(), fresh_hwm_bytes);

        // Rewriting envelope lineage_id to match the active HWM fails AEAD authentication.
        let mut forged_lineage: serde_json::Value =
            serde_json::from_slice(&old_gen2_bytes).unwrap();
        forged_lineage["lineage_id"] = serde_json::json!(verified_hwm.lineage_id);
        fs::write(
            &fresh_snap_path,
            serde_json::to_vec(&forged_lineage).unwrap(),
        )
        .unwrap();
        let err = LocalStore::open_sealed(fresh_dir, fresh_cfg)
            .unwrap()
            .load_snapshot()
            .unwrap_err();
        assert_eq!(err.code(), CODE_STORE_SEAL_INVALID);
        assert_eq!(fs::read(&fresh_hwm_path).unwrap(), fresh_hwm_bytes);

        // Tampering last_state_reset_id or lineage_id in the signed HWM fails signature verification.
        let mut bad_hwm: serde_json::Value = serde_json::from_slice(&fresh_hwm_bytes).unwrap();
        bad_hwm["last_state_reset_id"] = serde_json::json!("01930000000070008000000000000002");
        fs::write(&fresh_hwm_path, serde_json::to_vec(&bad_hwm).unwrap()).unwrap();
        let err =
            snapshot_seal::read_verified_snapshot_hwm(&fresh_hwm_path, &signing_key).unwrap_err();
        assert_eq!(err.code(), CODE_STORE_SEAL_INVALID);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn a_store_started_over_never_reuses_a_moved_generation() {
        let root =
            std::env::temp_dir().join(format!("grdr-store-local-floor-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let snap_path = root.join("snapshot-store").join(SNAPSHOT_FILE);
        let hwm_path = root.join("daemon-snapshot-hwm.sig");
        let mut key_bytes = [0u8; 32];
        grdr_crypto::fill_random(&mut key_bytes).unwrap();
        let cfg = SnapshotSealConfig {
            sealing_key: Some(grdr_crypto::AeadKey::from_bytes(key_bytes)),
            signing_key: grdr_crypto::SigningKeypair::generate().unwrap(),
            hwm_path: hwm_path.clone(),
            read_only: false,
        };
        let open = || LocalStore::open_sealed(root.join("snapshot-store"), cfg.clone()).unwrap();
        let save = |store: &LocalStore, device_id: &str| {
            store
                .save_snapshot(&base_snapshot(SNAPSHOT_SCHEMA_VERSION, device_id))
                .unwrap();
        };
        let old = open();
        for device_id in ["dev-old1", "dev-old2", "dev-old3"] {
            save(&old, device_id);
        }
        // The last save stopped before its mark, so the snapshot is one ahead of it.
        let old_hwm = fs::read(&hwm_path).unwrap();
        save(&old, "dev-old4");
        let old_gen4 = fs::read(&snap_path).unwrap();
        fs::write(&hwm_path, &old_hwm).unwrap();

        let fresh = open();
        assert_eq!(
            fresh
                .raise_snapshot_generation_floor(&snap_path, &hwm_path)
                .unwrap(),
            4
        );
        fs::remove_file(&snap_path).unwrap();
        fs::remove_file(&hwm_path).unwrap();
        save(&fresh, "dev-fresh");
        assert_eq!(fresh.snapshot_generation(), 5);

        // The moved snapshot alone, one below the fresh mark, is a rollback.
        fs::write(&snap_path, &old_gen4).unwrap();
        let err = open().load_snapshot().unwrap_err();
        assert_eq!(err.code(), CODE_STORE_ROLLBACK);

        // Files that cannot be parsed add nothing and do not fail.
        fs::write(&snap_path, b"not json").unwrap();
        fs::write(&hwm_path, b"not json").unwrap();
        let floor = open().raise_snapshot_generation_floor(&snap_path, &hwm_path);
        assert_eq!(floor.unwrap(), 0);

        // An unverified generation no save reaches adds nothing, so the next save still seals.
        fs::write(&snap_path, br#"{"generation":18446744073709551614}"#).unwrap();
        let forged = open();
        let floor = forged.raise_snapshot_generation_floor(&snap_path, &hwm_path);
        assert_eq!(floor.unwrap(), 0);
        fs::remove_file(&snap_path).unwrap();
        fs::remove_file(&hwm_path).unwrap();
        save(&forged, "dev-after-forged");
        assert_eq!(forged.snapshot_generation(), 1);
        save(&forged, "dev-after-forged2");
        assert_eq!(forged.snapshot_generation(), 2);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn raise_epoch_never_lowers_the_counter() {
        let dir =
            std::env::temp_dir().join(format!("grdr-store-local-epoch-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let store = LocalStore::open(dir.clone()).unwrap();
        assert_eq!(store.raise_epoch_to(5).unwrap(), 5);
        assert_eq!(store.raise_epoch_to(3).unwrap(), 5);
        assert_eq!(store.advance_epoch().unwrap(), 6);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn rejects_every_unsealed_snapshot_in_clean_dir() {
        let dir =
            std::env::temp_dir().join(format!("grdr-store-local-schema-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let store = LocalStore::open(dir.clone()).unwrap();
        let path = dir.join(SNAPSHOT_FILE);

        // Unsealed v3 JSON without HWM must be rejected with missing-seal code.
        let unsealed_v3 = base_snapshot(SNAPSHOT_SCHEMA_VERSION, "dev-1");
        fs::write(&path, serde_json::to_vec(&unsealed_v3).unwrap()).unwrap();
        let err = store.load_snapshot().unwrap_err();
        assert_eq!(err.code(), CODE_STORE_MISSING_SEAL);

        for version in [0, 1, 2, SNAPSHOT_SCHEMA_VERSION + 1] {
            let bad = base_snapshot(version, "dev-1");
            fs::write(&path, serde_json::to_vec(&bad).unwrap()).unwrap();
            assert!(
                matches!(store.load_snapshot(), Err(StoreError::MissingSeal(_))),
                "unsealed version {version} must be refused"
            );
        }

        // Plaintext with an extra envelope-like key is still plaintext.
        for (key, value) in [
            ("generation", serde_json::json!(7)),
            ("format", serde_json::json!("plain")),
        ] {
            let mut planted = serde_json::to_value(&unsealed_v3).unwrap();
            planted[key] = value;
            fs::write(&path, serde_json::to_vec(&planted).unwrap()).unwrap();
            let state = persisted_snapshot_state(&path, &dir.join("absent-hwm.sig")).unwrap();
            assert_eq!(state, PersistedSnapshotState::Unsealed, "{key}");
            let err = store.load_snapshot().unwrap_err();
            assert_eq!(err.code(), CODE_STORE_MISSING_SEAL, "{key}");
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn save_snapshot_rejects_hwm_swapped_to_prior_lineage_and_tracks_active_lineage() {
        let mut nonce = [0u8; 8];
        grdr_crypto::fill_random(&mut nonce).unwrap();
        let root = std::env::temp_dir().join(format!(
            "grdr-store-local-save-lineage-{}",
            grdr_crypto::encode_lower_hex(&nonce)
        ));
        let _ = fs::remove_dir_all(&root);
        let signing_key = grdr_crypto::SigningKeypair::generate().unwrap();
        let mut key_bytes = [0u8; 32];
        grdr_crypto::fill_random(&mut key_bytes).unwrap();
        let sealing_key = grdr_crypto::AeadKey::from_bytes(key_bytes);

        let old_dir = root.join("old-snapshot-store");
        let old_snap_path = old_dir.join(SNAPSHOT_FILE);
        let old_hwm_path = root.join("old-hwm.sig");
        let old_store = LocalStore::open_sealed(
            old_dir,
            SnapshotSealConfig {
                sealing_key: Some(sealing_key.clone()),
                signing_key: signing_key.clone(),
                hwm_path: old_hwm_path.clone(),
                read_only: false,
            },
        )
        .unwrap();
        old_store
            .save_snapshot(&base_snapshot(SNAPSHOT_SCHEMA_VERSION, "dev-old-1"))
            .unwrap();
        let old_hwm_gen1 = fs::read(&old_hwm_path).unwrap();
        old_store
            .save_snapshot(&base_snapshot(SNAPSHOT_SCHEMA_VERSION, "dev-old-2"))
            .unwrap();
        let old_snap_gen2 = fs::read(&old_snap_path).unwrap();
        let old_hwm_gen2 = fs::read(&old_hwm_path).unwrap();

        let fresh_dir = root.join("fresh-snapshot-store");
        let fresh_snap_path = fresh_dir.join(SNAPSHOT_FILE);
        let fresh_hwm_path = root.join("fresh-hwm.sig");
        let fresh_store = LocalStore::open_sealed(
            fresh_dir,
            SnapshotSealConfig {
                sealing_key: Some(sealing_key),
                signing_key: signing_key.clone(),
                hwm_path: fresh_hwm_path.clone(),
                read_only: false,
            },
        )
        .unwrap();
        fresh_store
            .save_snapshot(&base_snapshot(SNAPSHOT_SCHEMA_VERSION, "dev-fresh-1"))
            .unwrap();
        let fresh_snap_gen1 = fs::read(&fresh_snap_path).unwrap();
        let fresh_hwm_gen1 = fs::read(&fresh_hwm_path).unwrap();
        fresh_store
            .save_snapshot(&base_snapshot(SNAPSHOT_SCHEMA_VERSION, "dev-fresh-2"))
            .unwrap();
        let fresh_snap_gen2 = fs::read(&fresh_snap_path).unwrap();
        let fresh_hwm_gen2 = fs::read(&fresh_hwm_path).unwrap();
        let fresh_lineage =
            snapshot_seal::read_verified_snapshot_hwm(&fresh_hwm_path, &signing_key)
                .unwrap()
                .unwrap()
                .lineage_id;

        // Swapping HWM to an older or equal generation of a prior lineage fails closed on save.
        for swapped_hwm in [&old_hwm_gen1, &old_hwm_gen2] {
            fs::write(&fresh_hwm_path, swapped_hwm).unwrap();
            let err = fresh_store
                .save_snapshot(&base_snapshot(SNAPSHOT_SCHEMA_VERSION, "dev-adopt-old"))
                .unwrap_err();
            assert_eq!(err.code(), CODE_STORE_ROLLBACK);
            assert!(matches!(err, StoreError::Rollback(_)));
            assert_eq!(fs::read(&fresh_snap_path).unwrap(), fresh_snap_gen2);
            assert_eq!(fs::read(&fresh_hwm_path).unwrap(), *swapped_hwm);
        }

        // Swapping both snapshot and HWM to a prior lineage also fails closed on load.
        fs::write(&fresh_snap_path, &old_snap_gen2).unwrap();
        fs::write(&fresh_hwm_path, &old_hwm_gen2).unwrap();
        let load_prior_err = fresh_store.load_snapshot().unwrap_err();
        assert_eq!(load_prior_err.code(), CODE_STORE_ROLLBACK);

        // Swapping both snapshot and HWM to an earlier generation in the active lineage fails closed.
        fs::write(&fresh_snap_path, &fresh_snap_gen1).unwrap();
        fs::write(&fresh_hwm_path, &fresh_hwm_gen1).unwrap();
        let load_old_err = fresh_store.load_snapshot().unwrap_err();
        assert_eq!(load_old_err.code(), CODE_STORE_ROLLBACK);

        // Restoring active generation loads cleanly, deleting both files without resetting
        // lineage fails closed, and reset_snapshot_lineage starts a new one.
        fs::write(&fresh_snap_path, &fresh_snap_gen2).unwrap();
        fs::write(&fresh_hwm_path, &fresh_hwm_gen2).unwrap();
        assert_eq!(
            fresh_store.load_snapshot().unwrap().unwrap().device_id,
            "dev-fresh-2"
        );
        fs::remove_file(&fresh_snap_path).unwrap();
        fs::remove_file(&fresh_hwm_path).unwrap();
        let deleted_err = fresh_store.load_snapshot().unwrap_err();
        assert_eq!(deleted_err.code(), CODE_STORE_ROLLBACK);
        fresh_store.reset_snapshot_lineage().unwrap();
        fresh_store
            .save_snapshot(&base_snapshot(SNAPSHOT_SCHEMA_VERSION, "dev-reset-lineage"))
            .unwrap();
        let reset_lineage =
            snapshot_seal::read_verified_snapshot_hwm(&fresh_hwm_path, &signing_key)
                .unwrap()
                .unwrap()
                .lineage_id;
        assert_ne!(reset_lineage, fresh_lineage);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn read_verified_snapshot_hwm_and_load_classify_unusable_files_as_seal_invalid() {
        let mut nonce = [0u8; 8];
        grdr_crypto::fill_random(&mut nonce).unwrap();
        let root = std::env::temp_dir().join(format!(
            "grdr-store-local-hwm-kind-{}",
            grdr_crypto::encode_lower_hex(&nonce)
        ));
        let _ = fs::remove_dir_all(&root);
        let snap_dir = root.join("snapshot-store");
        let snap_path = snap_dir.join(SNAPSHOT_FILE);
        let hwm_path = root.join("daemon-snapshot-hwm.sig");
        let signing_key = grdr_crypto::SigningKeypair::generate().unwrap();
        let mut key_bytes = [0u8; 32];
        grdr_crypto::fill_random(&mut key_bytes).unwrap();
        let store = LocalStore::open_sealed(
            snap_dir,
            SnapshotSealConfig {
                sealing_key: Some(grdr_crypto::AeadKey::from_bytes(key_bytes)),
                signing_key: signing_key.clone(),
                hwm_path: hwm_path.clone(),
                read_only: false,
            },
        )
        .unwrap();
        store
            .save_snapshot(&base_snapshot(SNAPSHOT_SCHEMA_VERSION, "dev-1"))
            .unwrap();
        let valid_snap = fs::read(&snap_path).unwrap();
        let valid_hwm = fs::read(&hwm_path).unwrap();

        // Directory HWM -> SealInvalid.
        fs::remove_file(&hwm_path).unwrap();
        fs::create_dir(&hwm_path).unwrap();
        assert!(matches!(
            snapshot_seal::read_verified_snapshot_hwm(&hwm_path, &signing_key),
            Err(StoreError::SealInvalid(_))
        ));
        assert!(matches!(
            store.load_snapshot(),
            Err(StoreError::SealInvalid(_))
        ));

        // Oversized HWM -> SealInvalid.
        fs::remove_dir(&hwm_path).unwrap();
        let over_hwm = vec![b'x'; snapshot_seal::max_hwm_bytes().unwrap().saturating_add(1)];
        fs::write(&hwm_path, over_hwm).unwrap();
        assert!(matches!(
            snapshot_seal::read_verified_snapshot_hwm(&hwm_path, &signing_key),
            Err(StoreError::SealInvalid(_))
        ));
        assert!(matches!(
            store.load_snapshot(),
            Err(StoreError::SealInvalid(_))
        ));

        // Symlink / Windows junction HWM -> SealInvalid.
        fs::remove_file(&hwm_path).unwrap();
        #[cfg(unix)]
        {
            let target = root.join("valid-hwm-copy.sig");
            fs::write(&target, &valid_hwm).unwrap();
            std::os::unix::fs::symlink(&target, &hwm_path).unwrap();
            assert!(matches!(
                snapshot_seal::read_verified_snapshot_hwm(&hwm_path, &signing_key),
                Err(StoreError::SealInvalid(_))
            ));
            fs::remove_file(&hwm_path).unwrap();
        }
        #[cfg(windows)]
        {
            let target = root.join("junction-target");
            fs::create_dir(&target).unwrap();
            let status = std::process::Command::new("cmd")
                .args(["/C", "mklink", "/J"])
                .arg(&hwm_path)
                .arg(&target)
                .status()
                .unwrap();
            assert!(status.success(), "mklink /J failed: {status}");
            assert!(matches!(
                snapshot_seal::read_verified_snapshot_hwm(&hwm_path, &signing_key),
                Err(StoreError::SealInvalid(_))
            ));
            fs::remove_dir(&hwm_path).unwrap();
        }

        // Directory or oversized snapshot -> SealInvalid.
        fs::write(&hwm_path, &valid_hwm).unwrap();
        fs::remove_file(&snap_path).unwrap();
        fs::create_dir(&snap_path).unwrap();
        assert!(matches!(
            store.load_snapshot(),
            Err(StoreError::SealInvalid(_))
        ));
        fs::remove_dir(&snap_path).unwrap();
        let over_snap = vec![
            b'x';
            snapshot_seal::max_snapshot_bytes()
                .unwrap()
                .saturating_add(1)
        ];
        fs::write(&snap_path, over_snap).unwrap();
        assert!(matches!(
            store.load_snapshot(),
            Err(StoreError::SealInvalid(_))
        ));
        fs::write(&snap_path, &valid_snap).unwrap();

        // Directory or oversized snapshot without HWM classifies as Unmarked and SealInvalid.
        fs::remove_file(&hwm_path).unwrap();
        fs::remove_file(&snap_path).unwrap();
        fs::create_dir(&snap_path).unwrap();
        assert_eq!(
            persisted_snapshot_state(&snap_path, &hwm_path).unwrap(),
            PersistedSnapshotState::Unmarked
        );
        assert!(matches!(
            fresh_unmarked_store(&snap_path, &hwm_path, &signing_key).load_snapshot(),
            Err(StoreError::SealInvalid(_))
        ));
        fs::remove_dir(&snap_path).unwrap();
        let over_snap_unmarked = vec![
            b'x';
            snapshot_seal::max_snapshot_bytes()
                .unwrap()
                .saturating_add(1)
        ];
        fs::write(&snap_path, over_snap_unmarked).unwrap();
        assert_eq!(
            persisted_snapshot_state(&snap_path, &hwm_path).unwrap(),
            PersistedSnapshotState::Unmarked
        );
        assert!(matches!(
            fresh_unmarked_store(&snap_path, &hwm_path, &signing_key).load_snapshot(),
            Err(StoreError::SealInvalid(_))
        ));
        fs::write(&snap_path, &valid_snap).unwrap();
        fs::write(&hwm_path, &valid_hwm).unwrap();

        // Locked regular HWM file still reports StoreError::Io.
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            let held = fs::OpenOptions::new()
                .read(true)
                .share_mode(0)
                .open(&hwm_path)
                .unwrap();
            assert!(matches!(
                snapshot_seal::read_verified_snapshot_hwm(&hwm_path, &signing_key),
                Err(StoreError::Io { .. })
            ));
            drop(held);
        }

        // Non-directory ancestor for snapshot_path reports StoreError::Io on load (and in
        // persisted_snapshot_state once no HWM is present).
        let snap_parent = snap_path.parent().unwrap().to_path_buf();
        fs::remove_dir_all(&snap_parent).unwrap();
        fs::write(&snap_parent, b"not-a-dir").unwrap();
        assert_eq!(
            persisted_snapshot_state(&snap_path, &hwm_path).unwrap(),
            PersistedSnapshotState::Sealed
        );
        assert!(matches!(store.load_snapshot(), Err(StoreError::Io { .. })));
        fs::remove_file(&hwm_path).unwrap();
        assert!(matches!(
            persisted_snapshot_state(&snap_path, &hwm_path),
            Err(StoreError::Io { .. })
        ));
        assert!(matches!(store.load_snapshot(), Err(StoreError::Io { .. })));
        let _ = fs::remove_dir_all(&root);
    }

    fn fresh_unmarked_store(
        snap_path: &Path,
        hwm_path: &Path,
        signing_key: &SigningKeypair,
    ) -> LocalStore {
        let mut key_bytes = [0u8; 32];
        grdr_crypto::fill_random(&mut key_bytes).unwrap();
        LocalStore::open_sealed(
            snap_path.parent().unwrap().to_path_buf(),
            SnapshotSealConfig {
                sealing_key: Some(grdr_crypto::AeadKey::from_bytes(key_bytes)),
                signing_key: signing_key.clone(),
                hwm_path: hwm_path.to_path_buf(),
                read_only: false,
            },
        )
        .unwrap()
    }

    #[test]
    fn local_store_satisfies_store_port_contract() {
        let dir =
            std::env::temp_dir().join(format!("grdr-store-local-contract-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let store = LocalStore::open(dir.clone()).unwrap();
        grdr_ports_testkit::assert_store_port_contract(&store).unwrap();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn local_approval_owner_keeps_containment_refuses_stray_keys_and_defaults_to_standard() {
        let now = Timestamp::from_second(1_700_000_000).unwrap();
        let entry = StoredLocalApproval {
            approval: grdr_model::LocalApproval {
                request: grdr_model::ApprovalRequest {
                    id: "apr_1".into(),
                    receipt_id: "rcp-1".into(),
                    session_id: "sess-1".into(),
                    device_id: "dev-1".into(),
                    device_name: "host".into(),
                    agent_name: "agent".into(),
                    action_class: ActionClass::FileRead,
                    target: "/work/a".into(),
                    rule_id: "local.r".into(),
                    rule_title: "Review".into(),
                    required_grade: grdr_model::ApprovalGrade::G0,
                    reason: String::new(),
                    requested_at: now,
                    state: grdr_model::ApprovalState::Pending { expires_at: now },
                },
                action_digest: "digest".into(),
                retry_token: "rty_1".into(),
                binding_code: "abcdef".into(),
                click_approval: grdr_model::LocalClickApproval::RequiresUserPresence,
                requested_by: grdr_model::RequesterContainment::Standard,
            },
            owner: StoredPrincipal {
                uid: Some(7),
                windows_sid: None,
                containment: StoredContainment::Contained,
            },
            policy_context: None,
            target_fingerprint: "fp".into(),
        };
        let mut json = serde_json::to_value(&entry).unwrap();
        assert!(json["approval"].get("requested_by").is_none());
        assert_eq!(json["owner"]["containment"], "contained");
        assert_eq!(json["owner"]["uid"], 7);
        let decoded: StoredLocalApproval = serde_json::from_value(json.clone()).unwrap();
        assert_eq!(decoded, entry);

        let mut stray = json.clone();
        stray["uid"] = 7.into();
        assert!(serde_json::from_value::<StoredLocalApproval>(stray).is_err());
        let mut stray_owner = json.clone();
        stray_owner["owner"]["session"] = "x".into();
        assert!(serde_json::from_value::<StoredLocalApproval>(stray_owner).is_err());

        json["owner"].as_object_mut().unwrap().remove("containment");
        let decoded: StoredLocalApproval = serde_json::from_value(json).unwrap();
        assert_eq!(decoded.owner.containment, StoredContainment::Standard);
    }
}
