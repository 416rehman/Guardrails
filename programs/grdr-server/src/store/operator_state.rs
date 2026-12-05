// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Isolated BIOS state for the Operator Plane (`opr_`, `grdr.operator.v1alpha1`).
//!
//! Never holds a reference to tenant `StoreData`, tenant `EmbeddedStorage`, or tenant `DurableKv`.

use std::collections::BTreeMap;
use std::future::Future;
use std::path::Path;
use std::pin::Pin;
use std::sync::{Arc, Mutex, RwLock, RwLockReadGuard, RwLockWriteGuard, Weak};

use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use tokio::sync::broadcast;
use uuid::Uuid;

use grdr_crypto::{AeadKey, SigningKeypair, domain_sha256_hex, load_or_create_keypair, sha256_hex};
use grdr_model::error::{CODE_NOT_FOUND, CODE_STORE_CORRUPT, CODE_STORE_IO};
use grdr_model::proto_conv::server_health_to_proto;
use grdr_model::{CodedError, IdentityMode, TrustedKeyInfo};
use grdr_ports::OrgId;
use grdr_proto::api::overview::GetHealthResponse;
use grdr_proto::common::{CollectionKind, RevisionMeta};
use grdr_schema::limits::LimitsConfig;

use crate::aip::revision::RevisionTable;
use crate::auth::AuthContext;
use crate::rpc::RpcState;

use super::kv::{DurableKv, Expect, KvError, ProcessMap};
use super::organisation::{OrganisationDirectory, OrganisationState};
use super::persistence::EmbeddedStorage;
use super::surfaces_types::{
    BackupDrillStateRecord, ConfigRevLifecycle, DrillLifecycle, OperatorConfigSnapshot,
    OperatorGovernanceState, OperatorRevisionRecord, TargetHealthLifecycle, TargetHealthRecord,
};
use super::{AppState, LiveStreamTicket, StorageBackend, StoreData};

const NS_OPERATOR_BIOS: &str = "operator.bios";
const KEY_OPERATOR_STATE: &str = "state";
const OPERATOR_COOKIE_REALM: &str = "bff.operator.v1";
const OPERATOR_AUDIT_DOMAIN: &str = "grdr.operator.audit.v1";
const GENESIS_AUDIT_HASH: &str = "genesis";

pub(crate) trait TenantPurgeControl: Send + Sync {
    fn release_and_clear<'a>(
        &'a self,
        org: &'a OrgId,
    ) -> Pin<Box<dyn Future<Output = ()> + Send + 'a>>;

    fn evict_cache_if_primary<'a>(
        &'a self,
        org: &'a OrgId,
    ) -> Pin<Box<dyn Future<Output = ()> + Send + 'a>>;
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OperatorAuditEntry {
    pub seq: u64,
    pub id: String,
    pub timestamp: Timestamp,
    pub realm: String,
    pub kind: String,
    pub actor: String,
    pub target: String,
    pub summary: String,
    pub prev_hash: String,
    pub hash: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct OperatorPlaneData {
    pub governance: OperatorGovernanceState,
    #[serde(default)]
    pub audit: Vec<OperatorAuditEntry>,
    #[serde(default)]
    pub active_deployment_keys: BTreeMap<OrgId, Vec<TrustedKeyInfo>>,
}

#[derive(Clone)]
pub struct OperatorPlaneState {
    pub(crate) organisation_directory: Arc<OrganisationDirectory>,
    pub(crate) kv: DurableKv,
    pub(crate) inner: Arc<RwLock<OperatorPlaneData>>,
    pub(crate) revisions: Arc<RevisionTable>,
    pub(crate) cookie_key: AeadKey,
    pub(crate) limits: Arc<LimitsConfig>,
    pub(crate) backend: StorageBackend,
    pub(crate) primary_org_id: OrgId,
    pub(crate) boot_ca_pem: Option<String>,
    pub(crate) purge_control: Arc<Mutex<Option<Arc<dyn TenantPurgeControl>>>>,
    pub(crate) delete_locks: Arc<Mutex<BTreeMap<OrgId, Arc<tokio::sync::Mutex<()>>>>>,
    pub(crate) org_lifecycle_tx: broadcast::Sender<OrgId>,
}

struct AppTenantPurgeControl {
    primary_org: OrgId,
    inner: Weak<tokio::sync::RwLock<StoreData>>,
    live_tickets: Weak<Mutex<BTreeMap<String, LiveStreamTicket>>>,
    tenant_routers: Weak<tokio::sync::Mutex<BTreeMap<OrgId, axum::Router>>>,
    primary_storage: Option<Weak<EmbeddedStorage>>,
    active_storages: Weak<Mutex<BTreeMap<OrgId, Weak<EmbeddedStorage>>>>,
    process_kv: Option<Weak<Mutex<ProcessMap>>>,
}

impl AppTenantPurgeControl {
    fn from_app(app: &AppState) -> Self {
        Self {
            primary_org: app.org_id().clone(),
            inner: Arc::downgrade(&app.inner),
            live_tickets: Arc::downgrade(&app.live_tickets),
            tenant_routers: Arc::downgrade(&app.tenant_routers),
            primary_storage: app.storage.as_ref().map(Arc::downgrade),
            active_storages: Arc::downgrade(&app.active_storages),
            process_kv: app.kv.process_map_weak(),
        }
    }
}

impl TenantPurgeControl for AppTenantPurgeControl {
    fn release_and_clear<'a>(
        &'a self,
        org: &'a OrgId,
    ) -> Pin<Box<dyn Future<Output = ()> + Send + 'a>> {
        Box::pin(async move {
            if let Some(routers) = self.tenant_routers.upgrade() {
                let evicted = routers.lock().await.remove(org);
                drop(evicted);
            }
            if org == &self.primary_org
                && let Some(storage) = self.primary_storage.as_ref().and_then(Weak::upgrade)
            {
                storage.release_key_lease();
            }
            if let Some(active) = self.active_storages.upgrade()
                && let Ok(mut guard) = active.lock()
                && let Some(weak) = guard.remove(org)
                && let Some(store) = weak.upgrade()
            {
                store.release_key_lease();
            }
            crate::store::outbox::OutboxWorker::evict_organisation_workers(org);
        })
    }

    fn evict_cache_if_primary<'a>(
        &'a self,
        org: &'a OrgId,
    ) -> Pin<Box<dyn Future<Output = ()> + Send + 'a>> {
        Box::pin(async move {
            if org == &self.primary_org {
                if let Some(inner) = self.inner.upgrade() {
                    *inner.write().await = StoreData::default();
                }
                if let Some(tickets) = self.live_tickets.upgrade()
                    && let Ok(mut guard) = tickets.lock()
                {
                    guard.clear();
                }
                if let Some(map) = self.process_kv.as_ref().and_then(Weak::upgrade)
                    && let Ok(mut guard) = map.lock()
                {
                    guard.clear();
                }
            }
        })
    }
}

impl RpcState for OperatorPlaneState {
    fn organisation(&self) -> Option<&OrgId> {
        None
    }
}

impl OperatorPlaneState {
    pub(crate) fn open(
        backend: &StorageBackend,
        organisation_directory: Arc<OrganisationDirectory>,
        primary_org_id: OrgId,
        limits: Arc<LimitsConfig>,
        boot_ca_pem: Option<&str>,
    ) -> Result<Self, CodedError> {
        let state_dir = match backend {
            StorageBackend::Disk(dir) => Some(dir.as_path()),
            StorageBackend::Ha { state_dir, .. }
            | StorageBackend::Distributed { state_dir, .. } => Some(state_dir.as_path()),
            StorageBackend::Memory => None,
        };
        let kv = match state_dir {
            Some(dir) => DurableKv::new_sqlite_file(
                &dir.join(grdr_server_config::state_layout::OPERATOR_STATE_FILE),
            )?,
            None => DurableKv::new(None)?,
        };
        let operator_key = match state_dir {
            Some(dir) => load_or_create_keypair(
                &dir.join(grdr_server_config::state_layout::OPERATOR_KEY_FILE),
            )
            .map_err(|e| {
                CodedError::new(
                    CODE_STORE_IO,
                    format!("Failed initializing isolated operator keypair: {e}"),
                    "Check permissions on the server state directory.",
                )
            })?,
            None => SigningKeypair::generate().map_err(|e| {
                CodedError::new(
                    CODE_STORE_IO,
                    format!("Failed generating ephemeral operator keypair: {e}"),
                    "Check OS entropy source.",
                )
            })?,
        };
        let cookie_key = operator_key.derive_aead_key(OPERATOR_COOKIE_REALM);
        let stored = kv
            .get::<OperatorPlaneData>(NS_OPERATOR_BIOS, KEY_OPERATOR_STATE)
            .map_err(kv_to_coded)?;
        let data = match stored {
            Some(entry) => {
                if !verify_operator_audit_chain(&entry.value.audit) {
                    return Err(CodedError::new(
                        CODE_STORE_CORRUPT,
                        "Operator audit hash chain verification failed.",
                        "Inspect operator.sqlite3 for tampering before restarting.",
                    ));
                }
                entry.value
            }
            None => {
                let initial = default_operator_data(Timestamp::now());
                kv.put(NS_OPERATOR_BIOS, KEY_OPERATOR_STATE, Expect::Any, &initial)
                    .map_err(kv_to_coded)?;
                initial
            }
        };
        Ok(Self {
            organisation_directory,
            kv,
            inner: Arc::new(RwLock::new(data)),
            revisions: Arc::new(RevisionTable::new()),
            cookie_key,
            limits,
            backend: backend.clone(),
            primary_org_id,
            boot_ca_pem: boot_ca_pem.map(ToString::to_string),
            purge_control: Arc::new(Mutex::new(None)),
            delete_locks: Arc::new(Mutex::new(BTreeMap::new())),
            org_lifecycle_tx: broadcast::channel(64).0,
        })
    }

    pub(crate) fn attach_purge_control(&self, app: &AppState) {
        if let Ok(mut guard) = self.purge_control.lock() {
            *guard = Some(Arc::new(AppTenantPurgeControl::from_app(app)));
        }
    }

    pub(crate) fn org_id(&self) -> &OrgId {
        &self.primary_org_id
    }

    pub(crate) fn bump_revision(&self, collection: CollectionKind) -> u64 {
        self.revisions.bump(collection)
    }

    pub(crate) fn revision_for(
        &self,
        auth: &AuthContext,
        collection: CollectionKind,
        scope_key: &str,
    ) -> RevisionMeta {
        self.revisions
            .meta_for(collection, &auth.tenant_id, scope_key)
    }

    pub(crate) fn deployment_health(&self) -> GetHealthResponse {
        GetHealthResponse {
            status: server_health_to_proto(grdr_model::ServerHealth::Healthy),
            version: env!("CARGO_PKG_VERSION").into(),
            storage_mode: None,
            timestamp: Timestamp::now().to_string(),
        }
    }

    pub(crate) fn persist_data(&self, data: &OperatorPlaneData) -> Result<(), CodedError> {
        self.kv
            .put(NS_OPERATOR_BIOS, KEY_OPERATOR_STATE, Expect::Any, data)
            .map(|_| ())
            .map_err(kv_to_coded)
    }

    pub(crate) fn read_data(&self) -> Result<RwLockReadGuard<'_, OperatorPlaneData>, CodedError> {
        self.inner.read().map_err(|_| {
            CodedError::new(
                CODE_STORE_IO,
                "Operator BIOS state lock poisoned.",
                "Restart the server.",
            )
        })
    }

    pub(crate) fn write_data(&self) -> Result<RwLockWriteGuard<'_, OperatorPlaneData>, CodedError> {
        self.inner.write().map_err(|_| {
            CodedError::new(
                CODE_STORE_IO,
                "Operator BIOS state lock poisoned.",
                "Restart the server.",
            )
        })
    }

    pub(crate) fn register_deployment_keys(
        &self,
        org: &OrgId,
        keys: Vec<TrustedKeyInfo>,
    ) -> Result<(), CodedError> {
        let mut guard = self.write_data()?;
        guard.active_deployment_keys.insert(org.clone(), keys);
        self.persist_data(&guard)
    }

    pub(crate) fn remove_deployment_keys(&self, org: &OrgId) -> Result<(), CodedError> {
        let mut guard = self.write_data()?;
        if guard.active_deployment_keys.remove(org).is_some() {
            self.persist_data(&guard)?;
        }
        Ok(())
    }

    pub(crate) fn list_deployment_keys(&self) -> Result<Vec<TrustedKeyInfo>, CodedError> {
        let orgs = self.organisation_directory.list()?;
        let guard = self.read_data()?;
        let mut keys = Vec::new();
        for org in orgs {
            if org.state == OrganisationState::Deleted {
                continue;
            }
            if let Some(org_keys) = guard.active_deployment_keys.get(&org.id) {
                for key in org_keys {
                    if !keys.contains(key) {
                        keys.push(key.clone());
                    }
                }
            }
        }
        Ok(keys)
    }

    pub(crate) fn record_org_audit(
        &self,
        kind: &str,
        actor: &str,
        target: &OrgId,
        summary: String,
    ) -> Result<(), CodedError> {
        let mut guard = self.write_data()?;
        append_operator_audit(
            &mut guard.audit,
            kind,
            actor,
            target.as_str(),
            summary,
            Timestamp::now(),
        );
        self.persist_data(&guard)
    }

    #[cfg(test)]
    pub(crate) fn audit_snapshot(&self) -> Result<Vec<OperatorAuditEntry>, CodedError> {
        Ok(self.read_data()?.audit.clone())
    }

    pub(crate) fn delete_lock_for(&self, org: &OrgId) -> Arc<tokio::sync::Mutex<()>> {
        if let Ok(mut locks) = self.delete_locks.lock() {
            return locks
                .entry(org.clone())
                .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(())))
                .clone();
        }
        Arc::new(tokio::sync::Mutex::new(()))
    }

    pub(crate) fn infrastructure_blob_dir(&self) -> Option<&Path> {
        match &self.backend {
            StorageBackend::Disk(_) => None,
            StorageBackend::Ha {
                object_store_dir, ..
            }
            | StorageBackend::Distributed {
                object_store_dir, ..
            } => Some(object_store_dir.as_path()),
            StorageBackend::Memory => None,
        }
    }

    pub(crate) fn state_dir(&self) -> Option<&Path> {
        match &self.backend {
            StorageBackend::Disk(dir) => Some(dir.as_path()),
            StorageBackend::Ha { state_dir, .. }
            | StorageBackend::Distributed { state_dir, .. } => Some(state_dir.as_path()),
            StorageBackend::Memory => None,
        }
    }

    pub(crate) async fn require_purge_control(&self, org: &OrgId, release_only: bool) {
        let ctrl = self.purge_control.lock().ok().and_then(|g| g.clone());
        if let Some(ctrl) = ctrl {
            if release_only {
                ctrl.release_and_clear(org).await;
            } else {
                ctrl.evict_cache_if_primary(org).await;
            }
        }
    }
}

pub(crate) fn append_operator_audit(
    audit: &mut Vec<OperatorAuditEntry>,
    kind: &str,
    actor: &str,
    target: &str,
    summary: String,
    timestamp: Timestamp,
) {
    let seq = audit.first().map_or(1, |head| head.seq.saturating_add(1));
    let prev_hash = audit
        .first()
        .map_or_else(|| GENESIS_AUDIT_HASH.to_owned(), |head| head.hash.clone());
    let id = format!("opa_{}", Uuid::now_v7().simple());
    let realm = "operator".to_owned();
    let hash = compute_operator_audit_hash(
        seq,
        &id,
        &timestamp.to_string(),
        &realm,
        kind,
        actor,
        target,
        &summary,
        &prev_hash,
    );
    audit.insert(
        0,
        OperatorAuditEntry {
            seq,
            id,
            timestamp,
            realm,
            kind: kind.to_owned(),
            actor: actor.to_owned(),
            target: target.to_owned(),
            summary,
            prev_hash,
            hash,
        },
    );
}

pub(crate) fn verify_operator_audit_chain(audit: &[OperatorAuditEntry]) -> bool {
    let mut expected_prev = GENESIS_AUDIT_HASH;
    for (idx, entry) in audit.iter().rev().enumerate() {
        let expected_seq = u64::try_from(idx.saturating_add(1)).unwrap_or(u64::MAX);
        if entry.seq != expected_seq
            || entry.realm != "operator"
            || entry.prev_hash != expected_prev
        {
            return false;
        }
        let expected_hash = compute_operator_audit_hash(
            entry.seq,
            &entry.id,
            &entry.timestamp.to_string(),
            &entry.realm,
            &entry.kind,
            &entry.actor,
            &entry.target,
            &entry.summary,
            &entry.prev_hash,
        );
        if entry.hash != expected_hash {
            return false;
        }
        expected_prev = &entry.hash;
    }
    true
}

#[allow(clippy::too_many_arguments)]
fn compute_operator_audit_hash(
    seq: u64,
    id: &str,
    timestamp: &str,
    realm: &str,
    kind: &str,
    actor: &str,
    target: &str,
    summary: &str,
    prev_hash: &str,
) -> String {
    let payload =
        format!("{seq}|{id}|{timestamp}|{realm}|{kind}|{actor}|{target}|{summary}|{prev_hash}");
    domain_sha256_hex(OPERATOR_AUDIT_DOMAIN, payload.as_bytes())
}

pub(crate) fn default_operator_data(now: Timestamp) -> OperatorPlaneData {
    let baseline = OperatorConfigSnapshot {
        revision_id: "cfg-rev-1".to_owned(),
        version: 1,
        capture_level: "metadata-only".to_owned(),
        privacy_profile: profile_for_identity(IdentityMode::default()).to_owned(),
        retention_preset: "default".to_owned(),
        hot_days: 30,
        activity_days: 184,
        decision_days: 396,
        audit_days: 396,
        otlp_enabled: false,
        release_channel: "stable".to_owned(),
        summary: "Initial applied operator runtime profile".to_owned(),
    };
    OperatorPlaneData {
        governance: OperatorGovernanceState {
            current: baseline.clone(),
            revisions: vec![OperatorRevisionRecord {
                revision_id: "cfg-rev-1".to_owned(),
                version: 1,
                state: ConfigRevLifecycle::Applied,
                author: "system".to_owned(),
                summary: baseline.summary.clone(),
                created_at: now.to_string(),
                applied_at: Some(now.to_string()),
                diff_lines: Vec::new(),
                config: baseline,
            }],
            target_upgrade_version: "0.2.0".to_owned(),
            targets: vec![
                TargetHealthRecord {
                    id: "target-relational".to_owned(),
                    name: "Primary relational store".to_owned(),
                    tier: 0,
                    kind: "Tier 0 core".to_owned(),
                    status: TargetHealthLifecycle::Healthy,
                    circuit_state: "closed".to_owned(),
                    failure_count: 0,
                    latency_ms: 4,
                    detail: "SQLite / PostgreSQL lease active with write fencing".to_owned(),
                    last_checked_at: now.to_string(),
                },
                TargetHealthRecord {
                    id: "target-lake-blob".to_owned(),
                    name: "Encrypted archive & blob lake".to_owned(),
                    tier: 1,
                    kind: "Tier 1 storage".to_owned(),
                    status: TargetHealthLifecycle::Healthy,
                    circuit_state: "closed".to_owned(),
                    failure_count: 0,
                    latency_ms: 11,
                    detail: "Parquet segments verified with SHA-256 chain".to_owned(),
                    last_checked_at: now.to_string(),
                },
                TargetHealthRecord {
                    id: "target-otlp-fanout".to_owned(),
                    name: "OTLP telemetry fan-out".to_owned(),
                    tier: 2,
                    kind: "Tier 2 exporter".to_owned(),
                    status: TargetHealthLifecycle::Degraded,
                    circuit_state: "half_open".to_owned(),
                    failure_count: 2,
                    latency_ms: 84,
                    detail: "Collector endpoint unconfigured or awaiting downstream target"
                        .to_owned(),
                    last_checked_at: now.to_string(),
                },
            ],
            drills: vec![BackupDrillStateRecord {
                drill_id: "drill-seed-01".to_owned(),
                kind: "backup".to_owned(),
                status: DrillLifecycle::Passed,
                snapshot_digest: sha256_hex(b"grdr-seed-backup-drill"),
                record_count: 24,
                verified_tables: 6,
                duration_ms: 12,
                executed_at: now.to_string(),
                actor: "system".to_owned(),
                note: "Initial baseline snapshot verification".to_owned(),
            }],
        },
        audit: Vec::new(),
        active_deployment_keys: BTreeMap::new(),
    }
}

fn profile_for_identity(mode: IdentityMode) -> &'static str {
    match mode {
        IdentityMode::Pseudonymous => "works-council",
        IdentityMode::Named => "standard",
    }
}

fn kv_to_coded(err: KvError) -> CodedError {
    match err {
        KvError::Storage(coded) => coded,
        KvError::Mismatch { current } => CodedError::new(
            CODE_NOT_FOUND,
            format!(
                "Operator BIOS state conflict (current version {:?}).",
                current
            ),
            "Retry the operator request.",
        ),
    }
}
