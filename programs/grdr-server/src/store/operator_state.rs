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

use grdr_crypto::{AeadKey, SigningKeypair, load_or_create_keypair};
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

pub(crate) use super::operator_audit::{
    OperatorAuditEntry, append_operator_audit, verify_operator_audit_chain,
};

use super::kv::{DurableKv, Expect, KvError, ProcessMap};
use super::organisation::{OrganisationDirectory, OrganisationState};
use super::persistence::EmbeddedStorage;
use super::surfaces_types::{
    ConfigRevLifecycle, OperatorConfigSnapshot, OperatorGovernanceState, OperatorRevisionRecord,
};
use super::{AppState, LiveStreamTicket, StorageBackend, StoreData};

const NS_OPERATOR_BIOS: &str = "operator.bios";
const KEY_OPERATOR_STATE: &str = "state";
const OPERATOR_COOKIE_REALM: &str = "bff.operator.v1";

pub(crate) trait TenantPurgeControl: Send + Sync {
    fn release_and_clear<'a>(
        &'a self,
        org: &'a OrgId,
    ) -> Pin<Box<dyn Future<Output = ()> + Send + 'a>>;

    fn evict_cache_if_primary<'a>(
        &'a self,
        org: &'a OrgId,
    ) -> Pin<Box<dyn Future<Output = ()> + Send + 'a>>;

    /// Legal holds of an organisation whose records live only in this process's memory.
    fn legal_holds<'a>(
        &'a self,
        org: &'a OrgId,
    ) -> Pin<Box<dyn Future<Output = Vec<grdr_comply::Hold>> + Send + 'a>>;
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
    pub(crate) boot_bus_credentials: Option<Arc<zeroize::Zeroizing<String>>>,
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
                storage.retire_key();
            }
            if let Some(active) = self.active_storages.upgrade()
                && let Ok(mut guard) = active.lock()
                && let Some(weak) = guard.remove(org)
                && let Some(store) = weak.upgrade()
            {
                store.retire_key();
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

    fn legal_holds<'a>(
        &'a self,
        org: &'a OrgId,
    ) -> Pin<Box<dyn Future<Output = Vec<grdr_comply::Hold>> + Send + 'a>> {
        Box::pin(async move {
            if org != &self.primary_org {
                return Vec::new();
            }
            let Some(inner) = self.inner.upgrade() else {
                return Vec::new();
            };
            let guard = inner.read().await;
            guard
                .surfaces
                .compliance
                .as_ref()
                .map(|c| c.legal_holds.clone())
                .unwrap_or_default()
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
        boot_bus_credentials: Option<&str>,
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
            boot_bus_credentials: boot_bus_credentials
                .map(|secret| Arc::new(zeroize::Zeroizing::new(secret.to_string()))),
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
        let mut next = guard.clone();
        append_operator_audit(
            &mut next.audit,
            kind,
            actor,
            target.as_str(),
            summary,
            Timestamp::now(),
        );
        self.persist_data(&next)?;
        *guard = next;
        Ok(())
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
            targets: Vec::new(),
            drills: Vec::new(),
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
