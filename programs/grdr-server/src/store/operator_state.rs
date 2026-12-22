// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! State of the Operator Plane (`opr_`, `grdr.operator.v1alpha1`): governance, the signed audit
//! ledger and deployment keys in `operator_kv`, which sits beside the organisation directory and
//! is reached only through the operator's own store.
//!
//! Never holds tenant `StoreData`, a tenant store or tenant `DurableKv`. Tenant work an
//! organisation's deletion needs runs behind [`TenantPort`], which reports hold counts only.

use std::collections::BTreeMap;
use std::future::Future;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::{Arc, Mutex, Weak};

use jiff::Timestamp;
use tokio::sync::broadcast;

use grdr_crypto::{AeadKey, SigningKeypair, load_or_create_keypair};
use grdr_model::CodedError;
use grdr_model::error::CODE_STORE_IO;
use grdr_model::proto_conv::server_health_to_proto;
use grdr_ports::OrgId;
use grdr_proto::api::overview::GetHealthResponse;
use grdr_proto::common::{CollectionKind, RevisionMeta};
use grdr_schema::limits::LimitsConfig;

use crate::aip::revision::RevisionTable;
use crate::auth::AuthContext;
use crate::rpc::RpcState;

use super::StorageBackend;
use super::kv::{DurableKv, KvError};
use super::operator_ceiling::{HeldCeiling, OperatorCeiling};
use super::operator_realm::OperatorRealmStore;
use super::organisation::OrganisationDirectory;

const OPERATOR_COOKIE_REALM: &str = "bff.operator.v1";

pub(crate) type PortFuture<'a, T> =
    Pin<Box<dyn Future<Output = Result<T, CodedError>> + Send + 'a>>;

/// What the tenant plane did when asked to shred an organisation's data.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ShredOutcome {
    /// Credentials, key material and rows are gone. Relational rows are deleted, not
    /// crypto-shredded (#143): they stay in backups and WAL until those expire.
    RowsDeleted,
    /// Another replica serves the organisation's event store and shreds it there.
    ServedElsewhere,
}

/// The narrow tenant-plane port the operator needs to delete an organisation. It reports hold
/// counts and outcomes, never tenant content, and the tenant plane does the work with its own
/// role.
pub(crate) trait TenantPort: Send + Sync {
    /// How many legal holds pin the organisation's data.
    fn hold_count<'a>(&'a self, org: &'a OrgId) -> PortFuture<'a, usize>;

    /// Stops serving the organisation, destroys its credentials and key, and deletes its rows,
    /// files and blobs. Refuses while a hold pins it.
    fn shred<'a>(&'a self, org: &'a OrgId) -> PortFuture<'a, ShredOutcome>;

    /// Drops what this replica still holds for an organisation that is already deleted.
    fn forget<'a>(&'a self, org: &'a OrgId) -> PortFuture<'a, ()>;

    /// Reads an organisation's overview under its tenant context (`D-70`).
    fn support_overview<'a>(
        &'a self,
        org: &'a OrgId,
    ) -> PortFuture<'a, grdr_model::OverviewResponse>;

    /// Reads an organisation's filtered administrative audit snapshot under its tenant context.
    fn support_audit_snapshot<'a>(
        &'a self,
        org: &'a OrgId,
    ) -> PortFuture<'a, Vec<grdr_model::AuditEntry>>;

    /// Appends one support audit entry to the target organisation's log.
    fn append_support_audit<'a>(
        &'a self,
        org: &'a OrgId,
        entry: grdr_model::AuditEntry,
    ) -> PortFuture<'a, ()>;

    /// Stores the break-glass alert finding in the target organisation's store.
    fn raise_break_glass_notice<'a>(
        &'a self,
        grant: &'a super::support_access::SupportGrantRecord,
        verb: &'a str,
    ) -> PortFuture<'a, ()>;

    /// Removes the break-glass alert finding when its grant change did not land.
    fn withdraw_break_glass_notice<'a>(
        &'a self,
        grant: &'a super::support_access::SupportGrantRecord,
        verb: &'a str,
    ) -> PortFuture<'a, ()>;

    /// Broadcasts a live notification event if the target organisation has open Console listeners.
    fn emit_support_live(&self, org: &OrgId, scope: &'static str, topic: &str, summary: String);

    /// Trims expired support audit entries across open or named organisations.
    fn prune_support_audit<'a>(
        &'a self,
        cutoff: Timestamp,
        orgs: &'a [OrgId],
    ) -> PortFuture<'a, ()>;

    /// Reads fleet daemon versions and database schema health metadata for upgrade preflight.
    fn preflight_metadata<'a>(&'a self) -> PortFuture<'a, (Vec<String>, Result<u32, CodedError>)>;

    /// Probes the event lake manifest metadata without reading tenant event records.
    fn event_lake_probe<'a>(&'a self) -> PortFuture<'a, Result<String, String>>;
}

pub(crate) type TenantAppsRegistry = Mutex<BTreeMap<OrgId, super::AppState>>;
pub(crate) type WeakCeilingTarget = (
    Weak<tokio::sync::RwLock<super::StoreData>>,
    Weak<RevisionTable>,
);

#[derive(Clone)]
pub struct OperatorPlaneState {
    pub(crate) organisation_directory: Arc<OrganisationDirectory>,
    pub(crate) kv: DurableKv,
    pub(crate) realm: Arc<OperatorRealmStore>,
    pub(crate) ceiling: Arc<std::sync::RwLock<HeldCeiling>>,
    pub(crate) ceiling_epoch: Arc<std::sync::atomic::AtomicU64>,
    pub(crate) ceiling_targets: Arc<Mutex<Vec<WeakCeilingTarget>>>,
    pub(crate) role_bindings: Arc<crate::access::RoleBindings>,
    pub(crate) revisions: Arc<RevisionTable>,
    pub(crate) cookie_key: AeadKey,
    pub(crate) limits: Arc<LimitsConfig>,
    pub(crate) defaults: Arc<grdr_wire::defaults::ResolvedDefaults>,
    pub(crate) backend: StorageBackend,
    /// Names this process in deployment-wide claims, such as an organisation's shred.
    pub(crate) replica_id: String,
    pub(crate) tenant_port: Arc<Mutex<Option<Arc<dyn TenantPort>>>>,
    pub(crate) delete_locks: Arc<Mutex<BTreeMap<OrgId, Arc<tokio::sync::Mutex<()>>>>>,
    pub(crate) disk_create_lock: Arc<tokio::sync::Mutex<()>>,
    pub(crate) org_lifecycle_tx: broadcast::Sender<OrgId>,
    pub(crate) live_primary: Arc<Mutex<Weak<super::live_state::LivePrimaryCell>>>,
    pub(crate) tls_rotation: Arc<crate::tls_rotation::TlsRotation>,
    pub(crate) policy_gate: Arc<tokio::sync::Mutex<()>>,
    pub(crate) tenant_apps: Arc<Mutex<Weak<TenantAppsRegistry>>>,
}

impl RpcState for OperatorPlaneState {
    fn organisation(&self) -> Option<&OrgId> {
        None
    }

    fn limits(&self) -> &Arc<LimitsConfig> {
        &self.limits
    }

    fn role_source(&self) -> &dyn crate::access::RoleSource {
        &self.kv
    }

    fn app_state(&self) -> Option<&super::AppState> {
        None
    }

    fn confirm_kv(&self, _plane: crate::auth::AuthPlane) -> &DurableKv {
        &self.kv
    }

    fn record_access(
        &self,
        read: super::access_audit::AccessRead<'_>,
    ) -> Result<String, CodedError> {
        super::access_audit::record_kv_access(
            &self.kv,
            super::access_audit::operator_access_namespace(),
            read,
        )
    }

    fn delete_access_record(&self, _operator: bool, key: &str) -> Result<(), CodedError> {
        super::access_audit::delete_kv_access(
            &self.kv,
            super::access_audit::operator_access_namespace(),
            key,
        )
    }
}

impl OperatorPlaneState {
    #[cfg(test)]
    pub(crate) fn open(
        backend: &StorageBackend,
        organisation_directory: Arc<OrganisationDirectory>,
        limits: Arc<LimitsConfig>,
    ) -> Result<Self, CodedError> {
        Self::open_with_defaults(backend, organisation_directory, limits, None)
    }

    pub(crate) fn open_with_defaults(
        backend: &StorageBackend,
        organisation_directory: Arc<OrganisationDirectory>,
        limits: Arc<LimitsConfig>,
        defaults_override: Option<Arc<grdr_wire::defaults::ResolvedDefaults>>,
    ) -> Result<Self, CodedError> {
        let defaults = match defaults_override {
            Some(defaults) => defaults,
            None => Arc::new(super::defaults_source::load_server_defaults()?),
        };
        let state_dir = state_dir(backend);
        let operator_key = match &state_dir {
            Some(dir) => load_or_create_keypair(
                &dir.join(grdr_server_config::state_layout::OPERATOR_KEY_FILE),
            )
            .map_err(|e| key_error(format!("Failed loading the operator keypair: {e}")))?,
            None => SigningKeypair::generate()
                .map_err(|e| key_error(format!("Failed generating the operator keypair: {e}")))?,
        };
        let jobs = Arc::new(match &state_dir {
            Some(dir) => grdr_jobs::SqliteJobJournal::open(
                &dir.join(grdr_server_config::state_layout::OPERATOR_JOBS_FILE),
            )?,
            None => grdr_jobs::SqliteJobJournal::open_in_memory()?,
        });
        let kv = DurableKv::for_operator_directory(organisation_directory.clone(), jobs);
        let realm = Arc::new(OperatorRealmStore::load_or_init(
            &kv,
            &operator_key,
            &limits.server.operator,
            &defaults,
            super::operator_realm::anchor::AuditAnchor::in_state_dir(state_dir.as_deref()),
        )?);
        let (version, governance) = realm.snapshot_governance(&kv)?;
        Ok(Self {
            organisation_directory,
            kv,
            realm,
            ceiling: Arc::new(std::sync::RwLock::new(HeldCeiling::current(
                version,
                &governance.current,
            ))),
            ceiling_epoch: Arc::default(),
            ceiling_targets: Arc::default(),
            role_bindings: Arc::default(),
            revisions: Arc::new(RevisionTable::new()),
            cookie_key: operator_key.derive_aead_key(OPERATOR_COOKIE_REALM),
            limits,
            defaults,
            backend: backend.clone(),
            replica_id: format!("grdr-server/{}", uuid::Uuid::new_v4()),
            tenant_port: Arc::new(Mutex::new(None)),
            delete_locks: Arc::new(Mutex::new(BTreeMap::new())),
            disk_create_lock: Arc::new(tokio::sync::Mutex::new(())),
            org_lifecycle_tx: broadcast::channel(64).0,
            live_primary: Arc::new(Mutex::new(Weak::new())),
            tls_rotation: Arc::default(),
            policy_gate: Arc::new(tokio::sync::Mutex::new(())),
            tenant_apps: Arc::new(Mutex::new(Weak::new())),
        })
    }

    pub(crate) fn attach_tenant_port(&self, port: Arc<dyn TenantPort>) {
        if let Ok(mut guard) = self.tenant_port.lock() {
            *guard = Some(port);
        }
    }

    pub(crate) fn tenant_port(&self) -> Result<Arc<dyn TenantPort>, CodedError> {
        self.tenant_port
            .lock()
            .ok()
            .and_then(|guard| guard.clone())
            .ok_or_else(|| {
                CodedError::new(
                    CODE_STORE_IO,
                    "The tenant plane is not ready to delete organisations.",
                    "Retry once the server has finished starting.",
                )
            })
    }

    /// The deployment-wide ceiling every organisation's effective settings are narrowed by.
    pub(crate) fn ceiling(&self) -> OperatorCeiling {
        self.ceiling
            .read()
            .map_or(OperatorCeiling::MOST_PRIVATE, |held| held.effective())
    }

    pub(crate) fn register_ceiling_target(&self, app: &super::AppState) {
        if let Ok(mut guard) = self.ceiling_targets.lock() {
            guard.retain(|(data, revs)| data.strong_count() > 0 && revs.strong_count() > 0);
            guard.push((Arc::downgrade(&app.inner), Arc::downgrade(&app.revisions)));
        }
    }

    pub(crate) fn revision_for(
        &self,
        auth: &AuthContext,
        collection: CollectionKind,
        scope_key: &str,
    ) -> RevisionMeta {
        self.revisions
            .meta_for(collection, &auth.tenant_id, 0, scope_key)
    }

    pub(crate) fn deployment_health(&self) -> GetHealthResponse {
        GetHealthResponse {
            status: server_health_to_proto(grdr_model::ServerHealth::Healthy),
            version: env!("CARGO_PKG_VERSION").into(),
            storage_mode: None,
            timestamp: Timestamp::now().to_string(),
        }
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

    /// The object store root, checked for reachability without reading any organisation's data.
    pub(crate) fn object_store_root(&self) -> Option<PathBuf> {
        match &self.backend {
            StorageBackend::Memory => None,
            StorageBackend::Disk(dir) => {
                Some(dir.join(grdr_server_config::state_layout::BLOBS_DIR))
            }
            StorageBackend::Ha { lake, .. } | StorageBackend::Distributed { lake, .. } => {
                match lake {
                    grdr_server_config::ClusterLake::Dir(dir) => Some(dir.clone()),
                    grdr_server_config::ClusterLake::S3(_) => None,
                }
            }
        }
    }
}

fn state_dir(backend: &StorageBackend) -> Option<PathBuf> {
    match backend {
        StorageBackend::Disk(dir) => Some(dir.clone()),
        StorageBackend::Ha { state_dir, .. } | StorageBackend::Distributed { state_dir, .. } => {
            Some(state_dir.clone())
        }
        StorageBackend::Memory => None,
    }
}

fn key_error(message: String) -> CodedError {
    CodedError::new(
        CODE_STORE_IO,
        message,
        "Check permissions on the server state directory and the OS entropy source.",
    )
}

pub(super) fn kv_error(err: KvError) -> CodedError {
    match err {
        KvError::Storage(coded) => coded,
        KvError::Mismatch { .. } => CodedError::new(
            grdr_model::error::CODE_CONFLICT,
            "The operator record changed while it was written.",
            "Retry the operator request.",
        ),
    }
}
