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
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::{Arc, Mutex};

use jiff::Timestamp;
use tokio::sync::broadcast;

use grdr_crypto::{AeadKey, SigningKeypair, load_or_create_keypair};
use grdr_model::error::CODE_STORE_IO;
use grdr_model::proto_conv::server_health_to_proto;
use grdr_model::{CodedError, TrustedKeyInfo};
use grdr_ports::OrgId;
use grdr_ports::operator_namespaces::{OPERATOR_DEPLOYMENT_KEYS, OPERATOR_ORG_DEPLOYMENTS};
use grdr_proto::api::overview::GetHealthResponse;
use grdr_proto::common::{CollectionKind, RevisionMeta};
use grdr_schema::limits::LimitsConfig;

use crate::aip::revision::RevisionTable;
use crate::auth::AuthContext;
use crate::rpc::RpcState;

use super::StorageBackend;
use super::kv::{DurableKv, Expect, KvError};
use super::operator_ceiling::{CeilingCell, OperatorCeiling};
use super::operator_realm::OperatorRealmStore;
use super::organisation::{OrganisationDirectory, OrganisationState};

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
}

#[derive(Clone)]
pub struct OperatorPlaneState {
    pub(crate) organisation_directory: Arc<OrganisationDirectory>,
    pub(crate) kv: DurableKv,
    pub(crate) realm: Arc<OperatorRealmStore>,
    pub(crate) ceiling: CeilingCell,
    pub(crate) revisions: Arc<RevisionTable>,
    pub(crate) cookie_key: AeadKey,
    pub(crate) limits: Arc<LimitsConfig>,
    pub(crate) backend: StorageBackend,
    /// Names this process in deployment-wide claims, such as an organisation's shred.
    pub(crate) replica_id: String,
    pub(crate) tenant_port: Arc<Mutex<Option<Arc<dyn TenantPort>>>>,
    pub(crate) delete_locks: Arc<Mutex<BTreeMap<OrgId, Arc<tokio::sync::Mutex<()>>>>>,
    pub(crate) org_lifecycle_tx: broadcast::Sender<OrgId>,
}

impl RpcState for OperatorPlaneState {
    fn organisation(&self) -> Option<&OrgId> {
        None
    }

    fn limits(&self) -> &Arc<LimitsConfig> {
        &self.limits
    }

    fn app_state(&self) -> Option<&super::AppState> {
        None
    }

    fn record_access(&self, read: super::access_audit::AccessRead<'_>) -> Result<(), CodedError> {
        super::access_audit::record_kv_access(
            &self.kv,
            super::access_audit::operator_access_namespace(),
            read,
        )
    }
}

impl OperatorPlaneState {
    pub(crate) fn open(
        backend: &StorageBackend,
        organisation_directory: Arc<OrganisationDirectory>,
        limits: Arc<LimitsConfig>,
    ) -> Result<Self, CodedError> {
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
        let kv = DurableKv::new_operator(organisation_directory.clone(), jobs);
        let realm = Arc::new(OperatorRealmStore::load_or_init(
            &kv,
            &operator_key,
            limits.server.operator.max_audit_entries,
        )?);
        let (_, governance) = realm.snapshot_governance(&kv)?;
        Ok(Self {
            organisation_directory,
            kv,
            realm,
            ceiling: CeilingCell::new(OperatorCeiling::from_snapshot(&governance.current)),
            revisions: Arc::new(RevisionTable::new()),
            cookie_key: operator_key.derive_aead_key(OPERATOR_COOKIE_REALM),
            limits,
            backend: backend.clone(),
            replica_id: format!("grdr-server/{}", uuid::Uuid::new_v4()),
            tenant_port: Arc::new(Mutex::new(None)),
            delete_locks: Arc::new(Mutex::new(BTreeMap::new())),
            org_lifecycle_tx: broadcast::channel(64).0,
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
        self.ceiling.get()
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

    pub(crate) fn register_deployment_keys(
        &self,
        org: &OrgId,
        keys: &[TrustedKeyInfo],
    ) -> Result<(), CodedError> {
        let existing = self
            .kv
            .get::<Vec<TrustedKeyInfo>>(OPERATOR_DEPLOYMENT_KEYS, org.as_str())
            .map_err(kv_error)?;
        self.kv
            .put(OPERATOR_DEPLOYMENT_KEYS, org.as_str(), Expect::Any, &keys)
            .map(|_| ())
            .map_err(kv_error)?;
        if let Some(previous) = existing {
            for old in previous.value {
                if !keys.iter().any(|k| k.key_id == old.key_id) {
                    let _ = self.kv.delete(
                        OPERATOR_ORG_DEPLOYMENTS,
                        &deployment_key_org_key(&old.key_id),
                    );
                }
            }
        }
        for key in keys {
            let org_str = org.as_str().to_owned();
            self.kv
                .put(
                    OPERATOR_ORG_DEPLOYMENTS,
                    &deployment_key_org_key(&key.key_id),
                    Expect::Any,
                    &org_str,
                )
                .map_err(kv_error)?;
        }
        Ok(())
    }

    pub(crate) fn remove_deployment_keys(&self, org: &OrgId) -> Result<(), CodedError> {
        if let Some(stored) = self
            .kv
            .get::<Vec<TrustedKeyInfo>>(OPERATOR_DEPLOYMENT_KEYS, org.as_str())
            .map_err(kv_error)?
        {
            for key in stored.value {
                self.kv
                    .delete(
                        OPERATOR_ORG_DEPLOYMENTS,
                        &deployment_key_org_key(&key.key_id),
                    )
                    .map_err(kv_error)?;
            }
        }
        if let Some(dep) = self
            .kv
            .get::<String>(OPERATOR_ORG_DEPLOYMENTS, &org_deployment_key(org))
            .map_err(kv_error)?
        {
            self.kv
                .delete(OPERATOR_ORG_DEPLOYMENTS, &deployment_org_key(&dep.value))
                .map_err(kv_error)?;
            self.kv
                .delete(OPERATOR_ORG_DEPLOYMENTS, &org_deployment_key(org))
                .map_err(kv_error)?;
        }
        self.kv
            .delete(OPERATOR_DEPLOYMENT_KEYS, org.as_str())
            .map_err(kv_error)
    }

    pub(crate) fn ensure_organisation_deployment_id(
        &self,
        org: &OrgId,
        local_dir: Option<&Path>,
    ) -> Result<String, CodedError> {
        let org_key = org_deployment_key(org);
        let org_str = org.as_str().to_owned();
        if let Some(existing) = self
            .kv
            .get::<String>(OPERATOR_ORG_DEPLOYMENTS, &org_key)
            .map_err(kv_error)?
        {
            if let Some(dir) = local_dir {
                let path = dir.join(grdr_server_config::state_layout::DEPLOYMENT_ID_FILE);
                if std::fs::read_to_string(&path)
                    .ok()
                    .map(|s| s.trim().to_owned())
                    != Some(existing.value.clone())
                {
                    crate::fleet_reply::write_deployment_id(dir, &existing.value)?;
                }
            }
            self.kv
                .put(
                    OPERATOR_ORG_DEPLOYMENTS,
                    &deployment_org_key(&existing.value),
                    Expect::Any,
                    &org_str,
                )
                .map_err(kv_error)?;
            return Ok(existing.value);
        }
        let proposed = crate::fleet_reply::load_or_create_deployment_id(local_dir)?;
        match self.kv.put(
            OPERATOR_ORG_DEPLOYMENTS,
            &org_key,
            Expect::Absent,
            &proposed,
        ) {
            Ok(_) => {
                self.kv
                    .put(
                        OPERATOR_ORG_DEPLOYMENTS,
                        &deployment_org_key(&proposed),
                        Expect::Any,
                        &org_str,
                    )
                    .map_err(kv_error)?;
                Ok(proposed)
            }
            Err(KvError::Mismatch { .. }) => {
                let winner = self
                    .kv
                    .get::<String>(OPERATOR_ORG_DEPLOYMENTS, &org_key)
                    .map_err(kv_error)?
                    .ok_or_else(|| kv_error(KvError::Mismatch { current: None }))?
                    .value;
                if let Some(dir) = local_dir
                    && winner != proposed
                {
                    crate::fleet_reply::write_deployment_id(dir, &winner)?;
                }
                self.kv
                    .put(
                        OPERATOR_ORG_DEPLOYMENTS,
                        &deployment_org_key(&winner),
                        Expect::Any,
                        &org_str,
                    )
                    .map_err(kv_error)?;
                Ok(winner)
            }
            Err(err) => Err(kv_error(err)),
        }
    }

    pub(crate) fn deployment_organisation(
        &self,
        deployment_id: &str,
    ) -> Result<Option<OrgId>, CodedError> {
        let Some(stored) = self
            .kv
            .get::<String>(OPERATOR_ORG_DEPLOYMENTS, &deployment_org_key(deployment_id))
            .map_err(kv_error)?
        else {
            return Ok(None);
        };
        Ok(OrgId::new(stored.value).ok())
    }

    pub(crate) fn deployment_key_organisation(
        &self,
        key_id: &str,
    ) -> Result<Option<(OrgId, TrustedKeyInfo)>, CodedError> {
        let Some(org_entry) = self
            .kv
            .get::<String>(OPERATOR_ORG_DEPLOYMENTS, &deployment_key_org_key(key_id))
            .map_err(kv_error)?
        else {
            return Ok(None);
        };
        let Ok(org) = OrgId::new(org_entry.value) else {
            return Ok(None);
        };
        let Some(keys) = self
            .kv
            .get::<Vec<TrustedKeyInfo>>(OPERATOR_DEPLOYMENT_KEYS, org.as_str())
            .map_err(kv_error)?
        else {
            return Ok(None);
        };
        Ok(keys
            .value
            .into_iter()
            .find(|key| key.key_id == key_id)
            .map(|key| (org, key)))
    }

    pub(crate) fn list_deployment_keys(&self) -> Result<Vec<TrustedKeyInfo>, CodedError> {
        let mut keys = Vec::new();
        for org in self.organisation_directory.list()? {
            if org.state == OrganisationState::Deleted {
                continue;
            }
            let stored = self
                .kv
                .get::<Vec<TrustedKeyInfo>>(OPERATOR_DEPLOYMENT_KEYS, org.id.as_str())
                .map_err(kv_error)?;
            for key in stored.map(|entry| entry.value).unwrap_or_default() {
                if !keys.contains(&key) {
                    keys.push(key);
                }
            }
        }
        Ok(keys)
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
            StorageBackend::Ha {
                object_store_dir, ..
            }
            | StorageBackend::Distributed {
                object_store_dir, ..
            } => Some(object_store_dir.clone()),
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

fn kv_error(err: KvError) -> CodedError {
    match err {
        KvError::Storage(coded) => coded,
        KvError::Mismatch { .. } => CodedError::new(
            grdr_model::error::CODE_CONFLICT,
            "The operator record changed while it was written.",
            "Retry the operator request.",
        ),
    }
}

fn org_deployment_key(org: &OrgId) -> String {
    format!("org/{}", org.as_str())
}

fn deployment_org_key(deployment_id: &str) -> String {
    format!("dep/{deployment_id}")
}

fn deployment_key_org_key(key_id: &str) -> String {
    format!("kid/{key_id}")
}
