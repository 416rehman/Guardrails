// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Live primary `AppState` resolution across embedded `Disk` in-place organisation replacement.

use std::sync::Arc;

use grdr_model::CodedError;
use grdr_model::error::CODE_STORE_IO;
use grdr_ports::OrgId;
use grdr_schema::limits::LimitsConfig;
use grdr_server_config::dir_lock::DirLock;
use tokio::sync::{Mutex, RwLock};

use crate::connect_error::ApiError;
use crate::rpc::RpcState;

use super::access_audit::{
    AccessRead, delete_kv_access, operator_access_namespace, record_kv_access,
};
use super::organisation::Organisation;
use super::organisation_purge::TenantMaintenance;
use super::{
    AppState, BackendTrust, LeaseStart, OpenOrganisationArgs, OperatorPlaneState, SeedMode,
    StorageBackend,
};

pub(crate) struct LivePrimaryCell {
    operator_plane: Arc<OperatorPlaneState>,
    limits: Arc<LimitsConfig>,
    disk_dir_lock: std::sync::Mutex<Option<Arc<DirLock>>>,
    sync_lock: Mutex<()>,
    state: RwLock<AppState>,
}

/// Shared handle resolving the currently live primary [`AppState`]. Holds a strong reference to
/// the active cell while outer routers/services run; [`OperatorPlaneState`] retains only a [`Weak`]
/// handle so dropping outer listeners/state tears down all storage locks deterministically.
#[derive(Clone)]
pub(crate) struct LiveAppState {
    cell: Arc<LivePrimaryCell>,
}

impl LivePrimaryCell {
    fn new(app: &AppState) -> Arc<Self> {
        Arc::new(Self {
            operator_plane: Arc::clone(&app.operator_plane),
            limits: Arc::clone(&app.limits),
            disk_dir_lock: std::sync::Mutex::new(
                app.storage.as_ref().map(|store| store.dir_lock()),
            ),
            sync_lock: Mutex::new(()),
            state: RwLock::new(app.clone()),
        })
    }

    fn lock_dir_lock(&self) -> Result<std::sync::MutexGuard<'_, Option<Arc<DirLock>>>, CodedError> {
        self.disk_dir_lock.lock().map_err(|err| {
            CodedError::new(
                CODE_STORE_IO,
                format!("Live directory lock state is unavailable: {err}"),
                "Restart the server.",
            )
        })
    }

    fn dir_lock(&self, current: &AppState) -> Result<Option<Arc<DirLock>>, CodedError> {
        let guard = self.lock_dir_lock()?;
        Ok(guard
            .clone()
            .or_else(|| current.storage.as_ref().map(|store| store.dir_lock())))
    }

    fn remember_dir_lock(&self, dir_lock: Arc<DirLock>) -> Result<(), CodedError> {
        let mut guard = self.lock_dir_lock()?;
        *guard = Some(dir_lock);
        Ok(())
    }
}

impl LiveAppState {
    pub(crate) fn from_app(app: &AppState) -> Self {
        if let Ok(mut guard) = app.operator_plane.live_primary.lock() {
            if let Some(cell) = guard.upgrade() {
                return Self { cell };
            }
            let cell = LivePrimaryCell::new(app);
            *guard = Arc::downgrade(&cell);
            return Self { cell };
        }
        Self {
            cell: LivePrimaryCell::new(app),
        }
    }

    pub(crate) fn limits_config(&self) -> &Arc<LimitsConfig> {
        &self.cell.limits
    }

    pub(crate) fn operator_plane(&self) -> &Arc<OperatorPlaneState> {
        &self.cell.operator_plane
    }

    pub(crate) async fn active_apps(&self) -> Vec<AppState> {
        let mut apps = Vec::new();
        if let Ok(primary) = self.resolve().await {
            apps.push(primary);
        }
        let open: Vec<AppState> = self
            .cell
            .operator_plane
            .tenant_apps
            .lock()
            .ok()
            .and_then(|guard| guard.upgrade())
            .and_then(|registry| {
                registry
                    .lock()
                    .ok()
                    .map(|map| map.values().cloned().collect())
            })
            .unwrap_or_default();
        for app in open {
            if !apps.iter().any(|seen| Arc::ptr_eq(&seen.inner, &app.inner)) {
                apps.push(app);
            }
        }
        apps
    }

    pub(crate) fn current_in_cell(cell: &LivePrimaryCell) -> Option<AppState> {
        cell.state.try_read().ok().map(|guard| guard.clone())
    }

    /// Returns the live primary [`AppState`], opening and publishing any in-place replacement
    /// embedded `Disk` organisation when the directory advanced since `cell` was opened.
    pub(crate) async fn resolve(&self) -> Result<AppState, CodedError> {
        let current = self.cell.state.read().await.clone();
        if !matches!(current.operator_plane.backend, StorageBackend::Disk(_)) {
            return Ok(current);
        }
        let Some(latest) = current.organisation_directory.initial()? else {
            return Ok(current);
        };
        if matches_initial(&current, &latest) {
            return Ok(current);
        }
        self.sync_disk_primary().await
    }

    pub(crate) async fn resolve_api(&self) -> Result<AppState, ApiError> {
        self.resolve().await.map_err(ApiError::from)
    }

    async fn sync_disk_primary(&self) -> Result<AppState, CodedError> {
        let _sync = self.cell.sync_lock.lock().await;
        let current = self.cell.state.read().await.clone();
        let Some(latest) = current.organisation_directory.initial()? else {
            return Ok(current);
        };
        if matches_initial(&current, &latest) {
            return Ok(current);
        }

        let dir_lock = self.cell.dir_lock(&current)?;
        let has_data = latest.has_tenant_data();
        if !has_data && let Some(prev_storage) = &current.storage {
            prev_storage.retire_key();
        }
        let backend = current.operator_plane.backend.clone();
        let directory = Arc::clone(&current.organisation_directory);
        let operator = Arc::clone(&current.operator_plane);
        let role_bindings = Arc::clone(&current.role_bindings);
        let ca_pem = current.boot_ca_pem.clone();
        let bus_credentials = current.boot_bus_credentials.clone();
        let object_store_endpoint = current.boot_object_store_endpoint.clone();
        let keys_config = current.boot_keys_config.clone();
        let ephemeral_outbox = current.ephemeral_outbox;
        let outbox_key_file = current.outbox_key_file.clone();
        let lease_start = if has_data {
            LeaseStart::AwaitExpiry
        } else {
            LeaseStart::Standby
        };

        let mut next = tokio::task::spawn_blocking(move || {
            AppState::open_organisation_with_operator(OpenOrganisationArgs {
                backend,
                organisation: latest,
                organisation_directory: directory,
                operator_plane: operator,
                seed: SeedMode::Empty,
                trust: BackendTrust {
                    ca_pem: ca_pem.as_deref(),
                    bus_credentials: bus_credentials.as_deref().map(|secret| secret.as_str()),
                    object_store_endpoint: object_store_endpoint.as_deref(),
                    keys_config: keys_config.as_deref().map(|secret| secret.as_str()),
                },
                lease_start,
                reused_dir_lock: dir_lock,
                role_bindings: Some(role_bindings),
            })
        })
        .await
        .map_err(join_error)??;
        next.ephemeral_outbox = ephemeral_outbox;
        next.outbox_key_file = outbox_key_file;
        next.tls_rotation.forget_progress();
        next.operator_plane
            .attach_tenant_port(Arc::new(TenantMaintenance::from_app(&next)));

        if let Some(store) = &next.storage {
            self.cell.remember_dir_lock(store.dir_lock())?;
        }
        if has_data {
            next.start_organisation_outbox_delivery().await?;
        }
        if let Some(prev_storage) = &current.storage {
            prev_storage.retire_key();
        }
        *self.cell.state.write().await = next.clone();
        Ok(next)
    }
}

impl RpcState for LiveAppState {
    fn organisation(&self) -> Option<&OrgId> {
        None
    }

    fn limits(&self) -> &Arc<LimitsConfig> {
        self.limits_config()
    }

    fn role_source(&self) -> &dyn crate::access::RoleSource {
        &self.cell.operator_plane.kv
    }

    fn app_state(&self) -> Option<&AppState> {
        None
    }

    fn confirm_kv(&self, _plane: crate::auth::AuthPlane) -> &crate::store::kv::DurableKv {
        &self.cell.operator_plane.kv
    }

    fn record_access(&self, read: AccessRead<'_>) -> Result<String, CodedError> {
        if read.operator {
            return record_kv_access(
                &self.cell.operator_plane.kv,
                operator_access_namespace(),
                read,
            );
        }
        let guard = self.cell.state.try_read().map_err(|_| {
            CodedError::new(
                CODE_STORE_IO,
                "Tenant state is temporarily unavailable while rotating.",
                "Retry the request.",
            )
        })?;
        AppState::record_access(&guard, read)
    }

    fn delete_access_record(&self, operator: bool, key: &str) -> Result<(), CodedError> {
        if operator {
            return delete_kv_access(
                &self.cell.operator_plane.kv,
                operator_access_namespace(),
                key,
            );
        }
        let guard = self.cell.state.try_read().map_err(|_| {
            CodedError::new(
                CODE_STORE_IO,
                "Tenant state is temporarily unavailable while rotating.",
                "Retry the request.",
            )
        })?;
        AppState::delete_access_record(&guard, operator, key)
    }
}

fn matches_initial(app: &AppState, latest: &Organisation) -> bool {
    app.org_id() == &latest.id && app.storage.is_some() == latest.has_tenant_data()
}

fn join_error(err: tokio::task::JoinError) -> CodedError {
    CodedError::new(
        CODE_STORE_IO,
        format!("Opening replacement organisation state stopped: {err}"),
        "Check server logs and retry.",
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::access_audit::AccessChannel;
    use crate::store::organisation_tests::tenant;

    #[tokio::test]
    async fn tenant_access_audit_never_falls_back_to_operator_kv_under_write_contention() {
        let app = tenant("Audit Realm Co", "acc_audit_realm");
        let live = LiveAppState::from_app(&app);
        let write_guard = live.cell.state.write().await;

        let read_err = live
            .record_access(AccessRead {
                request_id: Some("req-1"),
                organisation: app.org_id().as_str(),
                principal: "usr_1",
                channel: AccessChannel::Api,
                operator: false,
                method: "Test/Read".into(),
                target: "tgt".into(),
                rows: 1,
            })
            .unwrap_err();
        assert_eq!(read_err.code, CODE_STORE_IO);

        let delete_err = live.delete_access_record(false, "any-key").unwrap_err();
        assert_eq!(delete_err.code, CODE_STORE_IO);

        let op_rows = live
            .cell
            .operator_plane
            .kv
            .list::<serde_json::Value>(operator_access_namespace(), "")
            .unwrap();
        assert!(
            op_rows.is_empty(),
            "tenant access audit must never enter operator KV"
        );
        drop(write_guard);
    }
}
