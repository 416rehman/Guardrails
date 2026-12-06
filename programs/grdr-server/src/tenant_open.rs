// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Opening and closing the secondary organisations a tenant listener serves. On a cluster the
//! reconcile loop opens every organisation that still holds data (active, suspended or
//! deleting) from the replica's directory copy and closes deleted ones, so routing by a session
//! cookie, a device deployment id or a webhook instance works on every replica and after a
//! restart. A request opens storage by itself only for such an organisation that is not open
//! yet; what it may then do is decided by lifecycle admission (`auth_tenant`).

use std::sync::Arc;

use axum::Router;
use grdr_model::CodedError;
use grdr_model::error::CODE_STORE_IO;
use grdr_ports::OrgId;
use tokio::sync::broadcast::error::RecvError;

use super::tenant_dispatch::{Target, TenantListener, route_webhooks};
use crate::auth::AuthPlane;
use crate::bff::Bff;
use crate::connect_error::ApiError;
use crate::routes::build_console_router_with_federation;
use crate::rpc::permission_denied_err;
use crate::store::organisation::Organisation;
use crate::store::{AppState, LeaseStart, StorageBackend};

impl TenantListener {
    pub(super) async fn router_for(&self, target: Target) -> Result<Router, ApiError> {
        let (raw, verified) = match target {
            Target::Credential(raw) => (raw, true),
            Target::Hint(raw) => (raw, false),
        };
        let unknown = || {
            if verified {
                Err(denied())
            } else {
                Ok(self.primary_router.clone())
            }
        };
        let Ok(id) = OrgId::new(raw) else {
            return unknown();
        };
        let record = match self.primary.organisation_directory.current(&id)? {
            Some(record) if record.has_tenant_data() => record,
            _ => {
                self.close(&id).await;
                return unknown();
            }
        };
        if let Some(router) = self.others.lock().await.get(&id).cloned() {
            return Ok(router);
        }
        self.open(record).await
    }

    /// Keeps the open organisations equal to the directory's ones that hold data: at start, after every
    /// lifecycle change on this replica, and at the tenancy confirm interval for changes made on
    /// other replicas.
    pub(super) async fn reconcile_forever(self: Arc<Self>) {
        if !matches!(
            self.primary.operator_plane.backend,
            StorageBackend::Ha { .. } | StorageBackend::Distributed { .. }
        ) {
            return;
        }
        let mut changes = self.primary.operator_plane.org_lifecycle_tx.subscribe();
        let mut ticker =
            tokio::time::interval(self.primary.organisation_directory.confirm_interval());
        loop {
            tokio::select! {
                _ = ticker.tick() => {}
                change = changes.recv() => {
                    if matches!(change, Err(RecvError::Closed)) {
                        return;
                    }
                }
            }
            if let Err(err) = self.reconcile().await {
                tracing::warn!(
                    reason = err.reason(),
                    "Reconciling open organisations failed"
                );
            }
        }
    }

    async fn reconcile(&self) -> Result<(), ApiError> {
        let directory = self.primary.organisation_directory.clone();
        let records = tokio::task::spawn_blocking(move || directory.confirm())
            .await
            .map_err(join_failed)??;
        for record in records {
            if &record.id == self.primary.org_id() {
                continue;
            }
            if !record.has_tenant_data() {
                self.close(&record.id).await;
                continue;
            }
            if self.others.lock().await.contains_key(&record.id) {
                continue;
            }
            let id = record.id.clone();
            if let Err(err) = self.open(record).await {
                tracing::warn!(organisation = %id, reason = err.reason(), "Organisation did not open");
            }
        }
        Ok(())
    }

    /// Opens one organisation. Requests for the same organisation wait for one open; others
    /// open alongside it. Storage opens as a standby without waiting for a lease another
    /// replica holds, so no request waits behind another organisation's lease.
    async fn open(&self, record: Organisation) -> Result<Router, ApiError> {
        let id = record.id.clone();
        let flight = self
            .opening
            .lock()
            .await
            .entry(id.clone())
            .or_default()
            .clone();
        let _opening = flight.lock().await;
        if let Some(router) = self.others.lock().await.get(&id).cloned() {
            return Ok(router);
        }
        let backend = self.primary.operator_plane.backend.for_organisation(&id)?;
        let directory = self.primary.organisation_directory.clone();
        let operator = self.primary.operator_plane.clone();
        let ca_pem = self.primary.boot_ca_pem.clone();
        let bus_credentials = self.primary.boot_bus_credentials.clone();
        let app = tokio::task::spawn_blocking(move || {
            AppState::open_organisation_with_operator(
                backend,
                record,
                directory,
                operator,
                false,
                ca_pem.as_deref(),
                bus_credentials.as_deref().map(|secret| secret.as_str()),
                LeaseStart::Standby,
            )
        })
        .await
        .map_err(join_failed)??;
        if let Some(store) = &app.storage {
            self.primary.register_active_storage(&id, store);
        }
        if let Err(err) = app
            .declared_vpa_instances()
            .and_then(|specs| app.start_vpa_hooks(specs))
        {
            tracing::warn!(organisation = %id, code = %err.code, "Inference hooks did not start");
        }
        if let Err(err) = app
            .declared_chat_callbacks()
            .and_then(|specs| app.start_chat_callbacks(specs))
        {
            tracing::warn!(organisation = %id, code = %err.code, "Chat callbacks did not start");
        }
        self.deployment_orgs
            .lock()
            .await
            .insert(app.fleet_replies.deployment_id().to_owned(), id.clone());
        route_webhooks(
            &mut *self.webhook_orgs.lock().await,
            app.vpa_instance_ids()
                .into_iter()
                .chain(app.chat_instance_ids())
                .map(|instance| (instance, id.clone())),
        );
        let federation = self.federation.for_organisation(app.clone()).await?;
        self.federations
            .lock()
            .await
            .insert(id.clone(), federation.clone());
        app.start_organisation_outbox_delivery().await?;
        let mut security = self.security.clone();
        security.api_token = None;
        security.console_launch = None;
        security.enroll_token = None;
        if let Some(base_bff) = self.primary_bff.as_deref()
            && let Ok(org_bff) = Bff::for_organisation(base_bff, app.clone())
        {
            let org_bff = Arc::new(org_bff);
            org_bff.start_expiry_worker();
            self.other_bffs
                .lock()
                .await
                .insert(id.clone(), org_bff.clone());
            security.bff = Some(org_bff);
        }
        security
            .principal_tokens
            .retain(|_, p| p.plane == AuthPlane::Console && p.tenant_id == id.as_str());
        security
            .principal_token_hashes
            .retain(|_, p| p.plane == AuthPlane::Console && p.tenant_id == id.as_str());
        let router =
            build_console_router_with_federation(app, self.web_dir.clone(), security, federation);
        self.others.lock().await.insert(id, router.clone());
        Ok(router)
    }

    async fn close(&self, id: &OrgId) {
        self.opening.lock().await.remove(id);
        self.others.lock().await.remove(id);
        self.other_bffs.lock().await.remove(id);
        self.federations.lock().await.remove(id);
        self.deployment_orgs
            .lock()
            .await
            .retain(|_, owner| owner != id);
        self.webhook_orgs
            .lock()
            .await
            .retain(|_, owner| owner.as_ref() != Some(id));
    }
}

fn join_failed(err: tokio::task::JoinError) -> CodedError {
    CodedError::new(
        CODE_STORE_IO,
        format!("Opening organisation storage stopped: {err}"),
        "Check the server log and retry.",
    )
}

fn denied() -> ApiError {
    permission_denied_err(
        "The organisation is unavailable to this credential.",
        "Use a credential for an active organisation.",
    )
}
