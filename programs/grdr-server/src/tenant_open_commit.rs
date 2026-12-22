// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Race-safe commit and abort handling for secondary organisation routers.

use std::sync::Arc;

use axum::Router;
use grdr_ports::OrgId;

use super::{AppState, Bff, OutboxWorker, TenantListener, denied, join_failed};
use crate::connect_error::ApiError;

const MAX_DIRECTORY_CONFIRM_RETRIES: usize = 4;

impl TenantListener {
    pub(super) async fn commit_opened_org(
        &self,
        id: OrgId,
        start_epoch: u64,
        app: AppState,
        org_bff: Option<Arc<Bff>>,
        router: Router,
    ) -> Result<Router, ApiError> {
        let keep_slots = self.max_open_organisations().saturating_sub(1);
        let mut evicted = false;
        let mut committed = false;

        for _ in 0..MAX_DIRECTORY_CONFIRM_RETRIES {
            let directory = self.primary.organisation_directory.clone();
            tokio::task::spawn_blocking(move || directory.confirm())
                .await
                .map_err(join_failed)??;
            let still_live = self
                .primary
                .organisation_directory
                .cached_current(&id)
                .flatten()
                .is_some_and(|record| record.has_tenant_data());
            if !still_live {
                break;
            }
            if !evicted {
                self.evict_if_over_budget(keep_slots).await;
                evicted = true;
            }
            let epochs = self.org_epochs.lock().await;
            let current_epoch = epochs.get(&id).copied().unwrap_or(0);
            if current_epoch != start_epoch {
                break;
            }
            let Some(cached) = self.primary.organisation_directory.cached_current(&id) else {
                drop(epochs);
                continue;
            };
            if cached.is_some_and(|record| record.has_tenant_data()) {
                if let Ok(mut apps) = self.other_apps.lock() {
                    apps.insert(id.clone(), app.clone());
                }
                if let Some(org_bff) = org_bff.clone() {
                    self.other_bffs.lock().await.insert(id.clone(), org_bff);
                }
                self.others.lock().await.insert(id.clone(), router.clone());
                committed = true;
            }
            break;
        }

        if !committed {
            drop(org_bff);
            drop(router);
            self.abort_opened_org(&id, Some(&app)).await;
            return Err(denied());
        }
        self.touch_lru(&id).await;
        Ok(router)
    }

    pub(super) async fn abort_opened_org(&self, id: &OrgId, app: Option<&AppState>) {
        if let Some(store) = app.and_then(|state| state.storage.as_ref()) {
            store.retire_key();
        }
        self.cleanup_org_routes_and_outbox(id, true, "aborting organisation open")
            .await;
    }

    pub(super) async fn cleanup_org_routes_and_outbox(
        &self,
        id: &OrgId,
        clear_deployments: bool,
        context: &str,
    ) {
        self.federations.lock().await.remove(id);
        if clear_deployments {
            self.deployment_orgs
                .lock()
                .await
                .retain(|_, owner| owner != id);
        }
        // Preserve declared startup webhook mappings so incoming webhooks still reopen the org.
        self.webhook_orgs.lock().await.retain(|instance, owner| {
            self.declared_webhook_orgs.contains_key(instance) || owner.as_ref() != Some(id)
        });
        self.primary.retire_active_storage(id);
        if let Err(err) =
            OutboxWorker::evict_organisation_from_workers(&self.primary.organisation_directory, id)
                .await
        {
            tracing::warn!(
                organisation = %id,
                code = %err.code,
                context,
                "Outbox worker eviction failed"
            );
        }
    }
}
