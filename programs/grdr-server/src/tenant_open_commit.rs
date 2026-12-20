// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Race-safe commit and abort handling for secondary organisation routers.

use std::sync::Arc;

use axum::Router;
use grdr_ports::OrgId;

use super::{AppState, Bff, TenantListener, denied};
use crate::connect_error::ApiError;

impl TenantListener {
    pub(super) async fn commit_opened_org(
        &self,
        id: OrgId,
        start_epoch: u64,
        app: AppState,
        org_bff: Option<Arc<Bff>>,
        router: Router,
    ) -> Result<Router, ApiError> {
        let still_live = self
            .primary
            .organisation_directory
            .current(&id)?
            .is_some_and(|record| record.has_tenant_data());
        let keep_slots = self.max_open_organisations().saturating_sub(1);
        if still_live {
            self.evict_if_over_budget(keep_slots).await;
        }
        let committed = {
            let epochs = self.org_epochs.lock().await;
            let current_epoch = epochs.get(&id).copied().unwrap_or(0);
            let live_now = still_live
                && current_epoch == start_epoch
                && self
                    .primary
                    .organisation_directory
                    .current(&id)?
                    .is_some_and(|record| record.has_tenant_data());
            if live_now {
                if let Ok(mut apps) = self.other_apps.lock() {
                    apps.insert(id.clone(), app.clone());
                }
                if let Some(org_bff) = org_bff.clone() {
                    self.other_bffs.lock().await.insert(id.clone(), org_bff);
                }
                self.others.lock().await.insert(id.clone(), router.clone());
                true
            } else {
                false
            }
        };
        if !committed {
            drop(org_bff);
            drop(router);
            if let Some(store) = &app.storage {
                store.retire_key();
            }
            self.federations.lock().await.remove(&id);
            self.deployment_orgs
                .lock()
                .await
                .retain(|_, owner| owner != &id);
            self.webhook_orgs.lock().await.retain(|instance, owner| {
                self.declared_webhook_orgs.contains_key(instance) || owner.as_ref() != Some(&id)
            });
            self.primary.retire_active_storage(&id);
            return Err(denied());
        }
        self.touch_lru(&id).await;
        Ok(router)
    }
}
