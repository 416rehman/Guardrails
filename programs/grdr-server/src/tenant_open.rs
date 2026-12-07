// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Opening and closing the secondary organisations a tenant listener serves.
//!
//! # Stated per-replica resource budget (design 21, Principle 10)
//!
//! Each open secondary organisation allocates one `EmbeddedStorage` instance (up to one
//! `PgConnectionPool` of `DEFAULT_POOL_SIZE` = 8 connections + local lake catalogue handle),
//! one `FederationState` runtime, one `Bff` session expiry worker, webhook/chat runtime hooks,
//! and delivery state in `OutboxWorker`. Opening every confirmed organisation eagerly on every
//! replica grows memory and database connections as `organisations * replicas`.
//!
//! Replicas therefore:
//! - Never open secondary organisations eagerly during periodic `reconcile`.
//! - Never open or query the directory for unauthenticated `x-grdr-org` / `?org_id=` hints.
//! - Open secondary organisations only on verified credential demand (`Target::Credential`),
//!   capped at `limits.server.rpc.organisations_tracked.clamp(1, OPEN_ORG_PG_POOL_CEILING)` open
//!   secondary organisations per replica (ceiling 32 => <= 256 Postgres pool connections per
//!   replica) using least-recently-used eviction via `close()`.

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
use crate::store::outbox::OutboxWorker;
use crate::store::{AppState, LeaseStart, StorageBackend};

/// Hard ceiling per replica on simultaneously open secondary organisations (32 * 8-conn pool = 256
/// connections max alongside `limits.server.rpc.organisations_tracked`).
const OPEN_ORG_PG_POOL_CEILING: usize = 32;

impl TenantListener {
    fn max_open_organisations(&self) -> usize {
        self.primary
            .limits
            .server
            .rpc
            .organisations_tracked
            .clamp(1, OPEN_ORG_PG_POOL_CEILING)
    }

    async fn touch_lru(&self, id: &OrgId) {
        let mut lru = self.lru_order.lock().await;
        lru.retain(|existing| existing != id);
        lru.push_back(id.clone());
    }

    async fn evict_if_over_budget(&self, keep_slots: usize) {
        loop {
            let candidate = {
                let len = self.others.lock().await.len();
                if len <= keep_slots {
                    None
                } else if let Some(oldest) = self.lru_order.lock().await.pop_front() {
                    Some(oldest)
                } else {
                    self.others.lock().await.keys().next().cloned()
                }
            };
            let Some(evict_id) = candidate else {
                break;
            };
            self.close(&evict_id).await;
        }
    }

    pub(super) async fn router_for(&self, target: Target) -> Result<Router, ApiError> {
        let (raw, verified) = match target {
            Target::Credential(raw) => (raw, true),
            Target::Hint(raw) => (raw, false),
        };
        let Ok(id) = OrgId::new(raw) else {
            return if verified {
                Err(denied())
            } else {
                Ok(self.primary_router.clone())
            };
        };
        if !verified {
            // Unauthenticated hints must never touch the directory or open storage; only an
            // already-open secondary router (e.g. a previously opened webhook/federation org) is
            // returned, otherwise fall back identically to a hint-free request.
            if let Some(router) = self.others.lock().await.get(&id).cloned() {
                self.touch_lru(&id).await;
                return Ok(router);
            }
            return Ok(self.primary_router.clone());
        }
        let record = match self.primary.organisation_directory.current(&id)? {
            Some(record) if record.has_tenant_data() => record,
            _ => {
                self.close(&id).await;
                return Err(denied());
            }
        };
        if let Some(router) = self.others.lock().await.get(&id).cloned() {
            self.touch_lru(&id).await;
            return Ok(router);
        }
        self.open(record).await
    }

    /// Refreshes the directory copy on schedule or local lifecycle change and closes any already-open
    /// secondary organisations whose tenant data has since been deleted. Never opens unrequested
    /// organisations across all replicas.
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
        tokio::task::spawn_blocking(move || directory.confirm())
            .await
            .map_err(join_failed)??;
        let open_ids: Vec<OrgId> = self.others.lock().await.keys().cloned().collect();
        for id in open_ids {
            if &id == self.primary.org_id() {
                continue;
            }
            let keep = self
                .primary
                .organisation_directory
                .current(&id)?
                .is_some_and(|record| record.has_tenant_data());
            if !keep {
                self.close(&id).await;
            }
        }
        self.evict_if_over_budget(self.max_open_organisations())
            .await;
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
            self.touch_lru(&id).await;
            return Ok(router);
        }
        let keep_slots = self.max_open_organisations().saturating_sub(1);
        self.evict_if_over_budget(keep_slots).await;
        let backend = self.primary.operator_plane.backend.for_organisation(&id)?;
        let directory = self.primary.organisation_directory.clone();
        let operator = self.primary.operator_plane.clone();
        let ca_pem = self.primary.boot_ca_pem.clone();
        let bus_credentials = self.primary.boot_bus_credentials.clone();
        let object_store_endpoint = self.primary.boot_object_store_endpoint.clone();
        let app = tokio::task::spawn_blocking(move || {
            AppState::open_organisation_with_operator(
                backend,
                record,
                directory,
                operator,
                crate::store::SeedMode::Empty,
                crate::store::BackendTrust {
                    ca_pem: ca_pem.as_deref(),
                    bus_credentials: bus_credentials.as_deref().map(|secret| secret.as_str()),
                    object_store_endpoint: object_store_endpoint.as_deref(),
                },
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
        self.others.lock().await.insert(id.clone(), router.clone());
        self.touch_lru(&id).await;
        Ok(router)
    }

    async fn close(&self, id: &OrgId) {
        self.opening.lock().await.remove(id);
        self.lru_order
            .lock()
            .await
            .retain(|existing| existing != id);
        let evicted = self.others.lock().await.remove(id);
        drop(evicted);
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
        self.primary.retire_active_storage(id);
        if let Err(err) = OutboxWorker::evict_organisation_from_workers(id).await {
            tracing::warn!(
                organisation = %id,
                code = %err.code,
                "Outbox worker eviction failed while closing organisation"
            );
        }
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

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, VecDeque};
    use std::sync::Arc;

    use axum::Router;
    use grdr_ports::OrgId;
    use tokio::sync::Mutex;

    use super::*;
    use crate::auth::ServerSecurityConfig;
    use crate::federation::FederationState;
    use crate::store::organisation::{LifecycleChange, OwnerOfRecord};
    use crate::store::organisation_tests::tenant;

    fn test_listener_with_budget(budget: usize) -> Arc<TenantListener> {
        let mut primary = tenant("Budget Co", "acc_budget");
        let mut limits = (*primary.limits).clone();
        limits.server.rpc.organisations_tracked = budget;
        primary.limits = Arc::new(limits);

        let security = ServerSecurityConfig::default();
        let federation = FederationState::from_app(primary.clone());
        let primary_router = Router::new();
        let others = primary.tenant_routers.clone();
        Arc::new(TenantListener {
            primary,
            primary_router,
            primary_bff: None,
            federation,
            others,
            lru_order: Mutex::new(VecDeque::new()),
            other_bffs: Mutex::new(BTreeMap::new()),
            federations: Mutex::new(BTreeMap::new()),
            deployment_orgs: Mutex::new(BTreeMap::new()),
            webhook_orgs: Mutex::new(BTreeMap::new()),
            opening: Mutex::new(BTreeMap::new()),
            web_dir: None,
            security,
        })
    }

    #[tokio::test]
    async fn unauthenticated_hints_never_open_and_open_budget_evicts_lru() {
        let listener = test_listener_with_budget(2);
        let directory = &listener.primary.organisation_directory;

        let mut secondary_ids = Vec::new();
        for suffix in ["alpha", "beta", "gamma"] {
            let mut rec = Organisation::new(
                &format!("Org {suffix}"),
                OwnerOfRecord::Customer,
                "opr".into(),
            )
            .unwrap();
            rec.id = OrgId::new(format!("org_{suffix}")).unwrap();
            directory.insert_test_organisation(&rec).unwrap();
            secondary_ids.push(rec.id);
        }

        // Unauthenticated hint must neither open storage nor populate `others`.
        let _ = listener
            .router_for(Target::Hint(secondary_ids[0].to_string()))
            .await
            .unwrap();
        assert!(listener.others.lock().await.is_empty());

        // Reconcile closes deleted open organisations and never opens confirmed unrequested ones.
        listener.reconcile().await.unwrap();
        assert!(
            listener.others.lock().await.is_empty(),
            "reconcile must not eagerly open secondary organisations"
        );

        // Simulate authenticated openings within budget=2; opening a 3rd evicts the LRU one.
        for id in &secondary_ids[..2] {
            listener
                .others
                .lock()
                .await
                .insert(id.clone(), Router::new());
            listener.touch_lru(id).await;
        }
        // Access org_alpha so org_beta becomes least-recently-used.
        let _ = listener
            .router_for(Target::Hint(secondary_ids[0].to_string()))
            .await
            .unwrap();
        let keep_slots = listener.max_open_organisations().saturating_sub(1);
        listener.evict_if_over_budget(keep_slots).await;
        assert_eq!(listener.others.lock().await.len(), 1);
        assert!(listener.others.lock().await.contains_key(&secondary_ids[0]));
        assert!(!listener.others.lock().await.contains_key(&secondary_ids[1]));

        // Add org_gamma and mark org_alpha deleted; reconcile must close org_alpha only.
        listener
            .others
            .lock()
            .await
            .insert(secondary_ids[2].clone(), Router::new());
        listener.touch_lru(&secondary_ids[2]).await;
        directory
            .change(
                &secondary_ids[0],
                LifecycleChange::RequestDeletion {
                    shred_after: jiff::Timestamp::UNIX_EPOCH,
                    quorum: crate::store::organisation::DeletionQuorum::One,
                },
                "opr",
            )
            .unwrap();
        directory
            .change(
                &secondary_ids[0],
                LifecycleChange::Shred {
                    now: jiff::Timestamp::now(),
                },
                "opr",
            )
            .unwrap();
        listener.reconcile().await.unwrap();
        assert!(!listener.others.lock().await.contains_key(&secondary_ids[0]));
        assert!(listener.others.lock().await.contains_key(&secondary_ids[2]));
    }
}
