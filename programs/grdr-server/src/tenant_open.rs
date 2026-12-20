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
//! - Open secondary organisations only on verified credential demand (`Target::Verified`),
//!   capped at `limits.server.rpc.organisations_tracked.clamp(1, limits.server.rpc.open_organisations_ceiling)`
//!   open secondary organisations per replica using least-recently-used eviction via `close()`.

use std::sync::{Arc, Weak};

use axum::Router;
use grdr_model::CodedError;
use grdr_model::error::CODE_STORE_IO;
use grdr_ports::OrgId;
use tokio::sync::broadcast::error::RecvError;

use super::tenant_dispatch::{ActivePrimary, Target, TenantListener, route_webhooks};
use crate::auth::{AuthPlane, ServerSecurityConfig};
use crate::bff::Bff;
use crate::connect_error::ApiError;
use crate::federation::FederationState;
use crate::http_routes::CODE_API_ROUTE_TABLE;
use crate::routes::try_build_console_router_with_federation;
use crate::rpc::permission_denied_err;
use crate::store::organisation::Organisation;
use crate::store::outbox::OutboxWorker;
use crate::store::{AppState, LeaseStart, OpenOrganisationArgs, StorageBackend};

#[path = "tenant_open_commit.rs"]
mod commit;

impl TenantListener {
    pub(super) fn max_open_organisations(&self) -> usize {
        let rpc = &self.primary.limits.server.rpc;
        rpc.organisations_tracked
            .clamp(1, rpc.open_organisations_ceiling.max(1))
    }

    pub(super) async fn touch_lru(&self, id: &OrgId) {
        let mut lru = self.lru_order.lock().await;
        lru.retain(|existing| existing != id);
        lru.push_back(id.clone());
    }

    pub(super) async fn evict_if_over_budget(&self, keep_slots: usize) {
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

    pub(super) async fn router_for(
        &self,
        target: Target,
        fallback_primary: &Router,
    ) -> Result<Router, ApiError> {
        let (raw, verified) = match target {
            Target::Verified(raw) => (raw, true),
            Target::Hint(raw) => (raw, false),
        };
        let Ok(id) = OrgId::new(raw) else {
            return if verified {
                Err(denied())
            } else {
                Ok(fallback_primary.clone())
            };
        };
        if !verified {
            // Unauthenticated hints must never touch the directory, bump LRU, or open storage;
            // only an already-open secondary router is returned, otherwise fall back identically
            // to a hint-free request.
            if let Some(router) = self.others.lock().await.get(&id).cloned() {
                return Ok(router);
            }
            return Ok(fallback_primary.clone());
        }
        let record = match self.primary.organisation_directory.current(&id)? {
            Some(record) if record.has_tenant_data() => record,
            _ => {
                self.purge_organisation_routes(&id).await;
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
    /// secondary organisations whose tenant data has since been deleted, or reloads the active
    /// `Disk` organisation when replaced. Never opens secondary organisations eagerly.
    pub(super) async fn reconcile_forever(listener: Weak<Self>) {
        let Some((is_memory, is_disk, mut changes, interval)) = listener.upgrade().map(|strong| {
            let backend = &strong.primary.operator_plane.backend;
            (
                matches!(backend, StorageBackend::Memory),
                matches!(backend, StorageBackend::Disk(_)),
                strong.primary.operator_plane.org_lifecycle_tx.subscribe(),
                strong.primary.organisation_directory.confirm_interval(),
            )
        }) else {
            return;
        };
        if is_memory {
            return;
        }
        if is_disk {
            loop {
                match changes.recv().await {
                    Ok(_) | Err(RecvError::Lagged(_)) => {}
                    Err(RecvError::Closed) => return,
                }
                let Some(strong) = listener.upgrade() else {
                    return;
                };
                if let Err(err) = strong.sync_disk_primary().await {
                    tracing::warn!(
                        reason = err.reason(),
                        "Reloading replacement embedded organisation failed"
                    );
                }
            }
        }
        let mut ticker = tokio::time::interval(interval);
        loop {
            tokio::select! {
                _ = ticker.tick() => {}
                change = changes.recv() => {
                    if matches!(change, Err(RecvError::Closed)) {
                        return;
                    }
                }
            }
            let Some(strong) = listener.upgrade() else {
                return;
            };
            if let Err(err) = strong.reconcile().await {
                tracing::warn!(
                    reason = err.reason(),
                    "Reconciling open organisations failed"
                );
            }
        }
    }

    pub(super) async fn sync_disk_primary(&self) -> Result<(), ApiError> {
        let StorageBackend::Disk(_) = &self.primary.operator_plane.backend else {
            return Ok(());
        };
        let live_app = self.live.resolve().await?;
        {
            let current = self.active_primary.read().await;
            if current.app.org_id() == live_app.org_id()
                && current.app.storage.is_some() == live_app.storage.is_some()
            {
                return Ok(());
            }
        }
        let _disk_guard = self.disk_primary_lock.lock().await;
        let live_app = self.live.resolve().await?;
        let previous = {
            let current = self.active_primary.read().await;
            if current.app.org_id() == live_app.org_id()
                && current.app.storage.is_some() == live_app.storage.is_some()
            {
                return Ok(());
            }
            (current.app.org_id().clone(), current.federation.clone())
        };
        self.purge_organisation_routes(&previous.0).await;
        previous.1.stop_prune_worker();
        self.federation.stop_prune_worker();
        let (org_bff, fed, router) = self
            .attach_org_runtime(live_app.clone(), self.security.clone())
            .await?;
        fed.start_prune_worker();
        *self.active_primary.write().await = ActivePrimary {
            app: live_app,
            router,
            bff: org_bff,
            federation: fed,
        };
        Ok(())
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
                self.purge_organisation_routes(&id).await;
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
        let start_epoch = self.org_epochs.lock().await.get(&id).copied().unwrap_or(0);
        let backend = self.primary.operator_plane.backend.for_organisation(&id)?;
        let mut security = self.security.clone();
        security.api_token = None;
        security.bff = None;
        security.console_launch = None;
        security.enroll_token = None;
        security
            .principal_tokens
            .retain(|_, p| p.plane == AuthPlane::Console && p.tenant_id == id.as_str());
        security
            .principal_token_hashes
            .retain(|_, p| p.plane == AuthPlane::Console && p.tenant_id == id.as_str());
        let (app, org_bff, _fed, router) = self
            .build_org_router(record, backend, LeaseStart::Standby, None, security)
            .await?;
        self.commit_opened_org(id, start_epoch, app, org_bff, router)
            .await
    }

    async fn build_org_router(
        &self,
        record: Organisation,
        backend: StorageBackend,
        lease_start: LeaseStart,
        reused_dir_lock: Option<Arc<grdr_server_config::dir_lock::DirLock>>,
        security: ServerSecurityConfig,
    ) -> Result<(AppState, Option<Arc<Bff>>, FederationState, Router), ApiError> {
        let directory = self.primary.organisation_directory.clone();
        let operator = self.primary.operator_plane.clone();
        let role_bindings = self.primary.role_bindings.clone();
        let ca_pem = self.primary.boot_ca_pem.clone();
        let bus_credentials = self.primary.boot_bus_credentials.clone();
        let object_store_endpoint = self.primary.boot_object_store_endpoint.clone();
        let keys_config = self.primary.boot_keys_config.clone();
        let app = tokio::task::spawn_blocking(move || {
            AppState::open_organisation_with_operator(OpenOrganisationArgs {
                backend,
                organisation: record,
                organisation_directory: directory,
                operator_plane: operator,
                seed: crate::store::SeedMode::Empty,
                trust: crate::store::BackendTrust {
                    ca_pem: ca_pem.as_deref(),
                    bus_credentials: bus_credentials.as_deref().map(|secret| secret.as_str()),
                    object_store_endpoint: object_store_endpoint.as_deref(),
                    keys_config: keys_config.as_deref().map(|secret| secret.as_str()),
                },
                lease_start,
                reused_dir_lock,
                role_bindings: Some(role_bindings),
            })
        })
        .await
        .map_err(join_failed)??;
        let (org_bff, federation, router) = self.attach_org_runtime(app.clone(), security).await?;
        Ok((app, org_bff, federation, router))
    }

    async fn attach_org_runtime(
        &self,
        app: AppState,
        mut security: ServerSecurityConfig,
    ) -> Result<(Option<Arc<Bff>>, FederationState, Router), ApiError> {
        let id = app.org_id().clone();
        let has_data = app.organisation.has_tenant_data();
        if let Some(store) = &app.storage {
            self.primary.register_active_storage(&id, store);
        }
        if has_data {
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
            app.start_organisation_outbox_delivery().await?;
        }
        let federation = self.federation.for_organisation(app.clone()).await?;
        if has_data {
            self.federations
                .lock()
                .await
                .insert(id.clone(), federation.clone());
        }
        let org_bff = match self.primary_bff.as_deref() {
            Some(base_bff) => {
                let org_bff = Bff::for_organisation(base_bff, app.clone()).map_err(|_| {
                    ApiError::from_coded(CodedError::new(
                        CODE_STORE_IO,
                        "Browser session realm could not be initialized for the organisation.",
                        "Check browser sign-in configuration and retry.",
                    ))
                })?;
                let org_bff = Arc::new(org_bff);
                org_bff.start_expiry_worker();
                security.bff = Some(org_bff.clone());
                Some(org_bff)
            }
            None => {
                security.bff = None;
                None
            }
        };
        let router = try_build_console_router_with_federation(
            app,
            self.web_dir.clone(),
            security,
            federation.clone(),
        )
        .map_err(|err| {
            ApiError::from_coded(CodedError::new(
                CODE_API_ROUTE_TABLE,
                err.to_string(),
                "Fix contracts/http-routes.toml.",
            ))
        })?;
        Ok((org_bff, federation, router))
    }

    async fn close(&self, id: &OrgId) {
        {
            let mut epochs = self.org_epochs.lock().await;
            let entry = epochs.entry(id.clone()).or_insert(0);
            *entry = entry.wrapping_add(1);
        }
        {
            let mut opening = self.opening.lock().await;
            if opening
                .get(id)
                .is_some_and(|flight| Arc::strong_count(flight) == 1)
            {
                opening.remove(id);
            }
        }
        self.lru_order
            .lock()
            .await
            .retain(|existing| existing != id);
        let evicted = self.others.lock().await.remove(id);
        drop(evicted);
        if let Ok(mut apps) = self.other_apps.lock() {
            apps.remove(id);
        }
        self.other_bffs.lock().await.remove(id);
        self.federations.lock().await.remove(id);
        // Preserve declared startup webhook mappings and deployment_orgs across LRU eviction so
        // incoming webhooks and enrolled/federation traffic still reopen the organisation later.
        self.webhook_orgs.lock().await.retain(|instance, owner| {
            self.declared_webhook_orgs.contains_key(instance) || owner.as_ref() != Some(id)
        });
        self.primary.retire_active_storage(id);
        if let Err(err) = OutboxWorker::evict_organisation_from_workers(id).await {
            tracing::warn!(
                organisation = %id,
                code = %err.code,
                "Outbox worker eviction failed while closing organisation"
            );
        }
    }

    async fn purge_organisation_routes(&self, id: &OrgId) {
        self.close(id).await;
        self.deployment_orgs
            .lock()
            .await
            .retain(|_, owner| owner != id);
        self.webhook_orgs.lock().await.retain(|instance, owner| {
            self.declared_webhook_orgs.contains_key(instance) || owner.as_ref() != Some(id)
        });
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
        let live = crate::store::LiveAppState::from_app(&primary);
        let other_apps = Arc::new(std::sync::Mutex::new(BTreeMap::new()));
        let primary_router = Router::new();
        let active_primary = tokio::sync::RwLock::new(ActivePrimary {
            app: primary.clone(),
            router: primary_router,
            bff: None,
            federation: federation.clone(),
        });
        let others = primary.tenant_routers.clone();
        Arc::new(TenantListener {
            primary,
            live,
            primary_bff: None,
            federation,
            active_primary,
            others,
            other_apps,
            lru_order: Mutex::new(VecDeque::new()),
            other_bffs: Mutex::new(BTreeMap::new()),
            federations: Mutex::new(BTreeMap::new()),
            deployment_orgs: Mutex::new(BTreeMap::new()),
            declared_webhook_orgs: BTreeMap::new(),
            webhook_orgs: Mutex::new(BTreeMap::new()),
            opening: Mutex::new(BTreeMap::new()),
            org_epochs: Mutex::new(BTreeMap::new()),
            disk_primary_lock: Mutex::new(()),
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
        let fallback = Router::new();
        let _ = listener
            .router_for(Target::Hint(secondary_ids[0].to_string()), &fallback)
            .await
            .unwrap();
        assert!(listener.others.lock().await.is_empty());

        // Reconcile closes deleted open organisations and never opens confirmed unrequested ones.
        listener.reconcile().await.unwrap();
        assert!(
            listener.others.lock().await.is_empty(),
            "reconcile must not eagerly open secondary organisations"
        );

        // Simulate authenticated openings within budget=2; opening a 3rd evicts the LRU one,
        // while deployment_orgs stays warm for later reopen.
        listener
            .deployment_orgs
            .lock()
            .await
            .insert("dep-alpha".into(), secondary_ids[0].clone());
        listener
            .deployment_orgs
            .lock()
            .await
            .insert("dep-beta".into(), secondary_ids[1].clone());
        for id in &secondary_ids[..2] {
            listener
                .others
                .lock()
                .await
                .insert(id.clone(), Router::new());
            listener.touch_lru(id).await;
        }
        // Unauthenticated hints must never bump LRU order, so org_alpha stays oldest and is
        // evicted before org_beta.
        let _ = listener
            .router_for(Target::Hint(secondary_ids[0].to_string()), &fallback)
            .await
            .unwrap();
        let keep_slots = listener.max_open_organisations().saturating_sub(1);
        listener.evict_if_over_budget(keep_slots).await;
        assert_eq!(listener.others.lock().await.len(), 1);
        assert!(!listener.others.lock().await.contains_key(&secondary_ids[0]));
        assert!(listener.others.lock().await.contains_key(&secondary_ids[1]));
        assert_eq!(
            listener.deployment_orgs.lock().await.get("dep-alpha"),
            Some(&secondary_ids[0]),
            "LRU eviction preserves deployment routing for reopened devices"
        );

        // Add org_alpha back and org_gamma, then mark org_alpha deleted; reconcile must close
        // org_alpha and prune its deployment mapping.
        listener
            .others
            .lock()
            .await
            .insert(secondary_ids[0].clone(), Router::new());
        listener.touch_lru(&secondary_ids[0]).await;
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
        assert!(
            !listener
                .deployment_orgs
                .lock()
                .await
                .contains_key("dep-alpha"),
            "deleted organisation removes deployment routing"
        );
    }

    #[tokio::test]
    async fn declared_webhooks_and_deployments_survive_eviction_and_resolve_across_replicas() {
        let dir = std::env::temp_dir().join(format!("grdr-tenancy-lru-{}", uuid::Uuid::now_v7()));
        std::fs::create_dir_all(&dir).unwrap();
        let primary = tenant("Primary Co", "acc_primary");
        let directory = &primary.organisation_directory;
        let mut org_b =
            Organisation::new("Replica B", OwnerOfRecord::Customer, "opr".into()).unwrap();
        org_b.id = OrgId::new("org_replica_b").unwrap();
        directory.insert_test_organisation(&org_b).unwrap();

        // Replica 1 registers canonical deployment_id + signing key for org_b into operator_kv;
        // Replica 2 adopts the same deployment_id and resolves org_b cold.
        let r1_dir = dir.join("r1");
        let r2_dir = dir.join("r2");
        std::fs::create_dir_all(&r1_dir).unwrap();
        std::fs::create_dir_all(&r2_dir).unwrap();
        let dep_r1 = primary
            .operator_plane
            .ensure_organisation_deployment_id(&org_b.id, Some(&r1_dir))
            .unwrap();
        let dep_r2 = primary
            .operator_plane
            .ensure_organisation_deployment_id(&org_b.id, Some(&r2_dir))
            .unwrap();
        assert_eq!(dep_r1, dep_r2);
        let kp = grdr_crypto::SigningKeypair::generate().unwrap();
        use grdr_model::SigningKeypairExt as _;
        primary
            .operator_plane
            .register_deployment_keys(
                &org_b.id,
                &[kp.public_info_for(&grdr_model::KeyPurpose::fleet_delegable())],
            )
            .unwrap();

        let declared = BTreeMap::from([
            ("hooks-b".to_owned(), Some(org_b.id.clone())),
            ("contested-hook".to_owned(), None),
        ]);
        let fed = FederationState::from_app(primary.clone());
        let listener = Arc::new(TenantListener {
            primary: primary.clone(),
            live: crate::store::LiveAppState::from_app(&primary),
            primary_bff: None,
            federation: fed.clone(),
            active_primary: tokio::sync::RwLock::new(ActivePrimary {
                app: primary.clone(),
                router: Router::new(),
                bff: None,
                federation: fed,
            }),
            others: primary.tenant_routers.clone(),
            other_apps: Arc::new(std::sync::Mutex::new(BTreeMap::new())),
            lru_order: Mutex::new(VecDeque::new()),
            other_bffs: Mutex::new(BTreeMap::new()),
            federations: Mutex::new(BTreeMap::new()),
            deployment_orgs: Mutex::new(BTreeMap::new()),
            declared_webhook_orgs: declared.clone(),
            webhook_orgs: Mutex::new(declared),
            opening: Mutex::new(BTreeMap::new()),
            org_epochs: Mutex::new(BTreeMap::new()),
            disk_primary_lock: Mutex::new(()),
            web_dir: None,
            security: ServerSecurityConfig::default(),
        });

        // Declared webhook survives close(); contested hook never falls back to hints.
        listener.close(&org_b.id).await;
        assert_eq!(
            listener.webhook_orgs.lock().await.get("hooks-b"),
            Some(&Some(org_b.id.clone()))
        );
        assert_eq!(
            listener.declared_webhook_orgs.get("contested-hook"),
            Some(&None)
        );

        // Unauthenticated grdr-cert alone must never resolve Target::Verified; spoofed x-grdr-org
        // stays Target::Hint. An enrolled device with a valid RFC 9421 signature resolves cold.
        let device_kp = grdr_crypto::SigningKeypair::generate().unwrap();
        let transport_kp = grdr_crypto::SigningKeypair::generate().unwrap();
        let dev_id = grdr_wire::device_request::device_id_for_key(&device_kp.public_key_b64());
        let now_s = jiff::Timestamp::now().as_second();
        let unauth_cert = grdr_wire::device_request::TransportKeyCertificate::issue(
            &kp,
            "dev-b-unauth",
            &dep_r2,
            &transport_kp,
            now_s,
            3600,
        )
        .unwrap();
        let unauth_req = axum::extract::Request::builder()
            .method("POST")
            .uri(grdr_wire::device_request::CHECKIN_PATH)
            .header("grdr-cert", unauth_cert.to_header_b64().unwrap())
            .body(axum::body::Body::empty())
            .unwrap();
        assert!(
            super::super::tenant_dispatch::resolve_device_org(
                &listener,
                &unauth_req,
                grdr_wire::device_request::CHECKIN_PATH,
            )
            .is_none()
        );

        let spoofed_req = axum::extract::Request::builder()
            .method("POST")
            .uri(grdr_wire::device_request::CHECKIN_PATH)
            .header("x-grdr-org", org_b.id.as_str())
            .body(axum::body::Body::empty())
            .unwrap();
        assert!(matches!(
            super::super::tenant_dispatch::resolve_device_org(
                &listener,
                &spoofed_req,
                grdr_wire::device_request::CHECKIN_PATH,
            ),
            Some(Target::Hint(ref id)) if id == org_b.id.as_str()
        ));

        let dev_info =
            grdr_model::TrustedKeyInfo::device_key(device_kp.key_id(), device_kp.public_key_b64());
        primary
            .operator_plane
            .register_enrolled_device(&dep_r2, &org_b.id, &dev_id, &dev_info)
            .unwrap();
        let enrolled_cert = grdr_wire::device_request::TransportKeyCertificate::issue(
            &device_kp,
            &dev_id,
            &dep_r2,
            &transport_kp,
            now_s,
            3600,
        )
        .unwrap();
        let signed = grdr_wire::device_request::sign_device_request(
            &transport_kp,
            &enrolled_cert,
            grdr_wire::device_request::DeviceRequestTarget {
                method: "POST",
                uri: &format!(
                    "https://fleet.example.test{}",
                    grdr_wire::device_request::CHECKIN_PATH
                ),
                content_type: "application/json",
                enrol_token: None,
            },
            b"{}",
            now_s,
            Some("nonce-verified-cold"),
        )
        .unwrap();
        let signed_req = crate::device_auth_tests::request_with_proof(
            grdr_wire::device_request::CHECKIN_PATH,
            b"{}".to_vec(),
            &signed,
            None,
        );
        assert!(matches!(
            super::super::tenant_dispatch::resolve_device_org(
                &listener,
                &signed_req,
                grdr_wire::device_request::CHECKIN_PATH,
            ),
            Some(Target::Verified(ref id)) if id == org_b.id.as_str()
        ));

        // Signed JWT resolves org_b via OPERATOR_DEPLOYMENT_KEYS; tampered JWT is rejected.
        let claims = grdr_identity::token_exchange::GrdrAccessClaims {
            iss: "https://grdr.example.internal".into(),
            sub: "prn_test".into(),
            aud: "https://grdr.example.internal".into(),
            iat: 1,
            exp: i64::MAX,
            jti: "jti_test".into(),
            client_id: "cli_test".into(),
            scope: "mcp:invoke".into(),
            agi_id: "agi_1".into(),
            spiffe_id: format!("spiffe://org-{}/agi/agi_1", org_b.id.as_str()),
            session_id: "ses_1".into(),
            device_id: None,
            sponsor_id: "usr_1".into(),
            act: None,
            cnf: None,
        };
        let ring = grdr_identity::jwt_keys::TokenKeyRing::from_active(Arc::new(kp.clone()));
        let jwt = ring.sign_jwt("at+jwt", &claims).unwrap();
        assert_eq!(
            super::super::tenant_dispatch::resolve_operator_jwt_org_for_test(&listener, &jwt)
                .as_deref(),
            Some(org_b.id.as_str())
        );
        let tampered = format!("{jwt}x");
        assert_eq!(
            super::super::tenant_dispatch::resolve_operator_jwt_org_for_test(&listener, &tampered),
            None
        );

        // Fabricated device_code never promotes to Target::Verified; real issued device_code does.
        let bogus_dc_req = axum::extract::Request::builder()
            .method("POST")
            .uri("/oauth2/token")
            .body(axum::body::Body::from(
                serde_json::json!({
                    "grant_type": "urn:ietf:params:oauth:grant-type:device_code",
                    "device_code": format!("dvc_{dep_r2}_0123456789abcdef"),
                    "client_id": "cli_test"
                })
                .to_string(),
            ))
            .unwrap();
        let (_, bogus_target) = super::super::tenant_dispatch::resolve_federation_body_org(
            &listener,
            bogus_dc_req,
            None,
        )
        .await;
        assert!(!matches!(bogus_target, Some(Target::Verified(_))));

        let real_dc = format!("dvc_{dep_r2}_livecode0123456789abcdef");
        primary
            .operator_plane
            .register_device_code(&org_b.id, &real_dc, now_s + 300)
            .unwrap();
        let dc_req = axum::extract::Request::builder()
            .method("POST")
            .uri("/oauth2/token")
            .body(axum::body::Body::from(
                serde_json::json!({
                    "grant_type": "urn:ietf:params:oauth:grant-type:device_code",
                    "device_code": real_dc,
                    "client_id": "cli_test"
                })
                .to_string(),
            ))
            .unwrap();
        let (_, dc_target) =
            super::super::tenant_dispatch::resolve_federation_body_org(&listener, dc_req, None)
                .await;
        assert!(matches!(
            dc_target,
            Some(Target::Verified(ref id)) if id == org_b.id.as_str()
        ));

        // BFF session cookie & flow cookie carry sealed org_id across replicas without open `other_bffs`.
        let mut base_app = primary.clone();
        let bff_a = crate::bff::Bff::new(
            base_app.clone(),
            AuthPlane::Console,
            "https://console.example.test".parse().unwrap(),
        )
        .unwrap();
        base_app.organisation = Arc::new(org_b.clone());
        let bff_b = crate::bff::Bff::for_organisation(&bff_a, base_app).unwrap();
        let sess_cookie = bff_b
            .issue(crate::bff::Account {
                id: "acc_b".into(),
                tenant: org_b.id.to_string(),
                roles: vec!["auditor".into()],
            })
            .unwrap();
        let mut sess_headers = axum::http::HeaderMap::new();
        sess_headers.insert(
            axum::http::header::COOKIE,
            sess_cookie
                .to_str()
                .unwrap()
                .split(';')
                .next()
                .unwrap()
                .parse()
                .unwrap(),
        );
        assert_eq!(
            bff_a.session_organisation(&sess_headers).as_ref(),
            Some(&org_b.id)
        );
        let flow_cookie = bff_b.flow_cookie_for_test("oidc", &"a".repeat(64)).unwrap();
        let mut flow_headers = axum::http::HeaderMap::new();
        flow_headers.insert(
            axum::http::header::COOKIE,
            flow_cookie
                .to_str()
                .unwrap()
                .split(';')
                .next()
                .unwrap()
                .parse()
                .unwrap(),
        );
        assert_eq!(
            bff_a
                .flow_organisation(&flow_headers, "/auth/callback")
                .as_ref(),
            Some(&org_b.id)
        );

        // Shredding removes deployment & signing-key routing entries from operator_kv.
        primary
            .operator_plane
            .remove_deployment_keys(&org_b.id)
            .unwrap();
        assert_eq!(
            primary
                .operator_plane
                .deployment_organisation(&dep_r2)
                .unwrap(),
            None
        );
        assert!(
            primary
                .operator_plane
                .deployment_key_organisation(kp.key_id())
                .unwrap()
                .is_none()
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn evicted_secondary_org_enrols_via_console_deployment_key_and_unverified_dep_id_cannot_evict()
     {
        use crate::auth::PrincipalIdentity;
        use grdr_wire::device_request::{CHECKIN_PATH, ENROL_DEVICE_PATH};
        use tower::ServiceExt as _;

        let dir = std::env::temp_dir().join(format!("grdr-b4-h1-{}", uuid::Uuid::now_v7()));
        std::fs::create_dir_all(&dir).unwrap();
        let primary_org =
            Organisation::new("Primary", OwnerOfRecord::Customer, "opr".into()).unwrap();
        let directory = Arc::new(
            crate::store::organisation::OrganisationDirectory::open_embedded(Some(&dir)).unwrap(),
        );
        directory.insert_initial(&primary_org).unwrap();

        let limits = Arc::new(grdr_schema::limits::load_embedded_limits().unwrap());
        let operator = Arc::new(
            crate::store::OperatorPlaneState::open(
                &StorageBackend::Memory,
                directory.clone(),
                limits,
            )
            .unwrap(),
        );
        let mut primary = AppState::open_organisation_with_operator(OpenOrganisationArgs {
            backend: StorageBackend::Memory,
            organisation: primary_org,
            organisation_directory: directory.clone(),
            operator_plane: operator,
            seed: crate::store::SeedMode::Empty,
            trust: crate::store::BackendTrust::default(),
            lease_start: LeaseStart::AwaitExpiry,
            reused_dir_lock: None,
            role_bindings: None,
        })
        .unwrap();
        let mut custom_limits = (*primary.limits).clone();
        custom_limits.server.rpc.organisations_tracked = 1;
        primary.limits = Arc::new(custom_limits);

        let mut org_b =
            Organisation::new("Secondary B", OwnerOfRecord::Customer, "opr".into()).unwrap();
        org_b.id = OrgId::new("org_evict_b").unwrap();
        let mut org_c =
            Organisation::new("Secondary C", OwnerOfRecord::Customer, "opr".into()).unwrap();
        org_c.id = OrgId::new("org_evict_c").unwrap();
        directory.insert_test_organisation(&org_b).unwrap();
        directory.insert_test_organisation(&org_c).unwrap();

        let org_b_app = AppState::open_organisation_with_operator(OpenOrganisationArgs {
            backend: StorageBackend::Memory,
            organisation: org_b.clone(),
            organisation_directory: directory.clone(),
            operator_plane: primary.operator_plane.clone(),
            seed: crate::store::SeedMode::Empty,
            trust: crate::store::BackendTrust::default(),
            lease_start: LeaseStart::AwaitExpiry,
            reused_dir_lock: None,
            role_bindings: None,
        })
        .unwrap();
        let org_c_app = AppState::open_organisation_with_operator(OpenOrganisationArgs {
            backend: StorageBackend::Memory,
            organisation: org_c.clone(),
            organisation_directory: directory.clone(),
            operator_plane: primary.operator_plane.clone(),
            seed: crate::store::SeedMode::Empty,
            trust: crate::store::BackendTrust::default(),
            lease_start: LeaseStart::AwaitExpiry,
            reused_dir_lock: None,
            role_bindings: None,
        })
        .unwrap();
        let mut security = ServerSecurityConfig {
            api_token: Some("primary-console".into()),
            ..Default::default()
        };
        security.principal_tokens.insert(
            "tok-b".into(),
            PrincipalIdentity {
                principal_id: "acc_b".into(),
                tenant_id: org_b.id.to_string(),
                plane: AuthPlane::Console,
                kind: crate::auth::PrincipalKind::Person,
                roles: crate::access::all_builtin_roles(grdr_schema::access::Realm::Console),
                assurance: crate::auth::ConfirmAssertion::None,
            },
        );
        security.principal_tokens.insert(
            "tok-c".into(),
            PrincipalIdentity {
                principal_id: "acc_c".into(),
                tenant_id: org_c.id.to_string(),
                plane: AuthPlane::Console,
                kind: crate::auth::PrincipalKind::Person,
                roles: crate::access::all_builtin_roles(grdr_schema::access::Realm::Console),
                assurance: crate::auth::ConfirmAssertion::None,
            },
        );
        let mut org_b_sec = security.clone();
        org_b_sec.api_token = None;
        org_b_sec
            .principal_tokens
            .retain(|_, p| p.tenant_id == org_b.id.as_str());
        let org_b_router = crate::routes::build_console_router_with_federation(
            org_b_app.clone(),
            None,
            org_b_sec,
            FederationState::from_app(org_b_app.clone()),
        );
        let mut org_c_sec = security.clone();
        org_c_sec.api_token = None;
        org_c_sec
            .principal_tokens
            .retain(|_, p| p.tenant_id == org_c.id.as_str());
        let org_c_router = crate::routes::build_console_router_with_federation(
            org_c_app.clone(),
            None,
            org_c_sec,
            FederationState::from_app(org_c_app.clone()),
        );
        let (listener, router) = super::super::tenant_dispatch::build_tenant_listener_with_state(
            primary.clone(),
            None,
            security,
            FederationState::from_app(primary.clone()),
        );
        listener
            .others
            .lock()
            .await
            .insert(org_b.id.clone(), org_b_router.clone());
        listener.touch_lru(&org_b.id).await;

        // Issue a Console deployment key for org_b, verify routing hash exists, then evict org_b by opening org_c.
        let key_path = "/grdr.api.inventory.v1alpha1.InventoryService/CreateDeploymentKey";
        let key_body = serde_json::json!({
            "label": "Secondary Fleet",
            "installProfile": "user",
            "maxUses": 3,
            "ttlDays": 1
        })
        .to_string()
        .into_bytes();
        let src = crate::confirm::test_support::pair_headers(&[
            ("authorization", "Bearer tok-b"),
            ("content-type", "application/json"),
            ("connect-protocol-version", "1"),
        ]);
        let confirm = crate::confirm::test_support::preview_confirm_headers(
            &router,
            axum::http::Method::POST,
            key_path,
            &src,
            &key_body,
        )
        .await;
        let mut key_builder = axum::extract::Request::post(key_path)
            .header("authorization", "Bearer tok-b")
            .header("content-type", "application/json")
            .header("connect-protocol-version", "1");
        for (k, v) in confirm {
            key_builder = key_builder.header(k, v);
        }
        let create_key_req = key_builder.body(axum::body::Body::from(key_body)).unwrap();
        let key_res = router.clone().oneshot(create_key_req).await.unwrap();
        let key_status = key_res.status();
        let key_bytes = axum::body::to_bytes(key_res.into_body(), usize::MAX)
            .await
            .unwrap();
        assert_eq!(
            key_status,
            axum::http::StatusCode::OK,
            "{}",
            String::from_utf8_lossy(&key_bytes)
        );
        let key_json: serde_json::Value = serde_json::from_slice(&key_bytes).unwrap();
        let plaintext_token = key_json["plaintextToken"].as_str().unwrap().to_owned();
        let key_id = key_json["key"]["id"].as_str().unwrap().to_owned();
        assert_eq!(
            primary
                .operator_plane
                .enrolment_token_organisation(&plaintext_token)
                .unwrap(),
            Some(org_b.id.clone())
        );
        let dep_b = primary
            .operator_plane
            .ensure_organisation_deployment_id(&org_b.id, None)
            .unwrap();
        let dep_c = primary
            .operator_plane
            .ensure_organisation_deployment_id(&org_c.id, None)
            .unwrap();

        listener
            .others
            .lock()
            .await
            .insert(org_c.id.clone(), org_c_router);
        listener.touch_lru(&org_c.id).await;
        listener.evict_if_over_budget(1).await;
        assert!(primary.tenant_routers.lock().await.contains_key(&org_c.id));
        assert!(!primary.tenant_routers.lock().await.contains_key(&org_b.id));

        // H1: unauthenticated grdr-cert and fabricated device_code with dep_b must NOT resolve Verified, open org_b, or evict org_c.
        let bogus_kp = grdr_crypto::SigningKeypair::generate().unwrap();
        let bogus_cert = grdr_wire::device_request::TransportKeyCertificate::issue(
            &bogus_kp,
            "dev-bogus",
            &dep_b,
            &bogus_kp,
            jiff::Timestamp::now().as_second(),
            600,
        )
        .unwrap();
        let unauth_checkin_probe = axum::extract::Request::post(CHECKIN_PATH)
            .header("grdr-cert", bogus_cert.to_header_b64().unwrap())
            .header("grdr-device", "dev-bogus")
            .body(axum::body::Body::empty())
            .unwrap();
        assert!(
            super::super::tenant_dispatch::resolve_device_org(
                &listener,
                &unauth_checkin_probe,
                CHECKIN_PATH,
            )
            .is_none()
        );
        let unauth_checkin = axum::extract::Request::post(CHECKIN_PATH)
            .header("grdr-cert", bogus_cert.to_header_b64().unwrap())
            .header("grdr-device", "dev-bogus")
            .body(axum::body::Body::empty())
            .unwrap();
        let _unauth_res = router.clone().oneshot(unauth_checkin).await.unwrap();
        assert!(primary.tenant_routers.lock().await.contains_key(&org_c.id));
        assert!(!primary.tenant_routers.lock().await.contains_key(&org_b.id));

        let forged_dc_body = serde_json::json!({
            "grant_type": "urn:ietf:params:oauth:grant-type:device_code",
            "device_code": format!("dvc_{dep_b}_forged0123456789abcdef"),
            "client_id": "cli_forged"
        })
        .to_string();
        let forged_dc_probe = axum::extract::Request::post("/oauth2/token")
            .header("content-type", "application/json")
            .body(axum::body::Body::from(forged_dc_body.clone()))
            .unwrap();
        let (_, forged_target) = super::super::tenant_dispatch::resolve_federation_body_org(
            &listener,
            forged_dc_probe,
            None,
        )
        .await;
        assert!(!matches!(forged_target, Some(Target::Verified(_))));
        let forged_dc = axum::extract::Request::post("/oauth2/token")
            .header("content-type", "application/json")
            .body(axum::body::Body::from(forged_dc_body))
            .unwrap();
        let _forged_dc_res = router.clone().oneshot(forged_dc).await.unwrap();
        assert!(primary.tenant_routers.lock().await.contains_key(&org_c.id));
        assert!(!primary.tenant_routers.lock().await.contains_key(&org_b.id));

        // B4: EnrolDevice with Console deployment key (and no x-grdr-org hint!) resolves org_b even while evicted.
        let endpoint_b = crate::device_auth_tests::TestEndpoint::named(&org_b_app, "dev-evicted-b");
        let enrol_probe = endpoint_b.request(
            ENROL_DEVICE_PATH,
            &endpoint_b.report("host-evicted-b"),
            Some(&plaintext_token),
        );
        assert_eq!(
            super::super::tenant_dispatch::resolve_credential_org(
                &listener,
                &enrol_probe,
                ENROL_DEVICE_PATH,
                primary.org_id(),
            ),
            Some(org_b.id.to_string())
        );
        let enrol_req = endpoint_b.request(
            ENROL_DEVICE_PATH,
            &endpoint_b.report("host-evicted-b"),
            Some(&plaintext_token),
        );
        let enrol_res = org_b_router.clone().oneshot(enrol_req).await.unwrap();
        assert_eq!(enrol_res.status(), axum::http::StatusCode::OK);
        assert_eq!(
            primary
                .operator_plane
                .enrolled_device_organisation(&dep_b, &endpoint_b.id)
                .unwrap()
                .map(|(org, _)| org),
            Some(org_b.id.clone())
        );
        assert!(matches!(
            super::super::tenant_dispatch::resolve_device_org(
                &listener,
                &endpoint_b.request(CHECKIN_PATH, &endpoint_b.report("host-evicted-b"), None),
                CHECKIN_PATH,
            ),
            Some(Target::Verified(ref id)) if id == org_b.id.as_str()
        ));
        assert_eq!(
            primary
                .operator_plane
                .deployment_organisation(&dep_c)
                .unwrap(),
            Some(org_c.id)
        );

        // Revoking the deployment key unregisters its operator routing token hash.
        listener
            .others
            .lock()
            .await
            .insert(org_b.id.clone(), org_b_router);
        let revoke_path = "/grdr.api.inventory.v1alpha1.InventoryService/RevokeDeploymentKey";
        let revoke_body = serde_json::json!({"id": key_id}).to_string().into_bytes();
        let revoke_src = crate::confirm::test_support::pair_headers(&[
            ("authorization", "Bearer tok-b"),
            ("content-type", "application/json"),
            ("connect-protocol-version", "1"),
        ]);
        let revoke_confirm = crate::confirm::test_support::preview_confirm_headers(
            &router,
            axum::http::Method::POST,
            revoke_path,
            &revoke_src,
            &revoke_body,
        )
        .await;
        let mut revoke_builder = axum::extract::Request::post(revoke_path)
            .header("authorization", "Bearer tok-b")
            .header("content-type", "application/json")
            .header("connect-protocol-version", "1");
        for (k, v) in revoke_confirm {
            revoke_builder = revoke_builder.header(k, v);
        }
        let revoke_req = revoke_builder
            .body(axum::body::Body::from(revoke_body))
            .unwrap();
        assert_eq!(
            router.clone().oneshot(revoke_req).await.unwrap().status(),
            axum::http::StatusCode::OK
        );
        assert_eq!(
            primary
                .operator_plane
                .enrolment_token_organisation(&plaintext_token)
                .unwrap(),
            None
        );
        let enrol_after_revoke = endpoint_b.request(
            ENROL_DEVICE_PATH,
            &endpoint_b.report("host-evicted-b"),
            Some(&plaintext_token),
        );
        assert_eq!(
            super::super::tenant_dispatch::resolve_credential_org(
                &listener,
                &enrol_after_revoke,
                ENROL_DEVICE_PATH,
                primary.org_id(),
            ),
            None
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn secondary_and_reopened_orgs_preserve_role_bindings_across_bff_mcp_authzen_roles_and_conflicts()
     {
        use crate::access::{Binding, BindingSource};
        use crate::auth::{AuthPlane, ConfirmAssertion, PrincipalIdentity, PrincipalKind};
        use crate::bff::browser_support_tests::{browser, send};
        use crate::bff::{Account, Bff, OPERATOR_TENANT, SignIn};
        use crate::store::organisation::{Organisation, OwnerOfRecord};
        use axum::http::{Method, StatusCode};
        use futures_util::StreamExt as _;
        use serde_json::{Value, json};
        use tower::ServiceExt as _;

        let primary = tenant("Primary Multi", "acc_primary_seed");
        primary.organisation_directory.enable_multi_org_for_test();
        let mut org_b =
            Organisation::new("Secondary B", OwnerOfRecord::Customer, "opr_admin".into()).unwrap();
        org_b.id = OrgId::new("org_sec_bindings").unwrap();
        primary
            .organisation_directory
            .insert_test_organisation(&org_b)
            .unwrap();

        let primary_org_str = primary.org_id().as_str().to_owned();
        let org_b_str = org_b.id.as_str().to_owned();
        for (tenant_id, id, kind, roles) in [
            (
                primary_org_str.as_str(),
                "acc_primary_only",
                PrincipalKind::Person,
                vec!["owner".to_owned()],
            ),
            (
                org_b_str.as_str(),
                "acc_b_owner",
                PrincipalKind::Person,
                vec!["owner".to_owned()],
            ),
            (
                org_b_str.as_str(),
                "svc_b_gw",
                PrincipalKind::ServiceAccount,
                vec!["gateway".to_owned()],
            ),
            (
                org_b_str.as_str(),
                "acc_b_sponsor",
                PrincipalKind::Person,
                vec!["auditor".to_owned(), "policy-contributor".to_owned()],
            ),
        ] {
            primary
                .role_bindings
                .bind(
                    BindingSource::PrincipalsFile,
                    tenant_id,
                    id,
                    Binding { kind, roles },
                )
                .unwrap();
        }
        primary
            .operator_plane
            .role_bindings
            .bind(
                BindingSource::PrincipalsFile,
                OPERATOR_TENANT,
                "opr_sec_test",
                Binding {
                    kind: PrincipalKind::Person,
                    roles: vec!["platform-operator".to_owned()],
                },
            )
            .unwrap();
        assert!(
            primary
                .role_bindings
                .get(OPERATOR_TENANT, "opr_sec_test")
                .is_none()
        );

        let console_host = "console.example.test";
        let console_origin = format!("https://{console_host}");
        let primary_bff = Arc::new(
            Bff::new(
                primary.clone(),
                AuthPlane::Console,
                console_origin.parse().unwrap(),
            )
            .unwrap(),
        );

        // Bff::for_organisation must inherit base.role_bindings even if `app` starts empty.
        let standalone_app = AppState::open_organisation_with_operator(OpenOrganisationArgs {
            backend: StorageBackend::Memory,
            organisation: org_b.clone(),
            organisation_directory: primary.organisation_directory.clone(),
            operator_plane: primary.operator_plane.clone(),
            seed: crate::store::SeedMode::Empty,
            trust: crate::store::BackendTrust::default(),
            lease_start: LeaseStart::Standby,
            reused_dir_lock: None,
            role_bindings: None,
        })
        .unwrap();
        let standalone_bff =
            Arc::new(Bff::for_organisation(&primary_bff, standalone_app.clone()).unwrap());
        assert!(standalone_bff.shares_role_bindings(&primary.role_bindings));
        assert!(!standalone_bff.shares_role_bindings(&standalone_app.role_bindings));
        let standalone_cookie = standalone_bff
            .issue(Account {
                id: "acc_b_owner".into(),
                tenant: org_b_str.clone(),
                roles: vec!["owner".into()],
            })
            .unwrap();
        assert!(
            standalone_app
                .role_bindings
                .get(&org_b_str, "acc_b_owner")
                .is_none(),
            "standalone_app has empty RoleBindings; Bff::for_organisation must use base.role_bindings"
        );
        let standalone_cookie = standalone_cookie
            .to_str()
            .unwrap()
            .split(';')
            .next()
            .unwrap();
        let mut live_req = browser(console_host, Method::GET, "/bff/live", standalone_cookie)
            .body(axum::body::Body::empty())
            .unwrap();
        let live_ctx = standalone_bff
            .auth(&mut live_req, AuthPlane::Console)
            .await
            .unwrap()
            .expect("standalone BFF session authenticates");
        assert_eq!(live_ctx.roles, vec!["owner".to_owned()]);

        let live_resp = standalone_bff
            .clone()
            .router(AuthPlane::Console)
            .oneshot(
                browser(console_host, Method::GET, "/bff/live", standalone_cookie)
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(live_resp.status(), StatusCode::OK);
        standalone_app.emit_live(
            &org_b_str,
            crate::access::perm::FINDING_READ,
            "finding.updated",
            "SSE delivered for bound secondary role".into(),
            None,
        );
        let mut live_stream = live_resp.into_body().into_data_stream();
        let frame = tokio::time::timeout(std::time::Duration::from_secs(2), live_stream.next())
            .await
            .expect("SSE stream yields event for bound role")
            .unwrap()
            .unwrap();
        let frame_text = String::from_utf8_lossy(&frame);
        assert!(frame_text.contains("SSE delivered"), "{frame_text}");

        let mut security = ServerSecurityConfig {
            api_token: Some("primary-console".into()),
            bff: Some(primary_bff.clone()),
            allowed_origins: grdr_server_config::parse_allowed_origins(
                "test",
                std::slice::from_ref(&console_origin),
            )
            .unwrap(),
            ..Default::default()
        };
        security.principal_tokens.insert(
            "tok-b-gw".into(),
            PrincipalIdentity {
                principal_id: "svc_b_gw".into(),
                tenant_id: org_b_str.clone(),
                plane: AuthPlane::Console,
                kind: PrincipalKind::ServiceAccount,
                roles: vec!["gateway".into()],
                assurance: ConfirmAssertion::None,
            },
        );
        let (listener, _) = super::super::tenant_dispatch::build_tenant_listener_with_state(
            primary.clone(),
            None,
            security.clone(),
            FederationState::from_app(primary.clone()),
        );

        let verify_secondary_router = |label: &str| {
            let label = label.to_owned();
            let listener = Arc::clone(&listener);
            let org_b = org_b.clone();
            let primary = primary.clone();
            let primary_bff = Arc::clone(&primary_bff);
            let mut sec = security.clone();
            sec.api_token = None;
            sec.principal_tokens
                .retain(|_, p| p.plane == AuthPlane::Console && p.tenant_id == org_b.id.as_str());
            let org_b_str = org_b_str.clone();
            let console_origin = console_origin.clone();
            async move {
                let (app, org_bff, fed, org_router) = listener
                    .build_org_router(
                        org_b,
                        StorageBackend::Memory,
                        LeaseStart::Standby,
                        None,
                        sec,
                    )
                    .await
                    .unwrap();
                assert!(Arc::ptr_eq(&app.role_bindings, &primary.role_bindings));
                let org_bff = org_bff.expect("secondary org BFF");

                // Simulate a Console BFF cookie minted by another replica sharing the store & key.
                let replica_bff = Bff::for_organisation(&primary_bff, app.clone()).unwrap();
                let cookie_hdr = replica_bff
                    .issue(Account {
                        id: "acc_b_owner".into(),
                        tenant: org_b_str.clone(),
                        roles: vec!["owner".into()],
                    })
                    .unwrap();
                let cookie = cookie_hdr.to_str().unwrap().split(';').next().unwrap();
                let (_, sess_json, _) = send(
                    &org_router,
                    browser(console_host, Method::GET, "/bff/session", cookie),
                    String::new(),
                )
                .await;
                let csrf = sess_json["csrf_token"].as_str().unwrap().to_owned();

                let (st_roles, roles_body, _) = send(
                    &org_router,
                    browser(
                        console_host,
                        Method::POST,
                        "/grdr.api.tenancy.v1alpha1.RoleService/ListRoles",
                        cookie,
                    )
                    .header("x-grdr-csrf", &csrf),
                    "{}".into(),
                )
                .await;
                assert_eq!(st_roles, StatusCode::OK, "{label}: {roles_body}");
                let roles_arr = roles_body["roles"].as_array().unwrap();
                let bound_for = |role_id: &str| -> Vec<String> {
                    roles_arr
                        .iter()
                        .find(|r| r["id"] == role_id)
                        .and_then(|r| r["boundPrincipals"].as_array())
                        .map(|arr| {
                            arr.iter()
                                .filter_map(|v| v.as_str().map(str::to_owned))
                                .collect()
                        })
                        .unwrap_or_default()
                };
                assert_eq!(bound_for("owner"), vec!["acc_b_owner".to_owned()]);
                assert_eq!(bound_for("gateway"), vec!["svc_b_gw".to_owned()]);
                assert_eq!(bound_for("auditor"), vec!["acc_b_sponsor".to_owned()]);
                assert!(!roles_body.to_string().contains("acc_primary_only"));
                assert!(!roles_body.to_string().contains("opr_sec_test"));

                // /mcp OAuth resolves sponsor roles on the secondary/reopened org.
                let mcp_aud = format!("{console_origin}/mcp");
                let sponsor_tok = fed
                    .mint_test_token_for_sponsor(
                        &org_b_str,
                        "agent_b",
                        "acc_b_sponsor",
                        "mcp:read mcp:propose mcp:api-read overview.read",
                        &mcp_aud,
                        300,
                    )
                    .await;
                let mcp_call = |token: &str, method: &str, params: Value| {
                    let org_router = org_router.clone();
                    let body = json!({
                        "jsonrpc": "2.0",
                        "id": 1,
                        "method": method,
                        "params": params,
                    })
                    .to_string();
                    let auth_val = format!("Bearer {token}");
                    async move {
                        let resp = org_router
                            .oneshot(
                                axum::extract::Request::post("/mcp")
                                    .header(axum::http::header::AUTHORIZATION, auth_val)
                                    .header(axum::http::header::CONTENT_TYPE, "application/json")
                                    .body(axum::body::Body::from(body))
                                    .unwrap(),
                            )
                            .await
                            .unwrap();
                        let status = resp.status();
                        let raw = axum::body::to_bytes(resp.into_body(), usize::MAX)
                            .await
                            .unwrap();
                        let val: Value = serde_json::from_slice(&raw).unwrap_or(Value::Null);
                        (status, val)
                    }
                };
                let (st_list, listed) = mcp_call(&sponsor_tok, "tools/list", json!({})).await;
                assert_eq!(st_list, StatusCode::OK, "{label}: {listed}");
                assert!(listed.to_string().contains("search_findings"), "{listed}");
                let (st_ov, ov_res) = mcp_call(
                    &sponsor_tok,
                    "tools/call",
                    json!({
                        "name": "call_read_method",
                        "arguments": { "method": "/grdr.api.overview.v1alpha1.OverviewService/GetOverview" }
                    }),
                )
                .await;
                assert_eq!(st_ov, StatusCode::OK, "{label}: {ov_res}");
                assert!(
                    ov_res["result"]["structuredContent"]["totalDevices"].is_number(),
                    "{label}: {ov_res}"
                );

                // Negative tenant check: sponsor bound only in primary org resolves [] roles in org_b.
                let wrong_sponsor_tok = fed
                    .mint_test_token_for_sponsor(
                        &org_b_str,
                        "agent_wrong",
                        "acc_primary_only",
                        "mcp:read mcp:propose mcp:api-read overview.read",
                        &mcp_aud,
                        300,
                    )
                    .await;
                let (_, wrong_listed) = mcp_call(&wrong_sponsor_tok, "tools/list", json!({})).await;
                assert!(!wrong_listed.to_string().contains("search_findings"));

                // AuthZEN evaluates bound org_b Account/ServiceAccount and rejects other org/realm.
                let eval = |payload: Value| {
                    let org_router = org_router.clone();
                    async move {
                        let resp = org_router
                            .oneshot(
                                axum::extract::Request::post("/access/v1/evaluation")
                                    .header(axum::http::header::AUTHORIZATION, "Bearer tok-b-gw")
                                    .header(axum::http::header::CONTENT_TYPE, "application/json")
                                    .body(axum::body::Body::from(payload.to_string()))
                                    .unwrap(),
                            )
                            .await
                            .unwrap();
                        assert_eq!(resp.status(), StatusCode::OK);
                        let raw = axum::body::to_bytes(resp.into_body(), usize::MAX)
                            .await
                            .unwrap();
                        serde_json::from_slice::<Value>(&raw).unwrap()
                    }
                };
                let allowed = eval(json!({
                    "subject": {"type": "user", "id": "acc_b_owner"},
                    "action": {"name": "account.read"},
                    "resource": {"type": "Account", "id": "acc_b_owner"}
                }))
                .await;
                assert_eq!(allowed["decision"], true, "{label}: expected AuthZEN allow");
                let svc_allowed = eval(json!({
                    "subject": {"type": "user", "id": "svc_b_gw"},
                    "action": {"name": "verdict.evaluate"},
                    "resource": {"type": "Organisation", "id": org_b_str}
                }))
                .await;
                assert_eq!(
                    svc_allowed["decision"], true,
                    "{label}: expected AuthZEN allow"
                );
                let cross_org = eval(json!({
                    "subject": {"type": "user", "id": "acc_primary_only"},
                    "action": {"name": "account.read"},
                    "resource": {"type": "Account", "id": "acc_primary_only"}
                }))
                .await;
                assert_eq!(
                    cross_org["decision"], false,
                    "{label}: expected AuthZEN deny"
                );
                let cross_realm = eval(json!({
                    "subject": {"type": "user", "id": "opr_sec_test"},
                    "action": {"name": "account.read"},
                    "resource": {"type": "Account", "id": "opr_sec_test"}
                }))
                .await;
                assert_eq!(
                    cross_realm["decision"], false,
                    "{label}: expected AuthZEN deny"
                );

                // Conflict check against principals.toml must remain enforced on secondary/reopened org.
                assert!(matches!(
                    org_bff.bind_sign_in(
                        &Account {
                            id: "svc_b_gw".into(),
                            tenant: org_b_str.clone(),
                            roles: vec!["owner".into()],
                        },
                        &SignIn::Oidc("sub-conflict".into()),
                    ),
                    Err(crate::bff::Error::Forbidden)
                ));

                (app, org_bff, org_router)
            }
        };

        let (app_1, bff_1, router_1) = verify_secondary_router("initial-secondary").await;
        if let Ok(mut apps) = listener.other_apps.lock() {
            apps.insert(org_b.id.clone(), app_1);
        }
        listener
            .other_bffs
            .lock()
            .await
            .insert(org_b.id.clone(), bff_1);
        listener
            .others
            .lock()
            .await
            .insert(org_b.id.clone(), router_1);
        listener.close(&org_b.id).await;
        let _ = verify_secondary_router("reopened-after-lru-eviction").await;
    }

    #[tokio::test]
    async fn secondary_router_fails_closed_when_bff_for_organisation_errors() {
        let base = test_listener_with_budget(2);
        let op_bff = Arc::new(
            Bff::new(
                base.primary.clone(),
                AuthPlane::Operator,
                "https://operator.example.test".parse().unwrap(),
            )
            .unwrap(),
        );
        let security = ServerSecurityConfig {
            bff: Some(op_bff.clone()),
            ..ServerSecurityConfig::default()
        };
        let listener = TenantListener {
            primary: base.primary.clone(),
            live: base.live.clone(),
            primary_bff: Some(op_bff),
            federation: base.federation.clone(),
            active_primary: tokio::sync::RwLock::new(ActivePrimary {
                app: base.primary.clone(),
                router: Router::new(),
                bff: None,
                federation: base.federation.clone(),
            }),
            others: base.others.clone(),
            other_apps: base.other_apps.clone(),
            lru_order: Mutex::new(VecDeque::new()),
            other_bffs: Mutex::new(BTreeMap::new()),
            federations: Mutex::new(BTreeMap::new()),
            deployment_orgs: Mutex::new(BTreeMap::new()),
            declared_webhook_orgs: BTreeMap::new(),
            webhook_orgs: Mutex::new(BTreeMap::new()),
            opening: Mutex::new(BTreeMap::new()),
            org_epochs: Mutex::new(BTreeMap::new()),
            disk_primary_lock: Mutex::new(()),
            web_dir: None,
            security: security.clone(),
        };
        let secondary = tenant("Secondary Co", "acc_secondary_bff");
        assert!(
            listener
                .attach_org_runtime(secondary, security)
                .await
                .is_err(),
            "secondary router must fail closed rather than retaining primary_bff"
        );
    }

    #[tokio::test]
    async fn commit_opened_org_aborts_if_closed_or_deleted_in_flight() {
        let listener = test_listener_with_budget(2);
        let mut org_rec =
            Organisation::new("Race Co", OwnerOfRecord::Customer, "opr".into()).unwrap();
        org_rec.id = OrgId::new("org_race_close").unwrap();
        listener
            .primary
            .organisation_directory
            .insert_test_organisation(&org_rec)
            .unwrap();
        let org_app = tenant("Race Co", "acc_race_close");

        // Case 1: close() bumped epoch while open() was in flight.
        let start_epoch = 0;
        listener.close(&org_rec.id).await;
        let err = listener
            .commit_opened_org(
                org_rec.id.clone(),
                start_epoch,
                org_app.clone(),
                None,
                Router::new(),
            )
            .await
            .unwrap_err();
        assert_eq!(err.reason(), "PERMISSION_DENIED");
        assert!(!listener.others.lock().await.contains_key(&org_rec.id));
        assert!(
            !listener
                .other_apps
                .lock()
                .unwrap()
                .contains_key(&org_rec.id)
        );

        // Case 2: organisation was deleted before commit even without epoch bump.
        let next_epoch = listener
            .org_epochs
            .lock()
            .await
            .get(&org_rec.id)
            .copied()
            .unwrap_or(0);
        listener
            .primary
            .organisation_directory
            .change(
                &org_rec.id,
                LifecycleChange::RequestDeletion {
                    shred_after: jiff::Timestamp::UNIX_EPOCH,
                    quorum: crate::store::organisation::DeletionQuorum::One,
                },
                "opr",
            )
            .unwrap();
        listener
            .primary
            .organisation_directory
            .change(
                &org_rec.id,
                LifecycleChange::Shred {
                    now: jiff::Timestamp::now(),
                },
                "opr",
            )
            .unwrap();
        let err = listener
            .commit_opened_org(org_rec.id.clone(), next_epoch, org_app, None, Router::new())
            .await
            .unwrap_err();
        assert_eq!(err.reason(), "PERMISSION_DENIED");
        assert!(!listener.others.lock().await.contains_key(&org_rec.id));
    }

    #[tokio::test]
    async fn jwt_time_claims_contested_webhooks_and_form_urlencoded_body_are_enforced() {
        use axum::http::{StatusCode, header};
        use grdr_model::SigningKeypairExt as _;
        use tower::ServiceExt as _;

        let base = test_listener_with_budget(2);
        let mut org_b =
            Organisation::new("Hardening Co", OwnerOfRecord::Customer, "opr".into()).unwrap();
        org_b.id = OrgId::new("org_hardening").unwrap();
        base.primary
            .organisation_directory
            .insert_test_organisation(&org_b)
            .unwrap();
        let kp = grdr_crypto::SigningKeypair::generate().unwrap();
        base.primary
            .operator_plane
            .register_deployment_keys(
                &org_b.id,
                &[kp.public_info_for(&grdr_model::KeyPurpose::fleet_delegable())],
            )
            .unwrap();
        let ring = grdr_identity::jwt_keys::TokenKeyRing::from_active(Arc::new(kp));
        let now = jiff::Timestamp::now().as_second();
        let skew =
            i64::try_from(base.primary.limits.server.preflight.clock_skew_http_fail_s).unwrap_or(0);
        let sign_claims = |extra: serde_json::Value| {
            let mut body = serde_json::json!({
                "iss": "https://grdr.example.internal",
                "sub": "prn_test",
                "aud": "https://grdr.example.internal",
            });
            for (k, v) in extra.as_object().unwrap() {
                body[k] = v.clone();
            }
            ring.sign_jwt("at+jwt", &body).unwrap()
        };

        let valid = sign_claims(serde_json::json!({"exp": now + 600, "nbf": now - 10}));
        let expired = sign_claims(serde_json::json!({"exp": now - skew - 10}));
        let future_nbf = sign_claims(serde_json::json!({"exp": now + 600, "nbf": now + skew + 60}));
        let missing_exp = sign_claims(serde_json::json!({"iat": now}));
        assert_eq!(
            super::super::tenant_dispatch::resolve_operator_jwt_org_for_test(&base, &valid)
                .as_deref(),
            Some(org_b.id.as_str())
        );
        assert_eq!(
            super::super::tenant_dispatch::resolve_operator_jwt_org_for_test(&base, &expired),
            None
        );
        assert_eq!(
            super::super::tenant_dispatch::resolve_operator_jwt_org_for_test(&base, &future_nbf),
            None
        );
        assert_eq!(
            super::super::tenant_dispatch::resolve_operator_jwt_org_for_test(&base, &missing_exp),
            None
        );

        // Form-urlencoded RFC 8628 token request resolves subject_token and org_id.
        let form_subject = format!(
            "grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Atoken-exchange&subject_token={valid}"
        );
        let req = axum::extract::Request::builder()
            .method("POST")
            .uri("/oauth2/token")
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(axum::body::Body::from(form_subject))
            .unwrap();
        let (_req, target) =
            super::super::tenant_dispatch::resolve_federation_body_org(&base, req, None).await;
        assert!(matches!(
            target,
            Some(Target::Verified(ref id)) if id == org_b.id.as_str()
        ));

        let form_hint = axum::extract::Request::builder()
            .method("POST")
            .uri("/oauth2/token")
            .header(
                header::CONTENT_TYPE,
                "application/x-www-form-urlencoded; charset=utf-8",
            )
            .body(axum::body::Body::from("org_id=org_hardening"))
            .unwrap();
        let (_req, target) =
            super::super::tenant_dispatch::resolve_federation_body_org(&base, form_hint, None)
                .await;
        assert!(matches!(
            target,
            Some(Target::Hint(ref id)) if id == "org_hardening"
        ));

        // Contested webhook returns 404 directly rather than falling through to primary_router.
        let contested = BTreeMap::from([("dup-hook".to_owned(), None)]);
        let primary_router = Router::new().fallback(|| async { StatusCode::IM_A_TEAPOT });
        let listener = Arc::new(TenantListener {
            primary: base.primary.clone(),
            live: base.live.clone(),
            primary_bff: None,
            federation: base.federation.clone(),
            active_primary: tokio::sync::RwLock::new(ActivePrimary {
                app: base.primary.clone(),
                router: primary_router,
                bff: None,
                federation: base.federation.clone(),
            }),
            others: base.others.clone(),
            other_apps: base.other_apps.clone(),
            lru_order: Mutex::new(VecDeque::new()),
            other_bffs: Mutex::new(BTreeMap::new()),
            federations: Mutex::new(BTreeMap::new()),
            deployment_orgs: Mutex::new(BTreeMap::new()),
            declared_webhook_orgs: contested.clone(),
            webhook_orgs: Mutex::new(contested),
            opening: Mutex::new(BTreeMap::new()),
            org_epochs: Mutex::new(BTreeMap::new()),
            disk_primary_lock: Mutex::new(()),
            web_dir: None,
            security: ServerSecurityConfig::default(),
        });
        let app = Router::new()
            .fallback(super::super::tenant_dispatch::dispatch)
            .with_state(listener);
        let resp = app
            .oneshot(
                axum::extract::Request::builder()
                    .method("POST")
                    .uri("/v1/adapters/copilot-studio/dup-hook/validate")
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    }
}
