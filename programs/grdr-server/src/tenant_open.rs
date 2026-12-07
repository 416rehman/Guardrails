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
            // Unauthenticated hints must never touch the directory or open storage; only an
            // already-open secondary router (e.g. a previously opened webhook/federation org) is
            // returned, otherwise fall back identically to a hint-free request.
            if let Some(router) = self.others.lock().await.get(&id).cloned() {
                self.touch_lru(&id).await;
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
        let Some(record) = self.primary.organisation_directory.initial()? else {
            return Ok(());
        };
        {
            let current = self.active_primary.read().await;
            if current.app.org_id() == &record.id
                && current.app.storage.is_some() == record.has_tenant_data()
            {
                return Ok(());
            }
        }
        let flight = self
            .opening
            .lock()
            .await
            .entry(record.id.clone())
            .or_default()
            .clone();
        let _opening = flight.lock().await;
        let Some(latest) = self.primary.organisation_directory.initial()? else {
            return Ok(());
        };
        let previous = {
            let current = self.active_primary.read().await;
            if current.app.org_id() == &latest.id
                && current.app.storage.is_some() == latest.has_tenant_data()
            {
                return Ok(());
            }
            (current.app.org_id().clone(), current.app.storage.clone())
        };
        self.purge_organisation_routes(&previous.0).await;
        let dir_lock = previous
            .1
            .as_ref()
            .map(|store| store.dir_lock())
            .or_else(|| self.primary.storage.as_ref().map(|store| store.dir_lock()));
        if let Some(store) = previous.1 {
            store.retire_key();
        }
        let backend = self.primary.operator_plane.backend.clone();
        let lease_start = if latest.has_tenant_data() {
            LeaseStart::AwaitExpiry
        } else {
            LeaseStart::Standby
        };
        let (app, bff, _fed, router) = self
            .build_org_router(
                latest,
                backend,
                lease_start,
                dir_lock,
                self.security.clone(),
            )
            .await?;
        *self.active_primary.write().await = ActivePrimary { app, router, bff };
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
        let keep_slots = self.max_open_organisations().saturating_sub(1);
        self.evict_if_over_budget(keep_slots).await;
        let backend = self.primary.operator_plane.backend.for_organisation(&id)?;
        let mut security = self.security.clone();
        security.api_token = None;
        security.console_launch = None;
        security.enroll_token = None;
        security
            .principal_tokens
            .retain(|_, p| p.plane == AuthPlane::Console && p.tenant_id == id.as_str());
        security
            .principal_token_hashes
            .retain(|_, p| p.plane == AuthPlane::Console && p.tenant_id == id.as_str());
        let (_app, org_bff, _fed, router) = self
            .build_org_router(record, backend, LeaseStart::Standby, None, security)
            .await?;
        if let Some(org_bff) = org_bff {
            self.other_bffs.lock().await.insert(id.clone(), org_bff);
        }
        self.others.lock().await.insert(id.clone(), router.clone());
        self.touch_lru(&id).await;
        Ok(router)
    }

    async fn build_org_router(
        &self,
        record: Organisation,
        backend: StorageBackend,
        lease_start: LeaseStart,
        reused_dir_lock: Option<Arc<grdr_server_config::dir_lock::DirLock>>,
        mut security: ServerSecurityConfig,
    ) -> Result<(AppState, Option<Arc<Bff>>, FederationState, Router), ApiError> {
        let id = record.id.clone();
        let has_data = record.has_tenant_data();
        let directory = self.primary.organisation_directory.clone();
        let operator = self.primary.operator_plane.clone();
        let ca_pem = self.primary.boot_ca_pem.clone();
        let bus_credentials = self.primary.boot_bus_credentials.clone();
        let object_store_endpoint = self.primary.boot_object_store_endpoint.clone();
        let app = tokio::task::spawn_blocking(move || {
            AppState::open_organisation_with_dir_lock(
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
                lease_start,
                reused_dir_lock,
            )
        })
        .await
        .map_err(join_failed)??;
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
        let org_bff = if let Some(base_bff) = self.primary_bff.as_deref()
            && let Ok(org_bff) = Bff::for_organisation(base_bff, app.clone())
        {
            let org_bff = Arc::new(org_bff);
            org_bff.start_expiry_worker();
            security.bff = Some(org_bff.clone());
            Some(org_bff)
        } else {
            None
        };
        let router = build_console_router_with_federation(
            app.clone(),
            self.web_dir.clone(),
            security,
            federation.clone(),
        );
        Ok((app, org_bff, federation, router))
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
        let primary_router = Router::new();
        let active_primary = tokio::sync::RwLock::new(ActivePrimary {
            app: primary.clone(),
            router: primary_router,
            bff: None,
        });
        let others = primary.tenant_routers.clone();
        Arc::new(TenantListener {
            primary,
            primary_bff: None,
            federation,
            active_primary,
            others,
            lru_order: Mutex::new(VecDeque::new()),
            other_bffs: Mutex::new(BTreeMap::new()),
            federations: Mutex::new(BTreeMap::new()),
            deployment_orgs: Mutex::new(BTreeMap::new()),
            declared_webhook_orgs: BTreeMap::new(),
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
        // Access org_alpha so org_beta becomes least-recently-used.
        let _ = listener
            .router_for(Target::Hint(secondary_ids[0].to_string()), &fallback)
            .await
            .unwrap();
        let keep_slots = listener.max_open_organisations().saturating_sub(1);
        listener.evict_if_over_budget(keep_slots).await;
        assert_eq!(listener.others.lock().await.len(), 1);
        assert!(listener.others.lock().await.contains_key(&secondary_ids[0]));
        assert!(!listener.others.lock().await.contains_key(&secondary_ids[1]));
        assert_eq!(
            listener.deployment_orgs.lock().await.get("dep-beta"),
            Some(&secondary_ids[1]),
            "LRU eviction preserves deployment routing for reopened devices"
        );

        // Add org_gamma and mark org_alpha deleted; reconcile must close org_alpha and prune its
        // deployment mapping.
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
        let listener = Arc::new(TenantListener {
            primary: primary.clone(),
            primary_bff: None,
            federation: FederationState::from_app(primary.clone()),
            active_primary: tokio::sync::RwLock::new(ActivePrimary {
                app: primary.clone(),
                router: Router::new(),
                bff: None,
            }),
            others: primary.tenant_routers.clone(),
            lru_order: Mutex::new(VecDeque::new()),
            other_bffs: Mutex::new(BTreeMap::new()),
            federations: Mutex::new(BTreeMap::new()),
            deployment_orgs: Mutex::new(BTreeMap::new()),
            declared_webhook_orgs: declared.clone(),
            webhook_orgs: Mutex::new(declared),
            opening: Mutex::new(BTreeMap::new()),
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

        // Device cert resolves unopened org_b as Target::Verified across replicas; unrecognised cert
        // with x-grdr-org stays Target::Hint.
        let device_kp = grdr_crypto::SigningKeypair::generate().unwrap();
        let now_s = jiff::Timestamp::now().as_second();
        let cert = grdr_wire::device_request::TransportKeyCertificate::issue(
            &kp, "dev-b-1", &dep_r2, &device_kp, now_s, 3600,
        )
        .unwrap();
        let mut dev_headers = axum::http::HeaderMap::new();
        dev_headers.insert("grdr-cert", cert.to_header_b64().unwrap().parse().unwrap());
        assert!(matches!(
            super::super::tenant_dispatch::resolve_device_org(&listener, &dev_headers).await,
            Some(Target::Verified(ref id)) if id == org_b.id.as_str()
        ));

        let mut spoofed_headers = axum::http::HeaderMap::new();
        spoofed_headers.insert("x-grdr-org", org_b.id.as_str().parse().unwrap());
        assert!(matches!(
            super::super::tenant_dispatch::resolve_device_org(&listener, &spoofed_headers).await,
            Some(Target::Hint(ref id)) if id == org_b.id.as_str()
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
            super::super::tenant_dispatch::resolve_operator_jwt_org(&listener, &jwt).as_deref(),
            Some(org_b.id.as_str())
        );
        let tampered = format!("{jwt}x");
        assert_eq!(
            super::super::tenant_dispatch::resolve_operator_jwt_org(&listener, &tampered),
            None
        );

        // Device code containing dep_id resolves as Target::Verified cold on another replica.
        let dc_req = axum::extract::Request::builder()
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
                scopes: vec!["overview:read".into()],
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
}
