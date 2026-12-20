// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Cross-organisation support access routing behind [`super::operator_state::TenantPort`].
//!
//! Open organisations (the active primary or a secondary organisation loaded on this replica) run
//! against their live [`AppState`]. Unopened organisations in multi-org HA/Distributed clusters are
//! queried on demand under [`SingleCtx`] with PostgreSQL RLS isolation, without holding a tenant
//! writer lease open across idle organisations (`D-70`).

use std::collections::BTreeSet;
use std::sync::Arc;

#[path = "support_tenant_pg.rs"]
mod pg;

use grdr_model::error::{CODE_NOT_FOUND, CODE_STORE_IO};
use grdr_model::{AuditEntry, CodedError, OverviewResponse};
use grdr_ports::{CODE_TENANT_SCOPE_MISMATCH, FindingRepo as _, OrgId, SingleCtx};
use grdr_rel_postgres::PostgresRelationalStore;
use jiff::Timestamp;

use super::live_state::LiveAppState;
use super::organisation_purge::TenantMaintenance;
use super::support_access::SupportGrantRecord;
use super::support_access_notice::{break_glass_finding, notice_id};
use super::support_access_store::all_grants;
use super::{AppState, StorageBackend};

impl TenantMaintenance {
    pub(super) fn resolve_open_app(&self, org: &OrgId) -> Option<AppState> {
        if let Some(cell) = self.live_primary.upgrade()
            && let Some(app) = LiveAppState::current_in_cell(&cell)
            && app.org_id() == org
        {
            return Some(app);
        }
        let apps = self.tenant_apps.upgrade()?;
        let guard = apps.lock().ok()?;
        guard.get(org).cloned()
    }

    pub(super) async fn preflight_metadata_for(
        &self,
    ) -> Result<(Vec<String>, Result<u32, CodedError>), CodedError> {
        let apps = self.all_open_apps();
        let mut fleet_versions = Vec::new();
        let mut database_schema = Ok(0_u32);
        let mut saw_schema = false;
        for app in apps {
            let guard = app.inner.read().await;
            fleet_versions.extend(guard.devices.iter().map(|d| d.daemon_version.clone()));
            drop(guard);
            if !saw_schema {
                database_schema = app.schema_health.read().await.clone();
                saw_schema = true;
            }
        }
        if !saw_schema {
            if let Some(inner) = self.inner.upgrade() {
                let guard = inner.read().await;
                fleet_versions.extend(guard.devices.iter().map(|d| d.daemon_version.clone()));
            }
            if let Some(health) = self.schema_health.upgrade() {
                database_schema = health.read().await.clone();
                saw_schema = true;
            }
        }
        if !saw_schema {
            database_schema = Err(CodedError::new(
                CODE_STORE_IO,
                "Database schema health has not been reported by an active tenant plane.",
                "Retry once the server has finished starting.",
            ));
        }
        Ok((fleet_versions, database_schema))
    }

    pub(super) async fn event_lake_probe_for(&self) -> Result<Result<String, String>, CodedError> {
        let storage = self
            .all_open_apps()
            .into_iter()
            .find_map(|app| app.storage.clone())
            .or_else(|| {
                self.primary_storage
                    .as_ref()
                    .and_then(std::sync::Weak::upgrade)
            });
        let Some(storage) = storage else {
            return Ok(Ok(
                "No event lake: this server keeps data in memory only".to_owned()
            ));
        };
        Ok(match storage.lake_manifest() {
            Ok(Some(manifest)) => Ok(format!(
                "Lake manifest {} lists {} segments",
                manifest.manifest_seq,
                manifest.entries.len()
            )),
            Ok(None) => Ok("Lake reachable; no segments committed yet".to_owned()),
            Err(e) => Err(format!("Lake manifest could not be read: {}", e.message)),
        })
    }

    fn all_open_apps(&self) -> Vec<AppState> {
        let mut out = Vec::new();
        if let Some(cell) = self.live_primary.upgrade()
            && let Some(app) = LiveAppState::current_in_cell(&cell)
        {
            out.push(app);
        }
        if let Some(apps) = self.tenant_apps.upgrade()
            && let Ok(guard) = apps.lock()
        {
            for app in guard.values() {
                if !out.iter().any(|existing| existing.org_id() == app.org_id()) {
                    out.push(app.clone());
                }
            }
        }
        out
    }

    fn shared_pg_for_org(&self, org: &OrgId) -> Result<Arc<PostgresRelationalStore>, CodedError> {
        if !self
            .directory
            .current(org)?
            .is_some_and(|r| r.has_tenant_data())
        {
            return Err(no_such_organisation());
        }
        let dsn = match &self.backend {
            StorageBackend::Ha { postgres_dsn, .. }
            | StorageBackend::Distributed { postgres_dsn, .. } => postgres_dsn.as_str(),
            StorageBackend::Memory | StorageBackend::Disk(_) => return Err(no_such_organisation()),
        };
        let mut guard = self.pg_pool.lock().map_err(|_| {
            CodedError::new(
                CODE_STORE_IO,
                "Postgres pool cache lock poisoned.",
                "Retry the operation.",
            )
        })?;
        if let Some((cached_dsn, store)) = guard.as_ref()
            && cached_dsn == dsn
        {
            return Ok(Arc::clone(store));
        }
        let store = Arc::new(self.tenant_postgres(dsn)?);
        *guard = Some((dsn.to_owned(), Arc::clone(&store)));
        Ok(store)
    }

    pub(super) async fn support_overview_for(
        &self,
        org: &OrgId,
    ) -> Result<OverviewResponse, CodedError> {
        if let Some(app) = self.resolve_open_app(org) {
            return Ok(app.overview(org.as_str()).await);
        }
        let pg = self.shared_pg_for_org(org)?;
        let org_id = org.clone();
        let backend = self.backend.clone();
        tokio::task::spawn_blocking(move || pg::pg_overview(&pg, &org_id, &backend))
            .await
            .map_err(join_error)?
    }

    pub(super) async fn support_audit_snapshot_for(
        &self,
        org: &OrgId,
    ) -> Result<Vec<AuditEntry>, CodedError> {
        if let Some(app) = self.resolve_open_app(org) {
            let data = app.inner.read().await;
            return app.audit_snapshot_for(&data, org.as_str());
        }
        let pg = self.shared_pg_for_org(org)?;
        let cutoff = support_cutoff(self.support_retention_days)?;
        let org_id = org.clone();
        tokio::task::spawn_blocking(move || pg::pg_audit_snapshot(&pg, &org_id, cutoff))
            .await
            .map_err(join_error)?
    }

    pub(super) async fn append_support_audit_for(
        &self,
        org: &OrgId,
        entry: AuditEntry,
    ) -> Result<(), CodedError> {
        if let Some(app) = self.resolve_open_app(org) {
            return app.append_support_audit(entry).await;
        }
        let pg = self.shared_pg_for_org(org)?;
        let cutoff = support_cutoff(self.support_retention_days)?;
        let org_id = org.clone();
        tokio::task::spawn_blocking(move || pg::pg_append_audit(&pg, &org_id, entry, cutoff))
            .await
            .map_err(join_error)?
    }

    pub(super) async fn raise_break_glass_notice_for(
        &self,
        grant: &SupportGrantRecord,
        verb: &str,
    ) -> Result<(), CodedError> {
        let org = parse_org(&grant.org_id)?;
        if let Some(app) = self.resolve_open_app(&org) {
            return app.raise_break_glass_notice(grant, verb).await;
        }
        let pg = self.shared_pg_for_org(&org)?;
        let finding = break_glass_finding(grant, verb, Timestamp::now());
        tokio::task::spawn_blocking(move || {
            pg.upsert_finding(&SingleCtx::new(org), &finding)?;
            Ok(())
        })
        .await
        .map_err(join_error)?
    }

    pub(super) async fn withdraw_break_glass_notice_for(
        &self,
        grant: &SupportGrantRecord,
        verb: &str,
    ) -> Result<(), CodedError> {
        let Ok(org) = parse_org(&grant.org_id) else {
            return Ok(());
        };
        if let Some(app) = self.resolve_open_app(&org) {
            app.withdraw_break_glass_notice(grant, verb).await;
            return Ok(());
        }
        let pg = self.shared_pg_for_org(&org)?;
        let id = notice_id(grant, verb);
        tokio::task::spawn_blocking(move || {
            pg.delete_finding(&SingleCtx::new(org), &id)?;
            Ok(())
        })
        .await
        .map_err(join_error)?
    }

    pub(super) fn emit_support_live_for(
        &self,
        org: &OrgId,
        scope: &'static str,
        topic: &str,
        summary: String,
    ) {
        if let Some(app) = self.resolve_open_app(org) {
            app.emit_live(org.as_str(), scope, topic, summary, None);
        }
    }

    pub(super) async fn prune_support_audits_for(
        &self,
        cutoff: Timestamp,
        extra_orgs: &[OrgId],
    ) -> Result<(), CodedError> {
        let open = self.all_open_apps();
        let mut seen: BTreeSet<OrgId> = BTreeSet::new();
        for app in open {
            seen.insert(app.org_id().clone());
            app.prune_expired_support_audit().await;
        }
        for org in extra_orgs {
            if !seen.insert(org.clone()) {
                continue;
            }
            if let Ok(pg) = self.shared_pg_for_org(org) {
                let target = org.clone();
                let _ =
                    tokio::task::spawn_blocking(move || pg::pg_trim_audit(&pg, &target, cutoff))
                        .await;
            }
        }
        Ok(())
    }
}

impl AppState {
    pub(crate) fn resolve_support_organisation(
        &self,
        raw_org_id: &str,
    ) -> Result<OrgId, CodedError> {
        let org = OrgId::new(raw_org_id.trim()).map_err(|_| no_such_organisation())?;
        if !self.organisation_directory.holds_many() && &org != self.org_id() {
            return Err(no_such_organisation());
        }
        let active = self
            .organisation_directory
            .current(&org)?
            .is_some_and(|record| record.has_tenant_data());
        if !active {
            return Err(no_such_organisation());
        }
        Ok(org)
    }

    pub(crate) fn support_target_org_for_policy(
        &self,
        raw_org_id: &str,
    ) -> Result<String, CodedError> {
        let candidate = raw_org_id.trim();
        let Ok(org) = OrgId::new(candidate) else {
            return Ok(String::new());
        };
        if !self.organisation_directory.holds_many() {
            return Ok(if self.organisation.has_tenant_data() {
                self.org_id().to_string()
            } else {
                String::new()
            });
        }
        if self
            .organisation_directory
            .current(&org)?
            .is_some_and(|record| record.has_tenant_data())
        {
            Ok(candidate.to_owned())
        } else {
            Ok(String::new())
        }
    }

    pub(crate) async fn support_overview_for(
        &self,
        org_id: &str,
    ) -> Result<OverviewResponse, CodedError> {
        if org_id == self.org_id().as_str() {
            return Ok(self.overview(org_id).await);
        }
        let org = OrgId::new(org_id).map_err(|_| no_such_organisation())?;
        self.operator_plane
            .tenant_port()?
            .support_overview(&org)
            .await
    }

    pub(crate) async fn support_audit_snapshot_for(
        &self,
        org_id: &str,
    ) -> Result<Vec<AuditEntry>, CodedError> {
        if org_id == self.org_id().as_str() {
            let data = self.inner.read().await;
            return self.audit_snapshot_for(&data, org_id);
        }
        let org = OrgId::new(org_id).map_err(|_| no_such_organisation())?;
        self.operator_plane
            .tenant_port()?
            .support_audit_snapshot(&org)
            .await
    }

    pub(crate) async fn append_support_audit_for(
        &self,
        org_id: &str,
        entry: AuditEntry,
    ) -> Result<(), CodedError> {
        if org_id == self.org_id().as_str() {
            return self.append_support_audit(entry).await;
        }
        let org = OrgId::new(org_id).map_err(|_| no_such_organisation())?;
        self.operator_plane
            .tenant_port()?
            .append_support_audit(&org, entry)
            .await
    }

    pub(crate) async fn raise_break_glass_notice_for(
        &self,
        grant: &SupportGrantRecord,
        verb: &str,
    ) -> Result<(), CodedError> {
        if grant.org_id == self.org_id().as_str() {
            return self.raise_break_glass_notice(grant, verb).await;
        }
        self.operator_plane
            .tenant_port()?
            .raise_break_glass_notice(grant, verb)
            .await
    }

    pub(crate) async fn withdraw_break_glass_notice_for(
        &self,
        grant: &SupportGrantRecord,
        verb: &str,
    ) {
        if grant.org_id == self.org_id().as_str() {
            self.withdraw_break_glass_notice(grant, verb).await;
            return;
        }
        if let Ok(port) = self.operator_plane.tenant_port()
            && let Err(err) = port.withdraw_break_glass_notice(grant, verb).await
        {
            tracing::error!(
                grant = %grant.id,
                org = %grant.org_id,
                code = %err.code,
                "break-glass notice for an undone change could not be removed"
            );
        }
    }

    pub(crate) fn emit_support_live_for(&self, org_id: &str, topic: &str, summary: String) {
        let perm = crate::access::perm::OVERVIEW_READ;
        if org_id == self.org_id().as_str() {
            self.emit_live(org_id, perm, topic, summary, None);
            return;
        }
        if let Ok(org) = OrgId::new(org_id)
            && let Ok(port) = self.operator_plane.tenant_port()
        {
            port.emit_support_live(&org, perm, topic, summary);
        }
    }

    pub(crate) async fn prune_support_audit_across_tenants(&self) {
        self.prune_expired_support_audit().await;
        let Ok(cutoff) = self.support_audit_cutoff(Timestamp::now()) else {
            return;
        };
        let mut orgs: Vec<OrgId> = Vec::new();
        if self.organisation_directory.holds_many() {
            if let Ok(grants) = all_grants(&self.operator_kv) {
                for stored in grants {
                    if let Ok(org) = OrgId::new(stored.record.org_id.trim())
                        && !orgs.contains(&org)
                    {
                        orgs.push(org);
                    }
                }
            }
            if let Ok(list) = self.organisation_directory.list() {
                for rec in list {
                    if rec.has_tenant_data() && !orgs.contains(&rec.id) {
                        orgs.push(rec.id);
                    }
                }
            }
        }
        if let Ok(port) = self.operator_plane.tenant_port() {
            let _ = port.prune_support_audit(cutoff, &orgs).await;
        }
    }
}

fn support_cutoff(retention_days: u32) -> Result<Timestamp, CodedError> {
    let retention_hours = i64::from(retention_days).saturating_mul(24);
    Timestamp::now()
        .checked_sub(jiff::SignedDuration::from_hours(retention_hours))
        .map_err(|_| {
            CodedError::new(
                CODE_STORE_IO,
                "Support audit retention cutoff overflowed timestamp bounds.",
                "Inspect server support retention configuration.",
            )
        })
}

fn parse_org(raw: &str) -> Result<OrgId, CodedError> {
    OrgId::new(raw.trim()).map_err(|_| {
        CodedError::new(
            CODE_TENANT_SCOPE_MISMATCH,
            "Support grant names an invalid organisation id.",
            "Inspect the support grant record.",
        )
    })
}

fn no_such_organisation() -> CodedError {
    CodedError::new(
        CODE_NOT_FOUND,
        "No organisation with that id is served here.",
        "Copy the organisation id from the Organisations page.",
    )
}

fn join_error(err: tokio::task::JoinError) -> CodedError {
    CodedError::new(
        CODE_STORE_IO,
        format!("Support tenant task failed: {err}"),
        "Check server logs and retry.",
    )
}
