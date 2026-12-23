// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Organisation egress settings: the internal ranges on-site destinations may use and the
//! delivery timeouts. A change is recorded in the audit log before it is saved, so no setting
//! is ever in force without its audit entry.

use std::collections::BTreeSet;

use grdr_egress::{EgressPolicy, OrgEgressSettings};
use grdr_model::error::CODE_INVALID_INPUT;
use grdr_model::{AuditEntry, CodedError};
use grdr_ports::OrgId;
use jiff::Timestamp;
use uuid::Uuid;

use super::OutboxWorker;
#[cfg(test)]
use super::bootstrap::resolve_org_id;
#[cfg(test)]
use super::dispatch::OutboxDestinationSpec;
use super::engine::egress_policy_for;
use crate::store::AppState;

const AUDIT_KIND: &str = "egress.settings.changed";
pub(crate) const DESTINATIONS_FILE_ACTOR: &str = "destinations-file";

pub(crate) fn egress_policy_for_hosts(
    settings: &OrgEgressSettings,
    host_constraints: &[String],
) -> Result<EgressPolicy, CodedError> {
    egress_policy_for(settings)?
        .try_narrow_host_constraints(host_constraints)
        .map_err(|err| {
            CodedError::new(
                CODE_INVALID_INPUT,
                err.to_string(),
                "Fix conflicting organisation and destination host_constraints.",
            )
        })
}

/// One change of an organisation's egress settings, waiting to be audited and saved.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EgressSettingsChange {
    pub org_id: OrgId,
    pub previous: OrgEgressSettings,
    pub current: OrgEgressSettings,
}

impl EgressSettingsChange {
    fn summary(&self) -> String {
        format!(
            "Outgoing delivery settings changed: allowed internal ranges {} (was {}), request timeout {} (was {}), SMTP timeout {} (was {})",
            ranges(&self.current),
            ranges(&self.previous),
            timeout(self.current.request_timeout_ms),
            timeout(self.previous.request_timeout_ms),
            timeout(self.current.smtp_timeout_ms),
            timeout(self.previous.smtp_timeout_ms),
        )
    }
}

impl OutboxWorker {
    /// Outbound egress rules for `org_id`, narrowed to `host_constraints`.
    pub(crate) fn egress_policy_for_org(
        &self,
        org_id: &OrgId,
        host_constraints: Vec<String>,
    ) -> Result<EgressPolicy, CodedError> {
        let settings = self
            .lock_engine()?
            .orgs
            .get(org_id)
            .map(|org| org.egress.clone())
            .unwrap_or_default();
        super::engine::egress_policy_for_hosts(&settings, &host_constraints)
    }

    /// The egress settings the destinations file declared when this worker was built.
    pub(crate) fn declared_egress(&self) -> &[(OrgId, OrgEgressSettings)] {
        &self.declared_egress
    }

    /// What making `declared` the source of truth would change, without changing anything.
    /// Declared organisations take their settings, and any other organisation with stored
    /// settings goes back to the defaults, so removing an allowed range from the file revokes it.
    pub(crate) fn plan_egress_changes(
        &self,
        declared: &[(OrgId, OrgEgressSettings)],
    ) -> Result<Vec<EgressSettingsChange>, CodedError> {
        for (_, settings) in declared {
            egress_policy_for(settings)?;
        }
        let declared_ids: BTreeSet<&OrgId> = declared.iter().map(|(id, _)| id).collect();
        let engine = self.lock_engine()?;
        let current = |id: &OrgId| {
            engine
                .orgs
                .get(id)
                .map(|org| org.egress.clone())
                .unwrap_or_default()
        };
        let reverted = engine
            .orgs
            .iter()
            .filter(|(id, org)| {
                !declared_ids.contains(id) && org.egress != OrgEgressSettings::default()
            })
            .map(|(id, _)| (id.clone(), OrgEgressSettings::default()));
        let changes = declared
            .iter()
            .cloned()
            .chain(reverted)
            .filter_map(|(org_id, settings)| {
                let previous = current(&org_id);
                (previous != settings).then_some(EgressSettingsChange {
                    org_id,
                    previous,
                    current: settings,
                })
            })
            .collect();
        Ok(changes)
    }

    /// Saves and applies an organisation's settings. Callers audit the change first.
    fn commit_org_egress(
        &self,
        org_id: &OrgId,
        settings: &OrgEgressSettings,
    ) -> Result<(), CodedError> {
        egress_policy_for(settings)?;
        let mut engine = self.lock_engine()?;
        self.store.save_org_egress(org_id, settings)?;
        engine.orgs.entry(org_id.clone()).or_default().egress = settings.clone();
        drop(engine);
        self.plugin_hosts.evict_org_hosts(org_id);
        Ok(())
    }

    /// Registers a destination on a loopback test server, allowing loopback for its
    /// organisation the way an administrator allows an on-site range.
    #[cfg(test)]
    pub fn register_local_destination(
        &self,
        org_id: &OrgId,
        spec: OutboxDestinationSpec,
    ) -> Result<(), CodedError> {
        self.commit_org_egress(
            org_id,
            &OrgEgressSettings {
                allowed_internal_ranges: vec!["127.0.0.0/8".to_owned()],
                ..OrgEgressSettings::default()
            },
        )?;
        self.register_destination(org_id, spec)
    }
}

impl AppState {
    /// Brings `declared` into force: each change is written to the audit log, then saved. A
    /// failure leaves the remaining changes unsaved, so the next start finds and audits them.
    /// Returns how many organisations changed.
    pub(crate) async fn apply_egress_settings(
        &self,
        worker: &OutboxWorker,
        declared: &[(OrgId, OrgEgressSettings)],
        actor: &str,
    ) -> Result<usize, CodedError> {
        let changes = worker.plan_egress_changes(declared)?;
        for change in &changes {
            self.audit_egress_change(change, actor).await?;
            worker.commit_org_egress(&change.org_id, &change.current)?;
            if self.outbox_mode().supports_live_feed() {
                let guard = self.inner.read().await;
                self.observe_live_feed(&guard);
            }
        }
        Ok(changes.len())
    }

    /// `apply_egress_settings` over organisation ids given as text.
    #[cfg(test)]
    pub async fn apply_egress_declaration(
        &self,
        declared: Vec<(&str, OrgEgressSettings)>,
        actor: &str,
    ) -> Result<usize, CodedError> {
        let declared = declared
            .into_iter()
            .map(|(id, settings)| Ok((resolve_org_id(id)?, settings)))
            .collect::<Result<Vec<_>, CodedError>>()?;
        let worker = OutboxWorker::for_app_state(self)?;
        self.apply_egress_settings(&worker, &declared, actor).await
    }

    async fn audit_egress_change(
        &self,
        change: &EgressSettingsChange,
        actor: &str,
    ) -> Result<(), CodedError> {
        let mut guard = self.inner.write().await;
        guard.audit.insert(
            0,
            AuditEntry {
                policy_change: None,
                id: format!("aud-{}", Uuid::now_v7().simple()),
                kind: AUDIT_KIND.to_owned(),
                actor: actor.to_owned(),
                summary: change.summary(),
                target: change.org_id.as_str().to_owned(),
                timestamp: Timestamp::now(),
                org_id: Some(change.org_id.as_str().to_owned()),
            },
        );
        self.persist_store_snapshot(&guard)
    }
}

fn ranges(settings: &OrgEgressSettings) -> String {
    if settings.allowed_internal_ranges.is_empty() {
        "none".to_owned()
    } else {
        settings.allowed_internal_ranges.join(", ")
    }
}

fn timeout(ms: Option<u64>) -> String {
    ms.map_or_else(|| "default".to_owned(), |ms| format!("{ms} ms"))
}
