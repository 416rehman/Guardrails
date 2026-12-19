// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Console integration entries for out-of-process gRPC plugin destinations.

use jiff::Timestamp;
use uuid::Uuid;

use grdr_integrations::adapter::AdapterHealthStatus;
use grdr_integrations::manifest::ConnectorHealth;
use grdr_integrations::plugin_grpc::sanitize_plugin_text;
use grdr_model::{
    AuditEntry, CodedError, IntegrationCategory, IntegrationEntry, IntegrationHealthState,
    ReadinessCheck,
};
use grdr_ports::OrgId;
use grdr_schema::limits::load_embedded_limits;

use super::AppState;
use super::connect::CODE_CONNECT_NOT_FOUND;

impl AppState {
    pub(super) fn plugin_integration_entries(&self, org_id: &str) -> Vec<IntegrationEntry> {
        let Some(worker) = crate::store::outbox::OutboxWorker::existing_for_state(self) else {
            return Vec::new();
        };
        let Ok(parsed_org) = OrgId::new(org_id) else {
            return Vec::new();
        };
        let _ = worker.sync_shared_destinations();
        worker
            .plugin_hosts
            .integration_snapshots_for_org(&parsed_org)
            .into_iter()
            .map(|(dest_id, plugin_id, health)| {
                plugin_integration_entry(&dest_id, &plugin_id, health)
            })
            .collect()
    }

    /// Probes a plugin destination and records the check. `None` when `id` is not a plugin.
    pub(super) async fn check_plugin_readiness(
        &self,
        org_id: &str,
        id: &str,
        now: Timestamp,
    ) -> Option<Result<IntegrationEntry, CodedError>> {
        let worker = crate::store::outbox::OutboxWorker::existing_for_state(self)?;
        let parsed_org = OrgId::new(org_id).ok()?;
        let _ = worker.sync_shared_destinations();
        let plugin_id = worker
            .plugin_hosts
            .integration_snapshots_for_org(&parsed_org)
            .into_iter()
            .find(|(dest_id, _, _)| dest_id == id)
            .map(|(_, pid, _)| pid)?;
        let Some(health) = worker.probe_plugin_health(&parsed_org, id).await else {
            return Some(Err(CodedError::new(
                CODE_CONNECT_NOT_FOUND,
                "Plugin host missing",
                "Retry",
            )));
        };
        let entry = plugin_integration_entry(id, &plugin_id, health);
        let mut guard = self.inner.write().await;
        guard.audit.insert(
            0,
            AuditEntry {
                policy_change: None,
                id: format!("aud-{}", Uuid::now_v7().simple()),
                kind: "integration.readiness.checked".into(),
                actor: "console-operator".into(),
                summary: format!("Checked readiness for `{}`", entry.name),
                target: entry.id.clone(),
                timestamp: now,
                org_id: Some(org_id.to_owned()),
            },
        );
        Some(self.persist_store(&guard).map(|()| entry))
    }
}

fn plugin_integration_entry(
    dest_id: &str,
    plugin_id: &str,
    health: AdapterHealthStatus,
) -> IntegrationEntry {
    let state = match health.state {
        ConnectorHealth::Healthy => IntegrationHealthState::Connected,
        ConnectorHealth::AtRisk => IntegrationHealthState::AtRisk,
        ConnectorHealth::Paused => IntegrationHealthState::NotConfigured,
        ConnectorHealth::Degraded
        | ConnectorHealth::Lagging
        | ConnectorHealth::Failing
        | ConnectorHealth::Misconfigured => IntegrationHealthState::Degraded,
    };
    let ok = health.state == ConnectorHealth::Healthy;
    let max_chars = load_embedded_limits()
        .map(|l| l.server.integrations.plugin_error_max_chars)
        .unwrap_or(256)
        .max(32);
    let detail = sanitize_plugin_text(&health.detail, max_chars);
    IntegrationEntry {
        id: dest_id.to_owned(),
        name: format!("gRPC Plugin ({plugin_id})"),
        provider: plugin_id.to_owned(),
        category: IntegrationCategory::ExportSink,
        state,
        synced_users: u32::try_from(health.delivered_total).unwrap_or(u32::MAX),
        last_sync_at: None,
        credential_expires_in_days: None,
        detail: detail.clone(),
        readiness_checks: vec![ReadinessCheck {
            name: "Out-of-process gRPC plugin".into(),
            passed: ok,
            detail,
        }],
    }
}
