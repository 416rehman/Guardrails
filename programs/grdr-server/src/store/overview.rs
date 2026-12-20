// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::sync::Arc;
use std::time::Duration;

use jiff::Timestamp;

use grdr_core::{detect, session};
use grdr_discover::discover;
use grdr_model::error::CODE_STORE_IO;
use grdr_model::{
    ApprovalState, CodedError, FindingLifecycle, InsightTile, Mode, OverviewResponse, ServerHealth,
    SetupStep, StorageMode, summarize_sessions,
};
use grdr_ports::SingleCtx;

use super::export_download::{audit_jsonl, export_redaction, ocsf_events};
use super::{AppState, OutboxMode, surfaces_exports::tenant_evidence};

impl AppState {
    pub async fn storage_mode(&self) -> Result<StorageMode, CodedError> {
        let version = self.schema_health.read().await.clone()?;
        Ok(self.backend.storage_mode(version))
    }

    pub fn monitor_storage_schema(&self) {
        let Some(storage) = self.storage.clone() else {
            return;
        };
        let health = Arc::clone(&self.schema_health);
        let interval = Duration::from_millis(
            self.limits
                .server
                .relational
                .schema_health_interval_ms
                .max(1),
        );
        // Both public health routes use one probe per replica.
        drop(tokio::spawn(async move {
            loop {
                tokio::time::sleep(interval).await;
                let store = Arc::clone(&storage);
                let status = tokio::task::spawn_blocking(move || store.check_schema_health()).await;
                *health.write().await = match status {
                    Ok(Ok(version)) => Ok(version),
                    Ok(Err(err)) => {
                        tracing::warn!(code = %err.code, "Relational schema health check failed");
                        Err(err)
                    }
                    Err(err) => {
                        tracing::warn!(error = %err, "Schema health check task failed");
                        Err(CodedError::new(
                            CODE_STORE_IO,
                            format!("Failed running the schema health check: {err}"),
                            "Check database availability and run server preflight.",
                        ))
                    }
                };
            }
        }));
    }

    pub async fn overview(&self, org_id: &str) -> OverviewResponse {
        let local = self.outbox_mode() != OutboxMode::Shared;
        let guard = self.inner.read().await;
        let owned = grdr_ports::OrgId::new(org_id)
            .map(|id| tenant_evidence(&guard, &SingleCtx::new(id), local))
            .unwrap_or_default();
        let packs = guard.packs_for(org_id);
        let kill_switch = guard.kill_switch_for(org_id).clone();
        let now = Timestamp::now();
        let coverage = discover::summarize_coverage(&owned.devices);
        let online_devices = owned.devices.iter().filter(|d| d.online).count();
        let total_mcp_servers: usize = owned
            .devices
            .iter()
            .map(|d| d.mcp_servers.len())
            .fold(0usize, usize::saturating_add);
        let active_sessions = summarize_sessions(&owned.attempts, &owned.receipts).len();
        let pending_approvals = owned
            .approvals
            .iter()
            .filter(
                |a| matches!(a.state, ApprovalState::Pending { expires_at } if expires_at > now),
            )
            .count();
        let open_findings = owned
            .findings
            .iter()
            .filter(|f| f.lifecycle != FindingLifecycle::Resolved)
            .count();
        let session_states = session::replay_session_states(&owned.attempts, &owned.receipts);
        let open_incidents = detect::correlate_incidents(&owned.findings, &session_states)
            .into_iter()
            .filter(|inc| inc.lifecycle != FindingLifecycle::Resolved)
            .count();

        let watch_hits: u64 = owned
            .receipts
            .iter()
            .filter(|r| r.mode_applied == Some(Mode::Watch))
            .count() as u64;

        let has_daemon = !owned.devices.is_empty();
        let has_hook = owned
            .devices
            .iter()
            .any(|d| d.agents.iter().any(|a| a.hook_installed));

        let tiles = vec![
            InsightTile {
                id: "tile-coverage".into(),
                headline: format!(
                    "Coverage is {}%: {} of {} agent instances reach AL2 Guided or higher.",
                    coverage.coverage_percent, coverage.guided_or_higher, coverage.total_agents
                ),
                metric: format!("{}%", coverage.coverage_percent),
                comparison: "Measured across enrolled endpoints".into(),
                action_label: "Inspect inventory".into(),
                route: "inventory".into(),
                tone: if coverage.coverage_percent >= 80 {
                    "success".into()
                } else {
                    "warning".into()
                },
            },
            InsightTile {
                id: "tile-approvals".into(),
                headline: format!(
                    "{pending_approvals} step-up approvals waiting; {} grants active.",
                    owned.grants.iter().filter(|g| g.is_active(now)).count()
                ),
                metric: pending_approvals.to_string(),
                comparison: "G1/G2 scoped grants expire automatically".into(),
                action_label: "Review queue".into(),
                route: "respond".into(),
                tone: if pending_approvals > 0 {
                    "warning".into()
                } else {
                    "neutral".into()
                },
            },
            InsightTile {
                id: "tile-findings".into(),
                headline: format!(
                    "{open_findings} open findings recorded across {active_sessions} sessions."
                ),
                metric: open_findings.to_string(),
                comparison: format!("{watch_hits} Watch-mode telemetry hits ready for replay"),
                action_label: "Open findings".into(),
                route: "respond".into(),
                tone: if open_findings > 0 {
                    "danger".into()
                } else {
                    "success".into()
                },
            },
            InsightTile {
                id: "tile-essentials".into(),
                headline: format!(
                    "Essentials pack enforces {} active policy rules locally on endpoints.",
                    packs
                        .iter()
                        .map(|p| p.rules.iter().filter(|r| r.enabled).count())
                        .fold(0usize, usize::saturating_add)
                ),
                metric: packs.len().to_string(),
                comparison: "Cached on endpoint daemons for offline evaluation".into(),
                action_label: "Configure rules".into(),
                route: "protect".into(),
                tone: "info".into(),
            },
        ];

        let storage_label = match &self.backend {
            super::StorageBackend::Disk(_) => "Encrypted local SQLite storage active",
            super::StorageBackend::Ha { .. } | super::StorageBackend::Distributed { .. } => {
                "PostgreSQL storage active"
            }
            super::StorageBackend::Memory => "In-memory ephemeral store active",
        };
        let setup_steps = vec![
            SetupStep {
                id: "step-server".into(),
                label: "API server started".into(),
                done: true,
                detail: storage_label.to_owned(),
            },
            SetupStep {
                id: "step-essentials".into(),
                label: "Essentials baseline policy active".into(),
                done: true,
                detail: "Block control-file edits and hook bypass by default".into(),
            },
            SetupStep {
                id: "step-agent".into(),
                label: "Endpoint daemon checked in".into(),
                done: has_daemon,
                detail: if has_daemon {
                    format!("{online_devices} device(s) reporting telemetry")
                } else {
                    "Run `cargo run -p grdr-daemon -- --server <server-url>`".into()
                },
            },
            SetupStep {
                id: "step-hook".into(),
                label: "Agent hook shim configured".into(),
                done: has_hook,
                detail: if has_hook {
                    "Claude Code PreToolUse hook verified".into()
                } else {
                    "Run `cargo run -p grdr -- install-hook --agent claude-code`".into()
                },
            },
            SetupStep {
                id: "step-promote".into(),
                label: "Replay and promote one Watch rule".into(),
                done: self
                    .audit_snapshot_for(&guard, org_id)
                    .unwrap_or_default()
                    .iter()
                    .any(|a| a.kind == "policy.rule.mode_updated"),
                detail: "Simulate impact in Protect before enabling Ask or Block".into(),
            },
        ];

        OverviewResponse {
            server_status: ServerHealth::Healthy,
            total_devices: owned.devices.len(),
            online_devices,
            total_agents: coverage.total_agents,
            total_mcp_servers,
            active_sessions,
            pending_approvals,
            open_findings,
            open_incidents,
            kill_switch,
            tiles,
            setup_steps,
        }
    }

    pub(crate) async fn org_ocsf_events(
        &self,
        tenant: &SingleCtx,
        tenant_id: &str,
    ) -> Result<Vec<serde_json::Value>, CodedError> {
        let local = self.outbox_mode() != OutboxMode::Shared;
        let guard = self.inner.read().await;
        let owned = tenant_evidence(&guard, tenant, local);
        let audit = self.audit_snapshot_for(&guard, tenant_id)?;
        let redaction = export_redaction(&guard, tenant_id);
        ocsf_events(&guard, &owned, &audit, tenant_id, redaction)
    }

    pub(crate) async fn org_audit_jsonl(
        &self,
        tenant: &SingleCtx,
        tenant_id: &str,
    ) -> Result<String, CodedError> {
        let local = self.outbox_mode() != OutboxMode::Shared;
        let guard = self.inner.read().await;
        let owned = tenant_evidence(&guard, tenant, local);
        let audit = self.audit_snapshot_for(&guard, tenant_id)?;
        let states = session::replay_session_states(&owned.attempts, &owned.receipts);
        let incidents = detect::correlate_incidents(&owned.findings, &states);
        let redaction = export_redaction(&guard, tenant_id);
        audit_jsonl(&guard, &owned, &incidents, &audit, tenant_id, redaction)
    }
}
