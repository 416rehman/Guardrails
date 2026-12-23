// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::time::Instant;

use jiff::Timestamp;
use uuid::Uuid;

use grdr_compat::{
    CompatError, ReleaseCatalogue, SemVer, UpgradePreflightStatus, evaluate_release_upgrade,
};
use grdr_model::CodedError;
use grdr_model::error::{CODE_INVALID_INPUT, CODE_NOT_FOUND};
use grdr_ports::operator_namespaces::OPERATOR_HEALTH;
use grdr_proto::api::operator::{
    BackupDrillRecord, CompatCheckEntry, RunUpgradePreflightResponse, TargetHealthEntry,
};
use grdr_proto::common::{BackupDrillStatus, CompatOutcomeKind, RevisionMeta, TargetHealthStatus};

use crate::auth::AuthContext;
use crate::connect_error::ApiError;

use super::AppState;
use super::kv::Expect;
use super::operator_realm::seed::{TargetProbe, target_spec, unchecked_target};
use super::operator_realm::{OperatorAuditSpec, OperatorPrecondition, operator_state_revision};
use super::surfaces_operator_helpers::validate_operator_text_len;
use super::surfaces_types::{
    BackupDrillStateRecord, DrillLifecycle, OperatorGovernanceState, TargetHealthLifecycle,
    TargetHealthRecord,
};

const KEY_HEALTH_PROBE: &str = "probe";

impl AppState {
    pub async fn run_upgrade_preflight(
        &self,
        target_version: &str,
        auth: &AuthContext,
        if_match: Option<&str>,
    ) -> Result<(RunUpgradePreflightResponse, RevisionMeta), ApiError> {
        let trimmed = validate_operator_text_len(
            target_version.trim(),
            self.limits.server.operator.max_operator_note_chars,
            "target_version",
        )?;
        if trimmed.is_empty() {
            return Err(CodedError::new(
                CODE_INVALID_INPUT,
                "Target semantic version is required.",
                "Specify a target version such as `0.3.0`.",
            )
            .into());
        }
        let precondition = Some(OperatorPrecondition {
            tenant_id: &auth.tenant_id,
            if_match,
        });

        let inputs = self.preflight_inputs().await?;

        let mutated = self
            .operator_realm
            .mutate_with_audit(&self.operator_kv, precondition, |op| {
                let (matrix, overall) = compute_compat_matrix(op, &trimmed, &inputs)?;
                op.target_upgrade_version = trimmed.clone();
                let spec = OperatorAuditSpec {
                    actor: auth.principal_id.clone(),
                    kind: "operator.upgrade.preflight".to_owned(),
                    summary: auth.with_confirm_note(format!(
                        "Ran upgrade preflight for v{trimmed} (compatible={overall})"
                    )),
                    target: trimmed.clone(),
                };
                Ok(((matrix, overall), spec))
            })
            .await?;

        auth.mark_confirm_audit_recorded();
        let (matrix, overall) = mutated.outcome;
        Ok((
            RunUpgradePreflightResponse {
                target_version: trimmed,
                overall_compatible: overall,
                preflight_matrix: matrix,
            },
            operator_state_revision(&auth.tenant_id, mutated.version),
        ))
    }

    pub async fn reset_target_breaker(
        &self,
        target_id: &str,
        auth: &AuthContext,
        if_match: Option<&str>,
    ) -> Result<(TargetHealthEntry, RevisionMeta), ApiError> {
        let now = Timestamp::now();
        let needle = validate_operator_text_len(
            target_id.trim(),
            self.limits.server.operator.max_operator_note_chars,
            "target_id",
        )?;
        if needle.is_empty() {
            return Err(ApiError::invalid_argument(
                CODE_INVALID_INPUT,
                "TARGET_ID_REQUIRED",
                "A target id is required.",
                "Pick a registered target in Health.",
            ));
        }
        let spec = target_spec(&needle).ok_or_else(|| {
            CodedError::new(
                CODE_NOT_FOUND,
                format!("Target `{needle}` was not found."),
                "Pick a registered target in Health.",
            )
        })?;
        let started = Instant::now();
        let probe = self.probe_target(spec.probe).await;
        let elapsed_ms = u32::try_from(started.elapsed().as_millis().max(1)).unwrap_or(u32::MAX);
        let precondition = Some(OperatorPrecondition {
            tenant_id: &auth.tenant_id,
            if_match,
        });

        let mutated = self
            .operator_realm
            .mutate_with_audit(&self.operator_kv, precondition, |op| {
                if !op.targets.iter().any(|t| t.id == spec.id) {
                    op.targets.push(unchecked_target(spec));
                }
                let Some(slot) = op.targets.iter_mut().find(|t| t.id == spec.id) else {
                    return Err(
                        CodedError::new(CODE_NOT_FOUND, "Target missing.", "Reload.").into(),
                    );
                };
                record_probe(slot, &probe, elapsed_ms, now);
                let audit = OperatorAuditSpec {
                    actor: auth.principal_id.clone(),
                    kind: "operator.target.probe".to_owned(),
                    summary: auth.with_confirm_note(format!(
                        "Probed target {}: circuit={} status={:?}",
                        spec.id, slot.circuit_state, slot.status
                    )),
                    target: spec.id.to_owned(),
                };
                Ok((slot.clone(), audit))
            })
            .await?;

        auth.mark_confirm_audit_recorded();
        Ok((
            target_to_proto(&mutated.outcome),
            operator_state_revision(&auth.tenant_id, mutated.version),
        ))
    }

    /// Runs one live probe. `Ok` says what was checked; `Err` says why the target is degraded.
    pub(super) async fn probe_target(&self, probe: TargetProbe) -> Result<String, String> {
        match probe {
            TargetProbe::OperatorStore => {
                let state = self.clone();
                tokio::task::spawn_blocking(move || state.probe_operator_store())
                    .await
                    .unwrap_or_else(|err| Err(format!("Operator store probe task failed: {err}")))
            }
            TargetProbe::OperatorAudit => self
                .operator_audit_history()
                .await
                .map(|history| format!("{} audit entries verified", history.len()))
                .map_err(|e| e.message),
            TargetProbe::ObjectStore => self.probe_object_store(),
            TargetProbe::EventLake => match &self.storage {
                None => Ok("No event lake: this server keeps data in memory only".to_owned()),
                Some(_) => {
                    let state = self.clone();
                    match tokio::task::spawn_blocking(move || state.lake_manifest()).await {
                        Ok(Ok(Some(manifest))) => Ok(format!(
                            "Lake manifest {} lists {} segments",
                            manifest.manifest_seq,
                            manifest.entries.len()
                        )),
                        Ok(Ok(None)) => Ok("Lake reachable; no segments committed yet".to_owned()),
                        Ok(Err(e)) => {
                            Err(format!("Lake manifest could not be read: {}", e.message))
                        }
                        Err(err) => Err(format!("Lake manifest probe task failed: {err}")),
                    }
                }
            },
            TargetProbe::TelemetryExporter => {
                let guard = self.inner.read().await;
                let enabled = guard
                    .operator_ceiling()
                    .telemetry_export(guard.otlp_config.enabled);
                let collectors = guard.otlp_config.downstream_targets.len();
                if !enabled {
                    Err("Telemetry export is turned off".to_owned())
                } else if collectors == 0 {
                    Err("Telemetry export is on but no collector is configured".to_owned())
                } else {
                    Ok(format!("Exporting to {collectors} collectors"))
                }
            }
        }
    }

    /// Writes, reads back and removes a scratch record in the operator store.
    fn probe_operator_store(&self) -> Result<String, String> {
        let token = format!("probe-{}", Uuid::now_v7().simple());
        let kv = &self.operator_kv;
        kv.put(OPERATOR_HEALTH, KEY_HEALTH_PROBE, Expect::Any, &token)
            .map_err(|_| "The operator store refused a write".to_owned())?;
        let read_back = kv.get::<String>(OPERATOR_HEALTH, KEY_HEALTH_PROBE);
        if let Err(err) = kv.delete(OPERATOR_HEALTH, KEY_HEALTH_PROBE) {
            tracing::warn!(error = ?err, "operator store probe cleanup failed");
        }
        match read_back {
            Ok(Some(v)) if v.value == token => Ok("Write, read and delete succeeded".to_owned()),
            Ok(_) => Err("The operator store returned a different value".to_owned()),
            Err(_) => Err("The operator store refused a read".to_owned()),
        }
    }

    /// Writes and removes a scratch file in the object store folder, so a missing, read-only or
    /// full folder shows as degraded.
    fn probe_object_store(&self) -> Result<String, String> {
        let Some(storage) = &self.storage else {
            return Ok("No object store: this server keeps data in memory only".to_owned());
        };
        let Some(dir) = storage.blobs_dir() else {
            return Ok("Object store is an S3 bucket; startup data-plane probe passed".to_owned());
        };
        let scratch = dir.join(format!(".probe-{}", Uuid::now_v7().simple()));
        std::fs::write(&scratch, KEY_HEALTH_PROBE)
            .map_err(|err| format!("The object store folder is not writable: {err}"))?;
        std::fs::remove_file(&scratch)
            .map_err(|err| format!("The object store folder refused a delete: {err}"))?;
        Ok("Write and delete in the object store folder succeeded".to_owned())
    }
}

/// What the server read about itself and its fleet before judging an upgrade.
pub(crate) struct PreflightInputs {
    pub catalogue: ReleaseCatalogue,
    pub fleet_versions: Vec<String>,
    pub database_schema: Result<u32, CodedError>,
}

pub(crate) fn compute_compat_matrix(
    op: &OperatorGovernanceState,
    target_version: &str,
    inputs: &PreflightInputs,
) -> Result<(Vec<CompatCheckEntry>, bool), CodedError> {
    let target = SemVer::parse(target_version.trim()).map_err(|err| {
        CodedError::new(
            CODE_INVALID_INPUT,
            err.to_string(),
            "Provide a valid semantic version like 0.3.0.",
        )
    })?;
    let running = SemVer::parse(env!("CARGO_PKG_VERSION")).map_err(|err| {
        CodedError::new(
            CODE_INVALID_INPUT,
            err.to_string(),
            "Reinstall a server build with a valid version.",
        )
    })?;
    let core_targets_healthy = op
        .targets
        .iter()
        .filter(|t| t.tier <= 1)
        .all(|t| t.status != TargetHealthLifecycle::OpenCircuit);
    let daemon_versions: Vec<&str> = inputs.fleet_versions.iter().map(String::as_str).collect();
    let eval = evaluate_release_upgrade(
        &inputs.catalogue,
        running,
        target,
        &daemon_versions,
        core_targets_healthy,
    )
    .map_err(|err| match err {
        CompatError::UnknownRelease(version) => CodedError::new(
            CODE_NOT_FOUND,
            format!("Release {version} is not in the release catalogue."),
            "Sync the release mirror or import an offline bundle, then pick a release it lists.",
        ),
        other => CodedError::new(
            CODE_INVALID_INPUT,
            other.to_string(),
            "Verify lifecycle.toml, contracts/support.toml, and contracts/upgrade-path.json.",
        ),
    })?;
    let mut entries: Vec<CompatCheckEntry> = eval
        .checks
        .into_iter()
        .map(|row| CompatCheckEntry {
            component: row.component,
            current_version: row.current_version.to_string(),
            target_version: row.target_version.to_string(),
            supported_range: row.supported_range,
            status: match row.status {
                UpgradePreflightStatus::Compatible => CompatOutcomeKind::Compatible as i32,
                UpgradePreflightStatus::CompatibleWithWarnings => {
                    CompatOutcomeKind::CompatibleWithWarnings as i32
                }
                UpgradePreflightStatus::Incompatible => CompatOutcomeKind::Incompatible as i32,
            },
            agreed_capabilities: row.agreed_capabilities,
            warnings: row.warnings,
            remediation: row.remediation,
        })
        .collect();
    let schema_row = database_schema_row(&inputs.database_schema, running, target);
    let schema_blocks = schema_row.status == CompatOutcomeKind::Incompatible as i32;
    entries.push(schema_row);
    Ok((entries, eval.overall_compatible && !schema_blocks))
}

fn database_schema_row(
    schema: &Result<u32, CodedError>,
    running: SemVer,
    target: SemVer,
) -> CompatCheckEntry {
    let (status, agreed, warnings, remediation) = match schema {
        Ok(revision) => (
            CompatOutcomeKind::Compatible,
            vec![format!("schema revision {revision}")],
            Vec::new(),
            "The database schema is at a revision this server can migrate from".to_owned(),
        ),
        Err(err) => (
            CompatOutcomeKind::Incompatible,
            Vec::new(),
            vec![err.message.clone()],
            err.next_step.clone(),
        ),
    };
    CompatCheckEntry {
        component: "database-schema".to_owned(),
        current_version: running.to_string(),
        target_version: target.to_string(),
        supported_range: "live schema_migrations".to_owned(),
        status: status as i32,
        agreed_capabilities: agreed,
        warnings,
        remediation,
    }
}

/// The one blocker row shown when a stored target can no longer be judged, for example after
/// its release left the catalogue.
pub(crate) fn refused_target_row(target_version: &str, err: &CodedError) -> CompatCheckEntry {
    CompatCheckEntry {
        component: "release-catalogue".to_owned(),
        current_version: env!("CARGO_PKG_VERSION").to_owned(),
        target_version: target_version.to_owned(),
        supported_range: String::new(),
        status: CompatOutcomeKind::Incompatible as i32,
        agreed_capabilities: Vec::new(),
        warnings: vec![err.message.clone()],
        remediation: err.next_step.clone(),
    }
}

/// Stores what one probe found on the target's health record.
pub(super) fn record_probe(
    slot: &mut TargetHealthRecord,
    probe: &Result<String, String>,
    elapsed_ms: u32,
    now: Timestamp,
) {
    match probe {
        Ok(detail) => {
            slot.status = TargetHealthLifecycle::Healthy;
            slot.circuit_state = "closed".to_owned();
            slot.failure_count = 0;
            slot.detail.clone_from(detail);
        }
        Err(reason) => {
            slot.status = TargetHealthLifecycle::Degraded;
            slot.circuit_state = "half_open".to_owned();
            slot.failure_count = slot.failure_count.saturating_add(1);
            slot.detail.clone_from(reason);
        }
    }
    slot.latency_ms = elapsed_ms;
    slot.last_checked_at = now.to_string();
}

pub(crate) fn target_to_proto(t: &TargetHealthRecord) -> TargetHealthEntry {
    TargetHealthEntry {
        id: t.id.clone(),
        name: t.name.clone(),
        tier: t.tier,
        kind: t.kind.clone(),
        status: match t.status {
            TargetHealthLifecycle::Unchecked => TargetHealthStatus::Unspecified as i32,
            TargetHealthLifecycle::Healthy => TargetHealthStatus::Healthy as i32,
            TargetHealthLifecycle::Degraded => TargetHealthStatus::Degraded as i32,
            TargetHealthLifecycle::OpenCircuit => TargetHealthStatus::OpenCircuit as i32,
        },
        circuit_state: t.circuit_state.clone(),
        failure_count: t.failure_count,
        latency_ms: t.latency_ms,
        detail: t.detail.clone(),
        last_checked_at: t.last_checked_at.clone(),
    }
}

pub(crate) fn drill_to_proto(d: &BackupDrillStateRecord) -> BackupDrillRecord {
    BackupDrillRecord {
        drill_id: d.drill_id.clone(),
        kind: d.kind.clone(),
        status: match d.status {
            DrillLifecycle::Passed => BackupDrillStatus::Passed as i32,
            DrillLifecycle::Running => BackupDrillStatus::Running as i32,
            DrillLifecycle::Failed => BackupDrillStatus::Failed as i32,
        },
        snapshot_digest: d.snapshot_digest.clone(),
        record_count: d.record_count,
        verified_tables: d.verified_tables,
        duration_ms: d.duration_ms,
        executed_at: d.executed_at.clone(),
        actor: d.actor.clone(),
        note: d.note.clone(),
    }
}
