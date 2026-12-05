// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::time::Instant;

use jiff::Timestamp;
use uuid::Uuid;

use grdr_compat::{
    CompatMatrix, NegotiationOutcome, NegotiationRequest, SemVer, negotiate_compatibility,
};
use grdr_model::CodedError;
use grdr_model::error::{CODE_INVALID_INPUT, CODE_NOT_FOUND};
use grdr_proto::api::operator::{
    BackupDrillRecord, CompatCheckEntry, RunUpgradePreflightResponse, TargetHealthEntry,
};
use grdr_proto::common::{BackupDrillStatus, CompatOutcomeKind, TargetHealthStatus};
use grdr_strings::sanitize_untrusted_text as sanitize_inert_text;

use crate::auth::AuthContext;
use crate::connect_error::ApiError;

use super::AppState;
use super::operator_realm::{OperatorAuditSpec, OperatorPrecondition, OperatorRealmStore};
use super::surfaces_operator_helpers::validate_operator_text_len;
use super::surfaces_types::{
    BackupDrillStateRecord, DrillLifecycle, OperatorGovernanceState, TargetHealthLifecycle,
    TargetHealthRecord,
};

impl AppState {
    pub async fn run_upgrade_preflight(
        &self,
        target_version: &str,
        auth: &AuthContext,
        if_match: Option<&str>,
    ) -> Result<RunUpgradePreflightResponse, ApiError> {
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

        let (matrix, overall) = self
            .operator_realm
            .mutate_with_audit(
                &self.operator_kv,
                &self.signing_key,
                precondition,
                |op, _| {
                    let (matrix, overall) = compute_compat_matrix(op, &trimmed)?;
                    op.target_upgrade_version = trimmed.clone();
                    let spec = OperatorAuditSpec {
                        actor: auth.principal_id.clone(),
                        kind: "operator.upgrade.preflight".to_owned(),
                        summary: format!(
                            "Ran upgrade preflight for v{trimmed} (compatible={overall})"
                        ),
                        target: trimmed.clone(),
                    };
                    Ok(((matrix, overall), spec))
                },
            )
            .await?;

        Ok(RunUpgradePreflightResponse {
            target_version: trimmed,
            overall_compatible: overall,
            preflight_matrix: matrix,
        })
    }

    pub async fn reset_target_breaker(
        &self,
        target_id: &str,
        auth: &AuthContext,
        if_match: Option<&str>,
    ) -> Result<TargetHealthEntry, ApiError> {
        let now = Timestamp::now();
        let started = Instant::now();
        let needle = validate_operator_text_len(
            target_id.trim(),
            self.limits.server.operator.max_operator_note_chars,
            "target_id",
        )?;
        if needle.is_empty() {
            return Err(CodedError::new(
                CODE_INVALID_INPUT,
                "Target identifier is required.",
                "Specify a registered delivery target identifier.",
            )
            .into());
        }
        let precondition = Some(OperatorPrecondition {
            tenant_id: &auth.tenant_id,
            if_match,
        });

        let updated = self
            .operator_realm
            .mutate_with_audit(
                &self.operator_kv,
                &self.signing_key,
                precondition,
                |op, audit| {
                    let idx = op
                        .targets
                        .iter()
                        .position(|t| t.id == needle)
                        .ok_or_else(|| {
                            CodedError::new(
                                CODE_NOT_FOUND,
                                format!("Target `{needle}` was not found."),
                                "Pick a registered target in Health.",
                            )
                        })?;
                    let probe_ok: Result<(), String> = match needle.as_str() {
                        "target-relational" => {
                            OperatorRealmStore::verify_kv_roundtrip_sync(&self.operator_kv)
                        }
                        "target-lake-blob" => OperatorRealmStore::verify_audit_ledger_sync(
                            &self.operator_kv,
                            &self.signing_key,
                            audit,
                        ),
                        "target-otlp-fanout" => {
                            if !op.current.otlp_enabled {
                                Err("OTLP fan-out exporter is disabled in operator runtime configuration"
                                    .to_owned())
                            } else {
                                Ok(())
                            }
                        }
                        _ => Err("Unknown delivery target".to_owned()),
                    };
                    let elapsed_ms =
                        u32::try_from(started.elapsed().as_millis().max(1)).unwrap_or(u32::MAX);
                    let Some(slot) = op.targets.get_mut(idx) else {
                        return Err(
                            CodedError::new(CODE_NOT_FOUND, "Target missing.", "Reload.").into(),
                        );
                    };
                    match &probe_ok {
                        Ok(()) => {
                            slot.status = TargetHealthLifecycle::Healthy;
                            slot.circuit_state = "closed".to_owned();
                            slot.failure_count = 0;
                            slot.detail = "Live target health probe verified".to_owned();
                        }
                        Err(reason) => {
                            slot.status = TargetHealthLifecycle::Degraded;
                            slot.circuit_state = "half_open".to_owned();
                            slot.failure_count = slot.failure_count.saturating_add(1);
                            slot.detail = reason.clone();
                        }
                    }
                    slot.latency_ms = elapsed_ms;
                    slot.last_checked_at = now.to_string();
                    let spec = OperatorAuditSpec {
                        actor: auth.principal_id.clone(),
                        kind: "operator.target.probe".to_owned(),
                        summary: format!(
                            "Probed delivery target {needle}: circuit={} status={:?}",
                            slot.circuit_state, slot.status
                        ),
                        target: needle.clone(),
                    };
                    Ok((slot.clone(), spec))
                },
            )
            .await?;

        Ok(target_to_proto(&updated))
    }

    pub async fn run_backup_drill(
        &self,
        kind: &str,
        note: Option<&str>,
        auth: &AuthContext,
        if_match: Option<&str>,
    ) -> Result<BackupDrillRecord, ApiError> {
        let now = Timestamp::now();
        let started = Instant::now();
        let kind_norm = match kind.trim().to_ascii_lowercase().as_str() {
            "backup" => "backup".to_owned(),
            "restore" => "restore".to_owned(),
            _ => {
                return Err(CodedError::new(
                    CODE_INVALID_INPUT,
                    format!("Unsupported drill kind `{kind}`."),
                    "Choose `backup` or `restore`.",
                )
                .into());
            }
        };
        let clean_note = validate_operator_text_len(
            &sanitize_inert_text(
                note.map(str::trim)
                    .filter(|s| !s.is_empty())
                    .unwrap_or("Canonical SHA-256 snapshot and schema roundtrip verified"),
            ),
            self.limits.server.operator.max_operator_note_chars,
            "note",
        )?;

        let actor_label = auth.principal_id.clone();
        let max_drills = self.limits.server.operator.max_backup_drills;
        let precondition = Some(OperatorPrecondition {
            tenant_id: &auth.tenant_id,
            if_match,
        });

        let rec = self
            .operator_realm
            .mutate_with_audit(
                &self.operator_kv,
                &self.signing_key,
                precondition,
                |op, audit| {
                    let verification = OperatorRealmStore::verify_backup_metadata_sync(
                        &self.operator_kv,
                        &self.signing_key,
                        op,
                        audit,
                    )?;
                    let status = if verification.roundtrip_ok && verification.storage_ok {
                        DrillLifecycle::Passed
                    } else {
                        DrillLifecycle::Failed
                    };
                    let duration_ms =
                        u32::try_from(started.elapsed().as_millis().max(1)).unwrap_or(u32::MAX);
                    let rec = BackupDrillStateRecord {
                        drill_id: format!("drill_{}", Uuid::now_v7().simple()),
                        kind: kind_norm.clone(),
                        status,
                        snapshot_digest: verification.snapshot_digest,
                        record_count: verification.record_count,
                        verified_tables: verification.verified_tables,
                        duration_ms,
                        executed_at: now.to_string(),
                        actor: actor_label.clone(),
                        note: clean_note.clone(),
                    };
                    op.drills.insert(0, rec.clone());
                    op.drills.truncate(max_drills);
                    let spec = OperatorAuditSpec {
                        actor: actor_label.clone(),
                        kind: format!("operator.drill.{kind_norm}"),
                        summary: format!(
                            "Completed {kind_norm} drill {} ({} operator metadata records, status={:?})",
                            rec.drill_id, rec.record_count, rec.status
                        ),
                        target: rec.drill_id.clone(),
                    };
                    Ok((rec, spec))
                },
            )
            .await?;

        Ok(drill_to_proto(&rec))
    }
}

pub(crate) fn compute_compat_matrix(
    op: &OperatorGovernanceState,
    target_version: &str,
) -> Result<(Vec<CompatCheckEntry>, bool), CodedError> {
    let matrix = CompatMatrix::default_v1();
    let parsed_target = SemVer::parse(target_version.trim()).map_err(|err| {
        CodedError::new(
            CODE_INVALID_INPUT,
            err.to_string(),
            "Provide a valid semantic version like 0.3.0.",
        )
    })?;
    let mut entries = Vec::new();
    let mut all_ok = true;
    let core_targets_healthy = op
        .targets
        .iter()
        .filter(|t| t.tier <= 1)
        .all(|t| t.status != TargetHealthLifecycle::OpenCircuit);

    for spec in &matrix.entries {
        let current_ver = env!("CARGO_PKG_VERSION").to_owned();
        let advertised = if core_targets_healthy {
            spec.required_capabilities.clone()
        } else {
            Vec::new()
        };

        let req = NegotiationRequest {
            component: spec.component.clone(),
            client_version: parsed_target,
            advertised_capabilities: advertised,
        };
        let outcome = negotiate_compatibility(&matrix, &req);
        let (status, agreed, warnings, remediation) = match outcome {
            NegotiationOutcome::Compatible {
                agreed_capabilities,
            } => (
                CompatOutcomeKind::Compatible,
                agreed_capabilities
                    .into_iter()
                    .map(|c| format!("{c:?}"))
                    .collect(),
                Vec::new(),
                "Ready for rolling promotion".to_owned(),
            ),
            NegotiationOutcome::CompatibleWithWarnings {
                agreed_capabilities,
                warnings,
            } => (
                CompatOutcomeKind::CompatibleWithWarnings,
                agreed_capabilities
                    .into_iter()
                    .map(|c| format!("{c:?}"))
                    .collect(),
                warnings,
                "Review degraded capability flags before promotion".to_owned(),
            ),
            NegotiationOutcome::Incompatible { code, reason } => {
                all_ok = false;
                (
                    CompatOutcomeKind::Incompatible,
                    Vec::new(),
                    vec![format!("{code}: {reason}")],
                    "Upgrade endpoint component to stay within supported matrix".to_owned(),
                )
            }
        };

        let max_lbl = spec
            .range
            .max_exclusive
            .map(|v| v.to_string())
            .unwrap_or_else(|| "*".to_owned());

        entries.push(CompatCheckEntry {
            component: spec.component.clone(),
            current_version: current_ver,
            target_version: parsed_target.to_string(),
            supported_range: format!("[{}, {max_lbl})", spec.range.min_inclusive),
            status: status as i32,
            agreed_capabilities: agreed,
            warnings,
            remediation,
        });
    }

    Ok((entries, all_ok))
}

pub(crate) fn target_to_proto(t: &TargetHealthRecord) -> TargetHealthEntry {
    TargetHealthEntry {
        id: t.id.clone(),
        name: t.name.clone(),
        tier: t.tier,
        kind: t.kind.clone(),
        status: match t.status {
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
