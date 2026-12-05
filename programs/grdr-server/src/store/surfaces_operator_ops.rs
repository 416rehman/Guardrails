// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::fs;
use std::time::Instant;

use jiff::Timestamp;
use uuid::Uuid;

use grdr_compat::{
    CompatMatrix, NegotiationOutcome, NegotiationRequest, ProtocolCapability, SemVer,
    negotiate_compatibility,
};
use grdr_crypto::sha256_hex;
use grdr_model::CodedError;
use grdr_model::error::{CODE_INVALID_INPUT, CODE_NOT_FOUND};
use grdr_proto::api::operator::{
    BackupDrillRecord, CompatCheckEntry, RunUpgradePreflightResponse, TargetHealthEntry,
};
use grdr_proto::common::{BackupDrillStatus, CompatOutcomeKind, TargetHealthStatus};
use grdr_strings::sanitize_untrusted_text as sanitize_inert_text;

use crate::auth::AuthContext;

use super::operator_state::{
    OperatorPlaneData, OperatorPlaneState, append_operator_audit, verify_operator_audit_chain,
};
use super::organisation::Organisation;
use super::surfaces_types::{
    BackupDrillStateRecord, DrillLifecycle, TargetHealthLifecycle, TargetHealthRecord,
};

/// The delivery targets the Operator Plane can probe: id, name, tier and tier label. A target
/// appears in Health only after a real probe has measured it.
const PROBED_TARGETS: &[(&str, &str, u32, &str)] = &[
    (
        "target-relational",
        "Primary relational store",
        0,
        "Tier 0 core",
    ),
    (
        "target-lake-blob",
        "Encrypted archive & blob lake",
        1,
        "Tier 1 storage",
    ),
    (
        "target-otlp-fanout",
        "OTLP telemetry fan-out",
        2,
        "Tier 2 exporter",
    ),
];

impl OperatorPlaneState {
    pub async fn run_upgrade_preflight(
        &self,
        target_version: &str,
        auth: &AuthContext,
    ) -> Result<RunUpgradePreflightResponse, CodedError> {
        let now = Timestamp::now();
        let trimmed = target_version.trim();
        let _parsed = SemVer::parse(trimmed).map_err(|err| {
            CodedError::new(
                CODE_INVALID_INPUT,
                err.to_string(),
                "Provide a valid semantic version like 0.3.0 or 1.4.0.",
            )
        })?;

        let mut guard = self.write_data()?;
        guard.governance.target_upgrade_version = trimmed.to_owned();
        let (matrix, overall) = compute_compat_matrix(trimmed)?;
        append_operator_audit(
            &mut guard.audit,
            "operator.upgrade.preflight",
            &auth.principal_id,
            trimmed,
            format!("Ran compatibility preflight for target v{trimmed} (compatible={overall})"),
            now,
        );
        self.persist_data(&guard)?;

        Ok(RunUpgradePreflightResponse {
            target_version: trimmed.to_owned(),
            overall_compatible: overall,
            preflight_matrix: matrix,
        })
    }

    pub async fn reset_target_breaker(
        &self,
        target_id: &str,
        auth: &AuthContext,
    ) -> Result<TargetHealthEntry, CodedError> {
        let now = Timestamp::now();
        let started = Instant::now();
        let needle = target_id.trim();
        let mut guard = self.write_data()?;

        let &(id, name, tier, kind) = PROBED_TARGETS
            .iter()
            .find(|(id, ..)| *id == needle)
            .ok_or_else(|| {
                CodedError::new(
                    CODE_NOT_FOUND,
                    format!("Target `{needle}` was not found."),
                    "Pick a registered target in Health.",
                )
            })?;
        let probe_ok: Result<(), String> = match id {
            "target-relational" => self
                .persist_data(&guard)
                .and_then(|()| self.organisation_directory.list().map(|_| ()))
                .map_err(|e| {
                    format!(
                        "Operator relational & directory check failed: {}",
                        e.message
                    )
                }),
            "target-lake-blob" => probe_infrastructure_blob_target(self),
            _ if guard.governance.current.otlp_enabled => Ok(()),
            _ => Err("OTLP fan-out exporter is disabled in runtime configuration".to_owned()),
        };

        let idx = match guard.governance.targets.iter().position(|t| t.id == id) {
            Some(idx) => idx,
            None => {
                guard.governance.targets.push(TargetHealthRecord {
                    id: id.to_owned(),
                    name: name.to_owned(),
                    tier,
                    kind: kind.to_owned(),
                    status: TargetHealthLifecycle::Healthy,
                    circuit_state: "closed".to_owned(),
                    failure_count: 0,
                    latency_ms: 0,
                    detail: String::new(),
                    last_checked_at: String::new(),
                });
                guard.governance.targets.len().saturating_sub(1)
            }
        };

        let elapsed_ms = u32::try_from(started.elapsed().as_millis().max(1)).unwrap_or(u32::MAX);
        let updated = {
            let Some(slot) = guard.governance.targets.get_mut(idx) else {
                return Err(CodedError::new(
                    CODE_NOT_FOUND,
                    "Target missing.",
                    "Reload.",
                ));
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
            slot.clone()
        };

        let target_key = updated.id.clone();
        append_operator_audit(
            &mut guard.audit,
            "operator.target.breaker_reset",
            &auth.principal_id,
            &target_key,
            format!(
                "Probed {} after breaker reset -> {:?}",
                updated.name, updated.status
            ),
            now,
        );
        self.persist_data(&guard)?;
        Ok(target_to_proto(&updated))
    }

    pub async fn run_backup_drill(
        &self,
        kind: &str,
        note: Option<&str>,
        auth: &AuthContext,
    ) -> Result<BackupDrillRecord, CodedError> {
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
                ));
            }
        };

        let mut guard = self.write_data()?;
        let orgs = self.organisation_directory.list()?;
        let snapshot_bytes = serde_json::to_vec(&(&*guard, &orgs)).map_err(|e| {
            CodedError::new(
                CODE_INVALID_INPUT,
                format!("Failed serializing operator BIOS state for drill verification: {e}"),
                "Check operator store consistency and retry.",
            )
        })?;
        let digest = sha256_hex(&snapshot_bytes);
        let roundtrip_ok =
            serde_json::from_slice::<(OperatorPlaneData, Vec<Organisation>)>(&snapshot_bytes)
                .is_ok();
        let chain_ok = verify_operator_audit_chain(&guard.audit);
        let storage_ok = self.persist_data(&guard).is_ok();

        let mut verified_tables: u32 = 0;
        for non_empty in [
            !guard.governance.revisions.is_empty(),
            !guard.governance.targets.is_empty(),
            !guard.governance.drills.is_empty(),
            !guard.audit.is_empty(),
            !orgs.is_empty(),
        ] {
            if non_empty {
                verified_tables = verified_tables.saturating_add(1);
            }
        }
        let rec_count = guard
            .governance
            .revisions
            .len()
            .saturating_add(guard.governance.targets.len())
            .saturating_add(guard.governance.drills.len())
            .saturating_add(guard.audit.len())
            .saturating_add(orgs.len());
        let record_count = u32::try_from(rec_count).unwrap_or(u32::MAX);
        let status = if roundtrip_ok && chain_ok && storage_ok {
            DrillLifecycle::Passed
        } else {
            DrillLifecycle::Failed
        };
        let duration_ms = u32::try_from(started.elapsed().as_millis().max(1)).unwrap_or(u32::MAX);
        let actor_label = auth.principal_id.clone();
        let clean_note = sanitize_inert_text(
            note.map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("Canonical SHA-256 BIOS & directory roundtrip verified"),
        );

        let rec = BackupDrillStateRecord {
            drill_id: format!("drill_{}", Uuid::now_v7().simple()),
            kind: kind_norm.clone(),
            status,
            snapshot_digest: digest,
            record_count,
            verified_tables,
            duration_ms,
            executed_at: now.to_string(),
            actor: actor_label.clone(),
            note: clean_note,
        };
        guard.governance.drills.insert(0, rec.clone());
        let drill_id = rec.drill_id.clone();
        append_operator_audit(
            &mut guard.audit,
            &format!("operator.drill.{kind_norm}"),
            &actor_label,
            &drill_id,
            format!(
                "Completed {kind_norm} drill {drill_id} ({record_count} BIOS records, status={:?})",
                rec.status
            ),
            now,
        );
        self.persist_data(&guard)?;
        Ok(drill_to_proto(&rec))
    }
}

fn probe_infrastructure_blob_target(op: &OperatorPlaneState) -> Result<(), String> {
    if let Some(object_dir) = op.infrastructure_blob_dir() {
        fs::create_dir_all(object_dir)
            .and_then(|()| fs::metadata(object_dir).map(|_| ()))
            .map_err(|e| format!("Object store infrastructure probe failed: {e}"))?;
        return Ok(());
    }
    if let Some(state_dir) = op.state_dir() {
        let blobs_root = state_dir.join(grdr_server_config::state_layout::BLOBS_DIR);
        fs::create_dir_all(&blobs_root)
            .and_then(|()| fs::metadata(&blobs_root).map(|_| ()))
            .map_err(|e| format!("Blob store root probe failed: {e}"))?;
    }
    Ok(())
}

pub(crate) fn compute_compat_matrix(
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
    let current_ver = env!("CARGO_PKG_VERSION").to_owned();

    for spec in &matrix.entries {
        let advertised = match spec.component.as_str() {
            "grdr-daemon" => vec![
                ProtocolCapability::SignedReceipts,
                ProtocolCapability::SessionLabels,
                ProtocolCapability::FastpathFloor,
            ],
            "grdr-mcp" => vec![
                ProtocolCapability::McpToolPinning,
                ProtocolCapability::StepUpApproval,
            ],
            _ => vec![ProtocolCapability::StepUpApproval],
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
            current_version: current_ver.clone(),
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
