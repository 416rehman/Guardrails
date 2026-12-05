// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::BTreeMap;

use jiff::Timestamp;

use grdr_comply::{PrivacyCeilingProfile, RetentionProposal, resolve_retention_policy};
use grdr_model::CodedError;
use grdr_model::error::{CODE_INVALID_INPUT, CODE_NOT_FOUND};
use grdr_proto::api::operator::{
    ConfigRevisionEntry, GetOperatorStateResponse, OperatorRuntimeConfig,
    StageConfigRevisionRequest,
};
use grdr_strings::sanitize_untrusted_text as sanitize_inert_text;

use crate::auth::AuthContext;
use crate::connect_error::ApiError;

use super::operator_state::{OperatorPlaneState, append_operator_audit};
use super::surfaces_comply_helpers::clean_customer_basis;
use super::surfaces_operator_helpers::{
    compute_config_diff, config_to_proto, is_revision_widening, parse_op_preset, profile_str,
    revision_to_proto,
};
use super::surfaces_operator_ops::{compute_compat_matrix, drill_to_proto, target_to_proto};
use super::surfaces_types::{ConfigRevLifecycle, OperatorConfigSnapshot, OperatorRevisionRecord};

pub(crate) enum OperatorView {
    Configuration,
    LegacyAdministration,
}

impl OperatorPlaneState {
    pub(crate) async fn get_operator_state(
        &self,
        view: OperatorView,
    ) -> Result<GetOperatorStateResponse, CodedError> {
        let guard = self.read_data()?;
        let op = &guard.governance;
        let mut response = GetOperatorStateResponse {
            runtime_config: Some(config_to_proto(&op.current)),
            revisions: op.revisions.iter().map(revision_to_proto).collect(),
            ..Default::default()
        };
        if matches!(view, OperatorView::Configuration) {
            return Ok(response);
        }
        let target_ver = op.target_upgrade_version.clone();
        let (preflight_matrix, overall_compatible) = compute_compat_matrix(&target_ver)?;

        response.preflight_matrix = preflight_matrix;
        response.target_version = target_ver;
        response.overall_compatible = overall_compatible;
        response.targets = op.targets.iter().map(target_to_proto).collect();
        response.drills = op.drills.iter().map(drill_to_proto).collect();
        Ok(response)
    }

    pub async fn stage_config_revision(
        &self,
        req: StageConfigRevisionRequest,
        auth: &AuthContext,
    ) -> Result<ConfigRevisionEntry, CodedError> {
        let now = Timestamp::now();
        let capture = match req.capture_level.trim().to_ascii_lowercase().as_str() {
            "metadata-only" => "metadata-only".to_owned(),
            "metadata-and-signals" => "metadata-and-signals".to_owned(),
            _ => {
                return Err(CodedError::new(
                    CODE_INVALID_INPUT,
                    format!("Invalid capture level `{}`.", req.capture_level),
                    "Use `metadata-only` or `metadata-and-signals`.",
                ));
            }
        };
        let profile = match req.privacy_profile.trim().to_ascii_lowercase().as_str() {
            "standard" => PrivacyCeilingProfile::Standard,
            "works-council" | "works_council" => PrivacyCeilingProfile::WorksCouncil,
            _ => {
                return Err(CodedError::new(
                    CODE_INVALID_INPUT,
                    format!("Invalid privacy profile `{}`.", req.privacy_profile),
                    "Use `standard` or `works-council`.",
                ));
            }
        };
        let preset = parse_op_preset(&req.retention_preset)?;
        let channel = match req.release_channel.trim().to_ascii_lowercase().as_str() {
            "stable" => "stable".to_owned(),
            "canary" => "canary".to_owned(),
            "airgap" => "airgap".to_owned(),
            _ => {
                return Err(CodedError::new(
                    CODE_INVALID_INPUT,
                    format!("Unsupported release channel `{}`.", req.release_channel),
                    "Use stable, canary, or airgap.",
                ));
            }
        };

        let mut basis = BTreeMap::new();
        let spec = grdr_comply::preset_spec(preset).map_err(|e| {
            CodedError::new(
                CODE_INVALID_INPUT,
                e.to_string(),
                "Adjust the retention preset before staging this revision.",
            )
        })?;
        if spec.requires_recorded_basis {
            return Err(CodedError::new(
                CODE_INVALID_INPUT,
                format!(
                    "Preset `{:?}` ({}) requires an organisation-level legal basis and cannot be configured in server BIOS.",
                    spec.preset, spec.clause_id
                ),
                "Configure regulated retention presets per organisation via Console Compliance.",
            ));
        }
        basis.insert(preset, clean_customer_basis(&spec.legal_basis));

        let policy = resolve_retention_policy(&RetentionProposal {
            organisation: self.org_id().to_string(),
            presets: vec![preset],
            ceiling_profile: profile,
            legal_basis: basis,
            override_legal_basis: None,
            content_days: None,
            activity_days: None,
            decision_days: None,
            audit_days: None,
            hot_days: None,
        })
        .map_err(|e| {
            CodedError::new(
                CODE_INVALID_INPUT,
                e.to_string(),
                "Adjust privacy profile or preset.",
            )
        })?;

        let mut guard = self.write_data()?;
        let next_ver = guard
            .governance
            .revisions
            .iter()
            .map(|r| r.version)
            .max()
            .unwrap_or(guard.governance.current.version)
            .saturating_add(1);
        let rev_id = format!("cfg-rev-{next_ver}");
        let summary_clean = sanitize_inert_text(
            Some(req.summary.trim())
                .filter(|s| !s.is_empty())
                .unwrap_or("Staged runtime configuration update"),
        );

        let next_cfg = OperatorConfigSnapshot {
            revision_id: rev_id.clone(),
            version: next_ver,
            capture_level: capture,
            privacy_profile: profile_str(profile).to_owned(),
            retention_preset: req.retention_preset.trim().to_ascii_lowercase(),
            hot_days: policy.hot_days,
            activity_days: policy.activity_days,
            decision_days: policy.decision_days,
            audit_days: policy.audit_days,
            otlp_enabled: req.otlp_enabled,
            release_channel: channel,
            summary: summary_clean.clone(),
        };
        let diff_lines = compute_config_diff(&guard.governance.current, &next_cfg);

        for rev in &mut guard.governance.revisions {
            if matches!(
                rev.state,
                ConfigRevLifecycle::Draft | ConfigRevLifecycle::Validated
            ) {
                rev.state = ConfigRevLifecycle::Discarded;
            }
        }

        let actor = auth.principal_id.clone();
        let entry = OperatorRevisionRecord {
            revision_id: rev_id.clone(),
            version: next_ver,
            state: ConfigRevLifecycle::Validated,
            author: actor.clone(),
            summary: summary_clean,
            created_at: now.to_string(),
            applied_at: None,
            diff_lines,
            config: next_cfg,
        };
        guard.governance.revisions.insert(0, entry.clone());
        append_operator_audit(
            &mut guard.audit,
            "operator.config.staged",
            &actor,
            &rev_id,
            format!("Staged validated BIOS config revision {rev_id}"),
            now,
        );
        self.persist_data(&guard)?;
        Ok(revision_to_proto(&entry))
    }

    pub async fn apply_config_revision(
        &self,
        revision_id: &str,
        auth: &AuthContext,
    ) -> Result<(OperatorRuntimeConfig, ConfigRevisionEntry), ApiError> {
        let now = Timestamp::now();
        let target_id = revision_id.trim();
        if target_id.is_empty() {
            return Err(CodedError::new(
                CODE_INVALID_INPUT,
                "Revision identifier is required.",
                "Select a validated staged revision.",
            )
            .into());
        }

        let mut guard = self.write_data()?;
        let idx = guard
            .governance
            .revisions
            .iter()
            .position(|r| r.revision_id == target_id)
            .ok_or_else(|| {
                CodedError::new(
                    CODE_NOT_FOUND,
                    format!("Config revision `{target_id}` was not found."),
                    "Stage a new revision first.",
                )
            })?;

        let (target_state, candidate_cfg) = {
            let Some(cand) = guard.governance.revisions.get(idx) else {
                return Err(CodedError::new(CODE_NOT_FOUND, "Revision missing.", "Reload.").into());
            };
            (cand.state, cand.config.clone())
        };
        if !matches!(
            target_state,
            ConfigRevLifecycle::Validated | ConfigRevLifecycle::Draft
        ) {
            return Err(CodedError::new(
                CODE_INVALID_INPUT,
                format!("Revision `{target_id}` is not awaiting staged apply."),
                "Stage a new draft or select a validated revision.",
            )
            .into());
        }

        if guard.governance.current.privacy_profile == "works-council"
            && candidate_cfg.privacy_profile != "works-council"
        {
            return Err(CodedError::new(
                CODE_INVALID_INPUT,
                "Cannot weaken active BIOS works-council privacy profile to standard via single-actor apply.",
                "Maintain works-council floor on the BIOS plane or authorize a co-signed operator change.",
            )
            .into());
        }
        if is_revision_widening(&guard.governance.current, &candidate_cfg) {
            crate::step_up::require_step_up(auth)?;
        }

        for rev in &mut guard.governance.revisions {
            if rev.state == ConfigRevLifecycle::Applied {
                rev.state = ConfigRevLifecycle::Superseded;
            }
        }
        let (next_current, applied_record) = {
            let Some(slot) = guard.governance.revisions.get_mut(idx) else {
                return Err(CodedError::new(CODE_NOT_FOUND, "Revision missing.", "Reload.").into());
            };
            slot.state = ConfigRevLifecycle::Applied;
            slot.applied_at = Some(now.to_string());
            (slot.config.clone(), slot.clone())
        };
        guard.governance.current = next_current.clone();
        append_operator_audit(
            &mut guard.audit,
            "operator.config.applied",
            &auth.principal_id,
            target_id,
            format!("Applied BIOS config revision {target_id}"),
            now,
        );
        self.persist_data(&guard)?;
        Ok((
            config_to_proto(&next_current),
            revision_to_proto(&applied_record),
        ))
    }

    pub async fn rollback_config_revision(
        &self,
        target_revision_id: Option<&str>,
        reason: &str,
        auth: &AuthContext,
    ) -> Result<(OperatorRuntimeConfig, ConfigRevisionEntry), ApiError> {
        let now = Timestamp::now();
        let reason_clean = sanitize_inert_text(reason.trim());
        if reason_clean.is_empty() {
            return Err(CodedError::new(
                CODE_INVALID_INPUT,
                "Rollback reason is required for operator audit trail.",
                "Provide a concise reason before rolling back.",
            )
            .into());
        }

        let mut guard = self.write_data()?;
        let restore_idx = {
            if let Some(tid) = target_revision_id.map(str::trim).filter(|s| !s.is_empty()) {
                guard
                    .governance
                    .revisions
                    .iter()
                    .position(|r| r.revision_id == tid)
            } else {
                guard
                    .governance
                    .revisions
                    .iter()
                    .position(|r| r.state == ConfigRevLifecycle::Superseded)
            }
            .ok_or_else(|| {
                CodedError::new(
                    CODE_NOT_FOUND,
                    "No superseded prior configuration revision available to restore.",
                    "Apply a second revision before testing rollback.",
                )
            })?
        };

        let candidate_cfg = guard
            .governance
            .revisions
            .get(restore_idx)
            .map(|r| r.config.clone())
            .ok_or_else(|| {
                CodedError::new(CODE_NOT_FOUND, "Target revision missing.", "Reload.")
            })?;

        if guard.governance.current.privacy_profile == "works-council"
            && candidate_cfg.privacy_profile != "works-council"
        {
            return Err(CodedError::new(
                CODE_INVALID_INPUT,
                "Rollback cannot downgrade active BIOS works-council privacy profile to standard via single-actor rollback.",
                "Maintain works-council floor on the BIOS plane.",
            )
            .into());
        }
        if is_revision_widening(&guard.governance.current, &candidate_cfg) {
            crate::step_up::require_step_up(auth)?;
        }

        for rev in &mut guard.governance.revisions {
            if rev.state == ConfigRevLifecycle::Applied {
                rev.state = ConfigRevLifecycle::RolledBack;
            }
        }
        let (restored_cfg, restored_record) = {
            let Some(slot) = guard.governance.revisions.get_mut(restore_idx) else {
                return Err(
                    CodedError::new(CODE_NOT_FOUND, "Target revision missing.", "Reload.").into(),
                );
            };
            slot.state = ConfigRevLifecycle::Applied;
            slot.applied_at = Some(now.to_string());
            (slot.config.clone(), slot.clone())
        };
        guard.governance.current = restored_cfg.clone();
        let rev_id = restored_record.revision_id.clone();
        append_operator_audit(
            &mut guard.audit,
            "operator.config.rolled_back",
            &auth.principal_id,
            &rev_id,
            format!("Rolled back to {rev_id} ({reason_clean})"),
            now,
        );
        self.persist_data(&guard)?;
        Ok((
            config_to_proto(&restored_cfg),
            revision_to_proto(&restored_record),
        ))
    }
}
