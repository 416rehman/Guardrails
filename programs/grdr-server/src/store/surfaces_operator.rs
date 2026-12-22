// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use jiff::Timestamp;

use grdr_compat::load_embedded_lifecycle_contract;
use grdr_comply::{
    parse_privacy_profile, parse_retention_preset,
    resolve_deployment_retention_default_with_defaults,
};
use grdr_model::CodedError;
use grdr_model::error::{CODE_INVALID_INPUT, CODE_NOT_FOUND};
use grdr_proto::api::operator::{
    ConfigRevisionEntry, GetOperatorStateResponse, OperatorRuntimeConfig,
    StageConfigRevisionRequest,
};
use grdr_proto::common::RevisionMeta;
use grdr_strings::sanitize_untrusted_text as sanitize_inert_text;

use crate::auth::AuthContext;
use crate::connect_error::ApiError;

use super::defaults_source::{
    config_options_to_proto, operator_setting_sources_proto, validate_option_value,
};
use super::operator_realm::{
    Mutated, OperatorAuditSpec, OperatorPrecondition, operator_state_revision,
};
use super::operator_state::OperatorPlaneState;
use super::surfaces_comply_helpers::{comply_to_coded, profile_str};
use super::surfaces_operator_helpers::{
    compute_config_diff, config_to_proto, is_revision_widening, revision_to_proto,
    validate_operator_text_len,
};
use super::surfaces_operator_ops::{
    compute_compat_matrix, drill_to_proto, refused_target_row, target_to_proto,
};
use super::surfaces_types::{
    ConfigRevLifecycle, OperatorConfigSnapshot, OperatorGovernanceState, OperatorRevisionRecord,
};

pub(crate) enum OperatorView {
    Configuration,
    LegacyAdministration,
}

fn prune_revisions(revisions: &mut Vec<OperatorRevisionRecord>, max_keep: usize) {
    let cap = max_keep.max(3);
    while revisions.len() > cap {
        let keep_staged = revisions.iter().position(|r| {
            matches!(
                r.state,
                ConfigRevLifecycle::Validated | ConfigRevLifecycle::Draft
            )
        });
        let keep_applied = revisions
            .iter()
            .position(|r| r.state == ConfigRevLifecycle::Applied);
        let keep_rollback = revisions.iter().position(|r| {
            matches!(
                r.state,
                ConfigRevLifecycle::Superseded | ConfigRevLifecycle::RolledBack
            )
        });
        let protected = |idx: usize| {
            Some(idx) == keep_staged || Some(idx) == keep_applied || Some(idx) == keep_rollback
        };
        let drop_idx = revisions
            .iter()
            .enumerate()
            .rposition(|(idx, r)| r.state == ConfigRevLifecycle::Discarded && !protected(idx))
            .or_else(|| {
                revisions
                    .iter()
                    .enumerate()
                    .rposition(|(idx, _)| !protected(idx))
            });
        let Some(idx) = drop_idx else {
            break;
        };
        revisions.remove(idx);
    }
}

impl OperatorPlaneState {
    pub(crate) async fn get_operator_state(
        &self,
        view: OperatorView,
        tenant_id: &str,
    ) -> Result<(GetOperatorStateResponse, RevisionMeta), CodedError> {
        let (gov_version, op) = self.realm.snapshot_governance(&self.kv)?;
        let rev = operator_state_revision(tenant_id, gov_version);
        let mut response = GetOperatorStateResponse {
            runtime_config: Some(config_to_proto(&op.current)),
            revisions: op.revisions.iter().map(revision_to_proto).collect(),
            revision: Some(rev.clone()),
            config_options: Some(config_options_to_proto(&self.defaults.config.options)),
            default_residency_zone: self.defaults.config.install.default_residency_zone.clone(),
            setting_sources: operator_setting_sources_proto(&op.current, &self.defaults),
            ..Default::default()
        };
        if matches!(view, OperatorView::Configuration) {
            return Ok((response, rev));
        }
        if !op.target_upgrade_version.is_empty() {
            let target_ver = op.target_upgrade_version.clone();
            let inputs = self.preflight_inputs().await?;
            let (matrix, compatible) = compute_compat_matrix(&op, &target_ver, &inputs)
                .unwrap_or_else(|err| (vec![refused_target_row(&target_ver, &err)], false));
            response.preflight_matrix = matrix;
            response.overall_compatible = compatible;
            response.target_version = target_ver;
        }
        response.targets = op.targets.iter().map(target_to_proto).collect();
        response.drills = op.drills.iter().map(drill_to_proto).collect();
        Ok((response, rev))
    }

    pub async fn stage_config_revision(
        &self,
        req: StageConfigRevisionRequest,
        auth: &AuthContext,
        if_match: Option<&str>,
    ) -> Result<(ConfigRevisionEntry, RevisionMeta), ApiError> {
        let now = Timestamp::now();
        let capture = validate_option_value(
            &self.defaults.config.options.operator_capture_levels,
            &req.capture_level,
            "capture level",
        )?;
        let profile = parse_privacy_profile(&req.privacy_profile).map_err(comply_to_coded)?;
        let preset = parse_retention_preset(&req.retention_preset).map_err(comply_to_coded)?;
        let lifecycle = load_embedded_lifecycle_contract().map_err(|err| {
            CodedError::new(
                CODE_INVALID_INPUT,
                err.to_string(),
                "Restore a valid lifecycle.toml release contract.",
            )
        })?;
        let Some(canonical_channel) = lifecycle.resolve_channel(&req.release_channel) else {
            return Err(CodedError::new(
                CODE_INVALID_INPUT,
                format!("Unsupported release channel `{}`.", req.release_channel),
                format!("Use one of: {}.", lifecycle.channels.allowed.join(", ")),
            )
            .into());
        };
        let channel = validate_option_value(
            &self.defaults.config.options.release_channels,
            canonical_channel,
            "release channel",
        )?;

        let policy = resolve_deployment_retention_default_with_defaults(
            &[preset],
            profile,
            &self.defaults.config.retention,
        )
        .map_err(|e| {
            CodedError::new(
                CODE_INVALID_INPUT,
                e.to_string(),
                "Adjust privacy profile or preset.",
            )
        })?;

        let summary_clean = validate_operator_text_len(
            &sanitize_inert_text(
                Some(req.summary.trim())
                    .filter(|s| !s.is_empty())
                    .unwrap_or("Staged runtime configuration update"),
            ),
            self.limits.server.operator.max_operator_note_chars,
            "summary",
        )?;
        let preset_name = req.retention_preset.trim().to_ascii_lowercase();
        let actor = auth.principal_id.clone();
        let max_revisions = self.limits.server.operator.max_config_revisions;
        let precondition = Some(OperatorPrecondition {
            tenant_id: &auth.tenant_id,
            if_match,
        });

        self.realm
            .mutate_with_audit(&self.kv, precondition, |op| {
                let next_ver = op
                    .revisions
                    .iter()
                    .map(|r| r.version)
                    .max()
                    .unwrap_or(op.current.version)
                    .saturating_add(1);
                let rev_id = format!("cfg-rev-{next_ver}");
                let next_cfg = OperatorConfigSnapshot {
                    revision_id: rev_id.clone(),
                    version: next_ver,
                    capture_level: capture.clone(),
                    privacy_profile: profile_str(profile).to_owned(),
                    retention_preset: preset_name.clone(),
                    hot_days: policy.hot_days,
                    activity_days: policy.activity_days,
                    decision_days: policy.decision_days,
                    audit_days: policy.audit_days,
                    otlp_enabled: req.otlp_enabled,
                    release_channel: channel.clone(),
                    summary: summary_clean.clone(),
                };
                let diff_lines = compute_config_diff(&op.current, &next_cfg);

                for rev in &mut op.revisions {
                    if matches!(
                        rev.state,
                        ConfigRevLifecycle::Draft | ConfigRevLifecycle::Validated
                    ) {
                        rev.state = ConfigRevLifecycle::Discarded;
                    }
                }

                let entry = OperatorRevisionRecord {
                    revision_id: rev_id.clone(),
                    version: next_ver,
                    state: ConfigRevLifecycle::Validated,
                    author: actor.clone(),
                    summary: summary_clean.clone(),
                    created_at: now.to_string(),
                    applied_at: None,
                    diff_lines,
                    config: next_cfg,
                };
                op.revisions.insert(0, entry.clone());
                prune_revisions(&mut op.revisions, max_revisions);
                let spec = OperatorAuditSpec {
                    actor: actor.clone(),
                    kind: "operator.config.staged".to_owned(),
                    summary: auth.with_confirm_note(format!(
                        "Staged operator revision {rev_id} (v{next_ver})"
                    )),
                    target: rev_id,
                };
                Ok((revision_to_proto(&entry), spec))
            })
            .await
            .map(|m| {
                auth.mark_confirm_audit_recorded();
                (
                    m.outcome,
                    operator_state_revision(&auth.tenant_id, m.version),
                )
            })
    }

    async fn mutate_governance_with_ceiling<F, R>(
        &self,
        single_target: Option<&super::AppState>,
        precondition: Option<OperatorPrecondition<'_>>,
        mutate: F,
    ) -> Result<Mutated<R>, ApiError>
    where
        F: FnMut(&mut OperatorGovernanceState) -> Result<(R, OperatorAuditSpec), ApiError>,
    {
        let apply_to_plane = single_target.is_none();
        self.realm
            .mutate_with_audit_with_hooks(
                &self.kv,
                precondition,
                || self.commit_ceiling_snapshot(single_target),
                mutate,
                |before_put, mutated| {
                    let version = mutated.version;
                    let current = mutated.governance.current.clone();
                    async move {
                        self.refresh_ceiling_after_commit(
                            apply_to_plane,
                            before_put,
                            version,
                            &current,
                        )
                        .await;
                    }
                },
            )
            .await
    }

    pub async fn apply_config_revision(
        &self,
        revision_id: &str,
        auth: &AuthContext,
        if_match: Option<&str>,
    ) -> Result<(OperatorRuntimeConfig, ConfigRevisionEntry, RevisionMeta), ApiError> {
        self.apply_config_revision_scoped(None, revision_id, auth, if_match)
            .await
    }

    pub(crate) async fn apply_config_revision_scoped(
        &self,
        single_target: Option<&super::AppState>,
        revision_id: &str,
        auth: &AuthContext,
        if_match: Option<&str>,
    ) -> Result<(OperatorRuntimeConfig, ConfigRevisionEntry, RevisionMeta), ApiError> {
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
        let precondition = Some(OperatorPrecondition {
            tenant_id: &auth.tenant_id,
            if_match,
        });

        let mutated = self
            .mutate_governance_with_ceiling(single_target, precondition, |op| {
                let idx = op
                    .revisions
                    .iter()
                    .position(|r| r.revision_id == target_id)
                    .ok_or_else(|| {
                        CodedError::new(
                            CODE_NOT_FOUND,
                            format!("Revision `{target_id}` was not found."),
                            "Stage a revision first.",
                        )
                    })?;

                let target_state = op.revisions.get(idx).map(|r| r.state);
                if !matches!(
                    target_state,
                    Some(ConfigRevLifecycle::Validated | ConfigRevLifecycle::Draft)
                ) {
                    return Err(CodedError::new(
                        CODE_INVALID_INPUT,
                        format!("Revision `{target_id}` is not awaiting staged apply."),
                        "Stage a new draft or select a validated revision.",
                    )
                    .into());
                }

                let widening = op
                    .revisions
                    .get(idx)
                    .is_some_and(|r| is_revision_widening(&op.current, &r.config));
                if widening {
                    crate::step_up::require_step_up(auth)?;
                }

                for rev in &mut op.revisions {
                    if rev.state == ConfigRevLifecycle::Applied {
                        rev.state = ConfigRevLifecycle::Superseded;
                    }
                }
                let Some(slot) = op.revisions.get_mut(idx) else {
                    return Err(
                        CodedError::new(CODE_NOT_FOUND, "Revision missing.", "Reload.").into(),
                    );
                };
                slot.state = ConfigRevLifecycle::Applied;
                slot.applied_at = Some(now.to_string());
                op.current = slot.config.clone();
                let spec = OperatorAuditSpec {
                    actor: auth.principal_id.clone(),
                    kind: "operator.config.applied".to_owned(),
                    summary: auth.with_confirm_note(format!(
                        "Applied operator configuration revision {target_id}"
                    )),
                    target: target_id.to_owned(),
                };
                Ok((slot.clone(), spec))
            })
            .await?;

        auth.mark_confirm_audit_recorded();
        Ok((
            config_to_proto(&mutated.outcome.config),
            revision_to_proto(&mutated.outcome),
            operator_state_revision(&auth.tenant_id, mutated.version),
        ))
    }

    pub async fn rollback_config_revision(
        &self,
        target_revision_id: Option<&str>,
        reason: &str,
        auth: &AuthContext,
        if_match: Option<&str>,
    ) -> Result<(OperatorRuntimeConfig, ConfigRevisionEntry, RevisionMeta), ApiError> {
        self.rollback_config_revision_scoped(None, target_revision_id, reason, auth, if_match)
            .await
    }

    pub(crate) async fn rollback_config_revision_scoped(
        &self,
        single_target: Option<&super::AppState>,
        target_revision_id: Option<&str>,
        reason: &str,
        auth: &AuthContext,
        if_match: Option<&str>,
    ) -> Result<(OperatorRuntimeConfig, ConfigRevisionEntry, RevisionMeta), ApiError> {
        let now = Timestamp::now();
        let reason_clean = validate_operator_text_len(
            &sanitize_inert_text(reason.trim()),
            self.limits.server.operator.max_operator_note_chars,
            "reason",
        )?;
        if reason_clean.is_empty() {
            return Err(CodedError::new(
                CODE_INVALID_INPUT,
                "Rollback reason is required for operator audit trail.",
                "Provide a concise reason before rolling back.",
            )
            .into());
        }

        let explicit_target = target_revision_id.map(str::trim).filter(|s| !s.is_empty());
        let precondition = Some(OperatorPrecondition {
            tenant_id: &auth.tenant_id,
            if_match,
        });
        let mutated = self
            .mutate_governance_with_ceiling(single_target, precondition, |op| {
                let restore_idx = if let Some(tid) = explicit_target {
                    let idx = op
                        .revisions
                        .iter()
                        .position(|r| r.revision_id == tid)
                        .ok_or_else(|| {
                            CodedError::new(
                                CODE_NOT_FOUND,
                                format!("Revision `{tid}` was not found."),
                                "Select a superseded or rolled-back configuration revision.",
                            )
                        })?;
                    let state = op.revisions.get(idx).map(|r| r.state);
                    if !matches!(
                        state,
                        Some(ConfigRevLifecycle::Superseded | ConfigRevLifecycle::RolledBack)
                    ) {
                        return Err(CodedError::new(
                            CODE_INVALID_INPUT,
                            format!("Revision `{tid}` cannot be used as a rollback target."),
                            "Select a superseded or previously rolled-back revision.",
                        )
                        .into());
                    }
                    idx
                } else {
                    op.revisions
                        .iter()
                        .position(|r| r.state == ConfigRevLifecycle::Superseded)
                        .ok_or_else(|| {
                            CodedError::new(
                                CODE_NOT_FOUND,
                                "No superseded prior configuration revision available to restore.",
                                "Apply a second revision before testing rollback.",
                            )
                        })?
                };

                let widening = op
                    .revisions
                    .get(restore_idx)
                    .is_some_and(|r| is_revision_widening(&op.current, &r.config));
                if widening {
                    crate::step_up::require_step_up(auth)?;
                }

                for rev in &mut op.revisions {
                    if rev.state == ConfigRevLifecycle::Applied {
                        rev.state = ConfigRevLifecycle::RolledBack;
                    }
                }
                let Some(slot) = op.revisions.get_mut(restore_idx) else {
                    return Err(CodedError::new(
                        CODE_NOT_FOUND,
                        "Target revision missing.",
                        "Reload.",
                    )
                    .into());
                };
                slot.state = ConfigRevLifecycle::Applied;
                slot.applied_at = Some(now.to_string());
                op.current = slot.config.clone();
                let spec = OperatorAuditSpec {
                    actor: auth.principal_id.clone(),
                    kind: "operator.config.rolled_back".to_owned(),
                    summary: auth.with_confirm_note(format!(
                        "Rolled back operator config to {}: {reason_clean}",
                        slot.revision_id
                    )),
                    target: slot.revision_id.clone(),
                };
                Ok((slot.clone(), spec))
            })
            .await?;

        auth.mark_confirm_audit_recorded();
        Ok((
            config_to_proto(&mutated.outcome.config),
            revision_to_proto(&mutated.outcome),
            operator_state_revision(&auth.tenant_id, mutated.version),
        ))
    }
}

#[cfg(test)]
impl super::AppState {
    pub(crate) async fn get_operator_state(
        &self,
        view: OperatorView,
        tenant_id: &str,
    ) -> Result<(GetOperatorStateResponse, RevisionMeta), CodedError> {
        self.operator_plane
            .get_operator_state(view, tenant_id)
            .await
    }

    pub async fn stage_config_revision(
        &self,
        req: StageConfigRevisionRequest,
        auth: &AuthContext,
        if_match: Option<&str>,
    ) -> Result<(ConfigRevisionEntry, RevisionMeta), ApiError> {
        self.operator_plane
            .stage_config_revision(req, auth, if_match)
            .await
    }

    pub async fn apply_config_revision(
        &self,
        revision_id: &str,
        auth: &AuthContext,
        if_match: Option<&str>,
    ) -> Result<(OperatorRuntimeConfig, ConfigRevisionEntry, RevisionMeta), ApiError> {
        self.operator_plane
            .apply_config_revision_scoped(Some(self), revision_id, auth, if_match)
            .await
    }

    pub async fn rollback_config_revision(
        &self,
        target_revision_id: Option<&str>,
        reason: &str,
        auth: &AuthContext,
        if_match: Option<&str>,
    ) -> Result<(OperatorRuntimeConfig, ConfigRevisionEntry, RevisionMeta), ApiError> {
        self.operator_plane
            .rollback_config_revision_scoped(Some(self), target_revision_id, reason, auth, if_match)
            .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_rev(id: &str, version: u64, state: ConfigRevLifecycle) -> OperatorRevisionRecord {
        OperatorRevisionRecord {
            revision_id: id.to_owned(),
            version,
            state,
            author: "op-admin".to_owned(),
            summary: format!("rev {id}"),
            created_at: "2026-01-01T00:00:00Z".to_owned(),
            applied_at: None,
            diff_lines: Vec::new(),
            config: OperatorConfigSnapshot {
                revision_id: id.to_owned(),
                version,
                capture_level: "metadata-only".to_owned(),
                privacy_profile: "standard".to_owned(),
                retention_preset: "default".to_owned(),
                hot_days: 30,
                activity_days: 90,
                decision_days: 365,
                audit_days: 365,
                otlp_enabled: false,
                release_channel: "stable".to_owned(),
                summary: format!("rev {id}"),
            },
        }
    }

    #[test]
    fn prune_revisions_preserves_new_staged_applied_and_rollback_target_at_minimum_cap() {
        let mut revs = vec![
            mk_rev("cfg-rev-3", 3, ConfigRevLifecycle::Validated),
            mk_rev("cfg-rev-2", 2, ConfigRevLifecycle::Applied),
            mk_rev("cfg-rev-1", 1, ConfigRevLifecycle::Superseded),
        ];
        prune_revisions(&mut revs, 2);
        let ids: Vec<&str> = revs.iter().map(|r| r.revision_id.as_str()).collect();
        assert_eq!(ids, vec!["cfg-rev-3", "cfg-rev-2", "cfg-rev-1"]);

        revs.insert(1, mk_rev("cfg-rev-4", 4, ConfigRevLifecycle::Discarded));
        revs.insert(0, mk_rev("cfg-rev-5", 5, ConfigRevLifecycle::Validated));
        revs[2].state = ConfigRevLifecycle::Discarded;
        prune_revisions(&mut revs, 3);
        let ids_after: Vec<&str> = revs.iter().map(|r| r.revision_id.as_str()).collect();
        assert_eq!(ids_after, vec!["cfg-rev-5", "cfg-rev-2", "cfg-rev-1"]);
    }
}
