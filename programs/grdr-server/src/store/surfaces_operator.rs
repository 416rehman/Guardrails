// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use jiff::Timestamp;

use grdr_compat::load_embedded_lifecycle_contract;
use grdr_comply::{
    parse_privacy_profile, parse_retention_preset,
    resolve_deployment_retention_default_with_defaults,
};
use grdr_model::CodedError;
use grdr_model::error::CODE_INVALID_INPUT;
use grdr_proto::common::RevisionMeta;
use grdr_proto::operator::{
    ConfigRevisionEntry, GetOperatorStateResponse, StageConfigRevisionRequest,
};
use grdr_strings::sanitize_untrusted_text as sanitize_inert_text;

use crate::auth::AuthContext;
use crate::connect_error::ApiError;

use super::AppState;
use super::defaults_source::{
    config_options_to_proto, operator_setting_sources_proto, validate_option_value,
};
use super::operator_realm::{
    Mutated, OperatorAuditSpec, OperatorPrecondition, operator_state_revision,
};
use super::surfaces_comply_helpers::{comply_to_coded, profile_str};
use super::surfaces_operator_helpers::{
    compute_config_diff, config_to_proto, revision_to_proto, validate_operator_text_len,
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
        let keep_applying = revisions
            .iter()
            .position(|r| r.state == ConfigRevLifecycle::Applying);
        let keep_applied = revisions
            .iter()
            .position(|r| r.state == ConfigRevLifecycle::Applied);
        let keep_rollback = keep_applying
            .and_then(|idx| revisions.get(idx))
            .and_then(|applying| {
                super::surfaces_operator_rollout::find_previous_revision_index(revisions, applying)
            })
            .or_else(|| {
                revisions
                    .iter()
                    .enumerate()
                    .filter(|(_, r)| {
                        matches!(
                            r.state,
                            ConfigRevLifecycle::Superseded | ConfigRevLifecycle::RolledBack
                        )
                    })
                    .max_by_key(|(_, r)| {
                        super::surfaces_operator_rollout::parse_timestamp(r.applied_at.as_deref())
                    })
                    .map(|(idx, _)| idx)
            });
        let protected = |idx: usize| {
            Some(idx) == keep_staged
                || Some(idx) == keep_applying
                || Some(idx) == keep_applied
                || Some(idx) == keep_rollback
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

impl AppState {
    pub(crate) async fn get_operator_state(
        &self,
        view: OperatorView,
        tenant_id: &str,
    ) -> Result<(GetOperatorStateResponse, RevisionMeta), CodedError> {
        let (gov_version, op) = self.operator_realm.snapshot_governance(&self.operator_kv)?;
        let rev = operator_state_revision(tenant_id, gov_version);
        let mut response = GetOperatorStateResponse {
            runtime_config: Some(config_to_proto(&op.current)).into(),
            revisions: op.revisions.iter().map(revision_to_proto).collect(),
            revision: Some(rev.clone()).into(),
            config_options: Some(config_options_to_proto(&self.defaults.config.options)).into(),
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

        self.operator_realm
            .mutate_with_audit(&self.operator_kv, precondition, |op| {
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
                    previous_revision_id: None,
                    apply_deadline_at: None,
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

    pub(super) async fn mutate_governance_with_ceiling<F, R>(
        &self,
        precondition: Option<OperatorPrecondition<'_>>,
        mutate: F,
    ) -> Result<Mutated<R>, ApiError>
    where
        F: FnMut(&mut OperatorGovernanceState) -> Result<(R, OperatorAuditSpec), ApiError>,
    {
        self.operator_realm
            .mutate_with_audit_with_hooks(
                &self.operator_kv,
                precondition,
                || self.ceiling_snapshot(),
                mutate,
                |before_put, mutated| {
                    let version = mutated.version;
                    let current = mutated.governance.current.clone();
                    let snapshots = self.runtime_snapshots.clone();
                    let governance = mutated.governance.clone();
                    async move {
                        snapshots.record_async(&governance).await;
                        self.refresh_operator_ceiling_after_commit(before_put, version, &current)
                            .await;
                    }
                },
            )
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
            previous_revision_id: None,
            apply_deadline_at: None,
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

    #[test]
    fn prune_revisions_preserves_applying_and_its_previous_revision() {
        let mut applying = mk_rev("cfg-rev-4", 4, ConfigRevLifecycle::Applying);
        applying.previous_revision_id = Some("cfg-rev-1".to_owned());
        let mut old_superseded = mk_rev("cfg-rev-1", 1, ConfigRevLifecycle::Superseded);
        old_superseded.applied_at = Some("2026-01-01T00:00:00Z".to_owned());
        let mut newer_superseded = mk_rev("cfg-rev-2", 2, ConfigRevLifecycle::Superseded);
        newer_superseded.applied_at = Some("2026-01-02T00:00:00Z".to_owned());
        let mut revs = vec![
            mk_rev("cfg-rev-5", 5, ConfigRevLifecycle::Validated),
            applying,
            newer_superseded,
            old_superseded,
            mk_rev("cfg-rev-3", 3, ConfigRevLifecycle::Discarded),
        ];
        prune_revisions(&mut revs, 2);
        let ids: Vec<&str> = revs.iter().map(|r| r.revision_id.as_str()).collect();
        assert_eq!(ids, vec!["cfg-rev-5", "cfg-rev-4", "cfg-rev-1"]);
    }
}
