// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Mode transition authorization, locked-floor enforcement, and audit classification
//! for detection packs and per-rule overrides (`docs/design/12`, `docs/design/13`, `D-44`, `D-55`).

use jiff::Timestamp;
use uuid::Uuid;

use grdr_core::detect::modes::ResolvedDetectionPackModes;
use grdr_core::detect::types::SigmaStatus;
use grdr_model::error::{CODE_CONFLICT, CODE_INVALID_INPUT, CODE_NOT_FOUND, CODE_UNAUTHORIZED};
use grdr_model::{AuditEntry, CodedError, LayerKind, LayerLock, LayerModeSetting, Mode};

use super::types::{
    DetectionRuleModeChange, DetectionRuleOverview, SettingTransition,
    build_detection_rule_overviews, count_rule_hits_7d, effective_stored_rule_mode,
    get_stored_pack, get_stored_rule, resolve_from_scoped, resolve_from_scoped_up_to,
    same_layer_pack_mode, same_layer_rule_mode, upsert_layer_pack_mode, upsert_layer_rule_mode,
};
use super::{require_console_tenant, require_permission};
use crate::auth::AuthContext;
use crate::store::AppState;

#[cfg_attr(
    not(test),
    allow(
        dead_code,
        reason = "Detection pack store APIs exposed to Console routes in follow-up UI wave"
    )
)]
impl AppState {
    /// Sets the mode for an entire detection pack within an organisation's layer hierarchy.
    pub async fn set_detection_pack_mode(
        &self,
        auth: &AuthContext,
        org_id: &str,
        pack_id: &str,
        layer: LayerKind,
        setting: LayerModeSetting,
        now: Timestamp,
    ) -> Result<ResolvedDetectionPackModes, CodedError> {
        require_console_tenant(auth, org_id)?;
        require_permission(
            self,
            auth,
            crate::access::perm::POLICY_DRAFT_WRITE,
            "Updating detection pack mode",
        )?;
        let mut guard = self.inner.write().await;
        let installed_by = get_stored_pack(&guard.detections, org_id, pack_id)?
            .installed_by
            .clone();
        let existing_layers = guard
            .detections
            .org_layers
            .get(org_id)
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        let prev_target = resolve_from_scoped_up_to(pack_id, existing_layers, layer)?;
        let prev_overall = resolve_from_scoped(pack_id, existing_layers)?;
        let existing_at_target = same_layer_pack_mode(existing_layers, pack_id, layer);
        let pre_transition = SettingTransition {
            previous: LayerModeSetting {
                mode: prev_target.pack_mode,
                lock: existing_at_target.map_or(LayerLock::Default, |s| s.lock),
            },
            next: setting,
        };
        enforce_approver_for_transition(self, auth, pack_id, &installed_by, &[pre_transition])?;

        let mut candidate_detections = guard.detections.clone();
        let candidate_layers = candidate_detections
            .org_layers
            .entry(org_id.to_owned())
            .or_default();
        upsert_layer_pack_mode(candidate_layers, pack_id, layer, setting)?;
        let next_target = resolve_from_scoped_up_to(pack_id, candidate_layers, layer)?;
        let next_overall = resolve_from_scoped(pack_id, candidate_layers)?;
        let transitions = build_transitions(
            pre_transition,
            (
                LayerModeSetting {
                    mode: prev_target.pack_mode,
                    lock: prev_target.pack_lock,
                },
                LayerModeSetting {
                    mode: next_target.pack_mode,
                    lock: next_target.pack_lock,
                },
            ),
            (
                LayerModeSetting {
                    mode: prev_overall.pack_mode,
                    lock: prev_overall.pack_lock,
                },
                LayerModeSetting {
                    mode: next_overall.pack_mode,
                    lock: next_overall.pack_lock,
                },
            ),
        );
        enforce_approver_for_transition(self, auth, pack_id, &installed_by, &transitions)?;

        let (from_mode, to_mode) = display_mode_pair(&transitions);
        let audit = AuditEntry {
            id: format!("aud_{}", Uuid::now_v7().simple()),
            timestamp: now,
            kind: detection_mode_audit_kind("pack", &transitions),
            actor: auth.principal_id.clone(),
            summary: format!(
                "Detection pack `{pack_id}` mode changed from {} to {} at {:?} layer",
                from_mode.label(),
                to_mode.label(),
                layer
            ),
            target: pack_id.to_owned(),
            org_id: Some(org_id.to_owned()),
            policy_change: None,
        };
        self.commit_detection_change(&mut guard, candidate_detections, audit)?;
        Ok(next_overall)
    }

    /// Sets a per-rule mode override within an organisation's layer hierarchy with approver enforcement and audit trail.
    pub async fn set_detection_rule_mode(
        &self,
        auth: &AuthContext,
        change: DetectionRuleModeChange<'_>,
        now: Timestamp,
    ) -> Result<DetectionRuleOverview, CodedError> {
        let DetectionRuleModeChange {
            org_id,
            pack_id,
            rule_id,
            layer,
            setting,
        } = change;
        require_console_tenant(auth, org_id)?;
        require_permission(
            self,
            auth,
            crate::access::perm::POLICY_DRAFT_WRITE,
            "Updating detection rule mode",
        )?;
        let mut guard = self.inner.write().await;
        let rule = get_stored_rule(&guard.detections, org_id, pack_id, rule_id)?.clone();
        if rule.status == SigmaStatus::Deprecated {
            return Err(CodedError::new(
                CODE_CONFLICT,
                format!("Deprecated detection rule `{rule_id}` is replay-only."),
                "Keep deprecated rules out of live enforcement.",
            ));
        }
        if rule.status == SigmaStatus::Experimental
            && matches!(setting.mode, Mode::Ask | Mode::Block)
        {
            return Err(CodedError::new(
                CODE_CONFLICT,
                format!(
                    "Experimental detection rule `{rule_id}` is counted-only and cannot enter Ask or Block."
                ),
                "Graduate the rule to test or stable before promoting.",
            ));
        }

        let installed_by = get_stored_pack(&guard.detections, org_id, pack_id)?
            .installed_by
            .clone();
        let existing_layers = guard
            .detections
            .org_layers
            .get(org_id)
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        let prev_target = resolve_from_scoped_up_to(pack_id, existing_layers, layer)?;
        let prev_overall = resolve_from_scoped(pack_id, existing_layers)?;
        let prev_target_mode = effective_stored_rule_mode(&rule, &prev_target);
        let prev_overall_mode = effective_stored_rule_mode(&rule, &prev_overall);
        let existing_at_target = same_layer_rule_mode(existing_layers, pack_id, rule_id, layer);
        let pre_transition = SettingTransition {
            previous: LayerModeSetting {
                mode: prev_target_mode,
                lock: existing_at_target.map_or(LayerLock::Default, |s| s.lock),
            },
            next: setting,
        };
        enforce_approver_for_transition(self, auth, pack_id, &installed_by, &[pre_transition])?;

        let mut candidate_detections = guard.detections.clone();
        let candidate_layers = candidate_detections
            .org_layers
            .entry(org_id.to_owned())
            .or_default();
        upsert_layer_rule_mode(candidate_layers, pack_id, rule_id, layer, setting)?;
        let next_target = resolve_from_scoped_up_to(pack_id, candidate_layers, layer)?;
        let next_overall = resolve_from_scoped(pack_id, candidate_layers)?;
        let next_target_mode = effective_stored_rule_mode(&rule, &next_target);
        let next_overall_mode = effective_stored_rule_mode(&rule, &next_overall);
        let rule_lock = |resolved: &ResolvedDetectionPackModes| {
            resolved
                .rule_locks
                .get(rule_id)
                .copied()
                .unwrap_or(LayerLock::Default)
        };
        let transitions = build_transitions(
            pre_transition,
            (
                LayerModeSetting {
                    mode: prev_target_mode,
                    lock: rule_lock(&prev_target),
                },
                LayerModeSetting {
                    mode: next_target_mode,
                    lock: rule_lock(&next_target),
                },
            ),
            (
                LayerModeSetting {
                    mode: prev_overall_mode,
                    lock: rule_lock(&prev_overall),
                },
                LayerModeSetting {
                    mode: next_overall_mode,
                    lock: rule_lock(&next_overall),
                },
            ),
        );
        enforce_approver_for_transition(self, auth, pack_id, &installed_by, &transitions)?;

        let hits_7d = count_rule_hits_7d(
            &candidate_detections.simulated_hits,
            org_id,
            pack_id,
            rule_id,
            now,
        );
        let (from_mode, to_mode) = display_mode_pair(&transitions);
        let audit = AuditEntry {
            id: format!("aud_{}", Uuid::now_v7().simple()),
            timestamp: now,
            kind: detection_mode_audit_kind("rule", &transitions),
            actor: auth.principal_id.clone(),
            summary: format!(
                "Detection rule `{rule_id}` mode changed from {} to {} (7d simulated matches: {hits_7d})",
                from_mode.label(),
                to_mode.label()
            ),
            target: rule_id.to_owned(),
            org_id: Some(org_id.to_owned()),
            policy_change: None,
        };
        self.commit_detection_change(&mut guard, candidate_detections, audit)?;

        let list = build_detection_rule_overviews(&guard.detections, org_id, pack_id, now)?;
        list.into_iter()
            .find(|r| r.rule_id == rule_id)
            .ok_or_else(|| {
                CodedError::new(
                    CODE_NOT_FOUND,
                    format!("Detection rule `{rule_id}` not found after update."),
                    "Refresh detection pack rules.",
                )
            })
    }
}

fn build_transitions(
    pre: SettingTransition,
    target: (LayerModeSetting, LayerModeSetting),
    overall: (LayerModeSetting, LayerModeSetting),
) -> [SettingTransition; 3] {
    [
        pre,
        SettingTransition {
            previous: target.0,
            next: target.1,
        },
        SettingTransition {
            previous: overall.0,
            next: overall.1,
        },
    ]
}

fn display_mode_pair(transitions: &[SettingTransition]) -> (Mode, Mode) {
    let target = transitions.get(1);
    let overall = transitions.get(2);
    match (target, overall) {
        (Some(t), _) if t.previous.mode != t.next.mode => (t.previous.mode, t.next.mode),
        (_, Some(o)) => (o.previous.mode, o.next.mode),
        (Some(t), None) => (t.previous.mode, t.next.mode),
        (None, None) => (Mode::Watch, Mode::Watch),
    }
}

fn detection_mode_audit_kind(subject: &str, transitions: &[SettingTransition]) -> String {
    let any_dropped = transitions.iter().any(|t| t.next.mode < t.previous.mode);
    let any_promoted = transitions
        .iter()
        .any(|t| t.next.mode > t.previous.mode && matches!(t.next.mode, Mode::Ask | Mode::Block));
    let verb = if !any_dropped && any_promoted {
        "promoted"
    } else {
        "mode_updated"
    };
    format!("detect.{subject}.{verb}")
}

fn enforce_approver_for_transition(
    state: &AppState,
    auth: &AuthContext,
    pack_id: &str,
    installed_by: &str,
    transitions: &[SettingTransition],
) -> Result<(), CodedError> {
    let mut weakening: Option<SettingTransition> = None;
    let mut promotion: Option<SettingTransition> = None;

    for &t in transitions {
        let mode_dropped = t.next.mode < t.previous.mode;
        let lock_loosened =
            t.previous.lock == LayerLock::Locked && t.next.lock == LayerLock::Default;
        if mode_dropped || lock_loosened {
            weakening.get_or_insert(t);
        }
        if matches!(t.next.mode, Mode::Ask | Mode::Block)
            || (t.previous.mode == Mode::Watch && t.next.mode != Mode::Watch)
            || t.next.mode > t.previous.mode
        {
            promotion.get_or_insert(t);
        }
    }

    if let Some(sample) = weakening.or(promotion)
        && let Err(err) = crate::access::require_on(
            state,
            auth,
            crate::access::perm::POLICY_CHANGE_APPROVE,
            crate::access::Target::PolicyChange {
                id: pack_id,
                author: installed_by,
                author_sponsor: None,
            },
        )
    {
        return Err(CodedError::new(
            CODE_UNAUTHORIZED,
            format!(
                "Transitioning detection mode from {} to {} requires `{}` ({}).",
                sample.previous.mode.label(),
                sample.next.mode.label(),
                crate::access::perm::POLICY_CHANGE_APPROVE,
                err.reason(),
            ),
            "Authenticate with another principal carrying `policy.change.approve` before promoting out of Watch or weakening enforcement.",
        ));
    }
    if let Some(w) = weakening
        && !auth.confirmation.is_step_up()
    {
        return Err(CodedError::new(
            CODE_INVALID_INPUT,
            format!(
                "Weakening or unlocking detection mode from {} to {} requires step-up verification.",
                w.previous.mode.label(),
                w.next.mode.label()
            ),
            "Send a step-up proof signed with your registered approval key before weakening.",
        ));
    }
    Ok(())
}
