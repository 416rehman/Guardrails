// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Server store operations for installed detection packs, organisation layer modes,
//! 7-day simulated counts, and approver-gated rule promotions (`docs/design/12`, `docs/design/13`, `D-44`, `D-53`, `D-55`).

pub mod types;

#[cfg(test)]
mod tests;

use std::collections::{BTreeMap, BTreeSet};

use jiff::Timestamp;
use uuid::Uuid;

use grdr_core::detect::engine::SigmaDetectionEngine;
use grdr_core::detect::modes::{
    DetectionLayerSetting, FindingNotificationTier, ResolvedDetectionPackModes,
};
use grdr_core::detect::sigma::parse_sigma_rule_for_pack;
use grdr_core::detect::types::{
    DetectOutput, DetectionEngine as _, EventView, HostProfile, LoadReport, SigmaStatus,
    SkippedRule, VerifiedDetectionContent,
};
use grdr_model::error::{CODE_CONFLICT, CODE_INVALID_INPUT, CODE_NOT_FOUND, CODE_UNAUTHORIZED};
use grdr_model::{AuditEntry, CodedError, LayerKind, LayerLock, LayerModeSetting, Mode};

pub use self::types::{
    DetectionPacksState, DetectionRuleModeChange, DetectionRuleOverview,
    InstalledDetectionPackSummary,
};
use self::types::{
    ScopedDetectionLayer, SimulatedDetectionRecord, StoredDetectionPack, StoredDetectionRule,
    build_detection_rule_overviews, count_rule_hits_7d, effective_stored_rule_mode,
    get_stored_pack, get_stored_rule, pack_storage_key, resolve_from_scoped, resolve_pack_modes,
    trim_simulated_hits, upsert_layer_pack_mode, upsert_layer_rule_mode,
};
use super::AppState;
use crate::auth::{AuthContext, AuthPlane};

const APPROVER_SCOPE: &str = "policy:approve";
const WRITER_SCOPE: &str = "policy:write";

#[cfg_attr(
    not(test),
    allow(
        dead_code,
        reason = "Detection pack store APIs exposed to Console routes in follow-up UI wave"
    )
)]
impl AppState {
    /// Installs a verified detection pack into an organisation with default Mode set to `Watch`.
    pub async fn install_detection_pack(
        &self,
        auth: &AuthContext,
        org_id: &str,
        content: &VerifiedDetectionContent,
        verified_digests: Option<&BTreeSet<String>>,
        now: Timestamp,
    ) -> Result<InstalledDetectionPackSummary, CodedError> {
        require_console_tenant(auth, org_id)?;
        require_policy_write(auth, "Installing a detection pack")?;
        if content.pack_id.trim().is_empty() || content.raw_rules_yaml.is_empty() {
            return Err(CodedError::new(
                CODE_INVALID_INPUT,
                "Detection pack id and rule definitions must not be empty.",
                "Supply a signed detection pack with at least one Sigma rule.",
            ));
        }

        let mut rules = Vec::new();
        let mut seen_ids = BTreeSet::new();
        let mut report = LoadReport::default();
        for (idx, raw) in content.raw_rules_yaml.iter().enumerate() {
            match parse_sigma_rule_for_pack(raw, &content.pack_id, verified_digests) {
                Ok(parsed) => {
                    if !seen_ids.insert(parsed.rule_id.clone()) {
                        report.skipped_rules.push(SkippedRule {
                            rule_id: parsed.rule_id,
                            reason: "duplicate rule_id".into(),
                        });
                        continue;
                    }
                    if parsed.status != SigmaStatus::Deprecated {
                        report.loaded_rules.push(parsed.rule_id.clone());
                    } else {
                        report.skipped_rules.push(SkippedRule {
                            rule_id: parsed.rule_id.clone(),
                            reason: "deprecated rules are replay-only".into(),
                        });
                    }
                    rules.push(StoredDetectionRule {
                        rule_id: parsed.rule_id,
                        row: parsed.row,
                        title: parsed.title,
                        status: parsed.status,
                        mode_default: parsed.mode_default,
                        ceiling: parsed.ceiling,
                        origin: parsed.origin,
                        raw_yaml: raw.clone(),
                    });
                }
                Err(err) => {
                    report.skipped_rules.push(SkippedRule {
                        rule_id: format!("rule-index-{idx}"),
                        reason: err.to_string(),
                    });
                }
            }
        }
        if rules.is_empty() {
            return Err(CodedError::new(
                CODE_INVALID_INPUT,
                format!(
                    "Detection pack `{}` contained no valid rules.",
                    content.pack_id
                ),
                "Inspect skipped rule errors in the detection pack manifest.",
            ));
        }

        let pack_key = pack_storage_key(org_id, &content.pack_id);
        let stored_pack = StoredDetectionPack {
            pack_id: content.pack_id.clone(),
            version: content.version.clone(),
            installed_at: now,
            rules,
        };

        let mut guard = self.inner.write().await;
        guard.detections.packs.insert(pack_key, stored_pack);
        let org_layers = guard
            .detections
            .org_layers
            .entry(org_id.to_owned())
            .or_default();
        if let Some(org_entry) = org_layers
            .iter_mut()
            .find(|l| l.pack_id == content.pack_id && l.setting.layer == LayerKind::Org)
        {
            if org_entry.setting.pack_mode.is_none() {
                org_entry.setting.pack_mode = Some(LayerModeSetting {
                    mode: Mode::Watch,
                    lock: LayerLock::Default,
                });
            }
        } else {
            org_layers.push(ScopedDetectionLayer {
                pack_id: content.pack_id.clone(),
                setting: DetectionLayerSetting {
                    layer: LayerKind::Org,
                    pack_mode: Some(LayerModeSetting {
                        mode: Mode::Watch,
                        lock: LayerLock::Default,
                    }),
                    rule_modes: BTreeMap::new(),
                },
            });
        }
        let resolved = resolve_pack_modes(&guard.detections, org_id, &content.pack_id)?;
        guard.audit.insert(
            0,
            AuditEntry {
                id: format!("aud_{}", Uuid::now_v7().simple()),
                timestamp: now,
                kind: "detect.pack.installed".into(),
                actor: auth.principal_id.clone(),
                summary: format!(
                    "Installed detection pack `{}` v{} in {} mode",
                    content.pack_id,
                    content.version,
                    resolved.pack_mode.label()
                ),
                target: content.pack_id.clone(),
            },
        );
        self.persist_store(&guard)?;

        Ok(InstalledDetectionPackSummary {
            pack_id: content.pack_id.clone(),
            version: content.version.clone(),
            initial_mode: resolved.pack_mode,
            report,
        })
    }

    /// Evaluates an event against an org's detection pack, recording Watch Findings and 7d simulated counts.
    pub async fn evaluate_detection_pack_event(
        &self,
        org_id: &str,
        pack_id: &str,
        host: &HostProfile,
        ev: &EventView<'_>,
    ) -> Result<DetectOutput, CodedError> {
        let (content, resolved) = {
            let guard = self.inner.read().await;
            let pack = get_stored_pack(&guard.detections, org_id, pack_id)?;
            let resolved = resolve_pack_modes(&guard.detections, org_id, pack_id)?;
            let raw_rules_yaml: Vec<String> =
                pack.rules.iter().map(|r| r.raw_yaml.clone()).collect();
            let content = VerifiedDetectionContent {
                pack_id: pack.pack_id.clone(),
                version: pack.version.clone(),
                raw_rules_yaml,
                pack_mode: resolved.pack_mode,
            };
            (content, resolved)
        };

        let (mut engine, _) =
            SigmaDetectionEngine::load_with_overrides(&content, resolved.rule_modes, host)
                .map_err(CodedError::from)?;
        let mut out = DetectOutput::default();
        engine.on_event(ev, &mut out);

        let mut guard = self.inner.write().await;
        for finding in &out.findings {
            if !guard
                .findings
                .iter()
                .any(|existing| existing.id == finding.id)
            {
                guard.findings.insert(0, finding.clone());
            }
        }
        let exp_map = guard
            .detections
            .experimental_hits
            .entry(org_id.to_owned())
            .or_default();
        for (rule_id, count) in &out.experimental_hits {
            let entry = exp_map.entry(rule_id.clone()).or_insert(0);
            *entry = entry.saturating_add(*count);
        }

        let intents_by_rule: BTreeMap<&str, Vec<String>> = out
            .response_intents
            .iter()
            .filter(|i| i.simulated)
            .map(|i| (i.rule_id.as_str(), i.verbs.clone()))
            .collect();
        for disp in &out.finding_dispositions {
            if disp.mode_applied == Mode::Watch
                && disp.notification != FindingNotificationTier::CountedOnly
            {
                let would_execute_verbs = intents_by_rule
                    .get(disp.rule_id.as_str())
                    .cloned()
                    .unwrap_or_default();
                guard
                    .detections
                    .simulated_hits
                    .push(SimulatedDetectionRecord {
                        org_id: org_id.to_owned(),
                        pack_id: pack_id.to_owned(),
                        rule_id: disp.rule_id.clone(),
                        finding_id: disp.finding_id.clone(),
                        observed_at: ev.observed_at,
                        would_execute_verbs,
                        status: disp.status,
                    });
            }
        }
        trim_simulated_hits(&mut guard.detections.simulated_hits);
        self.persist_store(&guard)?;
        Ok(out)
    }

    /// Lists rules in an installed detection pack with effective Modes and 7-day simulated counts.
    pub async fn list_detection_rules(
        &self,
        org_id: &str,
        pack_id: &str,
        now: Timestamp,
    ) -> Result<Vec<DetectionRuleOverview>, CodedError> {
        let guard = self.inner.read().await;
        build_detection_rule_overviews(&guard.detections, org_id, pack_id, now)
    }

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
        require_policy_write(auth, "Updating detection pack mode")?;
        let mut guard = self.inner.write().await;
        let _ = get_stored_pack(&guard.detections, org_id, pack_id)?;
        let prev = resolve_pack_modes(&guard.detections, org_id, pack_id)?;
        enforce_approver_for_transition(auth, prev.pack_mode, setting.mode)?;

        let mut candidate = guard
            .detections
            .org_layers
            .get(org_id)
            .cloned()
            .unwrap_or_default();
        upsert_layer_pack_mode(&mut candidate, pack_id, layer, setting);
        let merged = resolve_from_scoped(pack_id, &candidate)?;
        guard
            .detections
            .org_layers
            .insert(org_id.to_owned(), candidate);

        let kind = if prev.pack_mode == Mode::Watch && merged.pack_mode != Mode::Watch {
            "detect.pack.promoted"
        } else {
            "detect.pack.mode_updated"
        };
        guard.audit.insert(
            0,
            AuditEntry {
                id: format!("aud_{}", Uuid::now_v7().simple()),
                timestamp: now,
                kind: kind.into(),
                actor: auth.principal_id.clone(),
                summary: format!(
                    "Detection pack `{pack_id}` mode changed from {} to {} at {:?} layer",
                    prev.pack_mode.label(),
                    merged.pack_mode.label(),
                    layer
                ),
                target: pack_id.to_owned(),
            },
        );
        self.persist_store(&guard)?;
        Ok(merged)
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
        require_policy_write(auth, "Updating detection rule mode")?;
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

        let prev = resolve_pack_modes(&guard.detections, org_id, pack_id)?;
        let prev_effective = effective_stored_rule_mode(&rule, &prev);
        enforce_approver_for_transition(auth, prev_effective, setting.mode)?;

        let mut candidate = guard
            .detections
            .org_layers
            .get(org_id)
            .cloned()
            .unwrap_or_default();
        upsert_layer_rule_mode(&mut candidate, pack_id, rule_id, layer, setting);
        let merged = resolve_from_scoped(pack_id, &candidate)?;
        let next_effective = effective_stored_rule_mode(&rule, &merged);
        let hits_7d = count_rule_hits_7d(
            &guard.detections.simulated_hits,
            org_id,
            pack_id,
            rule_id,
            now,
        );
        guard
            .detections
            .org_layers
            .insert(org_id.to_owned(), candidate);

        let kind = if prev_effective == Mode::Watch && next_effective != Mode::Watch {
            "detect.rule.promoted"
        } else {
            "detect.rule.mode_updated"
        };
        guard.audit.insert(
            0,
            AuditEntry {
                id: format!("aud_{}", Uuid::now_v7().simple()),
                timestamp: now,
                kind: kind.into(),
                actor: auth.principal_id.clone(),
                summary: format!(
                    "Detection rule `{rule_id}` mode changed from {} to {} (7d simulated matches: {hits_7d})",
                    prev_effective.label(),
                    next_effective.label()
                ),
                target: rule_id.to_owned(),
            },
        );
        self.persist_store(&guard)?;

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

fn require_console_tenant(auth: &AuthContext, org_id: &str) -> Result<(), CodedError> {
    if auth.plane != AuthPlane::Console {
        return Err(CodedError::new(
            CODE_UNAUTHORIZED,
            "Detection pack configuration requires Console realm credentials.",
            "Authenticate on the tenant Console plane.",
        ));
    }
    if org_id.trim().is_empty() || auth.tenant_id != org_id {
        return Err(CodedError::new(
            CODE_UNAUTHORIZED,
            "Detection pack changes must target the authenticated organisation.",
            "Target your own tenant organisation id.",
        ));
    }
    Ok(())
}

fn require_policy_write(auth: &AuthContext, action: &str) -> Result<(), CodedError> {
    if !auth.allows_scope(WRITER_SCOPE) {
        return Err(CodedError::new(
            CODE_UNAUTHORIZED,
            format!("{action} requires `{WRITER_SCOPE}`."),
            "Authenticate with a principal authorized to modify detection pack policy.",
        ));
    }
    Ok(())
}

fn enforce_approver_for_transition(
    auth: &AuthContext,
    previous: Mode,
    next: Mode,
) -> Result<(), CodedError> {
    let is_weakening = next < previous;
    let needs_approver = matches!(next, Mode::Ask | Mode::Block)
        || (previous == Mode::Watch && next != Mode::Watch)
        || next > previous
        || is_weakening;
    if needs_approver && !auth.allows_scope(APPROVER_SCOPE) {
        return Err(CodedError::new(
            CODE_UNAUTHORIZED,
            format!(
                "Transitioning detection mode from {} to {} requires the approver role (`{APPROVER_SCOPE}`).",
                previous.label(),
                next.label()
            ),
            "Authenticate with a principal carrying `policy:approve` before promoting out of Watch or weakening enforcement.",
        ));
    }
    if is_weakening && !auth.confirmation.is_step_up() {
        return Err(CodedError::new(
            CODE_INVALID_INPUT,
            format!(
                "Weakening detection mode from {} to {} requires step-up verification.",
                previous.label(),
                next.label()
            ),
            "Send a step-up proof signed with your registered approval key before weakening.",
        ));
    }
    Ok(())
}
