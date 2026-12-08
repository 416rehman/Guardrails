// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Typed detection pack modes, status notification tiers, and hierarchical layer resolution (`docs/design/12`, `docs/design/13`, `D-44`, `D-53`, `D-55`).

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use grdr_model::{
    Finding, FindingClass, FindingLifecycle, LayerKind, LayerLock, LayerModeSetting, Mode,
};

use crate::detect::types::{DetectError, EventView, SigmaRule, SigmaStatus};
use crate::policy::resolve_layer_setting;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FindingNotificationTier {
    /// Experimental or deprecated: counted only, never surfaced in Findings or paged.
    CountedOnly,
    /// Watch mode or Test status or non-alerting class: visible Finding, never pages.
    VisibleNoPage,
    /// Stable threat or tamper outside Watch: visible Finding eligible to page.
    PageEligible,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FindingDisposition {
    pub finding_id: Option<String>,
    pub rule_id: String,
    pub status: SigmaStatus,
    pub finding_class: FindingClass,
    pub mode_applied: Mode,
    pub notification: FindingNotificationTier,
    pub response_simulated: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DetectionLayerSetting {
    pub layer: LayerKind,
    #[serde(default)]
    pub pack_mode: Option<LayerModeSetting>,
    #[serde(default)]
    pub rule_modes: BTreeMap<String, LayerModeSetting>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResolvedDetectionPackModes {
    pub pack_mode: Mode,
    pub pack_lock: LayerLock,
    pub rule_modes: BTreeMap<String, Mode>,
    pub rule_locks: BTreeMap<String, LayerLock>,
}

impl Default for ResolvedDetectionPackModes {
    fn default() -> Self {
        Self {
            pack_mode: Mode::Watch,
            pack_lock: LayerLock::Default,
            rule_modes: BTreeMap::new(),
            rule_locks: BTreeMap::new(),
        }
    }
}

/// Classifies Finding visibility and paging eligibility per `docs/design/13` section 12.
#[must_use]
pub const fn classify_finding_notification(
    status: SigmaStatus,
    class: FindingClass,
    mode_applied: Mode,
) -> FindingNotificationTier {
    match status {
        SigmaStatus::Experimental | SigmaStatus::Deprecated => FindingNotificationTier::CountedOnly,
        SigmaStatus::Test => FindingNotificationTier::VisibleNoPage,
        SigmaStatus::Stable => {
            if !matches!(mode_applied, Mode::Watch | Mode::Off)
                && matches!(class, FindingClass::Threat | FindingClass::Tamper)
            {
                FindingNotificationTier::PageEligible
            } else {
                FindingNotificationTier::VisibleNoPage
            }
        }
    }
}

/// Returns the human label for a `SigmaStatus` value.
#[must_use]
pub const fn sigma_status_label(status: SigmaStatus) -> &'static str {
    match status {
        SigmaStatus::Experimental => "experimental",
        SigmaStatus::Test => "test",
        SigmaStatus::Stable => "stable",
        SigmaStatus::Deprecated => "deprecated",
    }
}

/// Resolves pack-level mode and per-rule overrides across policy layers (`Provider`..`User`).
pub fn resolve_detection_layer_modes(
    default_pack_mode: Mode,
    layers: &[DetectionLayerSetting],
) -> Result<ResolvedDetectionPackModes, DetectError> {
    let mut ordered: Vec<&DetectionLayerSetting> = layers.iter().collect();
    ordered.sort_by_key(|spec| spec.layer);

    let mut pack_setting = LayerModeSetting {
        mode: default_pack_mode,
        lock: LayerLock::Default,
    };
    let mut rule_settings: BTreeMap<String, LayerModeSetting> = BTreeMap::new();

    for spec in ordered {
        if let Some(next_pack) = spec.pack_mode {
            let (merged, _) = resolve_layer_setting(pack_setting, next_pack).ok_or_else(|| {
                DetectError::LayerViolation(format!(
                    "cannot weaken locked detection pack mode {} to {} at {:?} layer",
                    pack_setting.mode.label(),
                    next_pack.mode.label(),
                    spec.layer
                ))
            })?;
            pack_setting = merged;
            enforce_locked_pack_floor_on_existing(spec.layer, pack_setting, &mut rule_settings)?;
        }

        for (rule_id, next_rule) in &spec.rule_modes {
            let merged = if let Some(prev_rule) = rule_settings.get(rule_id).copied() {
                let (merged, _) =
                    resolve_layer_setting(prev_rule, *next_rule).ok_or_else(|| {
                        DetectError::LayerViolation(format!(
                            "cannot weaken locked rule `{rule_id}` mode {} to {} at {:?} layer",
                            prev_rule.mode.label(),
                            next_rule.mode.label(),
                            spec.layer
                        ))
                    })?;
                merged
            } else {
                *next_rule
            };
            if pack_setting.lock == LayerLock::Locked && merged.mode < pack_setting.mode {
                return Err(DetectError::LayerViolation(format!(
                    "cannot set rule `{rule_id}` below locked pack mode {} at {:?} layer",
                    pack_setting.mode.label(),
                    spec.layer
                )));
            }
            rule_settings.insert(rule_id.clone(), merged);
        }
    }

    let mut rule_modes = BTreeMap::new();
    let mut rule_locks = BTreeMap::new();
    for (rule_id, setting) in rule_settings {
        rule_modes.insert(rule_id.clone(), setting.mode);
        rule_locks.insert(rule_id, setting.lock);
    }

    Ok(ResolvedDetectionPackModes {
        pack_mode: pack_setting.mode,
        pack_lock: pack_setting.lock,
        rule_modes,
        rule_locks,
    })
}

fn enforce_locked_pack_floor_on_existing(
    layer: LayerKind,
    pack_setting: LayerModeSetting,
    rule_settings: &mut BTreeMap<String, LayerModeSetting>,
) -> Result<(), DetectError> {
    if pack_setting.lock != LayerLock::Locked {
        return Ok(());
    }
    for (rule_id, existing) in rule_settings.iter_mut() {
        if existing.mode >= pack_setting.mode {
            continue;
        }
        let (raised, _) = resolve_layer_setting(*existing, pack_setting).ok_or_else(|| {
            DetectError::LayerViolation(format!(
                "cannot raise locked rule `{rule_id}` mode {} to locked pack mode {} at {:?} layer",
                existing.mode.label(),
                pack_setting.mode.label(),
                layer
            ))
        })?;
        *existing = raised;
    }
    Ok(())
}

/// Resolves an individual rule's Mode from pack Mode, rule `mode_default`, and per-rule override.
#[must_use]
pub fn resolve_mode_with_default(
    pack_mode: Mode,
    mode_default: Option<Mode>,
    rule_override: Option<Mode>,
) -> Mode {
    if let Some(override_mode) = rule_override {
        return override_mode;
    }
    match mode_default {
        Some(def) => pack_mode.min(def),
        None => pack_mode,
    }
}

/// Computes effective enforcement Mode for a rule given pack Mode and per-rule layer overrides.
#[must_use]
pub fn resolve_rule_effective_mode(
    rule: &SigmaRule,
    pack_mode: Mode,
    rule_overrides: &BTreeMap<String, Mode>,
) -> Mode {
    resolve_mode_with_default(
        pack_mode,
        rule.mode_default,
        rule_overrides.get(&rule.rule_id).copied(),
    )
}

/// Builds a `Finding` marked with the rule's effective Mode and Sigma maturity status.
#[must_use]
pub fn build_rule_finding(
    rule: &SigmaRule,
    ev: &EventView<'_>,
    dedup_key: &str,
    effective_mode: Mode,
) -> Finding {
    Finding {
        organisation: None,
        id: format!("fnd_{}", dedup_key.get(..24).unwrap_or(dedup_key)),
        session_id: ev.session_id.to_owned(),
        device_id: ev.device_id.to_owned(),
        device_name: ev.device_name.to_owned(),
        agent_name: ev.agent_name.to_owned(),
        class: rule.finding_class,
        finding_class_other: rule.finding_class_other.clone(),
        severity: rule.severity,
        lifecycle: FindingLifecycle::Open,
        rule_id: Some(rule.rule_id.clone()),
        title: rule.title.clone(),
        summary: format!(
            "row={} version={} mode={} status={}",
            rule.row,
            rule.version,
            effective_mode.label(),
            sigma_status_label(rule.status),
        ),
        target: ev.target.to_owned(),
        detected_at: ev.observed_at,
    }
}

/// Builds the disposition record for an `experimental` counted-only rule hit.
#[must_use]
pub fn experimental_disposition(rule: &SigmaRule, effective_mode: Mode) -> FindingDisposition {
    FindingDisposition {
        finding_id: None,
        rule_id: rule.rule_id.clone(),
        status: rule.status,
        finding_class: rule.finding_class,
        mode_applied: effective_mode,
        notification: FindingNotificationTier::CountedOnly,
        response_simulated: true,
    }
}
