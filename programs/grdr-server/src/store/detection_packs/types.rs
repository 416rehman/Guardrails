// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! State types and pure helpers for installed detection packs, layer modes, and 7-day simulated counts.

use std::collections::{BTreeMap, BTreeSet};

use jiff::Timestamp;
use serde::{Deserialize, Serialize};

use grdr_core::detect::kill_switch::server_operational_limits;
use grdr_core::detect::modes::{
    DetectionLayerSetting, ResolvedDetectionPackModes, resolve_detection_layer_modes,
    resolve_mode_with_default,
};
use grdr_core::detect::tunables::TunableLayerOverride;
use grdr_core::detect::types::{FindingCeiling, LoadReport, RuleOrigin, SigmaStatus};
use grdr_core::policy::resolve_layer_setting;
use grdr_model::error::{CODE_CONFLICT, CODE_NOT_FOUND};
use grdr_model::eval::add_seconds;
use grdr_model::{CodedError, LayerKind, LayerLock, LayerModeSetting, Mode};

use crate::detect::OrgDetectState;

const SECS_PER_DAY: i64 = 86_400;
const PROMOTION_WINDOW_DAYS: i64 = 7;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredDetectionRule {
    pub rule_id: String,
    pub row: u32,
    pub title: String,
    pub status: SigmaStatus,
    #[serde(default)]
    pub mode_default: Option<Mode>,
    pub ceiling: FindingCeiling,
    pub origin: RuleOrigin,
    pub raw_yaml: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredDetectionPack {
    pub pack_id: String,
    pub version: String,
    pub installed_at: Timestamp,
    #[serde(default)]
    pub installed_by: String,
    pub rules: Vec<StoredDetectionRule>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScopedDetectionLayer {
    pub pack_id: String,
    pub setting: DetectionLayerSetting,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SimulatedDetectionRecord {
    pub org_id: String,
    pub pack_id: String,
    pub rule_id: String,
    pub finding_id: Option<String>,
    pub observed_at: Timestamp,
    pub would_execute_verbs: Vec<String>,
    pub status: SigmaStatus,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DetectionPacksState {
    #[serde(default)]
    pub packs: BTreeMap<String, StoredDetectionPack>,
    #[serde(default)]
    pub org_layers: BTreeMap<String, Vec<ScopedDetectionLayer>>,
    #[serde(default)]
    pub simulated_hits: Vec<SimulatedDetectionRecord>,
    #[serde(default)]
    pub experimental_hits: BTreeMap<String, BTreeMap<String, u64>>,
    /// Per-organisation detect state; persisted in tenant-scoped KV rows, never in the shared row.
    #[serde(skip)]
    pub detect: BTreeMap<String, OrgDetectState>,
    /// Per-organisation rule tunable overrides; persisted in tenant-scoped KV rows, never in the shared row.
    #[serde(skip)]
    pub tunable_overrides: Vec<TunableLayerOverride>,
    /// Structural index of organisations with persisted suppressions or rule tunables.
    #[serde(default)]
    pub org_tuning_index: BTreeSet<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PromotionProposal {
    pub suggested_mode: Mode,
    pub would_have_fired_7d: u64,
    pub summary: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DetectionRuleOverview {
    pub pack_id: String,
    pub rule_id: String,
    pub title: String,
    pub status: SigmaStatus,
    pub mode_default: Option<Mode>,
    pub pack_mode: Mode,
    pub effective_mode: Mode,
    pub lock: LayerLock,
    pub ceiling: FindingCeiling,
    pub would_have_fired_7d: u64,
    pub experimental_hit_count: u64,
    pub promotion_proposal: Option<PromotionProposal>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InstalledDetectionPackSummary {
    pub pack_id: String,
    pub version: String,
    pub initial_mode: Mode,
    pub report: LoadReport,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DetectionRuleModeChange<'a> {
    pub org_id: &'a str,
    pub pack_id: &'a str,
    pub rule_id: &'a str,
    pub layer: LayerKind,
    pub setting: LayerModeSetting,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct SettingTransition {
    pub previous: LayerModeSetting,
    pub next: LayerModeSetting,
}

pub(super) fn pack_storage_key(org_id: &str, pack_id: &str) -> String {
    format!("{org_id}::{pack_id}")
}

pub(super) fn get_stored_pack<'a>(
    state: &'a DetectionPacksState,
    org_id: &str,
    pack_id: &str,
) -> Result<&'a StoredDetectionPack, CodedError> {
    state
        .packs
        .get(&pack_storage_key(org_id, pack_id))
        .ok_or_else(|| {
            CodedError::new(
                CODE_NOT_FOUND,
                format!("Detection pack `{pack_id}` is not installed for `{org_id}`."),
                "Install the detection pack first.",
            )
        })
}

pub(super) fn get_stored_rule<'a>(
    state: &'a DetectionPacksState,
    org_id: &str,
    pack_id: &str,
    rule_id: &str,
) -> Result<&'a StoredDetectionRule, CodedError> {
    let pack = get_stored_pack(state, org_id, pack_id)?;
    pack.rules
        .iter()
        .find(|r| r.rule_id == rule_id)
        .ok_or_else(|| {
            CodedError::new(
                CODE_NOT_FOUND,
                format!("Detection rule `{rule_id}` not found in pack `{pack_id}`."),
                "Verify the detection rule id.",
            )
        })
}

pub(super) fn resolve_from_scoped_up_to(
    pack_id: &str,
    scoped: &[ScopedDetectionLayer],
    max_layer: LayerKind,
) -> Result<ResolvedDetectionPackModes, CodedError> {
    let settings: Vec<DetectionLayerSetting> = scoped
        .iter()
        .filter(|entry| entry.pack_id == pack_id && entry.setting.layer <= max_layer)
        .map(|entry| entry.setting.clone())
        .collect();
    resolve_detection_layer_modes(Mode::Watch, &settings).map_err(|err| {
        CodedError::new(
            CODE_CONFLICT,
            err.to_string(),
            "Keep locked parent layer modes intact.",
        )
    })
}

pub(super) fn resolve_from_scoped(
    pack_id: &str,
    scoped: &[ScopedDetectionLayer],
) -> Result<ResolvedDetectionPackModes, CodedError> {
    resolve_from_scoped_up_to(pack_id, scoped, LayerKind::User)
}

pub(super) fn resolve_pack_modes(
    state: &DetectionPacksState,
    org_id: &str,
    pack_id: &str,
) -> Result<ResolvedDetectionPackModes, CodedError> {
    let layers = state
        .org_layers
        .get(org_id)
        .map(Vec::as_slice)
        .unwrap_or(&[]);
    resolve_from_scoped(pack_id, layers)
}

fn find_scoped_layer<'a>(
    scoped: &'a [ScopedDetectionLayer],
    pack_id: &str,
    layer: LayerKind,
) -> Option<&'a ScopedDetectionLayer> {
    scoped
        .iter()
        .find(|entry| entry.pack_id == pack_id && entry.setting.layer == layer)
}

pub(super) fn same_layer_pack_mode(
    scoped: &[ScopedDetectionLayer],
    pack_id: &str,
    layer: LayerKind,
) -> Option<LayerModeSetting> {
    find_scoped_layer(scoped, pack_id, layer).and_then(|entry| entry.setting.pack_mode)
}

pub(super) fn same_layer_rule_mode(
    scoped: &[ScopedDetectionLayer],
    pack_id: &str,
    rule_id: &str,
    layer: LayerKind,
) -> Option<LayerModeSetting> {
    find_scoped_layer(scoped, pack_id, layer)
        .and_then(|entry| entry.setting.rule_modes.get(rule_id).copied())
}

pub(super) fn effective_stored_rule_mode(
    rule: &StoredDetectionRule,
    resolved: &ResolvedDetectionPackModes,
) -> Mode {
    resolve_mode_with_default(
        resolved.pack_mode,
        rule.mode_default,
        resolved.rule_modes.get(&rule.rule_id).copied(),
    )
}

fn validate_same_layer_setting(
    existing: Option<LayerModeSetting>,
    next: LayerModeSetting,
    subject: &str,
    layer: LayerKind,
) -> Result<(), CodedError> {
    let Some(prev) = existing else {
        return Ok(());
    };
    if prev.lock != LayerLock::Locked {
        return Ok(());
    }
    if resolve_layer_setting(prev, next).is_none() {
        return Err(CodedError::new(
            CODE_CONFLICT,
            format!(
                "Cannot weaken locked {subject} from {} to {} at {:?} layer.",
                prev.mode.label(),
                next.mode.label(),
                layer
            ),
            "Keep locked floor settings at or above their locked mode.",
        ));
    }
    if next.lock == LayerLock::Default {
        return Err(CodedError::new(
            CODE_CONFLICT,
            format!("Cannot unlock locked {subject} at {:?} layer.", layer),
            "Keep LayerLock::Locked intact on locked floor settings.",
        ));
    }
    Ok(())
}

pub(super) fn upsert_layer_pack_mode(
    layers: &mut Vec<ScopedDetectionLayer>,
    pack_id: &str,
    layer: LayerKind,
    setting: LayerModeSetting,
) -> Result<(), CodedError> {
    if let Some(existing) = layers
        .iter_mut()
        .find(|l| l.pack_id == pack_id && l.setting.layer == layer)
    {
        validate_same_layer_setting(
            existing.setting.pack_mode,
            setting,
            "detection pack mode",
            layer,
        )?;
        existing.setting.pack_mode = Some(setting);
    } else {
        layers.push(ScopedDetectionLayer {
            pack_id: pack_id.to_owned(),
            setting: DetectionLayerSetting {
                layer,
                pack_mode: Some(setting),
                rule_modes: BTreeMap::new(),
            },
        });
    }
    Ok(())
}

pub(super) fn upsert_layer_rule_mode(
    layers: &mut Vec<ScopedDetectionLayer>,
    pack_id: &str,
    rule_id: &str,
    layer: LayerKind,
    setting: LayerModeSetting,
) -> Result<(), CodedError> {
    if let Some(existing) = layers
        .iter_mut()
        .find(|l| l.pack_id == pack_id && l.setting.layer == layer)
    {
        validate_same_layer_setting(
            existing.setting.rule_modes.get(rule_id).copied(),
            setting,
            "detection rule mode",
            layer,
        )?;
        existing
            .setting
            .rule_modes
            .insert(rule_id.to_owned(), setting);
    } else {
        let mut rule_modes = BTreeMap::new();
        rule_modes.insert(rule_id.to_owned(), setting);
        layers.push(ScopedDetectionLayer {
            pack_id: pack_id.to_owned(),
            setting: DetectionLayerSetting {
                layer,
                pack_mode: None,
                rule_modes,
            },
        });
    }
    Ok(())
}

pub(super) fn count_rule_hits_7d(
    hits: &[SimulatedDetectionRecord],
    org_id: &str,
    pack_id: &str,
    rule_id: &str,
    now: Timestamp,
) -> u64 {
    let window_secs = PROMOTION_WINDOW_DAYS.saturating_mul(SECS_PER_DAY);
    let cutoff = add_seconds(now, -window_secs);
    hits.iter()
        .filter(|h| {
            h.org_id == org_id
                && h.pack_id == pack_id
                && h.rule_id == rule_id
                && h.observed_at >= cutoff
                && h.observed_at <= now
        })
        .count()
        .try_into()
        .unwrap_or(u64::MAX)
}

pub(super) fn build_detection_rule_overviews(
    state: &DetectionPacksState,
    org_id: &str,
    pack_id: &str,
    now: Timestamp,
) -> Result<Vec<DetectionRuleOverview>, CodedError> {
    let pack = get_stored_pack(state, org_id, pack_id)?;
    let resolved = resolve_pack_modes(state, org_id, pack_id)?;
    let exp_map = state.experimental_hits.get(org_id);
    let mut out = Vec::with_capacity(pack.rules.len());
    for rule in &pack.rules {
        let effective_mode = effective_stored_rule_mode(rule, &resolved);
        let lock = resolved
            .rule_locks
            .get(&rule.rule_id)
            .copied()
            .unwrap_or(resolved.pack_lock);
        let would_have_fired_7d =
            count_rule_hits_7d(&state.simulated_hits, org_id, pack_id, &rule.rule_id, now);
        let experimental_hit_count = exp_map
            .and_then(|m| m.get(&rule.rule_id))
            .copied()
            .unwrap_or(0);
        let promotion_proposal = if effective_mode == Mode::Watch
            && would_have_fired_7d > 0
            && matches!(rule.status, SigmaStatus::Test | SigmaStatus::Stable)
        {
            Some(PromotionProposal {
                suggested_mode: Mode::Ask,
                would_have_fired_7d,
                summary: format!("would have fired {would_have_fired_7d} times in the last 7 days"),
            })
        } else {
            None
        };
        out.push(DetectionRuleOverview {
            pack_id: pack_id.to_owned(),
            rule_id: rule.rule_id.clone(),
            title: rule.title.clone(),
            status: rule.status,
            mode_default: rule.mode_default,
            pack_mode: resolved.pack_mode,
            effective_mode,
            lock,
            ceiling: rule.ceiling,
            would_have_fired_7d,
            experimental_hit_count,
            promotion_proposal,
        });
    }
    Ok(out)
}

pub(super) fn trim_simulated_hits(hits: &mut Vec<SimulatedDetectionRecord>) {
    let max_hits = server_operational_limits()
        .ok()
        .and_then(|cfg| usize::try_from(cfg.max_devices_default).ok())
        .unwrap_or(10_000);
    if hits.len() > max_hits {
        let drop_count = hits.len().saturating_sub(max_hits);
        hits.drain(..drop_count);
    }
}
