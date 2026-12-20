// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Typed detection and session rule tunables with layered inheritance and lock ceilings (`D-54`).

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use grdr_model::{ChangePolarity, LayerKind, LayerLock};

use crate::detect::suppression::detect_tuning_limits;
pub use crate::detect::tunables_parse::sigma_rule_tunable_decls;
use crate::detect::types::DetectError;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum TunableKind {
    Integer {
        default: i64,
        min: i64,
        max: i64,
        /// When true (for example `count_threshold`), raising the value fires less often (looser).
        higher_is_looser: bool,
    },
    DurationSecs {
        default: u64,
        min: u64,
        max: u64,
        /// When false (for example rolling `window_secs`), shortening the window fires less often (looser).
        higher_is_looser: bool,
    },
    List {
        default: Vec<String>,
        /// Optional event field name matched against this exclusion or watch list.
        #[serde(default)]
        field: Option<String>,
        max_items: usize,
        /// When true (exclusion list), adding entries loosens detection; when false, removing entries loosens detection.
        addition_is_looser: bool,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TunableDecl {
    pub name: String,
    pub description: String,
    pub kind: TunableKind,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "value", rename_all = "snake_case")]
pub enum TunableValue {
    Integer(i64),
    DurationSecs(u64),
    List(Vec<String>),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TunableSourceLayer {
    PackDefault,
    Layer(LayerKind),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TunableLayerOverride {
    pub org_id: String,
    pub rule_id: String,
    pub name: String,
    pub layer: LayerKind,
    #[serde(default)]
    pub scope_id: Option<String>,
    pub value: TunableValue,
    pub lock: LayerLock,
    #[serde(default)]
    pub updated_by: Option<String>,
    #[serde(default)]
    pub reason: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResolvedTunable {
    pub rule_id: String,
    pub rule_title: String,
    pub name: String,
    pub description: String,
    pub default_value: TunableValue,
    pub effective_value: TunableValue,
    pub overridden: bool,
    pub source_layer: TunableSourceLayer,
    pub scope_id: Option<String>,
    pub lock: LayerLock,
    pub min_bound: Option<i64>,
    pub max_bound: Option<i64>,
    pub polarity_vs_default: ChangePolarity,
}

impl TunableKind {
    #[must_use]
    pub fn default_value(&self) -> TunableValue {
        match self {
            Self::Integer { default, .. } => TunableValue::Integer(*default),
            Self::DurationSecs { default, .. } => TunableValue::DurationSecs(*default),
            Self::List { default, .. } => TunableValue::List(default.clone()),
        }
    }

    #[must_use]
    pub fn bounds(&self) -> (Option<i64>, Option<i64>) {
        match self {
            Self::Integer { min, max, .. } => (Some(*min), Some(*max)),
            Self::DurationSecs { min, max, .. } => {
                (i64::try_from(*min).ok(), i64::try_from(*max).ok())
            }
            Self::List { max_items, .. } => (Some(0), i64::try_from(*max_items).ok()),
        }
    }
}

impl TunableSourceLayer {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PackDefault => "pack_default",
            Self::Layer(LayerKind::Provider) => "provider",
            Self::Layer(LayerKind::Org) => "org",
            Self::Layer(LayerKind::Group) => "group",
            Self::Layer(LayerKind::Device) => "device",
            Self::Layer(LayerKind::User) => "user",
        }
    }
}

#[must_use]
pub fn parse_layer_kind(raw: &str) -> Option<LayerKind> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "provider" => Some(LayerKind::Provider),
        "org" | "organisation" | "organization" => Some(LayerKind::Org),
        "group" => Some(LayerKind::Group),
        "device" => Some(LayerKind::Device),
        "user" => Some(LayerKind::User),
        _ => None,
    }
}

#[must_use]
pub const fn polarity_label(polarity: ChangePolarity) -> &'static str {
    match polarity {
        ChangePolarity::Unchanged => "unchanged",
        ChangePolarity::Narrowing => "tighter",
        ChangePolarity::Widening => "looser",
    }
}

/// Validates a typed value against a tunable declaration and schema operational limits.
pub fn validate_tunable_value(
    decl: &TunableDecl,
    value: &TunableValue,
) -> Result<TunableValue, DetectError> {
    let limits = detect_tuning_limits();
    match (&decl.kind, value) {
        (TunableKind::Integer { min, max, .. }, TunableValue::Integer(v)) => {
            let cap = i64::try_from(limits.tunable_max_int_value).unwrap_or(i64::MAX);
            let upper = (*max).min(cap);
            if *v < *min || *v > upper {
                return Err(DetectError::InvalidTunable(format!(
                    "tunable `{}` integer {} outside allowed range {}..={}",
                    decl.name, v, min, upper
                )));
            }
            Ok(TunableValue::Integer(*v))
        }
        (TunableKind::DurationSecs { min, max, .. }, TunableValue::DurationSecs(v)) => {
            let upper = (*max).min(limits.tunable_max_duration_secs);
            if *v < *min || *v > upper {
                return Err(DetectError::InvalidTunable(format!(
                    "tunable `{}` duration {}s outside allowed range {}..={}s",
                    decl.name, v, min, upper
                )));
            }
            Ok(TunableValue::DurationSecs(*v))
        }
        (TunableKind::List { max_items, .. }, TunableValue::List(items)) => {
            let cap = (*max_items).min(limits.tunable_max_list_items);
            let mut normalized = Vec::new();
            let mut seen = BTreeSet::new();
            for raw in items {
                let item = raw.trim();
                if item.is_empty() {
                    continue;
                }
                if item.chars().any(char::is_control)
                    || item.chars().count() > limits.tunable_item_max_chars
                {
                    return Err(DetectError::InvalidTunable(format!(
                        "tunable `{}` list item invalid or exceeds {} chars",
                        decl.name, limits.tunable_item_max_chars
                    )));
                }
                if seen.insert(item.to_owned()) {
                    normalized.push(item.to_owned());
                }
            }
            if normalized.len() > cap {
                return Err(DetectError::InvalidTunable(format!(
                    "tunable `{}` has {} list items, exceeding cap {cap}",
                    decl.name,
                    normalized.len()
                )));
            }
            Ok(TunableValue::List(normalized))
        }
        _ => Err(DetectError::InvalidTunable(format!(
            "tunable `{}` value kind mismatch",
            decl.name
        ))),
    }
}

/// Computes whether `candidate` tightens (`Narrowing`), loosens (`Widening`), or matches `baseline`.
#[must_use]
pub fn tunable_polarity(
    decl: &TunableDecl,
    baseline: &TunableValue,
    candidate: &TunableValue,
) -> ChangePolarity {
    match (&decl.kind, baseline, candidate) {
        (
            TunableKind::Integer {
                higher_is_looser, ..
            },
            TunableValue::Integer(base),
            TunableValue::Integer(cand),
        ) => {
            if cand == base {
                ChangePolarity::Unchanged
            } else if (*cand > *base) == *higher_is_looser {
                ChangePolarity::Widening
            } else {
                ChangePolarity::Narrowing
            }
        }
        (
            TunableKind::DurationSecs {
                higher_is_looser, ..
            },
            TunableValue::DurationSecs(base),
            TunableValue::DurationSecs(cand),
        ) => {
            if cand == base {
                ChangePolarity::Unchanged
            } else if (*cand > *base) == *higher_is_looser {
                ChangePolarity::Widening
            } else {
                ChangePolarity::Narrowing
            }
        }
        (
            TunableKind::List {
                addition_is_looser, ..
            },
            TunableValue::List(base),
            TunableValue::List(cand),
        ) => {
            let base_set: BTreeSet<&str> = base.iter().map(String::as_str).collect();
            let cand_set: BTreeSet<&str> = cand.iter().map(String::as_str).collect();
            if base_set == cand_set {
                ChangePolarity::Unchanged
            } else if *addition_is_looser {
                if cand_set.is_subset(&base_set) {
                    ChangePolarity::Narrowing
                } else {
                    ChangePolarity::Widening
                }
            } else if base_set.is_subset(&cand_set) {
                ChangePolarity::Narrowing
            } else {
                ChangePolarity::Widening
            }
        }
        _ => ChangePolarity::Unchanged,
    }
}

/// Validates a new or updated layer override against declaration bounds and locked ancestor layers.
pub fn validate_tunable_override(
    decl: &TunableDecl,
    candidate: &TunableLayerOverride,
    existing_overrides: &[TunableLayerOverride],
    device_groups: &[String],
) -> Result<TunableLayerOverride, DetectError> {
    if candidate.org_id.trim().is_empty() || candidate.rule_id.trim().is_empty() {
        return Err(DetectError::InvalidTunable(
            "tunable override requires non-empty org_id and rule_id".into(),
        ));
    }
    let clean_scope = candidate
        .scope_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    match candidate.layer {
        LayerKind::Group | LayerKind::Device => {
            if clean_scope.is_none() {
                return Err(DetectError::InvalidTunable(format!(
                    "layer `{:?}` tunable override requires a non-empty scope_id",
                    candidate.layer
                )));
            }
        }
        LayerKind::User => {
            return Err(DetectError::InvalidTunable(
                "user-layer tunables are not supported until user identity is wired".into(),
            ));
        }
        LayerKind::Provider | LayerKind::Org => {}
    }
    let normalized_val = validate_tunable_value(decl, &candidate.value)?;

    for ancestor in existing_overrides {
        if ancestor.org_id != candidate.org_id
            || ancestor.rule_id != candidate.rule_id
            || ancestor.name != decl.name
            || ancestor.layer >= candidate.layer
            || ancestor.lock != LayerLock::Locked
        {
            continue;
        }
        let applies = match (ancestor.layer, candidate.layer) {
            (LayerKind::Provider | LayerKind::Org, _) => true,
            (LayerKind::Group, LayerKind::Device) => ancestor
                .scope_id
                .as_deref()
                .is_none_or(|gid| device_groups.iter().any(|g| g == gid)),
            (LayerKind::Group | LayerKind::Device, _) => {
                ancestor.scope_id.is_none() || ancestor.scope_id == clean_scope
            }
            (LayerKind::User, _) => false,
        };
        if applies
            && tunable_polarity(decl, &ancestor.value, &normalized_val) == ChangePolarity::Widening
        {
            return Err(DetectError::LockedTunableViolation(format!(
                "tunable `{}` on `{}` is locked at {:?}; lower layer {:?} cannot loosen it",
                decl.name, candidate.rule_id, ancestor.layer, candidate.layer
            )));
        }
    }

    Ok(TunableLayerOverride {
        org_id: candidate.org_id.trim().to_owned(),
        rule_id: candidate.rule_id.trim().to_owned(),
        name: decl.name.clone(),
        layer: candidate.layer,
        scope_id: clean_scope,
        value: normalized_val,
        lock: candidate.lock,
        updated_by: candidate.updated_by.clone(),
        reason: candidate.reason.clone(),
    })
}

fn override_applies_to_scope(
    ov: &TunableLayerOverride,
    org_id: &str,
    group_ids: &[String],
    device_id: Option<&str>,
) -> bool {
    if ov.org_id != org_id {
        return false;
    }
    match ov.layer {
        LayerKind::Provider | LayerKind::Org => true,
        LayerKind::Group => ov
            .scope_id
            .as_deref()
            .is_some_and(|gid| group_ids.iter().any(|g| g == gid)),
        LayerKind::Device => ov
            .scope_id
            .as_deref()
            .is_some_and(|did| device_id == Some(did)),
        LayerKind::User => false,
    }
}

/// Resolves all declared tunables for a rule in a specific `(org, groups, device)` scope.
/// Locked upper layers clamp lower-layer attempts to loosen so runtime evaluation fails closed.
#[must_use]
pub fn resolve_rule_tunables(
    rule_id: &str,
    rule_title: &str,
    decls: &[TunableDecl],
    overrides: &[TunableLayerOverride],
    org_id: &str,
    group_ids: &[String],
    device_id: Option<&str>,
) -> Vec<ResolvedTunable> {
    let mut out = Vec::with_capacity(decls.len());
    for decl in decls {
        let default_value = decl.kind.default_value();
        let mut effective_value = default_value.clone();
        let mut source_layer = TunableSourceLayer::PackDefault;
        let mut scope_id: Option<String> = None;
        let mut lock = LayerLock::Default;
        let mut locked_ceiling: Option<TunableValue> = None;

        let mut by_layer: BTreeMap<LayerKind, Vec<&TunableLayerOverride>> = BTreeMap::new();
        for ov in overrides {
            if ov.rule_id == rule_id
                && ov.name == decl.name
                && override_applies_to_scope(ov, org_id, group_ids, device_id)
            {
                by_layer.entry(ov.layer).or_default().push(ov);
            }
        }

        for (layer, candidates) in by_layer {
            // Select the tightest value and track the tightest locked ceiling across all siblings.
            let mut chosen: Option<(&TunableLayerOverride, TunableValue)> = None;
            let mut layer_locked: Option<TunableValue> = None;
            for cand in candidates {
                let Ok(valid_val) = validate_tunable_value(decl, &cand.value) else {
                    continue;
                };
                if let Some(ceiling) = &locked_ceiling
                    && tunable_polarity(decl, ceiling, &valid_val) == ChangePolarity::Widening
                {
                    continue;
                }
                if cand.lock == LayerLock::Locked {
                    let tighter_lock = match &layer_locked {
                        None => true,
                        Some(cur) => {
                            tunable_polarity(decl, cur, &valid_val) == ChangePolarity::Narrowing
                        }
                    };
                    if tighter_lock {
                        layer_locked = Some(valid_val.clone());
                    }
                }
                let replace = match &chosen {
                    None => true,
                    Some((_, cur_val)) => {
                        tunable_polarity(decl, cur_val, &valid_val) == ChangePolarity::Narrowing
                    }
                };
                if replace {
                    chosen = Some((cand, valid_val));
                }
            }
            if let Some((ov, val)) = chosen {
                effective_value = val;
                source_layer = TunableSourceLayer::Layer(layer);
                scope_id = ov.scope_id.clone();
            }
            if let Some(ceil) = layer_locked {
                lock = LayerLock::Locked;
                locked_ceiling = Some(ceil);
            }
        }

        let (min_bound, max_bound) = decl.kind.bounds();
        let polarity_vs_default = tunable_polarity(decl, &default_value, &effective_value);
        let overridden = effective_value != default_value;
        out.push(ResolvedTunable {
            rule_id: rule_id.to_owned(),
            rule_title: rule_title.to_owned(),
            name: decl.name.clone(),
            description: decl.description.clone(),
            default_value,
            effective_value,
            overridden,
            source_layer,
            scope_id,
            lock,
            min_bound,
            max_bound,
            polarity_vs_default,
        });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::detect::types::{CODE_DETECT_INVALID_TUNABLE, CODE_DETECT_LOCKED_TUNABLE};
    use grdr_model::CodedError;

    fn count_decl() -> TunableDecl {
        TunableDecl {
            name: "count_threshold".into(),
            description: "Bulk write threshold.".into(),
            kind: TunableKind::Integer {
                default: 200,
                min: 1,
                max: 10_000,
                higher_is_looser: true,
            },
        }
    }

    #[test]
    fn group_override_applies_only_to_matching_group_and_shows_diff() {
        let decl = count_decl();
        let overrides = vec![TunableLayerOverride {
            org_id: "org-1".into(),
            rule_id: "grdr.destructive.mass-change".into(),
            name: "count_threshold".into(),
            layer: LayerKind::Group,
            scope_id: Some("group-ml".into()),
            value: TunableValue::Integer(400),
            lock: LayerLock::Default,
            updated_by: Some("admin".into()),
            reason: Some("large model codegen".into()),
        }];

        let ml_resolved = resolve_rule_tunables(
            "grdr.destructive.mass-change",
            "Mass change",
            std::slice::from_ref(&decl),
            &overrides,
            "org-1",
            &["group-ml".into()],
            Some("dev-1"),
        );
        assert_eq!(ml_resolved[0].effective_value, TunableValue::Integer(400));
        assert!(ml_resolved[0].overridden);
        assert_eq!(
            ml_resolved[0].source_layer,
            TunableSourceLayer::Layer(LayerKind::Group)
        );
        assert_eq!(ml_resolved[0].polarity_vs_default, ChangePolarity::Widening);

        let other_resolved = resolve_rule_tunables(
            "grdr.destructive.mass-change",
            "Mass change",
            &[decl],
            &overrides,
            "org-1",
            &["group-core".into()],
            Some("dev-2"),
        );
        assert_eq!(
            other_resolved[0].effective_value,
            TunableValue::Integer(200)
        );
        assert!(!other_resolved[0].overridden);
        assert_eq!(
            other_resolved[0].source_layer,
            TunableSourceLayer::PackDefault
        );
    }

    #[test]
    fn locked_org_tunable_refuses_loosening_at_group_but_allows_tightening() {
        let decl = count_decl();
        let existing = vec![TunableLayerOverride {
            org_id: "org-1".into(),
            rule_id: "grdr.destructive.mass-change".into(),
            name: "count_threshold".into(),
            layer: LayerKind::Org,
            scope_id: None,
            value: TunableValue::Integer(200),
            lock: LayerLock::Locked,
            updated_by: Some("secops".into()),
            reason: Some("org ceiling".into()),
        }];

        let loosen = TunableLayerOverride {
            org_id: "org-1".into(),
            rule_id: "grdr.destructive.mass-change".into(),
            name: "count_threshold".into(),
            layer: LayerKind::Group,
            scope_id: Some("group-ml".into()),
            value: TunableValue::Integer(400),
            lock: LayerLock::Default,
            updated_by: Some("team-lead".into()),
            reason: Some("attempt to raise".into()),
        };
        let err = validate_tunable_override(&decl, &loosen, &existing, &[]).unwrap_err();
        assert_eq!(CodedError::from(err).code, CODE_DETECT_LOCKED_TUNABLE);

        let tighten = TunableLayerOverride {
            value: TunableValue::Integer(100),
            ..loosen
        };
        assert!(validate_tunable_override(&decl, &tighten, &existing, &[]).is_ok());

        let out_of_bounds = TunableLayerOverride {
            value: TunableValue::Integer(999_999),
            ..tighten
        };
        let bound_err = validate_tunable_override(&decl, &out_of_bounds, &[], &[]).unwrap_err();
        assert_eq!(
            CodedError::from(bound_err).code,
            CODE_DETECT_INVALID_TUNABLE
        );

        let group_lock = vec![TunableLayerOverride {
            org_id: "org-1".into(),
            rule_id: "grdr.destructive.mass-change".into(),
            name: "count_threshold".into(),
            layer: LayerKind::Group,
            scope_id: Some("group-prod".into()),
            value: TunableValue::Integer(120),
            lock: LayerLock::Locked,
            updated_by: Some("secops".into()),
            reason: None,
        }];
        let dev_loosen = TunableLayerOverride {
            org_id: "org-1".into(),
            rule_id: "grdr.destructive.mass-change".into(),
            name: "count_threshold".into(),
            layer: LayerKind::Device,
            scope_id: Some("dev-1".into()),
            value: TunableValue::Integer(300),
            lock: LayerLock::Default,
            updated_by: Some("owner".into()),
            reason: None,
        };
        let err =
            validate_tunable_override(&decl, &dev_loosen, &group_lock, &["group-prod".into()])
                .unwrap_err();
        assert_eq!(CodedError::from(err).code, CODE_DETECT_LOCKED_TUNABLE);

        let user_ov = TunableLayerOverride {
            layer: LayerKind::User,
            scope_id: Some("u-1".into()),
            ..dev_loosen
        };
        assert_eq!(
            CodedError::from(validate_tunable_override(&decl, &user_ov, &[], &[]).unwrap_err())
                .code,
            CODE_DETECT_INVALID_TUNABLE
        );

        let sibling_overrides = vec![
            TunableLayerOverride {
                org_id: "org-1".into(),
                rule_id: "grdr.destructive.mass-change".into(),
                name: "count_threshold".into(),
                layer: LayerKind::Group,
                scope_id: Some("group-a".into()),
                value: TunableValue::Integer(80),
                lock: LayerLock::Default,
                updated_by: None,
                reason: None,
            },
            TunableLayerOverride {
                org_id: "org-1".into(),
                rule_id: "grdr.destructive.mass-change".into(),
                name: "count_threshold".into(),
                layer: LayerKind::Group,
                scope_id: Some("group-b".into()),
                value: TunableValue::Integer(100),
                lock: LayerLock::Locked,
                updated_by: None,
                reason: None,
            },
            TunableLayerOverride {
                org_id: "org-1".into(),
                rule_id: "grdr.destructive.mass-change".into(),
                name: "count_threshold".into(),
                layer: LayerKind::Device,
                scope_id: Some("dev-1".into()),
                value: TunableValue::Integer(150),
                lock: LayerLock::Default,
                updated_by: None,
                reason: None,
            },
        ];
        let resolved = resolve_rule_tunables(
            "grdr.destructive.mass-change",
            "Mass change",
            std::slice::from_ref(&decl),
            &sibling_overrides,
            "org-1",
            &["group-a".into(), "group-b".into()],
            Some("dev-1"),
        );
        assert_eq!(resolved[0].effective_value, TunableValue::Integer(80));
        assert_eq!(resolved[0].lock, LayerLock::Locked);
    }
}
