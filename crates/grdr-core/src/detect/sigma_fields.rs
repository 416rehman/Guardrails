// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Scalar, correlation, modifier, and enum field parsers for Sigma rules (`D-09`).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::OnceLock;

use grdr_model::{FindingClass, MAX_OTHER_LABEL_CHARS, Mode};

use crate::detect::types::{
    CorrelationKind, CorrelationSpec, DeploymentScope, DetectError, FindingCeiling, RuleOrigin,
    SigmaModifier, SigmaStatus,
};
use grdr_discover::yaml::{YamlValue, parse_yaml};

const MAX_RULE_TIMESPAN_SECS: u64 = 7 * 86_400;
const MAX_SETS_LABELS_PER_RULE: usize = 8;
const EMBEDDED_SESSION_LABEL_SCOPES_YAML: &str =
    include_str!("../../../../packs/rules/session-label-scopes.yaml");

pub(super) fn parse_correlation(
    corr: &YamlValue,
    fallback_tf: Option<&str>,
) -> Result<CorrelationSpec, DetectError> {
    let kind_raw = corr
        .get("type")
        .and_then(YamlValue::as_str)
        .ok_or_else(|| DetectError::InvalidRule("correlation missing `type`".into()))?;
    let kind = match kind_raw {
        "event_count" => CorrelationKind::EventCount,
        "value_count" => CorrelationKind::ValueCount,
        "temporal" => CorrelationKind::Temporal,
        "temporal_ordered" => CorrelationKind::TemporalOrdered,
        other => {
            return Err(DetectError::InvalidRule(format!(
                "unsupported correlation type `{other}`"
            )));
        }
    };
    let tf_str = corr
        .get("timespan")
        .and_then(YamlValue::as_str)
        .or(fallback_tf)
        .unwrap_or("5m");
    let timespan_secs = parse_timespan_secs(tf_str)?;
    let threshold = match corr
        .get("condition")
        .and_then(|c| c.get("gte"))
        .or_else(|| corr.get("gte"))
    {
        None => 1,
        Some(v) => {
            let n = v.as_i64().ok_or_else(|| {
                DetectError::InvalidRule("correlation `gte` must be integer".into())
            })?;
            let t = u32::try_from(n)
                .map_err(|_| DetectError::InvalidRule(format!("invalid threshold `{n}`")))?;
            if t == 0 {
                return Err(DetectError::InvalidRule(
                    "correlation `gte` threshold must be >= 1".into(),
                ));
            }
            t
        }
    };
    let distinct_field = corr
        .get("condition")
        .and_then(|c| c.get("distinct_field"))
        .and_then(YamlValue::as_str)
        .map(str::to_owned);
    let distinct_threshold = match corr.get("condition").and_then(|c| c.get("distinct_gte")) {
        None => 0,
        Some(v) => {
            let n = v.as_i64().ok_or_else(|| {
                DetectError::InvalidRule("correlation `distinct_gte` must be integer".into())
            })?;
            let dt = u32::try_from(n)
                .map_err(|_| DetectError::InvalidRule(format!("invalid `distinct_gte` `{n}`")))?;
            if dt == 0 {
                return Err(DetectError::InvalidRule(
                    "correlation `distinct_gte` must be >= 1".into(),
                ));
            }
            dt
        }
    };
    let scope = corr
        .get("scope")
        .map(|v| opt_str_field(v, "correlation.scope"))
        .transpose()?
        .map(parse_scope_str)
        .transpose()?;
    let rules = corr
        .get("rules")
        .map(YamlValue::to_string_list)
        .unwrap_or_default();
    if matches!(
        kind,
        CorrelationKind::Temporal | CorrelationKind::TemporalOrdered
    ) && rules.is_empty()
    {
        return Err(DetectError::InvalidRule(
            "temporal correlation rule requires non-empty `rules` list".into(),
        ));
    }
    let count_field = corr
        .get("condition")
        .and_then(|c| c.get("field"))
        .and_then(YamlValue::as_str)
        .map(str::to_owned);
    if kind == CorrelationKind::ValueCount
        && count_field.as_deref().is_none_or(|f| f.trim().is_empty())
    {
        return Err(DetectError::InvalidRule(
            "value_count correlation rule requires non-empty `condition.field`".into(),
        ));
    }
    if distinct_threshold > 0
        && distinct_field
            .as_deref()
            .is_none_or(|f| f.trim().is_empty())
    {
        return Err(DetectError::InvalidRule(
            "correlation `distinct_gte` requires non-empty `condition.distinct_field`".into(),
        ));
    }
    Ok(CorrelationSpec {
        kind,
        group_by: corr
            .get("group-by")
            .or_else(|| corr.get("group_by"))
            .map(YamlValue::to_string_list)
            .unwrap_or_default(),
        timespan_secs,
        threshold,
        count_field,
        distinct_field,
        distinct_threshold,
        rules,
        scope,
    })
}

fn parse_timespan_secs(raw: &str) -> Result<u64, DetectError> {
    let t = raw.trim();
    let secs = if let Some(s) = t.strip_suffix('s') {
        s.trim()
            .parse::<u64>()
            .map_err(|_| DetectError::InvalidRule(format!("bad timespan `{raw}`")))?
    } else if let Some(m) = t.strip_suffix('m') {
        m.trim()
            .parse::<u64>()
            .map(|v| v.saturating_mul(60))
            .map_err(|_| DetectError::InvalidRule(format!("bad timespan `{raw}`")))?
    } else if let Some(h) = t.strip_suffix('h') {
        h.trim()
            .parse::<u64>()
            .map(|v| v.saturating_mul(3600))
            .map_err(|_| DetectError::InvalidRule(format!("bad timespan `{raw}`")))?
    } else {
        t.parse::<u64>()
            .map_err(|_| DetectError::InvalidRule(format!("bad timespan `{raw}`")))?
    };
    if secs == 0 || secs > MAX_RULE_TIMESPAN_SECS {
        return Err(DetectError::InvalidRule(format!(
            "correlation timespan `{raw}` must be within 1s..=7d"
        )));
    }
    Ok(secs)
}

pub(super) fn parse_modifier(raw: &str) -> Result<SigmaModifier, DetectError> {
    match raw.to_ascii_lowercase().as_str() {
        "contains" => Ok(SigmaModifier::Contains),
        "startswith" => Ok(SigmaModifier::StartsWith),
        "endswith" => Ok(SigmaModifier::EndsWith),
        "re" => Ok(SigmaModifier::Re),
        "cidr" => Ok(SigmaModifier::Cidr),
        "exists" => Ok(SigmaModifier::Exists),
        "expand" => Ok(SigmaModifier::Expand),
        "all" => Ok(SigmaModifier::All),
        other => Err(DetectError::InvalidRule(format!(
            "unsupported Sigma modifier `{other}`"
        ))),
    }
}

pub(super) fn req_str(val: &YamlValue, key: &str) -> Result<String, DetectError> {
    val.get(key)
        .and_then(YamlValue::as_str)
        .map(str::to_owned)
        .ok_or_else(|| DetectError::InvalidRule(format!("missing string field `{key}`")))
}

pub(super) fn opt_str_field<'a>(val: &'a YamlValue, name: &str) -> Result<&'a str, DetectError> {
    val.as_str()
        .ok_or_else(|| DetectError::InvalidRule(format!("`{name}` must be a string")))
}

pub(super) fn parse_status(raw: &str) -> Result<SigmaStatus, DetectError> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "stable" => Ok(SigmaStatus::Stable),
        "test" => Ok(SigmaStatus::Test),
        "deprecated" => Ok(SigmaStatus::Deprecated),
        "experimental" => Ok(SigmaStatus::Experimental),
        other => Err(DetectError::InvalidRule(format!(
            "unknown Sigma status `{other}`"
        ))),
    }
}

pub(super) fn parse_origin(raw: &str) -> Result<RuleOrigin, DetectError> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "community" => Ok(RuleOrigin::Community),
        "organisation" | "organization" => Ok(RuleOrigin::Organisation),
        "project" => Ok(RuleOrigin::Project),
        "official" => Ok(RuleOrigin::Official),
        other => Err(DetectError::InvalidRule(format!(
            "unknown Sigma origin `{other}`"
        ))),
    }
}

pub(super) fn parse_finding_class(raw: &str) -> Result<FindingClass, DetectError> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "tamper" => Ok(FindingClass::Tamper),
        "policy-violation" | "policy_violation" => Ok(FindingClass::PolicyViolation),
        "overeager" => Ok(FindingClass::Overeager),
        "coverage-gap" | "coverage_gap" => Ok(FindingClass::CoverageGap),
        "threat" => Ok(FindingClass::Threat),
        "other" => Ok(FindingClass::Other),
        other => Err(DetectError::InvalidRule(format!(
            "unknown finding_class `{other}`"
        ))),
    }
}

pub(super) fn parse_ceiling(raw: &str) -> Result<FindingCeiling, DetectError> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "record" => Ok(FindingCeiling::Record),
        "notify" => Ok(FindingCeiling::Notify),
        "contain" => Ok(FindingCeiling::Contain),
        "remediate" => Ok(FindingCeiling::Remediate),
        other => Err(DetectError::InvalidRule(format!(
            "unknown x_grdr.ceiling `{other}`"
        ))),
    }
}

pub(super) fn parse_scope_str(raw: &str) -> Result<DeploymentScope, DetectError> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "device" => Ok(DeploymentScope::Device),
        "server" => Ok(DeploymentScope::Server),
        "any" => Ok(DeploymentScope::Any),
        other => Err(DetectError::InvalidRule(format!("unknown scope `{other}`"))),
    }
}

/// Parses typed `x_grdr.mode_default` (`Off`, `Watch`, `Ask`, `Block`, or `none`).
/// Signed shipped catalog rules may also use `"built-in"` or `"<policy> (Off|Watch|Ask|Block)"`.
pub(super) fn parse_mode_default(
    raw: &str,
    allow_signed_label: bool,
) -> Result<Option<Mode>, DetectError> {
    let normalized = raw.trim().to_ascii_lowercase();
    match normalized.as_str() {
        "off" => return Ok(Some(Mode::Off)),
        "watch" => return Ok(Some(Mode::Watch)),
        "ask" => return Ok(Some(Mode::Ask)),
        "block" => return Ok(Some(Mode::Block)),
        "none" => return Ok(None),
        _ => {}
    }
    if allow_signed_label {
        if normalized == "built-in" {
            return Ok(None);
        }
        for (suffix, mode) in [
            (" (off)", Mode::Off),
            (" (watch)", Mode::Watch),
            (" (ask)", Mode::Ask),
            (" (block)", Mode::Block),
        ] {
            if normalized.ends_with(suffix) {
                return Ok(Some(mode));
            }
        }
    }
    Err(DetectError::InvalidRule(format!(
        "invalid `x_grdr.mode_default` `{}` (expected Off, Watch, Ask, Block, or none)",
        raw.trim()
    )))
}

pub(super) fn parse_sets_labels(x_grdr: &YamlValue) -> Result<Vec<String>, DetectError> {
    let Some(val) = x_grdr.get("sets_labels") else {
        return Ok(Vec::new());
    };
    let raw = val.try_to_string_list().map_err(DetectError::InvalidRule)?;
    if raw.len() > MAX_SETS_LABELS_PER_RULE {
        return Err(DetectError::InvalidRule(format!(
            "`x_grdr.sets_labels` exceeds {MAX_SETS_LABELS_PER_RULE} entries"
        )));
    }
    let allowlist = detection_settable_labels()?;
    let mut out = Vec::with_capacity(raw.len());
    for item in raw {
        let norm = item.trim().to_lowercase().replace('_', "-");
        if is_forbidden_label(&norm) {
            return Err(DetectError::InvalidRule(format!(
                "invalid `x_grdr.sets_labels` entry `{item}`"
            )));
        }
        if !allowlist.contains_key(&norm) {
            return Err(DetectError::InvalidRule(format!(
                "`x_grdr.sets_labels` entry `{norm}` is not allowlisted in session-label-scopes.yaml"
            )));
        }
        if !out.contains(&norm) {
            out.push(norm);
        }
    }
    Ok(out)
}

pub(super) fn label_allows_watch(label: &str) -> bool {
    let norm = label.trim().to_lowercase().replace('_', "-");
    detection_settable_labels()
        .ok()
        .and_then(|map| map.get(&norm).copied())
        .unwrap_or(false)
}

fn detection_settable_labels() -> Result<&'static BTreeMap<String, bool>, DetectError> {
    static CACHE: OnceLock<Result<BTreeMap<String, bool>, String>> = OnceLock::new();
    CACHE
        .get_or_init(|| parse_detection_settable_labels_yaml(EMBEDDED_SESSION_LABEL_SCOPES_YAML))
        .as_ref()
        .map_err(|msg| DetectError::InvalidRule(msg.clone()))
}

fn is_forbidden_label(norm: &str) -> bool {
    norm.is_empty()
        || norm.chars().count() > MAX_OTHER_LABEL_CHARS
        || norm.chars().any(|c| c.is_control() || c.is_whitespace())
        || norm.starts_with("session:")
        || norm.starts_with("advisory.")
        || norm.starts_with("model.")
        || norm == "injection-suspected"
}

fn parse_detection_settable_labels_yaml(raw_yaml: &str) -> Result<BTreeMap<String, bool>, String> {
    let doc =
        parse_yaml(raw_yaml).map_err(|e| format!("invalid session-label-scopes YAML: {e}"))?;
    let format = doc
        .get("format")
        .and_then(YamlValue::as_str)
        .ok_or_else(|| "session-label-scopes YAML missing `format`".to_owned())?;
    if format.trim() != "grdr.session-label-scopes.v1" {
        return Err(format!(
            "unsupported session-label-scopes format `{format}`"
        ));
    }
    let labels_map = doc
        .get("labels")
        .and_then(YamlValue::as_map)
        .ok_or_else(|| "session-label-scopes YAML missing `labels` map".to_owned())?;
    let declared_labels: BTreeSet<String> = labels_map
        .keys()
        .map(|k| k.trim().to_lowercase().replace('_', "-"))
        .collect();
    let mut out = BTreeMap::new();
    let Some(settable) = doc
        .get("detection_settable_labels")
        .and_then(YamlValue::as_map)
    else {
        return Ok(out);
    };
    for (raw_key, spec) in settable {
        let key = raw_key.trim().to_lowercase().replace('_', "-");
        if is_forbidden_label(&key) {
            return Err(format!(
                "detection_settable_labels key `{key}` is forbidden"
            ));
        }
        if !declared_labels.contains(&key) {
            return Err(format!(
                "detection_settable_labels key `{key}` missing from `labels` map"
            ));
        }
        let allow_in_watch = spec
            .get("allow_in_watch")
            .and_then(YamlValue::as_bool)
            .ok_or_else(|| {
                format!("detection_settable_labels `{key}` requires boolean `allow_in_watch`")
            })?;
        out.insert(key, allow_in_watch);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::parse_detection_settable_labels_yaml;

    #[test]
    fn rejects_forbidden_labels_and_non_bool_allow_in_watch() {
        let forbidden = "\
format: grdr.session-label-scopes.v1
labels:
  session:frozen: session
detection_settable_labels:
  session:frozen:
    allow_in_watch: false
";
        assert!(parse_detection_settable_labels_yaml(forbidden).is_err());

        let non_bool = "\
format: grdr.session-label-scopes.v1
labels:
  workspace-poisoned: lineage
detection_settable_labels:
  workspace-poisoned:
    allow_in_watch: \"yes\"
";
        assert!(parse_detection_settable_labels_yaml(non_bool).is_err());

        let missing = "\
format: grdr.session-label-scopes.v1
labels:
  workspace-poisoned: lineage
detection_settable_labels:
  workspace-poisoned: {}
";
        assert!(parse_detection_settable_labels_yaml(missing).is_err());
    }
}
