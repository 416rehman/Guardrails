// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Parses the `x_grdr.tunables` declarations of a detection rule (`D-54`).

use std::collections::BTreeSet;

use grdr_discover::yaml::YamlValue;

use crate::detect::suppression::detect_tuning_limits;
use crate::detect::tunables::{TunableDecl, TunableKind};
use crate::detect::types::{DetectError, SigmaRule};

/// Parses optional `x_grdr.tunables` declarations from a Sigma rule YAML mapping.
pub fn parse_x_grdr_tunables(raw: Option<&YamlValue>) -> Result<Vec<TunableDecl>, DetectError> {
    let Some(val) = raw else {
        return Ok(Vec::new());
    };
    let seq = val
        .as_seq()
        .ok_or_else(|| DetectError::InvalidRule("`x_grdr.tunables` must be a sequence".into()))?;
    let limits = detect_tuning_limits();
    let mut seen = BTreeSet::new();
    let mut out = Vec::with_capacity(seq.len());
    for entry in seq {
        let name = entry
            .get("name")
            .and_then(YamlValue::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty() && s.chars().count() <= limits.tunable_name_max_chars)
            .ok_or_else(|| {
                DetectError::InvalidRule("`x_grdr.tunables` entry missing valid `name`".into())
            })?
            .to_owned();
        if !seen.insert(name.clone()) {
            return Err(DetectError::InvalidRule(format!(
                "duplicate tunable name `{name}` in `x_grdr.tunables`"
            )));
        }
        let description = entry
            .get("description")
            .and_then(YamlValue::as_str)
            .map(str::trim)
            .unwrap_or("")
            .chars()
            .take(limits.tunable_description_max_chars)
            .collect::<String>();
        let kind_str = entry
            .get("type")
            .or_else(|| entry.get("kind"))
            .and_then(YamlValue::as_str)
            .ok_or_else(|| DetectError::InvalidRule(format!("tunable `{name}` missing `type`")))?;
        let kind = match kind_str.trim().to_ascii_lowercase().as_str() {
            "int" | "integer" => {
                let default = entry
                    .get("default")
                    .and_then(YamlValue::as_i64)
                    .ok_or_else(|| {
                        DetectError::InvalidRule(format!(
                            "integer tunable `{name}` missing default"
                        ))
                    })?;
                let min = entry.get("min").and_then(YamlValue::as_i64).unwrap_or(1);
                let cap = i64::try_from(limits.tunable_max_int_value).unwrap_or(i64::MAX);
                let max = entry
                    .get("max")
                    .and_then(YamlValue::as_i64)
                    .unwrap_or(cap)
                    .min(cap);
                if min > max || default < min || default > max {
                    return Err(DetectError::InvalidRule(format!(
                        "integer tunable `{name}` has invalid bounds {min}..={max} for default {default}"
                    )));
                }
                let higher_is_looser = entry
                    .get("higher_is_looser")
                    .and_then(YamlValue::as_bool)
                    .unwrap_or(true);
                TunableKind::Integer {
                    default,
                    min,
                    max,
                    higher_is_looser,
                }
            }
            "duration" | "duration_secs" => {
                let default_i = entry
                    .get("default")
                    .and_then(YamlValue::as_i64)
                    .ok_or_else(|| {
                        DetectError::InvalidRule(format!(
                            "duration tunable `{name}` missing default"
                        ))
                    })?;
                let default = u64::try_from(default_i).map_err(|_| {
                    DetectError::InvalidRule(format!("duration tunable `{name}` must be >= 0"))
                })?;
                let min = u64::try_from(entry.get("min").and_then(YamlValue::as_i64).unwrap_or(1))
                    .unwrap_or(1);
                let max = u64::try_from(entry.get("max").and_then(YamlValue::as_i64).unwrap_or(
                    i64::try_from(limits.tunable_max_duration_secs).unwrap_or(i64::MAX),
                ))
                .unwrap_or(limits.tunable_max_duration_secs)
                .min(limits.tunable_max_duration_secs);
                if min > max || default < min || default > max {
                    return Err(DetectError::InvalidRule(format!(
                        "duration tunable `{name}` has invalid bounds {min}..={max} for default {default}"
                    )));
                }
                let higher_is_looser = entry
                    .get("higher_is_looser")
                    .and_then(YamlValue::as_bool)
                    .unwrap_or(false);
                TunableKind::DurationSecs {
                    default,
                    min,
                    max,
                    higher_is_looser,
                }
            }
            "list" | "string_list" => {
                let default = match entry.get("default") {
                    None => Vec::new(),
                    Some(v) => v
                        .try_to_string_list()
                        .map_err(DetectError::InvalidTunable)?,
                };
                let max_items =
                    match entry.get("max_items") {
                        None => limits.tunable_max_list_items,
                        Some(v) => {
                            let raw_n = v.as_i64().ok_or_else(|| {
                                DetectError::InvalidRule(format!(
                                    "list tunable `{name}` has non-integer max_items"
                                ))
                            })?;
                            let n = usize::try_from(raw_n).ok().filter(|&n| n >= 1).ok_or_else(
                                || {
                                    DetectError::InvalidRule(format!(
                                        "list tunable `{name}` max_items must be >= 1"
                                    ))
                                },
                            )?;
                            if n > limits.tunable_max_list_items {
                                return Err(DetectError::InvalidRule(format!(
                                    "list tunable `{name}` max_items {n} exceeds limit {}",
                                    limits.tunable_max_list_items
                                )));
                            }
                            n
                        }
                    };
                if default.len() > max_items {
                    return Err(DetectError::InvalidRule(format!(
                        "list tunable `{name}` default exceeds max_items {max_items}"
                    )));
                }
                let mut clean_default = Vec::with_capacity(default.len());
                for item in default {
                    let trimmed = item.trim();
                    if trimmed.is_empty()
                        || trimmed.chars().count() > limits.tunable_item_max_chars
                        || trimmed.chars().any(char::is_control)
                    {
                        return Err(DetectError::InvalidRule(format!(
                            "list tunable `{name}` default contains invalid item"
                        )));
                    }
                    clean_default.push(trimmed.to_owned());
                }
                let default = clean_default;
                let field = entry
                    .get("field")
                    .and_then(YamlValue::as_str)
                    .map(|s| s.trim().to_owned())
                    .filter(|s| !s.is_empty());
                let addition_is_looser = entry
                    .get("addition_is_looser")
                    .and_then(YamlValue::as_bool)
                    .unwrap_or(true);
                TunableKind::List {
                    default,
                    field,
                    max_items,
                    addition_is_looser,
                }
            }
            other => {
                return Err(DetectError::InvalidRule(format!(
                    "unknown tunable type `{other}` on `{name}`"
                )));
            }
        };
        out.push(TunableDecl {
            name,
            description,
            kind,
        });
    }
    Ok(out)
}

/// Returns effective tunable declarations for a Sigma rule (explicit `x_grdr.tunables` plus implicit correlation bounds).
#[must_use]
pub fn sigma_rule_tunable_decls(rule: &SigmaRule) -> Vec<TunableDecl> {
    let mut decls = rule.tunables.clone();
    let limits = detect_tuning_limits();
    if let Some(corr) = &rule.correlation {
        if !decls.iter().any(|d| d.name == "threshold") {
            let max_i = i64::try_from(limits.tunable_max_int_value)
                .unwrap_or(i64::MAX)
                .max(1);
            let default_i = i64::from(corr.threshold).clamp(1, max_i);
            decls.push(TunableDecl {
                name: "threshold".into(),
                description: "Minimum matching events in window before correlation fires.".into(),
                kind: TunableKind::Integer {
                    default: default_i,
                    min: 1,
                    max: max_i,
                    higher_is_looser: true,
                },
            });
        }
        if !decls.iter().any(|d| d.name == "timespan_secs") {
            let max_d = limits.tunable_max_duration_secs.max(1);
            let default_d = corr.timespan_secs.clamp(1, max_d);
            decls.push(TunableDecl {
                name: "timespan_secs".into(),
                description: "Rolling correlation window length in seconds.".into(),
                kind: TunableKind::DurationSecs {
                    default: default_d,
                    min: 1,
                    max: max_d,
                    higher_is_looser: false,
                },
            });
        }
    }
    decls
}
