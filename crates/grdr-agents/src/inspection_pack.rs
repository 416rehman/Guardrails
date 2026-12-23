// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! The artifact-inspection pack (`docs/design/05` section 6, `P14`): what makes a skill, rule,
//! plugin or command risky is data in a signed pack, never a list in code. This module reads the
//! pack; `inspection_engine` runs it over an artifact's files.

use std::collections::{BTreeMap, BTreeSet};
use std::ops::RangeInclusive;
use std::sync::OnceLock;

use grdr_discover::yaml::{YamlValue, parse_yaml};
use grdr_model::{
    CodedError, FindingSeverity, validate_risk_signal_id, validate_risk_signal_message,
};
use grdr_schema::limits::load_embedded_limits;

const EMBEDDED_RULES_YAML: &str =
    include_str!("../../../packs/artifact-inspection/rules/inspection.yaml");
const PACK_FORMAT: &str = "grdr.artifact-inspection.v1";
const BYTES_PER_KIB: usize = 1024;
const BYTES_PER_MIB: u64 = 1_048_576;
const CODE_PACK_INVALID: &str = "GRDR-AGENTS-0010";
const NEXT_STEP: &str =
    "Fix packs/artifact-inspection/rules/inspection.yaml, or install a correctly signed copy.";
const TOP_KEYS: [&str; 4] = ["format", "pack_id", "bounds", "rules"];
const BOUND_KEYS: [&str; 2] = ["max_artifact_bytes", "max_artifact_files"];
const RULE_KEYS: [&str; 4] = ["id", "severity", "message", "match"];
const FRONT_MATTER_KEYS: [&str; 2] = ["keys", "values"];
const CODE_POINT_PREFIX: &str = "U+";

/// The pack identity every loader checks a signature against.
pub const INSPECTION_PACK_ID: &str = "grdr.artifact-inspection";

static EMBEDDED_PACK: OnceLock<Result<InspectionPack, CodedError>> = OnceLock::new();

/// How much of an artifact the scan reads before it stops and reports a partial digest.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InspectionBounds {
    pub max_artifact_bytes: u64,
    pub max_artifact_files: usize,
}

/// One way a rule recognises a file. A rule fires when any of its matchers fires on any file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Matcher {
    Extensions(Vec<String>),
    Prefix {
        extensionless_only: bool,
        prefixes: Vec<Vec<u8>>,
    },
    TextPrefixes(Vec<String>),
    TextContains(Vec<String>),
    FenceLabels(Vec<String>),
    FrontMatter {
        keys: Vec<String>,
        values: Vec<String>,
    },
    CodePoints(Vec<RangeInclusive<char>>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InspectionRule {
    pub id: String,
    pub severity: FindingSeverity,
    pub message: String,
    pub(crate) matchers: Vec<Matcher>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InspectionPack {
    pub bounds: InspectionBounds,
    pub rules: Vec<InspectionRule>,
    /// The front matter keys any rule reads, so the engine parses only those entries.
    pub(crate) front_matter_keys: BTreeSet<String>,
}

impl InspectionPack {
    /// The pack built into this release.
    pub fn embedded() -> Result<&'static Self, CodedError> {
        EMBEDDED_PACK
            .get_or_init(|| Self::parse(EMBEDDED_RULES_YAML))
            .as_ref()
            .map_err(Clone::clone)
    }

    /// Reads a pack from its rules file. The caller has already verified the file's signature
    /// when it came from outside this build.
    pub fn parse(yaml: &str) -> Result<Self, CodedError> {
        Self::read(yaml).map_err(|detail| {
            CodedError::new(
                CODE_PACK_INVALID,
                format!("artifact-inspection pack refused: {detail}"),
                NEXT_STEP,
            )
        })
    }

    fn read(yaml: &str) -> Result<Self, String> {
        let all_limits = load_embedded_limits().map_err(|e| e.to_string())?;
        let limits = all_limits.packs;
        let max_rules = usize::try_from(all_limits.model.max_repeated_items.artifact_risk_signals)
            .map_err(|_| "model.max_repeated_items.artifact_risk_signals overflows")?;
        let max_message_chars = all_limits.endpoint.enrolment.server_text_max_chars;
        let max_bytes = usize::try_from(limits.artifact_inspection_max_kb)
            .ok()
            .and_then(|kib| kib.checked_mul(BYTES_PER_KIB))
            .ok_or("packs.artifact_inspection_max_kb overflows")?;
        if yaml.len() > max_bytes {
            return Err(format!(
                "rules file exceeds packs.artifact_inspection_max_kb ({max_bytes} bytes)"
            ));
        }
        let root = parse_yaml(yaml).map_err(|e| e.to_string())?;
        let top = known_keys(&root, &TOP_KEYS, "pack")?;
        require_str(top, "format", PACK_FORMAT)?;
        require_str(top, "pack_id", INSPECTION_PACK_ID)?;
        let ceiling_bytes = u64::from(limits.artifact_scan_max_mb).saturating_mul(BYTES_PER_MIB);
        let bounds = parse_bounds(
            top.get("bounds"),
            ceiling_bytes,
            u64::from(limits.artifact_scan_max_files),
        )?;
        let rules = parse_rules(top.get("rules"), max_rules, max_message_chars)?;
        let front_matter_keys = rules
            .iter()
            .flat_map(|rule| &rule.matchers)
            .filter_map(|matcher| match matcher {
                Matcher::FrontMatter { keys, .. } => Some(keys),
                _ => None,
            })
            .flatten()
            .cloned()
            .collect();
        Ok(Self {
            bounds,
            rules,
            front_matter_keys,
        })
    }
}

fn parse_bounds(
    value: Option<&YamlValue>,
    ceiling_bytes: u64,
    ceiling_files: u64,
) -> Result<InspectionBounds, String> {
    let map = known_keys(value.ok_or("pack has no `bounds`")?, &BOUND_KEYS, "bounds")?;
    let bounded = |key: &str, ceiling: u64| -> Result<u64, String> {
        map.get(key)
            .and_then(YamlValue::as_i64)
            .and_then(|v| u64::try_from(v).ok())
            .filter(|v| (1..=ceiling).contains(v))
            .ok_or_else(|| format!("`bounds.{key}` must be from 1 to {ceiling}"))
    };
    Ok(InspectionBounds {
        max_artifact_bytes: bounded("max_artifact_bytes", ceiling_bytes)?,
        max_artifact_files: usize::try_from(bounded("max_artifact_files", ceiling_files)?)
            .map_err(|_| "`bounds.max_artifact_files` overflows".to_owned())?,
    })
}

fn parse_rules(
    value: Option<&YamlValue>,
    max_rules: usize,
    max_message_chars: usize,
) -> Result<Vec<InspectionRule>, String> {
    let seq = value
        .and_then(YamlValue::as_seq)
        .filter(|seq| !seq.is_empty())
        .ok_or("pack needs a non-empty `rules` list")?;
    if seq.len() > max_rules {
        return Err(format!(
            "pack defines {} rules, exceeding model.max_repeated_items.artifact_risk_signals ({max_rules})",
            seq.len()
        ));
    }
    let mut rules: Vec<InspectionRule> = Vec::with_capacity(seq.len());
    for item in seq {
        let rule = parse_rule(item, max_message_chars)?;
        if rules.iter().any(|seen| seen.id == rule.id) {
            return Err(format!("rule id `{}` appears twice", rule.id));
        }
        rules.push(rule);
    }
    Ok(rules)
}

fn parse_rule(item: &YamlValue, max_message_chars: usize) -> Result<InspectionRule, String> {
    let map = known_keys(item, &RULE_KEYS, "rule")?;
    let text = |key: &str| {
        map.get(key)
            .and_then(YamlValue::as_str)
            .map(str::to_owned)
            .ok_or_else(|| format!("rule needs a plain-text `{key}`"))
    };
    let id = text("id")?;
    validate_risk_signal_id(&id)?;
    let severity = match text("severity")?.as_str() {
        "low" => FindingSeverity::Low,
        "medium" => FindingSeverity::Medium,
        "high" => FindingSeverity::High,
        "critical" => FindingSeverity::Critical,
        other => return Err(format!("rule `{id}` has unknown severity `{other}`")),
    };
    let message = text("message")?;
    validate_risk_signal_message(&message, max_message_chars)
        .map_err(|e| format!("rule `{id}`: {e}"))?;
    let matchers = map
        .get("match")
        .and_then(YamlValue::as_seq)
        .filter(|seq| !seq.is_empty())
        .ok_or_else(|| format!("rule `{id}` needs a non-empty `match` list"))?
        .iter()
        .map(parse_matcher)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("rule `{id}`: {e}"))?;
    Ok(InspectionRule {
        id,
        severity,
        message,
        matchers,
    })
}

fn parse_matcher(item: &YamlValue) -> Result<Matcher, String> {
    let map = item.as_map().ok_or("a matcher must be a map")?;
    let strings = |key: &str| -> Result<Vec<String>, String> {
        let list = map
            .get(key)
            .ok_or_else(|| format!("matcher `{key}` needs a non-empty list of text"))?
            .try_to_string_list()
            .map_err(|e| format!("matcher `{key}`: {e}"))?;
        if list.is_empty() || list.iter().any(String::is_empty) {
            return Err(format!("matcher `{key}` needs a non-empty list of text"));
        }
        Ok(list)
    };
    let lowered =
        |key: &str| strings(key).map(|list| list.iter().map(|s| s.to_lowercase()).collect());
    match map
        .keys()
        .map(String::as_str)
        .collect::<Vec<_>>()
        .as_slice()
    {
        ["extensions"] => Ok(Matcher::Extensions(lowered("extensions")?)),
        ["extensionless_prefix"] => Ok(Matcher::Prefix {
            extensionless_only: true,
            prefixes: strings("extensionless_prefix")?
                .into_iter()
                .map(String::into_bytes)
                .collect(),
        }),
        ["text_prefix"] => Ok(Matcher::TextPrefixes(strings("text_prefix")?)),
        ["prefix_hex"] => Ok(Matcher::Prefix {
            extensionless_only: false,
            prefixes: strings("prefix_hex")?
                .iter()
                .map(|hex| decode_hex(hex))
                .collect::<Result<_, _>>()?,
        }),
        ["text_contains"] => Ok(Matcher::TextContains(lowered("text_contains")?)),
        ["fence_labels"] => Ok(Matcher::FenceLabels(lowered("fence_labels")?)),
        ["code_points"] => Ok(Matcher::CodePoints(
            strings("code_points")?
                .iter()
                .map(|range| parse_code_points(range))
                .collect::<Result<_, _>>()?,
        )),
        ["front_matter"] => parse_front_matter(map.get("front_matter")),
        other => Err(format!(
            "a matcher holds exactly one known key, found {other:?}"
        )),
    }
}

fn parse_front_matter(value: Option<&YamlValue>) -> Result<Matcher, String> {
    let map = known_keys(
        value.ok_or("`front_matter` needs `keys` and `values`")?,
        &FRONT_MATTER_KEYS,
        "front_matter",
    )?;
    let list = |key: &str| -> Result<Vec<String>, String> {
        let items = map
            .get(key)
            .ok_or_else(|| format!("`front_matter.{key}` needs a non-empty list"))?
            .try_to_string_list()
            .map_err(|e| format!("`front_matter.{key}`: {e}"))?;
        if items.is_empty() || items.iter().any(|s| s.trim().is_empty()) {
            return Err(format!(
                "`front_matter.{key}` needs a non-empty list of non-empty text"
            ));
        }
        Ok(items.iter().map(|s| s.to_lowercase()).collect())
    };
    Ok(Matcher::FrontMatter {
        keys: list("keys")?,
        values: list("values")?,
    })
}

fn decode_hex(hex: &str) -> Result<Vec<u8>, String> {
    let (pairs, remainder) = hex.as_bytes().as_chunks::<2>();
    if hex.is_empty() || !hex.is_ascii() || !remainder.is_empty() {
        return Err(format!("`{hex}` is not a whole number of hex bytes"));
    }
    pairs
        .iter()
        .map(|pair| {
            std::str::from_utf8(pair)
                .ok()
                .and_then(|digits| u8::from_str_radix(digits, 16).ok())
                .ok_or_else(|| format!("`{hex}` is not hex"))
        })
        .collect()
}

fn parse_code_points(range: &str) -> Result<RangeInclusive<char>, String> {
    let point = |text: &str| {
        text.strip_prefix(CODE_POINT_PREFIX)
            .and_then(|hex| u32::from_str_radix(hex, 16).ok())
            .and_then(char::from_u32)
            .ok_or_else(|| format!("`{text}` is not a code point written `U+XXXX`"))
    };
    let (first, last) = range.split_once('-').unwrap_or((range, range));
    let (first, last) = (point(first)?, point(last)?);
    if first > last {
        return Err(format!("code point range `{range}` runs backwards"));
    }
    Ok(first..=last)
}

fn known_keys<'a>(
    value: &'a YamlValue,
    allowed: &[&str],
    what: &str,
) -> Result<&'a BTreeMap<String, YamlValue>, String> {
    let map = value
        .as_map()
        .ok_or_else(|| format!("{what} must be a map"))?;
    match map.keys().find(|k| !allowed.contains(&k.as_str())) {
        Some(key) => Err(format!("{what} has unknown key `{key}`")),
        None => Ok(map),
    }
}

fn require_str(map: &BTreeMap<String, YamlValue>, key: &str, expected: &str) -> Result<(), String> {
    match map.get(key).and_then(YamlValue::as_str) {
        Some(found) if found == expected => Ok(()),
        _ => Err(format!("`{key}` must be `{expected}`")),
    }
}
