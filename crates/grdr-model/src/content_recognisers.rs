// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Content recogniser catalogue and deterministic byte-level secret and PII validators (`D-10`, `P8`).

use std::collections::BTreeMap;
use std::sync::OnceLock;

use grdr_schema::limits::load_embedded_limits;
use regex::bytes::{Regex as BytesRegex, RegexBuilder as BytesRegexBuilder};
use serde::{Deserialize, Serialize};

use crate::yaml::{YamlValue, parse_yaml};

const CONTENT_RECOGNISERS_FORMAT: &str = "grdr.content-recognisers.v1";
const CONTENT_REGEX_SIZE_LIMIT: usize = 256 * 1024;
const CONTENT_REGEX_DFA_SIZE_LIMIT: usize = 256 * 1024;
const DEFAULT_CONTENT_MAX_SCAN_BYTES: usize = 65_536;
const DEFAULT_MAX_PACK_BUNDLE_MB: u64 = 1;
const MAX_YAML_LIST_FILE_CAP_BYTES: u64 = 1_048_576;
const MAX_RECOGNISERS: usize = 256;

pub const EMBEDDED_CONTENT_RECOGNISERS_YAML: &str =
    include_str!("../../../packs/lists/content-recognisers.yaml");

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum FindingDetectorKind {
    Secret,
    Pii,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecogniserPostValidator {
    None,
    PemBlock,
    PemHeaderUncovered,
    LuhnSubranges,
    IbanMod97,
    UsSsnBounds,
}

#[derive(Debug, Clone)]
pub struct CompiledRecogniser {
    pub id: String,
    pub detector_kind: FindingDetectorKind,
    pub rule_kind: String,
    pub regex: BytesRegex,
    pub capture_group: usize,
    pub exclude_prefix: Option<Vec<u8>>,
    pub post_validator: RecogniserPostValidator,
}

#[derive(Debug, Clone)]
pub struct ContentRecogniserCatalog {
    pub rules: Vec<CompiledRecogniser>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecogniserByteMatch {
    pub detector_kind: FindingDetectorKind,
    pub rule_kind: String,
    pub start: usize,
    pub end: usize,
}

impl ContentRecogniserCatalog {
    pub fn from_yaml(yaml_src: &str) -> Result<Self, String> {
        let max_bytes = usize::try_from(pack_list_max_bytes()).unwrap_or(usize::MAX);
        if yaml_src.len() > max_bytes {
            return Err("recognisers YAML exceeds byte limit".into());
        }
        let doc = parse_yaml(yaml_src).map_err(|e| format!("invalid recogniser YAML: {e}"))?;
        let format = doc
            .get("format")
            .and_then(YamlValue::as_str)
            .ok_or_else(|| "recognisers YAML missing `format` header".to_owned())?;
        if format != CONTENT_RECOGNISERS_FORMAT {
            return Err(format!("unexpected recognisers YAML format `{format}`"));
        }
        let items = doc
            .get("recognisers")
            .and_then(YamlValue::as_seq)
            .ok_or_else(|| "recognisers YAML missing `recognisers` sequence".to_owned())?;
        if items.len() > MAX_RECOGNISERS {
            return Err("recognisers count exceeds bound".into());
        }
        let mut rules = Vec::with_capacity(items.len());
        for item in items {
            let map = item
                .as_map()
                .ok_or_else(|| "recogniser entry must be mapping".to_owned())?;
            rules.push(compile_recogniser(map)?);
        }
        Ok(Self { rules })
    }
}

fn compile_recogniser(map: &BTreeMap<String, YamlValue>) -> Result<CompiledRecogniser, String> {
    let id = required_str(map, "id")?;
    let detector_kind = match required_str(map, "detector_kind")?.as_str() {
        "secret" => FindingDetectorKind::Secret,
        "pii" => FindingDetectorKind::Pii,
        other => return Err(format!("unknown detector_kind `{other}`")),
    };
    let rule_kind = required_str(map, "rule_kind")?;
    let pattern = required_str(map, "regex")?;
    let regex = BytesRegexBuilder::new(&pattern)
        .size_limit(CONTENT_REGEX_SIZE_LIMIT)
        .dfa_size_limit(CONTENT_REGEX_DFA_SIZE_LIMIT)
        .build()
        .map_err(|e| format!("invalid regex in recogniser `{id}`: {e}"))?;
    let capture_group = match map.get("capture_group") {
        None => 0usize,
        Some(val) => {
            let raw = val
                .as_i64()
                .ok_or_else(|| format!("invalid non-integer capture_group in recogniser `{id}`"))?;
            let idx = usize::try_from(raw)
                .map_err(|_| format!("negative capture_group in recogniser `{id}`"))?;
            if idx >= regex.captures_len() {
                return Err(format!(
                    "capture_group {idx} out of bounds for recogniser `{id}`"
                ));
            }
            idx
        }
    };
    let exclude_prefix = match map.get("exclude_prefix") {
        None => None,
        Some(val) => {
            let s = val
                .as_str()
                .ok_or_else(|| format!("non-string exclude_prefix in recogniser `{id}`"))?;
            Some(s.as_bytes().to_vec())
        }
    };
    let post_validator_str = match map.get("post_validator") {
        None => "none",
        Some(val) => val
            .as_str()
            .ok_or_else(|| format!("non-string post_validator in recogniser `{id}`"))?,
    };
    let post_validator = match post_validator_str {
        "none" => RecogniserPostValidator::None,
        "pem_block" => RecogniserPostValidator::PemBlock,
        "pem_header_uncovered" => RecogniserPostValidator::PemHeaderUncovered,
        "luhn_subranges" => RecogniserPostValidator::LuhnSubranges,
        "iban_mod97" => RecogniserPostValidator::IbanMod97,
        "us_ssn_bounds" => RecogniserPostValidator::UsSsnBounds,
        other => return Err(format!("unknown post_validator `{other}`")),
    };
    Ok(CompiledRecogniser {
        id,
        detector_kind,
        rule_kind,
        regex,
        capture_group,
        exclude_prefix,
        post_validator,
    })
}

fn required_str(map: &BTreeMap<String, YamlValue>, key: &str) -> Result<String, String> {
    map.get(key)
        .and_then(YamlValue::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .ok_or_else(|| format!("missing string key `{key}`"))
}

pub fn default_content_recognisers() -> Result<&'static ContentRecogniserCatalog, &'static str> {
    static CACHE: OnceLock<Result<ContentRecogniserCatalog, String>> = OnceLock::new();
    CACHE
        .get_or_init(|| ContentRecogniserCatalog::from_yaml(EMBEDDED_CONTENT_RECOGNISERS_YAML))
        .as_ref()
        .map_err(|_| "embedded content recognisers YAML catalog failed to load")
}

#[must_use]
pub fn content_max_scan_bytes() -> usize {
    static CACHE: OnceLock<usize> = OnceLock::new();
    *CACHE.get_or_init(|| {
        load_embedded_limits()
            .ok()
            .and_then(|l| l.endpoint.ipc.max_frame_bytes.checked_div(2))
            .filter(|&v| v > 0)
            .unwrap_or(DEFAULT_CONTENT_MAX_SCAN_BYTES)
    })
}

#[must_use]
fn pack_list_max_bytes() -> u64 {
    static CACHE: OnceLock<u64> = OnceLock::new();
    *CACHE.get_or_init(|| {
        let bundle_mb = load_embedded_limits()
            .ok()
            .map(|l| u64::from(l.packs.max_pack_bundle_mb))
            .filter(|&v| v > 0)
            .unwrap_or(DEFAULT_MAX_PACK_BUNDLE_MB);
        bundle_mb
            .saturating_mul(1_048_576)
            .min(MAX_YAML_LIST_FILE_CAP_BYTES)
    })
}

#[must_use]
pub fn scan_layer_recogniser_matches(
    data: &[u8],
    offset_base: usize,
    catalog: &ContentRecogniserCatalog,
) -> Vec<RecogniserByteMatch> {
    let mut matches = Vec::new();
    let mut pem_ranges: Vec<(usize, usize)> = Vec::new();
    for rule in &catalog.rules {
        apply_recogniser(rule, data, offset_base, &mut pem_ranges, &mut matches);
    }
    matches
}

fn apply_recogniser(
    rule: &CompiledRecogniser,
    data: &[u8],
    offset_base: usize,
    pem_ranges: &mut Vec<(usize, usize)>,
    out: &mut Vec<RecogniserByteMatch>,
) {
    match rule.post_validator {
        RecogniserPostValidator::PemBlock => {
            for m in rule.regex.find_iter(data) {
                pem_ranges.push((m.start(), m.end()));
                push_match(rule, offset_base, m.start(), m.end(), out);
            }
        }
        RecogniserPostValidator::PemHeaderUncovered => {
            for m in rule.regex.find_iter(data) {
                let covered = pem_ranges
                    .iter()
                    .any(|&(s, e)| m.start() >= s && m.start() < e);
                if !covered {
                    push_match(rule, offset_base, m.start(), m.end(), out);
                }
            }
        }
        RecogniserPostValidator::LuhnSubranges => {
            for m in rule.regex.find_iter(data) {
                let slice = m.as_bytes();
                for (rel_s, rel_e) in extract_card_subranges(slice) {
                    push_match(
                        rule,
                        offset_base,
                        m.start().saturating_add(rel_s),
                        m.start().saturating_add(rel_e),
                        out,
                    );
                }
            }
        }
        RecogniserPostValidator::IbanMod97 => {
            for m in rule.regex.find_iter(data) {
                if let Ok(text) = std::str::from_utf8(m.as_bytes())
                    && iban_valid(text)
                {
                    push_match(rule, offset_base, m.start(), m.end(), out);
                }
            }
        }
        RecogniserPostValidator::UsSsnBounds => {
            for m in rule.regex.find_iter(data) {
                if ssn_bytes_valid(m.as_bytes()) {
                    push_match(rule, offset_base, m.start(), m.end(), out);
                }
            }
        }
        RecogniserPostValidator::None => {
            if rule.capture_group > 0 {
                for caps in rule.regex.captures_iter(data) {
                    if let Some(m) = caps.get(rule.capture_group) {
                        push_match(rule, offset_base, m.start(), m.end(), out);
                    }
                }
                return;
            }
            for m in rule.regex.find_iter(data) {
                if rule
                    .exclude_prefix
                    .as_deref()
                    .is_some_and(|prefix| m.as_bytes().starts_with(prefix))
                {
                    continue;
                }
                push_match(rule, offset_base, m.start(), m.end(), out);
            }
        }
    }
}

fn push_match(
    rule: &CompiledRecogniser,
    offset_base: usize,
    start: usize,
    end: usize,
    out: &mut Vec<RecogniserByteMatch>,
) {
    out.push(RecogniserByteMatch {
        detector_kind: rule.detector_kind,
        rule_kind: rule.rule_kind.clone(),
        start: offset_base.saturating_add(start),
        end: offset_base.saturating_add(end),
    });
}

#[must_use]
pub fn luhn_valid(digits: &[u8]) -> bool {
    if digits.len() < 13 || digits.len() > 19 || digits.iter().all(|&d| d == 0) {
        return false;
    }
    let mut sum: u32 = 0;
    let mut alt = false;
    for &digit in digits.iter().rev() {
        if digit > 9 {
            return false;
        }
        let mut val = u32::from(digit);
        if alt {
            val = val.saturating_mul(2);
            if val > 9 {
                val = val.saturating_sub(9);
            }
        }
        sum = sum.saturating_add(val);
        alt = !alt;
    }
    sum.is_multiple_of(10)
}

#[must_use]
pub fn iban_valid(raw: &str) -> bool {
    let clean: Vec<u8> = raw
        .bytes()
        .filter(|b| b.is_ascii_alphanumeric())
        .map(|b| b.to_ascii_uppercase())
        .collect();
    if clean.len() < 15 || clean.len() > 34 {
        return false;
    }
    let Some(tail) = clean.get(4..) else {
        return false;
    };
    let Some(head) = clean.get(..4) else {
        return false;
    };
    let mut rem: u32 = 0;
    for &b in tail.iter().chain(head.iter()) {
        if b.is_ascii_digit() {
            rem = (rem
                .saturating_mul(10)
                .saturating_add(u32::from(b.saturating_sub(b'0'))))
                % 97;
        } else if b.is_ascii_uppercase() {
            let val = u32::from(b.saturating_sub(b'A')).saturating_add(10);
            rem = (rem.saturating_mul(100).saturating_add(val)) % 97;
        } else {
            return false;
        }
    }
    rem == 1
}

#[must_use]
pub fn ssn_bytes_valid(raw: &[u8]) -> bool {
    let digits: Vec<u8> = raw
        .iter()
        .copied()
        .filter(u8::is_ascii_digit)
        .map(|b| b.saturating_sub(b'0'))
        .collect();
    if digits.len() != 9 {
        return false;
    }
    let area = u16::from(*digits.first().unwrap_or(&0))
        .saturating_mul(100)
        .saturating_add(u16::from(*digits.get(1).unwrap_or(&0)).saturating_mul(10))
        .saturating_add(u16::from(*digits.get(2).unwrap_or(&0)));
    let group = u16::from(*digits.get(3).unwrap_or(&0))
        .saturating_mul(10)
        .saturating_add(u16::from(*digits.get(4).unwrap_or(&0)));
    let serial = u16::from(*digits.get(5).unwrap_or(&0))
        .saturating_mul(1000)
        .saturating_add(u16::from(*digits.get(6).unwrap_or(&0)).saturating_mul(100))
        .saturating_add(u16::from(*digits.get(7).unwrap_or(&0)).saturating_mul(10))
        .saturating_add(u16::from(*digits.get(8).unwrap_or(&0)));
    area != 0 && area != 666 && area < 900 && group != 0 && serial != 0
}

fn extract_card_subranges(slice: &[u8]) -> Vec<(usize, usize)> {
    let mut group_starts = vec![0usize];
    for (idx, &b) in slice.iter().enumerate() {
        if (b == b' ' || b == b'-') && idx.saturating_add(1) < slice.len() {
            group_starts.push(idx.saturating_add(1));
        }
    }
    let mut group_ends = Vec::with_capacity(group_starts.len());
    for (idx, &b) in slice.iter().enumerate() {
        if b == b' ' || b == b'-' {
            group_ends.push(idx);
        }
    }
    group_ends.push(slice.len());

    let mut out = Vec::new();
    let mut gi = 0usize;
    while gi < group_starts.len() {
        let mut matched_end: Option<(usize, usize)> = None;
        for (gj, &end_pos) in group_ends.iter().enumerate().skip(gi) {
            let start_pos = *group_starts.get(gi).unwrap_or(&0);
            let Some(sub) = slice.get(start_pos..end_pos) else {
                continue;
            };
            let digits: Vec<u8> = sub
                .iter()
                .copied()
                .filter(u8::is_ascii_digit)
                .map(|b| b.saturating_sub(b'0'))
                .collect();
            if digits.len() > 19 {
                break;
            }
            if digits.len() >= 13 && luhn_valid(&digits) {
                matched_end = Some((gj, end_pos));
            }
        }
        if let Some((gj, end_pos)) = matched_end {
            let start_pos = *group_starts.get(gi).unwrap_or(&0);
            out.push((start_pos, end_pos));
            gi = gj.saturating_add(1);
        } else {
            gi = gi.saturating_add(1);
        }
    }
    out
}
