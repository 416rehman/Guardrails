// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Secret detection for outbound text: the product's content recognisers (`packs/lists/content-recognisers.yaml`)
//! plus the header names, auth schemes and key separators in `packs/lists/secret-markers.yaml` (`D-10`, `P8`).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::OnceLock;

use grdr_core::analyze::content::{FindingDetectorKind, scan_deterministic_content_with_catalog};
use grdr_core::analyze::pack_lists::{ContentRecogniserCatalog, default_content_recognisers};
use grdr_core::detect::yaml::{YamlValue, parse_yaml};

use crate::ExportError;

const EMBEDDED_SECRET_MARKERS_YAML: &str = include_str!("../../../packs/lists/secret-markers.yaml");

const SECRET_MARKERS_FORMAT: &str = "grdr.secret-markers.v1";
const MIN_MARKER_CHARS: usize = 3;
const MAX_MARKERS_PER_LIST: usize = 256;
const MAX_REDACTED_CHARS_BOUND: usize = 65_536;
const KNOWN_KEYS: &[&str] = &[
    "format",
    "pack_id",
    "max_redacted_chars",
    "replacement",
    "min_credential_chars",
    "auth_headers",
    "auth_schemes",
    "key_separators",
];

static DEFAULT_SECRET_MARKERS: OnceLock<Result<SecretMarkerPack, ExportError>> = OnceLock::new();

/// What outbound text is checked against before it leaves: the product's secret recognisers and
/// the marker list. Built only from validated content, so a pack that exists is safe to use.
#[derive(Debug, Clone)]
pub struct SecretMarkerPack {
    pub max_redacted_chars: usize,
    pub replacement: String,
    pub min_credential_chars: usize,
    pub auth_headers: Vec<String>,
    pub auth_schemes: Vec<String>,
    pub key_separators: Vec<String>,
    recognisers: ContentRecogniserCatalog,
}

/// Where secret material sits in a text. `Unlocated` means a secret was found that has no span
/// in the original text (inside an encoded layer or past the scan bound), so the whole text goes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SecretSpans {
    None,
    Located(Vec<(usize, usize)>),
    Unlocated,
}

impl SecretMarkerPack {
    /// Builds the pack from a marker list and the content recogniser catalogue the rest of the
    /// product scans with.
    pub fn from_marker_list(
        markers_yaml: &str,
        recognisers: ContentRecogniserCatalog,
    ) -> Result<Self, ExportError> {
        let doc = parse_yaml(markers_yaml).map_err(|e| marker_err(&e.to_string()))?;
        let map = doc
            .as_map()
            .ok_or_else(|| marker_err("the list must be a mapping"))?;
        if let Some(unknown) = map.keys().find(|k| !KNOWN_KEYS.contains(&k.as_str())) {
            return Err(marker_err(&format!("unknown key `{unknown}`")));
        }
        let format = required_str(map, "format")?;
        if format != SECRET_MARKERS_FORMAT {
            return Err(marker_err(&format!("unexpected format `{format}`")));
        }
        required_str(map, "pack_id")?;
        let replacement = required_str(map, "replacement")?.to_owned();
        if replacement.trim().is_empty() {
            return Err(marker_err("`replacement` is empty"));
        }
        let max_redacted_chars = bounded_count(map, "max_redacted_chars")?;
        let min_credential_chars = bounded_count(map, "min_credential_chars")?;
        let auth_headers = marker_list(map, "auth_headers", &replacement)?;
        let auth_schemes = marker_list(map, "auth_schemes", &replacement)?;
        let key_separators = marker_list(map, "key_separators", &replacement)?;
        if !recognisers
            .rules
            .iter()
            .any(|r| r.detector_kind == FindingDetectorKind::Secret)
        {
            return Err(marker_err(
                "the recogniser catalogue has no secret recognisers",
            ));
        }
        Ok(Self {
            max_redacted_chars,
            replacement,
            min_credential_chars,
            auth_headers,
            auth_schemes,
            key_separators,
            recognisers,
        })
    }

    /// Finds every secret in `text`: recogniser matches, credentials after an auth scheme, values
    /// after a key separator, and the user information in a URL.
    #[must_use]
    pub fn find_secret_spans(&self, text: &str) -> SecretSpans {
        let report =
            scan_deterministic_content_with_catalog(text.as_bytes(), None, &self.recognisers);
        if report.facts.iter().any(|f| f.key == "content.truncated") {
            return SecretSpans::Unlocated;
        }
        let mut spans = Vec::new();
        for m in report
            .matches
            .iter()
            .filter(|m| m.detector_kind == FindingDetectorKind::Secret)
        {
            if m.decoded_layer != 0 {
                return SecretSpans::Unlocated;
            }
            let start = usize::try_from(m.span.start).unwrap_or(0);
            let end = usize::try_from(m.span.end).unwrap_or(text.len());
            spans.push((start, end));
        }
        let lower = text.to_ascii_lowercase();
        for scheme in &self.auth_schemes {
            for start in word_starts(&lower, scheme) {
                let after = start.saturating_add(scheme.len());
                let cred_start = skip_spaces(text, after);
                let cred_end = credential_end(text, cred_start);
                if cred_start > after
                    && text
                        .get(cred_start..cred_end)
                        .is_some_and(|c| c.chars().count() >= self.min_credential_chars)
                {
                    spans.push((start, cred_end));
                }
            }
        }
        for sep in &self.key_separators {
            for (start, _) in lower.match_indices(sep.as_str()) {
                let value_start = skip_quote(text, start.saturating_add(sep.len()));
                let value_end = value_end(text, value_start);
                if value_end > value_start {
                    spans.push((value_start, value_end));
                }
            }
        }
        spans.extend(url_userinfo_spans(text));
        if spans.is_empty() {
            SecretSpans::None
        } else {
            SecretSpans::Located(merge_spans(spans))
        }
    }

    /// Replaces every secret in `text` with the pack's replacement, keeping the rest.
    #[must_use]
    pub fn scrub(&self, text: &str) -> String {
        match self.find_secret_spans(text) {
            SecretSpans::None => text.to_owned(),
            SecretSpans::Unlocated => self.replacement.clone(),
            SecretSpans::Located(spans) => {
                let mut out = String::with_capacity(text.len());
                let mut cursor = 0_usize;
                for (start, end) in spans {
                    out.push_str(text.get(cursor..start).unwrap_or(""));
                    out.push_str(&self.replacement);
                    cursor = end;
                }
                out.push_str(text.get(cursor..).unwrap_or(""));
                out
            }
        }
    }

    #[must_use]
    pub fn is_sensitive_header(&self, name: &str) -> bool {
        let lower = name.trim().to_ascii_lowercase();
        self.auth_headers.contains(&lower)
    }
}

/// The shipped marker list with the product's recogniser catalogue. An `Err` means redaction
/// cannot tell secrets apart, and callers must send no field content.
pub fn default_secret_markers() -> Result<&'static SecretMarkerPack, ExportError> {
    DEFAULT_SECRET_MARKERS
        .get_or_init(|| {
            let catalogue = default_content_recognisers()
                .map_err(|e| ExportError::SecretMarkers(e.to_owned()))?;
            SecretMarkerPack::from_marker_list(EMBEDDED_SECRET_MARKERS_YAML, catalogue.clone())
        })
        .as_ref()
        .map_err(Clone::clone)
}

fn marker_err(detail: &str) -> ExportError {
    ExportError::SecretMarkers(detail.to_owned())
}

fn required_str<'a>(
    map: &'a BTreeMap<String, YamlValue>,
    key: &str,
) -> Result<&'a str, ExportError> {
    map.get(key)
        .and_then(YamlValue::as_str)
        .ok_or_else(|| marker_err(&format!("`{key}` must be a string")))
}

fn bounded_count(map: &BTreeMap<String, YamlValue>, key: &str) -> Result<usize, ExportError> {
    map.get(key)
        .and_then(YamlValue::as_i64)
        .and_then(|v| usize::try_from(v).ok())
        .filter(|v| (1..=MAX_REDACTED_CHARS_BOUND).contains(v))
        .ok_or_else(|| {
            marker_err(&format!(
                "`{key}` must be a whole number from 1 to {MAX_REDACTED_CHARS_BOUND}"
            ))
        })
}

fn marker_list(
    map: &BTreeMap<String, YamlValue>,
    key: &str,
    replacement: &str,
) -> Result<Vec<String>, ExportError> {
    let items = map
        .get(key)
        .and_then(YamlValue::as_seq)
        .ok_or_else(|| marker_err(&format!("`{key}` must be a list")))?;
    if items.is_empty() || items.len() > MAX_MARKERS_PER_LIST {
        return Err(marker_err(&format!(
            "`{key}` must hold 1 to {MAX_MARKERS_PER_LIST} entries"
        )));
    }
    let replacement_lower = replacement.to_ascii_lowercase();
    let mut seen = BTreeSet::new();
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        let raw = item
            .as_str()
            .ok_or_else(|| marker_err(&format!("`{key}` entries must be strings")))?;
        let value = raw.to_ascii_lowercase();
        if value.chars().count() < MIN_MARKER_CHARS {
            return Err(marker_err(&format!(
                "`{key}` entry `{raw}` is shorter than {MIN_MARKER_CHARS} characters"
            )));
        }
        if value.chars().any(|c| c.is_whitespace() || c.is_control()) {
            return Err(marker_err(&format!(
                "`{key}` entry `{raw}` holds whitespace"
            )));
        }
        if replacement_lower.contains(&value) {
            return Err(marker_err(&format!(
                "`{key}` entry `{raw}` occurs in the replacement text"
            )));
        }
        if !seen.insert(value.clone()) {
            return Err(marker_err(&format!(
                "`{key}` entry `{raw}` is listed twice"
            )));
        }
        out.push(value);
    }
    Ok(out)
}

fn word_starts<'a>(lower: &'a str, word: &'a str) -> impl Iterator<Item = usize> + 'a {
    lower.match_indices(word).filter_map(move |(start, _)| {
        let before_ok = lower
            .get(..start)
            .and_then(|s| s.chars().next_back())
            .is_none_or(|c| !c.is_alphanumeric() && c != '_');
        before_ok.then_some(start)
    })
}

fn url_userinfo_spans(text: &str) -> impl Iterator<Item = (usize, usize)> + '_ {
    text.match_indices("://").filter_map(move |(pos, sep)| {
        let auth_start = pos.saturating_add(sep.len());
        let rest = text.get(auth_start..)?;
        let auth_len = rest
            .find(|c: char| c.is_whitespace() || matches!(c, '/' | '?' | '#'))
            .unwrap_or(rest.len());
        let at = rest.get(..auth_len)?.rfind('@')?;
        Some((auth_start, auth_start.saturating_add(at)))
    })
}

fn skip_spaces(text: &str, from: usize) -> usize {
    let tail = text.get(from..).unwrap_or("");
    let skipped = tail
        .len()
        .saturating_sub(tail.trim_start_matches([' ', '\t']).len());
    from.saturating_add(skipped)
}

fn credential_end(text: &str, from: usize) -> usize {
    let tail = text.get(from..).unwrap_or("");
    let len = tail
        .find(|c: char| {
            !(c.is_ascii_alphanumeric() || matches!(c, '-' | '.' | '_' | '~' | '+' | '/' | '='))
        })
        .unwrap_or(tail.len());
    from.saturating_add(len)
}

fn skip_quote(text: &str, from: usize) -> usize {
    match text.get(from..).and_then(|t| t.chars().next()) {
        Some('"' | '\'') => from.saturating_add(1),
        _ => from,
    }
}

fn value_end(text: &str, from: usize) -> usize {
    let tail = text.get(from..).unwrap_or("");
    let len = tail
        .find(|c: char| c.is_whitespace() || matches!(c, '&' | '"' | '\'' | ',' | ';' | '}' | ']'))
        .unwrap_or(tail.len());
    from.saturating_add(len)
}

fn merge_spans(mut spans: Vec<(usize, usize)>) -> Vec<(usize, usize)> {
    spans.sort_unstable();
    let mut merged: Vec<(usize, usize)> = Vec::with_capacity(spans.len());
    for (start, end) in spans {
        match merged.last_mut() {
            Some(last) if start <= last.1 => last.1 = last.1.max(end),
            _ => merged.push((start, end)),
        }
    }
    merged
}
