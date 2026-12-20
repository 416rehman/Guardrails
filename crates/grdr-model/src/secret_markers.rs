// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Secret detection for outbound text: the product's content recognisers (`packs/lists/content-recognisers.yaml`)
//! plus the secret key names and auth schemes in `packs/lists/secret-markers.yaml` (`D-10`, `P8`).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::OnceLock;

use crate::content_recognisers::{
    ContentRecogniserCatalog, FindingDetectorKind, content_max_scan_bytes,
    default_content_recognisers, scan_layer_recogniser_matches,
};
use crate::decode::DecodeStatus;
use crate::decode_layers::decode_payload_layers_fail_closed;
use crate::secret_spans::{
    append_auth_scheme_spans, append_key_separator_spans, merge_spans, url_userinfo_spans,
};
use crate::yaml::{YamlValue, parse_yaml};

const EMBEDDED_SECRET_MARKERS_YAML: &str = include_str!("../../../packs/lists/secret-markers.yaml");

const SECRET_MARKERS_FORMAT: &str = "grdr.secret-markers.v1";
const MIN_MARKER_CHARS: usize = 3;
const MAX_MARKERS_PER_LIST: usize = 256;
const MAX_REDACTED_CHARS_BOUND: usize = 65_536;
pub const CODE_SECRET_MARKERS: &str = "GRDR-MODEL-0002";
const KNOWN_KEYS: &[&str] = &[
    "format",
    "pack_id",
    "max_redacted_chars",
    "replacement",
    "min_credential_chars",
    "secret_key_names",
    "auth_schemes",
];

static DEFAULT_SECRET_MARKERS: OnceLock<Result<SecretMarkerPack, SecretMarkerError>> =
    OnceLock::new();

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("GRDR-MODEL-0002: secret marker list rejected: {0}")]
pub struct SecretMarkerError(pub String);

/// What outbound text is checked against before it leaves: the product's secret recognisers and
/// the marker list. Built only from validated content, so a pack that exists is safe to use.
/// `secret_key_names` are the header, field and parameter names whose value is secret wherever
/// they appear; `key_separators` are those names as `name=` assignments in free text.
#[derive(Debug, Clone)]
pub struct SecretMarkerPack {
    pub max_redacted_chars: usize,
    pub replacement: String,
    pub min_credential_chars: usize,
    pub secret_key_names: Vec<String>,
    pub auth_schemes: Vec<String>,
    pub key_separators: Vec<String>,
    recognisers: ContentRecogniserCatalog,
}

/// Where secret material sits in a text. `Unlocated` means a secret was found that has no span
/// in the original text (inside an encoded layer or past the scan/decode bound), so the whole text goes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SecretSpans {
    None,
    Located(Vec<(usize, usize)>),
    Unlocated,
}

impl SecretMarkerError {
    #[must_use]
    pub const fn code(&self) -> &'static str {
        CODE_SECRET_MARKERS
    }
}

impl SecretMarkerPack {
    /// Builds the pack from a marker list and the content recogniser catalogue the rest of the
    /// product scans with.
    pub fn from_marker_list(
        markers_yaml: &str,
        recognisers: ContentRecogniserCatalog,
    ) -> Result<Self, SecretMarkerError> {
        let doc = parse_yaml(markers_yaml).map_err(|e| marker_err(&e))?;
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
        let secret_key_names = marker_list(map, "secret_key_names")?;
        let auth_schemes = marker_list(map, "auth_schemes")?;
        let key_separators: Vec<String> = secret_key_names
            .iter()
            .map(|name| format!("{name}="))
            .collect();
        for (key, entries) in [
            ("secret_key_names", &key_separators),
            ("auth_schemes", &auth_schemes),
        ] {
            reject_inside_replacement(key, entries, &replacement)?;
        }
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
            secret_key_names,
            auth_schemes,
            key_separators,
            recognisers,
        })
    }

    /// Finds every secret in `text`: recogniser matches, credentials after an auth scheme, values
    /// after a key separator, and the user information in a URL across layer 0 and decoded layers.
    #[must_use]
    pub fn find_secret_spans(&self, text: &str) -> SecretSpans {
        let max_scan = content_max_scan_bytes();
        if text.len() > max_scan {
            return SecretSpans::Unlocated;
        }
        let mut spans = Vec::new();
        for m in scan_layer_recogniser_matches(text.as_bytes(), 0, &self.recognisers)
            .into_iter()
            .filter(|m| m.detector_kind == FindingDetectorKind::Secret)
        {
            spans.push((m.start, m.end));
        }
        self.append_text_marker_spans(text, &mut spans);

        let (_layers, decoded_variants, decode_err) =
            decode_payload_layers_fail_closed(text.as_bytes());
        if matches!(
            decode_err,
            Some(DecodeStatus::LimitExceeded | DecodeStatus::Malformed)
        ) {
            return SecretSpans::Unlocated;
        }
        for variant in &decoded_variants {
            if variant.len() > max_scan {
                return SecretSpans::Unlocated;
            }
            if self.decoded_layer_has_secret(variant) {
                return SecretSpans::Unlocated;
            }
        }

        if spans.is_empty() {
            SecretSpans::None
        } else {
            SecretSpans::Located(merge_spans(spans))
        }
    }

    fn decoded_layer_has_secret(&self, bytes: &[u8]) -> bool {
        if scan_layer_recogniser_matches(bytes, 0, &self.recognisers)
            .into_iter()
            .any(|m| m.detector_kind == FindingDetectorKind::Secret)
        {
            return true;
        }
        let text = String::from_utf8_lossy(bytes);
        let mut spans = Vec::new();
        self.append_text_marker_spans(&text, &mut spans);
        !spans.is_empty()
    }

    fn append_text_marker_spans(&self, text: &str, spans: &mut Vec<(usize, usize)>) {
        let lower = text.to_ascii_lowercase();
        append_auth_scheme_spans(
            text,
            &lower,
            &self.auth_schemes,
            self.min_credential_chars,
            spans,
        );
        for sep in &self.key_separators {
            append_key_separator_spans(text, &lower, sep, &self.replacement, spans);
        }
        spans.extend(url_userinfo_spans(text));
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

    /// True when a value stored under `name` (a header, field, attribute or query parameter)
    /// is secret whatever it holds.
    #[must_use]
    pub fn is_secret_key_name(&self, name: &str) -> bool {
        let lower = name.trim().to_ascii_lowercase();
        self.secret_key_names.contains(&lower)
    }

    /// True when `word` is an auth scheme that introduces a credential, such as `Bearer`.
    #[must_use]
    pub fn is_auth_scheme(&self, word: &str) -> bool {
        let lower = word.trim().to_ascii_lowercase();
        self.auth_schemes.contains(&lower)
    }
}

/// The shipped marker list with the product's recogniser catalogue. An `Err` means redaction
/// cannot tell secrets apart, and callers must send no field content.
pub fn default_secret_markers() -> Result<&'static SecretMarkerPack, SecretMarkerError> {
    DEFAULT_SECRET_MARKERS
        .get_or_init(|| {
            let catalogue =
                default_content_recognisers().map_err(|e| SecretMarkerError(e.to_owned()))?;
            SecretMarkerPack::from_marker_list(EMBEDDED_SECRET_MARKERS_YAML, catalogue.clone())
        })
        .as_ref()
        .map_err(Clone::clone)
}

fn marker_err(detail: &str) -> SecretMarkerError {
    SecretMarkerError(detail.to_owned())
}

fn required_str<'a>(
    map: &'a BTreeMap<String, YamlValue>,
    key: &str,
) -> Result<&'a str, SecretMarkerError> {
    map.get(key)
        .and_then(YamlValue::as_str)
        .ok_or_else(|| marker_err(&format!("`{key}` must be a string")))
}

fn bounded_count(map: &BTreeMap<String, YamlValue>, key: &str) -> Result<usize, SecretMarkerError> {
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
) -> Result<Vec<String>, SecretMarkerError> {
    let items = map
        .get(key)
        .and_then(YamlValue::as_seq)
        .ok_or_else(|| marker_err(&format!("`{key}` must be a list")))?;
    if items.is_empty() || items.len() > MAX_MARKERS_PER_LIST {
        return Err(marker_err(&format!(
            "`{key}` must hold 1 to {MAX_MARKERS_PER_LIST} entries"
        )));
    }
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
        if !seen.insert(value.clone()) {
            return Err(marker_err(&format!(
                "`{key}` entry `{raw}` is listed twice"
            )));
        }
        out.push(value);
    }
    Ok(out)
}

fn reject_inside_replacement(
    key: &str,
    entries: &[String],
    replacement: &str,
) -> Result<(), SecretMarkerError> {
    let replacement_lower = replacement.to_ascii_lowercase();
    match entries
        .iter()
        .find(|e| replacement_lower.contains(e.as_str()))
    {
        Some(entry) => Err(marker_err(&format!(
            "`{key}` entry `{entry}` occurs in the replacement text"
        ))),
        None => Ok(()),
    }
}
