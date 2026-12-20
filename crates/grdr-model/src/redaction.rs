// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Outbound text sanitization, P8 redaction, and capture-level class helpers.

use grdr_crypto::sha256_hex;
use grdr_schema::CommitmentClass;
use grdr_schema::capture::{CaptureDisposition, find_capture_level};
use serde::{Deserialize, Serialize};
use url::Url;

use crate::secret_markers::{
    SecretMarkerError, SecretMarkerPack, SecretSpans, default_secret_markers,
};

const DEFAULT_REDACT_MAX_CHARS: usize = 240;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RedactionPolicy {
    StrictP8,
    MetadataOnly,
}

#[must_use]
pub fn strip_control_and_bidi(raw: &str, max_chars: usize) -> String {
    strip_control_and_bidi_full(raw)
        .chars()
        .take(max_chars)
        .collect::<String>()
        .trim()
        .to_owned()
}

/// Strips bidi, invisible, and control characters except newlines and tabs, keeping full length
/// for multi-line source text such as policy rules.
#[must_use]
pub fn strip_control_and_bidi_multiline(raw: &str) -> String {
    raw.chars()
        .filter(|c| !is_bidi_or_invisible(*c) && (!c.is_control() || matches!(*c, '\n' | '\t')))
        .collect()
}

fn strip_control_and_bidi_full(raw: &str) -> String {
    raw.chars()
        .filter(|c| !is_bidi_or_invisible(*c))
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect::<String>()
        .trim()
        .to_owned()
}

/// Bounds a field for export with the shipped marker list's limit.
#[must_use]
pub fn export_field_max_chars() -> usize {
    default_secret_markers().map_or(DEFAULT_REDACT_MAX_CHARS, |p| p.max_redacted_chars)
}

/// Redacts a field for export. When the marker list is unavailable no content leaves, only its
/// length, as under [`RedactionPolicy::MetadataOnly`].
#[must_use]
pub fn redact_untrusted_text(raw: &str, policy: RedactionPolicy) -> String {
    redact_with_loaded_markers(raw, policy, default_secret_markers())
}

pub fn redact_with_loaded_markers(
    raw: &str,
    policy: RedactionPolicy,
    markers: Result<&SecretMarkerPack, SecretMarkerError>,
) -> String {
    match markers {
        Ok(pack) => redact_untrusted_text_with(raw, policy, pack),
        Err(_) => redact_untrusted_text_metadata(raw),
    }
}

#[must_use]
pub fn redact_untrusted_text_with(
    raw: &str,
    policy: RedactionPolicy,
    pack: &SecretMarkerPack,
) -> String {
    if policy == RedactionPolicy::MetadataOnly {
        return redact_untrusted_text_metadata(raw);
    }
    let full_cleaned = strip_control_and_bidi_full(raw);
    if contains_secret_material(&full_cleaned, pack) {
        return pack.replacement.clone();
    }
    let bounded: String = full_cleaned.chars().take(pack.max_redacted_chars).collect();
    let short_digest: String = sha256_hex(full_cleaned.as_bytes())
        .chars()
        .take(12)
        .collect();
    if let Ok(parsed) = Url::parse(&full_cleaned)
        && matches!(parsed.scheme(), "https" | "http")
        && let Some(host) = parsed.host_str()
        && !host.is_empty()
    {
        return format!("host:{host} [sha256:{short_digest}]");
    }
    format!(
        "[redacted p8 len={} sha256={short_digest}]",
        bounded.chars().count()
    )
}

/// Returns the canonical commitment classes withheld at `level`, preserving `CommitmentClass::ALL` order.
#[must_use]
pub fn withheld_classes_for_capture_level(level: &str) -> Option<Vec<CommitmentClass>> {
    let spec = find_capture_level(level)?;
    let list = CommitmentClass::ALL
        .into_iter()
        .filter(|&cls| spec.for_class(cls) == CaptureDisposition::Withheld)
        .collect();
    Some(list)
}

fn redact_untrusted_text_metadata(raw: &str) -> String {
    format!("[redacted len={}]", raw.chars().count())
}

fn contains_secret_material(text: &str, pack: &SecretMarkerPack) -> bool {
    if pack.find_secret_spans(text) != SecretSpans::None {
        return true;
    }
    let compact_lower: String = text
        .to_ascii_lowercase()
        .chars()
        .filter(|c| !c.is_ascii_whitespace())
        .collect();
    pack.key_separators
        .iter()
        .any(|k| compact_lower.contains(k.as_str()))
}

fn is_bidi_or_invisible(c: char) -> bool {
    matches!(
        c,
        '\u{00AD}'
            | '\u{034F}'
            | '\u{061C}'
            | '\u{200B}'..='\u{200F}'
            | '\u{2028}'..='\u{202E}'
            | '\u{2060}'..='\u{2069}'
            | '\u{FEFF}'
            | '\u{E0000}'..='\u{E007F}'
    )
}
