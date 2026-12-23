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

/// Strips ANSI escapes, bidi, invisible, and control characters except newlines and tabs, bounded
/// to `max_chars` for multi-line source text such as policy rules.
#[must_use]
pub fn strip_control_and_bidi_multiline(raw: &str, max_chars: usize) -> String {
    strip_control_and_bidi_multiline_full(raw)
        .chars()
        .take(max_chars)
        .collect()
}

/// Strips ANSI escapes, bidi, invisible, and control characters except newlines and tabs without
/// truncating, so callers can scrub secrets before bounding length.
#[must_use]
pub fn strip_control_and_bidi_multiline_full(raw: &str) -> String {
    strip_ansi_escapes(raw)
        .chars()
        .filter(|c| !is_bidi_or_invisible(*c) && (!c.is_control() || matches!(*c, '\n' | '\t')))
        .collect()
}

/// Character cap for a single Cedar rule from `contracts/limits.toml`.
pub fn cedar_rule_max_chars() -> Result<usize, String> {
    let raw = grdr_schema::limits::load_embedded_limits()
        .map_err(|e| e.to_string())?
        .model
        .max_repeated_items
        .cedar_rule_max_chars;
    usize::try_from(raw).map_err(|_| format!("cedar_rule_max_chars exceeds usize: {raw}"))
}

/// Length-only placeholder emitted when content is withheld under `MetadataOnly` or fail-closed.
#[must_use]
pub fn metadata_redaction_placeholder(raw: &str) -> String {
    redact_untrusted_text_metadata(raw)
}

/// Strips ANSI escapes, bidi, invisible, and control characters without truncating, so callers
/// can scrub secrets before bounding length.
#[must_use]
pub fn strip_control_and_bidi_full(raw: &str) -> String {
    strip_ansi_escapes(raw)
        .chars()
        .filter(|c| !is_bidi_or_invisible(*c))
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect::<String>()
        .trim()
        .to_owned()
}

fn strip_ansi_escapes(raw: &str) -> String {
    if !raw.contains(['\x1b', '\u{009b}', '\u{009d}']) {
        return raw.to_owned();
    }
    let mut out = String::with_capacity(raw.len());
    let mut chars = raw.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '\u{009b}' => skip_csi(&mut chars),
            '\u{009d}' => skip_osc(&mut chars),
            '\x1b' => match chars.next() {
                Some('[') => skip_csi(&mut chars),
                Some(']') => skip_osc(&mut chars),
                Some('\x40'..='\x5f') | Some(_) | None => {}
            },
            _ => out.push(c),
        }
    }
    out
}

fn skip_csi(chars: &mut std::iter::Peekable<std::str::Chars<'_>>) {
    for c in chars.by_ref() {
        if matches!(c, '\x40'..='\x7e') {
            break;
        }
    }
}

fn skip_osc(chars: &mut std::iter::Peekable<std::str::Chars<'_>>) {
    while let Some(c) = chars.next() {
        if matches!(c, '\x07' | '\u{009c}') {
            break;
        }
        if c == '\x1b' && chars.peek() == Some(&'\\') {
            let _ = chars.next();
            break;
        }
    }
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

pub fn is_bidi_or_invisible(c: char) -> bool {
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
            | '\u{E0100}'..='\u{E01EF}'
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strip_ansi_removes_8bit_c1_csi_and_osc_sequences() {
        let input = "\u{009b}31mred\u{009b}0m \u{009d}0;spoof\u{009c}ok \u{009d}0;spoof\x07end";
        assert_eq!(strip_control_and_bidi_full(input), "red ok end");
        assert_eq!(
            strip_control_and_bidi_multiline_full(&format!("line1\n{input}")),
            "line1\nred ok end"
        );
    }
}
