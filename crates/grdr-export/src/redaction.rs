// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::sync::OnceLock;

use grdr_crypto::sha256_hex;
use grdr_schema::brand::{brand_identity, load_embedded_brand_display};
use serde::{Deserialize, Serialize};
use url::Url;

use crate::ExportError;
use crate::secret_markers::{SecretMarkerPack, SecretSpans, default_secret_markers};

const EMBEDDED_BRAND_TOML: &str = include_str!("../../../contracts/interface/brand/brand.toml");
const DEFAULT_REDACT_MAX_CHARS: usize = 240;

static DEFAULT_BRAND_IDENTITY: OnceLock<BrandExportIdentity> = OnceLock::new();

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RedactionPolicy {
    StrictP8,
    MetadataOnly,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BrandExportIdentity {
    pub product_name: String,
    pub short_name: String,
    pub publisher: String,
    pub namespace: String,
    pub domain: String,
    pub product_uid: String,
    pub iana_pen: Option<u32>,
}

#[must_use]
pub fn embedded_brand_identity() -> &'static BrandExportIdentity {
    DEFAULT_BRAND_IDENTITY.get_or_init(|| parse_brand_export_identity(EMBEDDED_BRAND_TOML))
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

pub(crate) fn redact_with_loaded_markers(
    raw: &str,
    policy: RedactionPolicy,
    markers: Result<&SecretMarkerPack, ExportError>,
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

fn parse_brand_export_identity(raw_brand_toml: &str) -> BrandExportIdentity {
    let display = load_embedded_brand_display().ok();
    let ident = brand_identity();
    let mut section = String::new();
    let mut publisher = None;
    let mut iana_pen = None;

    for raw_line in raw_brand_toml.lines() {
        let trimmed = raw_line.split('#').next().unwrap_or("").trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some(sec) = trimmed.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
            section = sec.trim().to_owned();
            continue;
        }
        let Some((key, val)) = trimmed.split_once('=') else {
            continue;
        };
        let key = key.trim();
        let val = val.trim();
        if section == "identity" && key == "publisher" {
            publisher = Some(unquote_toml_string(val));
        } else if (section == "identity" || section == "iana") && key == "iana_pen" {
            iana_pen = val.parse::<u32>().ok().filter(|v| *v > 0);
        }
    }

    let product_name = display
        .as_ref()
        .map(|d| d.product_name.clone())
        .unwrap_or_else(|| ident.namespace.clone());
    let short_name = display
        .as_ref()
        .map(|d| d.short_name.clone())
        .unwrap_or_else(|| product_name.clone());
    let product_uid = format!("{}-adr", ident.namespace);

    BrandExportIdentity {
        product_name,
        short_name,
        publisher: publisher.unwrap_or_else(|| ident.domain.clone()),
        namespace: ident.namespace,
        domain: ident.domain,
        product_uid,
        iana_pen,
    }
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

fn unquote_yaml_scalar(raw: &str) -> String {
    if let Some(inner) = raw.strip_prefix('"').and_then(|s| s.strip_suffix('"')) {
        return inner.to_owned();
    }
    if let Some(inner) = raw.strip_prefix('\'').and_then(|s| s.strip_suffix('\'')) {
        return inner.to_owned();
    }
    raw.to_owned()
}

fn unquote_toml_string(raw: &str) -> String {
    unquote_yaml_scalar(raw)
}
