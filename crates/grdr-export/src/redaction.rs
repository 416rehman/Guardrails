// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::sync::OnceLock;

use grdr_crypto::sha256_hex;
use grdr_schema::BrandManifest;
use serde::{Deserialize, Serialize};
use url::Url;

use crate::ExportError;
use crate::secret_markers::{SecretMarkerPack, SecretSpans, default_secret_markers};

const DEFAULT_REDACT_MAX_CHARS: usize = 240;

static DEFAULT_BRAND_IDENTITY: OnceLock<BrandExportIdentity> = OnceLock::new();

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RedactionPolicy {
    StrictP8,
    MetadataOnly,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BrandExportIdentity {
    pub product_name: String,
    pub short_name: String,
    pub publisher: String,
    pub namespace: String,
    pub domain: String,
    pub product_uid: String,
    pub iana_pen: Option<u32>,
}

impl BrandExportIdentity {
    #[must_use]
    pub fn from_manifest(brand: &BrandManifest) -> Self {
        Self {
            product_name: brand.identity.product_name.clone(),
            short_name: brand.identity.short_name.clone(),
            publisher: brand.identity.publisher.clone(),
            namespace: brand.identity.namespace.clone(),
            domain: brand.identity.domain.clone(),
            product_uid: format!("{}-adr", brand.identity.namespace),
            iana_pen: brand.identity.iana_pen.filter(|pen| *pen > 0),
        }
    }
}

#[must_use]
pub fn embedded_brand_identity() -> &'static BrandExportIdentity {
    DEFAULT_BRAND_IDENTITY.get_or_init(|| {
        grdr_schema::brand::embedded()
            .map(BrandExportIdentity::from_manifest)
            .unwrap_or_default()
    })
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
