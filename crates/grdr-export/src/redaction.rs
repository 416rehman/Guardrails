// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::sync::OnceLock;

pub use grdr_model::redaction::{
    RedactionPolicy, export_field_max_chars, redact_untrusted_text, redact_untrusted_text_with,
    strip_control_and_bidi,
};
use grdr_schema::brand::{brand_identity, load_embedded_brand_display};
use serde::{Deserialize, Serialize};

const EMBEDDED_BRAND_TOML: &str = include_str!("../../../contracts/interface/brand/brand.toml");

static DEFAULT_BRAND_IDENTITY: OnceLock<BrandExportIdentity> = OnceLock::new();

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

fn unquote_toml_string(raw: &str) -> String {
    if let Some(inner) = raw.strip_prefix('"').and_then(|s| s.strip_suffix('"')) {
        return inner.to_owned();
    }
    if let Some(inner) = raw.strip_prefix('\'').and_then(|s| s.strip_suffix('\'')) {
        return inner.to_owned();
    }
    raw.to_owned()
}
