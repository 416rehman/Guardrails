// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::sync::OnceLock;

pub use grdr_model::redaction::{
    RedactionPolicy, cedar_rule_max_chars, export_field_max_chars, metadata_redaction_placeholder,
    redact_untrusted_text, redact_untrusted_text_with, strip_control_and_bidi,
    strip_control_and_bidi_full, strip_control_and_bidi_multiline,
    strip_control_and_bidi_multiline_full,
};
use grdr_schema::BrandManifest;
use serde::{Deserialize, Serialize};

static DEFAULT_BRAND_IDENTITY: OnceLock<BrandExportIdentity> = OnceLock::new();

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
