// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Deterministic byte-level secret and PII recogniser rules (`D-10`, `D-28`).

use grdr_crypto::{domain_hmac_sha256, encode_lower_hex};
use grdr_model::content_recognisers::scan_layer_recogniser_matches;
pub use grdr_model::content_recognisers::{iban_valid, luhn_valid};

use crate::analyze::content::{ContentFindingMatch, FindingDetectorKind};
use crate::analyze::pack_lists::{ContentRecogniserCatalog, default_content_recognisers};
use crate::analyze::types::{AnalyzeFact, FactOriginTag, Span};

const FINDING_HMAC_DOMAIN: &str = "grdr.analyze.finding.v1";

/// Scans raw bytes for secret and PII findings at `layer` using signed YAML recognisers.
pub(crate) fn scan_layer_bytes(
    data: &[u8],
    offset_base: usize,
    layer: u8,
    hmac_key: Option<&[u8]>,
    matches: &mut Vec<ContentFindingMatch>,
    facts: &mut Vec<AnalyzeFact>,
) -> Result<(), &'static str> {
    let catalog = default_content_recognisers()?;
    scan_layer_bytes_with_catalog(data, offset_base, layer, hmac_key, catalog, matches, facts);
    Ok(())
}

/// Scans raw bytes against an explicit dynamically loaded `ContentRecogniserCatalog`.
pub(crate) fn scan_layer_bytes_with_catalog(
    data: &[u8],
    offset_base: usize,
    layer: u8,
    hmac_key: Option<&[u8]>,
    catalog: &ContentRecogniserCatalog,
    matches: &mut Vec<ContentFindingMatch>,
    facts: &mut Vec<AnalyzeFact>,
) {
    for hit in scan_layer_recogniser_matches(data, offset_base, catalog) {
        let rel_start = hit.start.saturating_sub(offset_base);
        let rel_end = hit.end.saturating_sub(offset_base);
        let matched_bytes = data.get(rel_start..rel_end).unwrap_or(&[]);
        push_finding(
            hit.detector_kind,
            &hit.rule_kind,
            hit.start,
            hit.end,
            matched_bytes,
            layer,
            hmac_key,
            matches,
            facts,
        );
    }
}

#[allow(clippy::too_many_arguments)]
fn push_finding(
    detector_kind: FindingDetectorKind,
    label: &str,
    start: usize,
    end: usize,
    matched_bytes: &[u8],
    layer: u8,
    hmac_key: Option<&[u8]>,
    matches: &mut Vec<ContentFindingMatch>,
    facts: &mut Vec<AnalyzeFact>,
) {
    let span = Span::from_usize(start, end);
    let digest = match hmac_key {
        Some(key) => {
            let mac = domain_hmac_sha256(key, FINDING_HMAC_DOMAIN, matched_bytes);
            encode_lower_hex(&mac)
        }
        None => String::new(),
    };
    matches.push(ContentFindingMatch {
        detector_kind,
        label: label.to_owned(),
        span,
        sha256_hex: digest,
        origin: FactOriginTag::Deterministic,
        decoded_layer: layer,
    });
    match detector_kind {
        FindingDetectorKind::Secret => {
            facts.push(AnalyzeFact {
                key: "content.secret".into(),
                value: label.to_owned(),
                origin: FactOriginTag::Deterministic,
                span: Some(span),
            });
            facts.push(AnalyzeFact {
                key: "secret.type".into(),
                value: label.to_owned(),
                origin: FactOriginTag::Deterministic,
                span: Some(span),
            });
        }
        FindingDetectorKind::Pii => {
            facts.push(AnalyzeFact {
                key: "pii.class".into(),
                value: label.to_owned(),
                origin: FactOriginTag::Deterministic,
                span: Some(span),
            });
        }
    }
}
