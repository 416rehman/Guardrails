// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Interoperability codecs for STIX 2.1, TAXII 2.1, MISP Event JSON, and OSV (`docs/design/14`).

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::codecs_tlp::{
    collect_tlp_red_marking_ids, extract_stix_tlp_level, has_tlp_red, has_warninglist_tag,
    stix_obj_has_tlp_red, tlp_marking_ref,
};
use crate::record::{
    ClaimDisposition, ClaimNature, EvidenceFeed, GrdrIntelId, IntelEvidence, IntelObservable,
    IntelRecord, IntelSeverity, MethodFamily, ObservableKind, ReviewState,
};
use crate::stix_pattern::{
    deterministic_stix_uuid, fallback_stix_id, parse_stix_pattern, stix_pattern_for_observable,
    validate_observable_value,
};
use crate::validators::enforce_json_nesting_depth;
use crate::{IntelError, embedded_limits};

const DEFAULT_STIX_TIMESTAMP: &str = "1970-01-01T00:00:00Z";
const MAX_STIX_OBJECTS: usize = 10_000;
const MAX_MISP_ATTRIBUTES: usize = 4_096;
const MAX_MISP_OBSERVABLES: usize = 512;
const MAX_CODEC_STRING_BYTES: usize = 4_096;
const MAX_JSON_SCAN_DEPTH: usize = 64;

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct StixDecodeReport {
    pub records: Vec<IntelRecord>,
    pub skipped_unsupported: usize,
    pub skipped_tlp_red: usize,
    pub skipped_invalid: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TaxiiEnvelope {
    #[serde(default)]
    pub more: bool,
    pub next: Option<String>,
    #[serde(default)]
    pub objects: Vec<Value>,
}

/// Encodes `IntelRecord` slices into a STIX 2.1 `bundle` JSON value using each record's
/// timestamp when present.
#[must_use]
pub fn encode_stix_bundle(records: &[IntelRecord], bundle_id: &str) -> Value {
    encode_stix_bundle_at(records, bundle_id, DEFAULT_STIX_TIMESTAMP)
}

/// Encodes `IntelRecord` slices into a STIX 2.1 `bundle` JSON value, using `fallback_rfc3339`
/// when a record carries no explicit timestamp.
#[must_use]
pub fn encode_stix_bundle_at(
    records: &[IntelRecord],
    bundle_id: &str,
    fallback_rfc3339: &str,
) -> Value {
    let mut objects = Vec::new();
    for rec in records {
        let ts = rec
            .timestamp
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or(fallback_rfc3339);
        for (idx, obs) in rec.observables.iter().enumerate() {
            if let Some(pattern) = stix_pattern_for_observable(obs) {
                let stix_uuid = deterministic_stix_uuid(rec.id.as_str(), idx);
                let mut obj = json!({
                    "type": "indicator",
                    "spec_version": "2.1",
                    "id": format!("indicator--{stix_uuid}"),
                    "name": rec.title,
                    "created": ts,
                    "modified": ts,
                    "valid_from": ts,
                    "pattern": pattern,
                    "pattern_type": "stix",
                    "revoked": rec.withdrawn,
                    "external_references": [{
                        "source_name": "guardrails-intel",
                        "external_id": rec.id.as_str()
                    }]
                });
                if let Some(map) = obj.as_object_mut() {
                    if let Some(ref until) = rec.valid_until
                        && !until.trim().is_empty()
                    {
                        map.insert("valid_until".to_owned(), json!(until));
                    }
                    if let Some(tlp) = rec.tlp {
                        map.insert(
                            "object_marking_refs".to_owned(),
                            json!([tlp_marking_ref(tlp)]),
                        );
                    }
                }
                objects.push(obj);
            }
        }
    }
    json!({
        "type": "bundle",
        "id": bundle_id,
        "objects": objects
    })
}

/// Decodes a STIX 2.1 bundle JSON payload into `IntelRecord` entries, skipping unsupported
/// indicators individually rather than aborting the entire bundle.
pub fn decode_stix_bundle(raw_json: &str, org_id: &str) -> Result<Vec<IntelRecord>, IntelError> {
    Ok(decode_stix_bundle_resilient(raw_json, org_id)?.records)
}

/// Decodes a STIX 2.1 bundle JSON payload and reports how many indicators were skipped.
pub fn decode_stix_bundle_resilient(
    raw_json: &str,
    org_id: &str,
) -> Result<StixDecodeReport, IntelError> {
    enforce_codec_json_cap(raw_json, true)?;
    let val: Value = serde_json::from_str(raw_json)
        .map_err(|_| IntelError::CodecParse("invalid STIX bundle JSON".into()))?;
    if val.get("type").and_then(Value::as_str) != Some("bundle") {
        return Err(IntelError::CodecParse(
            "STIX root must have `type = bundle`".into(),
        ));
    }
    let objects = val
        .get("objects")
        .and_then(Value::as_array)
        .ok_or_else(|| IntelError::CodecParse("STIX bundle missing `objects` array".into()))?;
    decode_stix_objects_resilient(objects, org_id)
}

/// Decodes a TAXII 2.1 collection envelope into `IntelRecord` entries.
pub fn decode_taxii_envelope(
    raw_json: &str,
    org_id: &str,
) -> Result<(TaxiiEnvelope, Vec<IntelRecord>), IntelError> {
    let (env, report) = decode_taxii_envelope_resilient(raw_json, org_id)?;
    Ok((env, report.records))
}

/// Decodes a TAXII 2.1 collection envelope and reports skipped indicators.
pub fn decode_taxii_envelope_resilient(
    raw_json: &str,
    org_id: &str,
) -> Result<(TaxiiEnvelope, StixDecodeReport), IntelError> {
    enforce_codec_json_cap(raw_json, true)?;
    let env: TaxiiEnvelope = serde_json::from_str(raw_json)
        .map_err(|_| IntelError::CodecParse("invalid TAXII envelope schema".into()))?;
    let report = decode_stix_objects_resilient(&env.objects, org_id)?;
    Ok((env, report))
}

/// Encodes `IntelRecord` into MISP Event JSON format.
#[must_use]
pub fn encode_misp_event(rec: &IntelRecord) -> Value {
    let attrs: Vec<Value> = rec
        .observables
        .iter()
        .map(|obs| {
            let attr_type = match obs.kind {
                ObservableKind::Sha256 => "sha256",
                ObservableKind::Domain => "domain",
                ObservableKind::Url => "url",
                ObservableKind::IpAddress => "ip-dst",
                ObservableKind::Cve => "vulnerability",
                ObservableKind::PackagePurl => "purl",
                _ => "text",
            };
            json!({
                "type": attr_type,
                "category": "Network activity",
                "value": obs.value,
                "to_ids": !rec.withdrawn
            })
        })
        .collect();
    json!({
        "Event": {
            "info": rec.title,
            "threat_level_id": "1",
            "Attribute": attrs
        }
    })
}

/// Decodes a MISP Event JSON payload into an `IntelRecord`, enforcing `to_ids == true`,
/// warninglist drops, and TLP restrictions (`docs/design/14`).
pub fn decode_misp_event(raw_json: &str, assigned_id: &str) -> Result<IntelRecord, IntelError> {
    enforce_codec_json_cap(raw_json, false)?;
    let id = GrdrIntelId::parse(assigned_id)?;
    let val: Value = serde_json::from_str(raw_json)
        .map_err(|_| IntelError::CodecParse("invalid MISP JSON".into()))?;
    let event = val
        .get("Event")
        .ok_or_else(|| IntelError::CodecParse("missing MISP `Event` object".into()))?;
    if has_tlp_red(event) {
        return Err(IntelError::CodecParse(
            "MISP Event marked `tlp:red` cannot be imported into shared feeds".into(),
        ));
    }
    let info = event
        .get("info")
        .and_then(Value::as_str)
        .unwrap_or("MISP Event");
    if info.len() > MAX_CODEC_STRING_BYTES || info.chars().any(char::is_control) {
        return Err(IntelError::CodecParse(
            "MISP Event `info` contains control characters or exceeds bound".into(),
        ));
    }
    let attrs = event
        .get("Attribute")
        .and_then(Value::as_array)
        .ok_or_else(|| IntelError::CodecParse("MISP Event missing `Attribute` array".into()))?;
    if attrs.len() > MAX_MISP_ATTRIBUTES {
        return Err(IntelError::CodecParse(
            "MISP Event `Attribute` array exceeds bound".into(),
        ));
    }

    let mut observables = Vec::new();
    for attr in attrs {
        if attr.get("to_ids").and_then(Value::as_bool) != Some(true) {
            continue;
        }
        if has_warninglist_tag(attr) || has_tlp_red(attr) {
            continue;
        }
        let Some(val_str) = attr.get("value").and_then(Value::as_str) else {
            continue;
        };
        if val_str.len() > MAX_CODEC_STRING_BYTES {
            continue;
        }
        let (kind, cleaned_val) = match attr.get("type").and_then(Value::as_str).unwrap_or("") {
            "sha256" => (ObservableKind::Sha256, val_str),
            "filename|sha256" => {
                let Some((_, hash)) = val_str.rsplit_once('|') else {
                    continue;
                };
                (ObservableKind::Sha256, hash.trim())
            }
            "domain" | "hostname" => (ObservableKind::Domain, val_str),
            "url" => (ObservableKind::Url, val_str),
            "ip-dst" | "ip-src" => (ObservableKind::IpAddress, val_str),
            "vulnerability" => (ObservableKind::Cve, val_str),
            "purl" => (ObservableKind::PackagePurl, val_str),
            "text" if val_str.trim().starts_with("pkg:") => {
                (ObservableKind::PackagePurl, val_str.trim())
            }
            _ => continue,
        };
        if validate_observable_value(kind, cleaned_val).is_err() {
            continue;
        }
        if observables.len() >= MAX_MISP_OBSERVABLES {
            return Err(IntelError::CodecParse(
                "MISP Event observables exceed record bound".into(),
            ));
        }
        observables.push(IntelObservable {
            kind,
            value: cleaned_val.to_owned(),
            version_range: None,
        });
    }
    if observables.is_empty() {
        return Err(IntelError::CodecParse(
            "MISP event contained zero supported `to_ids: true` observables".into(),
        ));
    }
    Ok(IntelRecord {
        id,
        title: info.to_owned(),
        severity: IntelSeverity::High,
        withdrawn: false,
        observables,
        evidence: vec![IntelEvidence {
            feed: EvidenceFeed::VendorAdvisory,
            organisation: "MISP Feed".into(),
            method_family: MethodFamily::AdvisoryFeed,
            nature: ClaimNature::Suspicious,
            review_state: ReviewState::Unreviewed,
            disposition: ClaimDisposition::Active,
            reference_url: None,
            based_on_organisation: None,
            summary: info.to_owned(),
        }],
        timestamp: event.get("date").and_then(Value::as_str).map(str::to_owned),
        valid_until: None,
        tlp: None,
        withdrawal_tombstone: None,
    })
}

/// Encodes an `IntelRecord` into Open Source Vulnerabilities (OSV 1.6) JSON.
#[must_use]
pub fn encode_osv_record(rec: &IntelRecord) -> Value {
    let affected: Vec<Value> = rec
        .observables
        .iter()
        .filter(|o| o.kind == ObservableKind::PackagePurl)
        .map(|o| {
            json!({
                "package": { "purl": o.value },
                "database_specific": { "version_range": o.version_range }
            })
        })
        .collect();
    if rec.withdrawn {
        json!({
            "schema_version": "1.6.0",
            "id": rec.id.as_str(),
            "summary": rec.title,
            "withdrawn": DEFAULT_STIX_TIMESTAMP,
            "affected": affected
        })
    } else {
        json!({
            "schema_version": "1.6.0",
            "id": rec.id.as_str(),
            "summary": rec.title,
            "affected": affected
        })
    }
}

fn decode_stix_objects_resilient(
    objects: &[Value],
    org_id: &str,
) -> Result<StixDecodeReport, IntelError> {
    if org_id.trim().is_empty() || org_id.len() > 128 || org_id.chars().any(char::is_control) {
        return Err(IntelError::CodecParse("invalid STIX/TAXII org_id".into()));
    }
    if objects.len() > MAX_STIX_OBJECTS {
        return Err(IntelError::CodecParse(
            "STIX objects array exceeds bundle bound".into(),
        ));
    }
    let tlp_red_ids = collect_tlp_red_marking_ids(objects);
    let mut report = StixDecodeReport::default();
    for (idx, obj) in objects.iter().enumerate() {
        if obj.get("type").and_then(Value::as_str) != Some("indicator") {
            continue;
        }
        if stix_obj_has_tlp_red(obj, &tlp_red_ids) {
            report.skipped_tlp_red = report.skipped_tlp_red.saturating_add(1);
            continue;
        }
        if let Some(pt) = obj.get("pattern_type")
            && pt.as_str() != Some("stix")
        {
            report.skipped_unsupported = report.skipped_unsupported.saturating_add(1);
            continue;
        }
        let Some(pattern) = obj.get("pattern").and_then(Value::as_str) else {
            report.skipped_invalid = report.skipped_invalid.saturating_add(1);
            continue;
        };
        if pattern.len() > MAX_CODEC_STRING_BYTES {
            report.skipped_invalid = report.skipped_invalid.saturating_add(1);
            continue;
        }
        let Ok(obs) = parse_stix_pattern(pattern) else {
            report.skipped_unsupported = report.skipped_unsupported.saturating_add(1);
            continue;
        };
        let parsed_ext = obj
            .get("external_references")
            .and_then(Value::as_array)
            .and_then(|arr| arr.first())
            .and_then(|r| r.get("external_id"))
            .and_then(Value::as_str)
            .and_then(|raw| GrdrIntelId::parse(raw).ok());
        let ext_id = match parsed_ext {
            Some(id) => id,
            None => fallback_stix_id(org_id, idx, pattern)?,
        };
        let title = obj
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or("STIX indicator");
        if title.len() > MAX_CODEC_STRING_BYTES || title.chars().any(char::is_control) {
            report.skipped_invalid = report.skipped_invalid.saturating_add(1);
            continue;
        }
        let revoked = obj.get("revoked").and_then(Value::as_bool).unwrap_or(false);
        let timestamp = obj
            .get("modified")
            .or_else(|| obj.get("created"))
            .or_else(|| obj.get("valid_from"))
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty() && s.len() <= 64 && !s.chars().any(char::is_control))
            .map(str::to_owned);
        let valid_until = obj
            .get("valid_until")
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty() && s.len() <= 64 && !s.chars().any(char::is_control))
            .map(str::to_owned);
        let tlp = extract_stix_tlp_level(obj, objects);
        report.records.push(IntelRecord {
            id: ext_id,
            title: title.to_owned(),
            severity: IntelSeverity::High,
            withdrawn: revoked,
            observables: vec![obs],
            evidence: vec![IntelEvidence {
                feed: EvidenceFeed::VendorAdvisory,
                organisation: org_id.to_owned(),
                method_family: MethodFamily::AdvisoryFeed,
                nature: ClaimNature::Suspicious,
                review_state: ReviewState::Unreviewed,
                disposition: ClaimDisposition::Active,
                reference_url: None,
                based_on_organisation: None,
                summary: title.to_owned(),
            }],
            timestamp,
            valid_until,
            tlp,
            withdrawal_tombstone: None,
        });
    }
    Ok(report)
}

fn enforce_codec_json_cap(raw_json: &str, multi_record: bool) -> Result<(), IntelError> {
    let limits = embedded_limits().map_err(|msg| IntelError::CodecParse(msg.into()))?;
    let max_bytes = if multi_record {
        limits.server.ingest.max_body_bytes
    } else {
        limits.endpoint.ipc.max_frame_bytes
    };
    if raw_json.len() > max_bytes {
        return Err(IntelError::CodecParse(format!(
            "codec payload {} bytes exceeds limit ({max_bytes})",
            raw_json.len()
        )));
    }
    enforce_json_nesting_depth(raw_json, MAX_JSON_SCAN_DEPTH)
        .map_err(|msg| IntelError::CodecParse(msg.into()))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::*;
    use crate::codecs_tlp::{
        STIX_TLP_AMBER_STRICT_V2_ID, STIX_TLP_GREEN_V1_ID, STIX_TLP_GREEN_V2_ID,
        STIX_TLP_RED_V1_ID, STIX_TLP_RED_V2_ID,
    };
    use crate::record::TlpLevel;

    #[test]
    fn stix_taxii_misp_and_osv_codecs_roundtrip() {
        let rec = IntelRecord {
            id: GrdrIntelId::parse("GRDRI-2026-00100").expect("id"),
            title: "Malicious payload domain".into(),
            severity: IntelSeverity::High,
            withdrawn: false,
            observables: vec![
                IntelObservable {
                    kind: ObservableKind::Domain,
                    value: "bad.example".into(),
                    version_range: None,
                },
                IntelObservable {
                    kind: ObservableKind::PackagePurl,
                    value: "pkg:pypi/evil-pkg".into(),
                    version_range: Some(">=1.0.0,<1.2.0".into()),
                },
                IntelObservable {
                    kind: ObservableKind::IpAddress,
                    value: "2001:db8::1".into(),
                    version_range: None,
                },
            ],
            evidence: Vec::new(),
            timestamp: Some("2026-12-01T12:00:00Z".into()),
            valid_until: Some("2027-01-01T12:00:00Z".into()),
            tlp: Some(TlpLevel::Amber),
            withdrawal_tombstone: None,
        };
        let bundle = encode_stix_bundle(std::slice::from_ref(&rec), "bundle--1");
        let parsed = decode_stix_bundle(&bundle.to_string(), "STIX-Org").expect("decode stix");
        assert_eq!(parsed.len(), 3);
        assert_eq!(
            parsed
                .first()
                .and_then(|r| r.observables.first())
                .map(|o| o.value.as_str()),
            Some("bad.example")
        );
        assert_eq!(
            parsed.first().and_then(|r| r.timestamp.as_deref()),
            Some("2026-12-01T12:00:00Z")
        );
        assert_eq!(
            parsed.first().and_then(|r| r.valid_until.as_deref()),
            Some("2027-01-01T12:00:00Z")
        );
        assert_eq!(parsed.first().and_then(|r| r.tlp), Some(TlpLevel::Amber));
        assert!(
            bundle["objects"][1]["pattern"]
                .as_str()
                .expect("purl")
                .starts_with("[x-grdr-purl:value =")
        );
        assert!(
            bundle["objects"][2]["pattern"]
                .as_str()
                .expect("ipv6")
                .starts_with("[ipv6-addr:value =")
        );

        let misp = encode_misp_event(&rec);
        let parsed_misp = decode_misp_event(&misp.to_string(), "GRDRI-2026-00101").expect("misp");
        assert_eq!(
            parsed_misp.observables.first().map(|o| o.value.as_str()),
            Some("bad.example")
        );

        let osv = encode_osv_record(&rec);
        assert_eq!(
            osv.get("id").and_then(Value::as_str),
            Some("GRDRI-2026-00100")
        );
        assert!(osv.get("withdrawn").is_none());

        let withdrawn_rec = IntelRecord {
            withdrawn: true,
            ..rec
        };
        let osv_w = encode_osv_record(&withdrawn_rec);
        assert!(osv_w.get("withdrawn").and_then(Value::as_str).is_some());
    }

    #[test]
    fn negative_cases_reject_stix_injection_negation_md5_and_misp_non_ids_warninglists() {
        let injected = IntelObservable {
            kind: ObservableKind::Domain,
            value: "x'] OR [domain-name:value LIKE '%".into(),
            version_range: None,
        };
        let pat = stix_pattern_for_observable(&injected).expect("pattern");
        assert!(pat.contains("\\'"));
        assert!(parse_stix_pattern(&pat).is_err());

        for bad_pat in [
            "[domain-name:value != 'good.example']",
            "[domain-name:value = 'a.example'] OR [domain-name:value = 'b.example']",
            "[domain-name:value = 'a.example' AND domain-name:value = 'b.example']",
            "[file:hashes.'MD5' = 'd41d8cd98f00b204e9800998ecf8427e']",
            "[file:hashes.'SHA-1' = 'da39a3ee5e6b4b0d3255bfef95601890afd80709']",
            "[ipv4-addr:value = 'not-an-ip']",
        ] {
            assert!(
                parse_stix_pattern(bad_pat).is_err(),
                "expected rejection of `{bad_pat}`"
            );
        }

        let misp_filtered = serde_json::json!({
            "Event": {
                "info": "Mixed MISP",
                "Attribute": [
                    { "type": "domain", "value": "context-only.example", "to_ids": false },
                    { "type": "domain", "value": "warned.example", "to_ids": true, "Tag": [{ "name": "misp:warninglist" }] }
                ]
            }
        })
        .to_string();
        assert!(decode_misp_event(&misp_filtered, "GRDRI-2026-00102").is_err());

        let tlp_red = serde_json::json!({
            "Event": {
                "info": "Secret",
                "Tag": [{ "name": "tlp:red" }],
                "Attribute": [{ "type": "domain", "value": "bad.example", "to_ids": true }]
            }
        })
        .to_string();
        assert!(decode_misp_event(&tlp_red, "GRDRI-2026-00103").is_err());
    }

    #[test]
    fn round2_codecs_stix_tlp_red_url_scheme_domain_syntax_uuid_and_caps() {
        // STIX 2.1 standard TLP:RED (v1 and OASIS TLP 2.0) must be dropped,
        // whereas TLP:WHITE and OASIS TLP 2.0 GREEN (`bab4a63c`) pass through.
        for tlp_red_id in [STIX_TLP_RED_V1_ID, STIX_TLP_RED_V2_ID] {
            let stix_red = serde_json::json!({
                "type": "bundle",
                "id": "bundle--11111111-1111-4111-8111-111111111111",
                "objects": [{
                    "type": "indicator",
                    "id": "indicator--22222222-2222-4222-8222-222222222222",
                    "name": "Secret Red Threat",
                    "pattern_type": "stix",
                    "pattern": "[domain-name:value = 'red-only.example']",
                    "object_marking_refs": [tlp_red_id]
                }]
            })
            .to_string();
            assert!(
                decode_stix_bundle(&stix_red, "OrgA").unwrap().is_empty(),
                "expected {tlp_red_id} to drop indicator"
            );
        }
        let stix_green_v2 = serde_json::json!({
            "type": "bundle",
            "id": "bundle--11111111-1111-4111-8111-111111111111",
            "objects": [{
                "type": "indicator",
                "id": "indicator--22222222-2222-4222-8222-222222222222",
                "name": "Public Green v2 Threat",
                "pattern_type": "stix",
                "pattern": "[domain-name:value = 'green-v2.example']",
                "object_marking_refs": [STIX_TLP_GREEN_V2_ID]
            }]
        })
        .to_string();
        let green_recs = decode_stix_bundle(&stix_green_v2, "OrgA").unwrap();
        assert_eq!(green_recs.len(), 1);
        assert_eq!(green_recs[0].tlp, Some(TlpLevel::Green));
        let stix_white = serde_json::json!({
            "type": "bundle",
            "id": "bundle--11111111-1111-4111-8111-111111111111",
            "objects": [{
                "type": "indicator",
                "id": "indicator--22222222-2222-4222-8222-222222222222",
                "name": "Public White Threat",
                "pattern_type": "stix",
                "pattern": "[domain-name:value = 'white-ok.example']",
                "object_marking_refs": ["marking-definition--613f2e26-407d-48c7-9eca-b8e91df99dc9"]
            }]
        })
        .to_string();
        assert_eq!(decode_stix_bundle(&stix_white, "OrgA").unwrap().len(), 1);

        // Disallowed STIX URL schemes and invalid domain syntax fail strict parsing.
        assert!(parse_stix_pattern("[url:value = 'javascript:alert(1)']").is_err());
        assert!(parse_stix_pattern("[url:value = 'ftp://files.example/evil']").is_err());
        assert!(parse_stix_pattern("[domain-name:value = 'a..b.example']").is_err());
        assert!(parse_stix_pattern("[domain-name:value = '-bad.example']").is_err());
        assert!(parse_stix_pattern("[url:value = 'https://evil.example/a']").is_ok());

        // Encoded STIX indicator UUIDs must satisfy RFC 4122 v5 + variant bits.
        let rec = decode_misp_event(
            &serde_json::json!({
                "Event": {
                    "info": "Valid MISP",
                    "Attribute": [{ "type": "domain", "value": "uuid-check.example", "to_ids": true }]
                }
            })
            .to_string(),
            "GRDRI-2026-00104",
        )
        .unwrap();
        let stix_val = encode_stix_bundle(&[rec], "bundle--test");
        let obj_id = stix_val["objects"][0]["id"].as_str().unwrap();
        let uuid_part = obj_id.strip_prefix("indicator--").unwrap();
        let parts: Vec<&str> = uuid_part.split('-').collect();
        assert_eq!(parts.len(), 5);
        assert!(
            parts[2].starts_with('5'),
            "expected UUID v5 nibble in {obj_id}"
        );
        let var_first = parts[3].chars().next().unwrap();
        assert!(matches!(var_first, '8' | '9' | 'a' | 'b'));

        // Oversized TAXII / STIX / MISP / OSV payloads rejected before deep parsing.
        let limits = embedded_limits().expect("embedded limits");
        let huge_single = format!(
            "{{\"pad\":\"{}\"}}",
            "a".repeat(limits.endpoint.ipc.max_frame_bytes + 64)
        );
        let huge_bundle = format!(
            "{{\"objects\":[],\"pad\":\"{}\"}}",
            "a".repeat(limits.server.ingest.max_body_bytes + 64)
        );
        assert!(decode_taxii_envelope(&huge_bundle, "OrgA").is_err());
        assert!(decode_stix_bundle(&huge_bundle, "OrgA").is_err());
        assert!(decode_misp_event(&huge_single, "GRDRI-2026-00105").is_err());
    }

    #[test]
    fn round4_stix_granular_tlp_red_trimmed_tags_pattern_type_cve_and_p8_errors() {
        // 1. STIX 2.1 granular_markings[].marking_ref with TLP:RED (standard + custom + whitespace) dropped.
        let granular_red = serde_json::json!({
            "type": "bundle",
            "id": "bundle--11111111-1111-4111-8111-111111111111",
            "objects": [{
                "type": "indicator",
                "id": "indicator--22222222-2222-4222-8222-222222222222",
                "name": "Granular Red Threat",
                "pattern_type": "stix",
                "pattern": "[domain-name:value = 'granular-red.example']",
                "granular_markings": [{
                    "marking_ref": " marking-definition--5e57c739-391a-4eb3-b6be-7d15ca92d5ed ",
                    "selectors": ["pattern"]
                }]
            }]
        })
        .to_string();
        assert!(
            decode_stix_bundle(&granular_red, "OrgA")
                .unwrap()
                .is_empty()
        );

        let custom_red_def = serde_json::json!({
            "type": "bundle",
            "id": "bundle--11111111-1111-4111-8111-111111111111",
            "objects": [
                {
                    "type": "marking-definition",
                    "id": " marking-definition--custom-red ",
                    "definition_type": " tlp ",
                    "definition": { "tlp": " red " }
                },
                {
                    "type": "indicator",
                    "id": "indicator--22222222-2222-4222-8222-222222222222",
                    "name": "Custom Red",
                    "pattern_type": "stix",
                    "pattern": "[domain-name:value = 'custom-red.example']",
                    "granular_markings": [{
                        "marking_ref": "marking-definition--custom-red",
                        "selectors": ["pattern"]
                    }]
                }
            ]
        })
        .to_string();
        assert!(
            decode_stix_bundle(&custom_red_def, "OrgA")
                .unwrap()
                .is_empty()
        );

        // 2. MISP untrimmed " tlp:red " tag rejected, and invalid CVE rejected.
        let misp_padded_red = serde_json::json!({
            "Event": {
                "info": "Secret",
                "Tag": [{ "name": " tlp:red " }],
                "Attribute": [{ "type": "domain", "value": "bad.example", "to_ids": true }]
            }
        })
        .to_string();
        assert!(decode_misp_event(&misp_padded_red, "GRDRI-2026-00106").is_err());

        let misp_bad_cve = serde_json::json!({
            "Event": {
                "info": "Bad CVE",
                "Attribute": [{ "type": "vulnerability", "value": "NOT-A-CVE-123", "to_ids": true }]
            }
        })
        .to_string();
        assert!(decode_misp_event(&misp_bad_cve, "GRDRI-2026-00107").is_err());

        // 3. Non-stix pattern_type skipped individually, trailing `..` domain rejected, and no raw pattern echo in error.
        let non_stix = serde_json::json!({
            "type": "bundle",
            "id": "bundle--11111111-1111-4111-8111-111111111111",
            "objects": [{
                "type": "indicator",
                "id": "indicator--22222222-2222-4222-8222-222222222222",
                "name": "YARA rule",
                "pattern_type": "yara",
                "pattern": "[domain-name:value = 'bad.example']"
            }]
        })
        .to_string();
        let non_stix_report = decode_stix_bundle_resilient(&non_stix, "OrgA").unwrap();
        assert!(non_stix_report.records.is_empty());
        assert_eq!(non_stix_report.skipped_unsupported, 1);

        assert!(parse_stix_pattern("[domain-name:value = 'evil.example..']").is_err());
        assert!(parse_stix_pattern("[url:value = 'https://-bad.example/p']").is_err());
        assert!(parse_stix_pattern("[url:value = 'https://evil.example../p']").is_err());
        let misp_bad_url = serde_json::json!({
            "Event": {
                "info": "Bad URL host",
                "Attribute": [{ "type": "url", "value": "https://-bad.example/p", "to_ids": true }]
            }
        })
        .to_string();
        assert!(decode_misp_event(&misp_bad_url, "GRDRI-2026-00108").is_err());

        let mut years = BTreeSet::new();
        for idx in 0..256 {
            let id = fallback_stix_id("OrgWide", idx, "[domain-name:value = 'x.example']").unwrap();
            let year = id.as_str().split('-').nth(1).unwrap().to_owned();
            years.insert(year);
        }
        assert!(years.iter().any(|y| y.as_str() > "2093"));

        let err = parse_stix_pattern("SECRET_UNTRUSTED_PATTERN_ECHO").unwrap_err();
        assert!(!err.to_string().contains("SECRET_UNTRUSTED_PATTERN_ECHO"));
    }

    #[test]
    fn round6_taxii_envelope_schema_error_does_not_echo_untrusted_values() {
        let bad_taxii = serde_json::json!({
            "more": "UNTRUSTED_TAXII_SECRET_VALUE",
            "objects": []
        })
        .to_string();
        let err = decode_taxii_envelope(&bad_taxii, "OrgA").unwrap_err();
        assert!(!err.to_string().contains("UNTRUSTED_TAXII_SECRET_VALUE"));
    }

    #[test]
    fn resilient_stix_skips_compound_pattern_and_misp_parses_filename_sha256() {
        let bundle = serde_json::json!({
            "type": "bundle",
            "id": "bundle--mixed",
            "objects": [
                {
                    "type": "indicator",
                    "id": "indicator--11111111-1111-4111-8111-111111111111",
                    "name": "Compound skipped",
                    "pattern_type": "stix",
                    "pattern": "[domain-name:value = 'a.example'] OR [domain-name:value = 'b.example']"
                },
                {
                    "type": "indicator",
                    "id": "indicator--22222222-2222-4222-8222-222222222222",
                    "name": "Valid one",
                    "pattern_type": "stix",
                    "pattern": "[domain-name:value = 'good1.example']",
                    "created": "2026-11-15T10:00:00Z",
                    "valid_until": "2027-02-15T10:00:00Z",
                    "object_marking_refs": [STIX_TLP_GREEN_V1_ID]
                },
                {
                    "type": "indicator",
                    "id": "indicator--33333333-3333-4333-8333-333333333333",
                    "name": "Valid two",
                    "pattern_type": "stix",
                    "pattern": "[x-grdr-purl:value = 'pkg:pypi/Bad_Pkg@1.0']",
                    "modified": "2026-11-20T08:30:00Z",
                    "valid_until": "2027-03-01T00:00:00Z",
                    "object_marking_refs": [STIX_TLP_AMBER_STRICT_V2_ID]
                }
            ]
        })
        .to_string();
        let report = decode_stix_bundle_resilient(&bundle, "OrgA").unwrap();
        assert_eq!(report.skipped_unsupported, 1);
        assert_eq!(report.records.len(), 2);
        assert_eq!(
            report.records[0].timestamp.as_deref(),
            Some("2026-11-15T10:00:00Z")
        );
        assert_eq!(
            report.records[0].valid_until.as_deref(),
            Some("2027-02-15T10:00:00Z")
        );
        assert_eq!(report.records[0].tlp, Some(TlpLevel::Green));
        assert_eq!(report.records[1].tlp, Some(TlpLevel::AmberStrict));

        let sha = "a".repeat(64);
        let misp_combo = serde_json::json!({
            "Event": {
                "info": "Combined hash",
                "date": "2026-11-20",
                "Attribute": [
                    { "type": "filename|sha256", "value": format!("dropper.bin|{sha}"), "to_ids": true },
                    { "type": "purl", "value": "pkg:npm/bad-helper@1.0.0", "to_ids": true }
                ]
            }
        })
        .to_string();
        let rec = decode_misp_event(&misp_combo, "GRDRI-2026-00900").unwrap();
        assert_eq!(rec.observables.len(), 2);
        assert_eq!(rec.observables[0].value, sha);
        assert_eq!(rec.observables[1].kind, ObservableKind::PackagePurl);
        assert_eq!(rec.timestamp.as_deref(), Some("2026-11-20"));
    }

    #[test]
    fn tlp_precedence_inline_red_and_json_depth_and_redaction() {
        let multi = serde_json::json!({
            "type": "bundle",
            "id": "bundle--tlp",
            "objects": [
                {
                    "type": "marking-definition",
                    "id": "marking-definition--99999999-9999-4999-8999-999999999999",
                    "definition": { "tlp": "red" }
                },
                {
                    "type": "indicator",
                    "id": "indicator--44444444-4444-4444-8444-444444444444",
                    "name": "Inline red missing definition_type",
                    "pattern_type": "stix",
                    "pattern": "[domain-name:value = 'secret.example']",
                    "object_marking_refs": ["marking-definition--99999999-9999-4999-8999-999999999999"]
                },
                {
                    "type": "indicator",
                    "id": "indicator--55555555-5555-4555-8555-555555555555",
                    "name": "Granular amber overrides green",
                    "pattern_type": "stix",
                    "pattern": "[domain-name:value = 'mixed.example']",
                    "object_marking_refs": [STIX_TLP_GREEN_V2_ID],
                    "granular_markings": [{
                        "marking_ref": STIX_TLP_AMBER_STRICT_V2_ID,
                        "selectors": ["pattern"]
                    }]
                }
            ]
        })
        .to_string();
        let report = decode_stix_bundle_resilient(&multi, "OrgA").unwrap();
        assert_eq!(report.skipped_tlp_red, 1);
        assert_eq!(report.records.len(), 1);
        assert_eq!(report.records[0].tlp, Some(TlpLevel::AmberStrict));

        let deep = format!("{}{}", "[".repeat(80), "]".repeat(80));
        assert!(decode_stix_bundle_resilient(&deep, "OrgA").is_err());
        let bad_stix = "UNTRUSTED_STIX_TOKEN";
        assert!(
            !decode_stix_bundle_resilient(bad_stix, "OrgA")
                .unwrap_err()
                .to_string()
                .contains(bad_stix)
        );
        assert!(
            !decode_misp_event(bad_stix, "GRDRI-2026-00901")
                .unwrap_err()
                .to_string()
                .contains(bad_stix)
        );

        let taxii = serde_json::json!({
            "objects": [
                {
                    "type": "indicator",
                    "id": "indicator--66666666-6666-4666-8666-666666666666",
                    "name": "Compound",
                    "pattern_type": "stix",
                    "pattern": "[domain-name:value = 'a.example'] AND [domain-name:value = 'b.example']"
                },
                {
                    "type": "indicator",
                    "id": "indicator--77777777-7777-4777-8777-777777777777",
                    "name": "Ok",
                    "pattern_type": "stix",
                    "pattern": "[domain-name:value = 'ok.example']"
                }
            ]
        })
        .to_string();
        let (_, treport) = decode_taxii_envelope_resilient(&taxii, "OrgA").unwrap();
        assert_eq!(treport.skipped_unsupported, 1);
        assert_eq!(treport.records.len(), 1);
    }
}
