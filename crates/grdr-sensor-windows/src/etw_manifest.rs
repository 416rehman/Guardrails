// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Signed Windows ETW event-source manifest (`contracts/interface/brand/etw-sources.json`).
//!
//! Each provider declares its decoder id, trust grade, lineage filter, claimed-PID expectation,
//! and the keywords Guardrails consumes (`MatchAnyKeyword`), so busy providers such as Kernel-File
//! deliver only path-carrying events.

use std::collections::{BTreeMap, HashSet};
use std::sync::Arc;

use grdr_crypto::verify_bytes;
use grdr_model::{KeyPurpose, TrustedKeyInfo};
use serde::{Deserialize, Deserializer};

use crate::WindowsSensorError;
use crate::etw::{EtwDecoderId, EtwProvenanceGrade};
use crate::win_etw::{ParsedGuid, parse_guid_str};

const SIGNATURE_DOMAIN: &str = "grdr.collector.etw.v1";
const EMBEDDED_MANIFEST: &str = include_str!("../../../contracts/interface/brand/etw-sources.json");
const EMBEDDED_SIGNATURE: &str = include_str!("../../../contracts/interface/brand/etw-sources.sig");
const EMBEDDED_KEY: &str = include_str!("../../../contracts/interface/brand/etw-sources.pub");

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EtwProviderSpec {
    pub provider_name: String,
    pub provider_guid: ParsedGuid,
    pub decoder_id: EtwDecoderId,
    pub grade: EtwProvenanceGrade,
    pub agent_lineage_only: bool,
    /// Require a payload process ID when checking the identity of a user-mode emitter.
    pub carries_claimed_pid: bool,
    /// `MatchAnyKeyword` the session enables the provider with: union of manifest keywords.
    pub match_any_keyword: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EtwSessionDescriptor {
    pub(crate) session_name: String,
    #[cfg_attr(not(windows), allow(dead_code))]
    pub(crate) session_guid: ParsedGuid,
    pub(crate) providers: Arc<[EtwProviderSpec]>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EventSourcesManifest {
    schema: String,
    providers: Vec<ProviderManifestEntry>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ProviderManifestEntry {
    provider_name: String,
    #[serde(deserialize_with = "deserialize_guid")]
    provider_guid: ParsedGuid,
    decoder_id: EtwDecoderId,
    grade: EtwProvenanceGrade,
    agent_lineage_only: bool,
    carries_claimed_pid: bool,
    keywords: BTreeMap<String, String>,
}

impl EtwSessionDescriptor {
    /// Accept an event-source list signed by an operator key pinned for this purpose.
    pub fn from_signed_manifest(
        manifest: &str,
        signature: &str,
        operator_keys: &[TrustedKeyInfo],
    ) -> Result<Self, WindowsSensorError> {
        let keys = operator_keys
            .iter()
            .filter(|key| key.allows(KeyPurpose::EtwSources))
            .map(|key| key.public_key_b64.as_str());
        Self::load(manifest, signature, keys)
    }

    pub fn session_name(&self) -> &str {
        &self.session_name
    }

    pub fn session_guid(&self) -> ParsedGuid {
        self.session_guid
    }

    pub fn providers(&self) -> &[EtwProviderSpec] {
        &self.providers
    }

    fn load<'a>(
        manifest: &str,
        signature: &str,
        trusted_keys: impl IntoIterator<Item = &'a str>,
    ) -> Result<Self, WindowsSensorError> {
        if !trusted_keys
            .into_iter()
            .any(|key| verify_bytes(key, SIGNATURE_DOMAIN, manifest.as_bytes(), signature).is_ok())
        {
            return Err(WindowsSensorError::Etw(
                "untrusted event-source manifest signature".into(),
            ));
        }
        let EventSourcesManifest { schema, providers } = serde_json::from_str(manifest)
            .map_err(|_| WindowsSensorError::Etw("invalid event-source manifest".into()))?;
        if schema != SIGNATURE_DOMAIN || providers.is_empty() {
            return Err(WindowsSensorError::Etw(
                "unsupported or empty event-source manifest".into(),
            ));
        }
        let mut guids = HashSet::new();
        let mut specs = Vec::with_capacity(providers.len());
        for entry in providers {
            if !guids.insert(entry.provider_guid) {
                return Err(WindowsSensorError::Etw(
                    "duplicate event-source GUID".into(),
                ));
            }
            if entry.provider_guid == ParsedGuid::NIL
                || entry.provider_name.trim().is_empty()
                || entry.provider_name.chars().any(char::is_control)
            {
                return Err(WindowsSensorError::Etw(
                    "invalid event-source identity".into(),
                ));
            }
            let match_any_keyword = keyword_mask(&entry.provider_name, &entry.keywords)?;
            specs.push(EtwProviderSpec {
                provider_name: entry.provider_name,
                provider_guid: entry.provider_guid,
                decoder_id: entry.decoder_id,
                grade: entry.grade,
                agent_lineage_only: entry.agent_lineage_only,
                carries_claimed_pid: entry.carries_claimed_pid,
                match_any_keyword,
            });
        }
        let brand = grdr_schema::brand::embedded()
            .map_err(|err| WindowsSensorError::Etw(err.to_string()))?;
        let session_guid = parse_guid_str(&brand.os_identity.windows_etw_session_guid)?;
        if session_guid == ParsedGuid::NIL {
            return Err(WindowsSensorError::Etw(
                "ETW session GUID cannot be nil".into(),
            ));
        }
        Ok(Self {
            session_name: brand.os_identity.windows_etw_session_name.clone(),
            session_guid,
            providers: specs.into(),
        })
    }
}

pub fn default_etw_session_descriptor() -> Result<EtwSessionDescriptor, WindowsSensorError> {
    EtwSessionDescriptor::load(EMBEDDED_MANIFEST, EMBEDDED_SIGNATURE, [EMBEDDED_KEY])
}

fn deserialize_guid<'de, D: Deserializer<'de>>(de: D) -> Result<ParsedGuid, D::Error> {
    let raw = String::deserialize(de)?;
    parse_guid_str(&raw).map_err(serde::de::Error::custom)
}

fn keyword_mask(
    provider: &str,
    keywords: &BTreeMap<String, String>,
) -> Result<u64, WindowsSensorError> {
    let invalid =
        |why: String| WindowsSensorError::Etw(format!("ETW provider `{provider}`: {why}"));
    let mut mask = 0u64;
    for (name, raw) in keywords {
        let bits = raw
            .strip_prefix("0x")
            .and_then(|hex| u64::from_str_radix(hex, 16).ok())
            .filter(|bits| *bits != 0)
            .ok_or_else(|| {
                invalid(format!(
                    "keyword `{name}` value `{raw}` is not a non-zero hex mask"
                ))
            })?;
        mask |= bits;
    }
    if mask == 0 {
        return Err(invalid("declares no keywords".into()));
    }
    if mask == u64::MAX {
        return Err(invalid("subscribes to every keyword".into()));
    }
    Ok(mask)
}

#[cfg(test)]
pub(crate) mod tests {
    use grdr_crypto::SigningKeypair;
    use serde_json::{Value, json};

    use super::*;

    pub(crate) const ADDED_GUID: &str = "0707fd2e-664e-4779-a3a3-82e443c1d90b";

    fn with_added_source() -> Value {
        let mut manifest: Value =
            serde_json::from_str(EMBEDDED_MANIFEST).expect("default manifest");
        manifest["providers"]
            .as_array_mut()
            .expect("providers")
            .push(json!({
                "provider_name": "Example file source",
                "provider_guid": ADDED_GUID,
                "decoder_id": "kernel_file",
                "grade": "observed_user",
                "agent_lineage_only": false,
                "carries_claimed_pid": true,
                "keywords": {
                    "EXAMPLE_FILE_DELETE": "0x400"
                }
            }));
        manifest
    }

    pub(crate) fn signed(raw: &str, purpose: KeyPurpose) -> (String, [TrustedKeyInfo; 1]) {
        let signer = SigningKeypair::from_seed([66; 32]);
        let signature = signer.sign_bytes(SIGNATURE_DOMAIN, raw.as_bytes());
        let key = TrustedKeyInfo::new("test", signer.public_key_b64(), &[purpose]);
        (signature, [key])
    }

    pub(crate) fn signed_sources_with_added_provider() -> EtwSessionDescriptor {
        let raw = with_added_source().to_string();
        let (sig, keys) = signed(&raw, KeyPurpose::EtwSources);
        EtwSessionDescriptor::from_signed_manifest(&raw, &sig, &keys).expect("signed provider list")
    }

    #[test]
    fn every_manifest_provider_has_a_scoped_keyword_mask() {
        let descriptor = default_etw_session_descriptor().expect("embedded manifest");
        let brand = &grdr_schema::brand::embedded()
            .expect("embedded brand")
            .os_identity;
        assert_eq!(descriptor.session_name(), brand.windows_etw_session_name);
        assert_eq!(
            descriptor.session_guid(),
            parse_guid_str(&brand.windows_etw_session_guid).expect("brand etw guid")
        );
        let providers = descriptor.providers();
        assert_eq!(providers.len(), 7);
        for spec in providers {
            assert_ne!(spec.match_any_keyword, 0, "{}", spec.provider_name);
            assert_ne!(spec.match_any_keyword, u64::MAX, "{}", spec.provider_name);
        }
        let file = providers
            .iter()
            .find(|p| p.decoder_id == EtwDecoderId::KernelFile)
            .expect("kernel file");
        assert_eq!(
            file.match_any_keyword, 0x1C00,
            "no FILENAME, CREATE or READ noise"
        );
        let process = providers
            .iter()
            .find(|p| p.decoder_id == EtwDecoderId::KernelProcess)
            .expect("kernel process");
        assert_eq!(process.match_any_keyword, 0x10);
    }

    #[test]
    fn signed_manifest_can_add_a_provider_using_an_existing_decoder() {
        let default = default_etw_session_descriptor().expect("default sources");
        let extended = signed_sources_with_added_provider();
        assert!(extended.providers().starts_with(default.providers()));
        let source = extended.providers().last().expect("added provider");
        assert_eq!(
            source.provider_guid,
            parse_guid_str(ADDED_GUID).expect("GUID")
        );
        assert_eq!(source.decoder_id, EtwDecoderId::KernelFile);
        assert_eq!(source.grade, EtwProvenanceGrade::ObservedUser);
        assert!(!source.agent_lineage_only);
        assert!(source.carries_claimed_pid);
        assert_eq!(source.match_any_keyword, 0x400);
    }

    #[test]
    fn refuses_tampered_manifests_and_keys_for_other_purposes() {
        let raw = with_added_source().to_string();
        let (sig, keys) = signed(&raw, KeyPurpose::EtwSources);
        assert!(
            EtwSessionDescriptor::from_signed_manifest(&format!("{raw}\n"), &sig, &keys).is_err()
        );
        let (sig, keys) = signed(&raw, KeyPurpose::PolicyBundle);
        assert!(EtwSessionDescriptor::from_signed_manifest(&raw, &sig, &keys).is_err());
    }

    #[test]
    fn refuses_signed_sources_with_unknown_decoders_duplicate_guids_or_invalid_keywords() {
        let template = with_added_source();
        let duplicate_guid = template["providers"][0]["provider_guid"].clone();
        for (field, bad) in [
            ("decoder_id", json!("unknown")),
            ("provider_guid", duplicate_guid),
            (
                "provider_guid",
                json!("00000000-0000-0000-0000-000000000000"),
            ),
            ("provider_guid", json!("invalid")),
            ("carries_claimed_pid", Value::Null),
            ("keywords", Value::Null),
            ("keywords", json!({})),
            ("keywords", json!({"a": "0x0"})),
            ("keywords", json!({"a": "16"})),
            ("keywords", json!({"a": "0xffffffffffffffff"})),
        ] {
            let mut invalid = template.clone();
            let entry = invalid["providers"]
                .as_array_mut()
                .expect("providers")
                .last_mut()
                .expect("source");
            if bad.is_null() {
                entry.as_object_mut().expect("source object").remove(field);
            } else {
                entry[field] = bad;
            }
            let raw = invalid.to_string();
            let (sig, keys) = signed(&raw, KeyPurpose::EtwSources);
            assert!(
                EtwSessionDescriptor::from_signed_manifest(&raw, &sig, &keys).is_err(),
                "{field}"
            );
        }
    }
}
