// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! The ETW providers the sensor subscribes to, read from `manifest/etw-providers.json`.
//!
//! Each provider names the keywords Guardrails consumes; their union is the provider's
//! `MatchAnyKeyword`, so a provider such as Kernel-File delivers only the path-carrying
//! events instead of every file open on the volume.

use std::collections::BTreeMap;

use serde::Deserialize;

use crate::WindowsSensorError;
use crate::etw::{EtwProvenanceGrade, EtwProviderKind, EtwProviderSpec};

const EMBEDDED_ETW_PROVIDERS: &str = include_str!("../manifest/etw-providers.json");

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ProviderManifest {
    providers: Vec<ProviderEntry>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ProviderEntry {
    kind: EtwProviderKind,
    provider_name: String,
    provider_guid: String,
    grade: EtwProvenanceGrade,
    agent_lineage_only: bool,
    carries_claimed_pid: bool,
    keywords: BTreeMap<String, String>,
}

/// Providers of the embedded manifest.
pub(crate) fn manifest_providers() -> Result<Vec<EtwProviderSpec>, WindowsSensorError> {
    parse_provider_manifest(EMBEDDED_ETW_PROVIDERS)
}

pub(crate) fn parse_provider_manifest(
    raw: &str,
) -> Result<Vec<EtwProviderSpec>, WindowsSensorError> {
    let manifest: ProviderManifest = serde_json::from_str(raw)
        .map_err(|err| WindowsSensorError::Etw(format!("ETW provider manifest: {err}")))?;
    manifest
        .providers
        .into_iter()
        .map(|entry| {
            let match_any_keyword = keyword_mask(&entry.provider_name, &entry.keywords)?;
            Ok(EtwProviderSpec {
                kind: entry.kind,
                provider_name: entry.provider_name,
                provider_guid: entry.provider_guid,
                grade: entry.grade,
                agent_lineage_only: entry.agent_lineage_only,
                carries_claimed_pid: entry.carries_claimed_pid,
                match_any_keyword,
            })
        })
        .collect()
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
mod tests {
    use super::*;

    #[test]
    fn every_manifest_provider_has_a_scoped_keyword_mask() {
        let providers = manifest_providers().expect("embedded manifest");
        assert_eq!(providers.len(), 7);
        for spec in &providers {
            assert_ne!(spec.match_any_keyword, 0, "{}", spec.provider_name);
            assert_ne!(spec.match_any_keyword, u64::MAX, "{}", spec.provider_name);
        }
        let file = providers
            .iter()
            .find(|p| p.kind == EtwProviderKind::KernelFile)
            .expect("kernel file");
        assert_eq!(
            file.match_any_keyword, 0x1C00,
            "no FILENAME, CREATE or READ noise"
        );
        let process = providers
            .iter()
            .find(|p| p.kind == EtwProviderKind::KernelProcess)
            .expect("kernel process");
        assert_eq!(process.match_any_keyword, 0x10);
    }

    #[test]
    fn malformed_keyword_declarations_are_refused() {
        let entry = |keywords: &str| {
            format!(
                r#"{{"providers":[{{"kind":"kernel_file","provider_name":"p","provider_guid":"edd08927-9cc4-4e65-b970-c2560fb5c289","grade":"observed_kernel","agent_lineage_only":true,"carries_claimed_pid":false,"keywords":{keywords}}}]}}"#
            )
        };
        assert!(parse_provider_manifest(&entry("{}")).is_err());
        assert!(parse_provider_manifest(&entry(r#"{"a":"0x0"}"#)).is_err());
        assert!(parse_provider_manifest(&entry(r#"{"a":"16"}"#)).is_err());
        assert!(parse_provider_manifest(&entry(r#"{"a":"0xffffffffffffffff"}"#)).is_err());
        assert_eq!(
            parse_provider_manifest(&entry(r#"{"a":"0x10","b":"0x20"}"#))
                .expect("valid")
                .first()
                .map(|p| p.match_any_keyword),
            Some(0x30)
        );
    }
}
