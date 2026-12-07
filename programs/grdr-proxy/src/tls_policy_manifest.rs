// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Embedded/external SWG coexistence manifest loading, bounded file trust checks,
//! region-template expansion, and enterprise SWG stand-down detection (`P14`).

use std::collections::BTreeMap;
use std::io::Read as _;
use std::path::Path;

use grdr_peer_os::fs_open::{OpenNofollowAccess, open_nofollow_file, verify_open_file_trust};
use grdr_wire::peer_auth::Profile;

use crate::ProxyError;
use crate::tls_policy::{InterceptEligibleHost, SwgCoexistenceManifest, SwgDetectionResult};

const EMBEDDED_SWG_MANIFEST_JSON: &str = include_str!("../manifests/swg_coexistence.json");
const MAX_SWG_MANIFEST_BYTES: usize = 1_048_576;
const REGION_PLACEHOLDER: &str = "{region}";

pub(crate) fn parse_swg_manifest_json(raw: &str) -> Result<SwgCoexistenceManifest, String> {
    let mut manifest: SwgCoexistenceManifest =
        serde_json::from_str(raw).map_err(|e| e.to_string())?;
    manifest.intercept_eligible_hosts =
        expand_region_templates(std::mem::take(&mut manifest.intercept_eligible_hosts))?;
    Ok(manifest)
}

fn expand_region_templates(
    entries: Vec<InterceptEligibleHost>,
) -> Result<Vec<InterceptEligibleHost>, String> {
    let mut out = Vec::with_capacity(entries.len());
    for entry in entries {
        let has_placeholder = entry.host_suffix.contains(REGION_PLACEHOLDER);
        match (has_placeholder, entry.regions.is_empty()) {
            (false, true) => out.push(entry),
            (false, false) => {
                return Err(format!(
                    "intercept_eligible_hosts `{}` lists regions but has no {REGION_PLACEHOLDER}",
                    entry.host_suffix
                ));
            }
            (true, true) => {
                return Err(format!(
                    "intercept_eligible_hosts `{}` has {REGION_PLACEHOLDER} but no regions",
                    entry.host_suffix
                ));
            }
            (true, false) => {
                for region in &entry.regions {
                    let valid = !region.is_empty()
                        && region
                            .bytes()
                            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
                    if !valid {
                        return Err(format!(
                            "invalid region `{region}` in intercept_eligible_hosts"
                        ));
                    }
                    out.push(InterceptEligibleHost {
                        host_suffix: entry.host_suffix.replace(REGION_PLACEHOLDER, region),
                        regions: Vec::new(),
                        provider_family: entry.provider_family.clone(),
                        route_kind: entry.route_kind.clone(),
                    });
                }
            }
        }
    }
    Ok(out)
}

pub fn load_swg_coexistence_manifest(
    profile: Profile,
) -> Result<SwgCoexistenceManifest, ProxyError> {
    if let Ok(path) = std::env::var("GRDR_PROXY_SWG_MANIFEST") {
        let trimmed = path.trim();
        if !trimmed.is_empty() {
            if profile == Profile::Protected {
                return Err(ProxyError::Sr39Rejected(
                    "Protected profile prohibits GRDR_PROXY_SWG_MANIFEST override".to_string(),
                ));
            }
            let raw = read_bounded_regular_manifest(Path::new(trimmed))?;
            return SwgCoexistenceManifest::from_json(&raw).map_err(|e| {
                ProxyError::Sr39Rejected(format!("invalid external SWG manifest JSON: {e}"))
            });
        }
    }
    SwgCoexistenceManifest::from_json(EMBEDDED_SWG_MANIFEST_JSON).map_err(|e| {
        ProxyError::Transport(format!("invalid embedded SWG coexistence manifest: {e}"))
    })
}

fn read_bounded_regular_manifest(path: &Path) -> Result<String, ProxyError> {
    let file = open_nofollow_file(path, OpenNofollowAccess::ReadOnly, 0o600).map_err(|e| {
        ProxyError::Transport(format!("open SWG manifest `{}`: {e}", path.display()))
    })?;
    verify_open_file_trust(&file, false)
        .map_err(|e| ProxyError::Transport(format!("untrusted SWG manifest file: {e}")))?;
    let meta = file
        .metadata()
        .map_err(|e| ProxyError::Transport(format!("stat SWG manifest: {e}")))?;
    if !meta.is_file() {
        return Err(ProxyError::Sr39Rejected(
            "SWG manifest path must be a regular file".to_string(),
        ));
    }
    if usize::try_from(meta.len()).unwrap_or(usize::MAX) > MAX_SWG_MANIFEST_BYTES {
        return Err(ProxyError::Sr39Rejected(
            "SWG manifest exceeds 1 MiB limit".to_string(),
        ));
    }
    let mut raw = Vec::new();
    file.take(u64::try_from(MAX_SWG_MANIFEST_BYTES.saturating_add(1)).unwrap_or(u64::MAX))
        .read_to_end(&mut raw)
        .map_err(|e| ProxyError::Transport(format!("read SWG manifest: {e}")))?;
    if raw.len() > MAX_SWG_MANIFEST_BYTES {
        return Err(ProxyError::Sr39Rejected(
            "SWG manifest exceeded 1 MiB bound while reading".to_string(),
        ));
    }
    String::from_utf8(raw)
        .map_err(|_| ProxyError::Sr39Rejected("SWG manifest must be valid UTF-8".to_string()))
}

#[must_use]
pub fn detect_enterprise_swg(
    env_map: &BTreeMap<String, String>,
    observed_header_names: &[String],
    proxy_cert_cn: Option<&str>,
    manifest: &SwgCoexistenceManifest,
) -> SwgDetectionResult {
    let env_proxy_lower: Vec<String> = ["HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy"]
        .iter()
        .filter_map(|k| env_map.get(*k))
        .map(|v| v.to_ascii_lowercase())
        .collect();
    let hdr_lower: Vec<String> = observed_header_names
        .iter()
        .map(|h| h.to_ascii_lowercase())
        .collect();
    let cert_cn_lower = proxy_cert_cn.unwrap_or("").to_ascii_lowercase();

    for rule in &manifest.swg_products {
        let env_hit = rule.env_proxy_indicators.iter().any(|ind| {
            env_proxy_lower
                .iter()
                .any(|val| val.contains(&ind.to_ascii_lowercase()))
        });
        let hdr_hit = rule.header_hints.iter().any(|hint| {
            hdr_lower
                .iter()
                .any(|h| h.starts_with(&hint.to_ascii_lowercase()))
        });
        let cert_hit = !cert_cn_lower.is_empty()
            && rule
                .cert_cn_indicators
                .iter()
                .any(|cn| cert_cn_lower.contains(&cn.to_ascii_lowercase()));

        if env_hit || hdr_hit || cert_hit {
            return SwgDetectionResult {
                detected_product_id: Some(rule.id.clone()),
                stand_down_required: rule.fail_open_standdown,
                reason: format!("enterprise SWG `{}` detected; standing down MITM", rule.id),
            };
        }
    }

    SwgDetectionResult {
        detected_product_id: None,
        stand_down_required: false,
        reason: "no conflicting enterprise SWG detected".to_string(),
    }
}
