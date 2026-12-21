// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Server profile adapter closure: which adapters `dist.toml` admits for `embedded`, `ha` and
//! `distributed` (`D-34`, `GRDR-CFG-0007`).

use std::collections::BTreeMap;

use grdr_model::CodedError;
use serde::{Deserialize, Serialize};

use crate::dist::{DistManifest, EMBEDDED_SUPPORT_TOML, cfg_err, toml_cfg_err};
use crate::tenant::ProfileKind;

const REQUIRED_BUS_PROFILES: [&str; 3] = ["embedded", "ha", "distributed"];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProfileAdapterRule {
    pub relational: Vec<String>,
    pub bus: Vec<String>,
    pub events: Vec<String>,
    pub blobs: Vec<String>,
    pub keys: Vec<String>,
    pub max_orgs: Option<usize>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProfileClosureRequest {
    pub profile: ProfileKind,
    pub relational_adapter: String,
    pub bus_adapter: String,
    pub events_adapter: String,
    pub blob_adapter: String,
    pub keys_adapter: String,
    pub organisation_count: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResolvedProfileClosure {
    pub profile: ProfileKind,
    pub relational_adapter: String,
    pub bus_adapter: String,
    pub events_adapter: String,
    pub blob_adapter: String,
    pub keys_adapter: String,
    pub admitted_adapters: Vec<String>,
}

#[derive(Deserialize)]
struct SupportBusDoc {
    platform: SupportPlatformDoc,
}

#[derive(Deserialize)]
struct SupportPlatformDoc {
    bus: BTreeMap<String, String>,
}

pub fn resolve_profile_closure(
    manifest: &DistManifest,
    req_cfg: &ProfileClosureRequest,
) -> Result<ResolvedProfileClosure, CodedError> {
    resolve_profile_closure_with_support(manifest, req_cfg, EMBEDDED_SUPPORT_TOML)
}

pub fn resolve_profile_closure_with_support(
    manifest: &DistManifest,
    req_cfg: &ProfileClosureRequest,
    support_toml: &str,
) -> Result<ResolvedProfileClosure, CodedError> {
    let support_bus = parse_support_bus_map(support_toml)?;
    let profile_name = profile_label(req_cfg.profile);
    if req_cfg.organisation_count == 0 {
        return Err(cfg_err(format!(
            "profile `{profile_name}` requires organisation_count >= 1"
        )));
    }
    let rule = profile_rule(req_cfg.profile, manifest, &support_bus)?;

    if let Some(max_orgs) = rule.max_orgs
        && req_cfg.organisation_count > max_orgs
    {
        return Err(cfg_err(format!(
            "profile `{profile_name}` supports at most {max_orgs} organisation(s), got {}",
            req_cfg.organisation_count
        )));
    }

    let selected = [
        (
            "relational",
            req_cfg.relational_adapter.as_str(),
            &rule.relational,
        ),
        ("bus", req_cfg.bus_adapter.as_str(), &rule.bus),
        ("events", req_cfg.events_adapter.as_str(), &rule.events),
        ("blob", req_cfg.blob_adapter.as_str(), &rule.blobs),
        ("keys", req_cfg.keys_adapter.as_str(), &rule.keys),
    ];

    let mut admitted = Vec::with_capacity(selected.len());
    for (slot_name, adapter_name, allowed_for_slot) in selected {
        let trimmed = adapter_name.trim();
        if trimmed.is_empty() || is_forbidden_test_adapter(trimmed) {
            return Err(cfg_err(format!(
                "{slot_name} adapter `{adapter_name}` is forbidden in production profile `{profile_name}`"
            )));
        }
        if !allowed_for_slot.iter().any(|a| a == trimmed) {
            return Err(cfg_err(format!(
                "{slot_name} adapter `{trimmed}` is not part of profile `{profile_name}`"
            )));
        }
        if !is_admitted(manifest, trimmed) {
            return Err(cfg_err(format!(
                "{slot_name} adapter `{trimmed}` is not admitted in dist.toml"
            )));
        }
        if !admitted.iter().any(|a| a == trimmed) {
            admitted.push(trimmed.to_owned());
        }
    }

    Ok(ResolvedProfileClosure {
        profile: req_cfg.profile,
        relational_adapter: req_cfg.relational_adapter.trim().to_owned(),
        bus_adapter: req_cfg.bus_adapter.trim().to_owned(),
        events_adapter: req_cfg.events_adapter.trim().to_owned(),
        blob_adapter: req_cfg.blob_adapter.trim().to_owned(),
        keys_adapter: req_cfg.keys_adapter.trim().to_owned(),
        admitted_adapters: admitted,
    })
}

fn is_admitted(manifest: &DistManifest, adapter: &str) -> bool {
    manifest
        .adapters
        .tier1
        .iter()
        .chain(&manifest.adapters.contrib)
        .any(|a| a == adapter)
}

fn parse_support_bus_map(raw: &str) -> Result<BTreeMap<String, String>, CodedError> {
    let doc: SupportBusDoc = toml::from_str(raw)
        .map_err(|err| toml_cfg_err("support.toml [platform.bus]", raw, &err))?;
    let bus = doc.platform.bus;
    for profile in REQUIRED_BUS_PROFILES {
        if !bus.contains_key(profile) {
            return Err(cfg_err(format!(
                "support.toml [platform.bus] missing `{profile}` adapter mapping"
            )));
        }
    }
    if let Some((key, _)) = bus.iter().find(|(_, value)| value.trim().is_empty()) {
        return Err(cfg_err(format!(
            "support.toml [platform.bus] empty value for `{key}`"
        )));
    }
    Ok(bus)
}

fn is_forbidden_test_adapter(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.starts_with("memory") || lower.contains("testkit") || lower.contains("kitkey")
}

fn profile_label(profile: ProfileKind) -> &'static str {
    match profile {
        ProfileKind::Embedded => "embedded",
        ProfileKind::Ha => "ha",
        ProfileKind::Distributed => "distributed",
    }
}

fn admit_exact(manifest: &DistManifest, allow: &[&str]) -> Vec<String> {
    let mut out = Vec::new();
    for src in manifest
        .adapters
        .tier1
        .iter()
        .chain(&manifest.adapters.contrib)
    {
        if allow.contains(&src.as_str()) && !out.iter().any(|x| x == src) {
            out.push(src.clone());
        }
    }
    out
}

fn bus_allowlist_for_profile(
    profile: ProfileKind,
    support_bus: &BTreeMap<String, String>,
) -> Result<&'static [&'static str], CodedError> {
    let label = profile_label(profile);
    let Some(bus_token) = support_bus.get(label).map(String::as_str) else {
        return Err(cfg_err(format!(
            "support.toml [platform.bus] missing `{label}` mapping"
        )));
    };
    match profile {
        ProfileKind::Embedded if bus_token == "sqlite-log" => Ok(&["grdr-bus-log"]),
        ProfileKind::Ha if bus_token == "postgresql-log" => Ok(&["grdr-bus-log"]),
        ProfileKind::Distributed if bus_token.starts_with("nats-jetstream") => {
            Ok(&["grdr-bus-nats"])
        }
        _ => Err(cfg_err(format!(
            "support.toml [platform.bus].{label} = `{bus_token}` is unsupported"
        ))),
    }
}

fn profile_rule(
    profile: ProfileKind,
    manifest: &DistManifest,
    support_bus: &BTreeMap<String, String>,
) -> Result<ProfileAdapterRule, CodedError> {
    let bus_allow = bus_allowlist_for_profile(profile, support_bus)?;
    let rule = match profile {
        ProfileKind::Embedded => ProfileAdapterRule {
            relational: admit_exact(manifest, &["grdr-rel-sqlite"]),
            bus: admit_exact(manifest, bus_allow),
            events: admit_exact(manifest, &["grdr-lake"]),
            blobs: admit_exact(manifest, &["grdr-store-local", "grdr-blob"]),
            keys: admit_exact(manifest, &["local", "kms"]),
            max_orgs: Some(1),
        },
        ProfileKind::Ha | ProfileKind::Distributed => ProfileAdapterRule {
            relational: admit_exact(manifest, &["grdr-rel-postgres"]),
            bus: admit_exact(manifest, bus_allow),
            events: admit_exact(manifest, &["grdr-lake"]),
            blobs: admit_exact(manifest, &["grdr-blob"]),
            keys: admit_exact(manifest, &["local", "kms"]),
            max_orgs: None,
        },
    };
    Ok(rule)
}
