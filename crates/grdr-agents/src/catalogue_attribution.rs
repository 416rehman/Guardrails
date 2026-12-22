// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Catalogue YAML parsing and validation for shared-host attribution fields (`docs/design/06`).

use std::collections::{BTreeMap, BTreeSet};

use grdr_discover::yaml::YamlValue;
use grdr_model::CodedError;
use grdr_session_join::{
    AttributionScope, EvidenceGrade, HostAttributionPolicy, HostExclusivity, SharedHostBindingMode,
};
use serde::{Deserialize, Serialize};

use crate::catalogue::AgentManifest;
use crate::catalogue_parse::{cat_err, clean_str_list, req_str, validate_slug_id};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum HostPlatform {
    Linux,
    Macos,
    Windows,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SharedHostSurfaceSpec {
    pub surface: String,
    pub shared_host: String,
    pub exclusivity: HostExclusivity,
    pub min_attribution_grade: EvidenceGrade,
    pub attribution_scope: AttributionScope,
    pub scope_by_os: BTreeMap<HostPlatform, AttributionScope>,
    pub binding_mode: SharedHostBindingMode,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentAttributionSpec {
    pub default_scope: AttributionScope,
    pub min_attribution_grade: EvidenceGrade,
    pub exec_tags: Vec<String>,
    pub hosts: Vec<SharedHostSurfaceSpec>,
}

impl HostPlatform {
    #[must_use]
    pub const fn current() -> Self {
        #[cfg(target_os = "macos")]
        {
            Self::Macos
        }
        #[cfg(target_os = "windows")]
        {
            Self::Windows
        }
        #[cfg(not(any(target_os = "macos", target_os = "windows")))]
        {
            Self::Linux
        }
    }

    #[must_use]
    pub const fn all() -> [Self; 3] {
        [Self::Linux, Self::Macos, Self::Windows]
    }

    #[must_use]
    pub fn parse_yaml_str(raw: &str) -> Option<Self> {
        match raw.trim() {
            "linux" => Some(Self::Linux),
            "macos" => Some(Self::Macos),
            "windows" => Some(Self::Windows),
            _ => None,
        }
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Linux => "linux",
            Self::Macos => "macos",
            Self::Windows => "windows",
        }
    }
}

impl Default for AgentAttributionSpec {
    fn default() -> Self {
        Self {
            default_scope: AttributionScope::PerAction,
            min_attribution_grade: EvidenceGrade::Grade1,
            exec_tags: Vec::new(),
            hosts: Vec::new(),
        }
    }
}

impl SharedHostSurfaceSpec {
    #[must_use]
    pub fn scope_for(&self, platform: HostPlatform) -> AttributionScope {
        self.scope_by_os
            .get(&platform)
            .copied()
            .unwrap_or(self.attribution_scope)
    }
}

impl AgentManifest {
    #[must_use]
    pub fn shared_host_surface(&self, surface: &str) -> Option<&SharedHostSurfaceSpec> {
        self.attribution
            .hosts
            .iter()
            .find(|h| h.surface.eq_ignore_ascii_case(surface))
    }

    #[must_use]
    pub fn attribution_policy_for(
        &self,
        surface: &str,
        platform: HostPlatform,
    ) -> HostAttributionPolicy {
        if let Some(spec) = self.shared_host_surface(surface) {
            return HostAttributionPolicy {
                host_exclusivity: spec.exclusivity,
                attribution_scope: spec.scope_for(platform),
                min_attribution_grade: spec.min_attribution_grade,
                binding_mode: spec.binding_mode,
            };
        }
        HostAttributionPolicy::default()
    }
}

pub(crate) fn parse_attribution_spec(
    agent_map: &BTreeMap<String, YamlValue>,
    agent_id: &str,
    surfaces: &[String],
) -> Result<AgentAttributionSpec, CodedError> {
    let Some(raw_attr) = agent_map.get("attribution") else {
        return Ok(AgentAttributionSpec::default());
    };
    let attr_map = raw_attr.as_map().ok_or_else(|| {
        cat_err(
            "GRDR-AGENTS-0004",
            format!("field `attribution` in `{agent_id}` must be a YAML map"),
        )
    })?;

    let default_scope = match attr_map.get("default_scope") {
        None => AttributionScope::PerAction,
        Some(v) => parse_scope_value(v, "attribution.default_scope", agent_id)?,
    };
    let min_attribution_grade = match attr_map.get("min_attribution_grade") {
        None => EvidenceGrade::Grade1,
        Some(v) => parse_grade_value(v, "attribution.min_attribution_grade", 1, agent_id)?,
    };
    let exec_tags = clean_str_list(attr_map, "exec_tags", "GRDR-AGENTS-0004")?;
    let mut seen_tags = BTreeSet::new();
    for tag in &exec_tags {
        if !is_valid_env_tag_name(tag) {
            return Err(cat_err(
                "GRDR-AGENTS-0004",
                format!("invalid exec_tag `{tag}` in `{agent_id}`"),
            ));
        }
        if !seen_tags.insert(tag.to_ascii_lowercase()) {
            return Err(cat_err(
                "GRDR-AGENTS-0004",
                format!("duplicate exec_tag `{tag}` in `{agent_id}`"),
            ));
        }
    }

    let hosts = match attr_map.get("hosts") {
        None => Vec::new(),
        Some(v) => parse_hosts_seq(v, agent_id, surfaces)?,
    };

    Ok(AgentAttributionSpec {
        default_scope,
        min_attribution_grade,
        exec_tags,
        hosts,
    })
}

fn parse_hosts_seq(
    val: &YamlValue,
    agent_id: &str,
    surfaces: &[String],
) -> Result<Vec<SharedHostSurfaceSpec>, CodedError> {
    let seq = val.as_seq().ok_or_else(|| {
        cat_err(
            "GRDR-AGENTS-0004",
            format!("field `attribution.hosts` in `{agent_id}` must be a YAML sequence"),
        )
    })?;
    let mut hosts = Vec::with_capacity(seq.len());
    let mut seen_pairs = BTreeSet::new();
    for item in seq {
        let host_map = item.as_map().ok_or_else(|| {
            cat_err(
                "GRDR-AGENTS-0004",
                format!("`attribution.hosts` entry in `{agent_id}` must be a map"),
            )
        })?;
        let spec = parse_single_host(host_map, agent_id, surfaces)?;
        let key = (
            spec.surface.to_ascii_lowercase(),
            spec.shared_host.to_ascii_lowercase(),
        );
        if !seen_pairs.insert(key) {
            return Err(cat_err(
                "GRDR-AGENTS-0004",
                format!(
                    "duplicate shared-host surface `{}` / `{}` in `{agent_id}`",
                    spec.surface, spec.shared_host
                ),
            ));
        }
        hosts.push(spec);
    }
    Ok(hosts)
}

fn parse_single_host(
    host_map: &BTreeMap<String, YamlValue>,
    agent_id: &str,
    surfaces: &[String],
) -> Result<SharedHostSurfaceSpec, CodedError> {
    let surface = req_str(host_map, "surface", "GRDR-AGENTS-0004")?;
    validate_slug_id(&surface, "GRDR-AGENTS-0004")?;
    if !surfaces.iter().any(|s| s.eq_ignore_ascii_case(&surface)) {
        return Err(cat_err(
            "GRDR-AGENTS-0004",
            format!("attribution host surface `{surface}` not declared in `{agent_id}.surfaces`"),
        ));
    }
    let shared_host = req_str(host_map, "shared_host", "GRDR-AGENTS-0004")?;
    validate_slug_id(&shared_host, "GRDR-AGENTS-0004")?;

    let exclusivity = match host_map.get("exclusivity") {
        None => HostExclusivity::SharedHost,
        Some(v) => parse_exclusivity_value(v, agent_id)?,
    };
    let min_floor = match exclusivity {
        HostExclusivity::SharedHost => 2,
        HostExclusivity::SessionExclusive => 1,
    };
    let min_attribution_grade = match host_map.get("min_attribution_grade") {
        None => grade_from_u8(min_floor),
        Some(v) => parse_grade_value(
            v,
            "attribution.hosts[].min_attribution_grade",
            min_floor,
            agent_id,
        )?,
    };
    let attribution_scope = match host_map.get("attribution_scope") {
        None => match exclusivity {
            HostExclusivity::SharedHost => AttributionScope::InstanceLevel,
            HostExclusivity::SessionExclusive => AttributionScope::PerAction,
        },
        Some(v) => parse_scope_value(v, "attribution.hosts[].attribution_scope", agent_id)?,
    };
    let scope_by_os = match host_map.get("scope_by_os") {
        None => BTreeMap::new(),
        Some(v) => parse_scope_by_os(v, agent_id)?,
    };
    if exclusivity == HostExclusivity::SessionExclusive
        && (attribution_scope == AttributionScope::InstanceLevel
            || scope_by_os
                .values()
                .any(|&s| s == AttributionScope::InstanceLevel))
    {
        return Err(cat_err(
            "GRDR-AGENTS-0004",
            format!(
                "surface `{surface}` in `{agent_id}` cannot combine session-exclusive with instance-level"
            ),
        ));
    }
    let binding_mode = match host_map.get("binding_mode") {
        None => SharedHostBindingMode::StrictK5AndDirectChild,
        Some(v) => parse_binding_mode_value(v, agent_id)?,
    };

    Ok(SharedHostSurfaceSpec {
        surface,
        shared_host,
        exclusivity,
        min_attribution_grade,
        attribution_scope,
        scope_by_os,
        binding_mode,
    })
}

fn parse_scope_by_os(
    val: &YamlValue,
    agent_id: &str,
) -> Result<BTreeMap<HostPlatform, AttributionScope>, CodedError> {
    let map = val.as_map().ok_or_else(|| {
        cat_err(
            "GRDR-AGENTS-0004",
            format!("`scope_by_os` in `{agent_id}` must be a YAML map"),
        )
    })?;
    let mut out = BTreeMap::new();
    for (raw_os, raw_scope) in map {
        let platform = HostPlatform::parse_yaml_str(raw_os).ok_or_else(|| {
            cat_err(
                "GRDR-AGENTS-0004",
                format!("unknown OS `{raw_os}` in `{agent_id}` scope_by_os"),
            )
        })?;
        let scope = parse_scope_value(raw_scope, "scope_by_os", agent_id)?;
        if out.insert(platform, scope).is_some() {
            return Err(cat_err(
                "GRDR-AGENTS-0004",
                format!(
                    "duplicate OS `{}` in `{agent_id}` scope_by_os",
                    platform.as_str()
                ),
            ));
        }
    }
    Ok(out)
}

fn parse_scope_value(
    val: &YamlValue,
    field: &str,
    agent_id: &str,
) -> Result<AttributionScope, CodedError> {
    let raw = val.as_str().ok_or_else(|| {
        cat_err(
            "GRDR-AGENTS-0004",
            format!("field `{field}` in `{agent_id}` must be a string"),
        )
    })?;
    AttributionScope::parse_yaml_str(raw).ok_or_else(|| {
        cat_err(
            "GRDR-AGENTS-0004",
            format!(
                "invalid `{field}` value `{raw}` in `{agent_id}`; expected `per-action` or `instance-level`"
            ),
        )
    })
}

fn parse_exclusivity_value(val: &YamlValue, agent_id: &str) -> Result<HostExclusivity, CodedError> {
    let raw = val.as_str().ok_or_else(|| {
        cat_err(
            "GRDR-AGENTS-0004",
            format!("field `exclusivity` in `{agent_id}` must be a string"),
        )
    })?;
    match raw.trim() {
        "shared-host" => Ok(HostExclusivity::SharedHost),
        "session-exclusive" => Ok(HostExclusivity::SessionExclusive),
        other => Err(cat_err(
            "GRDR-AGENTS-0004",
            format!("invalid `exclusivity` value `{other}` in `{agent_id}`"),
        )),
    }
}

fn parse_binding_mode_value(
    val: &YamlValue,
    agent_id: &str,
) -> Result<SharedHostBindingMode, CodedError> {
    let raw = val.as_str().ok_or_else(|| {
        cat_err(
            "GRDR-AGENTS-0004",
            format!("field `binding_mode` in `{agent_id}` must be a string"),
        )
    })?;
    match raw.trim() {
        "strict-k5-and-direct-child" => Ok(SharedHostBindingMode::StrictK5AndDirectChild),
        "shared-terminal-k4" => Ok(SharedHostBindingMode::SharedTerminalK4),
        other => Err(cat_err(
            "GRDR-AGENTS-0004",
            format!("invalid `binding_mode` value `{other}` in `{agent_id}`"),
        )),
    }
}

fn parse_grade_value(
    val: &YamlValue,
    field: &str,
    min_grade: u8,
    agent_id: &str,
) -> Result<EvidenceGrade, CodedError> {
    let raw = val.as_i64().ok_or_else(|| {
        cat_err(
            "GRDR-AGENTS-0004",
            format!("field `{field}` in `{agent_id}` must be an integer"),
        )
    })?;
    let Ok(n) = u8::try_from(raw) else {
        return Err(cat_err(
            "GRDR-AGENTS-0004",
            format!("field `{field}` in `{agent_id}` out of range {min_grade}..=4"),
        ));
    };
    if n < min_grade || n > 4 {
        return Err(cat_err(
            "GRDR-AGENTS-0004",
            format!("field `{field}` in `{agent_id}` must be in {min_grade}..=4, got {n}"),
        ));
    }
    Ok(grade_from_u8(n))
}

const fn grade_from_u8(raw: u8) -> EvidenceGrade {
    match raw {
        4 => EvidenceGrade::Grade4,
        3 => EvidenceGrade::Grade3,
        2 => EvidenceGrade::Grade2,
        1 => EvidenceGrade::Grade1,
        _ => EvidenceGrade::Grade0,
    }
}

fn is_valid_env_tag_name(raw: &str) -> bool {
    let bytes = raw.as_bytes();
    let Some(&first) = bytes.first() else {
        return false;
    };
    if !(first.is_ascii_uppercase() || first == b'_') {
        return false;
    }
    bytes.len() <= 128
        && bytes
            .iter()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || *b == b'_')
}
