// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Distribution manifest (`dist.toml`): one typed description of every section, read by the shared
//! TOML reader (`D-58`, `D-66`, `P14`, `P16`, `GRDR-CFG-0007`).

use std::collections::BTreeSet;

use grdr_model::CodedError;
use serde::{Deserialize, Serialize};
use url::{Host, Url};

pub use crate::dist_closure::{
    ProfileAdapterRule, ProfileClosureRequest, ResolvedProfileClosure, resolve_profile_closure,
    resolve_profile_closure_with_support,
};
use crate::dist_trust::validate_trust;
pub use crate::dist_trust::{
    is_valid_apple_team_id, is_valid_macos_signing_id_prefix, is_valid_sha256_lower_hex,
    matches_macos_signing_id_prefix,
};

pub const CODE_CFG_PROFILE_CLOSURE: &str = "GRDR-CFG-0007";
pub const EMBEDDED_DIST_TOML: &str = include_str!("../../../deploy/release/dist.toml");
pub const EMBEDDED_SUPPORT_TOML: &str = include_str!("../../../contracts/support.toml");
const EXPECTED_DIST_SCHEMA: &str = "grdr.dist.v1alpha1";
const MAX_DIST_TOML_BYTES: usize = 256 * 1024;
const DEFAULT_HTTPS_PORT: u16 = 443;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DistManifest {
    pub schema: String,
    pub brand_manifest: String,
    pub channel_default: String,
    pub phone_home: bool,
    pub endpoints: DistEndpoints,
    pub registries: DistRegistries,
    pub trust: DistTrust,
    pub updates: DistUpdates,
    pub signing: DistSigning,
    pub links: DistLinks,
    pub adapters: DistAdapters,
}

/// Non-update origins of `[endpoints]`; an empty value means the distribution runs no such service.
/// Update origins live only in `[[updates.sources]]`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DistEndpoints {
    pub docs_origin: String,
    pub status_origin: String,
    pub enrol_origin: String,
    pub telemetry_origin: String,
}

/// Publication targets of `[registries]`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DistRegistries {
    pub container: String,
    pub helm_oci: String,
    #[serde(rename = "crate")]
    pub crate_index: String,
    pub apt: String,
    pub rpm: String,
    pub winget: String,
    pub homebrew_tap: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DistTrustMode {
    Tuf,
}

/// Trust roots and native platform signature pins from `[trust]`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DistTrust {
    pub mode: DistTrustMode,
    pub initial_root_path: String,
    pub trusted_root_path: String,
    pub require_slsa_provenance: bool,
    pub require_platform_signature: bool,
    pub windows_authenticode_thumbprints: Vec<String>,
    pub windows_authenticode_subjects: Vec<String>,
    pub macos_team_id: String,
    pub macos_signing_id_prefix: String,
    pub linux_pgp_keyring_path: String,
    pub signature_algorithms: Vec<String>,
    pub post_quantum_hybrid_ready: bool,
}

/// Update policy defaults and the ordered update origins of `[updates]`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DistUpdates {
    pub default_authority: String,
    pub authorities: Vec<String>,
    pub default_policy: String,
    pub mirror_lag_hours: u32,
    pub timestamp_max_stale_s: u32,
    pub sources: Vec<DistUpdateSource>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DistSourceRole {
    Metadata,
    Targets,
    Mirror,
}

/// One `[[updates.sources]]` entry: the only place an update origin is written.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DistUpdateSource {
    pub id: String,
    pub role: DistSourceRole,
    pub uri: String,
    pub priority: u32,
    pub immutable_cache: bool,
    /// How a release target maps to a path under `uri` when the source's file names are flat, as
    /// GitHub Release assets are; see [`crate::dist_target::TargetFile`] for the tokens.
    #[serde(default)]
    pub target_template: Option<String>,
}

/// Release signing identity, SLSA builder and DSSE payload types pinned in `[signing]`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DistSigning {
    #[serde(rename = "sigstore_oidc_issuer")]
    pub oidc_issuer: String,
    #[serde(rename = "workflow_repository")]
    pub repository: String,
    pub workflow_path: String,
    pub source_ref: String,
    /// `runDetails.builder.id` the release's SLSA v1 provenance must name.
    pub slsa_builder_id: String,
    /// `buildDefinition.buildType` the release's SLSA v1 provenance must name.
    pub slsa_build_type: String,
    pub dsse_payload_type: String,
    pub pack_manifest_payload_type: String,
    pub binary_manifest_payload_type: String,
    pub airgap_manifest_payload_type: String,
    pub tuf_target_payload_type: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DistLinks {
    pub release_manifest_schema: String,
    pub compatibility_matrix: String,
    pub limits: String,
    pub airgap_supported: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DistAdapters {
    pub tier1: Vec<String>,
    #[serde(default)]
    pub contrib: Vec<String>,
    pub contrib_policy: String,
}

impl DistTrust {
    /// Returns `true` when any platform publisher pin or keyring path is configured in `[trust]`.
    #[must_use]
    pub fn has_any_platform_pin(&self) -> bool {
        !self.windows_authenticode_thumbprints.is_empty()
            || !self.windows_authenticode_subjects.is_empty()
            || !self.macos_team_id.is_empty()
            || !self.linux_pgp_keyring_path.is_empty()
    }
}

impl DistSigning {
    /// Expected DSSE `payloadType` values for a TUF target, keyed by whether the target is a binary.
    #[must_use]
    pub fn expected_dsse_payload_types(&self, is_binary: bool) -> Vec<&str> {
        if is_binary {
            vec![
                self.binary_manifest_payload_type.as_str(),
                self.airgap_manifest_payload_type.as_str(),
                self.tuf_target_payload_type.as_str(),
            ]
        } else {
            vec![
                self.pack_manifest_payload_type.as_str(),
                self.dsse_payload_type.as_str(),
                self.airgap_manifest_payload_type.as_str(),
                self.tuf_target_payload_type.as_str(),
            ]
        }
    }
}

impl DistManifest {
    /// Update origins in the order a device tries them (`priority` ascending, file order on ties).
    #[must_use]
    pub fn update_sources_by_priority(&self) -> Vec<&DistUpdateSource> {
        let mut sources: Vec<&DistUpdateSource> = self.updates.sources.iter().collect();
        sources.sort_by_key(|source| source.priority);
        sources
    }

    /// Highest-priority `targets` update origin with trailing slashes trimmed.
    #[must_use]
    pub fn targets_origin(&self) -> Option<&str> {
        self.update_sources_by_priority()
            .into_iter()
            .find(|source| source.role == DistSourceRole::Targets)
            .map(|source| source.uri.trim_end_matches('/'))
    }

    fn validate(&self) -> Result<(), CodedError> {
        if self.schema != EXPECTED_DIST_SCHEMA {
            return Err(cfg_err(format!(
                "unsupported dist.toml schema `{}` (expected `{EXPECTED_DIST_SCHEMA}`)",
                self.schema
            )));
        }
        if self.phone_home {
            return Err(cfg_err(
                "dist.toml violates P16 invariant: phone_home must remain false",
            ));
        }
        require_non_empty("channel_default", &self.channel_default)?;
        validate_adapters(&self.adapters)?;
        validate_trust(&self.trust)?;
        validate_signing(&self.signing)?;
        validate_updates(&self.updates)?;
        self.validate_origins()
    }

    fn validate_origins(&self) -> Result<(), CodedError> {
        if self.updates.sources.is_empty() {
            return Err(cfg_err("dist.toml needs at least one [[updates.sources]]"));
        }
        let mut ids = BTreeSet::new();
        let mut origins = BTreeSet::new();
        let mut has_targets = false;
        for source in &self.updates.sources {
            require_non_empty("updates.sources.id", &source.id)?;
            if !ids.insert(source.id.as_str()) {
                return Err(cfg_err(format!(
                    "dist.toml updates.sources id `{}` appears twice",
                    source.id
                )));
            }
            if source.role == DistSourceRole::Targets {
                has_targets = true;
            }
            if let Some(template) = source.target_template.as_deref() {
                crate::dist_target::validate_target_template(template)?;
            }
            let parsed = require_https_url("updates.sources.uri", &source.uri)?;
            if !origins.insert(origin_key(&parsed)) {
                return Err(cfg_err(format!(
                    "dist.toml origin `{}` appears twice",
                    source.uri
                )));
            }
        }
        if !has_targets {
            return Err(cfg_err(
                "dist.toml needs at least one [[updates.sources]] entry with role = \"targets\"",
            ));
        }
        let endpoints = &self.endpoints;
        for (field, value) in [
            ("endpoints.docs_origin", &endpoints.docs_origin),
            ("endpoints.status_origin", &endpoints.status_origin),
            ("endpoints.enrol_origin", &endpoints.enrol_origin),
            ("endpoints.telemetry_origin", &endpoints.telemetry_origin),
        ] {
            if value.is_empty() {
                continue;
            }
            let parsed = require_https_url(field, value)?;
            if !origins.insert(origin_key(&parsed)) {
                return Err(cfg_err(format!(
                    "dist.toml origin `{value}` appears twice; write each origin once"
                )));
            }
        }
        Ok(())
    }
}

pub fn load_embedded_dist_manifest() -> Result<DistManifest, CodedError> {
    parse_dist_toml(EMBEDDED_DIST_TOML)
}

pub fn parse_dist_toml(raw: &str) -> Result<DistManifest, CodedError> {
    if raw.len() > MAX_DIST_TOML_BYTES {
        return Err(cfg_err(format!(
            "dist.toml exceeds {MAX_DIST_TOML_BYTES} bytes"
        )));
    }
    let manifest: DistManifest =
        toml::from_str(raw).map_err(|err| toml_cfg_err("dist.toml", raw, &err))?;
    manifest.validate()?;
    Ok(manifest)
}

pub(crate) fn toml_cfg_err(file: &str, raw: &str, err: &toml::de::Error) -> CodedError {
    let line = err.span().map_or(0, |span| {
        raw.get(..span.start)
            .map_or(0, |head| head.matches('\n').count().saturating_add(1))
    });
    if line == 0 {
        cfg_err(format!("{file}: {}", err.message()))
    } else {
        cfg_err(format!("{file} line {line}: {}", err.message()))
    }
}

fn validate_adapters(adapters: &DistAdapters) -> Result<(), CodedError> {
    if adapters.tier1.is_empty() {
        return Err(cfg_err("dist.toml [adapters].tier1 cannot be empty"));
    }
    for name in adapters.tier1.iter().chain(&adapters.contrib) {
        require_non_empty("adapters entry", name)?;
    }
    Ok(())
}

fn validate_updates(updates: &DistUpdates) -> Result<(), CodedError> {
    require_non_empty("updates.default_authority", &updates.default_authority)?;
    require_non_empty("updates.default_policy", &updates.default_policy)?;
    if !updates
        .authorities
        .iter()
        .any(|authority| authority == &updates.default_authority)
    {
        return Err(cfg_err(format!(
            "dist.toml `updates.default_authority` `{}` is not listed in `updates.authorities`",
            updates.default_authority
        )));
    }
    Ok(())
}

fn validate_signing(signing: &DistSigning) -> Result<(), CodedError> {
    for (field, value) in [
        ("signing.sigstore_oidc_issuer", &signing.oidc_issuer),
        ("signing.workflow_repository", &signing.repository),
        ("signing.workflow_path", &signing.workflow_path),
        ("signing.source_ref", &signing.source_ref),
        ("signing.slsa_builder_id", &signing.slsa_builder_id),
        ("signing.slsa_build_type", &signing.slsa_build_type),
        ("signing.dsse_payload_type", &signing.dsse_payload_type),
        (
            "signing.pack_manifest_payload_type",
            &signing.pack_manifest_payload_type,
        ),
        (
            "signing.binary_manifest_payload_type",
            &signing.binary_manifest_payload_type,
        ),
        (
            "signing.airgap_manifest_payload_type",
            &signing.airgap_manifest_payload_type,
        ),
        (
            "signing.tuf_target_payload_type",
            &signing.tuf_target_payload_type,
        ),
    ] {
        require_non_empty(field, value)?;
    }
    for (field, value) in [
        ("signing.sigstore_oidc_issuer", &signing.oidc_issuer),
        ("signing.slsa_builder_id", &signing.slsa_builder_id),
        ("signing.slsa_build_type", &signing.slsa_build_type),
    ] {
        require_https_url(field, value)?;
    }
    Ok(())
}

fn require_non_empty(field: &str, value: &str) -> Result<(), CodedError> {
    if value.trim().is_empty() {
        return Err(cfg_err(format!(
            "dist.toml field `{field}` must be non-empty"
        )));
    }
    Ok(())
}

fn require_https_url(field: &str, value: &str) -> Result<Url, CodedError> {
    let authority = value
        .strip_prefix("https://")
        .and_then(|rest| rest.split(['/', '?', '#']).next())
        .unwrap_or("");
    if authority.is_empty()
        || value
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || c == '\\')
    {
        return Err(cfg_err(format!(
            "dist.toml field `{field}` must be an https:// URL, got `{value}`"
        )));
    }
    let parsed = Url::parse(value).map_err(|err| {
        cfg_err(format!(
            "dist.toml field `{field}` must be a valid https:// URL, got `{value}`: {err}"
        ))
    })?;
    if parsed.scheme() != "https"
        || !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.host().is_none()
        || parsed.port() == Some(0)
    {
        return Err(cfg_err(format!(
            "dist.toml field `{field}` must be an https:// URL without userinfo or port 0, got `{value}`"
        )));
    }
    Ok(parsed)
}

fn origin_key(url: &Url) -> String {
    let host = match url.host() {
        Some(Host::Domain(domain)) => domain.trim_end_matches('.').to_ascii_lowercase(),
        Some(Host::Ipv4(ip)) => ip.to_string(),
        Some(Host::Ipv6(ip)) => format!("[{ip}]"),
        None => String::new(),
    };
    let port = url.port_or_known_default().unwrap_or(DEFAULT_HTTPS_PORT);
    let path = url.path().trim_end_matches('/');
    let mut key = format!("{}://{host}:{port}{path}", url.scheme());
    if let Some(query) = url.query() {
        key.push('?');
        key.push_str(query);
    }
    key
}

pub(crate) fn cfg_err(detail: impl Into<String>) -> CodedError {
    CodedError::new(
        CODE_CFG_PROFILE_CLOSURE,
        detail.into(),
        "Fix dist.toml or select adapters belonging to the chosen server profile (`embedded`, `ha`, `distributed`).",
    )
}

#[cfg(test)]
#[path = "dist_tests.rs"]
mod tests;
