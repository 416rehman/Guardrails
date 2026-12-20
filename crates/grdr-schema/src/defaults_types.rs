// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Types and provenance model for `contracts/defaults.toml`.

use std::collections::BTreeMap;
use std::fmt;

use serde::{Deserialize, Serialize};

pub const DEFAULTS_SCHEMA_V1ALPHA1: &str = "grdr.defaults.v1alpha1";
/// The schema an `install.toml` names; the defaults reader accepts it on the install layer.
pub const INSTALL_SCHEMA_V1ALPHA1: &str = "grdr.install.v1alpha1";
pub const CODE_DEFAULTS_INVALID: &str = "GRDR-CFG-0040";

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ValueSource {
    Shipped,
    Distribution,
    Organisation,
    Install,
}

impl ValueSource {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Shipped => "shipped",
            Self::Distribution => "distribution",
            Self::Organisation => "organisation",
            Self::Install => "install",
        }
    }

    #[must_use]
    pub fn parse_str(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "shipped" => Some(Self::Shipped),
            "distribution" => Some(Self::Distribution),
            "organisation" | "organization" => Some(Self::Organisation),
            "install" => Some(Self::Install),
            _ => None,
        }
    }
}

impl fmt::Display for ValueSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DefaultLayerKind {
    Distribution,
    Organisation,
    Install,
}

impl DefaultLayerKind {
    #[must_use]
    pub const fn source(self) -> ValueSource {
        match self {
            Self::Distribution => ValueSource::Distribution,
            Self::Organisation => ValueSource::Organisation,
            Self::Install => ValueSource::Install,
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct DefaultsLayerInput<'a> {
    pub kind: DefaultLayerKind,
    pub label: &'a str,
    pub src: &'a str,
    pub allow_install_extras: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SelectOptionSpec {
    pub value: String,
    pub label: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct InstallDefaults {
    pub profile: String,
    pub recommended_profile: String,
    pub first_run: String,
    pub local_org_id: String,
    pub default_org_id: String,
    pub default_residency_zone: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CaptureDefaults {
    pub endpoint_level: String,
    pub level: String,
    pub operator_ceiling: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RetentionDefaults {
    pub preset: String,
    pub content_days: u32,
    pub activity_days: u32,
    pub decision_days: u32,
    pub audit_days: u32,
    pub hot_days: u32,
    pub backup_days_max: u32,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrivacyDefaults {
    pub profile: String,
    pub identity_mode: String,
    pub otlp_enabled: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkDefaults {
    pub mode: String,
    pub updates_enabled: bool,
    pub update_authority: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BaselineDefaults {
    pub pack_mode: String,
    pub detect_mode: String,
    pub protected_detect_mode: String,
    pub release_channel: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeploymentKeyDefaults {
    pub default_profile: String,
    pub default_wave: String,
    pub default_max_uses: u32,
    pub default_ttl_days: u32,
    pub max_uses_limit: u32,
    pub max_ttl_days_limit: u32,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FleetDefaults {
    /// Days without a check-in before an approved device counts as stale.
    pub stale_after_days: u32,
    /// Days a device stays stale before the server retires it; 0 never retires it.
    pub retire_after_stale_days: u32,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OptionsCatalog {
    pub install_profiles: Vec<SelectOptionSpec>,
    pub capture_levels: Vec<SelectOptionSpec>,
    pub operator_capture_levels: Vec<SelectOptionSpec>,
    pub privacy_profiles: Vec<SelectOptionSpec>,
    pub retention_presets: Vec<SelectOptionSpec>,
    pub release_channels: Vec<SelectOptionSpec>,
    pub residency_zones: Vec<SelectOptionSpec>,
    pub deployment_key_profiles: Vec<SelectOptionSpec>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DefaultsConfig {
    pub schema: String,
    pub install: InstallDefaults,
    pub capture: CaptureDefaults,
    pub retention: RetentionDefaults,
    pub privacy: PrivacyDefaults,
    pub network: NetworkDefaults,
    pub baseline: BaselineDefaults,
    pub deployment_key: DeploymentKeyDefaults,
    pub fleet: FleetDefaults,
    pub options: OptionsCatalog,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResolvedDefaults {
    pub config: DefaultsConfig,
    pub sources: BTreeMap<String, ValueSource>,
}

impl ResolvedDefaults {
    #[must_use]
    pub fn source_of(&self, key: &str) -> ValueSource {
        self.sources
            .get(key)
            .copied()
            .unwrap_or(ValueSource::Shipped)
    }

    #[must_use]
    pub fn retention_source(&self) -> ValueSource {
        let mut best = self.source_of("retention.preset");
        for k in [
            "retention.content_days",
            "retention.activity_days",
            "retention.decision_days",
            "retention.audit_days",
            "retention.hot_days",
            "retention.backup_days_max",
        ] {
            best = best.max(self.source_of(k));
        }
        best
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum DefaultsError {
    #[error("{CODE_DEFAULTS_INVALID}: defaults parse error in {origin} line {line}: {message}")]
    Parse {
        origin: String,
        line: usize,
        message: String,
    },
    #[error(
        "{CODE_DEFAULTS_INVALID}: invalid defaults schema `{found}`; expected `{DEFAULTS_SCHEMA_V1ALPHA1}`"
    )]
    UnsupportedSchema { found: String },
    #[error("{CODE_DEFAULTS_INVALID}: missing required defaults key `{key}`")]
    MissingKey { key: String },
    #[error("{CODE_DEFAULTS_INVALID}: invalid defaults value for `{key}`: {reason}")]
    InvalidValue { key: String, reason: String },
}
