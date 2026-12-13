// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Single authoritative release lifecycle contract backed by `lifecycle.toml` (`D-58`, `D-71`).

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use super::SemVer;
use super::codes::CompatError;
use super::lifecycle_parse::{LifecycleBuilder, parse_raw_lifecycle_toml};

pub const EMBEDDED_LIFECYCLE_TOML: &str = include_str!("../../../lifecycle.toml");
const EXPECTED_LIFECYCLE_SCHEMA: &str = "grdr.lifecycle.v1alpha1";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReleasePolicy {
    pub cadence: String,
    pub supported_minors_behind: u32,
    pub lts_security_months: u32,
    pub first_lts_min_days_after_ga: u32,
    pub lts_interval_minors: u32,
    pub max_upgrade_minor_hop: u32,
    pub rollback_window_minors: u32,
    pub minimum_deprecation_notice_releases: u32,
    pub minimum_deprecation_notice_days: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SensorSkewWindow {
    pub behind_minors: u32,
    pub ahead_minors: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LifecycleChannels {
    pub default: String,
    pub allowed: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LifecycleCurrent {
    pub release_line: String,
    pub version: SemVer,
    pub status: String,
    pub stability: String,
    pub security_support_until: String,
    pub wire_major: u32,
    pub schema_rev: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReleaseLineSpec {
    pub line: String,
    pub channel: String,
    pub latest_patch: SemVer,
    pub released_at: String,
    pub eol_at: String,
    pub upgrade_from: Vec<String>,
    pub supported_storage_profiles: Vec<String>,
    pub notes: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LifecycleContract {
    pub schema: String,
    pub support_contract: String,
    pub upgrade_path_contract: String,
    pub deprecations_manifest: String,
    pub known_issues_manifest: String,
    pub current: LifecycleCurrent,
    pub channels: LifecycleChannels,
    pub policy: ReleasePolicy,
    pub sensor_skew: SensorSkewWindow,
    pub lines: Vec<ReleaseLineSpec>,
}

impl LifecycleContract {
    /// Returns the normalized canonical channel name if `raw` matches `[channels].allowed`.
    #[must_use]
    pub fn resolve_channel(&self, raw: &str) -> Option<&str> {
        let needle = raw.trim().to_ascii_lowercase();
        self.channels
            .allowed
            .iter()
            .find(|c| c.as_str() == needle)
            .map(String::as_str)
    }

    /// Parses a `major.minor` release line string into `(major, minor)`.
    pub fn parse_line_pair(line: &str) -> Result<(u32, u32), CompatError> {
        let trimmed = line.trim();
        let Some((maj_raw, min_raw)) = trimmed.split_once('.') else {
            return Err(CompatError::InvalidSemVer(trimmed.to_owned()));
        };
        if maj_raw.is_empty()
            || min_raw.is_empty()
            || !maj_raw.bytes().all(|b| b.is_ascii_digit())
            || !min_raw.bytes().all(|b| b.is_ascii_digit())
            || (maj_raw.len() > 1 && maj_raw.starts_with('0'))
            || (min_raw.len() > 1 && min_raw.starts_with('0'))
        {
            return Err(CompatError::InvalidSemVer(trimmed.to_owned()));
        }
        let major = maj_raw
            .parse::<u32>()
            .map_err(|_| CompatError::InvalidSemVer(trimmed.to_owned()))?;
        let minor = min_raw
            .parse::<u32>()
            .map_err(|_| CompatError::InvalidSemVer(trimmed.to_owned()))?;
        Ok((major, minor))
    }
}

pub fn load_embedded_lifecycle_contract() -> Result<LifecycleContract, CompatError> {
    parse_lifecycle_toml(EMBEDDED_LIFECYCLE_TOML)
}

pub fn parse_lifecycle_toml(raw: &str) -> Result<LifecycleContract, CompatError> {
    finalize_builder(parse_raw_lifecycle_toml(raw)?)
}

fn req_field<T>(opt: Option<T>, name: &str) -> Result<T, CompatError> {
    opt.ok_or_else(|| {
        CompatError::InvalidSupportContract(format!(
            "lifecycle.toml missing required field `{name}`"
        ))
    })
}

fn finalize_builder(b: LifecycleBuilder) -> Result<LifecycleContract, CompatError> {
    let schema = req_field(b.schema, "schema")?;
    if schema != EXPECTED_LIFECYCLE_SCHEMA {
        return Err(CompatError::InvalidSupportContract(format!(
            "unsupported lifecycle schema `{schema}` (expected `{EXPECTED_LIFECYCLE_SCHEMA}`)"
        )));
    }
    let support_contract = req_field(b.support_contract, "support_contract")?;
    let upgrade_path_contract = req_field(b.upgrade_path_contract, "upgrade_path_contract")?;
    let deprecations_manifest = req_field(b.deprecations_manifest, "deprecations_manifest")?;
    let known_issues_manifest = req_field(b.known_issues_manifest, "known_issues_manifest")?;

    let current_line = req_field(b.current_release_line, "current.release_line")?;
    let (cur_maj, cur_min) = LifecycleContract::parse_line_pair(&current_line)?;
    let current_version = SemVer::parse(&req_field(b.current_version, "current.version")?)?;
    if current_version.major != cur_maj || current_version.minor != cur_min {
        return Err(CompatError::InvalidSupportContract(format!(
            "current.version {current_version} does not match current.release_line `{current_line}`"
        )));
    }
    let wire_major = req_field(b.current_wire_major, "current.wire_major")?;
    let schema_rev = req_field(b.current_schema_rev, "current.schema_rev")?;
    if wire_major == 0 || schema_rev == 0 {
        return Err(CompatError::InvalidSupportContract(
            "current.wire_major and current.schema_rev must be positive".into(),
        ));
    }
    let current = LifecycleCurrent {
        release_line: current_line.clone(),
        version: current_version,
        status: req_field(b.current_status, "current.status")?,
        stability: req_field(b.current_stability, "current.stability")?,
        security_support_until: req_field(
            b.current_security_support_until,
            "current.security_support_until",
        )?,
        wire_major,
        schema_rev,
    };

    let channels = build_channels(b.channel_default, b.channel_allowed)?;

    let policy = ReleasePolicy {
        cadence: req_field(b.cadence, "policy.cadence")?,
        supported_minors_behind: req_field(
            b.supported_minors_behind,
            "policy.supported_minors_behind",
        )?,
        lts_security_months: req_field(b.lts_security_months, "policy.lts_security_months")?,
        first_lts_min_days_after_ga: req_field(
            b.first_lts_min_days_after_ga,
            "policy.first_lts_min_days_after_ga",
        )?,
        lts_interval_minors: req_field(b.lts_interval_minors, "policy.lts_interval_minors")?,
        max_upgrade_minor_hop: req_field(b.max_upgrade_minor_hop, "policy.max_upgrade_minor_hop")?,
        rollback_window_minors: req_field(
            b.rollback_window_minors,
            "policy.rollback_window_minors",
        )?,
        minimum_deprecation_notice_releases: req_field(
            b.minimum_deprecation_notice_releases,
            "policy.minimum_deprecation_notice_releases",
        )?,
        minimum_deprecation_notice_days: req_field(
            b.minimum_deprecation_notice_days,
            "policy.minimum_deprecation_notice_days",
        )?,
    };
    if policy.max_upgrade_minor_hop == 0 || policy.lts_interval_minors == 0 {
        return Err(CompatError::InvalidSupportContract(
            "policy.max_upgrade_minor_hop and policy.lts_interval_minors must be positive".into(),
        ));
    }

    let sensor_skew = SensorSkewWindow {
        behind_minors: req_field(b.sensor_skew_behind_minors, "sensor_skew.behind_minors")?,
        ahead_minors: req_field(b.sensor_skew_ahead_minors, "sensor_skew.ahead_minors")?,
    };

    if b.lines.is_empty() {
        return Err(CompatError::InvalidSupportContract(
            "lifecycle.toml requires at least one [[lines]] entry".into(),
        ));
    }
    let mut lines = Vec::with_capacity(b.lines.len());
    let mut seen_lines = BTreeSet::new();
    for raw_line in b.lines {
        let line = req_field(raw_line.line, "lines.line")?;
        let (maj, min) = LifecycleContract::parse_line_pair(&line)?;
        if !seen_lines.insert(line.clone()) {
            return Err(CompatError::InvalidSupportContract(format!(
                "duplicate [[lines]] entry `{line}`"
            )));
        }
        let channel = req_field(raw_line.channel, "lines.channel")?;
        if !channels.allowed.iter().any(|c| c == &channel) {
            return Err(CompatError::InvalidSupportContract(format!(
                "lines.{line}.channel `{channel}` is not listed in [channels].allowed"
            )));
        }
        let latest_patch = SemVer::parse(&req_field(raw_line.latest_patch, "lines.latest_patch")?)?;
        if latest_patch.major != maj || latest_patch.minor != min {
            return Err(CompatError::InvalidSupportContract(format!(
                "lines.{line}.latest_patch {latest_patch} does not match line `{line}`"
            )));
        }
        let profiles = req_field(
            raw_line.supported_storage_profiles,
            "lines.supported_storage_profiles",
        )?;
        if profiles.is_empty() {
            return Err(CompatError::InvalidSupportContract(format!(
                "lines.{line}.supported_storage_profiles cannot be empty"
            )));
        }
        lines.push(ReleaseLineSpec {
            line,
            channel,
            latest_patch,
            released_at: req_field(raw_line.released_at, "lines.released_at")?,
            eol_at: req_field(raw_line.eol_at, "lines.eol_at")?,
            upgrade_from: req_field(raw_line.upgrade_from, "lines.upgrade_from")?,
            supported_storage_profiles: profiles,
            notes: req_field(raw_line.notes, "lines.notes")?,
        });
    }
    if !seen_lines.contains(&current_line) {
        return Err(CompatError::InvalidSupportContract(format!(
            "current.release_line `{current_line}` is missing from [[lines]]"
        )));
    }

    Ok(LifecycleContract {
        schema,
        support_contract,
        upgrade_path_contract,
        deprecations_manifest,
        known_issues_manifest,
        current,
        channels,
        policy,
        sensor_skew,
        lines,
    })
}

fn build_channels(
    default_opt: Option<String>,
    allowed_opt: Option<Vec<String>>,
) -> Result<LifecycleChannels, CompatError> {
    let default = req_field(default_opt, "channels.default")?;
    let allowed = req_field(allowed_opt, "channels.allowed")?;
    if allowed.is_empty() {
        return Err(CompatError::InvalidSupportContract(
            "channels.allowed cannot be empty".into(),
        ));
    }
    let mut seen = BTreeSet::new();
    for ch in &allowed {
        if ch.is_empty()
            || !ch
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        {
            return Err(CompatError::InvalidSupportContract(format!(
                "invalid release channel identifier `{ch}`"
            )));
        }
        if !seen.insert(ch.clone()) {
            return Err(CompatError::InvalidSupportContract(format!(
                "duplicate channel `{ch}` in channels.allowed"
            )));
        }
    }
    if !allowed.iter().any(|c| c == &default) {
        return Err(CompatError::InvalidSupportContract(format!(
            "channels.default `{default}` is missing from channels.allowed"
        )));
    }
    Ok(LifecycleChannels { default, allowed })
}
