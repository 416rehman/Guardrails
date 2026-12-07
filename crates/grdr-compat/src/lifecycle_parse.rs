// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Strict zero-dependency TOML parser for `lifecycle.toml` (`D-58`, `D-71`).

use std::collections::BTreeSet;

use super::codes::CompatError;
use super::support_parse_values::{
    array_brackets_balanced, parse_str, parse_str_array, parse_u32, strip_toml_comment,
};

#[derive(Clone)]
enum Section {
    Root,
    Current,
    Channels,
    Policy,
    SensorSkew,
    LineItem(usize),
}

#[derive(Default)]
pub(crate) struct RawLifecycleLine {
    pub(crate) line: Option<String>,
    pub(crate) channel: Option<String>,
    pub(crate) latest_patch: Option<String>,
    pub(crate) released_at: Option<String>,
    pub(crate) eol_at: Option<String>,
    pub(crate) upgrade_from: Option<Vec<String>>,
    pub(crate) supported_storage_profiles: Option<Vec<String>>,
    pub(crate) notes: Option<String>,
}

#[derive(Default)]
pub(crate) struct LifecycleBuilder {
    pub(crate) schema: Option<String>,
    pub(crate) support_contract: Option<String>,
    pub(crate) upgrade_path_contract: Option<String>,
    pub(crate) deprecations_manifest: Option<String>,
    pub(crate) known_issues_manifest: Option<String>,
    pub(crate) current_release_line: Option<String>,
    pub(crate) current_version: Option<String>,
    pub(crate) current_status: Option<String>,
    pub(crate) current_stability: Option<String>,
    pub(crate) current_security_support_until: Option<String>,
    pub(crate) current_wire_major: Option<u32>,
    pub(crate) current_schema_rev: Option<u32>,
    pub(crate) channel_default: Option<String>,
    pub(crate) channel_allowed: Option<Vec<String>>,
    pub(crate) cadence: Option<String>,
    pub(crate) supported_minors_behind: Option<u32>,
    pub(crate) lts_security_months: Option<u32>,
    pub(crate) first_lts_min_days_after_ga: Option<u32>,
    pub(crate) lts_interval_minors: Option<u32>,
    pub(crate) max_upgrade_minor_hop: Option<u32>,
    pub(crate) rollback_window_minors: Option<u32>,
    pub(crate) minimum_deprecation_notice_releases: Option<u32>,
    pub(crate) minimum_deprecation_notice_days: Option<u32>,
    pub(crate) sensor_skew_behind_minors: Option<u32>,
    pub(crate) sensor_skew_ahead_minors: Option<u32>,
    pub(crate) lines: Vec<RawLifecycleLine>,
}

impl Section {
    fn tag(&self) -> &'static str {
        match self {
            Self::Root => "",
            Self::Current => "current",
            Self::Channels => "channels",
            Self::Policy => "policy",
            Self::SensorSkew => "sensor_skew",
            Self::LineItem(_) => "lines",
        }
    }
}

fn lifecycle_parse_err(line_no: usize, detail: &str) -> CompatError {
    CompatError::InvalidSupportContract(format!("lifecycle.toml line {line_no}: {detail}"))
}

fn is_toml_key(key: &str) -> bool {
    !key.is_empty()
        && key
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
}

pub(crate) fn parse_raw_lifecycle_toml(raw: &str) -> Result<LifecycleBuilder, CompatError> {
    let mut b = LifecycleBuilder::default();
    let mut section = Section::Root;
    let mut seen_sections: BTreeSet<&'static str> = BTreeSet::new();
    let mut section_keys: BTreeSet<String> = BTreeSet::new();

    let mut lines = raw.lines().enumerate().peekable();
    while let Some((line_idx, raw_line)) = lines.next() {
        let line_no = line_idx.saturating_add(1);
        let cleaned = strip_toml_comment(raw_line).trim();
        if cleaned.is_empty() {
            continue;
        }
        if cleaned.starts_with('[') {
            section = parse_section_header(cleaned, line_no, &mut b, &mut seen_sections)?;
            section_keys.clear();
            continue;
        }
        let Some((k_raw, v_raw)) = cleaned.split_once('=') else {
            return Err(lifecycle_parse_err(line_no, "expected key = value"));
        };
        let key = k_raw.trim();
        if !is_toml_key(key) {
            return Err(lifecycle_parse_err(
                line_no,
                &format!("invalid TOML key `{key}`"),
            ));
        }
        if !section_keys.insert(key.to_owned()) {
            return Err(lifecycle_parse_err(
                line_no,
                &format!("duplicate key `{key}` in section `{}`", section.tag()),
            ));
        }
        let mut val_buf = v_raw.trim().to_owned();
        if val_buf.starts_with('[') && !array_brackets_balanced(&val_buf) {
            for (_, next_raw) in lines.by_ref() {
                let next_clean = strip_toml_comment(next_raw).trim();
                if next_clean.is_empty() {
                    continue;
                }
                val_buf.push(' ');
                val_buf.push_str(next_clean);
                if array_brackets_balanced(&val_buf) {
                    break;
                }
            }
            if !array_brackets_balanced(&val_buf) {
                return Err(lifecycle_parse_err(
                    line_no,
                    &format!("unterminated array literal for `{key}`"),
                ));
            }
        }
        apply_kv(&mut b, &section, key, &val_buf, line_no)?;
    }

    Ok(b)
}

fn parse_section_header(
    cleaned: &str,
    line_no: usize,
    b: &mut LifecycleBuilder,
    seen_sections: &mut BTreeSet<&'static str>,
) -> Result<Section, CompatError> {
    if cleaned.starts_with("[[") {
        let Some(name) = cleaned
            .strip_prefix("[[")
            .and_then(|s| s.strip_suffix("]]"))
            .map(str::trim)
        else {
            return Err(lifecycle_parse_err(
                line_no,
                &format!("malformed array-of-tables header `{cleaned}`"),
            ));
        };
        return match name {
            "lines" => {
                b.lines.push(RawLifecycleLine::default());
                Ok(Section::LineItem(b.lines.len().saturating_sub(1)))
            }
            _ => Err(lifecycle_parse_err(
                line_no,
                &format!("unknown TOML table array `[[{name}]]`"),
            )),
        };
    }

    let Some(hdr) = cleaned
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .map(str::trim)
    else {
        return Err(lifecycle_parse_err(
            line_no,
            &format!("malformed section header `{cleaned}`"),
        ));
    };
    if hdr.is_empty() || hdr.contains('[') || hdr.contains(']') {
        return Err(lifecycle_parse_err(
            line_no,
            &format!("invalid section header `{cleaned}`"),
        ));
    }
    let next = match hdr {
        "current" => Section::Current,
        "channels" => Section::Channels,
        "policy" => Section::Policy,
        "sensor_skew" => Section::SensorSkew,
        _ => {
            return Err(lifecycle_parse_err(
                line_no,
                &format!("unknown section `[{hdr}]`"),
            ));
        }
    };
    if !seen_sections.insert(next.tag()) {
        return Err(lifecycle_parse_err(
            line_no,
            &format!("duplicate section `[{hdr}]`"),
        ));
    }
    Ok(next)
}

fn apply_kv(
    b: &mut LifecycleBuilder,
    section: &Section,
    key: &str,
    val: &str,
    line_no: usize,
) -> Result<(), CompatError> {
    match section {
        Section::Root => match key {
            "schema" => b.schema = Some(parse_str(val, line_no)?),
            "support_contract" => b.support_contract = Some(parse_str(val, line_no)?),
            "upgrade_path_contract" => b.upgrade_path_contract = Some(parse_str(val, line_no)?),
            "deprecations_manifest" => b.deprecations_manifest = Some(parse_str(val, line_no)?),
            "known_issues_manifest" => b.known_issues_manifest = Some(parse_str(val, line_no)?),
            _ => return Err(unknown_key_err(section, key, line_no)),
        },
        Section::Current => match key {
            "release_line" => b.current_release_line = Some(parse_str(val, line_no)?),
            "version" => b.current_version = Some(parse_str(val, line_no)?),
            "status" => b.current_status = Some(parse_str(val, line_no)?),
            "stability" => b.current_stability = Some(parse_str(val, line_no)?),
            "security_support_until" => {
                b.current_security_support_until = Some(parse_str(val, line_no)?)
            }
            "wire_major" => b.current_wire_major = Some(parse_u32(val, line_no)?),
            "schema_rev" => b.current_schema_rev = Some(parse_u32(val, line_no)?),
            _ => return Err(unknown_key_err(section, key, line_no)),
        },
        Section::Channels => match key {
            "default" => b.channel_default = Some(parse_str(val, line_no)?),
            "allowed" => b.channel_allowed = Some(parse_str_array(val, line_no)?),
            _ => return Err(unknown_key_err(section, key, line_no)),
        },
        Section::Policy => match key {
            "cadence" => b.cadence = Some(parse_str(val, line_no)?),
            "supported_minors_behind" => b.supported_minors_behind = Some(parse_u32(val, line_no)?),
            "lts_security_months" => b.lts_security_months = Some(parse_u32(val, line_no)?),
            "first_lts_min_days_after_ga" => {
                b.first_lts_min_days_after_ga = Some(parse_u32(val, line_no)?)
            }
            "lts_interval_minors" => b.lts_interval_minors = Some(parse_u32(val, line_no)?),
            "max_upgrade_minor_hop" => b.max_upgrade_minor_hop = Some(parse_u32(val, line_no)?),
            "rollback_window_minors" => b.rollback_window_minors = Some(parse_u32(val, line_no)?),
            "minimum_deprecation_notice_releases" => {
                b.minimum_deprecation_notice_releases = Some(parse_u32(val, line_no)?)
            }
            "minimum_deprecation_notice_days" => {
                b.minimum_deprecation_notice_days = Some(parse_u32(val, line_no)?)
            }
            _ => return Err(unknown_key_err(section, key, line_no)),
        },
        Section::SensorSkew => match key {
            "behind_minors" => b.sensor_skew_behind_minors = Some(parse_u32(val, line_no)?),
            "ahead_minors" => b.sensor_skew_ahead_minors = Some(parse_u32(val, line_no)?),
            _ => return Err(unknown_key_err(section, key, line_no)),
        },
        Section::LineItem(idx) => {
            let item = b
                .lines
                .get_mut(*idx)
                .ok_or_else(|| lifecycle_parse_err(line_no, "line index missing"))?;
            match key {
                "line" => item.line = Some(parse_str(val, line_no)?),
                "channel" => item.channel = Some(parse_str(val, line_no)?),
                "latest_patch" => item.latest_patch = Some(parse_str(val, line_no)?),
                "released_at" => item.released_at = Some(parse_str(val, line_no)?),
                "eol_at" => item.eol_at = Some(parse_str(val, line_no)?),
                "upgrade_from" => item.upgrade_from = Some(parse_str_array(val, line_no)?),
                "supported_storage_profiles" => {
                    item.supported_storage_profiles = Some(parse_str_array(val, line_no)?)
                }
                "notes" => item.notes = Some(parse_str(val, line_no)?),
                _ => return Err(unknown_key_err(section, key, line_no)),
            }
        }
    }
    Ok(())
}

fn unknown_key_err(section: &Section, key: &str, line_no: usize) -> CompatError {
    lifecycle_parse_err(
        line_no,
        &format!("unknown key `{key}` in section `{}`", section.tag()),
    )
}
