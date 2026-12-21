// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! OSV range and version event extractors (`docs/design/14`).

use serde_json::Value;

use crate::IntelError;

const MAX_RANGE_ALTERNATIVES: usize = 1_024;
const MAX_VERSION_TOKEN_BYTES: usize = 128;
const MAX_OSV_RANGES: usize = 64;
const MAX_OSV_EVENTS_PER_RANGE: usize = 512;

pub(crate) fn extract_osv_versions_range(affected: &Value) -> Result<Option<String>, IntelError> {
    let mut alternatives = Vec::new();
    if let Some(ranges) = affected.get("ranges").and_then(Value::as_array) {
        if ranges.len() > MAX_OSV_RANGES {
            return Err(IntelError::CodecParse(
                "OSV ranges array exceeds bound".into(),
            ));
        }
        for range in ranges {
            let rtype = range.get("type").and_then(Value::as_str).unwrap_or("");
            if !matches!(rtype, "SEMVER" | "ECOSYSTEM" | "") {
                continue;
            }
            if let Some(events) = range.get("events").and_then(Value::as_array) {
                collect_range_events(events, &mut alternatives)?;
            }
        }
    }
    if let Some(versions) = affected.get("versions").and_then(Value::as_array) {
        if versions.len() > MAX_RANGE_ALTERNATIVES {
            return Err(IntelError::CodecParse(
                "OSV versions array exceeds bound".into(),
            ));
        }
        for v in versions {
            let raw_v = v.as_str().ok_or_else(|| {
                IntelError::CodecParse("OSV version entry must be a string".into())
            })?;
            let clean = validate_osv_version_token(raw_v)?;
            push_range_alt(&mut alternatives, format!("=={clean}"))?;
        }
    }
    Ok((!alternatives.is_empty()).then(|| alternatives.join(" || ")))
}

fn collect_range_events(
    events: &[Value],
    alternatives: &mut Vec<String>,
) -> Result<(), IntelError> {
    if events.len() > MAX_OSV_EVENTS_PER_RANGE {
        return Err(IntelError::CodecParse(
            "OSV range events array exceeds bound".into(),
        ));
    }
    let mut current_intro: Option<String> = None;
    for ev in events {
        if let Some(intro) = ev.get("introduced").and_then(Value::as_str) {
            let clean_intro = validate_osv_version_token(intro)?;
            if let Some(prev_intro) = current_intro.take() {
                push_range_alt(alternatives, format_intro_bound(&prev_intro))?;
            }
            current_intro = Some(clean_intro.to_owned());
        } else if let Some(fixed) = ev.get("fixed").and_then(Value::as_str) {
            let clean_fixed = validate_osv_version_token(fixed)?;
            if let Some(intro) = current_intro.take() {
                push_range_alt(
                    alternatives,
                    format!("{}, <{clean_fixed}", format_intro_bound(&intro)),
                )?;
            }
        } else if let Some(last) = ev.get("last_affected").and_then(Value::as_str) {
            let clean_last = validate_osv_version_token(last)?;
            if let Some(intro) = current_intro.take() {
                push_range_alt(
                    alternatives,
                    format!("{}, <={clean_last}", format_intro_bound(&intro)),
                )?;
            }
        }
    }
    if let Some(intro) = current_intro {
        push_range_alt(alternatives, format_intro_bound(&intro))?;
    }
    Ok(())
}

fn push_range_alt(alternatives: &mut Vec<String>, alt: String) -> Result<(), IntelError> {
    if alternatives.len() >= MAX_RANGE_ALTERNATIVES {
        return Err(IntelError::CodecParse(
            "OSV range alternatives exceed bound".into(),
        ));
    }
    alternatives.push(alt);
    Ok(())
}

fn validate_osv_version_token(raw: &str) -> Result<&str, IntelError> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || raw != trimmed
        || raw.len() > MAX_VERSION_TOKEN_BYTES
        || raw.chars().any(|c| {
            c.is_control()
                || c.is_whitespace()
                || matches!(c, ',' | '|' | '<' | '>' | '=' | '~' | '^')
        })
    {
        return Err(IntelError::CodecParse("invalid OSV version token".into()));
    }
    // Permit a single internal `<digits>!<non-empty>` separator for PEP 440 epochs.
    if let Some((epoch, rest)) = trimmed.split_once('!')
        && (epoch.is_empty()
            || !epoch.bytes().all(|b| b.is_ascii_digit())
            || rest.is_empty()
            || rest.contains('!'))
    {
        return Err(IntelError::CodecParse("invalid OSV version token".into()));
    }
    Ok(trimmed)
}

fn format_intro_bound(intro: &str) -> String {
    if intro.trim() == "0" {
        ">=0.0.0-0".to_owned()
    } else {
        format!(">={}", intro.trim())
    }
}
