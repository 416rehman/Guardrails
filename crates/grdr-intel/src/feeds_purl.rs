// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Feed field validation, ecosystem-to-PURL conversion, and text bounding helpers (`docs/design/14`).

use crate::IntelError;
use crate::validators::validate_purl_syntax;

const MAX_FEED_STR_BYTES: usize = 4_096;
const MAX_PACKAGE_NAME_BYTES: usize = 512;

pub(crate) fn validate_osv_id(osv_id: &str) -> Result<(), IntelError> {
    if osv_id.is_empty()
        || osv_id.len() > 64
        || osv_id != osv_id.trim()
        || !osv_id.contains('-')
        || !osv_id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
    {
        return Err(IntelError::CodecParse("invalid OSV identifier".into()));
    }
    let Some((prefix, suffix)) = osv_id.split_once('-') else {
        return Err(IntelError::CodecParse("invalid OSV identifier".into()));
    };
    if prefix.is_empty() || suffix.is_empty() {
        return Err(IntelError::CodecParse("invalid OSV identifier".into()));
    }
    Ok(())
}

pub(crate) fn canonical_purl_ecosystem(ecosystem: &str) -> String {
    match ecosystem.trim().to_ascii_lowercase().as_str() {
        "crates.io" | "rust" => "cargo".to_owned(),
        "rubygems" => "gem".to_owned(),
        "go" => "golang".to_owned(),
        "packagist" => "composer".to_owned(),
        "pip" | "python" => "pypi".to_owned(),
        other => other.to_owned(),
    }
}

fn format_purl_from_ecosystem(ecosystem: &str, name: &str) -> String {
    let purl_type = canonical_purl_ecosystem(ecosystem);
    let clean_name = name.trim();
    if purl_type == "maven"
        && let Some((group, artifact)) = clean_name.split_once(':')
    {
        return format!("pkg:maven/{group}/{artifact}");
    }
    format!("pkg:{purl_type}/{clean_name}")
}

pub(crate) fn build_validated_purl(ecosystem: &str, name: &str) -> Result<String, IntelError> {
    validate_package_field(ecosystem, "ecosystem")?;
    validate_package_field(name, "package name")?;
    if name.contains(':') && canonical_purl_ecosystem(ecosystem) != "maven" {
        return Err(IntelError::CodecParse(
            "invalid `package name` package field".into(),
        ));
    }
    let purl = format_purl_from_ecosystem(ecosystem, name);
    validate_purl_syntax(&purl).map_err(|msg| IntelError::CodecParse(msg.into()))?;
    Ok(purl)
}

fn validate_package_field(val: &str, label: &str) -> Result<(), IntelError> {
    if val.trim().is_empty()
        || val != val.trim()
        || val.len() > MAX_PACKAGE_NAME_BYTES
        || val.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return Err(IntelError::CodecParse(format!(
            "invalid `{label}` package field"
        )));
    }
    if label == "ecosystem" {
        if !val
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'+' | b'-'))
        {
            return Err(IntelError::CodecParse(
                "invalid `ecosystem` package field".into(),
            ));
        }
        return Ok(());
    }
    if val.contains(['?', '#']) || val.starts_with('/') || val.ends_with('/') {
        return Err(IntelError::CodecParse(format!(
            "invalid `{label}` package field"
        )));
    }
    if val.starts_with('@') {
        let valid_scoped = val.split_once('/').is_some_and(|(scope, pkg)| {
            scope.len() > 1
                && !scope.strip_prefix('@').is_some_and(|s| s.contains('@'))
                && !scope.contains(':')
                && !pkg.is_empty()
                && !pkg.contains(['/', '@', ':'])
        });
        if !valid_scoped {
            return Err(IntelError::CodecParse(format!(
                "invalid `{label}` package field"
            )));
        }
        return Ok(());
    }
    if val.contains('@') || val.split('/').any(str::is_empty) {
        return Err(IntelError::CodecParse(format!(
            "invalid `{label}` package field"
        )));
    }
    if val.contains(':') {
        let valid_maven = val.split_once(':').is_some_and(|(group, artifact)| {
            !group.is_empty()
                && !artifact.is_empty()
                && !group.contains([':', '/'])
                && !artifact.contains([':', '/'])
        });
        if !valid_maven {
            return Err(IntelError::CodecParse(format!(
                "invalid `{label}` package field"
            )));
        }
    }
    Ok(())
}

pub(crate) fn validate_bounded_text(val: &str, label: &str) -> Result<(), IntelError> {
    if val.len() > MAX_FEED_STR_BYTES || val.chars().any(char::is_control) {
        return Err(IntelError::CodecParse(format!(
            "{label} contains control characters or exceeds byte bound"
        )));
    }
    Ok(())
}

pub(crate) fn truncate_title(raw: &str) -> String {
    if raw.len() <= MAX_FEED_STR_BYTES {
        return raw.to_owned();
    }
    let mut end = MAX_FEED_STR_BYTES;
    while end > 0 && !raw.is_char_boundary(end) {
        end = end.saturating_sub(1);
    }
    raw.get(..end).unwrap_or("").to_owned()
}
