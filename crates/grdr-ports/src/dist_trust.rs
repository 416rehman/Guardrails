// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Validation of the `[trust]` section of `dist.toml`: root paths and native binary signature pins.

use std::path::{Component, Path};

use grdr_model::CodedError;

use crate::dist::{DistTrust, cfg_err};

pub(crate) fn validate_trust(trust: &DistTrust) -> Result<(), CodedError> {
    for field in [
        ("initial_root_path", &trust.initial_root_path),
        ("trusted_root_path", &trust.trusted_root_path),
    ] {
        validate_repo_path(field.0, field.1)?;
    }
    if trust.signature_algorithms.is_empty()
        || trust
            .signature_algorithms
            .iter()
            .any(|a| a.trim().is_empty())
    {
        return Err(cfg_err(
            "dist.toml `trust.signature_algorithms` needs non-empty entries",
        ));
    }
    if trust
        .windows_authenticode_thumbprints
        .iter()
        .any(|thumbprint| !is_valid_sha256_lower_hex(thumbprint))
    {
        return Err(cfg_err(
            "dist.toml `trust.windows_authenticode_thumbprints` entries must be 64 lowercase hex chars",
        ));
    }
    validate_windows_subjects(&trust.windows_authenticode_subjects)?;
    if !trust.windows_authenticode_subjects.is_empty()
        && trust.windows_authenticode_thumbprints.is_empty()
    {
        return Err(cfg_err(
            "dist.toml `trust.windows_authenticode_subjects` requires non-empty `windows_authenticode_thumbprints`",
        ));
    }
    if !trust.macos_team_id.is_empty() && !is_valid_apple_team_id(&trust.macos_team_id) {
        return Err(cfg_err(
            "dist.toml `trust.macos_team_id` must be 10 uppercase ASCII alphanumeric chars",
        ));
    }
    if !trust.macos_signing_id_prefix.is_empty()
        && !is_valid_macos_signing_id_prefix(&trust.macos_signing_id_prefix)
    {
        return Err(cfg_err("dist.toml invalid `trust.macos_signing_id_prefix`"));
    }
    validate_keyring_path(&trust.linux_pgp_keyring_path)
}

/// Validates a 64-character lowercase ASCII hexadecimal SHA-256 digest.
#[must_use]
pub fn is_valid_sha256_lower_hex(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Validates a 10-character uppercase ASCII alphanumeric Apple Developer Team ID.
#[must_use]
pub fn is_valid_apple_team_id(value: &str) -> bool {
    value.len() == 10
        && value
            .bytes()
            .all(|b| matches!(b, b'A'..=b'Z' | b'0'..=b'9'))
}

/// Validates a macOS code signing identifier prefix (`[A-Za-z0-9._-]+`, bounded length).
#[must_use]
pub fn is_valid_macos_signing_id_prefix(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 255
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// Checks whether a macOS signing identifier matches the pinned reverse-DNS prefix.
#[must_use]
pub fn matches_macos_signing_id_prefix(signing_id: &str, prefix: &str) -> bool {
    if !is_valid_macos_signing_id_prefix(prefix) || signing_id.is_empty() {
        return false;
    }
    if prefix.ends_with('.') {
        signing_id.starts_with(prefix) && signing_id.len() > prefix.len()
    } else {
        signing_id == prefix
            || signing_id
                .strip_prefix(prefix)
                .is_some_and(|rest| rest.starts_with('.'))
    }
}

fn validate_windows_subjects(values: &[String]) -> Result<(), CodedError> {
    for subject in values {
        if subject.trim().is_empty() || subject.chars().any(char::is_control) {
            return Err(cfg_err(
                "dist.toml invalid `trust.windows_authenticode_subjects` entry",
            ));
        }
    }
    Ok(())
}

fn validate_repo_path(field: &str, path: &str) -> Result<(), CodedError> {
    if !is_safe_posix_path(path, false) {
        return Err(cfg_err(format!("dist.toml invalid `trust.{field}`")));
    }
    Ok(())
}

fn validate_keyring_path(path: &str) -> Result<(), CodedError> {
    if path.is_empty() {
        return Ok(());
    }
    if !is_safe_posix_path(path, true) {
        return Err(cfg_err("dist.toml invalid `trust.linux_pgp_keyring_path`"));
    }
    Ok(())
}

fn is_safe_posix_path(path: &str, allow_absolute: bool) -> bool {
    if path.trim().is_empty() || path.contains('\\') || path.chars().any(char::is_control) {
        return false;
    }
    if path.split(['/', '\\']).any(|seg| seg == ".." || seg == ".") {
        return false;
    }
    let parsed = Path::new(path);
    if parsed.is_absolute() && !allow_absolute {
        return false;
    }
    parsed.components().all(|c| match c {
        Component::Normal(_) => true,
        Component::RootDir => allow_absolute,
        Component::CurDir | Component::ParentDir | Component::Prefix(_) => false,
    })
}
