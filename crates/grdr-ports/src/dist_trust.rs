// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! `[trust]` fields of `dist.toml`: native binary signature pins and enforcement flags.

use std::path::{Component, Path};

use grdr_model::CodedError;

use crate::dist::{DistTrust, cfg_err};
use crate::dist_toml::{parse_bool, parse_str, parse_str_array};

#[derive(Default)]
pub(crate) struct TrustFields {
    require_platform_signature: Option<bool>,
    windows_authenticode_thumbprints: Option<Vec<String>>,
    windows_authenticode_subjects: Option<Vec<String>>,
    macos_team_id: Option<String>,
    macos_signing_id_prefix: Option<String>,
    linux_pgp_keyring_path: Option<String>,
}

impl TrustFields {
    pub(crate) fn accepts(field: &str) -> bool {
        matches!(
            field,
            "require_platform_signature"
                | "windows_authenticode_thumbprints"
                | "windows_authenticode_subjects"
                | "macos_team_id"
                | "macos_signing_id_prefix"
                | "linux_pgp_keyring_path"
        )
    }

    pub(crate) fn set(&mut self, field: &str, val: &str, line_no: usize) -> Result<(), CodedError> {
        match field {
            "require_platform_signature" => {
                self.require_platform_signature = Some(parse_bool(val, line_no)?);
            }
            "windows_authenticode_thumbprints" => {
                let parsed = parse_str_array(val, line_no)?;
                for thumbprint in &parsed {
                    if !is_valid_sha256_lower_hex(thumbprint) {
                        return Err(cfg_err(format!(
                            "dist.toml line {line_no}: `trust.windows_authenticode_thumbprints` entries must be 64 lowercase hex chars"
                        )));
                    }
                }
                self.windows_authenticode_thumbprints = Some(parsed);
            }
            "windows_authenticode_subjects" => {
                let parsed = parse_str_array(val, line_no)?;
                validate_windows_subjects(&parsed, line_no)?;
                self.windows_authenticode_subjects = Some(parsed);
            }
            "macos_team_id" => {
                let parsed = parse_str(val, line_no)?;
                if !parsed.is_empty() && !is_valid_apple_team_id(&parsed) {
                    return Err(cfg_err(format!(
                        "dist.toml line {line_no}: `trust.macos_team_id` must be 10 uppercase ASCII alphanumeric chars"
                    )));
                }
                self.macos_team_id = Some(parsed);
            }
            "macos_signing_id_prefix" => {
                let parsed = parse_str(val, line_no)?;
                if !parsed.is_empty() && !is_valid_macos_signing_id_prefix(&parsed) {
                    return Err(cfg_err(format!(
                        "dist.toml line {line_no}: invalid `trust.macos_signing_id_prefix`"
                    )));
                }
                self.macos_signing_id_prefix = Some(parsed);
            }
            "linux_pgp_keyring_path" => {
                let parsed = parse_str(val, line_no)?;
                validate_keyring_path(&parsed, line_no)?;
                self.linux_pgp_keyring_path = Some(parsed);
            }
            _ => {
                return Err(cfg_err(format!(
                    "dist.toml line {line_no}: unexpected trust key `{field}`"
                )));
            }
        }
        Ok(())
    }

    pub(crate) fn finish(self) -> Result<DistTrust, CodedError> {
        let req_field = |missing: &str| {
            cfg_err(format!(
                "missing required dist.toml field `trust.{missing}`"
            ))
        };
        let require_platform_signature = self
            .require_platform_signature
            .ok_or_else(|| req_field("require_platform_signature"))?;
        let windows_authenticode_thumbprints = self
            .windows_authenticode_thumbprints
            .ok_or_else(|| req_field("windows_authenticode_thumbprints"))?;
        let windows_authenticode_subjects = self
            .windows_authenticode_subjects
            .ok_or_else(|| req_field("windows_authenticode_subjects"))?;
        let macos_team_id = self
            .macos_team_id
            .ok_or_else(|| req_field("macos_team_id"))?;
        let macos_signing_id_prefix = self
            .macos_signing_id_prefix
            .ok_or_else(|| req_field("macos_signing_id_prefix"))?;
        let linux_pgp_keyring_path = self
            .linux_pgp_keyring_path
            .ok_or_else(|| req_field("linux_pgp_keyring_path"))?;

        if !windows_authenticode_subjects.is_empty() && windows_authenticode_thumbprints.is_empty()
        {
            return Err(cfg_err(
                "dist.toml `trust.windows_authenticode_subjects` requires non-empty `windows_authenticode_thumbprints`",
            ));
        }

        Ok(DistTrust {
            require_platform_signature,
            windows_authenticode_thumbprints,
            windows_authenticode_subjects,
            macos_team_id,
            macos_signing_id_prefix,
            linux_pgp_keyring_path,
        })
    }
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

fn validate_windows_subjects(values: &[String], line_no: usize) -> Result<(), CodedError> {
    for subject in values {
        if subject.trim().is_empty() || subject.chars().any(char::is_control) {
            return Err(cfg_err(format!(
                "dist.toml line {line_no}: invalid `trust.windows_authenticode_subjects` entry"
            )));
        }
    }
    Ok(())
}

fn validate_keyring_path(path: &str, line_no: usize) -> Result<(), CodedError> {
    if path.is_empty() {
        return Ok(());
    }
    if path.trim().is_empty() || path.chars().any(char::is_control) || path.contains('\0') {
        return Err(cfg_err(format!(
            "dist.toml line {line_no}: invalid `trust.linux_pgp_keyring_path`"
        )));
    }
    if Path::new(path)
        .components()
        .any(|c| matches!(c, Component::ParentDir))
    {
        return Err(cfg_err(format!(
            "dist.toml line {line_no}: `trust.linux_pgp_keyring_path` must not contain `..`"
        )));
    }
    Ok(())
}
