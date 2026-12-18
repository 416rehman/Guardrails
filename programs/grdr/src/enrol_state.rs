// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
//! The machine's enrolment record as `grdr protect` and `grdr status` read it, and its
//! symlink-safe persistence.

use std::path::{Path, PathBuf};

use grdr_model::enrolment::{DeviceLifecycleState, ENROLMENT_RECORD_FILE};
use grdr_model::enrolment_seal::SignedEnrolmentRecord;
use grdr_wire::data_dirs::data_dirs;
use grdr_wire::limits::EmbeddedLimits;

use crate::brand::cli_limits;
use crate::enrol::EnrolCliError;
use crate::fs_safe::read_bounded_utf8;

const CODE_ENROL_PROTECT_VERIFY: &str = "GRDR-ENROL-0012";

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EnrolmentRootPins {
    pub project_root_fingerprint: Option<String>,
    pub deployment_root_fingerprint: Option<String>,
}

fn limits() -> Result<EmbeddedLimits, EnrolCliError> {
    cli_limits().map_err(EnrolCliError::Invalid)
}

fn pick_state_dir_for_profile(
    profile: grdr_wire::peer_auth::Profile,
    override_dir: Option<&Path>,
) -> Result<PathBuf, EnrolCliError> {
    match override_dir {
        Some(d) => {
            if d.as_os_str().is_empty() {
                return Err(EnrolCliError::Invalid(
                    "--state-dir must not be empty".to_owned(),
                ));
            }
            Ok(d.to_path_buf())
        }
        None => Ok(data_dirs(profile)
            .ok_or_else(|| {
                EnrolCliError::Invalid("brand manifest names no data directory".to_owned())
            })?
            .state_dir),
    }
}

fn pick_state_dir_path(override_dir: Option<&Path>) -> Result<PathBuf, EnrolCliError> {
    pick_state_dir_for_profile(crate::cli_term::detect_wire_profile(), override_dir)
}

pub fn resolve_state_dir_readonly(override_dir: Option<&Path>) -> Result<PathBuf, EnrolCliError> {
    let dir = pick_state_dir_path(override_dir)?;
    crate::fs_safe::reject_symlinks_on_existing_prefixes(&dir)
        .map_err(|e| map_fs_safe_err(&dir, e))?;
    Ok(dir)
}

pub fn load_enrolment_root_pins(state_dir: &Path) -> Result<EnrolmentRootPins, EnrolCliError> {
    let path = state_dir.join(ENROLMENT_RECORD_FILE);
    match std::fs::symlink_metadata(&path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_file() {
                return Err(io_err(
                    &path,
                    "enrolment state file must be a regular non-symlink file",
                ));
            }
            let raw = read_bounded_utf8(&path, limits()?.enrolment_record_max_bytes)
                .map_err(|e| map_fs_safe_err(&path, e))?;
            let state = SignedEnrolmentRecord::extract_record(raw.as_bytes()).map_err(|e| {
                EnrolCliError::Invalid(format!("corrupt enrolment state `{}`: {e}", path.display()))
            })?;
            match state {
                DeviceLifecycleState::Enrolled {
                    project_root_fingerprint,
                    deployment_root_fingerprint,
                    ..
                } => Ok(EnrolmentRootPins {
                    project_root_fingerprint,
                    deployment_root_fingerprint,
                }),
                DeviceLifecycleState::Standalone { .. }
                | DeviceLifecycleState::Enrolling { .. } => Ok(EnrolmentRootPins::default()),
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(EnrolmentRootPins::default()),
        Err(err) if err.kind() == std::io::ErrorKind::PermissionDenied => {
            Err(EnrolCliError::ProtectRefused {
                code: CODE_ENROL_PROTECT_VERIFY,
                detail: format!("permission denied reading `{}`: {err}", path.display()),
            })
        }
        Err(err) => Err(io_err(&path, &err.to_string())),
    }
}

pub fn load_enrolled_server(state_dir: Option<&Path>) -> Option<String> {
    let dir = resolve_state_dir_readonly(state_dir).ok()?;
    let path = dir.join(ENROLMENT_RECORD_FILE);
    let raw = read_bounded_utf8(&path, limits().ok()?.enrolment_record_max_bytes).ok()?;
    match SignedEnrolmentRecord::extract_record(raw.as_bytes()).ok()? {
        DeviceLifecycleState::Enrolled { server_url, .. } => Some(server_url),
        DeviceLifecycleState::Standalone { .. } | DeviceLifecycleState::Enrolling { .. } => None,
    }
}

pub(crate) fn is_permission_denied_detail(detail: &str) -> bool {
    let lower = detail.to_ascii_lowercase();
    lower.contains("permission denied")
        || lower.contains("access is denied")
        || lower.contains("operation not permitted")
        || lower.contains("os error 5)")
        || lower.contains("os error 13)")
}

fn map_fs_safe_err(path: &Path, err: crate::fs_safe::FsSafeError) -> EnrolCliError {
    if matches!(&err, crate::fs_safe::FsSafeError::Io { detail, .. } if is_permission_denied_detail(detail))
    {
        return EnrolCliError::ProtectRefused {
            code: CODE_ENROL_PROTECT_VERIFY,
            detail: err.to_string(),
        };
    }
    io_err(path, &err.to_string())
}

fn io_err(path: &Path, detail: &str) -> EnrolCliError {
    EnrolCliError::Io {
        path: path.display().to_string(),
        detail: detail.to_owned(),
    }
}

/// Writes the record the service keeps after a join, for tests of readers of that record.
#[cfg(test)]
pub fn write_enrolled_record_for_tests(
    state_dir: &Path,
    project_root_fingerprint: Option<&str>,
    deployment_root_fingerprint: Option<&str>,
) {
    use grdr_model::enrolment::{CaptureLevel, LOCAL_ORG_ID};
    use jiff::Timestamp;

    let record = DeviceLifecycleState::Enrolled {
        server_url: "https://server.airgap.test:8443".into(),
        capture_level: CaptureLevel::Metadata,
        local_org_alias: LOCAL_ORG_ID.into(),
        server_org_id: "org-default".into(),
        readers: Vec::new(),
        locked_rules: Vec::new(),
        admission: grdr_model::enrolment::DeviceAdmission::Admitted,
        backfill_audit: false,
        history_preserved_entries: 0,
        joined_at: Timestamp::now(),
        project_root_fingerprint: project_root_fingerprint.map(ToOwned::to_owned),
        deployment_root_fingerprint: deployment_root_fingerprint.map(ToOwned::to_owned),
        fleet_trust: Box::default(),
    };
    let key = grdr_crypto::SigningKeypair::generate().expect("test signing key");
    let signed = SignedEnrolmentRecord::sign(record, &key).expect("sign test record");
    let json = serde_json::to_vec_pretty(&signed).expect("encode test record");
    assert!(
        crate::fs_safe::atomic_write_bytes(&state_dir.join(ENROLMENT_RECORD_FILE), &json, true)
            .is_ok(),
        "write test record"
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use jiff::Timestamp;

    fn count_local_audit_entries(dir: &Path) -> usize {
        let path = dir.join("audit.log.jsonl");
        let Some(cap) = limits().ok().map(|l| l.enrolment_audit_scan_max_bytes) else {
            return 0;
        };
        let Ok(raw) = read_bounded_utf8(&path, cap) else {
            return 0;
        };
        raw.lines().filter(|l| !l.trim().is_empty()).count()
    }

    fn load_or_init_state(dir: &Path) -> Result<DeviceLifecycleState, EnrolCliError> {
        let path = dir.join(ENROLMENT_RECORD_FILE);
        match std::fs::symlink_metadata(&path) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.is_file() {
                    return Err(io_err(
                        &path,
                        "state file must be a regular non-symlink file",
                    ));
                }
                let raw = read_bounded_utf8(&path, limits()?.enrolment_record_max_bytes)
                    .map_err(|e| io_err(&path, &e.to_string()))?;
                SignedEnrolmentRecord::extract_record(raw.as_bytes())
                    .map_err(EnrolCliError::Invalid)
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                let defaults =
                    grdr_wire::defaults::load_effective_defaults_for_state_dir(Some(dir))
                        .map_err(|err| EnrolCliError::Invalid(err.to_string()))?;
                let _ =
                    grdr_wire::defaults::parse_install_profile(&defaults.config.install.profile)
                        .map_err(|err| EnrolCliError::Invalid(err.to_string()))?;
                let capture_level = grdr_wire::defaults::parse_endpoint_capture_level(
                    &defaults.config.capture.endpoint_level,
                )
                .map_err(|err| EnrolCliError::Invalid(err.to_string()))?;
                Ok(DeviceLifecycleState::Standalone {
                    capture_level,
                    local_org_id: defaults.config.install.local_org_id,
                    history_preserved_entries: count_local_audit_entries(dir),
                    updated_at: Timestamp::now(),
                })
            }
            Err(e) => Err(io_err(&path, &e.to_string())),
        }
    }

    #[test]
    fn install_override_changes_fresh_cli_standalone_state() {
        let dir = std::env::temp_dir().join(format!(
            "cli-defaults-override-{}",
            uuid::Uuid::now_v7().simple()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("mkdir");
        std::fs::write(
            dir.join("install.toml"),
            "[install]\nprofile = \"protected\"\nlocal_org_id = \"org_custom_override\"\n[capture]\nendpoint_level = \"structural\"\n",
        )
        .expect("write install.toml");

        let state = load_or_init_state(&dir).expect("load state with override");
        match state {
            DeviceLifecycleState::Standalone {
                capture_level,
                local_org_id,
                ..
            } => {
                assert_eq!(
                    capture_level,
                    grdr_model::enrolment::CaptureLevel::Structural
                );
                assert_eq!(local_org_id, "org_custom_override");
            }
            other => panic!("expected standalone state, got {other:?}"),
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn readonly_state_dir_skips_creation_and_allows_relative_path() {
        let rel = std::path::PathBuf::from(format!(
            "rel-readonly-state-{}",
            uuid::Uuid::now_v7().simple()
        ));
        assert!(!rel.exists());
        let resolved = resolve_state_dir_readonly(Some(&rel))
            .expect("read-only resolution must allow absent relative path");
        assert_eq!(resolved, rel);
        assert!(
            !rel.exists(),
            "resolve_state_dir_readonly must not create absent state_dir"
        );
        let pins = load_enrolment_root_pins(&resolved)
            .expect("absent state_dir yields empty pins cleanly");
        assert!(pins.project_root_fingerprint.is_none());
        assert!(pins.deployment_root_fingerprint.is_none());

        let parent_escape = std::path::Path::new("bad/../state");
        assert!(matches!(
            resolve_state_dir_readonly(Some(parent_escape)),
            Err(EnrolCliError::Io { .. })
        ));
        assert!(matches!(
            resolve_state_dir_readonly(Some(std::path::Path::new(""))),
            Err(EnrolCliError::Invalid(_))
        ));
    }

    #[test]
    fn default_state_dir_resolution_separates_user_and_protected_profiles() {
        let user_dir =
            pick_state_dir_for_profile(grdr_wire::peer_auth::Profile::User, None).expect("user");
        let prot_dir = pick_state_dir_for_profile(grdr_wire::peer_auth::Profile::Protected, None)
            .expect("protected");
        assert_ne!(user_dir, prot_dir);
    }
}
