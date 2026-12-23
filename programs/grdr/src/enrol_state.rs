// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
//! The machine's enrolment record as `grdr protect` and `grdr status` read it, and its
//! symlink-safe persistence.

use std::path::{Path, PathBuf};

#[cfg(test)]
use grdr_model::InstallProfile;
#[cfg(test)]
use grdr_model::enrolment::{CaptureLevel, LOCAL_ORG_ID};
use grdr_model::enrolment::{DeviceLifecycleState, ENROLMENT_RECORD_FILE};
use grdr_model::enrolment_seal::SignedEnrolmentRecord;
use grdr_wire::data_dirs::data_dirs;
use grdr_wire::limits::EmbeddedLimits;
use jiff::Timestamp;

use crate::brand::cli_limits;
use crate::check::active_default_profile;
use crate::enrol::EnrolCliError;
use crate::fs_safe::read_bounded_utf8;

const LOCAL_AUDIT_FILE_NAME: &str = "audit.log.jsonl";

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EnrolmentRootPins {
    pub project_root_fingerprint: Option<String>,
    pub deployment_root_fingerprint: Option<String>,
}

fn limits() -> Result<EmbeddedLimits, EnrolCliError> {
    cli_limits().map_err(EnrolCliError::Invalid)
}

pub fn resolve_state_dir(override_dir: Option<&Path>) -> Result<PathBuf, EnrolCliError> {
    let dir = match override_dir {
        Some(d) => d.to_path_buf(),
        None => {
            data_dirs(active_default_profile())
                .ok_or_else(|| {
                    EnrolCliError::Invalid("brand manifest names no data directory".to_owned())
                })?
                .state_dir
        }
    };
    crate::fs_safe::ensure_private_target_dir(&dir).map_err(|e| io_err(&dir, &e.to_string()))?;
    Ok(dir)
}

pub fn load_or_init_state(dir: &Path) -> Result<DeviceLifecycleState, EnrolCliError> {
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
            SignedEnrolmentRecord::extract_record(raw.as_bytes()).map_err(EnrolCliError::Invalid)
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let defaults = grdr_wire::defaults::load_effective_defaults_for_state_dir(Some(dir))
                .map_err(|err| EnrolCliError::Invalid(err.to_string()))?;
            let profile =
                grdr_wire::defaults::parse_install_profile(&defaults.config.install.profile)
                    .map_err(|err| EnrolCliError::Invalid(err.to_string()))?;
            let capture_level = grdr_wire::defaults::parse_endpoint_capture_level(
                &defaults.config.capture.endpoint_level,
            )
            .map_err(|err| EnrolCliError::Invalid(err.to_string()))?;
            Ok(DeviceLifecycleState::Standalone {
                profile,
                capture_level,
                local_org_id: defaults.config.install.local_org_id,
                history_preserved_entries: count_local_audit_entries(dir),
                updated_at: Timestamp::now(),
            })
        }
        Err(e) => Err(io_err(&path, &e.to_string())),
    }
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
                .map_err(|e| io_err(&path, &e.to_string()))?;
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
        Err(err) => Err(io_err(&path, &err.to_string())),
    }
}

pub fn load_enrolled_server(state_dir: Option<&Path>) -> Option<String> {
    let dir = resolve_state_dir(state_dir).ok()?;
    let path = dir.join(ENROLMENT_RECORD_FILE);
    let raw = read_bounded_utf8(&path, limits().ok()?.enrolment_record_max_bytes).ok()?;
    match SignedEnrolmentRecord::extract_record(raw.as_bytes()).ok()? {
        DeviceLifecycleState::Enrolled { server_url, .. } => Some(server_url),
        DeviceLifecycleState::Standalone { .. } | DeviceLifecycleState::Enrolling { .. } => None,
    }
}

pub fn count_local_audit_entries(dir: &Path) -> usize {
    let path = dir.join(LOCAL_AUDIT_FILE_NAME);
    let Some(cap) = limits().ok().map(|l| l.enrolment_audit_scan_max_bytes) else {
        return 0;
    };
    let Ok(raw) = read_bounded_utf8(&path, cap) else {
        return 0;
    };
    raw.lines().filter(|l| !l.trim().is_empty()).count()
}

/// Writes the record the service keeps after a join, for tests of readers of that record.
#[cfg(test)]
pub fn write_enrolled_record_for_tests(
    state_dir: &Path,
    project_root_fingerprint: Option<&str>,
    deployment_root_fingerprint: Option<&str>,
) {
    let record = DeviceLifecycleState::Enrolled {
        server_url: "https://server.airgap.test:8443".into(),
        profile: InstallProfile::User,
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

fn io_err(path: &Path, detail: &str) -> EnrolCliError {
    EnrolCliError::Io {
        path: path.display().to_string(),
        detail: detail.to_owned(),
    }
}
#[cfg(test)]
mod tests {
    use super::*;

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
                profile,
                capture_level,
                local_org_id,
                ..
            } => {
                assert_eq!(profile, grdr_model::InstallProfile::Protected);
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
}
