// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Host OS package installer invocation and Protected service confirmation for `grdr protect`.

#[path = "protect_install_os.rs"]
mod os;

use std::path::Path;
use std::thread;
use std::time::Duration;

use grdr_model::InstallProfile;
use grdr_model::enrolment::InstallModeRecord;
use grdr_wire::data_dirs::{
    install_mode_max_bytes, install_mode_record_path, install_profile_from_status_payload,
    parse_install_mode_record,
};
use grdr_wire::messages::LocalCommandKind;
use grdr_wire::peer_auth::Profile;
use jiff::Timestamp;

use crate::enrol::{CODE_ENROL_PROTECT_ACTIVATE, EnrolCliError};
use crate::protect_source::VerifiedProtectPackage;

enum ProbeProtectedError {
    Unreachable(String),
    InvalidState(String),
}

/// What the confirmed service must show to count as the package just installed.
#[derive(Debug, Clone)]
pub struct ServiceExpectation {
    /// The installer had not started before this instant, so an older record is stale.
    pub not_before: Timestamp,
    /// The release the installed package carries, when the verified source declares it.
    pub version: Option<String>,
}

/// Boundary for executing the verified OS installer and confirming service Protected mode.
pub trait ProtectHost {
    fn run_package_installer(&self, package: &VerifiedProtectPackage) -> Result<(), EnrolCliError>;
    fn confirm_service_protected(
        &self,
        expect: &ServiceExpectation,
    ) -> Result<InstallModeRecord, EnrolCliError>;
}

/// Real OS host implementation for `grdr protect`.
pub struct OsProtectHost;

impl ProtectHost for OsProtectHost {
    fn run_package_installer(&self, package: &VerifiedProtectPackage) -> Result<(), EnrolCliError> {
        os::run_os_package_installer(package)
    }

    fn confirm_service_protected(
        &self,
        expect: &ServiceExpectation,
    ) -> Result<InstallModeRecord, EnrolCliError> {
        let limits = crate::brand::cli_limits()
            .map_err(|e| activation_err(format!("load embedded limits: {e}")))?;
        poll_service_protected(
            limits.service_confirm_attempts,
            Duration::from_millis(limits.service_confirm_poll_delay_ms),
            expect,
        )
    }
}

fn activation_err(msg: impl Into<String>) -> EnrolCliError {
    EnrolCliError::ProtectActivationFailed(msg.into())
}

fn refused_activate_err(msg: impl Into<String>) -> EnrolCliError {
    EnrolCliError::ProtectRefused {
        code: CODE_ENROL_PROTECT_ACTIVATE,
        detail: msg.into(),
    }
}

/// Accepts a record only when the service wrote it after the installer started and, when the
/// package names its release, reports that same release.
pub(crate) fn check_record_is_from_install(
    record: &InstallModeRecord,
    expect: &ServiceExpectation,
) -> Result<(), String> {
    if record.updated_at < expect.not_before {
        return Err(format!(
            "the install mode record ({}) predates this installation; the service has not restarted yet",
            record.updated_at
        ));
    }
    if let Some(version) = expect.version.as_deref()
        && record.daemon_version.trim_start_matches('v') != version.trim_start_matches('v')
    {
        return Err(format!(
            "the service reports version {} but the installed package is {version}",
            record.daemon_version
        ));
    }
    Ok(())
}

fn poll_service_protected(
    attempts: usize,
    delay: Duration,
    expect: &ServiceExpectation,
) -> Result<InstallModeRecord, EnrolCliError> {
    let mut last_err = ProbeProtectedError::Unreachable(String::from(
        "`grdr-daemon` did not respond on the Protected local endpoint",
    ));
    for attempt in 0..attempts {
        match probe_service_protected_once().and_then(|record| {
            check_record_is_from_install(&record, expect)
                .map(|()| record)
                .map_err(ProbeProtectedError::InvalidState)
        }) {
            Ok(record) => return Ok(record),
            Err(err) => last_err = err,
        }
        if attempt.saturating_add(1) < attempts {
            thread::sleep(delay);
        }
    }
    match last_err {
        ProbeProtectedError::Unreachable(msg) => Err(EnrolCliError::ProtectUnreachable {
            code: CODE_ENROL_PROTECT_ACTIVATE,
            detail: format!(
                "system package installed, but Protected service endpoint is unreachable ({msg}). Run `grdr doctor --profile protected`."
            ),
        }),
        ProbeProtectedError::InvalidState(msg) => Err(activation_err(format!(
            "system package installed, but the service has not confirmed Protected mode ({msg}). Run `grdr doctor --profile protected`."
        ))),
    }
}

fn probe_service_protected_once() -> Result<InstallModeRecord, ProbeProtectedError> {
    let (_budget, timeout) = crate::brand::ipc_budget_ms()
        .map_err(|e| ProbeProtectedError::InvalidState(e.to_string()))?;
    let resp = crate::status::query_local_command(
        LocalCommandKind::Status,
        "",
        Vec::new(),
        Profile::Protected,
        None,
        timeout,
    )
    .map_err(|e| ProbeProtectedError::Unreachable(e.into_message()))?;
    if !resp.ok {
        return Err(ProbeProtectedError::InvalidState(format!(
            "{}: {}",
            resp.error_code, resp.message
        )));
    }
    match install_profile_from_status_payload(&resp.payload) {
        Some(InstallProfile::Protected) => {}
        Some(InstallProfile::User) => {
            return Err(ProbeProtectedError::InvalidState(
                "service responded on Protected endpoint with `user` mode".to_owned(),
            ));
        }
        None => {
            return Err(ProbeProtectedError::InvalidState(
                "service status response did not report `install_profile`".to_owned(),
            ));
        }
    }
    extract_install_mode_from_status_and_disk(&resp.payload)
        .map_err(ProbeProtectedError::InvalidState)
}

pub(crate) fn extract_install_mode_from_status_and_disk(
    payload: &[u8],
) -> Result<InstallModeRecord, String> {
    let path = install_mode_record_path(Profile::Protected).ok_or_else(|| {
        "protected install mode record path is unavailable on this platform".to_owned()
    })?;
    extract_install_mode_from_record_path(&path, payload, true)
}

pub(crate) fn extract_install_mode_from_record_path(
    path: &Path,
    payload: &[u8],
    require_trusted_owner: bool,
) -> Result<InstallModeRecord, String> {
    if install_profile_from_status_payload(payload) != Some(InstallProfile::Protected) {
        return Err("service status response did not report Protected mode".to_owned());
    }
    let max_bytes = install_mode_max_bytes().map_err(|e| format!("load embedded limits: {e}"))?;
    let bytes = if require_trusted_owner {
        grdr_peer_os::fs_open::read_trusted_file_bounded(path, true, max_bytes).map_err(|e| {
            format!(
                "read protected install mode record `{}`: {e}",
                path.display()
            )
        })?
    } else {
        crate::fs_safe::read_bounded_regular(path, max_bytes).map_err(|e| {
            format!(
                "read protected install mode record `{}`: {e}",
                path.display()
            )
        })?
    };
    let record = parse_install_mode_record(&bytes).map_err(|e| {
        format!(
            "parse protected install mode record `{}`: {e}",
            path.display()
        )
    })?;
    if record.install_profile != InstallProfile::Protected {
        return Err(format!(
            "install mode record `{}` reports `{:?}`, expected Protected",
            path.display(),
            record.install_profile
        ));
    }
    check_status_payload_matches_record(payload, &record)?;
    Ok(record)
}

fn check_status_payload_matches_record(
    payload: &[u8],
    record: &InstallModeRecord,
) -> Result<(), String> {
    let doc: serde_json::Value = serde_json::from_slice(payload)
        .map_err(|e| format!("parse service status response: {e}"))?;
    if let Some(status_version) = doc
        .get("daemon_version")
        .and_then(|v| (!v.is_null()).then_some(v))
    {
        let Some(raw) = status_version
            .as_str()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            return Err("service status reported an invalid `daemon_version` field".to_owned());
        };
        if raw.trim_start_matches('v') != record.daemon_version.trim_start_matches('v') {
            return Err(format!(
                "service status version `{raw}` does not match install mode record version `{}`",
                record.daemon_version
            ));
        }
    }
    if let Some(status_device) = doc
        .get("device_id")
        .and_then(|v| (!v.is_null()).then_some(v))
    {
        let Some(raw) = status_device
            .as_str()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            return Err("service status reported an invalid `device_id` field".to_owned());
        };
        if raw != record.device_id {
            return Err(format!(
                "service status device_id `{raw}` does not match install mode record device_id `{}`",
                record.device_id
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use grdr_model::enrolment::INSTALL_MODE_SCHEMA_VERSION;
    use grdr_wire::data_dirs::encode_install_mode_record;
    use jiff::Timestamp;

    #[test]
    fn extract_install_mode_requires_valid_protected_record_without_fabrication() {
        let dir = crate::fs_safe::private_test_base_dir()
            .join(format!("grdr-protect-mode-rec-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        crate::fs_safe::ensure_safe_dir_all(&dir, false).expect("create test dir");
        let rec_path = dir.join("mode-record.json");
        let payload =
            br#"{"install_profile":"protected","device_id":"dev-disk-1","daemon_version":"1.2.3"}"#;

        let missing = extract_install_mode_from_record_path(&rec_path, payload, false);
        assert!(
            missing.is_err(),
            "missing record must fail without fallback"
        );

        std::fs::write(&rec_path, b"not-json").expect("write bad json");
        let corrupt = extract_install_mode_from_record_path(&rec_path, payload, false);
        assert!(corrupt.is_err(), "corrupt record must fail");

        let user_rec = InstallModeRecord {
            schema_version: INSTALL_MODE_SCHEMA_VERSION.to_owned(),
            install_profile: InstallProfile::User,
            device_id: "dev-user".to_owned(),
            daemon_version: "0.9.9".to_owned(),
            updated_at: Timestamp::now(),
        };
        std::fs::write(
            &rec_path,
            encode_install_mode_record(&user_rec).expect("encode"),
        )
        .expect("write user record");
        let wrong_profile = extract_install_mode_from_record_path(&rec_path, payload, false);
        assert!(
            wrong_profile.is_err(),
            "user record must not confirm Protected"
        );

        let prot_rec = InstallModeRecord {
            schema_version: INSTALL_MODE_SCHEMA_VERSION.to_owned(),
            install_profile: InstallProfile::Protected,
            device_id: "dev-disk-1".to_owned(),
            daemon_version: "1.2.3".to_owned(),
            updated_at: Timestamp::now(),
        };
        std::fs::write(
            &rec_path,
            encode_install_mode_record(&prot_rec).expect("encode"),
        )
        .expect("write protected record");
        let valid = extract_install_mode_from_record_path(&rec_path, payload, false)
            .expect("valid protected record");
        assert_eq!(valid.install_profile, InstallProfile::Protected);
        assert_eq!(valid.device_id, "dev-disk-1");
        assert_eq!(valid.daemon_version, "1.2.3");

        let mismatched_device =
            br#"{"install_profile":"protected","device_id":"dev-other","daemon_version":"1.2.3"}"#;
        assert!(
            extract_install_mode_from_record_path(&rec_path, mismatched_device, false).is_err()
        );
        let mismatched_version =
            br#"{"install_profile":"protected","device_id":"dev-disk-1","daemon_version":"0.9.9"}"#;
        assert!(
            extract_install_mode_from_record_path(&rec_path, mismatched_version, false).is_err()
        );
        let invalid_version =
            br#"{"install_profile":"protected","device_id":"dev-disk-1","daemon_version":123}"#;
        assert!(extract_install_mode_from_record_path(&rec_path, invalid_version, false).is_err());
        let omitted_optional_fields = br#"{"install_profile":"protected"}"#;
        assert!(
            extract_install_mode_from_record_path(&rec_path, omitted_optional_fields, false)
                .is_ok()
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn record_must_postdate_the_installer_and_match_the_installed_release() {
        use grdr_model::enrolment::INSTALL_MODE_SCHEMA_VERSION;
        let started = Timestamp::now();
        let record = |updated_at, version: &str| InstallModeRecord {
            schema_version: INSTALL_MODE_SCHEMA_VERSION.to_owned(),
            install_profile: InstallProfile::Protected,
            device_id: "dev".to_owned(),
            daemon_version: version.to_owned(),
            updated_at,
        };
        let expect = ServiceExpectation {
            not_before: started,
            version: Some("1.2.3".to_owned()),
        };
        let earlier = started - Duration::from_secs(60);
        let later = started + Duration::from_secs(1);
        assert!(check_record_is_from_install(&record(earlier, "1.2.3"), &expect).is_err());
        assert!(check_record_is_from_install(&record(later, "1.2.2"), &expect).is_err());
        assert!(check_record_is_from_install(&record(later, "1.2.3"), &expect).is_ok());
        let unversioned = ServiceExpectation {
            version: None,
            ..expect
        };
        assert!(check_record_is_from_install(&record(later, "9.9.9"), &unversioned).is_ok());
    }
}
