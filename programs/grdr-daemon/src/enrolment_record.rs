// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! The protected profile takes fleet connection settings from the enrolment record.

use std::io::Read as _;
use std::path::Path;

use grdr_model::enrolment::{
    DeviceLifecycleState, ENROLMENT_RECORD_FILE, FleetTrust, is_valid_deployment_id,
};
use grdr_peer_os::fs_open::{
    OpenNofollowAccess, check_no_ancestor_symlinks, open_nofollow_file, verify_open_file_trust,
};
use grdr_store_local::fs_hardening::{is_symlink_or_reparse, redact_path_label};
use grdr_wire::limits::embedded_limits;
use grdr_wire::peer_auth::Profile;

pub(crate) const CODE_ENROLMENT: &str = "GRDR-DAEM-0001";

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct EnrolledLink {
    pub(crate) server_url: String,
    pub(crate) server_org_id: Option<String>,
    pub(crate) trust: FleetTrust,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum FleetLink {
    NotEnrolled,
    Enrolled(EnrolledLink),
    Refused(String),
}

/// Development-only values given on the command line. The protected profile refuses all of them.
#[derive(Debug, Clone, Default)]
pub(crate) struct UplinkOverrides {
    pub(crate) server: Option<String>,
    pub(crate) deployment_id: Option<String>,
    pub(crate) spki_pins: Vec<String>,
}

impl UplinkOverrides {
    fn is_empty(&self) -> bool {
        clean_opt(self.server.as_deref()).is_none()
            && self.deployment_id.is_none()
            && self.spki_pins.is_empty()
    }
}

/// A refused record leaves local enforcement running. Invalid startup flags return an error.
pub(crate) fn resolve_fleet_link(
    profile: Profile,
    state_dir: &Path,
    overrides: &UplinkOverrides,
) -> Result<FleetLink, String> {
    check_overrides_allowed(profile, overrides)?;
    let record = match read_record(state_dir) {
        Ok(record) => record,
        Err(reason) => return Ok(FleetLink::Refused(refusal(&reason))),
    };
    Ok(match merge_overrides(record, overrides)? {
        Some(link) => FleetLink::Enrolled(link),
        None => FleetLink::NotEnrolled,
    })
}

pub(crate) fn check_overrides_allowed(
    profile: Profile,
    overrides: &UplinkOverrides,
) -> Result<(), String> {
    if profile == Profile::Protected && !overrides.is_empty() {
        return Err(format!(
            "{CODE_ENROLMENT}: Protected profile prohibits CLI server, deployment id and pin overrides; they come from the enrolment record"
        ));
    }
    Ok(())
}

fn refusal(reason: &str) -> String {
    format!("{CODE_ENROLMENT}: enrolment record refused: {reason}")
}

fn read_record(state_dir: &Path) -> Result<Option<EnrolledLink>, String> {
    let max_bytes = embedded_limits()
        .map_err(|e| format!("limits unavailable: {e}"))?
        .enrolment_record_max_bytes;
    let path = state_dir.join(ENROLMENT_RECORD_FILE);
    let Some(raw) = read_trusted_file(&path, max_bytes)? else {
        return Ok(None);
    };
    let label = redact_path_label(&path);
    let record = serde_json::from_str::<DeviceLifecycleState>(&raw).map_err(|e| {
        format!(
            "{label} is not a valid record at line {}, column {}",
            e.line(),
            e.column()
        )
    })?;
    record.validate().map_err(|e| format!("{label}: {e}"))?;
    Ok(match record {
        DeviceLifecycleState::Standalone { .. } => None,
        DeviceLifecycleState::Enrolled {
            server_url,
            server_org_id,
            fleet_trust,
            ..
        } => Some(EnrolledLink {
            server_url,
            server_org_id: clean_opt(Some(&server_org_id)),
            trust: *fleet_trust,
        }),
    })
}

/// Reads a regular, non-symlink file within `max_bytes` that passes the owner and mode trust
/// check. `None` means the file does not exist.
pub(crate) fn read_trusted_file(path: &Path, max_bytes: u64) -> Result<Option<String>, String> {
    read_trusted_file_with_trust(path, max_bytes, false)
}

pub(crate) fn read_trusted_file_with_trust(
    path: &Path,
    max_bytes: u64,
    protected: bool,
) -> Result<Option<String>, String> {
    let label = redact_path_label(path);
    check_no_ancestor_symlinks(path).map_err(|e| format!("{label}: {e}"))?;
    match std::fs::symlink_metadata(path) {
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(format!("stat {label}: {err}")),
        Ok(meta) => {
            if is_symlink_or_reparse(&meta) || !meta.is_file() || meta.len() > max_bytes {
                return Err(format!("{label} is not a regular file within the size cap"));
            }
        }
    }
    let file = open_nofollow_file(path, OpenNofollowAccess::ReadOnly, 0o600)
        .map_err(|e| format!("open {label}: {e}"))?;
    verify_open_file_trust(&file, protected).map_err(|e| format!("trust check {label}: {e}"))?;
    let mut raw = String::new();
    file.take(max_bytes.saturating_add(1))
        .read_to_string(&mut raw)
        .map_err(|e| format!("read {label}: {e}"))?;
    if u64::try_from(raw.len()).map_or(true, |len| len > max_bytes) {
        return Err(format!("{label} exceeds the size cap"));
    }
    Ok(Some(raw))
}

fn merge_overrides(
    record: Option<EnrolledLink>,
    overrides: &UplinkOverrides,
) -> Result<Option<EnrolledLink>, String> {
    let override_deployment_id = match overrides.deployment_id.as_deref() {
        Some(raw) => {
            if !is_valid_deployment_id(raw) {
                return Err(refusal(
                    "CLI deployment_id override must be non-empty without whitespace or control characters",
                ));
            }
            Some(raw.to_owned())
        }
        None => None,
    };
    if overrides.is_empty() {
        return Ok(record);
    }
    let Some(server_url) = clean_opt(overrides.server.as_deref())
        .or_else(|| record.as_ref().map(|link| link.server_url.clone()))
    else {
        return Ok(None);
    };
    let deployment_id = override_deployment_id.or_else(|| {
        record
            .as_ref()
            .and_then(|link| link.trust.deployment_id.clone())
    });
    let matched = record
        .filter(|link| link.server_url == server_url && link.trust.deployment_id == deployment_id);
    let server_org_id = matched.as_ref().and_then(|link| link.server_org_id.clone());
    let mut trust = matched.map_or_else(FleetTrust::default, |link| link.trust);
    trust.deployment_id = deployment_id;
    for pin in overrides
        .spki_pins
        .iter()
        .filter_map(|p| clean_opt(Some(p)))
    {
        if !trust.spki_pins.contains(&pin) {
            trust.spki_pins.push(pin);
        }
    }
    Ok(Some(EnrolledLink {
        server_url,
        server_org_id,
        trust,
    }))
}

pub(crate) fn clean_opt(raw: Option<&str>) -> Option<String> {
    raw.map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
}

#[cfg(test)]
pub(crate) mod fixtures {
    use grdr_model::InstallProfile;
    use grdr_model::enrolment::{CaptureLevel, DeviceLifecycleState, FleetTrust};
    use jiff::Timestamp;

    pub(crate) const PIN: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    pub(crate) const KEY_B64: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
    pub(crate) const SERVER: &str = "https://fleet.guardrails.test";

    pub(crate) fn enrolled(server_url: &str, fleet_trust: FleetTrust) -> DeviceLifecycleState {
        DeviceLifecycleState::Enrolled {
            server_url: server_url.to_owned(),
            profile: InstallProfile::User,
            capture_level: CaptureLevel::Metadata,
            local_org_alias: "org_local_standalone".to_owned(),
            server_org_id: "org_test".to_owned(),
            readers: Vec::new(),
            locked_rules: Vec::new(),
            backfill_audit: false,
            enrolled_user: None,
            history_preserved_entries: 0,
            joined_at: Timestamp::UNIX_EPOCH,
            project_root_fingerprint: None,
            deployment_root_fingerprint: None,
            fleet_trust: Box::new(fleet_trust),
        }
    }

    pub(crate) fn standalone() -> DeviceLifecycleState {
        DeviceLifecycleState::Standalone {
            profile: InstallProfile::User,
            capture_level: CaptureLevel::Metadata,
            local_org_id: "org_local_standalone".to_owned(),
            history_preserved_entries: 0,
            updated_at: Timestamp::UNIX_EPOCH,
        }
    }

    pub(crate) fn record_json(state: &DeviceLifecycleState) -> String {
        serde_json::to_string_pretty(state).expect("serialise record")
    }
}

#[cfg(test)]
mod tests {
    use super::fixtures::{KEY_B64, PIN, SERVER, enrolled, record_json, standalone};
    use super::*;
    use crate::dir_guard::{ensure_dir_secure, private_ephemeral_base_dir};
    use grdr_model::TrustedKeyInfo;
    use grdr_store_local::fs_hardening::atomic_write_private_in_verified_dir;
    use std::path::PathBuf;

    struct TestDir(PathBuf);

    impl TestDir {
        fn new() -> Self {
            let dir = private_ephemeral_base_dir().join(format!(
                "grdr-enrolment-record-{}",
                uuid::Uuid::now_v7().simple()
            ));
            ensure_dir_secure(&dir, false, crate::dir_guard::DirTrust::UserOwned)
                .expect("private test dir");
            Self(dir)
        }

        fn write(&self, json: &str) {
            atomic_write_private_in_verified_dir(
                &self.0.join(ENROLMENT_RECORD_FILE),
                json.as_bytes(),
            )
            .expect("write record");
        }
    }

    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn trusted() -> FleetTrust {
        FleetTrust {
            deployment_id: Some("dep-prod-1".to_owned()),
            spki_pins: vec![PIN.to_owned()],
            pinned_keys: vec![TrustedKeyInfo::new(
                "fleet-k1",
                KEY_B64,
                &[grdr_model::KeyPurpose::CheckinReply],
            )],
            ..FleetTrust::default()
        }
    }

    fn resolve(dir: &TestDir, profile: Profile) -> FleetLink {
        resolve_fleet_link(profile, &dir.0, &UplinkOverrides::default()).expect("resolve")
    }

    fn assert_refused(dir: &TestDir, needle: &str) {
        match resolve(dir, Profile::Protected) {
            FleetLink::Refused(reason) => {
                assert!(reason.starts_with(CODE_ENROLMENT), "{reason}");
                assert!(reason.contains(needle), "{reason}");
            }
            other => panic!("expected a refused record, got {other:?}"),
        }
    }

    #[test]
    fn missing_or_standalone_record_is_not_enrolled() {
        let dir = TestDir::new();
        assert_eq!(resolve(&dir, Profile::Protected), FleetLink::NotEnrolled);
        dir.write(&record_json(&standalone()));
        assert_eq!(resolve(&dir, Profile::Protected), FleetLink::NotEnrolled);
    }

    #[test]
    fn enrolled_record_supplies_origin_deployment_and_pins() {
        let dir = TestDir::new();
        let trust = FleetTrust {
            server_tls_anchors: Some("site CA PEM".to_owned()),
            ..trusted()
        };
        dir.write(&record_json(&enrolled(SERVER, trust.clone())));
        assert_eq!(
            resolve(&dir, Profile::Protected),
            FleetLink::Enrolled(EnrolledLink {
                server_url: SERVER.to_owned(),
                server_org_id: Some("org_test".to_owned()),
                trust,
            })
        );
    }

    #[test]
    fn edited_record_is_refused() {
        let valid = record_json(&enrolled(SERVER, trusted()));
        let cases = [
            (valid.replace("https://", "http://"), "https://"),
            (
                valid.replace("fleet.guardrails.test", "user@evil.test"),
                "plain https",
            ),
            (
                valid.replace("fleet.guardrails.test", "evil.test/x?y=1"),
                "plain https",
            ),
            (valid.replace(PIN, "not-a-pin"), "64 hex"),
            (valid.replace("dep-prod-1", ""), "deployment_id"),
            (
                valid.replace("\"deployment_id\": \"dep-prod-1\",", ""),
                "require a deployment_id",
            ),
            (
                valid.replace("\"state\": \"enrolled\"", "\"state\": \"quarantined\""),
                "not a valid record",
            ),
            (
                valid.replace("\"server_url\"", "\"server\""),
                "not a valid record",
            ),
            ("{not json".to_owned(), "not a valid record"),
        ];
        for (json, needle) in cases {
            let dir = TestDir::new();
            dir.write(&json);
            assert_refused(&dir, needle);
        }
    }

    #[test]
    fn oversized_record_is_refused() {
        let dir = TestDir::new();
        let cap = embedded_limits()
            .expect("limits")
            .enrolment_record_max_bytes;
        let padding = " ".repeat(usize::try_from(cap).unwrap_or(0));
        dir.write(&format!(
            "{}{padding}",
            record_json(&enrolled(SERVER, trusted()))
        ));
        assert_refused(&dir, "size cap");
    }

    #[cfg(unix)]
    #[test]
    fn record_writable_by_others_or_symlinked_is_refused() {
        use std::os::unix::fs::{PermissionsExt as _, symlink};

        let dir = TestDir::new();
        dir.write(&record_json(&enrolled(SERVER, FleetTrust::default())));
        let path = dir.0.join(ENROLMENT_RECORD_FILE);
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o666))
            .expect("loosen mode");
        assert_refused(&dir, "trust check");

        std::fs::remove_file(&path).expect("remove record");
        let target = dir.0.join("elsewhere.json");
        std::fs::write(
            &target,
            record_json(&enrolled(SERVER, FleetTrust::default())),
        )
        .expect("write target");
        symlink(&target, &path).expect("symlink record");
        assert_refused(&dir, "");
    }

    #[test]
    fn protected_profile_refuses_command_line_values() {
        let dir = TestDir::new();
        dir.write(&record_json(&enrolled(SERVER, FleetTrust::default())));
        for overrides in [
            UplinkOverrides {
                server: Some("https://evil.test".to_owned()),
                ..UplinkOverrides::default()
            },
            UplinkOverrides {
                deployment_id: Some("dep".to_owned()),
                ..UplinkOverrides::default()
            },
            UplinkOverrides {
                spki_pins: vec![PIN.to_owned()],
                ..UplinkOverrides::default()
            },
        ] {
            let err = resolve_fleet_link(Profile::Protected, &dir.0, &overrides)
                .expect_err("protected must refuse overrides");
            assert!(err.contains("Protected profile prohibits"), "{err}");
        }
    }

    #[test]
    fn user_profile_overrides_layer_over_the_record_without_persisting() {
        let dir = TestDir::new();
        let none = UplinkOverrides::default();
        assert_eq!(
            resolve_fleet_link(Profile::User, &dir.0, &none).expect("no record"),
            FleetLink::NotEnrolled
        );
        let dev = UplinkOverrides {
            server: Some("http://127.0.0.1:18941".to_owned()),
            deployment_id: Some("dep-dev".to_owned()),
            spki_pins: vec![PIN.to_owned()],
        };
        let FleetLink::Enrolled(link) =
            resolve_fleet_link(Profile::User, &dir.0, &dev).expect("dev link")
        else {
            panic!("expected an enrolled link");
        };
        assert_eq!(link.server_url, "http://127.0.0.1:18941");
        assert_eq!(link.trust.deployment_id.as_deref(), Some("dep-dev"));
        assert!(!dir.0.join(ENROLMENT_RECORD_FILE).exists());
    }

    #[test]
    fn invalid_deployment_id_override_fails_closed_across_profiles() {
        let dir = TestDir::new();
        for bad in ["", "   ", " dep-1 ", "dep 1", "dep\t1"] {
            let overrides = UplinkOverrides {
                deployment_id: Some(bad.to_owned()),
                ..UplinkOverrides::default()
            };
            assert!(
                resolve_fleet_link(Profile::Protected, &dir.0, &overrides).is_err(),
                "protected must reject `{bad:?}`"
            );
            assert!(
                resolve_fleet_link(Profile::User, &dir.0, &overrides).is_err(),
                "user without record must reject `{bad:?}`"
            );
        }
        dir.write(&record_json(&enrolled(SERVER, trusted())));
        for bad in ["", "   ", " dep-1 ", "dep 1", "dep\t1"] {
            let overrides = UplinkOverrides {
                deployment_id: Some(bad.to_owned()),
                ..UplinkOverrides::default()
            };
            assert!(
                resolve_fleet_link(Profile::Protected, &dir.0, &overrides).is_err(),
                "protected enrolled must reject `{bad:?}`"
            );
            assert!(
                resolve_fleet_link(Profile::User, &dir.0, &overrides).is_err(),
                "user enrolled must not fall back for `{bad:?}`"
            );
        }
    }
}
