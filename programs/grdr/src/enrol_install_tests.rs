// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use super::*;
use grdr_model::enrolment::ENROLMENT_RECORD_FILE;

const ENROLLED_SERVER: &str = "https://server.airgap.test:8443";
const SECRET_VALUE: &str = "grdr_enrol_do_not_echo_0123456789";

struct Scratch {
    root: PathBuf,
}

impl Scratch {
    fn new() -> Self {
        let root = std::env::temp_dir().join(format!(
            "grdr-install-apply-{}",
            uuid::Uuid::now_v7().simple()
        ));
        std::fs::create_dir_all(root.join("state")).expect("state dir");
        std::fs::create_dir_all(root.join("config")).expect("config dir");
        Self { root }
    }

    fn places(&self) -> ApplyPlaces {
        ApplyPlaces {
            state_dir: self.root.join("state"),
            config_dir: Some(self.root.join("config")),
            search: vec![self.root.join("search").join(INSTALL_FILE_NAME)],
        }
    }

    fn write(&self, name: &str, text: &str) -> PathBuf {
        let path = self.root.join(name);
        std::fs::write(&path, text).expect("write fixture");
        path
    }

    fn record(&self) -> Option<InstallApplyRecord> {
        InstallApplyRecord::read(&self.root.join("state"), 65_536)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

#[test]
fn a_file_with_an_unknown_key_leaves_the_machine_standalone_with_a_coded_record() {
    let scratch = Scratch::new();
    let file = scratch.write(
        "install.toml",
        &format!("schema = \"grdr.install.v1alpha1\"\n[install]\nkey = \"{SECRET_VALUE}\"\n"),
    );
    let err = apply_recorded(&file, &scratch.places()).expect_err("unknown key");
    assert_eq!(err.code(), "GRDR-INST-0001");
    assert!(!err.to_string().contains(SECRET_VALUE), "{err}");
    match scratch.record() {
        Some(InstallApplyRecord::Failed { code, reason, .. }) => {
            assert_eq!(code, "GRDR-INST-0001");
            assert!(!reason.contains(SECRET_VALUE));
        }
        other => panic!("expected a failed record, got {other:?}"),
    }
    assert!(
        !scratch
            .root
            .join("state")
            .join(ENROLMENT_RECORD_FILE)
            .exists(),
        "nothing enrols"
    );
    assert!(!scratch.root.join("config").join(INSTALL_FILE_NAME).exists());
}

#[test]
fn a_file_naming_another_schema_version_is_refused() {
    let scratch = Scratch::new();
    let file = scratch.write("install.toml", "schema = \"grdr.install.v9\"\n");
    let err = apply_recorded(&file, &scratch.places()).expect_err("other schema");
    assert_eq!(err.code(), "GRDR-INST-0001");
    assert!(matches!(
        scratch.record(),
        Some(InstallApplyRecord::Failed { .. })
    ));
}

#[test]
fn settings_without_enrolment_are_kept_and_the_copy_holds_no_credential_source() {
    let scratch = Scratch::new();
    let file = scratch.write(
        "install.toml",
        "schema = \"grdr.install.v1alpha1\"\n[install]\nupdate_authority = \"managed\"\n[updates]\nsources = [\"https://a.test\", \"https://b.test\"]\n[network]\nmode = \"isolated\"\nallow = [\".fleet.test\"]\n",
    );
    let outcome = apply_recorded(&file, &scratch.places()).expect("applies");
    assert_eq!(outcome, ApplyOutcome::SettingsKept);
    let kept = std::fs::read_to_string(scratch.root.join("config").join(INSTALL_FILE_NAME))
        .expect("kept copy");
    let parsed: InstallFile = toml::from_str(&kept).expect("kept copy parses");
    assert_eq!(
        parsed.install.update_authority,
        Some(grdr_model::UpdateAuthority::Managed)
    );
    assert_eq!(parsed.network.mode, Some(InstallNetworkMode::Isolated));
    assert!(parsed.enrolment.is_none());
    let read_by_the_updater = grdr_wire::install_settings::parse_install_toml(&kept);
    assert_eq!(read_by_the_updater.update_sources.len(), 2, "{kept}");
    assert_eq!(read_by_the_updater.network_allow, [".fleet.test"], "{kept}");
    assert_eq!(
        read_by_the_updater.update_authority,
        Some(grdr_model::UpdateAuthority::Managed)
    );
    assert!(matches!(
        scratch.record(),
        Some(InstallApplyRecord::Applied {
            enrolled: false,
            ..
        })
    ));
}

#[test]
fn a_file_already_in_the_configuration_folder_is_not_rewritten() {
    let scratch = Scratch::new();
    let file = scratch.write(
        "config/install.toml",
        "schema = \"grdr.install.v1alpha1\"\n# kept as the administrator wrote it\n",
    );
    let before = std::fs::read_to_string(&file).expect("read");
    apply_recorded(&file, &scratch.places()).expect("applies");
    assert_eq!(std::fs::read_to_string(&file).expect("read"), before);
}

#[test]
fn applying_again_for_an_enrolled_server_is_a_no_op_that_removes_leftover_credentials() {
    let scratch = Scratch::new();
    crate::enrol_state::write_enrolled_record_for_tests(&scratch.root.join("state"), None, None);
    let enrol_file = scratch.write("enrol.toml", "left behind");
    let key_file = scratch.write("key", SECRET_VALUE);
    let file = scratch.write(
        "install.toml",
        &format!(
            "schema = \"grdr.install.v1alpha1\"\n[enrolment]\nserver_origin = \"{ENROLLED_SERVER}\"\nenrol_file = \"enrol.toml\"\nkey_file = \"key\"\n"
        ),
    );
    let places = scratch.places();
    let expected = ApplyOutcome::AlreadyEnrolled {
        server_url: ENROLLED_SERVER.to_owned(),
    };
    assert_eq!(apply_recorded(&file, &places).expect("first"), expected);
    assert!(
        !enrol_file.exists() && !key_file.exists(),
        "credentials removed"
    );
    assert_eq!(apply_recorded(&file, &places).expect("second"), expected);
    assert!(matches!(
        scratch.record(),
        Some(InstallApplyRecord::Applied { enrolled: true, .. })
    ));
}

#[test]
fn a_named_file_that_does_not_exist_is_an_error_and_no_file_is_not() {
    let scratch = Scratch::new();
    let places = scratch.places();
    let missing = scratch.root.join("missing.toml");
    assert!(locate_install_file(Some(&missing), &places).is_err());
    if std::env::var_os(ENV_INSTALL_FILE).is_none() {
        assert_eq!(locate_install_file(None, &places).expect("no file"), None);
        let found = scratch.write("search-file.toml", "schema = \"grdr.install.v1alpha1\"\n");
        let places = ApplyPlaces {
            search: vec![missing, found.clone()],
            ..places
        };
        assert_eq!(
            locate_install_file(None, &places).expect("found"),
            Some(found)
        );
    }
}
