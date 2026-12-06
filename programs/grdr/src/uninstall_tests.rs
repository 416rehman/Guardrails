// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::cell::RefCell;

use grdr_agents::{HookTargetKind, install_hook_in_state_dir};
use grdr_crypto::SigningKeypair;
use grdr_model::key_purpose::KeyPurpose;
use jiff::Timestamp;

use super::*;
use crate::uninstall_auth::tests::{DEVICE, now, trust, valid_document};
use crate::uninstall_plan::parse_manifest;

struct FakeHost {
    log: RefCell<Vec<String>>,
    device_key: &'static str,
}

impl FakeHost {
    fn new() -> Self {
        Self {
            log: RefCell::new(Vec::new()),
            device_key: DEVICE,
        }
    }
}

impl Host for FakeHost {
    fn run(&self, program: &str, args: &[String]) -> Result<i32, String> {
        self.log
            .borrow_mut()
            .push(format!("{program} {}", args.join(" ")));
        Ok(0)
    }

    fn registry_value(&self, _key: &str, _value: &str) -> Option<String> {
        None
    }

    fn device_key_id(&self, _data_dir: &Path) -> Result<String, String> {
        Ok(self.device_key.to_owned())
    }

    fn delete_device_key(&self, _data_dir: &Path) -> Result<(), String> {
        self.log.borrow_mut().push("delete-device-key".to_owned());
        Ok(())
    }
}

struct Machine {
    root: PathBuf,
    home: PathBuf,
    env: Environment,
}

impl Drop for Machine {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

fn machine(with_protected: bool) -> Machine {
    let root = std::env::temp_dir().join(format!("grdr-uninstall-{}", uuid::Uuid::now_v7()));
    let home = root.join("home");
    let state = home.join(".local").join("state").join("grdr");
    std::fs::create_dir_all(home.join(".claude")).unwrap();
    std::fs::create_dir_all(&state).unwrap();
    let protected_data = root.join("protected");
    if with_protected {
        std::fs::create_dir_all(protected_data.join("state")).unwrap();
        std::fs::write(protected_data.join("identity.key"), b"device").unwrap();
    }
    let manifest = parse_manifest(&format!(
        r#"
schema = "grdr.uninstall.v1alpha1"
[linux]
units = ["grdr-daemon.service"]
state_dirs = [{etc:?}]
users = ["grdr"]
groups = ["grdr"]
home_roots = []
[[linux.package]]
query = ["dpkg", "-s", "grdr"]
remove = ["apt-get", "remove", "-y", "grdr"]
[macos]
launch_daemons = []
plists = []
binary_dirs = []
state_dirs = []
users = []
groups = []
home_roots = []
package_ids = []
[windows]
services = []
home_roots = []
product_code_key = "HKLM\\X"
product_code_value = "ProductCode"
"#,
        etc = root.join("etc-grdr")
    ))
    .unwrap();
    let env = Environment {
        platform: PlatformKind::Linux,
        protected: with_protected.then(|| DataDirs::under(protected_data)),
        user: Some(DataDirs::under(state.join("data"))),
        current: Some((home.clone(), state)),
        now: now(),
        manifest,
    };
    Machine { root, home, env }
}

fn args(keep_data: bool, authorisation: Option<PathBuf>) -> UninstallCliArgs {
    UninstallCliArgs {
        keep_data,
        authorisation,
        package_removal: false,
        json: false,
    }
}

fn install_claude_hook(machine: &Machine) -> (PathBuf, Vec<u8>) {
    let settings = machine.home.join(".claude").join("settings.json");
    std::fs::write(&settings, "{\n  \"theme\": \"dark\"\n}\n").unwrap();
    let before = std::fs::read(&settings).unwrap();
    let (home, state) = machine.env.current.clone().unwrap();
    install_hook_in_state_dir(
        HookTargetKind::ClaudeCode,
        &home,
        &state,
        "/usr/bin/grdr-hook",
        false,
        &OsLocalFs,
    )
    .unwrap();
    assert_ne!(std::fs::read(&settings).unwrap(), before);
    (settings, before)
}

fn write_enrolment(machine: &Machine, key: &SigningKeypair, profile: InstallProfile) {
    let state = DeviceLifecycleState::Enrolled {
        server_url: "https://grdr.example.com".into(),
        profile,
        capture_level: grdr_model::enrolment::CaptureLevel::Metadata,
        local_org_alias: "org_local".into(),
        server_org_id: "org_1".into(),
        readers: Vec::new(),
        locked_rules: Vec::new(),
        backfill_audit: false,
        admission: grdr_model::enrolment::DeviceAdmission::Admitted,
        history_preserved_entries: 0,
        joined_at: Timestamp::now(),
        project_root_fingerprint: None,
        deployment_root_fingerprint: None,
        fleet_trust: Box::new(trust(key, vec![KeyPurpose::Grant])),
    };
    let signing_key = SigningKeypair::generate().unwrap();
    let signed =
        grdr_model::enrolment_seal::SignedEnrolmentRecord::sign(state, &signing_key).unwrap();
    let dir = machine.env.protected.as_ref().unwrap().state_dir.clone();
    std::fs::write(
        dir.join(ENROLMENT_RECORD_FILE),
        serde_json::to_vec(&signed).unwrap(),
    )
    .unwrap();
}

#[test]
fn restores_the_agent_file_byte_for_byte_and_leaves_no_state() {
    let m = machine(false);
    let (settings, before) = install_claude_hook(&m);
    let report = execute(&args(false, None), &m.env, &FakeHost::new()).unwrap();
    assert_eq!(std::fs::read(&settings).unwrap(), before);
    assert_eq!(report.restored.len(), 1);
    let (_, state) = m.env.current.clone().unwrap();
    assert!(!state.exists(), "state folder remains");
}

#[test]
fn an_agent_file_that_did_not_exist_is_removed_again() {
    let m = machine(false);
    let settings = m.home.join(".claude").join("settings.json");
    let (home, state) = m.env.current.clone().unwrap();
    install_hook_in_state_dir(
        HookTargetKind::ClaudeCode,
        &home,
        &state,
        "/usr/bin/grdr-hook",
        false,
        &OsLocalFs,
    )
    .unwrap();
    assert!(settings.exists());
    execute(&args(false, None), &m.env, &FakeHost::new()).unwrap();
    assert!(!settings.exists());
}

#[test]
fn keep_data_restores_settings_but_keeps_the_device_identity() {
    let m = machine(true);
    let (settings, before) = install_claude_hook(&m);
    let host = FakeHost::new();
    execute(&args(true, None), &m.env, &host).unwrap();
    assert_eq!(std::fs::read(&settings).unwrap(), before);
    let protected = m.env.protected.as_ref().unwrap();
    assert!(protected.data_dir.join("identity.key").is_file());
    assert!(!host.log.borrow().iter().any(|l| l == "delete-device-key"));
}

#[test]
fn full_removal_deletes_the_device_key_and_the_protected_data() {
    let m = machine(true);
    let host = FakeHost::new();
    execute(&args(false, None), &m.env, &host).unwrap();
    assert!(!m.env.protected.as_ref().unwrap().data_dir.exists());
    assert!(host.log.borrow().iter().any(|l| l == "delete-device-key"));
}

#[test]
fn an_enrolled_protected_machine_refuses_removal_without_authorisation() {
    let m = machine(true);
    let key = SigningKeypair::generate().unwrap();
    write_enrolment(&m, &key, InstallProfile::Protected);
    let (settings, _) = install_claude_hook(&m);
    let hooked = std::fs::read(&settings).unwrap();
    let host = FakeHost::new();

    let err = execute(&args(false, None), &m.env, &host).unwrap_err();

    assert!(matches!(
        err,
        UninstallError::Authorisation(AuthorisationError::Missing)
    ));
    assert!(err.to_string().contains("GRDR-UNINSTALL-0001"));
    assert_eq!(
        std::fs::read(&settings).unwrap(),
        hooked,
        "settings changed"
    );
    assert!(m.env.protected.as_ref().unwrap().data_dir.exists());
    assert!(
        host.log.borrow().is_empty(),
        "something ran: {:?}",
        host.log
    );
}

#[test]
fn an_enrolled_protected_machine_removes_with_a_valid_authorisation() {
    let m = machine(true);
    let key = SigningKeypair::generate().unwrap();
    write_enrolment(&m, &key, InstallProfile::Protected);
    let file = m.root.join("authorisation.json");
    std::fs::write(&file, valid_document(&key)).unwrap();

    execute(&args(false, Some(file)), &m.env, &FakeHost::new()).unwrap();

    assert!(!m.env.protected.as_ref().unwrap().data_dir.exists());
}

#[test]
fn an_authorisation_for_another_device_is_refused() {
    let m = machine(true);
    let key = SigningKeypair::generate().unwrap();
    write_enrolment(&m, &key, InstallProfile::Protected);
    let file = m.root.join("authorisation.json");
    std::fs::write(&file, valid_document(&key)).unwrap();
    let host = FakeHost {
        device_key: "kid_ffffffffffffffff",
        ..FakeHost::new()
    };

    let err = execute(&args(false, Some(file)), &m.env, &host).unwrap_err();

    assert!(matches!(
        err,
        UninstallError::Authorisation(AuthorisationError::Invalid(_))
    ));
    assert!(m.env.protected.as_ref().unwrap().data_dir.exists());
}

#[test]
fn a_standalone_protected_machine_needs_no_authorisation() {
    let m = machine(true);
    execute(&args(false, None), &m.env, &FakeHost::new()).unwrap();
    assert!(!m.env.protected.as_ref().unwrap().data_dir.exists());
}

#[test]
fn an_unreadable_enrolment_record_refuses_removal() {
    let m = machine(true);
    let dir = m.env.protected.as_ref().unwrap().state_dir.clone();
    std::fs::write(dir.join(ENROLMENT_RECORD_FILE), b"{ not json").unwrap();

    let err = execute(&args(false, None), &m.env, &FakeHost::new()).unwrap_err();

    assert!(err.to_string().contains("GRDR-UNINSTALL-0002"));
    assert!(m.env.protected.as_ref().unwrap().data_dir.exists());
}

#[test]
fn an_unsigned_enrolment_record_refuses_removal() {
    let m = machine(true);
    let unsigned = DeviceLifecycleState::Standalone {
        profile: InstallProfile::Protected,
        capture_level: grdr_model::enrolment::CaptureLevel::Metadata,
        local_org_id: "org_local".into(),
        history_preserved_entries: 0,
        updated_at: Timestamp::now(),
    };
    let dir = m.env.protected.as_ref().unwrap().state_dir.clone();
    std::fs::write(
        dir.join(ENROLMENT_RECORD_FILE),
        serde_json::to_vec(&unsigned).unwrap(),
    )
    .unwrap();

    let err = execute(&args(false, None), &m.env, &FakeHost::new()).unwrap_err();

    assert!(err.to_string().contains("GRDR-UNINSTALL-0002"));
    assert!(m.env.protected.as_ref().unwrap().data_dir.exists());
}

#[test]
fn a_failed_restore_stops_before_anything_is_removed() {
    let m = machine(true);
    let (_, state) = m.env.current.clone().unwrap();
    std::fs::write(state.join("hook-backup-claude-code.json"), b"{ corrupt").unwrap();
    let host = FakeHost::new();

    let err = execute(&args(false, None), &m.env, &host).unwrap_err();

    assert!(matches!(err, UninstallError::Restore(_)));
    assert!(err.to_string().contains("GRDR-UNINSTALL-0003"));
    assert!(m.env.protected.as_ref().unwrap().data_dir.exists());
    assert!(host.log.borrow().is_empty());
}

#[test]
fn removal_never_names_a_root_or_a_parent_of_the_home() {
    let base = std::env::temp_dir().join("grdr-removable");
    let home = base.join("ana");
    let root = base.ancestors().last().unwrap().to_path_buf();
    assert!(!is_removable(&root, Some(&home)));
    assert!(!is_removable(&base, Some(&home)));
    assert!(!is_removable(&home, Some(&home)));
    assert!(!is_removable(Path::new("relative/dir"), Some(&home)));
    assert!(is_removable(&home.join(".local").join("grdr"), Some(&home)));
}
