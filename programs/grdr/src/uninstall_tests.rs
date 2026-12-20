// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::cell::{Cell, RefCell};
use std::collections::{HashMap, VecDeque};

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
    deleted_after_dir_removal: RefCell<Option<bool>>,
    service_polls: RefCell<HashMap<String, VecDeque<Result<WindowsServiceState, String>>>>,
    daemon_polls: RefCell<HashMap<String, VecDeque<Result<MacOsDaemonState, String>>>>,
    pid_polls: RefCell<HashMap<u32, VecDeque<Result<bool, String>>>>,
    registry_product_code: Option<String>,
    msi_exit_code: i32,
    now_ms: Cell<u64>,
    watched_dir: Option<PathBuf>,
    dir_exists_during_poll: RefCell<Vec<bool>>,
}

impl FakeHost {
    fn new() -> Self {
        Self {
            log: RefCell::new(Vec::new()),
            device_key: DEVICE,
            deleted_after_dir_removal: RefCell::new(None),
            service_polls: RefCell::new(HashMap::new()),
            daemon_polls: RefCell::new(HashMap::new()),
            pid_polls: RefCell::new(HashMap::new()),
            registry_product_code: None,
            msi_exit_code: 0,
            now_ms: Cell::new(0),
            watched_dir: None,
            dir_exists_during_poll: RefCell::new(Vec::new()),
        }
    }

    fn push_service_states(
        &self,
        service: &str,
        states: impl IntoIterator<Item = Result<WindowsServiceState, String>>,
    ) {
        self.service_polls
            .borrow_mut()
            .insert(service.to_owned(), states.into_iter().collect());
    }

    fn push_daemon_states(
        &self,
        label: &str,
        states: impl IntoIterator<Item = Result<MacOsDaemonState, String>>,
    ) {
        self.daemon_polls
            .borrow_mut()
            .insert(label.to_owned(), states.into_iter().collect());
    }

    fn push_pid_alive(&self, pid: u32, states: impl IntoIterator<Item = Result<bool, String>>) {
        self.pid_polls
            .borrow_mut()
            .insert(pid, states.into_iter().collect());
    }
}

impl Host for FakeHost {
    fn run(&self, program: &str, args: &[String]) -> Result<i32, String> {
        self.log
            .borrow_mut()
            .push(format!("{program} {}", args.join(" ")));
        if program == "msiexec.exe" {
            return Ok(self.msi_exit_code);
        }
        Ok(0)
    }

    fn windows_service_state(&self, service: &str) -> Result<WindowsServiceState, String> {
        if let Some(dir) = &self.watched_dir {
            self.dir_exists_during_poll.borrow_mut().push(dir.exists());
        }
        let next = {
            let mut polls = self.service_polls.borrow_mut();
            let queue = polls.get_mut(service);
            match queue {
                Some(q) if q.len() > 1 => q.pop_front().expect("non-empty"),
                Some(q) => q
                    .front()
                    .cloned()
                    .unwrap_or(Ok(WindowsServiceState::Stopped)),
                None => Ok(WindowsServiceState::Stopped),
            }
        };
        let label = match &next {
            Ok(state) => state.label().to_owned(),
            Err(err) => format!("err:{err}"),
        };
        self.log
            .borrow_mut()
            .push(format!("scm-query:{service}:{label}"));
        next
    }

    fn macos_daemon_state(&self, label: &str) -> Result<MacOsDaemonState, String> {
        if let Some(dir) = &self.watched_dir {
            self.dir_exists_during_poll.borrow_mut().push(dir.exists());
        }
        let next = {
            let mut polls = self.daemon_polls.borrow_mut();
            let queue = polls.get_mut(label);
            match queue {
                Some(q) if q.len() > 1 => q.pop_front().expect("non-empty"),
                Some(q) => q
                    .front()
                    .cloned()
                    .unwrap_or(Ok(MacOsDaemonState::NotLoaded)),
                None => Ok(MacOsDaemonState::NotLoaded),
            }
        };
        let detail = match &next {
            Ok(MacOsDaemonState::NotLoaded) => "not-loaded".to_owned(),
            Ok(MacOsDaemonState::Loaded { pid: Some(pid) }) => format!("loaded:{pid}"),
            Ok(MacOsDaemonState::Loaded { pid: None }) => "loaded".to_owned(),
            Err(err) => format!("err:{err}"),
        };
        self.log
            .borrow_mut()
            .push(format!("launchd-query:{label}:{detail}"));
        next
    }

    fn process_alive(&self, pid: u32) -> Result<bool, String> {
        if let Some(dir) = &self.watched_dir {
            self.dir_exists_during_poll.borrow_mut().push(dir.exists());
        }
        let next = {
            let mut polls = self.pid_polls.borrow_mut();
            let queue = polls.get_mut(&pid);
            match queue {
                Some(q) if q.len() > 1 => q.pop_front().expect("non-empty"),
                Some(q) => q.front().cloned().unwrap_or(Ok(false)),
                None => Ok(false),
            }
        };
        let detail = match &next {
            Ok(true) => "alive".to_owned(),
            Ok(false) => "dead".to_owned(),
            Err(err) => format!("err:{err}"),
        };
        self.log.borrow_mut().push(format!("pid:{pid}:{detail}"));
        next
    }

    fn monotonic_time(&self) -> Duration {
        Duration::from_millis(self.now_ms.get())
    }

    fn sleep(&self, duration: Duration) {
        let ms = u64::try_from(duration.as_millis()).unwrap_or(u64::MAX);
        self.now_ms.set(self.now_ms.get().saturating_add(ms));
        self.log.borrow_mut().push(format!("sleep:{ms}ms"));
    }

    fn registry_value(&self, _key: &str, _value: &str) -> Option<String> {
        self.registry_product_code.clone()
    }

    fn remove_network_fences(&self) -> Result<usize, String> {
        self.log
            .borrow_mut()
            .push("remove-network-fences".to_owned());
        Ok(0)
    }

    fn device_key_id(&self, _data_dir: &Path) -> Result<String, String> {
        Ok(self.device_key.to_owned())
    }

    fn delete_device_key(&self, data_dir: &Path) -> Result<(), String> {
        *self.deleted_after_dir_removal.borrow_mut() = Some(!data_dir.exists());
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
service_stop_timeout_ms = 30000
service_stop_poll_ms = 250
plists = []
binary_dirs = []
state_dirs = []
users = []
groups = []
home_roots = []
package_ids = []
[windows]
services = ["grdr-daemon", "grdr-proxy"]
service_stop_timeout_ms = 30000
service_stop_poll_ms = 250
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

#[cfg(unix)]
#[test]
fn unix_hand_back_to_owner_refuses_symlinked_home_intermediate_and_leaf() {
    use std::os::unix::fs::symlink;

    use crate::uninstall_restore::hand_back_to_owner;

    let m = machine(false);
    let outside = m.root.join("outside");
    std::fs::create_dir_all(&outside).unwrap();
    let outside_file = outside.join("victim.json");
    std::fs::write(&outside_file, b"outside-content").unwrap();

    let sym_home = m.root.join("sym-home");
    symlink(&m.home, &sym_home).unwrap();
    let real_settings = m.home.join(".claude").join("settings.json");
    std::fs::write(&real_settings, b"{\"ok\":true}").unwrap();
    assert!(hand_back_to_owner(&sym_home, &real_settings).is_err());

    let sym_intermediate = m.home.join("sym-dir");
    symlink(&outside, &sym_intermediate).unwrap();
    assert!(hand_back_to_owner(&m.home, &sym_intermediate.join("victim.json")).is_err());

    let sym_leaf = m.home.join(".claude").join("sym-settings.json");
    symlink(&outside_file, &sym_leaf).unwrap();
    assert!(hand_back_to_owner(&m.home, &sym_leaf).is_err());

    hand_back_to_owner(&m.home, &real_settings).expect("real pinned file succeeds");
    assert_eq!(std::fs::read(&outside_file).unwrap(), b"outside-content");
}

#[cfg(unix)]
#[test]
fn unix_restore_and_removal_refuse_symlinks_without_modifying_external_targets() {
    use std::os::unix::fs::symlink;

    let m = machine(false);
    let outside = m.root.join("outside");
    std::fs::create_dir_all(&outside).unwrap();
    let outside_file = outside.join("settings.json");
    std::fs::write(&outside_file, b"{\"external\":true}").unwrap();

    let (settings, _) = install_claude_hook(&m);
    std::fs::remove_file(&settings).unwrap();
    symlink(&outside_file, &settings).unwrap();

    let err = execute(&args(false, None), &m.env, &FakeHost::new()).unwrap_err();
    assert!(matches!(err, UninstallError::Restore(_)));
    assert_eq!(
        std::fs::read(&outside_file).unwrap(),
        b"{\"external\":true}"
    );

    let host = FakeHost::new();
    let mut report = UninstallReport::default();

    let sym_dir = m.root.join("sym-remove-dir");
    symlink(&outside, &sym_dir).unwrap();
    assert!(run_step(&Step::RemoveTree(sym_dir), &host, &mut report).is_err());

    let tree_sym_child = m.root.join("tree-with-sym-child");
    std::fs::create_dir_all(&tree_sym_child).unwrap();
    symlink(&outside, tree_sym_child.join("nested")).unwrap();
    assert!(run_step(&Step::RemoveTree(tree_sym_child), &host, &mut report).is_err());

    let sym_file = m.root.join("sym-remove-file");
    symlink(&outside_file, &sym_file).unwrap();
    assert!(run_step(&Step::RemoveFile(sym_file), &host, &mut report).is_err());
    assert!(
        run_step(
            &Step::RemoveFile(sym_dir_join_outside(&outside_file, &m.root)),
            &host,
            &mut report
        )
        .is_err()
    );
    assert_eq!(
        std::fs::read(&outside_file).unwrap(),
        b"{\"external\":true}"
    );
}

#[cfg(unix)]
fn sym_dir_join_outside(outside_file: &Path, root: &Path) -> PathBuf {
    let link = root.join("sym-remove-parent");
    let _ = std::os::unix::fs::symlink(outside_file.parent().unwrap(), &link);
    link.join(outside_file.file_name().unwrap())
}

#[cfg(unix)]
#[test]
fn unix_execute_fails_closed_on_symlinked_protected_dir_enrolment_and_auth() {
    use std::os::unix::fs::symlink;

    let mut m = machine(false);
    let outside = m.root.join("outside");
    std::fs::create_dir_all(&outside).unwrap();
    let protected_data = m.root.join("protected-link");
    symlink(&outside, &protected_data).unwrap();
    m.env.protected = Some(DataDirs::under(protected_data));
    let err = execute(&args(false, None), &m.env, &FakeHost::new()).unwrap_err();
    assert!(matches!(
        err,
        UninstallError::Authorisation(AuthorisationError::RecordUnreadable(_))
    ));

    let m2 = machine(true);
    let key = SigningKeypair::generate().unwrap();
    write_enrolment(&m2, &key, InstallProfile::Protected);
    let outside2 = m2.root.join("outside2");
    std::fs::create_dir_all(&outside2).unwrap();
    let outside_enrol = outside2.join("enrol.json");
    std::fs::copy(
        m2.env
            .protected
            .as_ref()
            .unwrap()
            .state_dir
            .join(ENROLMENT_RECORD_FILE),
        &outside_enrol,
    )
    .unwrap();
    let enrol_path = m2
        .env
        .protected
        .as_ref()
        .unwrap()
        .state_dir
        .join(ENROLMENT_RECORD_FILE);
    std::fs::remove_file(&enrol_path).unwrap();
    symlink(&outside_enrol, &enrol_path).unwrap();
    let err_enrol = execute(&args(false, None), &m2.env, &FakeHost::new()).unwrap_err();
    assert!(matches!(err_enrol, UninstallError::Authorisation(_)));

    let m3 = machine(true);
    write_enrolment(&m3, &key, InstallProfile::Protected);
    let outside_auth = m3.root.join("outside-auth.json");
    std::fs::write(&outside_auth, valid_document(&key)).unwrap();
    let sym_auth = m3.root.join("sym-auth.json");
    symlink(&outside_auth, &sym_auth).unwrap();
    let err_auth = execute(&args(false, Some(sym_auth)), &m3.env, &FakeHost::new()).unwrap_err();
    assert!(matches!(
        err_auth,
        UninstallError::Authorisation(AuthorisationError::Invalid("the file cannot be read"))
    ));
}

#[cfg(unix)]
#[test]
fn unix_restore_and_removal_cover_home_roots_journal_and_nested_tree() {
    use grdr_agents::state_dir_for_home;
    use std::os::unix::fs::symlink;

    let m_journal = machine(false);
    let outside = m_journal.root.join("outside");
    std::fs::create_dir_all(&outside).unwrap();
    let outside_journal = outside.join("victim.journal");
    std::fs::write(&outside_journal, b"{\"agent\":\"claude-code\"}").unwrap();
    let (_, state) = m_journal.env.current.clone().unwrap();
    let journal = HookTargetKind::ClaudeCode.journal_path(&state);
    std::fs::create_dir_all(journal.parent().unwrap()).unwrap();
    symlink(&outside_journal, &journal).unwrap();
    let err_journal = execute(&args(false, None), &m_journal.env, &FakeHost::new()).unwrap_err();
    assert!(matches!(err_journal, UninstallError::Restore(_)));
    assert_eq!(
        std::fs::read(&outside_journal).unwrap(),
        b"{\"agent\":\"claude-code\"}"
    );

    let m_deep = machine(false);
    let deep_tree = m_deep.root.join("deep-tree");
    std::fs::create_dir_all(deep_tree.join("lvl1").join("lvl2")).unwrap();
    let outside_keep = m_deep.root.join("outside-keep.txt");
    std::fs::write(&outside_keep, b"untouched").unwrap();
    symlink(
        &outside_keep,
        deep_tree.join("lvl1").join("lvl2").join("sym"),
    )
    .unwrap();
    let mut report = UninstallReport::default();
    assert!(run_step(&Step::RemoveTree(deep_tree), &FakeHost::new(), &mut report).is_err());
    assert_eq!(std::fs::read(&outside_keep).unwrap(), b"untouched");

    let mut m_pkg = machine(false);
    let homes_root = m_pkg.root.join("users");
    let alice = homes_root.join("alice");
    std::fs::create_dir_all(alice.join(".claude")).unwrap();
    let alice_settings = alice.join(".claude").join("settings.json");
    std::fs::write(&alice_settings, "{\n  \"user\": \"alice\"\n}\n").unwrap();
    let alice_before = std::fs::read(&alice_settings).unwrap();
    let alice_state = state_dir_for_home(&alice);
    std::fs::create_dir_all(&alice_state).unwrap();
    install_hook_in_state_dir(
        HookTargetKind::ClaudeCode,
        &alice,
        &alice_state,
        "/usr/bin/grdr-hook",
        false,
        &OsLocalFs,
    )
    .unwrap();

    let sym_home_target = m_pkg.root.join("external-home");
    std::fs::create_dir_all(sym_home_target.join(".claude")).unwrap();
    std::fs::write(sym_home_target.join(".claude").join("keep"), b"keep").unwrap();
    symlink(&sym_home_target, homes_root.join("sym-user")).unwrap();

    m_pkg.env.manifest = parse_manifest(&format!(
        r#"
schema = "grdr.uninstall.v1alpha1"
[linux]
units = []
state_dirs = []
users = []
groups = []
home_roots = [{hr:?}]
[[linux.package]]
query = ["dpkg", "-s", "grdr"]
remove = ["apt-get", "remove", "-y", "grdr"]
[macos]
launch_daemons = []
service_stop_timeout_ms = 30000
service_stop_poll_ms = 250
plists = []
binary_dirs = []
state_dirs = []
users = []
groups = []
home_roots = []
package_ids = []
[windows]
services = []
service_stop_timeout_ms = 30000
service_stop_poll_ms = 250
home_roots = []
product_code_key = "HKLM\\X"
product_code_value = "ProductCode"
"#,
        hr = homes_root
    ))
    .unwrap();
    let mut pkg_args = args(false, None);
    pkg_args.package_removal = true;
    execute(&pkg_args, &m_pkg.env, &FakeHost::new()).unwrap();
    assert_eq!(std::fs::read(&alice_settings).unwrap(), alice_before);
    assert_eq!(
        std::fs::read(sym_home_target.join(".claude").join("keep")).unwrap(),
        b"keep"
    );
}

#[test]
fn delete_device_key_runs_after_tree_cleanup_and_persists_on_step_failure() {
    let m_ok = machine(true);
    let host_ok = FakeHost::new();
    let mut pkg_args = args(false, None);
    pkg_args.package_removal = true;
    execute(&pkg_args, &m_ok.env, &host_ok).unwrap();
    assert_eq!(
        *host_ok.deleted_after_dir_removal.borrow(),
        Some(true),
        "device key must be deleted only after protected data_dir is removed"
    );

    let mut m_fail = machine(true);
    let blocker = m_fail.root.join("not-a-directory");
    std::fs::write(&blocker, b"busy").unwrap();
    m_fail.env.user = Some(DataDirs::under(blocker));
    let host_fail = FakeHost::new();
    let err = execute(&pkg_args, &m_fail.env, &host_fail).unwrap_err();
    assert!(matches!(err, UninstallError::Step(_)));
    assert!(
        !host_fail
            .log
            .borrow()
            .iter()
            .any(|l| l == "delete-device-key"),
        "device key must remain intact when cleanup aborts early: {:?}",
        host_fail.log
    );
}

#[test]
fn windows_uninstall_waits_for_services_to_stop_before_cleanup_and_device_key_deletion() {
    let mut m = machine(true);
    m.env.platform = PlatformKind::Windows;
    let protected_dir = m.env.protected.as_ref().unwrap().data_dir.clone();

    let mut host = FakeHost::new();
    host.watched_dir = Some(protected_dir.clone());
    host.registry_product_code = Some("{7E9B4C2A-31F5-4D88-9E12-6A4B8C0D5101}".to_owned());
    host.push_service_states(
        "grdr-daemon",
        [
            Ok(WindowsServiceState::Running),
            Ok(WindowsServiceState::StopPending),
            Ok(WindowsServiceState::Stopped),
        ],
    );
    host.push_service_states("grdr-proxy", [Ok(WindowsServiceState::NotInstalled)]);

    execute(&args(false, None), &m.env, &host).unwrap();

    assert!(!protected_dir.exists());
    assert!(
        host.dir_exists_during_poll
            .borrow()
            .iter()
            .all(|existed| *existed),
        "protected data_dir was deleted before SCM polling completed"
    );
    assert_eq!(*host.deleted_after_dir_removal.borrow(), Some(true));

    let log = host.log.borrow();
    let daemon_stop = log
        .iter()
        .position(|e| e == "sc.exe stop grdr-daemon")
        .unwrap();
    let daemon_stopped = log
        .iter()
        .position(|e| e == "scm-query:grdr-daemon:stopped")
        .unwrap();
    let proxy_stop = log
        .iter()
        .position(|e| e == "sc.exe stop grdr-proxy")
        .unwrap();
    let proxy_absent = log
        .iter()
        .position(|e| e == "scm-query:grdr-proxy:not-installed")
        .unwrap();
    let msi_idx = log
        .iter()
        .position(|e| e.starts_with("msiexec.exe /x"))
        .unwrap();
    let key_del = log.iter().position(|e| e == "delete-device-key").unwrap();

    assert!(daemon_stop < daemon_stopped);
    assert!(daemon_stopped < proxy_stop);
    assert!(proxy_stop < proxy_absent);
    assert!(proxy_absent < msi_idx);
    assert!(msi_idx < key_del);
}

#[test]
fn windows_uninstall_aborts_if_service_fails_to_stop_or_scm_query_fails() {
    let mut m_timeout = machine(true);
    m_timeout.env.platform = PlatformKind::Windows;
    m_timeout.env.manifest = parse_manifest(
        r#"
schema = "grdr.uninstall.v1alpha1"
[linux]
units = []
state_dirs = []
users = []
groups = []
home_roots = []
package = []
[macos]
launch_daemons = []
service_stop_timeout_ms = 30000
service_stop_poll_ms = 250
plists = []
binary_dirs = []
state_dirs = []
users = []
groups = []
home_roots = []
package_ids = []
[windows]
services = ["grdr-daemon", "grdr-proxy"]
service_stop_timeout_ms = 500
service_stop_poll_ms = 250
home_roots = []
product_code_key = "HKLM\\X"
product_code_value = "ProductCode"
"#,
    )
    .unwrap();
    let mut host_timeout = FakeHost::new();
    host_timeout.registry_product_code = Some("{7E9B4C2A-31F5-4D88-9E12-6A4B8C0D5101}".to_owned());
    host_timeout.push_service_states("grdr-daemon", [Ok(WindowsServiceState::StopPending)]);

    let err = execute(&args(false, None), &m_timeout.env, &host_timeout).unwrap_err();
    assert!(matches!(err, UninstallError::Step(_)));
    assert!(err.to_string().contains("GRDR-UNINSTALL-0004"));
    assert!(err.to_string().contains("did not reach STOPPED"));
    assert!(
        m_timeout.env.protected.as_ref().unwrap().data_dir.exists(),
        "data_dir must remain intact when service does not reach STOPPED"
    );
    assert!(
        !host_timeout
            .log
            .borrow()
            .iter()
            .any(|e| e == "delete-device-key" || e.starts_with("msiexec.exe")),
        "MSI removal and device key deletion must not run after stop timeout: {:?}",
        host_timeout.log
    );

    let mut m_scm_err = machine(true);
    m_scm_err.env.platform = PlatformKind::Windows;
    m_scm_err.env.manifest = m_timeout.env.manifest.clone();
    let host_scm_err = FakeHost::new();
    host_scm_err.push_service_states("grdr-daemon", [Err("SCM access denied".to_owned())]);

    let scm_err = execute(&args(false, None), &m_scm_err.env, &host_scm_err).unwrap_err();
    assert!(matches!(scm_err, UninstallError::Step(_)));
    assert!(m_scm_err.env.protected.as_ref().unwrap().data_dir.exists());
    assert!(
        !host_scm_err
            .log
            .borrow()
            .iter()
            .any(|e| e == "delete-device-key")
    );

    let mut m_other = machine(true);
    m_other.env.platform = PlatformKind::Windows;
    m_other.env.manifest = m_timeout.env.manifest.clone();
    let mut host_other = FakeHost::new();
    host_other.registry_product_code = Some("{7E9B4C2A-31F5-4D88-9E12-6A4B8C0D5101}".to_owned());
    host_other.push_service_states("grdr-daemon", [Ok(WindowsServiceState::Other(2))]);

    let other_err = execute(&args(false, None), &m_other.env, &host_other).unwrap_err();
    assert!(matches!(other_err, UninstallError::Step(_)));
    assert!(other_err.to_string().contains("GRDR-UNINSTALL-0004"));
    assert!(other_err.to_string().contains("did not reach STOPPED"));
    assert!(other_err.to_string().contains("last state: other"));
    assert!(m_other.env.protected.as_ref().unwrap().data_dir.exists());
    assert!(
        !host_other
            .log
            .borrow()
            .iter()
            .any(|e| e == "delete-device-key" || e.starts_with("msiexec.exe"))
    );
}

#[cfg(not(windows))]
#[test]
fn non_windows_os_host_refuses_windows_scm_query() {
    let err = OsHost::new(None)
        .windows_service_state("grdr-daemon")
        .unwrap_err();
    assert!(err.contains("only supported on Windows"));
}

#[test]
fn windows_uninstall_preserves_device_key_if_msi_removal_fails() {
    let mut m = machine(true);
    m.env.platform = PlatformKind::Windows;
    let mut host = FakeHost::new();
    host.registry_product_code = Some("{7E9B4C2A-31F5-4D88-9E12-6A4B8C0D5101}".to_owned());
    host.msi_exit_code = 1603;

    let err = execute(&args(false, None), &m.env, &host).unwrap_err();
    assert!(matches!(err, UninstallError::Step(_)));
    assert!(!host.log.borrow().iter().any(|e| e == "delete-device-key"));
}

#[cfg(windows)]
#[test]
fn windows_open_handle_in_data_dir_aborts_before_deleting_device_key() {
    use std::os::windows::fs::OpenOptionsExt as _;

    let mut m = machine(true);
    m.env.platform = PlatformKind::Windows;
    let locked_path = m
        .env
        .protected
        .as_ref()
        .unwrap()
        .data_dir
        .join("recorder.db");
    std::fs::write(&locked_path, b"locked").unwrap();
    let _open_handle = std::fs::OpenOptions::new()
        .read(true)
        .share_mode(0)
        .open(&locked_path)
        .unwrap();

    let host = FakeHost::new();
    let mut pkg_args = args(false, None);
    pkg_args.package_removal = true;
    let err = execute(&pkg_args, &m.env, &host).unwrap_err();
    assert!(matches!(err, UninstallError::Step(_)));
    assert!(!host.log.borrow().iter().any(|e| e == "delete-device-key"));
    drop(_open_handle);
}

#[cfg(not(target_os = "macos"))]
#[test]
fn non_macos_os_host_refuses_launchd_and_process_queries() {
    let host = OsHost::new(None);
    assert!(
        host.macos_daemon_state("com.guardrailshq.grdr.daemon")
            .unwrap_err()
            .contains("only supported on macOS")
    );
    assert!(
        host.process_alive(54810)
            .unwrap_err()
            .contains("only supported on macOS")
    );
}

#[test]
fn macos_uninstall_waits_for_launch_daemon_and_pid_before_cleanup() {
    let mut m = machine(true);
    m.env.platform = PlatformKind::MacOs;
    m.env.manifest = parse_manifest(
        r#"
schema = "grdr.uninstall.v1alpha1"
[linux]
units = []
state_dirs = []
users = []
groups = []
home_roots = []
package = []
[macos]
launch_daemons = ["com.guardrailshq.grdr.daemon"]
service_stop_timeout_ms = 5000
service_stop_poll_ms = 250
plists = []
binary_dirs = []
state_dirs = []
users = []
groups = []
home_roots = []
package_ids = ["com.guardrailshq.grdr.core"]
[windows]
services = []
service_stop_timeout_ms = 30000
service_stop_poll_ms = 250
home_roots = []
product_code_key = "HKLM\\X"
product_code_value = "ProductCode"
"#,
    )
    .unwrap();
    let protected_dir = m.env.protected.as_ref().unwrap().data_dir.clone();

    let mut host = FakeHost::new();
    host.watched_dir = Some(protected_dir.clone());
    host.push_daemon_states(
        "com.guardrailshq.grdr.daemon",
        [
            Ok(MacOsDaemonState::Loaded { pid: Some(54810) }),
            Ok(MacOsDaemonState::Loaded { pid: Some(54810) }),
            Ok(MacOsDaemonState::NotLoaded),
        ],
    );
    host.push_pid_alive(54810, [Ok(true), Ok(false)]);

    execute(&args(false, None), &m.env, &host).unwrap();

    assert!(!protected_dir.exists());
    assert!(
        host.dir_exists_during_poll
            .borrow()
            .iter()
            .all(|existed| *existed),
        "protected data_dir was deleted before launchd and daemon PID exited"
    );
    let log = host.log.borrow();
    let bootout_idx = log
        .iter()
        .position(|e| e == "/bin/launchctl bootout system/com.guardrailshq.grdr.daemon")
        .unwrap();
    let pid_alive_idx = log.iter().position(|e| e == "pid:54810:alive").unwrap();
    let pid_dead_idx = log.iter().position(|e| e == "pid:54810:dead").unwrap();
    let forget_idx = log
        .iter()
        .position(|e| e == "pkgutil --forget com.guardrailshq.grdr.core")
        .unwrap();
    let key_del = log.iter().position(|e| e == "delete-device-key").unwrap();
    assert!(bootout_idx < pid_alive_idx);
    assert!(pid_alive_idx < pid_dead_idx);
    assert!(pid_dead_idx < forget_idx);
    assert!(forget_idx < key_del);
}

#[test]
fn macos_uninstall_skips_bootout_when_daemon_not_loaded_and_aborts_on_timeout() {
    let manifest_toml = r#"
schema = "grdr.uninstall.v1alpha1"
[linux]
units = []
state_dirs = []
users = []
groups = []
home_roots = []
package = []
[macos]
launch_daemons = ["com.guardrailshq.grdr.daemon"]
service_stop_timeout_ms = 500
service_stop_poll_ms = 250
plists = []
binary_dirs = []
state_dirs = []
users = []
groups = []
home_roots = []
package_ids = []
[windows]
services = []
service_stop_timeout_ms = 30000
service_stop_poll_ms = 250
home_roots = []
product_code_key = "HKLM\\X"
product_code_value = "ProductCode"
"#;
    let mut m_absent = machine(true);
    m_absent.env.platform = PlatformKind::MacOs;
    m_absent.env.manifest = parse_manifest(manifest_toml).unwrap();
    let host_absent = FakeHost::new();
    execute(&args(false, None), &m_absent.env, &host_absent).unwrap();
    assert!(
        !host_absent
            .log
            .borrow()
            .iter()
            .any(|e| e.contains("bootout")),
        "bootout must not run when daemon is not loaded"
    );

    let mut m_timeout = machine(true);
    m_timeout.env.platform = PlatformKind::MacOs;
    m_timeout.env.manifest = parse_manifest(manifest_toml).unwrap();
    let host_timeout = FakeHost::new();
    host_timeout.push_daemon_states(
        "com.guardrailshq.grdr.daemon",
        [Ok(MacOsDaemonState::Loaded { pid: Some(54810) })],
    );
    let err = execute(&args(false, None), &m_timeout.env, &host_timeout).unwrap_err();
    assert!(err.to_string().contains("GRDR-UNINSTALL-0004"));
    assert!(err.to_string().contains("did not stop within 500 ms"));
    assert!(err.to_string().contains("pid 54810"));
    assert!(m_timeout.env.protected.as_ref().unwrap().data_dir.exists());
    assert!(
        !host_timeout
            .log
            .borrow()
            .iter()
            .any(|e| e == "delete-device-key")
    );

    let mut m_linger = machine(true);
    m_linger.env.platform = PlatformKind::MacOs;
    m_linger.env.manifest = parse_manifest(manifest_toml).unwrap();
    let host_linger = FakeHost::new();
    host_linger.push_daemon_states(
        "com.guardrailshq.grdr.daemon",
        [
            Ok(MacOsDaemonState::Loaded { pid: Some(54810) }),
            Ok(MacOsDaemonState::NotLoaded),
        ],
    );
    host_linger.push_pid_alive(54810, [Ok(true)]);
    let linger_err = execute(&args(false, None), &m_linger.env, &host_linger).unwrap_err();
    assert!(linger_err.to_string().contains("GRDR-UNINSTALL-0004"));
    assert!(linger_err.to_string().contains("pid 54810 still exiting"));
    assert!(m_linger.env.protected.as_ref().unwrap().data_dir.exists());
    assert!(
        !host_linger
            .log
            .borrow()
            .iter()
            .any(|e| e == "delete-device-key")
    );
}

#[test]
fn removing_the_network_fences_asks_the_host_to_delete_them() {
    let host = FakeHost::new();
    let mut report = UninstallReport::default();
    run_step(&Step::RemoveNetworkFences, &host, &mut report).expect("fence removal");
    assert!(
        host.log
            .borrow()
            .iter()
            .any(|e| e == "remove-network-fences")
    );
}
