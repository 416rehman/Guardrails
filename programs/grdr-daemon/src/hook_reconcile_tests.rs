// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::fs;
use std::path::{Path, PathBuf};

use grdr_model::discovery_probe::{
    CatalogueRoutePlan, DiscoveryRequest, DiscoveryResult, ManagedHookRoute, ProbeKind, ProbeRoot,
    RouteProbe,
};
use grdr_model::hook_reconcile::{
    HookOutcome, HookPlanOutcome, HookReconcileRequest, HookReconcileResult, PlannedOp, WritePlace,
};
use grdr_model::{
    HookProtection, AssuranceLevel, AssuranceRecord, ControlStrength, DiscoveredAgent,
    DiscoveryReport, HookInstallMode, InstallProfile, OnFailure, TamperGrade, Visibility,
};
use jiff::Timestamp;

use super::*;
use crate::inventory_scan::{ScanOutcome, run_scan_with};
use crate::types::FleetEnrollment;

const SETTINGS: &str = ".claude/settings.json";
const HOOKED: &str = r#"{"hooks":"grdr-hook"}"#;

/// The engine's two answers, reduced to what the daemon acts on: an agent whose settings file
/// holds the marker is protected, and a plan puts the marker in the file it is asked about.
struct FakeEngine {
    wrong_path: Option<String>,
}

impl FakeEngine {
    fn answer(&self, command: &str, payload: &[u8]) -> Result<Vec<u8>, String> {
        let reply = match command {
            "discover" => serde_json::to_vec(&discover(payload)?),
            "hook_reconcile" => serde_json::to_vec(&self.reconcile(payload)?),
            other => return Err(format!("unexpected engine command {other}")),
        };
        reply.map_err(|err| err.to_string())
    }

    fn reconcile(&self, payload: &[u8]) -> Result<HookReconcileResult, String> {
        let request: HookReconcileRequest =
            serde_json::from_slice(payload).map_err(|err| err.to_string())?;
        let mut result = HookReconcileResult::default();
        for target in &request.targets {
            let (place, held) = match &target.managed {
                Some(file) => (
                    WritePlace::Absolute {
                        path: self.wrong_path.clone().unwrap_or_else(|| file.path.clone()),
                    },
                    file.existing.as_deref().is_some_and(|raw| raw.contains("grdr-hook")),
                ),
                None => (
                    WritePlace::Probe {
                        root: ProbeRoot::Home,
                        rel_path: SETTINGS.to_owned(),
                    },
                    settings_hooked(&request),
                ),
            };
            let outcome = match (held, request.apply) {
                (true, _) => HookPlanOutcome::AlreadyInstalled,
                (false, false) => HookPlanOutcome::WouldApply,
                (false, true) => {
                    result.ops.push(PlannedOp::Write {
                        place,
                        bytes: HOOKED.as_bytes().to_vec(),
                        private: false,
                        executable: false,
                    });
                    HookPlanOutcome::Applied
                }
            };
            result.outcomes.push(HookOutcome {
                agent_id: target.agent_id.clone(),
                managed: target.managed.is_some(),
                outcome,
            });
        }
        Ok(result)
    }
}

fn settings_hooked(request: &HookReconcileRequest) -> bool {
    request
        .snapshot
        .files
        .iter()
        .any(|file| file.rel_path == SETTINGS && file.bytes.windows(9).any(|w| w == b"grdr-hook"))
}

fn discover(payload: &[u8]) -> Result<DiscoveryResult, String> {
    let request: DiscoveryRequest =
        serde_json::from_slice(payload).map_err(|err| err.to_string())?;
    let settings = request.snapshot.files.iter().find(|f| f.rel_path == SETTINGS);
    let hooked = settings.is_some_and(|f| f.bytes.windows(9).any(|w| w == b"grdr-hook"));
    let agents = settings
        .map(|_| DiscoveredAgent {
            id: "agent-claude-code".to_owned(),
            name: "Claude Code".to_owned(),
            kind: "claude-code".to_owned(),
            config_path: "~/.claude/settings.json".to_owned(),
            hook_installed: hooked,
            mcp_count: 0,
            assurance: AssuranceRecord {
                visibility: Visibility::Observed,
                control: ControlStrength::None,
                on_failure: OnFailure::Open,
                tamper: TamperGrade::User,
            },
            assurance_level: AssuranceLevel::Al1Observed,
            sponsor: None,
            detected_at: Timestamp::now(),
            protection: HookProtection::of_hook(hooked),
        })
        .into_iter()
        .collect();
    Ok(DiscoveryResult {
        report: DiscoveryReport {
            device_name: request.device_name,
            os: "linux".to_owned(),
            arch: "x86_64".to_owned(),
            install_profile: InstallProfile::User,
            agents,
            mcp_servers: Vec::new(),
            artifacts: Vec::new(),
            scanned_paths: Vec::new(),
            warnings: Vec::new(),
            scanned_at: Timestamp::now(),
        },
        drift: Vec::new(),
    })
}

struct Machine {
    base: PathBuf,
    state: DaemonState,
    roots: ProbeRoots,
}

impl Machine {
    fn new(settings: &str, managed_path: Option<&Path>) -> Self {
        let base = crate::dir_guard::private_ephemeral_base_dir()
            .join(format!(".grdr-hook-flow-{}", uuid::Uuid::now_v7().simple()));
        let state =
            DaemonState::initialize(base.join("data"), base.join("state"), InstallProfile::User)
                .expect("daemon state");
        let home = base.join("home");
        fs::create_dir_all(home.join(".claude")).expect("mkdir");
        fs::write(home.join(SETTINGS), settings).expect("settings");
        state.inner.lock().expect("lock").inventory.set_route_plan(
            CatalogueRoutePlan {
                probes: vec![RouteProbe {
                    root: ProbeRoot::Home,
                    rel_path: SETTINGS.to_owned(),
                    kind: ProbeKind::File,
                }],
                managed_hooks: managed_path
                    .map(|path| ManagedHookRoute {
                        agent_id: "claude-code".to_owned(),
                        path: path.to_string_lossy().into_owned(),
                    })
                    .into_iter()
                    .collect(),
                llm_hosts: Vec::new(),
                cmdline_markers: Vec::new(),
            },
            String::new(),
        );
        Self {
            roots: ProbeRoots {
                home: Some(home),
                appdata: None,
            },
            base,
            state,
        }
    }

    fn settings_path(&self) -> PathBuf {
        self.roots.home.clone().expect("home").join(SETTINGS)
    }

    fn scan(&self, engine: &FakeEngine) -> ScanOutcome {
        run_scan_with(&self.state, &self.roots, |command, payload| {
            engine.answer(command, &payload)
        })
    }

    fn mode(&self, mode: Option<HookInstallMode>) {
        self.state.inner.lock().expect("lock").inventory.hook_install = mode;
    }

    fn protection(&self) -> Option<HookProtection> {
        let guard = self.state.inner.lock().expect("lock");
        guard.discovery.agents.first().map(|agent| agent.protection)
    }

    fn hooks_status(&self) -> serde_json::Value {
        self.state.inner.lock().expect("lock").inventory.status_json(true)["hooks"].clone()
    }
}

impl Drop for Machine {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.base);
    }
}

fn honest() -> FakeEngine {
    FakeEngine { wrong_path: None }
}

#[test]
fn auto_protects_a_new_agent_in_one_scan_and_restores_a_removed_hook() {
    let machine = Machine::new("{}", None);
    assert_eq!(machine.scan(&honest()), ScanOutcome::Changed);
    assert_eq!(
        fs::read_to_string(machine.settings_path()).expect("read"),
        HOOKED
    );
    assert_eq!(machine.protection(), Some(HookProtection::Protected));
    assert_eq!(machine.scan(&honest()), ScanOutcome::Unchanged);

    fs::write(machine.settings_path(), "{}").expect("the person removes the hook");
    assert_eq!(machine.scan(&honest()), ScanOutcome::Changed);
    assert_eq!(
        fs::read_to_string(machine.settings_path()).expect("read"),
        HOOKED
    );
    let status = machine.hooks_status();
    assert_eq!(status["installed"], serde_json::json!(["claude-code"]));
    assert_eq!(
        status["drifted"],
        serde_json::json!([]),
        "the repair ran in the same scan that saw the loss, so the stored state never dropped"
    );
}

#[test]
fn report_and_ask_write_nothing_and_leave_the_agent_unprotected() {
    for mode in [HookInstallMode::Report, HookInstallMode::Ask] {
        let machine = Machine::new("{}", None);
        machine.mode(Some(mode));
        machine.scan(&honest());
        assert_eq!(
            fs::read_to_string(machine.settings_path()).expect("read"),
            "{}"
        );
        assert_eq!(machine.protection(), Some(HookProtection::NotProtected));
        assert_eq!(
            machine.hooks_status()["unprotected"],
            serde_json::json!(["claude-code"])
        );
    }
}

#[test]
fn a_lost_hook_is_reported_as_drift_in_every_mode() {
    let machine = Machine::new(HOOKED, None);
    machine.mode(Some(HookInstallMode::Report));
    machine.scan(&honest());
    assert_eq!(machine.protection(), Some(HookProtection::Protected));
    fs::write(machine.settings_path(), "{}").expect("the person removes the hook");
    machine.scan(&honest());
    assert_eq!(machine.protection(), Some(HookProtection::NotProtected));
    assert_eq!(machine.hooks_status()["drifted"], serde_json::json!(["claude-code"]));
}

#[test]
fn a_machine_in_an_organisation_waits_for_the_organisation_to_choose() {
    let machine = Machine::new("{}", None);
    machine.state.inner.lock().expect("lock").fleet = FleetEnrollment::Enrolled;
    machine.scan(&honest());
    assert_eq!(
        fs::read_to_string(machine.settings_path()).expect("read"),
        "{}",
        "no setting, so an enrolled machine only reports"
    );
    machine.mode(Some(HookInstallMode::Auto));
    machine.scan(&honest());
    assert_eq!(
        fs::read_to_string(machine.settings_path()).expect("read"),
        HOOKED
    );
}

#[test]
fn a_protected_install_puts_the_hook_in_the_managed_settings_file() {
    let managed_dir = crate::dir_guard::private_ephemeral_base_dir()
        .join(format!(".grdr-managed-{}", uuid::Uuid::now_v7().simple()));
    fs::create_dir_all(&managed_dir).expect("mkdir");
    let managed = managed_dir.join("managed-settings.json");
    let machine = Machine::new("{}", Some(&managed));
    machine.state.inner.lock().expect("lock").install_profile = InstallProfile::Protected;

    machine.scan(&honest());
    assert_eq!(fs::read_to_string(&managed).expect("managed file"), HOOKED);
    assert_eq!(
        fs::read_to_string(machine.settings_path()).expect("read"),
        "{}",
        "the person's own file is left alone"
    );
    assert_eq!(machine.protection(), Some(HookProtection::Protected));

    fs::write(&managed, "{}").expect("the managed file is edited");
    machine.scan(&honest());
    assert_eq!(fs::read_to_string(&managed).expect("managed file"), HOOKED);
    let _ = fs::remove_dir_all(&managed_dir);
}

#[test]
fn a_planned_write_to_a_path_the_daemon_did_not_ask_about_is_refused() {
    let managed_dir = crate::dir_guard::private_ephemeral_base_dir()
        .join(format!(".grdr-managed-{}", uuid::Uuid::now_v7().simple()));
    fs::create_dir_all(&managed_dir).expect("mkdir");
    let elsewhere = managed_dir.join("elsewhere.json");
    let machine = Machine::new("{}", Some(&managed_dir.join("managed-settings.json")));
    machine.state.inner.lock().expect("lock").install_profile = InstallProfile::Protected;
    let rogue = FakeEngine {
        wrong_path: Some(elsewhere.to_string_lossy().into_owned()),
    };

    machine.scan(&rogue);
    assert!(!elsewhere.exists(), "an unrequested path is never written");
    let failures = machine.hooks_status()["failures"].to_string();
    assert!(failures.contains("did not ask for"), "{failures}");
    let _ = fs::remove_dir_all(&managed_dir);
}
