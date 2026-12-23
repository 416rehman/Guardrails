// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Planning hook installs from captured files, and the protection state discovery reports.

use grdr_agents::snapshot_fs::SnapshotLocalFs;
use grdr_agents::{AgentCatalogue, discover_from_roots, plan_hook_reconcile};
use grdr_model::discovery_probe::{DiscoveryProbeFile, DiscoveryProbeSnapshot, ProbeRoot};
use grdr_model::hook_reconcile::{
    HookPlanOutcome, HookReconcileRequest, HookTarget, ManagedHookFile, PlannedOp, WritePlace,
};
use grdr_model::{HookProtection, InstallProfile};

const HOOK: &str = "grdr-hook";
const SETTINGS: &str = ".claude/settings.json";
const OLD_SETTINGS: &str = r#"{"hooks":{"PreToolUse":[{"matcher":"Bash|Read|Write","hooks":[{"type":"command","command":"grdr-hook --event PreToolUse","timeout":1}]}]}}"#;

fn snapshot(files: &[(&str, &str)]) -> DiscoveryProbeSnapshot {
    DiscoveryProbeSnapshot {
        has_home: true,
        has_appdata: false,
        dirs: Vec::new(),
        files: files
            .iter()
            .map(|(rel, body)| DiscoveryProbeFile {
                root: ProbeRoot::Home,
                rel_path: (*rel).to_owned(),
                bytes: body.as_bytes().to_vec(),
            })
            .collect(),
    }
}

fn claude_protection(snap: &DiscoveryProbeSnapshot) -> Option<HookProtection> {
    let fs = SnapshotLocalFs::from_snapshot(snap);
    discover_from_roots(
        "box",
        SnapshotLocalFs::home_root(snap),
        None,
        InstallProfile::User,
        HOOK,
        &fs,
    )
    .agents
    .into_iter()
    .find(|agent| agent.kind == "claude-code")
    .map(|agent| agent.protection)
}

fn user_request(snap: DiscoveryProbeSnapshot, apply: bool) -> HookReconcileRequest {
    HookReconcileRequest {
        profile: InstallProfile::User,
        snapshot: snap,
        targets: vec![HookTarget {
            agent_id: "claude-code".to_owned(),
            managed: None,
        }],
        apply,
    }
}

fn plan(request: &HookReconcileRequest) -> grdr_model::hook_reconcile::HookReconcileResult {
    let catalogue = AgentCatalogue::embedded().expect("embedded catalogue");
    plan_hook_reconcile(&catalogue, request, HOOK)
}

fn written(ops: &[PlannedOp], rel: &str) -> Option<String> {
    ops.iter().rev().find_map(|op| match op {
        PlannedOp::Write {
            place:
                WritePlace::Probe {
                    root: ProbeRoot::Home,
                    rel_path,
                },
            bytes,
            ..
        } if rel_path == rel => String::from_utf8(bytes.clone()).ok(),
        _ => None,
    })
}

#[test]
fn discovery_reports_each_hook_state() {
    assert_eq!(
        claude_protection(&snapshot(&[(SETTINGS, "{}")])),
        Some(HookProtection::NotProtected)
    );
    assert_eq!(
        claude_protection(&snapshot(&[(SETTINGS, OLD_SETTINGS)])),
        Some(HookProtection::NeedsRepair),
        "a hook entry from an older release is out of date, not missing"
    );
}

#[test]
fn an_installed_hook_is_reported_as_protected_and_a_second_plan_changes_nothing() {
    let first = plan(&user_request(snapshot(&[(SETTINGS, "{}")]), true));
    assert_eq!(first.outcomes[0].outcome, HookPlanOutcome::Applied);
    let settings = written(&first.ops, SETTINGS).expect("the settings file is planned");
    assert!(settings.contains(HOOK));
    assert!(
        first.ops.iter().any(|op| matches!(
            op,
            PlannedOp::Write { place: WritePlace::Probe { rel_path, .. }, private: true, .. }
                if rel_path.contains("hook-backup-claude-code")
        )),
        "the backup journal is planned beside the settings"
    );

    let after = snapshot(&[(SETTINGS, &settings)]);
    assert_eq!(claude_protection(&after), Some(HookProtection::Protected));
    let second = plan(&user_request(after, true));
    assert_eq!(second.outcomes[0].outcome, HookPlanOutcome::AlreadyInstalled);
    assert!(second.ops.is_empty());
}

#[test]
fn an_out_of_date_hook_is_repaired_and_a_removed_hook_is_restored() {
    for before in [OLD_SETTINGS, "{}"] {
        let result = plan(&user_request(snapshot(&[(SETTINGS, before)]), true));
        assert_eq!(result.outcomes[0].outcome, HookPlanOutcome::Applied);
        let repaired = written(&result.ops, SETTINGS).expect("planned settings");
        assert_eq!(
            claude_protection(&snapshot(&[(SETTINGS, &repaired)])),
            Some(HookProtection::Protected)
        );
    }
}

#[test]
fn without_apply_nothing_is_planned() {
    let result = plan(&user_request(snapshot(&[(SETTINGS, "{}")]), false));
    assert_eq!(result.outcomes[0].outcome, HookPlanOutcome::WouldApply);
    assert!(result.ops.is_empty());
}

#[test]
fn a_target_the_catalogue_does_not_know_and_a_scan_without_a_home_are_not_planned() {
    let mut request = user_request(snapshot(&[(SETTINGS, "{}")]), true);
    request.targets.push(HookTarget {
        agent_id: "no-such-agent".to_owned(),
        managed: None,
    });
    let result = plan(&request);
    assert_eq!(result.outcomes[1].outcome, HookPlanOutcome::NotCatalogued);

    let homeless = DiscoveryProbeSnapshot::default();
    let result = plan(&user_request(homeless, true));
    assert!(matches!(
        result.outcomes[0].outcome,
        HookPlanOutcome::Refused { .. }
    ));
    assert!(result.ops.is_empty());
}

fn managed_request(existing: Option<&str>, agent: &str, apply: bool) -> HookReconcileRequest {
    HookReconcileRequest {
        profile: InstallProfile::Protected,
        snapshot: DiscoveryProbeSnapshot::default(),
        targets: vec![HookTarget {
            agent_id: agent.to_owned(),
            managed: Some(ManagedHookFile {
                path: "/etc/claude-code/managed-settings.json".to_owned(),
                existing: existing.map(str::to_owned),
            }),
        }],
        apply,
    }
}

#[test]
fn a_managed_route_writes_the_hook_to_the_managed_settings_file() {
    let result = plan(&managed_request(Some(r#"{"model":"x"}"#), "claude-code", true));
    assert_eq!(result.outcomes[0].outcome, HookPlanOutcome::Applied);
    assert!(result.outcomes[0].managed);
    let [PlannedOp::Write { place, bytes, .. }] = result.ops.as_slice() else {
        panic!("one managed write expected, got {:?}", result.ops);
    };
    assert_eq!(
        place,
        &WritePlace::Absolute {
            path: "/etc/claude-code/managed-settings.json".to_owned()
        }
    );
    let merged = String::from_utf8(bytes.clone()).expect("utf-8");
    assert!(merged.contains(HOOK) && merged.contains("\"model\""), "{merged}");

    let again = plan(&managed_request(Some(&merged), "claude-code", true));
    assert_eq!(again.outcomes[0].outcome, HookPlanOutcome::AlreadyInstalled);
    assert!(again.ops.is_empty());
}

#[test]
fn a_managed_route_for_a_missing_file_creates_it_and_report_mode_only_says_so() {
    let created = plan(&managed_request(None, "claude-code", true));
    assert_eq!(created.outcomes[0].outcome, HookPlanOutcome::Applied);
    assert_eq!(created.ops.len(), 1);

    let reported = plan(&managed_request(None, "claude-code", false));
    assert_eq!(reported.outcomes[0].outcome, HookPlanOutcome::WouldApply);
    assert!(reported.ops.is_empty());
}

#[test]
fn an_agent_without_a_declared_managed_route_is_refused_one() {
    let catalogue = AgentCatalogue::embedded().expect("embedded catalogue");
    let plain = catalogue
        .agents()
        .iter()
        .find(|agent| agent.hook.supported && !agent.hook.managed_settings)
        .expect("an agent with a hook and no managed route");
    let result = plan(&managed_request(None, &plain.id, true));
    assert!(matches!(
        result.outcomes[0].outcome,
        HookPlanOutcome::Refused { .. }
    ));
    assert!(result.ops.is_empty());
}
