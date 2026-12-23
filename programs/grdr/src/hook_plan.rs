// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! What turning protection on would change, worked out before anything is written, and the one
//! step that writes it. `grdr init` and `grdr hook install` both plan and apply through here, so
//! a preview and the real run cannot disagree.

use std::path::{Path, PathBuf};

use grdr_agents::{
    AgentCatalogue, HookFormatState, HookTargetKind, InstallOutcome, dry_run_hook_diff,
    install_hook_with_catalogue, uninstall_hook_with_catalogue,
};
use grdr_model::DiscoveryReport;
use grdr_ports::{LocalFsPort, RegularEntryKind};
use serde::Serialize;

use crate::brand::brand_short_name;
use crate::hook_diff::hook_change_diff;

/// An agent a plan covers: its catalogue id and the name people know it by.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct AgentRef {
    pub id: String,
    pub name: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub(crate) enum ChangeAction {
    Create,
    Update,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct PlannedChange {
    pub agent: String,
    pub name: String,
    pub config_path: PathBuf,
    pub action: ChangeAction,
    pub diff: String,
    pub note: Option<String>,
    #[serde(skip)]
    target: HookTargetKind,
}

#[derive(Debug, Clone, Serialize)]
#[serde(
    tag = "status",
    rename_all = "kebab-case",
    rename_all_fields = "camelCase"
)]
pub(crate) enum PlanEntry {
    WillChange(PlannedChange),
    AlreadyProtected {
        agent: String,
        name: String,
    },
    NoHookFormat {
        agent: String,
        name: String,
    },
    Unplannable {
        agent: String,
        name: String,
        message: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(
    tag = "result",
    rename_all = "kebab-case",
    rename_all_fields = "camelCase"
)]
pub(crate) enum ApplyReport {
    Applied {
        agents: Vec<String>,
    },
    RolledBack {
        failed: String,
        message: String,
        reverted: Vec<String>,
        left_in_place: Vec<String>,
    },
}

/// The agents a scan found that the catalogue knows, once each.
pub(crate) fn discovered_agents(
    report: &DiscoveryReport,
    catalogue: &AgentCatalogue,
) -> Vec<AgentRef> {
    let mut agents: Vec<AgentRef> = Vec::new();
    for found in &report.agents {
        let Some(manifest) = catalogue.resolve(&found.kind) else {
            continue;
        };
        if agents.iter().all(|known| known.id != manifest.id) {
            agents.push(AgentRef {
                id: manifest.id.clone(),
                name: manifest.name.clone(),
            });
        }
    }
    agents
}

/// The agents a person named, each of which must have a native hook.
pub(crate) fn named_agents(
    names: &[String],
    catalogue: &AgentCatalogue,
) -> Result<Vec<AgentRef>, String> {
    let mut agents: Vec<AgentRef> = Vec::new();
    for raw in names {
        let target = HookTargetKind::from_name_with_catalogue(raw, catalogue)?;
        let name = catalogue.resolve(target.as_str()).map_or_else(
            || target.as_str().to_owned(),
            |manifest| manifest.name.clone(),
        );
        if agents.iter().all(|known| known.id != target.as_str()) {
            agents.push(AgentRef {
                id: target.as_str().to_owned(),
                name,
            });
        }
    }
    Ok(agents)
}

impl PlanEntry {
    pub(crate) fn change(&self) -> Option<&PlannedChange> {
        match self {
            Self::WillChange(change) => Some(change),
            _ => None,
        }
    }
}

pub(crate) fn home_missing_message(retry: &str) -> String {
    format!(
        "GRDR-CLI-0001: {} cannot find your home folder. Set HOME (USERPROFILE on Windows) and {retry}.",
        brand_short_name()
    )
}

pub(crate) fn catalogue_unreadable_message(err: &dyn std::fmt::Display) -> String {
    format!(
        "GRDR-CLI-0004: {} cannot read its agent list: {err}",
        brand_short_name()
    )
}

pub(crate) fn changes(plan: &[PlanEntry]) -> impl Iterator<Item = &PlannedChange> {
    plan.iter().filter_map(PlanEntry::change)
}

/// Reads each agent's settings and works out the change, without writing anything.
pub(crate) fn plan_hooks(
    agents: &[AgentRef],
    home: &Path,
    hook_command: &str,
    catalogue: &AgentCatalogue,
    fs: &dyn LocalFsPort,
) -> Vec<PlanEntry> {
    agents
        .iter()
        .map(|agent| plan_one(agent, home, hook_command, catalogue, fs))
        .collect()
}

fn plan_one(
    agent: &AgentRef,
    home: &Path,
    hook_command: &str,
    catalogue: &AgentCatalogue,
    fs: &dyn LocalFsPort,
) -> PlanEntry {
    let (id, name) = (agent.id.clone(), agent.name.clone());
    let Some(manifest) = catalogue.resolve(&agent.id) else {
        return PlanEntry::Unplannable {
            agent: id,
            name,
            message: "the agent catalogue has no entry for it".to_owned(),
        };
    };
    if !matches!(
        HookFormatState::of(manifest),
        HookFormatState::Declared { .. }
    ) {
        return PlanEntry::NoHookFormat { agent: id, name };
    }
    let target = HookTargetKind::from_manifest(manifest);
    let preview = match dry_run_hook_diff(&target, home, hook_command, catalogue, fs) {
        Ok(preview) => preview,
        Err(message) => {
            return PlanEntry::Unplannable {
                agent: id,
                name,
                message,
            };
        }
    };
    if !preview.changed {
        return PlanEntry::AlreadyProtected { agent: id, name };
    }
    let action = if preview.before_content.trim().is_empty() {
        ChangeAction::Create
    } else {
        ChangeAction::Update
    };
    PlanEntry::WillChange(PlannedChange {
        agent: id,
        name,
        diff: hook_change_diff(&preview.config_path, &preview.before_content, &preview.after_content),
        config_path: preview.config_path,
        action,
        note: preview.timeout_rounding.map(|rounding| {
            format!(
                "{} takes hook timeouts in whole seconds, so the declared {} ms timeout is written as {} ms.",
                manifest.name, rounding.declared_ms, rounding.written_ms
            )
        }),
        target,
    })
}

/// Writes every planned change. If one fails, the agents this run set up from scratch are put
/// back as they were and the run stops, so a failure never leaves some agents protected and
/// others half-written. An agent that was already protected and only repaired stays repaired.
pub(crate) fn apply_plan(
    plan: &[PlanEntry],
    home: &Path,
    state_dir: &Path,
    hook_command: &str,
    catalogue: &AgentCatalogue,
    fs: &dyn LocalFsPort,
) -> ApplyReport {
    let mut done: Vec<(&PlannedChange, bool)> = Vec::new();
    for change in changes(plan) {
        let first_install = matches!(
            fs.inspect_nofollow(&change.target.journal_path(state_dir)),
            Ok(RegularEntryKind::Missing)
        );
        let installed = install_hook_with_catalogue(
            &change.target,
            home,
            state_dir,
            hook_command,
            false,
            catalogue,
            fs,
        );
        match installed {
            Ok(report) if report.outcome == InstallOutcome::Applied => {
                done.push((change, first_install));
            }
            Ok(_) => {}
            Err(message) => {
                return roll_back(&done, change, message, home, state_dir, catalogue, fs);
            }
        }
    }
    ApplyReport::Applied {
        agents: done
            .iter()
            .map(|(change, _)| change.agent.clone())
            .collect(),
    }
}

fn roll_back(
    done: &[(&PlannedChange, bool)],
    failed: &PlannedChange,
    message: String,
    home: &Path,
    state_dir: &Path,
    catalogue: &AgentCatalogue,
    fs: &dyn LocalFsPort,
) -> ApplyReport {
    let mut reverted = Vec::new();
    let mut left_in_place = Vec::new();
    for (change, first_install) in done {
        let restored = *first_install
            && uninstall_hook_with_catalogue(&change.target, home, state_dir, None, catalogue, fs)
                .is_ok();
        if restored {
            reverted.push(change.agent.clone());
        } else {
            left_in_place.push(change.agent.clone());
        }
    }
    ApplyReport::RolledBack {
        failed: failed.agent.clone(),
        message,
        reverted,
        left_in_place,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use grdr_peer_os::OsLocalFs;

    const HOOK: &str = "/opt/grdr/grdr-hook";

    fn scratch() -> PathBuf {
        let dir = std::env::temp_dir().join(format!("grdr-plan-{}", uuid::Uuid::now_v7()));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn agent(id: &str, name: &str) -> AgentRef {
        AgentRef {
            id: id.to_owned(),
            name: name.to_owned(),
        }
    }

    #[test]
    fn a_planned_change_is_applied_and_the_next_plan_finds_nothing_to_do() {
        let home = scratch();
        let state = home.join("state");
        let catalogue = AgentCatalogue::embedded().unwrap();
        let agents = [agent("claude-code", "Claude Code")];

        let plan = plan_hooks(&agents, &home, HOOK, &catalogue, &OsLocalFs);
        let change = changes(&plan).next().unwrap();
        assert_eq!(change.action, ChangeAction::Create);
        assert!(change.diff.contains(HOOK), "{}", change.diff);
        assert!(!home.join(".claude").exists(), "planning wrote a file");

        let report = apply_plan(&plan, &home, &state, HOOK, &catalogue, &OsLocalFs);
        assert_eq!(
            report,
            ApplyReport::Applied {
                agents: vec!["claude-code".to_owned()]
            }
        );

        let again = plan_hooks(&agents, &home, HOOK, &catalogue, &OsLocalFs);
        assert!(matches!(
            again.as_slice(),
            [PlanEntry::AlreadyProtected { .. }]
        ));
        let _ = std::fs::remove_dir_all(&home);
    }

    #[test]
    fn a_failure_part_way_puts_back_what_this_run_set_up() {
        let home = scratch();
        let state = home.join("state");
        let catalogue = AgentCatalogue::embedded().unwrap();
        let agents = [
            agent("claude-code", "Claude Code"),
            agent("cursor", "Cursor"),
        ];
        let plan = plan_hooks(&agents, &home, HOOK, &catalogue, &OsLocalFs);
        assert_eq!(changes(&plan).count(), 2);

        std::fs::create_dir_all(home.join(".cursor").join("hooks.json")).unwrap();
        let report = apply_plan(&plan, &home, &state, HOOK, &catalogue, &OsLocalFs);

        let ApplyReport::RolledBack {
            failed,
            reverted,
            left_in_place,
            ..
        } = report
        else {
            panic!("the run should have rolled back");
        };
        assert_eq!(failed, "cursor");
        assert_eq!(reverted, vec!["claude-code".to_owned()]);
        assert!(left_in_place.is_empty());
        assert!(!home.join(".claude").join("settings.json").exists());
        let _ = std::fs::remove_dir_all(&home);
    }

    #[test]
    fn an_agent_without_a_hook_format_is_reported_not_changed() {
        let home = scratch();
        let catalogue = AgentCatalogue::from_agent_yamls([
            "schema: grdr.catalogue/v1alpha1\nid: formatless\nname: Formatless\nroutes:\n  state_dirs: [.formatless]\nhook:\n  supported: true\n  config_rel: .formatless/hooks.json\n  events: [PreToolUse]\n",
        ])
        .unwrap();
        let plan = plan_hooks(
            &[agent("formatless", "Formatless")],
            &home,
            HOOK,
            &catalogue,
            &OsLocalFs,
        );
        assert!(matches!(plan.as_slice(), [PlanEntry::NoHookFormat { .. }]));
        assert!(!home.join(".formatless").exists());
        let _ = std::fs::remove_dir_all(&home);
    }

    #[test]
    fn naming_an_agent_without_a_native_hook_is_a_coded_error() {
        let catalogue = AgentCatalogue::embedded().unwrap();
        let err = named_agents(&["not-an-agent".to_owned()], &catalogue).unwrap_err();
        assert!(err.contains("GRDR-AGENTS-0001"), "{err}");
    }
}
