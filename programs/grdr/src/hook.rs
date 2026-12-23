// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::process::ExitCode;

use serde::Serialize;

use grdr_agents::{
    AgentCatalogue, HookInstallState, HookTargetKind, InstallOutcome, detect_home_dir,
    detect_state_dir, discover_local_agents, hook_status_with_catalogue, recorded_hook_command,
    uninstall_hook_with_catalogue,
};
use grdr_peer_os::OsLocalFs;

use crate::brand::brand_short_name;
use crate::check::{active_default_profile, wire_to_install_profile};
use crate::cli_term::TermKit;
use crate::hook_binary::HookBinarySearch;
use crate::hook_plan::{
    AgentRef, ApplyReport, apply_plan, catalogue_unreadable_message, changes, discovered_agents,
    home_missing_message, named_agents, plan_hooks,
};
use crate::init_render::{render_apply, render_entry};

const CLI_API_VERSION: &str = "grdr.cli.v1alpha1";
const CLI_DEFAULT_HOOK_COMMAND: &str = "grdr-hook";
const HOOK_STATUS_TYPE: &str = "hook.status";

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct HookStatusEnvelope {
    api_version: &'static str,
    #[serde(rename = "type")]
    kind: &'static str,
    data: HookStatusPayload,
}

#[derive(Debug, Serialize)]
struct HookStatusPayload {
    agent: String,
    state: HookInstallState,
    installed: bool,
    stale_matcher: bool,
    outdated_events: Vec<String>,
}

/// Everything a hook command needs about this machine, read once.
struct HookContext {
    home: std::path::PathBuf,
    catalogue: AgentCatalogue,
    agents: Vec<AgentRef>,
}

fn context(names: &[String], native_hook_only: bool) -> Result<HookContext, String> {
    let home = detect_home_dir().ok_or_else(|| home_missing_message("try again"))?;
    let catalogue = AgentCatalogue::embedded().map_err(|err| catalogue_unreadable_message(&err))?;
    let mut agents = if names.is_empty() {
        let profile = wire_to_install_profile(active_default_profile());
        let report = discover_local_agents(profile, CLI_DEFAULT_HOOK_COMMAND, &OsLocalFs);
        discovered_agents(&report, &catalogue)
    } else {
        named_agents(names, &catalogue)?
    };
    if native_hook_only {
        agents.retain(|agent| {
            catalogue
                .resolve(&agent.id)
                .is_some_and(|manifest| manifest.hook.supported)
        });
    }
    if agents.is_empty() {
        return Err(format!(
            "GRDR-CLI-0008: {} found no agent it can set hooks up for. Run `grdr scan` to see what it detected.",
            brand_short_name()
        ));
    }
    Ok(HookContext {
        home,
        catalogue,
        agents,
    })
}

pub fn run_hook_status(names: &[String], json: bool) -> ExitCode {
    let ctx = match context(names, true) {
        Ok(ctx) => ctx,
        Err(message) => return usage_error(&message),
    };
    let fs = OsLocalFs;
    let state_dir = detect_state_dir(&ctx.home);
    let mut all_installed = true;
    for agent in &ctx.agents {
        let Ok(target) = HookTargetKind::from_name_with_catalogue(&agent.id, &ctx.catalogue) else {
            continue;
        };
        let recorded_cmd = recorded_hook_command(&target, &state_dir, &fs)
            .ok()
            .flatten();
        let hook_cmd = recorded_cmd.as_deref().unwrap_or(CLI_DEFAULT_HOOK_COMMAND);
        let report =
            match hook_status_with_catalogue(&target, &ctx.home, hook_cmd, &ctx.catalogue, &fs) {
                Ok(report) => report,
                Err(err) => return usage_error(&err),
            };
        all_installed &= report.installed;
        if json {
            let payload = HookStatusEnvelope {
                api_version: CLI_API_VERSION,
                kind: HOOK_STATUS_TYPE,
                data: HookStatusPayload {
                    agent: report.agent.clone(),
                    state: report.state,
                    installed: report.installed,
                    stale_matcher: report.stale_matcher,
                    outdated_events: report.outdated_events.clone(),
                },
            };
            match serde_json::to_string(&payload) {
                Ok(out) => println!("{out}"),
                Err(err) => {
                    eprintln!("GRDR-CLI-0004: failed serializing hook status: {err}");
                    return ExitCode::from(2);
                }
            }
        } else {
            print_status(&report);
        }
    }
    if all_installed {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    }
}

fn print_status(report: &grdr_agents::HookStatusReport) {
    let state_label = match report.state {
        HookInstallState::Effective => "effective",
        HookInstallState::Outdated => "outdated",
        HookInstallState::NotConfigured => "not-configured",
        HookInstallState::NoHookFormat => "no hook format",
    };
    println!(
        "Hook status for `{}`: {} (installed={}, config={})",
        report.agent,
        state_label,
        report.installed,
        report.config_path.display()
    );
    if report.state == HookInstallState::Outdated {
        println!(
            "Hook configuration for `{}` is outdated (stale_matcher={}, outdated_events={}). Run `grdr hook install --agent {} --apply` to repair it.",
            report.agent,
            report.stale_matcher,
            report.outdated_events.join(","),
            report.agent
        );
    }
    if report.state == HookInstallState::NoHookFormat {
        println!(
            "{} has no hook format for `{}`, so it cannot answer this agent's hook calls. The agent is not protected by hooks.",
            brand_short_name(),
            report.agent
        );
    }
}

pub fn run_install_hook(names: &[String], command: Option<&str>, apply: bool) -> ExitCode {
    let ctx = match context(names, false) {
        Ok(ctx) => ctx,
        Err(message) => return usage_error(&message),
    };
    let hook_command = match HookBinarySearch::from_environment(command).resolve() {
        Ok(path) => path,
        Err(err) => return usage_error(&err.to_string()),
    };
    let fs = OsLocalFs;
    let plan = plan_hooks(&ctx.agents, &ctx.home, &hook_command, &ctx.catalogue, &fs);
    let term = TermKit::new(false);
    if !apply {
        for entry in &plan {
            render_entry(&term, entry);
        }
        if changes(&plan).next().is_some() {
            println!(
                "\nThis is a preview; nothing was written. Pass --apply to make these changes."
            );
        }
        return ExitCode::SUCCESS;
    }
    let state_dir = detect_state_dir(&ctx.home);
    let report = apply_plan(
        &plan,
        &ctx.home,
        &state_dir,
        &hook_command,
        &ctx.catalogue,
        &fs,
    );
    for entry in plan.iter().filter(|entry| entry.change().is_none()) {
        render_entry(&term, entry);
    }
    render_apply(&term, &plan, &report);
    match report {
        ApplyReport::Applied { .. } => ExitCode::SUCCESS,
        ApplyReport::RolledBack { .. } => ExitCode::FAILURE,
    }
}

pub fn run_uninstall_hook(names: &[String]) -> ExitCode {
    let ctx = match context(names, true) {
        Ok(ctx) => ctx,
        Err(message) => return usage_error(&message),
    };
    let fs = OsLocalFs;
    let state_dir = detect_state_dir(&ctx.home);
    let mut failed = false;
    for agent in &ctx.agents {
        let Ok(target) = HookTargetKind::from_name_with_catalogue(&agent.id, &ctx.catalogue) else {
            continue;
        };
        let fallback = if recorded_hook_command(&target, &state_dir, &fs)
            .ok()
            .flatten()
            .is_some()
        {
            None
        } else {
            Some(CLI_DEFAULT_HOOK_COMMAND)
        };
        match uninstall_hook_with_catalogue(
            &target,
            &ctx.home,
            &state_dir,
            fallback,
            &ctx.catalogue,
            &fs,
        ) {
            Ok(report) if report.outcome == InstallOutcome::Applied => println!(
                "Restored {} from backup journal and removed Guardrails ADR hook.",
                report.config_path.display()
            ),
            Ok(report) => println!(
                "No Guardrails ADR hook found in {}.",
                report.config_path.display()
            ),
            Err(err) => {
                eprintln!("Failed uninstalling hook for {}: {err}", agent.name);
                failed = true;
            }
        }
    }
    if failed {
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    }
}

fn usage_error(message: &str) -> ExitCode {
    eprintln!("{message}");
    ExitCode::from(2)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn target(name: &str) -> HookTargetKind {
        HookTargetKind::from_name(name).unwrap()
    }
    use grdr_agents::{install_hook_in_state_dir, uninstall_hook_in_state_dir};

    #[test]
    fn hook_status_envelope_matches_install_smoke_contract() {
        let home = std::env::temp_dir().join(format!("grdr-hook-cmd-{}", uuid::Uuid::now_v7()));
        let state_dir = home.join(".local").join("state").join("grdr");
        std::fs::create_dir_all(home.join(".claude")).unwrap();
        std::fs::write(
            home.join(".claude").join("settings.json"),
            r#"{"hooks":{"PreToolUse":[]}}"#,
        )
        .unwrap();

        let fs = grdr_peer_os::OsLocalFs;
        let before =
            grdr_agents::hook_status(target("claude-code"), &home, "grdr-hook", &fs).unwrap();
        let before_env = HookStatusEnvelope {
            api_version: CLI_API_VERSION,
            kind: HOOK_STATUS_TYPE,
            data: HookStatusPayload {
                agent: before.agent,
                state: before.state,
                installed: before.installed,
                stale_matcher: before.stale_matcher,
                outdated_events: before.outdated_events,
            },
        };
        let before_json: serde_json::Value =
            serde_json::from_str(&serde_json::to_string(&before_env).unwrap()).unwrap();
        assert_eq!(before_json["apiVersion"], "grdr.cli.v1alpha1");
        assert_eq!(before_json["type"], "hook.status");
        assert_eq!(before_json["data"]["agent"], "claude-code");
        assert_eq!(before_json["data"]["state"], "not-configured");
        assert_eq!(before_json["data"]["installed"], false);

        install_hook_in_state_dir(
            target("claude-code"),
            &home,
            &state_dir,
            "/usr/local/bin/grdr-hook",
            false,
            &fs,
        )
        .unwrap();
        let after =
            grdr_agents::hook_status(target("claude-code"), &home, "grdr-hook", &fs).unwrap();
        let after_env = HookStatusEnvelope {
            api_version: CLI_API_VERSION,
            kind: HOOK_STATUS_TYPE,
            data: HookStatusPayload {
                agent: after.agent,
                state: after.state,
                installed: after.installed,
                stale_matcher: after.stale_matcher,
                outdated_events: after.outdated_events,
            },
        };
        let after_json: serde_json::Value =
            serde_json::from_str(&serde_json::to_string(&after_env).unwrap()).unwrap();
        assert_eq!(after_json["data"]["state"], "effective");
        assert_eq!(after_json["data"]["installed"], true);

        uninstall_hook_in_state_dir(target("claude-code"), &home, &state_dir, None, &fs).unwrap();
        let _ = std::fs::remove_dir_all(&home);
    }

    #[test]
    fn hook_status_reports_no_hook_format_for_an_agent_without_one() {
        let home = std::env::temp_dir().join(format!("grdr-hook-nf-{}", uuid::Uuid::now_v7()));
        let catalogue = grdr_agents::AgentCatalogue::from_agent_yamls([
            "schema: grdr.catalogue/v1alpha1\nid: formatless\nname: Formatless\nroutes:\n  state_dirs: [.formatless]\nhook:\n  supported: true\n  config_rel: .formatless/hooks.json\n  events: [PreToolUse]\n",
        ])
        .unwrap();
        let target = HookTargetKind::from_name_with_catalogue("formatless", &catalogue).unwrap();
        let report = grdr_agents::hook_status_with_catalogue(
            &target,
            &home,
            "grdr-hook",
            &catalogue,
            &grdr_peer_os::OsLocalFs,
        )
        .unwrap();
        let env = HookStatusEnvelope {
            api_version: CLI_API_VERSION,
            kind: HOOK_STATUS_TYPE,
            data: HookStatusPayload {
                agent: report.agent,
                state: report.state,
                installed: report.installed,
                stale_matcher: report.stale_matcher,
                outdated_events: report.outdated_events,
            },
        };
        let json: serde_json::Value =
            serde_json::from_str(&serde_json::to_string(&env).unwrap()).unwrap();
        assert_eq!(json["data"]["state"], "no-hook-format");
    }
}
