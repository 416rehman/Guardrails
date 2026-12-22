// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::process::ExitCode;

use serde::Serialize;

use grdr_agents::{
    HookInstallState, HookTargetKind, InstallOutcome, detect_home_dir, detect_state_dir,
    hook_status, install_hook, recorded_hook_command, uninstall_hook,
};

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

pub fn run_hook_status(agent: &str, json: bool) -> ExitCode {
    let target = match HookTargetKind::from_name(agent) {
        Ok(t) => t,
        Err(err) => {
            eprintln!("{err}");
            return ExitCode::from(2);
        }
    };
    let Some(home) = detect_home_dir() else {
        eprintln!("GRDR-CLI-0001: HOME or USERPROFILE environment variable is not set.");
        return ExitCode::from(2);
    };

    let fs = grdr_peer_os::OsLocalFs;
    let state_dir = detect_state_dir(&home);
    let recorded_cmd = recorded_hook_command(&target, &state_dir, &fs)
        .ok()
        .flatten();
    let hook_cmd = recorded_cmd.as_deref().unwrap_or(CLI_DEFAULT_HOOK_COMMAND);

    let report = match hook_status(target, &home, hook_cmd, &fs) {
        Ok(r) => r,
        Err(err) => {
            eprintln!("{err}");
            return ExitCode::from(2);
        }
    };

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
                "Guardrails has no hook format for `{}`, so it cannot answer this agent's hook calls. The agent is not protected by hooks.",
                report.agent
            );
        }
    }

    if report.installed {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    }
}

fn format_dry_run_message(report: &grdr_agents::HookInstallReport) -> String {
    format!(
        "Dry run for `{}` ({}). Only hook changes are shown; untouched sections are omitted. Pass --apply to write atomically:\n{}",
        report.agent,
        report.config_path.display(),
        report.preview_json
    )
}

pub fn run_install_hook(agent: &str, command: &str, apply: bool) -> ExitCode {
    let target = match HookTargetKind::from_name(agent) {
        Ok(t) => t,
        Err(err) => {
            eprintln!("{err}");
            return ExitCode::from(2);
        }
    };
    let Some(home) = detect_home_dir() else {
        eprintln!("GRDR-CLI-0001: HOME or USERPROFILE environment variable is not set.");
        return ExitCode::from(2);
    };

    match install_hook(target, &home, command, !apply, &grdr_peer_os::OsLocalFs) {
        Ok(report) => {
            if let Some(rounding) = report.timeout_rounding {
                println!(
                    "Note: `{}` takes hook timeouts in whole seconds, so the declared {} ms timeout is written as {} ms.",
                    report.agent, rounding.declared_ms, rounding.written_ms
                );
            }
            match report.outcome {
                InstallOutcome::DryRunPreview => {
                    println!("{}", format_dry_run_message(&report));
                }
                InstallOutcome::AlreadyInstalled => {
                    println!(
                        "Guardrails ADR hook already installed in {}.",
                        report.config_path.display()
                    );
                }
                InstallOutcome::Applied | InstallOutcome::Unchanged => {
                    println!(
                        "Installed Guardrails ADR hook in {} (backup journal: {}).",
                        report.config_path.display(),
                        report.journal_path.display()
                    );
                }
            }
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("Failed installing hook: {err}");
            ExitCode::FAILURE
        }
    }
}

pub fn run_uninstall_hook(agent: &str) -> ExitCode {
    let target = match HookTargetKind::from_name(agent) {
        Ok(t) => t,
        Err(err) => {
            eprintln!("{err}");
            return ExitCode::from(2);
        }
    };
    let Some(home) = detect_home_dir() else {
        eprintln!("GRDR-CLI-0001: HOME or USERPROFILE environment variable is not set.");
        return ExitCode::from(2);
    };

    let fs = grdr_peer_os::OsLocalFs;
    let state_dir = detect_state_dir(&home);
    let fallback = if recorded_hook_command(&target, &state_dir, &fs)
        .ok()
        .flatten()
        .is_some()
    {
        None
    } else {
        Some(CLI_DEFAULT_HOOK_COMMAND)
    };

    match uninstall_hook(target, &home, fallback, &fs) {
        Ok(report) => {
            match report.outcome {
                InstallOutcome::Applied => {
                    println!(
                        "Restored {} from backup journal and removed Guardrails ADR hook.",
                        report.config_path.display()
                    );
                }
                InstallOutcome::Unchanged
                | InstallOutcome::AlreadyInstalled
                | InstallOutcome::DryRunPreview => {
                    println!(
                        "No Guardrails ADR hook found in {}.",
                        report.config_path.display()
                    );
                }
            }
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("Failed uninstalling hook: {err}");
            ExitCode::FAILURE
        }
    }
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

    #[test]
    fn dry_run_message_states_untouched_sections_are_omitted_and_hides_env() {
        let home = std::env::temp_dir().join(format!("grdr-hook-dry-{}", uuid::Uuid::now_v7()));
        let state_dir = home.join(".local").join("state").join("grdr");
        std::fs::create_dir_all(home.join(".claude")).unwrap();
        std::fs::write(
            home.join(".claude").join("settings.json"),
            r#"{"env":{"ANTHROPIC_API_KEY":"sk-ant-test-value"},"hooks":{"PreToolUse":[]}}"#,
        )
        .unwrap();

        let report = install_hook_in_state_dir(
            target("claude-code"),
            &home,
            &state_dir,
            "grdr-hook",
            true,
            &grdr_peer_os::OsLocalFs,
        )
        .unwrap();
        assert_eq!(report.outcome, InstallOutcome::DryRunPreview);
        let msg = format_dry_run_message(&report);
        assert!(msg.contains("untouched sections are omitted"), "{msg}");
        assert!(msg.contains("grdr-hook"), "{msg}");
        assert!(!msg.contains("ANTHROPIC_API_KEY"), "{msg}");
        assert!(!msg.contains("sk-ant-test-value"), "{msg}");

        let _ = std::fs::remove_dir_all(&home);
    }
}
