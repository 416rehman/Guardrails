// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

use std::path::PathBuf;
use std::process::ExitCode;

use jiff::Timestamp;
use uuid::Uuid;

use grdr_agents::detect_hostname;
use grdr_model::{ActionAttempt, ActionClass, ControlPoint, DecisionReceipt, Verdict};
use grdr_sandbox_engine::{ContainmentMode, SandboxSpec, prepare_contained_command};
use grdr_wire::messages::EndpointServiceKind;
use grdr_wire::peer_auth::Profile;

use crate::brand::{IpcCallError, resolve_endpoint_override};
use crate::cli_term::ExitStatusCode;
use crate::mcp_proxy::evaluate_via_daemon_or_offline;

struct ContainedCommand<'a> {
    contain: bool,
    workdir: Option<PathBuf>,
    agent: &'a str,
    session_id: &'a str,
    endpoint_override: Option<&'a str>,
    allow_env: &'a [String],
    command: &'a [String],
}

pub(crate) fn check_spawn_policy(
    command: &[String],
    agent: &str,
    session_id: &str,
    endpoint_override: Option<&str>,
    profile: Profile,
) -> Result<DecisionReceipt, IpcCallError> {
    let device_name = detect_hostname();
    let target = command.join(" ");
    let attempt = ActionAttempt {
        id: format!("att_{}", Uuid::now_v7().simple()),
        session_id: session_id.into(),
        device_id: format!("dev-{device_name}"),
        device_name,
        agent_name: agent.into(),
        action_class: ActionClass::Exec,
        control_point: ControlPoint::Sandbox,
        target,
        summary: "Containment launch check".into(),
        timestamp: Timestamp::now(),
        ..Default::default()
    };
    evaluate_via_daemon_or_offline(&attempt, profile, endpoint_override).map(|(receipt, _)| receipt)
}

pub fn run_contained_command(
    contain: bool,
    workdir: Option<PathBuf>,
    agent: &str,
    session_id: &str,
    endpoint_override: Option<&str>,
    allow_env: &[String],
    command: &[String],
) -> ExitCode {
    run_contained_command_with_host_profile(
        ContainedCommand {
            contain,
            workdir,
            agent,
            session_id,
            endpoint_override,
            allow_env,
            command,
        },
        crate::check::active_default_profile(),
    )
}

fn run_contained_command_with_host_profile(
    req: ContainedCommand<'_>,
    host_default: Profile,
) -> ExitCode {
    let Some((program, args)) = req.command.split_first() else {
        eprintln!("GRDR-CLI-0003: run requires a command after `--`.");
        return ExitCode::FAILURE;
    };

    if let Err(err) = resolve_endpoint_override(
        EndpointServiceKind::Decide,
        host_default,
        req.endpoint_override,
    ) {
        let code = err.exit_status().into_exit_code();
        eprintln!("{}", err.into_message());
        return code;
    }

    let receipt = match check_spawn_policy(
        req.command,
        req.agent,
        req.session_id,
        req.endpoint_override,
        host_default,
    ) {
        Ok(r) => r,
        Err(err) => {
            let code = err.exit_status().into_exit_code();
            eprintln!("{}", err.into_message());
            return code;
        }
    };
    if matches!(
        receipt.verdict,
        Verdict::Deny | Verdict::StepUp | Verdict::Defer
    ) {
        let rule = receipt.rule_id.as_deref().unwrap_or("essentials.floor");
        eprintln!(
            "Guardrails ADR {:?} [{rule}]: {}\nNext step: {}\nReceipt: {}",
            receipt.verdict, receipt.reason, receipt.next_step, receipt.receipt_id
        );
        return ExitStatusCode::NegativeAnswer.into_exit_code();
    }

    let mode = if req.contain {
        if req.workdir.is_some() {
            ContainmentMode::WorkspaceContained
        } else {
            ContainmentMode::SanitizedEnv
        }
    } else {
        ContainmentMode::ObserveOnly
    };

    let spec = SandboxSpec {
        session_id: req.session_id.into(),
        agent_name: req.agent.into(),
        mode,
        workdir: req.workdir,
        extra_allow_env: req.allow_env.to_vec(),
        strip_secret_env: req.contain,
    };
    let inherited: Vec<(String, String)> = std::env::vars().collect();

    let (mut cmd, report) = match prepare_contained_command(program, args, &spec, &inherited) {
        Ok(res) => res,
        Err(err) => {
            eprintln!("Failed preparing contained command: {err}");
            return ExitCode::FAILURE;
        }
    };

    eprintln!(
        "Guardrails ADR launch [{}] stripped={} env var(s){}",
        report.effective_assurance.label(),
        report.stripped_env_vars.len(),
        report
            .partial_reason
            .as_deref()
            .map(|r| format!(" ({r})"))
            .unwrap_or_default()
    );

    match cmd.status() {
        Ok(status) if status.success() => ExitCode::SUCCESS,
        Ok(status) => status
            .code()
            .and_then(|c| u8::try_from(c).ok())
            .map_or(ExitCode::FAILURE, ExitCode::from),
        Err(err) => {
            eprintln!("Failed executing `{program}`: {err}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocked_command_returns_exit_1_without_spawning() {
        let cmd = vec![
            "claude".to_string(),
            "--dangerously-skip-permissions".to_string(),
        ];
        let code =
            run_contained_command(true, None, "claude-code", "sess-run-block", None, &[], &cmd);
        assert_eq!(code, ExitCode::from(1));
    }

    #[test]
    fn invalid_endpoint_override_fails_closed_even_for_benign_command() {
        let cmd = vec!["echo".to_string(), "hello".to_string()];
        let code = run_contained_command(
            true,
            None,
            "claude-code",
            "sess-run-bad-ep",
            Some("http://127.0.0.1:19999"),
            &[],
            &cmd,
        );
        assert_eq!(code, ExitCode::from(2));
    }

    #[test]
    fn contained_command_strips_secrets_and_executes_cleanly() {
        let env = vec![
            ("PATH".into(), std::env::var("PATH").unwrap_or_default()),
            ("GITHUB_TOKEN".into(), "ghp_should_not_pass".into()),
        ];
        let spec = SandboxSpec {
            session_id: "sess-run-ok".into(),
            agent_name: "claude-code".into(),
            mode: ContainmentMode::SanitizedEnv,
            workdir: None,
            extra_allow_env: vec![],
            strip_secret_env: true,
        };

        #[cfg(windows)]
        let (prog, args) = (
            "cmd",
            vec![
                "/C".into(),
                "if defined GITHUB_TOKEN (exit 9) else (exit 0)".into(),
            ],
        );
        #[cfg(not(windows))]
        let (prog, args) = (
            "sh",
            vec![
                "-c".into(),
                "if [ -n \"$GITHUB_TOKEN\" ]; then exit 9; else exit 0; fi".into(),
            ],
        );

        let (mut cmd, report) = prepare_contained_command(prog, &args, &spec, &env).unwrap();
        assert_eq!(report.stripped_env_vars, vec!["GITHUB_TOKEN"]);
        let status = cmd.status().unwrap();
        assert!(status.success());
    }

    #[test]
    fn protected_profile_maps_override_to_4_and_unreachable_to_5() {
        let cmd = vec!["echo".to_string(), "hello".to_string()];
        assert_eq!(
            run_contained_command_with_host_profile(
                ContainedCommand {
                    contain: true,
                    workdir: None,
                    agent: "claude-code",
                    session_id: "sess-run-prot-override",
                    endpoint_override: Some("custom-pipe"),
                    allow_env: &[],
                    command: &cmd,
                },
                Profile::Protected,
            ),
            ExitCode::from(4)
        );
        assert_eq!(
            run_contained_command_with_host_profile(
                ContainedCommand {
                    contain: true,
                    workdir: None,
                    agent: "claude-code",
                    session_id: "sess-run-prot-unreachable",
                    endpoint_override: None,
                    allow_env: &[],
                    command: &cmd,
                },
                Profile::Protected,
            ),
            ExitCode::from(5)
        );
    }
}
