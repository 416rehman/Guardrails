// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! `grdr check` (`decide`) action evaluation over OS peer IPC with `User`-only offline Essentials fallback,
//! plus D-31 / 23-24 agent-lineage exit 3 / 4 enforcement helpers.

use std::process::ExitCode;

use grdr_agents::detect_hostname;
use grdr_core::policy;
use grdr_model::{
    ActionAttempt, ActionClass, ControlPoint, DecisionReceipt, KillSwitchState, Verdict,
};
use grdr_wire::messages::{
    EndpointServiceKind, LocalCommandKind, LocalResponseFrame, RuleModeAppliedFrame,
    SetRuleModeFrame,
};
use grdr_wire::peer_auth::Profile;
use jiff::Timestamp;
use serde::Serialize;
use uuid::Uuid;

use crate::brand::{brand_paths, ipc_budget_ms, resolve_endpoint_override, user_proposals_dir};
use crate::cli_term::ExitStatusCode;
use crate::fs_safe::atomic_write_bytes;
pub(crate) use crate::lineage::{caller_in_agent_lineage, refuse_mutating_command_from_agent};
use crate::status::{CliEnvelope, IpcCallError, call_decide_ipc, query_local_command};

const CLI_API_VERSION: &str = "grdr.cli.v1alpha1";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
enum ProposalState {
    AwaitingApproval,
    Applied,
    QueuedLocal,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct CheckVerdictPayload<'a> {
    verdict: Verdict,
    rule_id: Option<&'a str>,
    source: &'a str,
    reason: &'a str,
    next_step: &'a str,
    receipt_digest: &'a str,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct ProposalPayload {
    proposal_id: String,
    kind: String,
    target: String,
    reason: String,
    state: ProposalState,
    proposal_path: Option<String>,
    detail: Option<String>,
}

pub(crate) fn active_default_profile() -> Profile {
    let Ok(paths) = brand_paths() else {
        return Profile::Protected;
    };
    #[cfg(target_os = "linux")]
    {
        if paths.linux_protected_dirs.iter().any(|p| p.exists()) {
            return Profile::Protected;
        }
    }
    #[cfg(target_os = "macos")]
    {
        if paths.macos_protected_dirs.iter().any(|p| p.exists()) {
            return Profile::Protected;
        }
    }
    #[cfg(windows)]
    {
        let refs: Vec<&str> = paths.scm_service_names.iter().map(String::as_str).collect();
        let running = grdr_peer_os::win_peer::probe_scm_services(&refs)
            .into_iter()
            .any(|probe| probe.is_some());
        if running {
            return Profile::Protected;
        }
    }
    match grdr_wire::defaults::load_effective_defaults() {
        Ok(d)
            if matches!(
                grdr_wire::defaults::parse_install_profile(&d.config.install.profile),
                Ok(grdr_model::InstallProfile::Protected)
            ) =>
        {
            Profile::Protected
        }
        _ => Profile::User,
    }
}

pub(crate) const fn wire_to_install_profile(profile: Profile) -> grdr_model::InstallProfile {
    match profile {
        Profile::Protected => grdr_model::InstallProfile::Protected,
        Profile::User | Profile::Inherited => grdr_model::InstallProfile::User,
    }
}

pub(crate) fn evaluate_via_daemon_or_offline(
    attempt: &ActionAttempt,
    profile: Profile,
    endpoint_override: Option<&str>,
) -> Result<(DecisionReceipt, &'static str), IpcCallError> {
    let override_opt =
        resolve_endpoint_override(EndpointServiceKind::Decide, profile, endpoint_override)?;
    match call_decide_ipc(attempt, profile, override_opt.as_deref()) {
        Ok(receipt) => Ok((receipt, "daemon")),
        Err(IpcCallError::Unreachable(_)) if profile == Profile::User => {
            let packs = vec![policy::essentials_pack()];
            Ok((
                policy::evaluate(
                    attempt,
                    &packs,
                    &[],
                    &KillSwitchState::Inactive,
                    attempt.timestamp,
                ),
                "offline-essentials",
            ))
        }
        Err(IpcCallError::Unreachable(err)) => Err(IpcCallError::Unreachable(format!(
            "GRDR-CLI-0005: Protected daemon unreachable for decide: {err}"
        ))),
        Err(IpcCallError::FailClosed(err)) => Err(IpcCallError::FailClosed(format!(
            "GRDR-CLI-0005: daemon decide failed closed: {err}"
        ))),
        Err(other @ (IpcCallError::InvalidUsage(_) | IpcCallError::Refused(_))) => Err(other),
    }
}

pub(crate) fn resolve_requested_profile(
    requested: Option<Profile>,
    host_default: Profile,
) -> Result<Profile, String> {
    match (host_default, requested) {
        (Profile::Protected, Some(Profile::User)) => Err(
            "GRDR-CLI-0005: Protected host profile cannot be downgraded with --profile user."
                .to_owned(),
        ),
        (Profile::Protected, _) => Ok(Profile::Protected),
        (_, Some(explicit)) => Ok(explicit),
        (_, None) => Ok(host_default),
    }
}

pub(crate) fn run_check(
    action: &str,
    target: &str,
    agent: &str,
    json: bool,
    requested_profile: Option<Profile>,
    endpoint_override: Option<&str>,
) -> ExitCode {
    run_check_with_host_profile(
        action,
        target,
        agent,
        json,
        requested_profile,
        endpoint_override,
        active_default_profile(),
    )
}

pub(crate) fn run_check_with_host_profile(
    action: &str,
    target: &str,
    agent: &str,
    json: bool,
    requested_profile: Option<Profile>,
    endpoint_override: Option<&str>,
    host_default: Profile,
) -> ExitCode {
    let profile = match resolve_requested_profile(requested_profile, host_default) {
        Ok(p) => p,
        Err(err) => {
            eprintln!("{err}");
            return ExitCode::from(4);
        }
    };
    if let Err(err) =
        resolve_endpoint_override(EndpointServiceKind::Decide, profile, endpoint_override)
    {
        let code = err.exit_status().into_exit_code();
        eprintln!("{}", err.into_message());
        return code;
    }

    let device_name = detect_hostname();
    let attempt = ActionAttempt {
        id: format!("att_{}", Uuid::now_v7().simple()),
        session_id: "sess-cli-check".to_owned(),
        device_id: format!("dev-{device_name}"),
        device_name,
        agent_name: agent.to_owned(),
        action_class: ActionClass::from_name(action),
        control_point: ControlPoint::Hook,
        target: target.to_owned(),
        summary: format!("grdr check {action}"),
        timestamp: Timestamp::now(),
        ..Default::default()
    };

    let (receipt, source) =
        match evaluate_via_daemon_or_offline(&attempt, profile, endpoint_override) {
            Ok(pair) => pair,
            Err(err) => {
                let code = err.exit_status().into_exit_code();
                eprintln!("{}", err.into_message());
                return code;
            }
        };

    if json {
        let env = CliEnvelope {
            api_version: CLI_API_VERSION,
            kind: "check.verdict",
            data: CheckVerdictPayload {
                verdict: receipt.verdict,
                rule_id: receipt.rule_id.as_deref(),
                source,
                reason: &receipt.reason,
                next_step: &receipt.next_step,
                receipt_digest: &receipt.receipt_digest,
            },
        };
        match serde_json::to_string(&env) {
            Ok(out) => println!("{out}"),
            Err(err) => {
                eprintln!("GRDR-CLI-0004: failed serializing verdict JSON: {err}");
                return ExitStatusCode::NegativeAnswer.into_exit_code();
            }
        }
    } else {
        println!(
            "Verdict: {:?} | Rule: {} | Source: {}\nReason: {}\nNext step: {}\nReceipt: {}",
            receipt.verdict,
            receipt.rule_id.as_deref().unwrap_or("none"),
            source,
            receipt.reason,
            receipt.next_step,
            receipt.receipt_digest
        );
    }

    match receipt.verdict {
        Verdict::Allow | Verdict::Modify => ExitCode::SUCCESS,
        Verdict::Deny | Verdict::StepUp | Verdict::Defer => {
            ExitStatusCode::NegativeAnswer.into_exit_code()
        }
    }
}

pub(crate) fn daemon_refusal_exit_code(resp: &LocalResponseFrame) -> ExitCode {
    let lower = resp.message.to_ascii_lowercase();
    if resp.error_code == "GRDR-DAEM-0004"
        || lower.contains("unprivileged local caller")
        || lower.contains("agent lineage")
    {
        return ExitCode::from(4);
    }
    ExitCode::FAILURE
}

pub(crate) fn handle_proposal_command(
    kind: &str,
    target: &str,
    reason: &str,
    json: bool,
) -> ExitCode {
    let in_lineage = caller_in_agent_lineage();
    let profile = active_default_profile();
    let proposal_id = format!("prop_{}", Uuid::now_v7().simple());

    if kind == "policy apply" && !in_lineage {
        let timeout_ms = match ipc_budget_ms() {
            Ok((_, total)) => total,
            Err(err) => {
                eprintln!("{err}");
                return ExitCode::from(2);
            }
        };
        let assignment = target.split_once('=');
        let (command, argument, request_payload) = match assignment {
            Some((rule_id, mode)) => (
                LocalCommandKind::SetRuleMode,
                "",
                SetRuleModeFrame::request_payload(rule_id, mode),
            ),
            None => (LocalCommandKind::Reload, target, Vec::new()),
        };
        match query_local_command(
            command,
            argument,
            request_payload,
            profile,
            None,
            timeout_ms,
        ) {
            Ok(resp)
                if resp.ok
                    && assignment.is_none_or(|(rule_id, mode)| {
                        RuleModeAppliedFrame::confirm(&resp, rule_id, mode).is_ok()
                    }) =>
            {
                let payload = ProposalPayload {
                    proposal_id,
                    kind: kind.to_owned(),
                    target: target.to_owned(),
                    reason: reason.to_owned(),
                    state: ProposalState::Applied,
                    proposal_path: None,
                    detail: Some(resp.message),
                };
                emit_proposal_output(&payload, json);
                return ExitCode::SUCCESS;
            }
            Ok(resp) => {
                eprintln!(
                    "GRDR-CLI-0005: daemon rejected `{kind}` ({}): {}",
                    resp.error_code, resp.message
                );
                if resp.ok {
                    return ExitCode::from(4);
                }
                return daemon_refusal_exit_code(&resp);
            }
            Err(err @ (IpcCallError::InvalidUsage(_) | IpcCallError::Refused(_))) => {
                let code = err.exit_status().into_exit_code();
                eprintln!("{}", err.into_message());
                return code;
            }
            Err(IpcCallError::FailClosed(err)) => {
                eprintln!("GRDR-CLI-0005: daemon IPC verification failed for `{kind}`: {err}");
                return ExitCode::from(2);
            }
            Err(IpcCallError::Unreachable(err)) if profile == Profile::Protected => {
                eprintln!("GRDR-CLI-0005: Protected daemon unreachable for `{kind}`: {err}");
                return ExitCode::from(2);
            }
            Err(IpcCallError::Unreachable(_)) => {}
        }
    }

    let state = if in_lineage {
        ProposalState::AwaitingApproval
    } else {
        ProposalState::QueuedLocal
    };
    let dir = match user_proposals_dir() {
        Ok(d) => d,
        Err(err) => {
            eprintln!("{err}");
            return ExitCode::from(2);
        }
    };
    let path = dir.join(format!("{proposal_id}.json"));
    let mut payload = ProposalPayload {
        proposal_id,
        kind: kind.to_owned(),
        target: target.to_owned(),
        reason: reason.to_owned(),
        state,
        proposal_path: Some(path.display().to_string()),
        detail: None,
    };
    let encoded = match serde_json::to_vec_pretty(&payload) {
        Ok(b) => b,
        Err(err) => {
            eprintln!("GRDR-CLI-0004: failed encoding proposal: {err}");
            return ExitCode::from(2);
        }
    };
    if let Err(err) = atomic_write_bytes(&path, &encoded, true) {
        eprintln!("GRDR-CLI-0004: failed persisting proposal artifact: {err}");
        return ExitCode::from(2);
    }
    payload.detail = Some("persisted locally for user/sponsor review".to_owned());
    emit_proposal_output(&payload, json);
    if in_lineage {
        ExitCode::from(3)
    } else {
        ExitCode::SUCCESS
    }
}

fn emit_proposal_output(payload: &ProposalPayload, json: bool) {
    if json {
        let env = CliEnvelope {
            api_version: CLI_API_VERSION,
            kind: "proposal.recorded",
            data: payload,
        };
        if let Ok(out) = serde_json::to_string(&env) {
            println!("{out}");
        }
        return;
    }
    match payload.state {
        ProposalState::Applied => {
            println!(
                "Applied {} on `{}` via grdr-daemon ({}).",
                payload.kind, payload.target, payload.proposal_id
            );
        }
        ProposalState::AwaitingApproval => {
            println!(
                "Recorded proposal {} ({} on `{}`) at {}; person approval required.",
                payload.proposal_id,
                payload.kind,
                payload.target,
                payload.proposal_path.as_deref().unwrap_or("-"),
            );
        }
        ProposalState::QueuedLocal => {
            println!(
                "Queued local {} request {} on `{}` at {} (daemon offline).",
                payload.kind,
                payload.proposal_id,
                payload.target,
                payload.proposal_path.as_deref().unwrap_or("-"),
            );
        }
    }
}

pub(crate) fn _keep_empty() {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn check_validates_lineage_codes_proposals_and_fail_closed_eval() {
        let refused = LocalResponseFrame {
            request_id: "r1".into(),
            ok: false,
            error_code: "GRDR-DAEM-0004".into(),
            message: "unprivileged local caller limited to status queries".into(),
            payload: Vec::new(),
            health: None,
        };
        assert_eq!(daemon_refusal_exit_code(&refused), ExitCode::from(4));

        let attempt = ActionAttempt {
            id: "att_test".to_owned(),
            session_id: "sess-1".to_owned(),
            device_id: "dev-1".to_owned(),
            device_name: "host".to_owned(),
            agent_name: "claude-code".to_owned(),
            action_class: ActionClass::Exec,
            control_point: ControlPoint::Hook,
            target: "echo safe".to_owned(),
            summary: "test".to_owned(),
            timestamp: Timestamp::UNIX_EPOCH,
            ..Default::default()
        };
        assert!(matches!(
            evaluate_via_daemon_or_offline(&attempt, Profile::User, Some("http://127.0.0.1:8788")),
            Err(IpcCallError::InvalidUsage(_))
        ));
        assert!(matches!(
            evaluate_via_daemon_or_offline(&attempt, Profile::Protected, Some("custom-pipe")),
            Err(IpcCallError::Refused(_))
        ));
        assert!(matches!(
            evaluate_via_daemon_or_offline(&attempt, Profile::Protected, None),
            Err(IpcCallError::Unreachable(_))
        ));

        // B-5: Protected host must refuse explicit `--profile user` downgrade fail-closed.
        assert!(resolve_requested_profile(Some(Profile::User), Profile::Protected).is_err());
        assert_eq!(
            resolve_requested_profile(None, Profile::Protected).expect("default protected"),
            Profile::Protected
        );
        assert_eq!(
            run_check_with_host_profile(
                "exec",
                "echo ok",
                "claude-code",
                true,
                None,
                None,
                Profile::Protected,
            ),
            ExitCode::from(5)
        );
        assert_eq!(
            run_check_with_host_profile(
                "exec",
                "echo ok",
                "claude-code",
                true,
                Some(Profile::User),
                None,
                Profile::Protected,
            ),
            ExitCode::from(4)
        );
        assert_eq!(
            run_check_with_host_profile(
                "exec",
                "echo ok",
                "claude-code",
                true,
                None,
                Some("custom-pipe"),
                Profile::Protected,
            ),
            ExitCode::from(4)
        );

        let exit = handle_proposal_command("policy apply", "default.cedar", "test", true);
        assert!(exit == ExitCode::SUCCESS || exit == ExitCode::from(3));
        if let Ok(dir) = user_proposals_dir()
            && let Ok(entries) = std::fs::read_dir(&dir)
        {
            for entry in entries.flatten() {
                let name = entry.file_name().to_string_lossy().into_owned();
                if name.starts_with("prop_") && name.ends_with(".json") {
                    let _ = std::fs::remove_file(entry.path());
                }
            }
        }
    }
}
