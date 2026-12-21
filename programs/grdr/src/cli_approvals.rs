// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::process::{Command, ExitCode, Stdio};

use clap::Subcommand;
use grdr_model::{ApprovalState, LocalApproval, RequesterContainment};
use grdr_wire::messages::{
    AnswerApprovalFrame, ApprovalAnswer, GetApprovalFrame, LocalCommandKind,
};
use grdr_wire::peer_auth::Profile;

use crate::cli_contract::{CliErrorDetail, emit_json_success};
use crate::cli_inspect::OutputFlags;
use crate::cli_term::ExitStatusCode;

#[derive(Debug, Subcommand)]
pub enum ApprovalsCommand {
    /// List approval requests waiting for a decision.
    List {
        #[command(flatten)]
        output: OutputFlags,
    },
    /// Show an approval request and its state.
    Show {
        id: String,
        #[command(flatten)]
        output: OutputFlags,
    },
    /// Deny a waiting approval request.
    Deny {
        id: String,
        #[command(flatten)]
        output: OutputFlags,
    },
    /// Open the native confirmation surface for a waiting approval request.
    Approve {
        id: String,
        #[command(flatten)]
        output: OutputFlags,
    },
}

impl ApprovalsCommand {
    pub(crate) const fn verb(&self) -> &'static str {
        match self {
            Self::List { .. } => "list",
            Self::Show { .. } => "show",
            Self::Deny { .. } => "deny",
            Self::Approve { .. } => "approve",
        }
    }
}

pub fn handle_approvals(cmd: ApprovalsCommand) -> ExitCode {
    match cmd {
        ApprovalsCommand::List { output } => {
            let waiting: Vec<LocalApproval> =
                match approval_ipc(LocalCommandKind::ListApprovals, Vec::new()) {
                    Ok(waiting) => waiting,
                    Err(error) => {
                        return approval_error(
                            "approvals.list",
                            output.json,
                            &error,
                            ExitStatusCode::Unreachable,
                        );
                    }
                };
            if output.json {
                return emit_json_success("approvals.list", waiting, None, ExitStatusCode::Success);
            }
            if waiting.is_empty() {
                println!("No pending approvals.");
            }
            for approval in &waiting {
                print_approval(approval);
            }
            ExitCode::SUCCESS
        }
        ApprovalsCommand::Show { id, output } => {
            finish_approval("approvals.show", output.json, lookup_approval(id))
        }
        ApprovalsCommand::Deny { id, output } => finish_approval(
            "approvals.deny",
            output.json,
            approval_ipc(
                LocalCommandKind::AnswerApproval,
                AnswerApprovalFrame::request_payload(id, ApprovalAnswer::Deny),
            ),
        ),
        ApprovalsCommand::Approve { id, output } => launch_approval(id, output.json),
    }
}

fn approval_ipc<T: serde::de::DeserializeOwned>(
    kind: LocalCommandKind,
    payload: Vec<u8>,
) -> Result<T, String> {
    let profile = match crate::cli_term::detect_install_profile() {
        grdr_model::InstallProfile::Protected => Profile::Protected,
        _ => Profile::User,
    };
    let (_, timeout) = crate::brand::ipc_budget_ms()?;
    let reply = crate::status::query_local_command(kind, "", payload, profile, None, timeout)
        .map_err(crate::brand::IpcCallError::into_message)?;
    if !reply.ok {
        return Err(format!("{}: {}", reply.error_code, reply.message));
    }
    serde_json::from_slice(&reply.payload).map_err(|e| e.to_string())
}

fn lookup_approval(id: String) -> Result<LocalApproval, String> {
    approval_ipc(
        LocalCommandKind::GetApproval,
        GetApprovalFrame::request_payload(id),
    )
}

fn print_approval(approval: &LocalApproval) {
    let request = &approval.request;
    let status = match &request.state {
        ApprovalState::Pending { expires_at } => format!("waiting until {expires_at}"),
        ApprovalState::Approved { .. } => "approved".to_owned(),
        ApprovalState::Denied { .. } => "denied".to_owned(),
        ApprovalState::Expired { .. } => "expired".to_owned(),
    };
    let origin = if approval.requested_by == RequesterContainment::Contained {
        format!(
            "  [{}]",
            grdr_strings::lookup(
                grdr_strings::Locale::EnUs,
                grdr_strings::MessageKey::CommonApprovalSandboxedLabel,
            )
        )
    } else {
        String::new()
    };
    println!(
        "{}  {}  {}{origin}  \"{}\"  {}",
        request.id,
        status,
        grdr_wire::approval_frames::grade_name(request.required_grade),
        grdr_strings::sanitize_untrusted_text(&request.target),
        grdr_strings::sanitize_untrusted_text(&request.rule_title)
    );
}

fn approval_error(
    kind: &'static str,
    json: bool,
    message: &str,
    status: ExitStatusCode,
) -> ExitCode {
    crate::cli_ops::emit_cli_err(
        kind,
        CliErrorDetail {
            code: "GRDR-CLI-0001",
            reason: "APPROVAL_COMMAND_FAILED",
            class: "APPROVAL",
            message: message.to_owned(),
            message_id: "APPROVAL_COMMAND_FAILED",
            fix: "Check the request with grdr approvals show.",
        },
        status,
        json,
    )
}

fn finish_approval(
    kind: &'static str,
    json: bool,
    result: Result<LocalApproval, String>,
) -> ExitCode {
    let approval = match result {
        Ok(approval) => approval,
        Err(error) => return approval_error(kind, json, &error, ExitStatusCode::Refused),
    };
    let status = if kind == "approvals.approve"
        && !matches!(approval.request.state, ApprovalState::Approved { .. })
    {
        ExitStatusCode::NegativeAnswer
    } else {
        ExitStatusCode::Success
    };
    if json {
        return emit_json_success(kind, approval, None, status);
    }
    print_approval(&approval);
    status.into_exit_code()
}

fn launch_approval(id: String, json: bool) -> ExitCode {
    const KIND: &str = "approvals.approve";
    if id.trim().is_empty()
        || id.trim() != id
        || id.starts_with('-')
        || id.chars().any(char::is_control)
    {
        return approval_error(
            KIND,
            json,
            "Invalid approval request identifier.",
            ExitStatusCode::Usage,
        );
    }
    if crate::lineage::caller_in_agent_lineage() {
        return approval_error(
            KIND,
            json,
            "Agent callers cannot approve waiting actions.",
            ExitStatusCode::Refused,
        );
    }
    let bin = match crate::cli_term::resolve_sibling_binary("grdr-approve") {
        Ok(path) => path,
        Err(error) => {
            return approval_error(KIND, json, &error.to_string(), ExitStatusCode::Unreachable);
        }
    };
    let mut prompt = Command::new(bin);
    prompt.args(["--request", &id]);
    prompt.stdout(Stdio::null());
    match prompt.status() {
        Ok(status) if status.success() || status.code() == Some(1) => {
            finish_approval(KIND, json, lookup_approval(id))
        }
        Ok(_) => approval_error(
            KIND,
            json,
            "The approval prompt could not answer this request.",
            ExitStatusCode::Refused,
        ),
        Err(err) => approval_error(KIND, json, &err.to_string(), ExitStatusCode::Unreachable),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn approvals_approve_rejects_leading_hyphen_identifier() {
        let code = handle_approvals(ApprovalsCommand::Approve {
            id: "--evil-flag".to_owned(),
            output: OutputFlags {
                json: true,
                plain: false,
            },
        });
        assert_eq!(code, ExitStatusCode::Usage.into_exit_code());
        let plain_refusal = handle_approvals(ApprovalsCommand::Approve {
            id: "--evil-flag".to_owned(),
            output: OutputFlags {
                json: false,
                plain: true,
            },
        });
        assert_eq!(plain_refusal, ExitStatusCode::Usage.into_exit_code());
    }
}
