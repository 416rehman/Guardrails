// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
//! What `grdr join`, `grdr leave` and `grdr protect` print.

use std::process::ExitCode;

use grdr_model::enrolment::DeviceLifecycleState;

use crate::cli_contract::{CliErrorDetail, emit_json_error};
use crate::cli_term::ExitStatusCode;
use crate::enrol::{
    CODE_ENROL_PROTECT_ACTIVATE, CODE_ENROL_PROTECT_NO_SOURCE, CODE_ENROL_PROTECT_VERIFY,
    CODE_ENROL_SERVICE_UNREACHABLE, EnrolCliError,
};
use crate::enrol_join::{JoinOutcome, Joined};

const CODE_ENROL_INVALID: &str = "GRDR-ENROL-0001";

pub(crate) fn print_joined(joined: &Joined, json: bool) -> ExitCode {
    if json {
        println!(
            "{}",
            serde_json::json!({
                "apiVersion": "grdr.cli.v1alpha1",
                "type": "enrol.join",
                "joined": joined,
            })
        );
    } else {
        match joined.outcome {
            JoinOutcome::Joined => println!(
                "Joined {} ({}). This machine now reports to that server.",
                joined.server_url, joined.server_org_id
            ),
            JoinOutcome::WaitingForApproval => println!(
                "Joined {} ({}). An administrator approves this machine before organisation rules apply; `grdr status` shows when.",
                joined.server_url, joined.server_org_id
            ),
        }
    }
    ExitCode::SUCCESS
}

pub(crate) fn print_lifecycle_output(
    kind: &str,
    state: &DeviceLifecycleState,
    json: bool,
) -> ExitCode {
    if json {
        println!(
            "{}",
            serde_json::json!({
                "apiVersion": "grdr.cli.v1alpha1",
                "type": kind,
                "lifecycle": state,
            })
        );
    } else if let DeviceLifecycleState::Enrolled {
        server_url,
        server_org_id,
        ..
    } = state
    {
        println!("{kind}: {server_url} ({server_org_id})");
    } else if let DeviceLifecycleState::Enrolling { server_url, .. } = state {
        println!("{kind}: still joining {server_url}");
    } else {
        println!("This machine is standalone. It no longer reports to a server.");
    }
    ExitCode::SUCCESS
}

pub(crate) fn print_enrol_error(kind: &str, err: &EnrolCliError, json: bool) -> ExitCode {
    let (status, detail) = classify_enrol_error(err);
    if json {
        return emit_json_error(kind, detail, None, status);
    }
    eprintln!("{err}");
    ExitCode::from(status as u8)
}

fn classify_enrol_error(err: &EnrolCliError) -> (ExitStatusCode, CliErrorDetail) {
    let msg = err.to_string();
    match err {
        EnrolCliError::Invalid(_) => (
            ExitStatusCode::Usage,
            CliErrorDetail {
                code: CODE_ENROL_INVALID,
                reason: "INVALID_ARGUMENTS",
                class: "INVALID_ARGUMENT",
                message: msg,
                message_id: "INVALID_ARGUMENTS",
                fix: "Check the CLI arguments, paths, and options with `--help`.",
            },
        ),
        EnrolCliError::Io { denied, .. } => {
            if *denied {
                (
                    ExitStatusCode::Refused,
                    CliErrorDetail {
                        code: CODE_ENROL_INVALID,
                        reason: "PERMISSION_DENIED",
                        class: "PERMISSION_DENIED",
                        message: msg,
                        message_id: "PERMISSION_DENIED",
                        fix: "Verify permissions on the target state directory and files.",
                    },
                )
            } else {
                (
                    ExitStatusCode::NegativeAnswer,
                    CliErrorDetail {
                        code: CODE_ENROL_INVALID,
                        reason: "IO_ERROR",
                        class: "IO_ERROR",
                        message: msg,
                        message_id: "IO_ERROR",
                        fix: "Check filesystem paths, permissions, and available disk space.",
                    },
                )
            }
        }
        EnrolCliError::ProtectSourceUnavailable(_) => (
            ExitStatusCode::NegativeAnswer,
            CliErrorDetail {
                code: CODE_ENROL_PROTECT_NO_SOURCE,
                reason: "PROTECT_SOURCE_UNAVAILABLE",
                class: "NOT_FOUND",
                message: msg,
                message_id: "PROTECT_SOURCE_UNAVAILABLE",
                fix: "Pass `--package <file>`, `--from <dir|bundle>`, or configure `[updates] sources` in `install.toml`.",
            },
        ),
        EnrolCliError::ProtectVerificationFailed(_) => (
            ExitStatusCode::NegativeAnswer,
            CliErrorDetail {
                code: CODE_ENROL_PROTECT_VERIFY,
                reason: "PROTECT_VERIFICATION_FAILED",
                class: "VERIFICATION_FAILED",
                message: msg,
                message_id: "PROTECT_VERIFICATION_FAILED",
                fix: "Check the package signature, TUF root fingerprint, and OS package target.",
            },
        ),
        EnrolCliError::ProtectActivationFailed(_) => (
            ExitStatusCode::NegativeAnswer,
            CliErrorDetail {
                code: CODE_ENROL_PROTECT_ACTIVATE,
                reason: "PROTECT_ACTIVATION_FAILED",
                class: "FAILED_PRECONDITION",
                message: msg,
                message_id: "PROTECT_ACTIVATION_FAILED",
                fix: "Inspect installation logs and run `grdr doctor --profile protected`.",
            },
        ),
        EnrolCliError::ProtectRefused { code, .. } => (
            ExitStatusCode::Refused,
            CliErrorDetail {
                code,
                reason: "PROTECT_REFUSED",
                class: "PERMISSION_DENIED",
                message: msg,
                message_id: "PROTECT_REFUSED",
                fix: "Run with administrator privileges or allow the destination in `[network]`.",
            },
        ),
        EnrolCliError::ProtectUnreachable { code, .. } => (
            ExitStatusCode::Unreachable,
            CliErrorDetail {
                code,
                reason: "PROTECT_UNREACHABLE",
                class: "UNAVAILABLE",
                message: msg,
                message_id: "PROTECT_UNREACHABLE",
                fix: "Ensure the update mirror or Protected local daemon endpoint is reachable.",
            },
        ),
        EnrolCliError::Service(text) => classify_service_error(text, msg),
        EnrolCliError::ServiceUnreachable(_) => (
            ExitStatusCode::Unreachable,
            CliErrorDetail {
                code: CODE_ENROL_SERVICE_UNREACHABLE,
                reason: "SERVICE_UNREACHABLE",
                class: "UNAVAILABLE",
                message: msg,
                message_id: "SERVICE_UNREACHABLE",
                fix: "Start the daemon and run `grdr doctor` to verify its status.",
            },
        ),
        EnrolCliError::Egress(egress_err) => match egress_err {
            crate::egress::EgressError::OutsideIsolatedAllowList { .. } => (
                ExitStatusCode::Refused,
                CliErrorDetail {
                    code: crate::egress::CODE_CFG_ISOLATED_EGRESS_REJECTED,
                    reason: "EGRESS_POLICY_BLOCKED",
                    class: "POLICY_REFUSED",
                    message: msg,
                    message_id: "EGRESS_POLICY_BLOCKED",
                    fix: "Allow the destination under `[network] allow` or `--allow` in isolated mode.",
                },
            ),
            crate::egress::EgressError::MalformedDestination(_) => (
                ExitStatusCode::Usage,
                CliErrorDetail {
                    code: "GRDR-CFG-0021",
                    reason: "INVALID_ENDPOINT",
                    class: "INVALID_ARGUMENT",
                    message: msg,
                    message_id: "INVALID_ENDPOINT",
                    fix: "Use a valid hostname or URL endpoint.",
                },
            ),
        },
    }
}

fn classify_service_error(text: &str, msg: String) -> (ExitStatusCode, CliErrorDetail) {
    if text.starts_with("GRDR-ENROL-0006") {
        (
            ExitStatusCode::Refused,
            CliErrorDetail {
                code: "GRDR-ENROL-0006",
                reason: "SERVICE_REFUSED",
                class: "PERMISSION_DENIED",
                message: msg,
                message_id: "SERVICE_REFUSED",
                fix: "Verify the enrolment key or server admission and retry.",
            },
        )
    } else if text.starts_with("GRDR-ENROL-0009") {
        (
            ExitStatusCode::NegativeAnswer,
            CliErrorDetail {
                code: "GRDR-ENROL-0009",
                reason: "ALREADY_ENROLLED",
                class: "FAILED_PRECONDITION",
                message: msg,
                message_id: "ALREADY_ENROLLED",
                fix: "Run `grdr status` or `grdr leave` before enrolling again.",
            },
        )
    } else if text.starts_with("GRDR-ENROL-0002") {
        (
            ExitStatusCode::NegativeAnswer,
            CliErrorDetail {
                code: "GRDR-ENROL-0002",
                reason: "ENROLMENT_CREDENTIAL_FAILED",
                class: "FAILED_PRECONDITION",
                message: msg,
                message_id: "ENROLMENT_CREDENTIAL_FAILED",
                fix: "Check the enrolment credential or server fingerprint and retry.",
            },
        )
    } else if text.starts_with("GRDR-ENROL-0007") {
        (
            ExitStatusCode::Unreachable,
            CliErrorDetail {
                code: "GRDR-ENROL-0007",
                reason: "SERVICE_UNREACHABLE",
                class: "UNAVAILABLE",
                message: msg,
                message_id: "SERVICE_UNREACHABLE",
                fix: "Start the daemon and run `grdr doctor` to verify its status.",
            },
        )
    } else {
        (
            ExitStatusCode::NegativeAnswer,
            CliErrorDetail {
                code: "GRDR-ENROL-0007",
                reason: "SERVICE_ERROR",
                class: "INTERNAL",
                message: msg,
                message_id: "SERVICE_ERROR",
                fix: "Check the daemon logs and run `grdr doctor`.",
            },
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maps_enrol_cli_errors_to_cli_toml_exit_codes_and_codes() {
        let (usage_status, usage_detail) =
            classify_enrol_error(&EnrolCliError::Invalid("conflict".to_owned()));
        assert_eq!(usage_status, ExitStatusCode::Usage);
        assert_eq!(usage_detail.code, "GRDR-ENROL-0001");
        assert_eq!(usage_detail.class, "INVALID_ARGUMENT");

        let (refused_status, refused_detail) =
            classify_enrol_error(&EnrolCliError::ProtectRefused {
                code: "GRDR-ENROL-0012",
                detail: "isolated blocked".to_owned(),
            });
        assert_eq!(refused_status, ExitStatusCode::Refused);
        assert_eq!(refused_detail.code, "GRDR-ENROL-0012");
        assert_eq!(refused_detail.class, "PERMISSION_DENIED");

        let (unreach_status, unreach_detail) =
            classify_enrol_error(&EnrolCliError::ProtectUnreachable {
                code: "GRDR-ENROL-0013",
                detail: "daemon unreachable".to_owned(),
            });
        assert_eq!(unreach_status, ExitStatusCode::Unreachable);
        assert_eq!(unreach_detail.code, "GRDR-ENROL-0013");
        assert_eq!(unreach_detail.class, "UNAVAILABLE");

        let (no_src_status, no_src_detail) =
            classify_enrol_error(&EnrolCliError::ProtectSourceUnavailable("none".to_owned()));
        assert_eq!(no_src_status, ExitStatusCode::NegativeAnswer);
        assert_eq!(no_src_detail.code, "GRDR-ENROL-0011");

        let (io_status, io_detail) = classify_enrol_error(&EnrolCliError::Io {
            path: "/var/lib/grdr/state".to_owned(),
            detail: "disk full".to_owned(),
            denied: false,
        });
        assert_eq!(io_status, ExitStatusCode::NegativeAnswer);
        assert_eq!(io_detail.code, "GRDR-ENROL-0001");
        assert_eq!(io_detail.reason, "IO_ERROR");

        let (perm_status, perm_detail) = classify_enrol_error(&EnrolCliError::Io {
            path: "/var/lib/grdr/state".to_owned(),
            detail: "localized refusal text".to_owned(),
            denied: true,
        });
        assert_eq!(perm_status, ExitStatusCode::Refused);
        assert_eq!(perm_detail.reason, "PERMISSION_DENIED");

        let (unreach_status, unreach_detail) = classify_enrol_error(
            &EnrolCliError::ServiceUnreachable("the service is not reachable".to_owned()),
        );
        assert_eq!(unreach_status, ExitStatusCode::Unreachable);
        assert_eq!(unreach_detail.code, CODE_ENROL_SERVICE_UNREACHABLE);

        let (other_status, other_detail) = classify_enrol_error(&EnrolCliError::Service(
            "the daemon says this is not reachable from here".to_owned(),
        ));
        assert_eq!(other_status, ExitStatusCode::NegativeAnswer);
        assert_eq!(other_detail.reason, "SERVICE_ERROR");
    }
}
