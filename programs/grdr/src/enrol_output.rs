// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
//! What `grdr join`, `grdr leave` and `grdr protect` print.

use std::process::ExitCode;

use grdr_model::enrolment::DeviceLifecycleState;

use crate::cli_contract::{CliErrorDetail, emit_json_error};
use crate::cli_term::ExitStatusCode;
use crate::enrol::EnrolCliError;

const CODE_ENROL_INVALID: &str = "GRDR-ENROL-0001";
const CODE_ENROL_PROTECT_NO_SOURCE: &str = "GRDR-ENROL-0006";
const CODE_ENROL_PROTECT_VERIFY: &str = "GRDR-ENROL-0007";
const CODE_ENROL_PROTECT_ACTIVATE: &str = "GRDR-ENROL-0008";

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
    } else {
        println!("{kind}: {:?}", state);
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
        EnrolCliError::Invalid(_) | EnrolCliError::Io { .. } => (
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
                code: "GRDR-ENROL-0007",
                detail: "isolated blocked".to_owned(),
            });
        assert_eq!(refused_status, ExitStatusCode::Refused);
        assert_eq!(refused_detail.code, "GRDR-ENROL-0007");
        assert_eq!(refused_detail.class, "PERMISSION_DENIED");

        let (unreach_status, unreach_detail) =
            classify_enrol_error(&EnrolCliError::ProtectUnreachable {
                code: "GRDR-ENROL-0008",
                detail: "daemon unreachable".to_owned(),
            });
        assert_eq!(unreach_status, ExitStatusCode::Unreachable);
        assert_eq!(unreach_detail.code, "GRDR-ENROL-0008");
        assert_eq!(unreach_detail.class, "UNAVAILABLE");

        let (no_src_status, no_src_detail) =
            classify_enrol_error(&EnrolCliError::ProtectSourceUnavailable("none".to_owned()));
        assert_eq!(no_src_status, ExitStatusCode::NegativeAnswer);
        assert_eq!(no_src_detail.code, "GRDR-ENROL-0006");
    }
}
