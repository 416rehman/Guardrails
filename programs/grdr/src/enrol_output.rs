// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
//! What `grdr join`, `grdr leave` and `grdr protect` print.

use std::process::ExitCode;

use grdr_model::enrolment::DeviceLifecycleState;

use crate::enrol::EnrolCliError;
use crate::enrol_join::{JoinOutcome, Joined};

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
    if json {
        println!(
            "{}",
            serde_json::json!({
                "apiVersion": "grdr.cli.v1alpha1",
                "type": format!("{kind}.error"),
                "error": err.to_string(),
            })
        );
    } else {
        eprintln!("{err}");
    }
    ExitCode::FAILURE
}
