// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
//! What `grdr join`, `grdr leave` and `grdr protect` print.

use std::process::ExitCode;

use grdr_model::enrolment::DeviceLifecycleState;

use crate::enrol::EnrolCliError;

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
