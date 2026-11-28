// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::process::ExitCode;

use grdr_model::InstallProfile;
use serde::Serialize;

use crate::cli_term::{CallerOrigin, ExitStatusCode, detect_caller_origin, detect_install_profile};

pub const CLI_API_VERSION: &str = "grdr.cli.v1alpha1";

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CliMeta {
    pub context: String,
    pub profile: &'static str,
    pub agent_caller: bool,
    pub daemon_version: String,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CliErrorDetail {
    pub code: &'static str,
    pub reason: &'static str,
    pub class: &'static str,
    pub message: String,
    pub message_id: &'static str,
    pub fix: &'static str,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CliEnvelope<T: Serialize> {
    pub api_version: &'static str,
    #[serde(rename = "type")]
    pub command_type: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data: Option<T>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<CliErrorDetail>,
    pub meta: CliMeta,
}

#[must_use]
pub fn current_meta(context: Option<&str>) -> CliMeta {
    let profile = match detect_install_profile() {
        InstallProfile::Protected => "protected",
        InstallProfile::User => "user",
    };
    CliMeta {
        context: context.unwrap_or("local").to_owned(),
        profile,
        agent_caller: detect_caller_origin() == CallerOrigin::AgentLineage,
        daemon_version: env!("CARGO_PKG_VERSION").to_owned(),
    }
}

pub fn emit_json_success<T: Serialize>(
    command_type: &str,
    data: T,
    context: Option<&str>,
    exit_status: ExitStatusCode,
) -> ExitCode {
    let env = CliEnvelope {
        api_version: CLI_API_VERSION,
        command_type: command_type.to_owned(),
        data: Some(data),
        error: None,
        meta: current_meta(context),
    };
    match serde_json::to_string_pretty(&env) {
        Ok(text) => {
            println!("{text}");
            exit_status.into_exit_code()
        }
        Err(err) => {
            eprintln!("GRDR-CLI-0004: failed serializing CLI envelope: {err}");
            ExitStatusCode::Usage.into_exit_code()
        }
    }
}

pub fn emit_json_error(
    command_type: &str,
    detail: CliErrorDetail,
    context: Option<&str>,
    exit_status: ExitStatusCode,
) -> ExitCode {
    let code = detail.code;
    let empty: Option<()> = None;
    let env = CliEnvelope {
        api_version: CLI_API_VERSION,
        command_type: command_type.to_owned(),
        data: empty,
        error: Some(detail),
        meta: current_meta(context),
    };
    match serde_json::to_string_pretty(&env) {
        Ok(text) => println!("{text}"),
        Err(err) => eprintln!("{code}: {err}"),
    }
    exit_status.into_exit_code()
}
