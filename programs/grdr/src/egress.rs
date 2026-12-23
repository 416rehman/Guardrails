// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
//! Configuration-driven egress allow-list inspection (`grdr egress` and `grdr server egress`, `D-48`, `P16`).

use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Args, ValueEnum};
use grdr_wire::install_settings::InstallEndpoints;
use serde::{Deserialize, Serialize};

use crate::egress_config::resolve_cli_egress_options;
use crate::egress_host::host_matches_allow_patterns;
pub use crate::egress_host::{parse_endpoint_host_port, unwrap_embedded_ipv4};
use crate::enrol::load_enrolment_summary;

pub const CODE_CFG_ISOLATED_EGRESS_REJECTED: &str = "GRDR-CFG-0020";
pub const CODE_CFG_MALFORMED_DESTINATION: &str = "GRDR-CFG-0021";

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NetworkMode {
    Standard,
    Isolated,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EgressComponent {
    Endpoint,
    Server,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EgressPurpose {
    Uplink,
    Update,
    MirrorUpstream,
    ExportSink,
    Idp,
    Notify,
    Docs,
    Status,
    Enrol,
    Telemetry,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EgressDestination {
    pub destination: String,
    pub port: u16,
    pub purpose: EgressPurpose,
    pub config_key: String,
    pub component: EgressComponent,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EgressReport {
    #[serde(rename = "apiVersion")]
    pub api_version: String,
    #[serde(rename = "type")]
    pub kind: String,
    pub component: EgressComponent,
    pub network_mode: NetworkMode,
    pub isolated: bool,
    pub allow_patterns: Vec<String>,
    pub destinations: Vec<EgressDestination>,
}

#[derive(Debug, Clone)]
pub struct EgressEvalOptions {
    pub component: EgressComponent,
    pub network_mode: NetworkMode,
    pub state_dir: Option<PathBuf>,
    pub allow_patterns: Vec<String>,
    pub mirrors: Vec<String>,
    pub update_sources: Vec<String>,
    pub endpoints: InstallEndpoints,
    pub server_origin: Option<String>,
    pub export_sinks: Vec<String>,
    pub updates_enabled: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum UpdatesPolicyArg {
    Enabled,
    Disabled,
}

#[derive(Debug, Clone, Default, Args)]
pub struct EgressCliArgs {
    #[arg(long, value_enum)]
    pub network_mode: Option<NetworkMode>,
    #[arg(long, default_value_t = false)]
    pub isolated: bool,
    #[arg(long)]
    pub state_dir: Option<PathBuf>,
    #[arg(long = "allow")]
    pub allow: Vec<String>,
    #[arg(long = "mirror")]
    pub mirrors: Vec<String>,
    #[arg(long = "update-source")]
    pub update_sources: Vec<String>,
    #[arg(long)]
    pub server: Option<String>,
    #[arg(long = "sink")]
    pub sinks: Vec<String>,
    #[arg(long, value_enum)]
    pub updates: Option<UpdatesPolicyArg>,
    #[arg(long, default_value_t = false)]
    pub json: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum EgressError {
    #[error(
        "{CODE_CFG_ISOLATED_EGRESS_REJECTED}: configured destination `{destination}` ({config_key}) is outside isolated network.allow"
    )]
    OutsideIsolatedAllowList {
        destination: String,
        config_key: String,
    },
    #[error("{CODE_CFG_MALFORMED_DESTINATION}: malformed destination `{0}`")]
    MalformedDestination(String),
}

impl EgressError {
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::OutsideIsolatedAllowList { .. } => CODE_CFG_ISOLATED_EGRESS_REJECTED,
            Self::MalformedDestination(_) => CODE_CFG_MALFORMED_DESTINATION,
        }
    }
}

pub fn handle_egress_args(args: EgressCliArgs) -> ExitCode {
    let json = args.json;
    match resolve_cli_egress_options(args) {
        Ok(opts) => run_egress_command(&opts, json),
        Err(err) => print_egress_error(&err, json),
    }
}

pub fn run_egress_command(opts: &EgressEvalOptions, json: bool) -> ExitCode {
    match evaluate_egress(opts) {
        Ok(report) => {
            if json {
                match serde_json::to_string_pretty(&report) {
                    Ok(rendered) => println!("{rendered}"),
                    Err(err) => {
                        eprintln!("Failed serializing egress allow-list: {err}");
                        return ExitCode::FAILURE;
                    }
                }
            } else {
                println!(
                    "Guardrails ADR {:?} egress (mode={:?}, allow_patterns={}, destinations={})",
                    report.component,
                    report.network_mode,
                    report.allow_patterns.len(),
                    report.destinations.len()
                );
                if report.destinations.is_empty() {
                    println!("  (no outbound destinations configured)");
                } else {
                    for entry in &report.destinations {
                        println!(
                            "  - {}:{} purpose={:?} key={} component={:?}",
                            entry.destination,
                            entry.port,
                            entry.purpose,
                            entry.config_key,
                            entry.component
                        );
                    }
                }
            }
            ExitCode::SUCCESS
        }
        Err(err) => print_egress_error(&err, json),
    }
}

fn print_egress_error(err: &EgressError, json: bool) -> ExitCode {
    if json {
        let err_doc = serde_json::json!({
            "apiVersion": "grdr.cli.v1alpha1",
            "type": "egress.error",
            "error_code": err.code(),
            "message": err.to_string(),
        });
        println!("{err_doc}");
    } else {
        eprintln!("{err}");
    }
    ExitCode::FAILURE
}

pub fn evaluate_egress(opts: &EgressEvalOptions) -> Result<EgressReport, EgressError> {
    let mut allow_patterns: Vec<String> = opts
        .allow_patterns
        .iter()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .collect();
    allow_patterns.sort();
    allow_patterns.dedup();

    let mut destinations = Vec::new();
    let enrolled_server = opts
        .server_origin
        .clone()
        .or_else(|| load_enrolment_summary(opts.state_dir.as_deref()));

    if let Some(origin) = enrolled_server {
        let (host, port) = parse_endpoint_host_port(&origin)?;
        check_destination_allowed(
            opts.network_mode,
            &allow_patterns,
            &host,
            "enrolment.server_url",
        )?;
        destinations.push(EgressDestination {
            destination: host,
            port,
            purpose: EgressPurpose::Uplink,
            config_key: "enrolment.server_url".into(),
            component: opts.component,
        });
    }

    if opts.network_mode != NetworkMode::Isolated && opts.updates_enabled {
        for source in &opts.update_sources {
            let (host, port) = parse_endpoint_host_port(source)?;
            destinations.push(EgressDestination {
                destination: host,
                port,
                purpose: EgressPurpose::Update,
                config_key: "updates.sources".into(),
                component: opts.component,
            });
        }
    } else if opts.network_mode == NetworkMode::Isolated && !opts.update_sources.is_empty() {
        for source in &opts.update_sources {
            let (host, port) = parse_endpoint_host_port(source)?;
            check_destination_allowed(
                opts.network_mode,
                &allow_patterns,
                &host,
                "updates.sources",
            )?;
            destinations.push(EgressDestination {
                destination: host,
                port,
                purpose: EgressPurpose::Update,
                config_key: "updates.sources".into(),
                component: opts.component,
            });
        }
    }

    for (purpose, config_key, maybe_origin) in [
        (
            EgressPurpose::Docs,
            "endpoints.docs_origin",
            opts.endpoints.docs_origin.as_deref(),
        ),
        (
            EgressPurpose::Status,
            "endpoints.status_origin",
            opts.endpoints.status_origin.as_deref(),
        ),
        (
            EgressPurpose::Enrol,
            "endpoints.enrol_origin",
            opts.endpoints.enrol_origin.as_deref(),
        ),
        (
            EgressPurpose::Telemetry,
            "endpoints.telemetry_origin",
            opts.endpoints.telemetry_origin.as_deref(),
        ),
    ] {
        if let Some(origin) = maybe_origin {
            let (host, port) = parse_endpoint_host_port(origin)?;
            check_destination_allowed(opts.network_mode, &allow_patterns, &host, config_key)?;
            destinations.push(EgressDestination {
                destination: host,
                port,
                purpose,
                config_key: config_key.into(),
                component: opts.component,
            });
        }
    }

    for mirror in &opts.mirrors {
        let (host, port) = parse_endpoint_host_port(mirror)?;
        check_destination_allowed(opts.network_mode, &allow_patterns, &host, "updates.mirrors")?;
        destinations.push(EgressDestination {
            destination: host,
            port,
            purpose: EgressPurpose::MirrorUpstream,
            config_key: "updates.mirrors".into(),
            component: opts.component,
        });
    }

    for sink in &opts.export_sinks {
        let (host, port) = parse_endpoint_host_port(sink)?;
        check_destination_allowed(opts.network_mode, &allow_patterns, &host, "export.sinks")?;
        destinations.push(EgressDestination {
            destination: host,
            port,
            purpose: EgressPurpose::ExportSink,
            config_key: "export.sinks".into(),
            component: opts.component,
        });
    }

    let kind = match opts.component {
        EgressComponent::Endpoint => "egress.allowlist".to_owned(),
        EgressComponent::Server => "server.egress.allowlist".to_owned(),
    };

    Ok(EgressReport {
        api_version: "grdr.cli.v1alpha1".into(),
        kind,
        component: opts.component,
        network_mode: opts.network_mode,
        isolated: opts.network_mode == NetworkMode::Isolated,
        allow_patterns,
        destinations,
    })
}

pub fn check_destination_allowed(
    mode: NetworkMode,
    allow_patterns: &[String],
    host: &str,
    config_key: &str,
) -> Result<(), EgressError> {
    if mode != NetworkMode::Isolated {
        return Ok(());
    }
    if host_matches_allow_patterns(host, allow_patterns) {
        return Ok(());
    }
    Err(EgressError::OutsideIsolatedAllowList {
        destination: host.to_owned(),
        config_key: config_key.to_owned(),
    })
}

#[cfg(test)]
#[path = "egress_tests.rs"]
mod tests;
