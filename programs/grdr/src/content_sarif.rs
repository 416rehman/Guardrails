// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! SARIF 2.1.0 serialization for `grdr content lint` and `grdr content test`.

use std::collections::BTreeMap;
use std::path::Path;
use std::process::ExitCode;

use serde::Serialize;
use url::Url;

use grdr_core::detect::fixtures::FixtureSuiteReport;
use grdr_core::detect::pack_lint::{CheckStatus, ContentLintReport};

use crate::cli_term::ExitStatusCode;

const SARIF_SCHEMA: &str = "https://json.schemastore.org/sarif-2.1.0.json";
const SARIF_VERSION: &str = "2.1.0";
const SARIF_TOOL_NAME: &str = "grdr-content";

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifDocument<'a> {
    #[serde(rename = "$schema")]
    schema: &'static str,
    version: &'static str,
    runs: Vec<SarifRun<'a>>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifRun<'a> {
    tool: SarifTool<'a>,
    invocations: Vec<SarifInvocation>,
    results: Vec<SarifResult>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifTool<'a> {
    driver: SarifDriver<'a>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifDriver<'a> {
    name: &'a str,
    semantic_version: &'a str,
    rules: Vec<SarifRuleDescriptor>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifRuleDescriptor {
    id: String,
    name: String,
    short_description: SarifMessage,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifInvocation {
    execution_successful: bool,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    tool_configuration_notifications: Vec<SarifNotification>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    tool_execution_notifications: Vec<SarifNotification>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifNotification {
    descriptor: SarifDescriptorRef,
    level: &'static str,
    message: SarifMessage,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifDescriptorRef {
    id: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifResult {
    rule_id: String,
    level: &'static str,
    message: SarifMessage,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    locations: Vec<SarifLocation>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifMessage {
    text: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifLocation {
    physical_location: SarifPhysicalLocation,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifPhysicalLocation {
    artifact_location: SarifArtifactLocation,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifArtifactLocation {
    uri: String,
}

pub(crate) fn emit_lint_sarif(report: &ContentLintReport, status: ExitStatusCode) -> ExitCode {
    emit_sarif_doc(&build_lint_sarif(report), status)
}

pub(crate) fn emit_test_sarif(report: &FixtureSuiteReport, status: ExitStatusCode) -> ExitCode {
    emit_sarif_doc(&build_test_sarif(report), status)
}

/// A run that could not complete: one `toolExecutionNotification` carries the error code and message.
pub(crate) fn emit_error_sarif(code: &str, message: &str, status: ExitStatusCode) -> ExitCode {
    let doc = SarifDocument {
        schema: SARIF_SCHEMA,
        version: SARIF_VERSION,
        runs: vec![SarifRun {
            tool: SarifTool {
                driver: SarifDriver {
                    name: SARIF_TOOL_NAME,
                    semantic_version: env!("CARGO_PKG_VERSION"),
                    rules: Vec::new(),
                },
            },
            invocations: vec![SarifInvocation {
                execution_successful: false,
                tool_configuration_notifications: Vec::new(),
                tool_execution_notifications: vec![SarifNotification {
                    descriptor: SarifDescriptorRef {
                        id: code.to_owned(),
                    },
                    level: "error",
                    message: SarifMessage {
                        text: message.to_owned(),
                    },
                }],
            }],
            results: Vec::new(),
        }],
    };
    emit_sarif_doc(&doc, status)
}

fn emit_sarif_doc(doc: &SarifDocument<'_>, status: ExitStatusCode) -> ExitCode {
    match serde_json::to_string_pretty(doc) {
        Ok(raw) => {
            println!("{raw}");
            status.into_exit_code()
        }
        Err(err) => {
            eprintln!("GRDR-CLI-0009: failed serializing SARIF output: {err}");
            ExitStatusCode::Usage.into_exit_code()
        }
    }
}

fn artifact_uri(raw: &str) -> String {
    let path = Path::new(raw);
    if path.is_absolute()
        && let Ok(url) = Url::from_file_path(path)
    {
        return url.into();
    }
    raw.replace('\\', "/")
}

fn build_lint_sarif(report: &ContentLintReport) -> SarifDocument<'static> {
    let mut rules_by_id: BTreeMap<String, SarifRuleDescriptor> = BTreeMap::new();
    for check in &report.checks {
        let id = format!("grdr.content.lint.{}", check.id);
        rules_by_id
            .entry(id.clone())
            .or_insert_with(|| SarifRuleDescriptor {
                id,
                name: check.id.clone(),
                short_description: SarifMessage {
                    text: check.name.clone(),
                },
            });
    }
    let notifications: Vec<SarifNotification> = report
        .checks
        .iter()
        .filter(|c| c.status == CheckStatus::NotRun)
        .map(|c| SarifNotification {
            descriptor: SarifDescriptorRef {
                id: format!("grdr.content.lint.{}", c.id),
            },
            level: "note",
            message: SarifMessage {
                text: format!(
                    "{}: not run ({})",
                    c.name,
                    c.reason.as_deref().unwrap_or("data unavailable")
                ),
            },
        })
        .collect();

    let results: Vec<SarifResult> = report
        .diagnostics
        .iter()
        .map(|d| {
            let locations = d
                .file
                .as_ref()
                .map(|uri| {
                    vec![SarifLocation {
                        physical_location: SarifPhysicalLocation {
                            artifact_location: SarifArtifactLocation {
                                uri: artifact_uri(uri),
                            },
                        },
                    }]
                })
                .unwrap_or_default();
            let text = match &d.rule_id {
                Some(r) => format!("[{r}] {}", d.message),
                None => d.message.clone(),
            };
            SarifResult {
                rule_id: format!("grdr.content.lint.{}", d.check),
                level: "error",
                message: SarifMessage { text },
                locations,
            }
        })
        .collect();

    SarifDocument {
        schema: SARIF_SCHEMA,
        version: SARIF_VERSION,
        runs: vec![SarifRun {
            tool: SarifTool {
                driver: SarifDriver {
                    name: SARIF_TOOL_NAME,
                    semantic_version: env!("CARGO_PKG_VERSION"),
                    rules: rules_by_id.into_values().collect(),
                },
            },
            invocations: vec![SarifInvocation {
                execution_successful: true,
                tool_configuration_notifications: notifications,
                tool_execution_notifications: Vec::new(),
            }],
            results,
        }],
    }
}

fn build_test_sarif(report: &FixtureSuiteReport) -> SarifDocument<'static> {
    let mut rules_by_id: BTreeMap<String, SarifRuleDescriptor> = BTreeMap::new();
    let mut results = Vec::new();

    for err in &report.rule_errors {
        let id = "grdr.content.test.rule-load".to_owned();
        rules_by_id
            .entry(id.clone())
            .or_insert_with(|| SarifRuleDescriptor {
                id: id.clone(),
                name: "rule-load".to_owned(),
                short_description: SarifMessage {
                    text: "Detection rule test reference or load validation".to_owned(),
                },
            });
        results.push(SarifResult {
            rule_id: id,
            level: "error",
            message: SarifMessage { text: err.clone() },
            locations: Vec::new(),
        });
    }
    for err in &report.concrete_errors {
        let id = "grdr.content.test.concrete-field".to_owned();
        rules_by_id
            .entry(id.clone())
            .or_insert_with(|| SarifRuleDescriptor {
                id: id.clone(),
                name: "concrete-field".to_owned(),
                short_description: SarifMessage {
                    text: "Positive fixture must supply concrete non-wildcard field values"
                        .to_owned(),
                },
            });
        results.push(SarifResult {
            rule_id: id,
            level: "error",
            message: SarifMessage {
                text: err.message.clone(),
            },
            locations: Vec::new(),
        });
    }
    for item in &report.results {
        if !item.passed {
            let id = format!("grdr.content.test.{}", item.rule_id);
            rules_by_id
                .entry(id.clone())
                .or_insert_with(|| SarifRuleDescriptor {
                    id: id.clone(),
                    name: item.rule_id.clone(),
                    short_description: SarifMessage {
                        text: format!("Detection fixture execution for {}", item.rule_id),
                    },
                });
            results.push(SarifResult {
                rule_id: id,
                level: "error",
                message: SarifMessage {
                    text: item
                        .detail
                        .clone()
                        .unwrap_or_else(|| format!("fixture `{}` failed", item.fixture_id)),
                },
                locations: vec![SarifLocation {
                    physical_location: SarifPhysicalLocation {
                        artifact_location: SarifArtifactLocation {
                            uri: artifact_uri(&item.source_file),
                        },
                    },
                }],
            });
        }
    }

    SarifDocument {
        schema: SARIF_SCHEMA,
        version: SARIF_VERSION,
        runs: vec![SarifRun {
            tool: SarifTool {
                driver: SarifDriver {
                    name: SARIF_TOOL_NAME,
                    semantic_version: env!("CARGO_PKG_VERSION"),
                    rules: rules_by_id.into_values().collect(),
                },
            },
            invocations: vec![SarifInvocation {
                execution_successful: true,
                tool_configuration_notifications: Vec::new(),
                tool_execution_notifications: Vec::new(),
            }],
            results,
        }],
    }
}
