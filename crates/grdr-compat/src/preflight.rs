// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Shared upgrade and compatibility preflight engine used by CLI and server (`D-58`, `D-71`).

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use super::codes::CompatError;
use super::lifecycle::{LifecycleContract, load_embedded_lifecycle_contract};
use super::manifest_compat::{
    ManifestCompatGraph, ManifestContractRange, evaluate_manifest_compat,
};
use super::support::{SupportContract, load_embedded_support_contract};
use super::upgrade_path::{
    UpgradePathDocument, load_embedded_upgrade_path_doc, stepped_path_for,
    validate_direct_transition, validate_hop_sequence,
};
use super::{NegotiationOutcome, NegotiationRequest, SemVer, negotiate_compatibility};

/// Outcome status of a single compatibility or transition check.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum UpgradePreflightStatus {
    Compatible,
    CompatibleWithWarnings,
    Incompatible,
}

/// One row of the unified upgrade preflight evaluation matrix.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpgradePreflightCheck {
    pub component: String,
    pub current_version: SemVer,
    pub target_version: SemVer,
    pub supported_range: String,
    pub status: UpgradePreflightStatus,
    pub error_code: Option<String>,
    pub agreed_capabilities: Vec<String>,
    pub warnings: Vec<String>,
    pub remediation: String,
}

/// Complete upgrade preflight verdict spanning matrix, transition rules, and manifest baseline.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpgradePreflightEvaluation {
    pub from_version: SemVer,
    pub target_version: SemVer,
    pub overall_compatible: bool,
    pub recommended_hops: Option<Vec<SemVer>>,
    pub checks: Vec<UpgradePreflightCheck>,
}

/// Evaluates component matrix compatibility, upgrade-path transitions, and manifest alignment.
pub fn evaluate_upgrade_preflight(
    from_version: Option<SemVer>,
    target_version: SemVer,
    hops: Option<&[SemVer]>,
    advertise_required_capabilities: bool,
) -> Result<UpgradePreflightEvaluation, CompatError> {
    let lifecycle = load_embedded_lifecycle_contract()?;
    let support = load_embedded_support_contract()?;
    let doc = load_embedded_upgrade_path_doc()?;
    evaluate_upgrade_preflight_with_contracts(
        &support,
        &lifecycle,
        &doc,
        from_version,
        target_version,
        hops,
        advertise_required_capabilities,
    )
}

/// Evaluates upgrade preflight against caller-supplied contracts (for testing and offline tools).
pub fn evaluate_upgrade_preflight_with_contracts(
    support: &SupportContract,
    lifecycle: &LifecycleContract,
    doc: &UpgradePathDocument,
    from_version: Option<SemVer>,
    target_version: SemVer,
    hops: Option<&[SemVer]>,
    advertise_required_capabilities: bool,
) -> Result<UpgradePreflightEvaluation, CompatError> {
    let from = from_version.unwrap_or(lifecycle.current.version);
    let matrix = support.to_compat_matrix();
    let mut checks = Vec::new();
    let mut overall_compatible = true;

    for spec in &matrix.entries {
        let advertised = if advertise_required_capabilities {
            spec.required_capabilities.clone()
        } else {
            Vec::new()
        };
        let req = NegotiationRequest {
            component: spec.component.clone(),
            client_version: target_version,
            advertised_capabilities: advertised,
        };
        let max_lbl = spec
            .range
            .max_exclusive
            .map(|v| v.to_string())
            .unwrap_or_else(|| "*".to_owned());
        let supported_range = format!("[{}, {max_lbl})", spec.range.min_inclusive);

        let (status, error_code, agreed, warnings, remediation) =
            match negotiate_compatibility(&matrix, &req) {
                NegotiationOutcome::Compatible {
                    agreed_capabilities,
                } => (
                    UpgradePreflightStatus::Compatible,
                    None,
                    agreed_capabilities
                        .into_iter()
                        .map(|c| format!("{c:?}"))
                        .collect(),
                    Vec::new(),
                    "Ready for rolling promotion".to_owned(),
                ),
                NegotiationOutcome::CompatibleWithWarnings {
                    agreed_capabilities,
                    warnings,
                } => (
                    UpgradePreflightStatus::CompatibleWithWarnings,
                    None,
                    agreed_capabilities
                        .into_iter()
                        .map(|c| format!("{c:?}"))
                        .collect(),
                    warnings,
                    "Review degraded capability flags before promotion".to_owned(),
                ),
                NegotiationOutcome::Incompatible { code, reason } => {
                    overall_compatible = false;
                    (
                        UpgradePreflightStatus::Incompatible,
                        Some(code.clone()),
                        Vec::new(),
                        vec![format!("{code}: {reason}")],
                        "Upgrade endpoint component to stay within supported matrix".to_owned(),
                    )
                }
            };

        checks.push(UpgradePreflightCheck {
            component: spec.component.clone(),
            current_version: from,
            target_version,
            supported_range,
            status,
            error_code,
            agreed_capabilities: agreed,
            warnings,
            remediation,
        });
    }

    let recommended_hops = stepped_path_for(doc, from, target_version).and_then(|entry| {
        entry
            .hops
            .iter()
            .map(|raw| SemVer::parse(raw))
            .collect::<Result<Vec<_>, _>>()
            .ok()
    });

    let transition_res = match hops {
        Some(seq) => validate_explicit_hops(doc, from, target_version, seq),
        None => validate_direct_transition(doc, from, target_version),
    };
    let transition_range = format!(
        "max +{} / -{} minors (line {})",
        doc.max_upgrade_minor_hop, doc.rollback_window_minors, doc.current_line
    );
    match transition_res {
        Ok(plan) => {
            let plan_hops: Vec<String> = plan.hops.iter().map(ToString::to_string).collect();
            let remediation = if plan.is_rollback {
                format!(
                    "Rollback within {} minor(s) approved; run `{}`",
                    doc.rollback_window_minors, doc.guidance.migrate_preview_command
                )
            } else {
                format!(
                    "Transition allowed; run `{}` before deploying",
                    doc.guidance.migrate_preview_command
                )
            };
            checks.push(UpgradePreflightCheck {
                component: "upgrade-path".to_owned(),
                current_version: from,
                target_version,
                supported_range: transition_range,
                status: UpgradePreflightStatus::Compatible,
                error_code: None,
                agreed_capabilities: plan_hops,
                warnings: Vec::new(),
                remediation,
            });
        }
        Err(err) => {
            overall_compatible = false;
            let code = err.code().to_owned();
            let remediation = match recommended_hops.as_ref() {
                Some(steps) => format!(
                    "Follow approved stepped hops: {} (see {})",
                    steps
                        .iter()
                        .map(ToString::to_string)
                        .collect::<Vec<_>>()
                        .join(" -> "),
                    doc.guidance.runbook
                ),
                None => format!(
                    "Transition from {from} to {target_version} is not permitted; inspect {} and {}",
                    lifecycle.upgrade_path_contract, doc.guidance.runbook
                ),
            };
            checks.push(UpgradePreflightCheck {
                component: "upgrade-path".to_owned(),
                current_version: from,
                target_version,
                supported_range: transition_range,
                status: UpgradePreflightStatus::Incompatible,
                error_code: Some(code.clone()),
                agreed_capabilities: Vec::new(),
                warnings: vec![format!("{code}: {err}")],
                remediation,
            });
        }
    }

    let graph = baseline_manifest_graph(support, lifecycle, target_version);
    let manifest_range = format!(
        "wire v{}, schema rev {}, pg {}, k8s {:?}",
        support.compatibility_matrix.wire_major,
        support.compatibility_matrix.schema_rev,
        support.platform.postgresql_major,
        support.platform.kubernetes_supported
    );
    match evaluate_manifest_compat(support, lifecycle, &graph) {
        Ok(()) => {
            checks.push(UpgradePreflightCheck {
                component: "manifest-compat".to_owned(),
                current_version: from,
                target_version,
                supported_range: manifest_range,
                status: UpgradePreflightStatus::Compatible,
                error_code: None,
                agreed_capabilities: graph.contracts.keys().cloned().collect(),
                warnings: Vec::new(),
                remediation: "Platform and contract matrix aligned".to_owned(),
            });
        }
        Err(err) => {
            overall_compatible = false;
            let code = err.code().to_owned();
            checks.push(UpgradePreflightCheck {
                component: "manifest-compat".to_owned(),
                current_version: from,
                target_version,
                supported_range: manifest_range,
                status: UpgradePreflightStatus::Incompatible,
                error_code: Some(code.clone()),
                agreed_capabilities: Vec::new(),
                warnings: vec![format!("{code}: {err}")],
                remediation: format!(
                    "Align deployment dependencies with {} and {}",
                    lifecycle.support_contract, doc.guidance.runbook
                ),
            });
        }
    }

    Ok(UpgradePreflightEvaluation {
        from_version: from,
        target_version,
        overall_compatible,
        recommended_hops,
        checks,
    })
}

fn validate_explicit_hops(
    doc: &UpgradePathDocument,
    from: SemVer,
    target: SemVer,
    hops: &[SemVer],
) -> Result<super::upgrade_path::UpgradePlan, CompatError> {
    if hops.first() != Some(&from) || hops.last() != Some(&target) {
        return Err(CompatError::ForbiddenUpgradeJump(format!(
            "explicit hops must start at {from} and end at {target}"
        )));
    }
    validate_hop_sequence(doc, hops)
}

fn baseline_manifest_graph(
    support: &SupportContract,
    lifecycle: &LifecycleContract,
    target: SemVer,
) -> ManifestCompatGraph {
    let mut contracts = BTreeMap::new();
    for spec in &support.compatibility_matrix.contracts {
        contracts.insert(
            spec.name.clone(),
            ManifestContractRange {
                min: spec.version.clone(),
                max: spec.version.clone(),
            },
        );
    }

    let min_from = lifecycle.current.version;
    let mut required_stops = Vec::new();
    if min_from.major > 0 && target.major == min_from.major && target.minor > min_from.minor {
        let interval = lifecycle.policy.lts_interval_minors;
        if interval > 0 {
            let mut cursor = interval;
            while cursor < target.minor {
                if cursor > min_from.minor {
                    required_stops.push(SemVer::new(min_from.major, cursor, 0));
                }
                match cursor.checked_add(interval) {
                    Some(next) => cursor = next,
                    None => break,
                }
            }
        }
    }

    let k8s_raw = support
        .platform
        .kubernetes_supported
        .first()
        .map(String::as_str)
        .unwrap_or("1.35");
    let kubernetes_min = if k8s_raw.matches('.').count() == 1 {
        format!("{k8s_raw}.0")
    } else {
        k8s_raw.to_owned()
    };

    ManifestCompatGraph {
        wire_major: support.compatibility_matrix.wire_major,
        schema_rev: support.compatibility_matrix.schema_rev,
        pack_format: support.compatibility_matrix.pack_format_range.min_inclusive,
        driver_interface: support
            .compatibility_matrix
            .driver_interface_range
            .min_inclusive,
        contracts,
        min_upgrade_from: min_from,
        required_stops,
        postgresql_major: support.platform.postgresql_major,
        kubernetes_min,
        helm_min: support.platform.helm_min_v3,
    }
}
