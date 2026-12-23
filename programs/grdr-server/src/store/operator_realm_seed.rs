// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! The operator plane's first-start state: the declared health targets, each unchecked until an
//! operator probes it, and a runtime profile that narrows nothing.

use grdr_model::CodedError;
use grdr_model::error::CODE_INVALID_INPUT;
use jiff::Timestamp;

use crate::store::surfaces_comply_helpers::{preset_str, profile_str};
use crate::store::surfaces_types::{
    ConfigRevLifecycle, OperatorConfigSnapshot, OperatorGovernanceState, OperatorRevisionRecord,
    TargetHealthLifecycle, TargetHealthRecord,
};

/// What a health probe of a target checks. Each probe reads metadata only, never tenant content.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TargetProbe {
    OperatorStore,
    OperatorAudit,
    ObjectStore,
    EventLake,
    TelemetryExporter,
}

/// Whether a target's health decides the fate of a configuration revision just applied. A
/// target whose health is itself an operator setting, such as an exporter the revision may
/// switch off, only reports.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ApplyHealth {
    Gating,
    Informational,
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct TargetSpec {
    pub id: &'static str,
    pub name: &'static str,
    pub tier: u32,
    pub kind: &'static str,
    pub probe: TargetProbe,
    pub apply_health: ApplyHealth,
}

pub(crate) const OPERATOR_TARGETS: &[TargetSpec] = &[
    TargetSpec {
        id: "target-relational",
        name: "Relational store",
        tier: 0,
        kind: "Tier 0 core",
        probe: TargetProbe::OperatorStore,
        apply_health: ApplyHealth::Gating,
    },
    TargetSpec {
        id: "target-operator-audit",
        name: "Operator audit ledger",
        tier: 0,
        kind: "Tier 0 core",
        probe: TargetProbe::OperatorAudit,
        apply_health: ApplyHealth::Gating,
    },
    TargetSpec {
        id: "target-object-store",
        name: "Object store",
        tier: 1,
        kind: "Tier 1 storage",
        probe: TargetProbe::ObjectStore,
        apply_health: ApplyHealth::Gating,
    },
    TargetSpec {
        id: "target-lake-blob",
        name: "Event lake",
        tier: 1,
        kind: "Tier 1 storage",
        probe: TargetProbe::EventLake,
        apply_health: ApplyHealth::Gating,
    },
    TargetSpec {
        id: "target-otlp-fanout",
        name: "OTLP telemetry export",
        tier: 2,
        kind: "Tier 2 exporter",
        probe: TargetProbe::TelemetryExporter,
        apply_health: ApplyHealth::Informational,
    },
];

const NOT_CHECKED_DETAIL: &str = "Not checked yet. Run a probe to check this target.";

pub(crate) fn target_spec(id: &str) -> Option<&'static TargetSpec> {
    OPERATOR_TARGETS.iter().find(|t| t.id == id)
}

pub(crate) fn unchecked_target(spec: &TargetSpec) -> TargetHealthRecord {
    TargetHealthRecord {
        id: spec.id.to_owned(),
        name: spec.name.to_owned(),
        tier: spec.tier,
        kind: spec.kind.to_owned(),
        status: TargetHealthLifecycle::Unchecked,
        circuit_state: "closed".to_owned(),
        failure_count: 0,
        latency_ms: 0,
        detail: NOT_CHECKED_DETAIL.to_owned(),
        last_checked_at: String::new(),
    }
}

/// The first applied revision imposes no deployment-wide ceiling: tenants keep their own
/// privacy, capture and export settings until an operator narrows them.
pub(crate) fn seeded_operator_governance(
    now: Timestamp,
    defaults: &grdr_wire::defaults::DefaultsConfig,
) -> Result<OperatorGovernanceState, CodedError> {
    let preset = grdr_comply::parse_retention_preset(&defaults.retention.preset)
        .map_err(super::super::surfaces_comply_helpers::comply_to_coded)?;
    let profile = grdr_comply::parse_privacy_profile(&defaults.privacy.profile)
        .map_err(super::super::surfaces_comply_helpers::comply_to_coded)?;
    let retention = grdr_comply::resolve_deployment_retention_default_with_defaults(
        &[preset],
        profile,
        &defaults.retention,
    )
    .map_err(|e| {
        CodedError::new(
            CODE_INVALID_INPUT,
            e.to_string(),
            "Restore the embedded retention catalogue.",
        )
    })?;
    let baseline = OperatorConfigSnapshot {
        revision_id: "cfg-rev-1".to_owned(),
        version: 1,
        capture_level: defaults.capture.operator_ceiling.as_str().to_owned(),
        privacy_profile: profile_str(profile).to_owned(),
        retention_preset: preset_str(preset).to_owned(),
        hot_days: retention.hot_days,
        activity_days: retention.activity_days,
        decision_days: retention.decision_days,
        audit_days: retention.audit_days,
        otlp_enabled: defaults.privacy.otlp_enabled,
        release_channel: defaults.baseline.release_channel.clone(),
        summary: "Initial runtime profile: no deployment-wide narrowing".to_owned(),
    };
    Ok(OperatorGovernanceState {
        current: baseline.clone(),
        revisions: vec![OperatorRevisionRecord {
            revision_id: baseline.revision_id.clone(),
            version: 1,
            state: ConfigRevLifecycle::Applied,
            author: "system".to_owned(),
            summary: baseline.summary.clone(),
            created_at: now.to_string(),
            applied_at: Some(now.to_string()),
            previous_revision_id: None,
            apply_deadline_at: None,
            diff_lines: Vec::new(),
            config: baseline,
        }],
        target_upgrade_version: String::new(),
        targets: OPERATOR_TARGETS.iter().map(unchecked_target).collect(),
        drills: Vec::new(),
    })
}
