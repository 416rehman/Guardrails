// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AssetThreatContext {
    pub principal_id: String,
    pub asset_criticality: String,
    pub business_unit: String,
    pub known_malicious_targets: BTreeSet<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnrichedFinding {
    pub target: String,
    pub principal_id: String,
    pub asset_criticality: String,
    pub business_unit: String,
    pub threat_intel_matched: bool,
    pub priority_bump: u8,
}

#[must_use]
pub fn enrich_finding_context(
    target: &str,
    principal_id: &str,
    ctx: &AssetThreatContext,
) -> EnrichedFinding {
    let threat_intel_matched = ctx
        .known_malicious_targets
        .iter()
        .any(|ioc| target.contains(ioc.as_str()));
    let criticality_bump: u8 = match ctx.asset_criticality.as_str() {
        "critical" | "tier0" => 2,
        "high" => 1,
        _ => 0,
    };
    let priority_bump = if threat_intel_matched {
        criticality_bump.saturating_add(2)
    } else {
        criticality_bump
    };

    EnrichedFinding {
        target: target.to_owned(),
        principal_id: principal_id.to_owned(),
        asset_criticality: ctx.asset_criticality.clone(),
        business_unit: ctx.business_unit.clone(),
        threat_intel_matched,
        priority_bump,
    }
}
