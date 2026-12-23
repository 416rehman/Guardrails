// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::BTreeMap;

use std::sync::Arc;

use jiff::Timestamp;

use grdr_comply::PrivacyCeilingProfile;
use grdr_model::{IdentityMode, IntegrationHealthState};

use super::StoreData;
use super::defaults_source::{
    privacy_profile_from_defaults, retention_preset_from_defaults, seeded_compliance_sources,
};
use super::surfaces_types::{ComplianceGovernanceState, ConnectorRuntimeRecord};

pub(crate) fn ensure_compliance_seeded_for(data: &mut StoreData, org_id: &str, _now: Timestamp) {
    if data.surfaces.compliance_by_org.contains_key(org_id) {
        return;
    }

    let defaults = Arc::clone(&data.defaults);
    let default_capture = defaults.config.capture.level;

    let mut connectors: Vec<ConnectorRuntimeRecord> = data
        .integrations_for(org_id)
        .iter()
        .map(|entry| ConnectorRuntimeRecord {
            id: entry.id.clone(),
            name: entry.name.clone(),
            kind: format!("{:?}", entry.category).to_ascii_lowercase(),
            stability: if entry.state == IntegrationHealthState::NotConfigured {
                "not_configured".to_owned()
            } else {
                "configured".to_owned()
            },
            circuit_state: "closed".to_owned(),
            queued_items: 0,
            delivered_items: 0,
            capture_ceiling: default_capture.as_str().to_owned(),
            assurance_label: "Claimed · API pull".to_owned(),
            last_delivery_at: entry.last_sync_at.clone(),
            summary: entry.detail.clone(),
        })
        .collect();

    for (id, name, summary) in [
        (
            "ciso-assistant",
            "CISO Assistant GRC",
            "Publishes applied control states and SHA-256 evidence digests",
        ),
        (
            "probo",
            "Probo Compliance",
            "Pushes SOC 2 and ISO 27001 readiness bundles without prompt text",
        ),
    ] {
        if !connectors.iter().any(|c| c.id == id) {
            connectors.push(ConnectorRuntimeRecord {
                id: id.to_owned(),
                name: name.to_owned(),
                kind: "grc_sink".to_owned(),
                stability: "not_configured".to_owned(),
                circuit_state: "closed".to_owned(),
                queued_items: 0,
                delivered_items: 0,
                capture_ceiling: default_capture.as_str().to_owned(),
                assurance_label: "Pending · local outbox".to_owned(),
                last_delivery_at: None,
                summary: summary.to_owned(),
            });
        }
    }

    let privacy_profile = if data.org_privacy(org_id).identity_mode == IdentityMode::Pseudonymous {
        PrivacyCeilingProfile::WorksCouncil
    } else {
        privacy_profile_from_defaults(&defaults)
    };

    data.surfaces.compliance_by_org.insert(
        org_id.to_owned(),
        ComplianceGovernanceState {
            privacy_profile,
            presets: vec![retention_preset_from_defaults(&defaults)],
            override_legal_basis: None,
            capture_level: default_capture,
            legal_holds: Vec::new(),
            pending_holds: Vec::new(),
            pending_hold_actions: Vec::new(),
            synced_lake_holds: std::collections::BTreeSet::new(),
            subject_requests: Vec::new(),
            connectors,
            reid_requests: Vec::new(),
            disclosures: Vec::new(),
            co_approver_group: Vec::new(),
            recorded_legal_bases: BTreeMap::new(),
            exclusions: Vec::new(),
            pending_capture_change: None,
            pending_profile_downgrade: None,
            field_sources: seeded_compliance_sources(&defaults),
        },
    );
}
