// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! `[model.max_repeated_items]`: bounds on repeated lists converted from API messages.

use serde::{Deserialize, Serialize};

use crate::limits_parse::{SectionMap, req_u64};
use crate::limits_types::LimitsError;
use crate::limits_validate::ensure_positive_u64;

pub(crate) const MODEL_SECTION: &str = "model.max_repeated_items";
pub(crate) const MODEL_KEYS: &[&str] = &[
    "device_agents",
    "device_mcp_servers",
    "device_artifacts",
    "pack_rules",
    "pack_declared_reads",
    "rule_match_items",
    "attempt_secondary_actions",
    "artifact_risk_signals",
    "key_purposes",
    "server_tls_pins",
    "attempt_workload_field_bytes",
    "containment_records",
    "containment_acks",
    "containment_record_acks",
    "containment_id_bytes",
    "cedar_rule_max_chars",
];

/// Bounds enforced by `grdr-model` when converting API and proto messages.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModelLimits {
    pub max_repeated_items: ModelRepeatedItemLimits,
}

/// Maximum number of items accepted in each caller-supplied repeated field.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModelRepeatedItemLimits {
    pub device_agents: u64,
    pub device_mcp_servers: u64,
    pub device_artifacts: u64,
    pub pack_rules: u64,
    pub pack_declared_reads: u64,
    pub rule_match_items: u64,
    pub attempt_secondary_actions: u64,
    pub artifact_risk_signals: u64,
    pub key_purposes: u64,
    pub server_tls_pins: u64,
    /// Bytes of each field of an attempt's Kubernetes workload identity.
    pub attempt_workload_field_bytes: u64,
    /// Maximum containment records carried in an engine snapshot or load frame.
    pub containment_records: u64,
    /// Maximum containment acknowledgements carried in a single check-in request.
    pub containment_acks: u64,
    /// Maximum device acknowledgements retained on a single containment record.
    pub containment_record_acks: u64,
    /// Maximum byte length of a containment record id, target id, or ack device id.
    pub containment_id_bytes: u64,
    /// Characters allowed in a single Cedar policy rule source.
    pub cedar_rule_max_chars: u64,
}

pub(crate) fn parse_model(sections: &SectionMap<'_>) -> Result<ModelLimits, LimitsError> {
    let s = MODEL_SECTION;
    Ok(ModelLimits {
        max_repeated_items: ModelRepeatedItemLimits {
            device_agents: req_u64(sections, s, "device_agents")?,
            device_mcp_servers: req_u64(sections, s, "device_mcp_servers")?,
            device_artifacts: req_u64(sections, s, "device_artifacts")?,
            pack_rules: req_u64(sections, s, "pack_rules")?,
            pack_declared_reads: req_u64(sections, s, "pack_declared_reads")?,
            rule_match_items: req_u64(sections, s, "rule_match_items")?,
            attempt_secondary_actions: req_u64(sections, s, "attempt_secondary_actions")?,
            artifact_risk_signals: req_u64(sections, s, "artifact_risk_signals")?,
            key_purposes: req_u64(sections, s, "key_purposes")?,
            server_tls_pins: req_u64(sections, s, "server_tls_pins")?,
            attempt_workload_field_bytes: req_u64(sections, s, "attempt_workload_field_bytes")?,
            containment_records: req_u64(sections, s, "containment_records")?,
            containment_acks: req_u64(sections, s, "containment_acks")?,
            containment_record_acks: req_u64(sections, s, "containment_record_acks")?,
            containment_id_bytes: req_u64(sections, s, "containment_id_bytes")?,
            cedar_rule_max_chars: req_u64(sections, s, "cedar_rule_max_chars")?,
        },
    })
}

pub(crate) fn validate_model(model: &ModelLimits) -> Result<(), LimitsError> {
    let m = &model.max_repeated_items;
    for (key, value) in [
        ("model.max_repeated_items.device_agents", m.device_agents),
        (
            "model.max_repeated_items.device_mcp_servers",
            m.device_mcp_servers,
        ),
        (
            "model.max_repeated_items.device_artifacts",
            m.device_artifacts,
        ),
        ("model.max_repeated_items.pack_rules", m.pack_rules),
        (
            "model.max_repeated_items.pack_declared_reads",
            m.pack_declared_reads,
        ),
        (
            "model.max_repeated_items.rule_match_items",
            m.rule_match_items,
        ),
        (
            "model.max_repeated_items.attempt_secondary_actions",
            m.attempt_secondary_actions,
        ),
        (
            "model.max_repeated_items.artifact_risk_signals",
            m.artifact_risk_signals,
        ),
        ("model.max_repeated_items.key_purposes", m.key_purposes),
        (
            "model.max_repeated_items.server_tls_pins",
            m.server_tls_pins,
        ),
        (
            "model.max_repeated_items.attempt_workload_field_bytes",
            m.attempt_workload_field_bytes,
        ),
        (
            "model.max_repeated_items.containment_records",
            m.containment_records,
        ),
        (
            "model.max_repeated_items.containment_acks",
            m.containment_acks,
        ),
        (
            "model.max_repeated_items.containment_record_acks",
            m.containment_record_acks,
        ),
        (
            "model.max_repeated_items.containment_id_bytes",
            m.containment_id_bytes,
        ),
        (
            "model.max_repeated_items.cedar_rule_max_chars",
            m.cedar_rule_max_chars,
        ),
    ] {
        ensure_positive_u64(key, value)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use crate::limits::{
        EMBEDDED_LIMITS_TOML, LimitsConfig, load_embedded_limits, parse_limits_toml,
        validate_limits,
    };

    #[test]
    fn model_repeated_item_limits_parse_and_reject_zero_or_missing() {
        let good = load_embedded_limits().unwrap();
        let missing = EMBEDDED_LIMITS_TOML.replace("key_purposes =", "# removed =");
        assert!(parse_limits_toml(&missing).is_err());

        for mutate in [
            |l: &mut LimitsConfig| l.model.max_repeated_items.device_agents = 0,
            |l: &mut LimitsConfig| l.model.max_repeated_items.device_mcp_servers = 0,
            |l: &mut LimitsConfig| l.model.max_repeated_items.device_artifacts = 0,
            |l: &mut LimitsConfig| l.model.max_repeated_items.pack_rules = 0,
            |l: &mut LimitsConfig| l.model.max_repeated_items.pack_declared_reads = 0,
            |l: &mut LimitsConfig| l.model.max_repeated_items.rule_match_items = 0,
            |l: &mut LimitsConfig| l.model.max_repeated_items.attempt_secondary_actions = 0,
            |l: &mut LimitsConfig| l.model.max_repeated_items.artifact_risk_signals = 0,
            |l: &mut LimitsConfig| l.model.max_repeated_items.key_purposes = 0,
            |l: &mut LimitsConfig| l.model.max_repeated_items.server_tls_pins = 0,
            |l: &mut LimitsConfig| l.model.max_repeated_items.attempt_workload_field_bytes = 0,
            |l: &mut LimitsConfig| l.model.max_repeated_items.containment_records = 0,
            |l: &mut LimitsConfig| l.model.max_repeated_items.containment_acks = 0,
            |l: &mut LimitsConfig| l.model.max_repeated_items.containment_record_acks = 0,
            |l: &mut LimitsConfig| l.model.max_repeated_items.containment_id_bytes = 0,
            |l: &mut LimitsConfig| l.model.max_repeated_items.cedar_rule_max_chars = 0,
        ] {
            let mut bad = good.clone();
            mutate(&mut bad);
            assert!(validate_limits(&bad).is_err());
        }
    }
}
