// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use grdr_proto::api::activity::ActivityEvent;
use grdr_proto::common::Verdict as PbVerdict;

use super::template::target_template;
use crate::aip_filter::{FilterRecord, FilterValue};
use crate::proto_conv::{
    action_class_to_proto, control_point_to_proto, mode_to_proto, verdict_to_proto,
};
use crate::{ActionAttempt, DecisionReceipt, Verdict, is_target_fingerprint};

const REDACTED_TARGET_SHAPE: &str = "redacted";

/// One event as every read sees it: the wire event plus its time in milliseconds.
/// Content fields (`target`, `reason`) leave the engine only through `GetEvent` under a grant.
#[derive(Debug, Clone, PartialEq)]
pub struct ActivityRow {
    pub event: ActivityEvent,
    pub observed_ms: i64,
}

/// A field value as the filter, group-by and facet code read it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RowValue<'a> {
    Text(&'a str),
    Enum(i32),
    Bool(bool),
    Number(u64),
}

impl ActivityRow {
    /// Value of a registry field; `None` for fields a row cannot be keyed by.
    pub fn value(&self, field: &str) -> Option<RowValue<'_>> {
        let e = &self.event;
        Some(match field {
            "event_id" => RowValue::Text(&e.event_id),
            "observed_time" => RowValue::Text(&e.observed_time),
            "verdict" => RowValue::Enum(e.verdict.to_i32()),
            "watch_hit" => RowValue::Bool(e.watch_hit),
            "agent_name" => RowValue::Text(&e.agent_name),
            "action_class" => RowValue::Enum(e.action_class.to_i32()),
            "control_point" => RowValue::Enum(e.control_point.to_i32()),
            "mode_applied" => RowValue::Enum(e.mode_applied.to_i32()),
            "rule_id" => RowValue::Text(&e.rule_id),
            "pack_id" => RowValue::Text(&e.pack_id),
            "target_template" => RowValue::Text(&e.target_template),
            "finding_linked" => RowValue::Bool(e.finding_linked),
            "device_id" => RowValue::Text(&e.device_id),
            "session_id" => RowValue::Text(&e.session_id),
            "turn_index" => RowValue::Number(u64::from(e.turn_index)),
            "receipt_id" => RowValue::Text(&e.receipt_id),
            "user_id" => RowValue::Text(&e.user_id),
            "user_display" => RowValue::Text(&e.user_display),
            _ => return None,
        })
    }

    /// True for Block, Ask and other non-Allow verdicts.
    pub fn is_allow(&self) -> bool {
        self.event.verdict == PbVerdict::Allow
    }

    /// The event without content fields, as every list and aggregate returns it.
    pub(super) fn public_event(&self) -> ActivityEvent {
        ActivityEvent {
            target: String::new(),
            reason: String::new(),
            ..self.event.clone()
        }
    }
}

impl FilterRecord for ActivityRow {
    fn field_value(&self, field: &str) -> Option<FilterValue> {
        let value = self.value(field)?;
        Some(match value {
            RowValue::Bool(b) => FilterValue::Bool(b),
            RowValue::Number(n) => FilterValue::U64(n),
            RowValue::Enum(n) => FilterValue::Enum(n),
            other => {
                let reg = super::registry().ok()?;
                let spec = reg.field(field)?;
                FilterValue::Text(wire_value(spec, &other))
            }
        })
    }
}

/// Wire name of a row value: enum values by their `wire_name`, booleans as `true`/`false`.
pub(super) fn wire_value(field: &super::RegistryField, value: &RowValue<'_>) -> String {
    match value {
        RowValue::Text(s) => (*s).to_owned(),
        RowValue::Enum(n) => field.enum_values.get(n).cloned().unwrap_or_default(),
        RowValue::Bool(b) => b.to_string(),
        RowValue::Number(n) => n.to_string(),
    }
}

/// The Activity event id of a decision: its attempt, or the receipt when it has none.
pub fn receipt_event_id(receipt: &DecisionReceipt) -> &str {
    if receipt.attempt_id.is_empty() {
        &receipt.receipt_id
    } else {
        &receipt.attempt_id
    }
}

/// Builds the row for one decision; `attempt` adds the turn, the person and the raw target
/// the template is computed from, and `finding_linked` marks evidence of a Finding.
pub fn row_from_receipt(
    receipt: &DecisionReceipt,
    attempt: Option<&ActionAttempt>,
    finding_linked: bool,
) -> ActivityRow {
    let action_class = action_class_to_proto(receipt.action_class);
    let class_wire = super::registry()
        .ok()
        .and_then(|reg| reg.field("action_class"))
        .and_then(|f| f.enum_values.get(&action_class.to_i32()).cloned())
        .unwrap_or_default();
    let raw_target = attempt.map_or(receipt.target.as_str(), |a| a.target.as_str());
    let template = if is_target_fingerprint(raw_target) {
        format!("{class_wire}:{REDACTED_TARGET_SHAPE}")
    } else {
        target_template(&class_wire, raw_target)
    };
    let watch_hit =
        receipt.verdict == Verdict::Allow && receipt.would_be.is_some_and(|w| w != Verdict::Allow);
    let event_id = receipt_event_id(receipt).to_owned();
    ActivityRow {
        observed_ms: receipt.decided_at.as_millisecond(),
        event: ActivityEvent {
            event_id,
            observed_time: receipt.decided_at.to_string(),
            verdict: verdict_to_proto(receipt.verdict),
            watch_hit,
            agent_name: receipt.agent_name.clone(),
            action_class,
            control_point: control_point_to_proto(receipt.control_point),
            mode_applied: receipt.mode_applied.map(mode_to_proto).unwrap_or_default(),
            rule_id: receipt.rule_id.clone().unwrap_or_default(),
            pack_id: receipt.pack_id.clone().unwrap_or_default(),
            target_template: template,
            finding_linked,
            device_id: receipt.device_id.clone(),
            session_id: receipt.session_id.clone(),
            turn_index: attempt.map_or(0, |a| a.turn_index),
            receipt_id: receipt.receipt_id.clone(),
            user_id: attempt.and_then(|a| a.user_id.clone()).unwrap_or_default(),
            user_display: attempt
                .and_then(|a| a.user_display.clone())
                .unwrap_or_default(),
            target: raw_target.to_owned(),
            reason: receipt.reason.clone(),
            ..Default::default()
        },
    }
}
