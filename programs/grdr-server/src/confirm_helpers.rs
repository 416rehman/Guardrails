// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Confirmation requirement lookup and canonical JSON encoding for confirmation digests.

use grdr_proto::api::policy::{SetLayerRuleRequest, SetRuleTunableRequest};
use grdr_proto::api::response::{
    CreateSuppressionRequest, DeleteSuppressionRequest, RenewSuppressionRequest,
};
use grdr_proto::common::{ConfirmClass, MethodDescriptor};

use crate::confirm::{
    CODE_CONFIRM_CONSEQUENCE_REQUIRED, CODE_CONFIRM_PROPOSE_REQUIRED, CODE_CONFIRM_QUORUM_REQUIRED,
    CODE_CONFIRM_TYPED_REQUIRED, ConfirmRequestTarget,
};
use crate::confirm_targets::{ConfirmGate, ConfirmRequirement};

impl ConfirmRequestTarget for CreateSuppressionRequest {
    fn preview_summary(&self, _desc: &MethodDescriptor) -> String {
        let mut scope_parts = Vec::new();
        if let Some(scope) = &self.scope {
            if scope
                .observable
                .as_deref()
                .is_some_and(|s| !s.trim().is_empty())
            {
                scope_parts.push("observable");
            }
            if scope
                .agent_type
                .as_deref()
                .is_some_and(|s| !s.trim().is_empty())
            {
                scope_parts.push("agent");
            }
            if scope
                .group_id
                .as_deref()
                .is_some_and(|s| !s.trim().is_empty())
            {
                scope_parts.push("group");
            }
            if scope
                .device_id
                .as_deref()
                .is_some_and(|s| !s.trim().is_empty())
            {
                scope_parts.push("device");
            }
        }
        if self
            .receipt_ref
            .as_deref()
            .is_some_and(|s| !s.trim().is_empty())
            && !scope_parts.contains(&"observable")
        {
            scope_parts.push("observable(from receipt_ref)");
        }
        let expiry = self
            .expires_at
            .as_ref()
            .and_then(|t| jiff::Timestamp::new(t.seconds, t.nanos).ok())
            .map_or_else(|| "unspecified expiry".to_owned(), |t| t.to_string());
        format!(
            "Suppress rule {} (scope: {}) until {} ({} char justification)",
            self.rule_id,
            if scope_parts.is_empty() {
                "none".to_owned()
            } else {
                scope_parts.join("+")
            },
            expiry,
            self.justification.trim().chars().count()
        )
    }
}

impl ConfirmRequestTarget for RenewSuppressionRequest {
    fn preview_summary(&self, _desc: &MethodDescriptor) -> String {
        let expiry = self
            .expires_at
            .as_ref()
            .and_then(|t| jiff::Timestamp::new(t.seconds, t.nanos).ok())
            .map_or_else(|| "unspecified expiry".to_owned(), |t| t.to_string());
        format!(
            "Renew suppression {} until {} ({} char justification)",
            self.suppression_id,
            expiry,
            self.justification.trim().chars().count()
        )
    }
}

impl ConfirmRequestTarget for DeleteSuppressionRequest {
    fn preview_summary(&self, _desc: &MethodDescriptor) -> String {
        format!(
            "Remove suppression {} so matching findings fire again",
            self.suppression_id
        )
    }
}

impl ConfirmRequestTarget for SetLayerRuleRequest {
    fn preview_summary(&self, _desc: &MethodDescriptor) -> String {
        let scope = self
            .scope_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("all");
        let action = if self.reset.unwrap_or(false) {
            "reset to inherited"
        } else if self.locked {
            "set (locked)"
        } else {
            "set (default)"
        };
        format!(
            "Rule {} at layer {} (scope: {}): {}",
            self.rule_id, self.layer, scope, action
        )
    }
}

impl ConfirmRequestTarget for SetRuleTunableRequest {
    fn preview_summary(&self, _desc: &MethodDescriptor) -> String {
        let action = if self.reset.unwrap_or(false) {
            "reset to inherited"
        } else if self.locked {
            "set (locked)"
        } else {
            "set (unlocked)"
        };
        let scope = self
            .scope_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("all");
        let value_desc = match self.value.as_ref() {
            _ if self.reset.unwrap_or(false) => "inherited".to_owned(),
            None => "unchanged".to_owned(),
            Some(v) => match v.value_kind.as_str() {
                "integer" => v
                    .integer_value
                    .map_or_else(|| "unset".to_owned(), |n| n.to_string()),
                "duration_secs" => v
                    .duration_secs
                    .map_or_else(|| "unset".to_owned(), |n| format!("{n}s")),
                "list" => {
                    let joined = v.list_values.join("\n");
                    let hex = grdr_crypto::sha256_hex(joined.as_bytes());
                    format!(
                        "{} items sha256={}",
                        v.list_values.len(),
                        hex.get(..12).unwrap_or(&hex)
                    )
                }
                other => other.to_owned(),
            },
        };
        format!(
            "Tunable {} on rule {} at layer {} (scope: {}): {} ({value_desc})",
            self.name, self.rule_id, self.layer, scope, action
        )
    }
}

const fn confirm_req(
    gate: ConfirmGate,
    grdr_code: &'static str,
    reason: &'static str,
    fix: &'static str,
) -> ConfirmRequirement {
    ConfirmRequirement {
        gate,
        grdr_code,
        reason,
        fix,
    }
}

pub(crate) fn confirm_requirement(class: ConfirmClass) -> ConfirmRequirement {
    match class {
        ConfirmClass::Unspecified | ConfirmClass::None => {
            confirm_req(ConfirmGate::None, "", "", "")
        }
        ConfirmClass::Consequence => confirm_req(
            ConfirmGate::Nonce,
            CODE_CONFIRM_CONSEQUENCE_REQUIRED,
            "CONFIRMATION_NONCE_REQUIRED",
            "Call preview with X-Grdr-Confirm-Preview: true and submit with X-Grdr-Confirm-Nonce.",
        ),
        ConfirmClass::Typed => confirm_req(
            ConfirmGate::TypedNonce,
            CODE_CONFIRM_TYPED_REQUIRED,
            "TYPED_CONFIRMATION_REQUIRED",
            "Call preview with X-Grdr-Confirm-Preview: true and submit with X-Grdr-Confirm-Nonce and X-Grdr-Confirm-Typed.",
        ),
        ConfirmClass::Propose => confirm_req(
            ConfirmGate::Nonce,
            CODE_CONFIRM_PROPOSE_REQUIRED,
            "PROPOSE_CONFIRMATION_REQUIRED",
            "Call preview with X-Grdr-Confirm-Preview: true and submit with X-Grdr-Confirm-Nonce.",
        ),
        ConfirmClass::Quorum => confirm_req(
            ConfirmGate::QuorumPasskey,
            CODE_CONFIRM_QUORUM_REQUIRED,
            "QUORUM_PASSKEY_REQUIRED",
            "Confirm with registered passkey or per-principal step-up proofs from distinct approvers.",
        ),
    }
}

pub(crate) fn confirm_class_wire(class: ConfirmClass) -> &'static str {
    match class {
        ConfirmClass::Unspecified | ConfirmClass::None => "none",
        ConfirmClass::Consequence => "consequence",
        ConfirmClass::Typed => "typed",
        ConfirmClass::Propose => "propose",
        ConfirmClass::Quorum => "quorum",
    }
}

pub(crate) fn canonicalize_json_bytes(raw: &[u8]) -> Vec<u8> {
    if raw.iter().all(|b| b.is_ascii_whitespace()) {
        return b"{}".to_vec();
    }
    let Ok(val) = serde_json::from_slice::<serde_json::Value>(raw) else {
        return raw.to_vec();
    };
    let mut buf = Vec::with_capacity(raw.len());
    write_canonical_json(&val, &mut buf);
    buf
}

fn write_canonical_json(val: &serde_json::Value, out: &mut Vec<u8>) {
    match val {
        serde_json::Value::Object(map) => {
            let mut entries: Vec<(&String, &serde_json::Value)> = map.iter().collect();
            entries.sort_by(|a, b| a.0.cmp(b.0));
            out.push(b'{');
            for (idx, (k, v)) in entries.into_iter().enumerate() {
                if idx > 0 {
                    out.push(b',');
                }
                if let Ok(k_json) = serde_json::to_vec(k) {
                    out.extend_from_slice(&k_json);
                }
                out.push(b':');
                write_canonical_json(v, out);
            }
            out.push(b'}');
        }
        serde_json::Value::Array(items) => {
            out.push(b'[');
            for (idx, item) in items.iter().enumerate() {
                if idx > 0 {
                    out.push(b',');
                }
                write_canonical_json(item, out);
            }
            out.push(b']');
        }
        other => {
            if let Ok(encoded) = serde_json::to_vec(other) {
                out.extend_from_slice(&encoded);
            }
        }
    }
}
