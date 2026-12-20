// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Confirmation requirement lookup and canonical JSON encoding for confirmation digests.

use grdr_proto::common::ConfirmClass;

use crate::confirm::{
    CODE_CONFIRM_CONSEQUENCE_REQUIRED, CODE_CONFIRM_PROPOSE_REQUIRED, CODE_CONFIRM_QUORUM_REQUIRED,
    CODE_CONFIRM_TYPED_REQUIRED,
};
use crate::confirm_targets::{ConfirmGate, ConfirmRequirement};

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
