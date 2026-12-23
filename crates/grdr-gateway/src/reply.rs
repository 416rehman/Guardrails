// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use grdr_model::Verdict;
use grdr_strings::sanitize_untrusted_text;
use serde_json::{Value, json};

use crate::manifest::GatewayOnFailure;

/// The adapter's own answer: an HTTP status and the JSON body its gateway product expects.
#[derive(Debug, Clone, PartialEq)]
pub struct GatewayReply {
    pub status: u16,
    pub body: Value,
}

const HTTP_OK: u16 = 200;
const HTTP_FORBIDDEN: u16 = 403;

/// Builds the answer for `verdict` in the shape of `adapter_id`. AuthZEN and LiteLLM carry a
/// denial in a 200 body; every other adapter answers a denial with 403.
#[must_use]
pub fn adapter_reply(
    adapter_id: &str,
    verdict: Verdict,
    on_failure: GatewayOnFailure,
    failed_open: bool,
    reason: &str,
    receipt_id: &str,
) -> GatewayReply {
    let carries_denial_in_body = matches!(
        adapter_id,
        "authzen_evaluation_v1" | "litellm_generic_guardrail"
    );
    let status = if verdict == Verdict::Allow || carries_denial_in_body {
        HTTP_OK
    } else {
        HTTP_FORBIDDEN
    };
    GatewayReply {
        status,
        body: reply_body(
            adapter_id,
            verdict,
            on_failure,
            failed_open,
            reason,
            receipt_id,
        ),
    }
}

fn reply_body(
    adapter_id: &str,
    verdict: Verdict,
    on_failure: GatewayOnFailure,
    failed_open: bool,
    reason: &str,
    receipt_id: &str,
) -> Value {
    let allow = verdict == Verdict::Allow;
    let clean_reason = sanitize_untrusted_text(reason);
    match adapter_id {
        "authzen_evaluation_v1" => json!({
            "decision": allow,
            "context": {
                "verdict": format!("{verdict:?}"),
                "receipt_id": receipt_id,
                "reason": clean_reason,
                "on_failure": on_failure,
            }
        }),
        "litellm_generic_guardrail" => {
            let action = match verdict {
                Verdict::Allow => "NONE",
                Verdict::Modify => "GUARDRAIL_INTERVENED",
                _ => "BLOCKED",
            };
            json!({
                "action": action,
                "blocked_reason": if allow { Value::Null } else { Value::String(clean_reason) },
                "on_failure": on_failure,
                "failed_open": failed_open,
                "receipt_id": receipt_id,
            })
        }
        _ => json!({
            "adapter": adapter_id,
            "decision": allow,
            "verdict": format!("{verdict:?}"),
            "receipt_id": receipt_id,
            "reason": clean_reason,
            "on_failure": on_failure,
        }),
    }
}
