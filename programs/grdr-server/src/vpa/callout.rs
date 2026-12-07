// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use grdr_integrations::{CalloutBounds, call_restrict_only_provider};
use grdr_model::{CodedError, Verdict};
use serde_json::json;

use super::Context;
use crate::store::outbox::tuning::tuning;

/// Asks each declared outside service about the content, in order, and returns the verdict that
/// results. A service can only make the verdict stricter, and one that fails resolves by its own
/// declared failure mode.
pub(super) async fn tighten(
    ctx: &Context,
    content: &str,
    local: Verdict,
) -> Result<Verdict, CodedError> {
    let limits = &tuning()?.integrations;
    let bounds = CalloutBounds {
        max_timeout_ms: limits.callout_max_timeout_ms,
        max_response_bytes: limits.callout_max_response_bytes,
    };
    let egress = ctx.worker.egress_policy_for_org(&ctx.org, Vec::new())?;
    let mut verdict = local;
    for callout in &ctx.instance.spec.callouts {
        let credential = match &callout.credential {
            Some(secret_ref) => ctx
                .worker
                .resolve_secret_refs(&ctx.org, &[secret_ref])
                .await?
                .remove(&secret_ref.key),
            None => None,
        };
        let outcome = call_restrict_only_provider(
            &callout.provider,
            credential.as_deref(),
            &json!({ "input": content }),
            verdict,
            callout.content_grant,
            &egress,
            bounds,
        )
        .await
        .map_err(|e| {
            CodedError::new(
                grdr_model::error::CODE_INVALID_INPUT,
                e.to_string(),
                "Check the call-out provider declaration.",
            )
        })?;
        if let Some(reason) = &outcome.failure {
            tracing::warn!(reason = %reason, "call-out provider did not answer; its failure mode applies");
        }
        verdict = outcome.verdict;
    }
    Ok(verdict)
}
