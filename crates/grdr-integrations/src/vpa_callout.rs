// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::{BTreeMap, BTreeSet};
use std::sync::LazyLock;
use std::time::Duration;

use grdr_egress::{EgressPolicy, HttpRequest, matches_dns_suffix, send};
use grdr_model::{OnFailure, Verdict};
use grdr_schema::json_scan::{JsonBounds, parse_json_bytes};
use grdr_schema::limits::load_embedded_limits;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::IntegrationError;
use crate::vpa::{CalloutDecision, apply_restrict_only_callout};

static CALLOUT_JSON_BOUNDS: LazyLock<Option<JsonBounds>> = LazyLock::new(|| {
    load_embedded_limits()
        .ok()
        .map(|limits| JsonBounds::request(&limits.server.rest))
});

/// A cloud guardrail service that can only make a verdict stricter. Each vendor is a declaration
/// of where to call and how to read the answer, not code.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CalloutProvider {
    pub endpoint_url: String,
    pub timeout_ms: u64,
    /// What an unreachable, slow or unreadable provider means: `closed` denies, `open` abstains.
    pub on_failure: OnFailure,
    #[serde(default)]
    pub host_constraints: Vec<String>,
    /// JSON pointer to the string in the provider's answer that holds its decision.
    pub decision_pointer: String,
    pub deny_values: BTreeSet<String>,
    pub step_up_values: BTreeSet<String>,
    pub allow_values: BTreeSet<String>,
}

/// The limits a call is held to, set by the operator.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CalloutBounds {
    pub max_timeout_ms: u64,
    pub max_response_bytes: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CalloutOutcome {
    pub verdict: Verdict,
    pub decision: CalloutDecision,
    /// Why the provider's own answer was not used, when the call failed.
    pub failure: Option<String>,
}

/// Asks the provider about content and combines its answer with the local verdict, which it can
/// only tighten.
///
/// Nothing is sent unless the caller holds a content or redacted-arguments grant. A failed call
/// is not an error: it resolves by the provider's `on_failure`, so a provider that is down denies
/// when declared `closed` and leaves the local verdict alone when declared `open`.
pub async fn call_restrict_only_provider(
    provider: &CalloutProvider,
    credential: Option<&str>,
    request_body: &Value,
    local_verdict: Verdict,
    has_content_or_redacted_grant: bool,
    egress: &EgressPolicy,
    bounds: CalloutBounds,
) -> Result<CalloutOutcome, IntegrationError> {
    if !has_content_or_redacted_grant {
        return Err(IntegrationError::ForbiddenScope(
            "call-out provider requires content or redacted_arguments grant".to_owned(),
        ));
    }
    if provider.timeout_ms == 0 || provider.timeout_ms > bounds.max_timeout_ms {
        return Err(IntegrationError::InvalidManifest(format!(
            "call-out timeout must be 1 to {} ms",
            bounds.max_timeout_ms
        )));
    }
    let (decision, failure) = match ask(provider, credential, request_body, egress, bounds).await {
        Ok(decision) => (decision, None),
        Err(err) => (
            decision_on_failure(provider.on_failure),
            Some(err.to_string()),
        ),
    };
    Ok(CalloutOutcome {
        verdict: apply_restrict_only_callout(local_verdict, decision, true)?,
        decision,
        failure,
    })
}

async fn ask(
    provider: &CalloutProvider,
    credential: Option<&str>,
    request_body: &Value,
    egress: &EgressPolicy,
    bounds: CalloutBounds,
) -> Result<CalloutDecision, IntegrationError> {
    let mut headers = BTreeMap::new();
    if let Some(token) = credential {
        headers.insert("authorization".to_owned(), format!("Bearer {token}"));
    }
    let request = HttpRequest {
        method: "POST".to_owned(),
        url: provider.endpoint_url.clone(),
        content_type: "application/json".to_owned(),
        headers,
        body: serde_json::to_vec(request_body)
            .map_err(|e| IntegrationError::MalformedPayload(e.to_string()))?,
    };
    let hosts = narrow_host_constraints(egress.host_constraints(), &provider.host_constraints)?;
    let policy = egress
        .clone()
        .with_host_constraints(hosts)
        .with_request_timeout_cap(Duration::from_millis(provider.timeout_ms))
        .with_max_response_bytes_cap(bounds.max_response_bytes);
    let response = send(&request, &policy).await?;
    if !(200..300).contains(&response.http_status) {
        return Err(IntegrationError::Transient(format!(
            "call-out provider returned HTTP {}",
            response.http_status
        )));
    }
    read_decision(provider, &response.body, bounds.max_response_bytes)
}

fn narrow_host_constraints(
    base: &[String],
    extra: &[String],
) -> Result<Vec<String>, IntegrationError> {
    if base.is_empty() {
        return Ok(extra.to_vec());
    }
    if extra.is_empty() {
        return Ok(base.to_vec());
    }
    let mut narrowed = Vec::new();
    for candidate in extra {
        if base
            .iter()
            .any(|allowed| matches_dns_suffix(candidate, allowed))
        {
            narrowed.push(candidate.clone());
        }
    }
    for candidate in base {
        if extra
            .iter()
            .any(|allowed| matches_dns_suffix(candidate, allowed))
            && !narrowed.contains(candidate)
        {
            narrowed.push(candidate.clone());
        }
    }
    if narrowed.is_empty() {
        return Err(IntegrationError::EgressDenied(
            "call-out host constraints do not overlap the caller's egress policy".to_owned(),
        ));
    }
    Ok(narrowed)
}

fn read_decision(
    provider: &CalloutProvider,
    body: &[u8],
    max_response_bytes: usize,
) -> Result<CalloutDecision, IntegrationError> {
    let base_bounds = (*CALLOUT_JSON_BOUNDS).ok_or_else(|| {
        IntegrationError::OutboxState("embedded REST JSON bounds unavailable".to_owned())
    })?;
    let json_bounds = JsonBounds {
        max_bytes: base_bounds.max_bytes.min(max_response_bytes),
        ..base_bounds
    };
    let answer = parse_json_bytes(body, json_bounds)
        .map_err(|e| IntegrationError::MalformedPayload(format!("call-out answer: {e}")))?;
    let value = answer
        .pointer(&provider.decision_pointer)
        .and_then(Value::as_str)
        .ok_or_else(|| {
            IntegrationError::MalformedPayload("call-out answer has no decision".to_owned())
        })?;
    if provider.deny_values.contains(value) {
        Ok(CalloutDecision::Deny)
    } else if provider.step_up_values.contains(value) {
        Ok(CalloutDecision::StepUp)
    } else if provider.allow_values.contains(value) {
        Ok(CalloutDecision::Abstain)
    } else {
        Err(IntegrationError::MalformedPayload(
            "call-out decision is not one the provider declares".to_owned(),
        ))
    }
}

const fn decision_on_failure(on_failure: OnFailure) -> CalloutDecision {
    match on_failure {
        OnFailure::Closed => CalloutDecision::Deny,
        OnFailure::Open => CalloutDecision::Abstain,
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU32, Ordering};
    use std::time::Duration;

    use axum::Router;
    use axum::routing::post;
    use serde_json::json;
    use tokio::net::TcpListener;

    use super::*;
    use crate::test_support::{loopback_policy, strict_policy};

    const BOUNDS: CalloutBounds = CalloutBounds {
        max_timeout_ms: 10_000,
        max_response_bytes: 65_536,
    };

    async fn provider_serving(
        answer: &'static str,
        delay: Duration,
        hits: Arc<AtomicU32>,
    ) -> CalloutProvider {
        let app = Router::new().route(
            "/check",
            post(move || {
                let hits = Arc::clone(&hits);
                async move {
                    hits.fetch_add(1, Ordering::SeqCst);
                    tokio::time::sleep(delay).await;
                    answer
                }
            }),
        );
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        CalloutProvider {
            endpoint_url: format!("http://{addr}/check"),
            timeout_ms: 300,
            on_failure: OnFailure::Closed,
            host_constraints: Vec::new(),
            decision_pointer: "/result/action".to_owned(),
            deny_values: BTreeSet::from(["BLOCK".to_owned()]),
            step_up_values: BTreeSet::from(["REVIEW".to_owned()]),
            allow_values: BTreeSet::from(["PASS".to_owned()]),
        }
    }

    async fn call(provider: &CalloutProvider, local: Verdict) -> CalloutOutcome {
        call_restrict_only_provider(
            provider,
            Some("tok"),
            &json!({"text": "x"}),
            local,
            true,
            &loopback_policy(),
            BOUNDS,
        )
        .await
        .expect("outcome")
    }

    #[tokio::test]
    async fn the_provider_can_deny_or_step_up_but_never_loosen() {
        let hits = Arc::new(AtomicU32::new(0));
        let deny = provider_serving(
            r#"{"result":{"action":"BLOCK"}}"#,
            Duration::ZERO,
            hits.clone(),
        )
        .await;
        assert_eq!(call(&deny, Verdict::Allow).await.verdict, Verdict::Deny);
        let step = provider_serving(
            r#"{"result":{"action":"REVIEW"}}"#,
            Duration::ZERO,
            hits.clone(),
        )
        .await;
        assert_eq!(call(&step, Verdict::Allow).await.verdict, Verdict::StepUp);
        let pass = provider_serving(r#"{"result":{"action":"PASS"}}"#, Duration::ZERO, hits).await;
        assert_eq!(call(&pass, Verdict::Deny).await.verdict, Verdict::Deny);
        assert_eq!(call(&pass, Verdict::Allow).await.verdict, Verdict::Allow);
    }

    #[tokio::test]
    async fn a_slow_provider_resolves_by_its_declared_failure_mode() {
        let hits = Arc::new(AtomicU32::new(0));
        let mut slow = provider_serving(
            r#"{"result":{"action":"PASS"}}"#,
            Duration::from_secs(3),
            hits,
        )
        .await;
        let closed = call(&slow, Verdict::Allow).await;
        assert_eq!(closed.verdict, Verdict::Deny);
        assert!(closed.failure.is_some());
        slow.on_failure = OnFailure::Open;
        let open = call(&slow, Verdict::Allow).await;
        assert_eq!(open.verdict, Verdict::Allow);
        assert!(open.failure.is_some());
    }

    #[tokio::test]
    async fn an_unreadable_answer_is_a_failure_not_an_allow() {
        let hits = Arc::new(AtomicU32::new(0));
        let odd = provider_serving(r#"{"result":{"action":"MAYBE"}}"#, Duration::ZERO, hits).await;
        let outcome = call(&odd, Verdict::Allow).await;
        assert_eq!(outcome.verdict, Verdict::Deny);
        assert!(outcome.failure.is_some());
    }

    #[tokio::test]
    async fn private_addresses_are_refused_unless_the_egress_policy_allows_them() {
        let hits = Arc::new(AtomicU32::new(0));
        let guarded = provider_serving(
            r#"{"result":{"action":"PASS"}}"#,
            Duration::ZERO,
            hits.clone(),
        )
        .await;
        let outcome = call_restrict_only_provider(
            &guarded,
            Some("tok"),
            &json!({"text": "x"}),
            Verdict::Allow,
            true,
            &strict_policy(),
            BOUNDS,
        )
        .await
        .expect("outcome");
        assert_eq!(outcome.verdict, Verdict::Deny);
        assert_eq!(hits.load(Ordering::SeqCst), 0, "the request never left");
    }

    #[tokio::test]
    async fn nothing_is_sent_without_a_content_grant_or_with_an_unbounded_timeout() {
        let hits = Arc::new(AtomicU32::new(0));
        let mut provider = provider_serving(
            r#"{"result":{"action":"PASS"}}"#,
            Duration::ZERO,
            hits.clone(),
        )
        .await;
        let policy = loopback_policy();
        let no_grant = call_restrict_only_provider(
            &provider,
            None,
            &json!({}),
            Verdict::Allow,
            false,
            &policy,
            BOUNDS,
        )
        .await;
        assert!(matches!(no_grant, Err(IntegrationError::ForbiddenScope(_))));
        provider.timeout_ms = BOUNDS.max_timeout_ms + 1;
        let too_long = call_restrict_only_provider(
            &provider,
            None,
            &json!({}),
            Verdict::Allow,
            true,
            &policy,
            BOUNDS,
        )
        .await;
        assert!(matches!(
            too_long,
            Err(IntegrationError::InvalidManifest(_))
        ));
        assert_eq!(hits.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn oversized_or_duplicate_key_callout_answers_are_rejected_and_hosts_only_narrow() {
        const LARGE_ANSWER: &str = r#"{"result":{"action":"PASS"},"pad":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}"#;
        let provider =
            provider_serving(LARGE_ANSWER, Duration::ZERO, Arc::new(AtomicU32::new(0))).await;
        let tiny_bounds = CalloutBounds {
            max_timeout_ms: 10_000,
            max_response_bytes: 64,
        };
        let oversized = call_restrict_only_provider(
            &provider,
            None,
            &json!({}),
            Verdict::Allow,
            true,
            &loopback_policy(),
            tiny_bounds,
        )
        .await
        .expect("outcome");
        assert_eq!(oversized.verdict, Verdict::Deny);
        assert!(
            oversized
                .failure
                .as_deref()
                .is_some_and(|f| f.contains("cap")),
            "{:?}",
            oversized.failure
        );

        let dup = provider_serving(
            r#"{"result":{"action":"PASS","action":"BLOCK"}}"#,
            Duration::ZERO,
            Arc::new(AtomicU32::new(0)),
        )
        .await;
        let dup_outcome = call(&dup, Verdict::Allow).await;
        assert_eq!(dup_outcome.verdict, Verdict::Deny);
        assert!(dup_outcome.failure.is_some());

        let caller_hits = Arc::new(AtomicU32::new(0));
        let open_provider = provider_serving(
            r#"{"result":{"action":"PASS"}}"#,
            Duration::ZERO,
            caller_hits.clone(),
        )
        .await;
        let narrowed = loopback_policy().with_host_constraints(vec!["allowed.example".to_owned()]);
        let blocked = call_restrict_only_provider(
            &open_provider,
            None,
            &json!({}),
            Verdict::Allow,
            true,
            &narrowed,
            BOUNDS,
        )
        .await
        .expect("outcome");
        assert_eq!(blocked.verdict, Verdict::Deny);
        assert_eq!(caller_hits.load(Ordering::SeqCst), 0);
        assert!(
            narrow_host_constraints(&["a.example".to_owned()], &["b.example".to_owned()]).is_err()
        );
        assert_eq!(
            narrow_host_constraints(&["example.com".to_owned()], &["api.example.com".to_owned()])
                .expect("narrow"),
            vec!["api.example.com".to_owned()]
        );
    }
}
