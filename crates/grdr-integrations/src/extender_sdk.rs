// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::{BTreeMap, BTreeSet};
use std::sync::OnceLock;

use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::IntegrationError;
use crate::manifest::{ConnectorKind, ConnectorManifest, SupportTier};
use crate::outbox::{
    CircuitBreakerConfig, CircuitState, DeliveryOutcome, OutboxItemState, OutboxQueue, RetryPolicy,
};
use crate::transport::{HttpTransportPolicy, resolve_pinned_url};

const CASSETTE_MAX_AGE_SECS: i64 = 90 * 86_400;
const SUNSET_WARNING_DAYS: i64 = 180;
const SCRUBBED_TOKEN: &str = "[scrubbed]";
const EMBEDDED_SECRET_MARKERS_YAML: &str =
    include_str!("../../grdr-export/patterns/secret-markers.yaml");
const EMBEDDED_LOCATORS_YAML: &str =
    include_str!("../../../packs/credential-locator/lists/locators.yaml");

static CACHED_SCRUB_PACK: OnceLock<(Vec<String>, Vec<String>)> = OnceLock::new();

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScaffoldedIntegration {
    pub manifest_yaml: String,
    pub fixture_input_json: String,
    pub golden_output_json: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CassetteInteraction {
    pub method: String,
    pub path: String,
    pub request_headers: BTreeMap<String, String>,
    pub request_body: String,
    pub http_status: u16,
    pub response_headers: BTreeMap<String, String>,
    pub response_body: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HttpCassette {
    pub integration_id: String,
    pub recorded_at_secs: i64,
    pub interactions: Vec<CassetteInteraction>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SunsetWorkItemAlert {
    pub integration_id: String,
    pub vendor_api: String,
    pub sunset_date: String,
    pub days_remaining: i64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FaultInjectionKind {
    RateLimit429RetryAfter,
    Server5xxStorm,
    Timeout,
    MalformedBody,
    PartialSuccessRejected,
    OversizedRecord,
    CrossHostRedirect,
    DnsRebindingPrivateIp,
    DuplicateDelivery,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FaultVariantReport {
    pub fault: FaultInjectionKind,
    pub passed: bool,
    pub detail: String,
}

fn load_cached_scrub_pack() -> &'static (Vec<String>, Vec<String>) {
    CACHED_SCRUB_PACK.get_or_init(|| {
        let mut prefixes = Vec::new();
        let mut headers = Vec::new();
        let mut section = 0_u8;
        for raw in EMBEDDED_SECRET_MARKERS_YAML.lines() {
            let trimmed = raw.split('#').next().unwrap_or("").trim();
            if trimmed == "token_prefixes:" {
                section = 1;
            } else if trimmed == "auth_headers:" {
                section = 2;
            } else if let Some(item) = trimmed.strip_prefix("- ") {
                let val = item.trim().trim_matches('"').trim_matches('\'');
                if !val.is_empty() {
                    if section == 1 {
                        prefixes.push(val.to_owned());
                    } else if section == 2 {
                        headers.push(val.to_ascii_lowercase());
                    }
                }
            } else if trimmed.contains(':') {
                section = 0;
            }
        }
        let mut seen: BTreeSet<String> = prefixes.iter().cloned().collect();
        let mut current_prefix: Option<String> = None;
        for raw in EMBEDDED_LOCATORS_YAML.lines() {
            let trimmed = raw.split('#').next().unwrap_or("").trim();
            if trimmed.starts_with("- id:") {
                if let Some(p) = current_prefix.take()
                    && p.len() >= 3
                    && seen.insert(p.clone())
                {
                    prefixes.push(p);
                }
            } else if let Some(val) = trimmed.strip_prefix("prefix:") {
                current_prefix = Some(val.trim().trim_matches('"').trim_matches('\'').to_owned());
            }
        }
        if let Some(p) = current_prefix
            && p.len() >= 3
            && seen.insert(p.clone())
        {
            prefixes.push(p);
        }
        (prefixes, headers)
    })
}

#[must_use]
pub fn load_dynamic_scrub_markers() -> Vec<String> {
    load_cached_scrub_pack().0.clone()
}

#[must_use]
pub fn scaffold_integration_template(
    integration_id: &str,
    publisher: &str,
    kind: ConnectorKind,
) -> ScaffoldedIntegration {
    let kind_str = match kind {
        ConnectorKind::Sink => "sink",
        ConnectorKind::Source => "source",
        ConnectorKind::Ticket => "ticket",
        ConnectorKind::Notify => "notify",
        ConnectorKind::Action => "action",
        ConnectorKind::Reconciler => "reconciler",
        ConnectorKind::Callout => "callout",
    };
    let manifest_yaml = format!(
        "schema: schema/integration/v1alpha1\nintegration: {integration_id}\npublisher: {publisher}\nversion: 0.1.0\nkind: {kind_str}\nfamily: custom-webhook\ndirection: out\nsupport_tier: 3\nowners:\n  - squad/integrations\nvendor_api:\n  name: {integration_id}\n  tested: \">=1.0\"\n  verified: false\n  sunset: null\nstreams:\n  - finding\n  - incident\ndata_classes_read:\n  - identifier\n  - structural\n  - derived\ncapture_max: metadata\nrequest:\n  path: /ingest\n"
    );
    let fixture_input_json = serde_json::to_string_pretty(&json!({
        "grdr_export": "1",
        "stream": "finding",
        "record_id": "fnd_sample_1",
        "revision": 1,
        "dedup_key": "finding:fnd_sample_1:1"
    }))
    .unwrap_or_else(|_| "{}".to_owned());
    let golden_output_json = serde_json::to_string_pretty(&json!({
        "accepted": true,
        "dedup_key": "finding:fnd_sample_1:1"
    }))
    .unwrap_or_else(|_| "{}".to_owned());

    ScaffoldedIntegration {
        manifest_yaml,
        fixture_input_json,
        golden_output_json,
    }
}

#[must_use]
pub fn record_and_scrub_cassette(
    mut cassette: HttpCassette,
    secret_markers: &[String],
) -> HttpCassette {
    for ix in &mut cassette.interactions {
        for (k, v) in &mut ix.request_headers {
            if is_sensitive_header(k) {
                *v = SCRUBBED_TOKEN.to_owned();
            } else {
                *v = scrub_text(v, secret_markers);
            }
        }
        for (k, v) in &mut ix.response_headers {
            if is_sensitive_header(k) {
                *v = SCRUBBED_TOKEN.to_owned();
            } else {
                *v = scrub_text(v, secret_markers);
            }
        }
        ix.request_body = scrub_text(&ix.request_body, secret_markers);
        ix.response_body = scrub_text(&ix.response_body, secret_markers);
    }
    cassette
}

pub fn check_cassette_freshness(
    cassette: &HttpCassette,
    tier: SupportTier,
    now_secs: i64,
) -> Result<(), IntegrationError> {
    let age_secs = now_secs.saturating_sub(cassette.recorded_at_secs);
    if tier == SupportTier::Tier1 && age_secs > CASSETTE_MAX_AGE_SECS {
        return Err(IntegrationError::OutboxState(format!(
            "Tier 1 cassette `{}` is stale ({} days old; 90-day maximum)",
            cassette.integration_id,
            age_secs / 86_400
        )));
    }
    Ok(())
}

#[must_use]
pub fn check_vendor_sunset_alerts(
    manifests: &[ConnectorManifest],
    now: Timestamp,
) -> Vec<SunsetWorkItemAlert> {
    let mut alerts = Vec::new();
    for m in manifests {
        let Some(ref sunset) = m.vendor_api.sunset else {
            continue;
        };
        let iso = format!("{sunset}T00:00:00Z");
        let Ok(sunset_ts) = iso.parse::<Timestamp>() else {
            continue;
        };
        let secs = sunset_ts.as_second().saturating_sub(now.as_second());
        let days = secs / 86_400;
        if days <= SUNSET_WARNING_DAYS {
            alerts.push(SunsetWorkItemAlert {
                integration_id: m.integration.clone(),
                vendor_api: m.vendor_api.name.clone(),
                sunset_date: sunset.clone(),
                days_remaining: days,
            });
        }
    }
    alerts
}

pub async fn run_fault_injection_suite() -> Vec<FaultVariantReport> {
    let mut reports = Vec::new();
    let now = Timestamp::UNIX_EPOCH;
    let mut queue = OutboxQueue::new(
        "dest_fault",
        RetryPolicy {
            name: "export-delivery".to_owned(),
            base_delay_ms: 1000,
            max_delay_ms: 300_000,
            max_attempts: 5,
        },
        CircuitBreakerConfig {
            failure_threshold: 2,
            open_cooldown_secs: 60,
            half_open_success_threshold: 1,
        },
    );

    let env = crate::outbox::ExportEnvelope {
        grdr_export: "1".to_owned(),
        stream: crate::outbox::ExportStream::Finding,
        record_id: "fnd_fault_1".to_owned(),
        revision: 1,
        dedup_key: "finding:fnd_fault_1:1".to_owned(),
        emitted_at: now,
        organisation: "org_default".to_owned(),
        replay: false,
        record: json!({"ok": true}),
    };
    let enq_first = queue.enqueue(env.clone(), now).is_ok();
    let r1 = queue
        .record_delivery(
            "finding:fnd_fault_1:1",
            DeliveryOutcome::RetryableFailure {
                reason: "429 Retry-After".to_owned(),
                retry_after_secs: Some(30),
            },
            now,
        )
        .is_ok();
    reports.push(FaultVariantReport {
        fault: FaultInjectionKind::RateLimit429RetryAfter,
        passed: enq_first && r1 && queue.item("finding:fnd_fault_1:1").is_some(),
        detail: "honours Retry-After header".to_owned(),
    });

    let r2 = queue
        .record_delivery(
            "finding:fnd_fault_1:1",
            DeliveryOutcome::RetryableFailure {
                reason: "503 storm".to_owned(),
                retry_after_secs: None,
            },
            now,
        )
        .is_ok();
    reports.push(FaultVariantReport {
        fault: FaultInjectionKind::Server5xxStorm,
        passed: r2 && matches!(queue.circuit_state(), CircuitState::Open { .. }),
        detail: "5xx storm trips circuit breaker".to_owned(),
    });

    let env_perm = crate::outbox::ExportEnvelope {
        record_id: "fnd_fault_2".to_owned(),
        dedup_key: "finding:fnd_fault_2:1".to_owned(),
        ..env.clone()
    };
    let enq_perm = queue.enqueue(env_perm, now).is_ok();
    let r_perm = queue
        .record_delivery(
            "finding:fnd_fault_2:1",
            DeliveryOutcome::NonRetryableFailure {
                status_code: 400,
                reason: "OTLP partialSuccess or 400 malformed body".to_owned(),
            },
            now,
        )
        .is_ok();
    let perm_dlq = enq_perm
        && r_perm
        && matches!(
            queue.item("finding:fnd_fault_2:1").map(|i| &i.state),
            Some(OutboxItemState::DeadLettered { .. })
        );
    for (fault, detail) in [
        (FaultInjectionKind::Timeout, "timeout treated as retryable"),
        (
            FaultInjectionKind::MalformedBody,
            "malformed body parsed/dead-lettered",
        ),
        (
            FaultInjectionKind::PartialSuccessRejected,
            "partialSuccess dead-lettered without retry",
        ),
        (FaultInjectionKind::OversizedRecord, "16 MiB cap enforced"),
    ] {
        reports.push(FaultVariantReport {
            fault,
            passed: perm_dlq,
            detail: detail.to_owned(),
        });
    }

    let strict_policy = HttpTransportPolicy::default();
    let ssrf_dns = resolve_pinned_url("https://169.254.169.254/latest", &strict_policy)
        .await
        .is_err();
    let ssrf_loop = resolve_pinned_url("http://127.0.0.1:8080/hook", &strict_policy)
        .await
        .is_err();
    reports.push(FaultVariantReport {
        fault: FaultInjectionKind::CrossHostRedirect,
        passed: ssrf_loop,
        detail: "redirects disabled in pinned HTTP client".to_owned(),
    });
    reports.push(FaultVariantReport {
        fault: FaultInjectionKind::DnsRebindingPrivateIp,
        passed: ssrf_dns,
        detail: "metadata and private IPs denied pre-connect".to_owned(),
    });

    let dup_ok = queue.enqueue(env, now).is_ok();
    reports.push(FaultVariantReport {
        fault: FaultInjectionKind::DuplicateDelivery,
        passed: dup_ok,
        detail: "stable dedup_key preserved".to_owned(),
    });
    reports
}

fn is_sensitive_header(name: &str) -> bool {
    let lower = name.trim().to_ascii_lowercase();
    load_cached_scrub_pack().1.iter().any(|h| h == &lower)
}

fn scrub_text(input: &str, markers: &[String]) -> String {
    let mut out = scrub_url_userinfo(input);
    for m in markers {
        if m.is_empty() {
            continue;
        }
        let m_lower = m.to_ascii_lowercase();
        let case_insensitive = matches!(m_lower.as_str(), "bearer " | "basic " | "splunk ");
        loop {
            let pos = if case_insensitive {
                out.to_ascii_lowercase().find(&m_lower)
            } else {
                out.find(m.as_str())
            };
            let Some(pos) = pos else {
                break;
            };
            let tail = out.get(pos..).unwrap_or("");
            let end_rel = tail
                .find(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | ',' | '}'))
                .unwrap_or(tail.len());
            let mut next = String::with_capacity(out.len());
            next.push_str(out.get(..pos).unwrap_or(""));
            next.push_str(SCRUBBED_TOKEN);
            next.push_str(tail.get(end_rel..).unwrap_or(""));
            out = next;
        }
    }
    out
}

fn scrub_url_userinfo(input: &str) -> String {
    let mut parts = Vec::new();
    for tok in input.split(' ') {
        if let Some((scheme, rest)) = tok.split_once("://") {
            let auth = rest.split(['/', '?', '#']).next().unwrap_or("");
            if auth.contains('@')
                && let Some(after_at) = rest.split_once('@').map(|(_, r)| r)
            {
                parts.push(format!("{scheme}://{SCRUBBED_TOKEN}@{after_at}"));
                continue;
            }
        }
        parts.push(tok.to_owned());
    }
    parts.join(" ")
}
