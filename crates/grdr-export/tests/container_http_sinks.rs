// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

#[path = "../../grdr-integrations/tests/support/containers.rs"]
mod containers;

use std::collections::BTreeMap;
use std::error::Error;

use grdr_crypto::SigningKeypair;
use grdr_egress::{DeliveryOutcome, EgressPolicy, OrgEgressSettings};
use grdr_export::sinks::{
    HttpExportConfig, deliver_elastic_bulk, deliver_splunk_hec, deliver_webhook_ed25519,
};
use grdr_export::{
    DEFAULT_WEBHOOK_TOLERANCE_SECS, build_stream_envelope, find_mapping_manifest,
    verify_standard_webhook_ed25519,
};
use jiff::Timestamp;
use serde_json::{Value, json};

use containers::{RunningService, ServiceSpec, acquire, wait_http_ok};

const WIREMOCK_PORT: u16 = 8080;
const WIREMOCK: ServiceSpec = ServiceSpec {
    name: "wiremock",
    image: "wiremock/wiremock:3.13.0",
    entrypoint: None,
    ports: &[WIREMOCK_PORT],
    env: &[],
    args: &[],
};

struct Sink {
    base: String,
    _service: RunningService,
}

impl Sink {
    async fn start() -> Result<Option<Self>, Box<dyn Error>> {
        let Some(service) = acquire(&WIREMOCK)? else {
            return Ok(None);
        };
        let addr = service
            .addr(WIREMOCK_PORT)
            .ok_or("wiremock port not published")?;
        let base = format!("http://{addr}");
        wait_http_ok(&format!("{base}/__admin/health")).await?;
        let client = reqwest::Client::new();
        client
            .delete(format!("{base}/__admin/requests"))
            .send()
            .await?;
        client
            .delete(format!("{base}/__admin/mappings"))
            .send()
            .await?;
        Ok(Some(Self {
            base,
            _service: service,
        }))
    }

    async fn stub(
        &self,
        path: &str,
        status: u16,
        headers: Value,
        body: &str,
    ) -> Result<(), Box<dyn Error>> {
        let mapping = json!({
            "request": {"method": "POST", "urlPath": path},
            "response": {"status": status, "headers": headers, "body": body},
        });
        reqwest::Client::new()
            .post(format!("{}/__admin/mappings", self.base))
            .json(&mapping)
            .send()
            .await?
            .error_for_status()?;
        Ok(())
    }

    async fn received(&self, path: &str) -> Result<Vec<Value>, Box<dyn Error>> {
        let body = reqwest::Client::new()
            .post(format!("{}/__admin/requests/find", self.base))
            .json(&json!({"method": "POST", "urlPath": path}))
            .send()
            .await?
            .text()
            .await?;
        let journal: Value = serde_json::from_str(&body)?;
        Ok(journal
            .get("requests")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default())
    }

    fn config(&self, path: &str) -> Result<HttpExportConfig, Box<dyn Error>> {
        Ok(HttpExportConfig {
            endpoint_url: format!("{}{path}", self.base),
            egress: EgressPolicy::for_org(&OrgEgressSettings {
                allowed_internal_ranges: vec!["127.0.0.0/8".to_owned()],
                ..OrgEgressSettings::default()
            })?,
            extra_headers: BTreeMap::new(),
        })
    }
}

fn header<'a>(request: &'a Value, name: &str) -> Option<&'a str> {
    request
        .get("headers")?
        .as_object()?
        .iter()
        .find(|(key, _)| key.eq_ignore_ascii_case(name))
        .and_then(|(_, value)| value.as_str())
}

#[tokio::test]
async fn signed_webhook_arrives_with_a_verifiable_ed25519_signature() {
    let Some(sink) = Sink::start().await.expect("wiremock sink") else {
        return;
    };
    sink.stub("/webhook", 200, json!({}), "")
        .await
        .expect("stub");
    let keypair = SigningKeypair::generate().expect("keypair");
    let now = Timestamp::now().as_second();
    let body = r#"{"finding":"fnd-1","severity":"high"}"#;

    let outcome = deliver_webhook_ed25519(
        &sink.config("/webhook").expect("config"),
        "finding:fnd-1:1",
        body,
        &keypair,
        now,
    )
    .await
    .expect("deliver webhook");
    assert!(matches!(
        outcome,
        DeliveryOutcome::Delivered {
            http_status: 200,
            ..
        }
    ));

    let received = sink.received("/webhook").await.expect("journal");
    assert_eq!(received.len(), 1);
    let request = &received[0];
    assert_eq!(request["body"], body);
    let timestamp: i64 = header(request, "webhook-timestamp")
        .expect("timestamp header")
        .parse()
        .expect("numeric timestamp");
    verify_standard_webhook_ed25519(
        header(request, "webhook-id").expect("id header"),
        timestamp,
        header(request, "webhook-signature").expect("signature header"),
        request["body"].as_str().expect("body"),
        &keypair.public_key_bytes(),
        now,
        DEFAULT_WEBHOOK_TOLERANCE_SECS,
    )
    .expect("signature verifies against the received bytes");
}

#[tokio::test]
async fn splunk_hec_batch_carries_token_and_one_event_per_line() {
    let Some(sink) = Sink::start().await.expect("wiremock sink") else {
        return;
    };
    sink.stub(
        "/services/collector/event",
        200,
        json!({"Content-Type": "application/json"}),
        r#"{"text":"Success","code":0}"#,
    )
    .await
    .expect("stub");
    let manifest = find_mapping_manifest("ocsf", Some("1.9")).expect("ocsf manifest");
    let envelopes: Vec<_> = (1..=2)
        .map(|n| {
            build_stream_envelope(
                "finding",
                &format!("fnd-{n}"),
                1,
                "org_default",
                false,
                manifest.schema_ref(),
                json!({"time": 1_700_000_000_000_i64, "severity_id": 4}),
                "2026-11-10T00:00:00Z",
            )
        })
        .collect();

    let outcome = deliver_splunk_hec(
        &sink.config("/services/collector/event").expect("config"),
        "hec-token-123",
        "agent_security",
        &envelopes,
    )
    .await
    .expect("deliver hec");
    assert!(matches!(
        outcome,
        DeliveryOutcome::Delivered {
            http_status: 200,
            ..
        }
    ));

    let received = sink
        .received("/services/collector/event")
        .await
        .expect("journal");
    assert_eq!(received.len(), 1);
    assert_eq!(
        header(&received[0], "authorization"),
        Some("Splunk hec-token-123")
    );
    let lines: Vec<Value> = received[0]["body"]
        .as_str()
        .expect("body")
        .lines()
        .map(|line| serde_json::from_str(line).expect("hec event json"))
        .collect();
    assert_eq!(lines.len(), 2);
    assert!(lines.iter().all(|event| event["index"] == "agent_security"));
    assert_eq!(lines[0]["fields"]["grdr_dedup_key"], "finding:fnd-1:1");
    assert_eq!(lines[1]["fields"]["grdr_dedup_key"], "finding:fnd-2:1");
}

#[tokio::test]
async fn throttling_and_rejections_are_classified_for_the_outbox() {
    let Some(sink) = Sink::start().await.expect("wiremock sink") else {
        return;
    };
    sink.stub("/busy", 503, json!({"Retry-After": "7"}), "try later")
        .await
        .expect("stub");
    sink.stub("/rejected", 400, json!({}), "bad request")
        .await
        .expect("stub");
    let cfg = |path: &str| sink.config(path).expect("config");

    let busy = deliver_elastic_bulk(&cfg("/busy"), "{\"index\":{}}\n{}\n")
        .await
        .expect("busy outcome");
    assert!(matches!(
        busy,
        DeliveryOutcome::RetryableFailure {
            http_status: 503,
            retry_after_secs: Some(7),
            ..
        }
    ));

    let rejected = deliver_elastic_bulk(&cfg("/rejected"), "{\"index\":{}}\n{}\n")
        .await
        .expect("rejected outcome");
    assert!(matches!(
        rejected,
        DeliveryOutcome::DeadLetter {
            http_status: 400,
            ..
        }
    ));
}

#[tokio::test]
async fn elastic_bulk_item_errors_surface_as_partial_rejection() {
    let Some(sink) = Sink::start().await.expect("wiremock sink") else {
        return;
    };
    let bulk_response = json!({
        "took": 3,
        "errors": true,
        "items": [
            {"index": {"_id": "a", "status": 201}},
            {"index": {
                "_id": "b",
                "status": 400,
                "error": {"type": "mapper_parsing_exception", "reason": "failed to parse"}
            }}
        ]
    });
    sink.stub(
        "/_bulk",
        200,
        json!({"Content-Type": "application/json"}),
        &bulk_response.to_string(),
    )
    .await
    .expect("stub");

    let outcome = deliver_elastic_bulk(
        &sink.config("/_bulk").expect("config"),
        "{\"index\":{}}\n{}\n",
    )
    .await
    .expect("bulk outcome");
    assert!(matches!(
        outcome,
        DeliveryOutcome::PartialSuccessRejected {
            rejected_count: 1,
            ..
        }
    ));
}
