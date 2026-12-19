// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::BTreeMap;

use grdr_egress::{DeliveryOutcome, validate_url};
use grdr_model::{ActionClass, AssuranceLevel, ControlPoint, ProvenanceSource};
use jiff::Timestamp;
use serde_json::{Value, json};

use crate::outbox::Admission;
use crate::test_support::strict_policy;
use crate::{
    AuthScheme, CaptureCeiling, CircuitBreakerConfig, CircuitState, CodecKind, ConfigFieldSpec,
    ConfigFieldType, ConnectorDirection, ConnectorHealth, ConnectorKind, ConnectorManifest,
    ExportEnvelope, ExportStream, GrcControlStatus, GrcEvidenceInput, GrcPushPayload, GrcTarget,
    IntegrationError, IntegrationHost, IntegrationInstance, OutboxItemState, OutboxLimits,
    OutboxQueue, RateBudgetTracker, SaasParseLimits, SecretRef, StabilityClass, SupportTier,
    VendorApiCompat, build_grc_evidence_push, connector_assurance, parse_anthropic_compliance_page,
    parse_anthropic_compliance_page_with_limits, parse_openai_compliance_page, sanitize_inert_text,
};

fn ts(sec: i64) -> Timestamp {
    Timestamp::from_second(sec).expect("valid timestamp")
}

fn valid_sink_manifest() -> ConnectorManifest {
    ConnectorManifest {
        integration: "splunk-hec".into(),
        publisher: "com.example".into(),
        version: "1.0.0".into(),
        kind: ConnectorKind::Sink,
        family: "siem-http".into(),
        direction: ConnectorDirection::Out,
        support_tier: SupportTier::Tier1,
        stability: StabilityClass::Beta,
        vendor_api: VendorApiCompat {
            name: "splunk-hec".into(),
            tested: ">=9.1 <11".into(),
            verified: true,
            sunset: None,
        },
        config: vec![
            ConfigFieldSpec {
                key: "base_url".into(),
                field_type: ConfigFieldType::HttpsUrl,
                required: true,
                host_constraints: vec![".example.test".into()],
            },
            ConfigFieldSpec {
                key: "token".into(),
                field_type: ConfigFieldType::SecretRef,
                required: true,
                host_constraints: Vec::new(),
            },
        ],
        auth_scheme: AuthScheme::HeaderToken,
        codec: CodecKind::HecEvent,
        request_path: "/services/collector/event".into(),
        data_classes_read: vec!["identifier".into(), "structural".into()],
        capture_max: CaptureCeiling::Metadata,
        required_scopes: vec!["hec:write".into()],
        prohibited_commands: Vec::new(),
        prohibited_env_sets: Vec::new(),
    }
}

#[test]
fn integration_host_enforces_manifest_and_ssrf_rules() {
    let mut host = IntegrationHost::new();
    let mut bad_url_manifest = valid_sink_manifest();
    bad_url_manifest.request_path = "https://evil.test/steal".into();
    assert!(matches!(
        host.register_manifest(bad_url_manifest),
        Err(IntegrationError::InvalidManifest(_))
    ));

    let mut bad_tier = valid_sink_manifest();
    bad_tier.vendor_api.verified = false;
    assert!(matches!(
        host.register_manifest(bad_tier),
        Err(IntegrationError::InvalidManifest(_))
    ));

    let mut bad_action = valid_sink_manifest();
    bad_action.kind = ConnectorKind::Action;
    bad_action.required_scopes = vec!["falcon:script_execution".into()];
    assert!(matches!(
        host.register_manifest(bad_action),
        Err(IntegrationError::ForbiddenScope(_))
    ));

    let key = host
        .register_manifest(valid_sink_manifest())
        .expect("register valid manifest");

    let mut secrets = BTreeMap::new();
    secrets.insert(
        "token".into(),
        SecretRef {
            key: "splunk_hec_token".into(),
            store: "openbao".into(),
        },
    );
    let ssrf_instance = IntegrationInstance {
        instance_id: "inst-ssrf".into(),
        org_id: "org_1".into(),
        manifest_key: key.clone(),
        base_url: "https://169.254.169.254/latest".into(),
        secret_refs: secrets.clone(),
        health: ConnectorHealth::Healthy,
    };
    assert!(matches!(
        host.create_instance(ssrf_instance, &strict_policy()),
        Err(IntegrationError::EgressDenied(_))
    ));

    let valid_instance = IntegrationInstance {
        instance_id: "inst-ok".into(),
        org_id: "org_1".into(),
        manifest_key: key,
        base_url: "https://hec.example.test".into(),
        secret_refs: secrets,
        health: ConnectorHealth::Healthy,
    };
    host.create_instance(valid_instance, &strict_policy())
        .expect("create instance");
    assert!(host.instance("inst-ok").is_some());
}

#[test]
fn parses_anthropic_and_openai_compliance_payloads_at_al1_connector() {
    assert_eq!(connector_assurance().level(), AssuranceLevel::Al1Observed);

    let anth_json = br#"{
        "data": [{
            "id": "act_01",
            "type": "mcp_tool_call",
            "created_at": "2026-11-24T12:00:00Z",
            "actor": { "type": "user", "id": "usr_42", "email_address": "alice@example.test" },
            "session_id": "ses_anth_1",
            "tool_name": "github.create_issue",
            "target": "repo/org/app",
            "summary": "Created\u202E issue"
        }],
        "has_more": false
    }"#;
    let anth = parse_anthropic_compliance_page(anth_json, "dev-saas", "Anthropic API")
        .expect("parse anthropic");
    let first_anth = anth.first().expect("anthropic event");
    assert_eq!(first_anth.control_point, ControlPoint::Connector);
    assert_eq!(first_anth.action_class, ActionClass::McpCall);
    assert_eq!(first_anth.provenance, ProvenanceSource::Observed);
    assert!(!first_anth.summary.contains('\u{202E}'));

    let oai_json = br#"{
        "data": [{
            "id": "oai_01",
            "event_type": "tool_call",
            "timestamp": 1760000000,
            "user_id": "usr_99",
            "conversation_id": "conv_7",
            "tool_name": "code_interpreter",
            "target": "python_sandbox",
            "summary": "Ran analysis"
        }],
        "has_more": false
    }"#;
    let oai =
        parse_openai_compliance_page(oai_json, "dev-saas", "OpenAI Logs").expect("parse openai");
    let first_oai = oai.first().expect("openai event");
    assert_eq!(first_oai.control_point, ControlPoint::Connector);
    assert_eq!(first_oai.action_class, ActionClass::Exec);
    assert_eq!(first_oai.session_id, "conv_7");

    let mut tracker = RateBudgetTracker::new(600, 60, ts(1_760_000_000));
    assert_eq!(
        tracker
            .try_acquire(300, ts(1_760_000_010))
            .expect("acquire 300"),
        300
    );
    assert!(matches!(
        tracker.try_acquire(301, ts(1_760_000_020)),
        Err(IntegrationError::RateBudgetExceeded)
    ));
}

#[test]
fn builds_ciso_assistant_and_probo_grc_evidence_pushes() {
    let input = GrcEvidenceInput {
        organization_id: "org_01".into(),
        control_id: "CTRL-AI-04".into(),
        framework: "SOC2".into(),
        control_title: "Agent credential containment".into(),
        summary: "Containment enforced across 24 sessions".into(),
        assurance_level: AssuranceLevel::Al3Contained,
        finding_count: 2,
        blocked_count: 5,
        evidence_digest: "deadbeef01234567".into(),
        collected_at: ts(1_760_000_000),
        artifact_refs: vec!["s3://bucket/ev-1.json".into()],
    };

    let ciso = build_grc_evidence_push(GrcTarget::CisoAssistant, &input).expect("ciso");
    assert!(
        ciso.dedup_key
            .starts_with("grc:ciso_assistant:org_01:CTRL-AI-04:")
    );
    assert!(matches!(
        ciso.payload,
        GrcPushPayload::CisoAssistant(ref p) if p.status == GrcControlStatus::Active
    ));

    let probo = build_grc_evidence_push(GrcTarget::Probo, &input).expect("probo");
    assert!(probo.dedup_key.starts_with("grc:probo:org_01:CTRL-AI-04:"));
    assert!(matches!(
        probo.payload,
        GrcPushPayload::Probo(ref p) if p.framework == "SOC2" && p.blocked_count == 5
    ));
}

#[test]
fn outbox_circuit_breaker_transitions_closed_open_half_open_closed() {
    let mut queue = OutboxQueue::new(
        "dest-webhook-1",
        CircuitBreakerConfig {
            failure_threshold: 2,
            open_cooldown_secs: 60,
            half_open_success_threshold: 2,
        },
        OutboxLimits {
            max_items: 16,
            max_cursors: 16,
            dedup_ttl_ms: 60_000,
        },
    );

    let t0 = ts(1_760_000_000);
    let envelope = |record: &str, revision: u64, key: &str| ExportEnvelope {
        grdr_export: "1".into(),
        stream: ExportStream::Finding,
        record_id: record.into(),
        revision,
        dedup_key: key.into(),
        emitted_at: t0,
        organisation: "org_01".into(),
        replay: false,
        record: json!({"severity": "high"}),
    };
    let id1 = queue
        .enqueue(envelope("fnd_1", 1, "finding:fnd_1:1"))
        .expect("enqueue 1");
    let id2 = queue
        .enqueue(envelope("fnd_2", 2, "finding:fnd_2:2"))
        .expect("enqueue 2");

    assert_eq!(queue.admit(&id1, t0).expect("closed"), Admission::Dispatch);
    assert_eq!(queue.admit(&id2, t0).expect("closed"), Admission::Dispatch);

    let retryable = |reason: &str| DeliveryOutcome::RetryableFailure {
        http_status: 503,
        retry_after_secs: None,
        reason: reason.into(),
    };
    queue
        .record_delivery(&id1, retryable("503"), t0)
        .expect("record 1");
    assert!(matches!(
        queue.circuit_state(),
        CircuitState::Closed {
            consecutive_failures: 1
        }
    ));

    queue
        .record_delivery(&id2, retryable("503"), t0)
        .expect("record 2");
    assert!(matches!(queue.circuit_state(), CircuitState::Open { .. }));

    assert!(matches!(
        queue.admit(&id1, ts(t0.as_second().saturating_add(10))),
        Err(IntegrationError::CircuitOpen { .. })
    ));

    let t_probe = ts(t0.as_second().saturating_add(65));
    assert_eq!(
        queue.admit(&id1, t_probe).expect("half-open probe"),
        Admission::Dispatch
    );
    assert!(matches!(
        queue.circuit_state(),
        CircuitState::HalfOpen { .. }
    ));

    // A failed probe in HalfOpen trips immediately back to Open.
    queue
        .record_delivery(&id1, retryable("502"), t_probe)
        .expect("half-open failure");
    assert!(matches!(queue.circuit_state(), CircuitState::Open { .. }));

    let t_probe2 = ts(t_probe.as_second().saturating_add(65));
    assert_eq!(
        queue.admit(&id1, t_probe2).expect("re-probe"),
        Admission::Dispatch
    );
    // A second admission while the probe is in flight is deferred.
    assert_eq!(
        queue.admit(&id2, t_probe2).expect("probe in flight"),
        Admission::Defer
    );
    assert!(matches!(
        queue.circuit_state(),
        CircuitState::HalfOpen { .. }
    ));

    queue
        .record_delivery(
            &id1,
            DeliveryOutcome::Delivered {
                http_status: 200,
                bytes_sent: 0,
            },
            t_probe2,
        )
        .expect("probe 1 ok");
    assert_eq!(
        queue.admit(&id2, t_probe2).expect("re-probe 2"),
        Admission::Dispatch
    );
    queue
        .record_delivery(
            &id2,
            DeliveryOutcome::Delivered {
                http_status: 200,
                bytes_sent: 0,
            },
            ts(t_probe2.as_second().saturating_add(1)),
        )
        .expect("probe 2 ok");
    assert!(matches!(
        queue.circuit_state(),
        CircuitState::Closed {
            consecutive_failures: 0
        }
    ));
}

#[test]
fn rejects_ssrf_bypasses_manifest_injection_grc_delimiters_and_outbox_overwrites() {
    for bad_url in [
        "https://[::ffff:169.254.169.254]/latest",
        "https://[::127.0.0.1]/admin",
        "https://[fe80::1]/meta",
        "https://100.64.0.1/cgnat",
        "https://0.0.0.1/zero",
        "https://2130706433/decimal",
        "https://0x7f000001/hex",
        "https://localhost./admin",
        "https://api.example.test#frag",
        "https://api.example.test\\evil",
        "https://[::1%25eth0]/zone",
    ] {
        assert!(
            matches!(
                validate_url(bad_url, &strict_policy()).map_err(IntegrationError::from),
                Err(IntegrationError::EgressDenied(_))
            ),
            "expected SSRF guard to deny {bad_url}"
        );
    }

    // Reject unknown fields, protocol-relative request_path, and hyphenated deny_scopes.
    let mut host = IntegrationHost::new();
    let mut bad_path = valid_sink_manifest();
    bad_path.request_path = "//evil.test/collect".into();
    assert!(matches!(
        host.register_manifest(bad_path),
        Err(IntegrationError::InvalidManifest(_))
    ));
    for enc_path in ["/.%2e/admin", "/%2e./admin", "/v1/%2f../admin"] {
        let mut bad_enc = valid_sink_manifest();
        bad_enc.request_path = enc_path.into();
        assert!(matches!(
            host.register_manifest(bad_enc),
            Err(IntegrationError::InvalidManifest(_))
        ));
    }

    let mut bad_act = valid_sink_manifest();
    bad_act.kind = ConnectorKind::Ticket;
    bad_act.direction = ConnectorDirection::Act;
    bad_act.required_scopes = vec!["falcon:script-execution".into()];
    assert!(matches!(
        host.register_manifest(bad_act),
        Err(IntegrationError::ForbiddenScope(_))
    ));

    let raw_unknown = r#"{"key":"k","store":"s","extra":"smuggled"}"#;
    assert!(serde_json::from_str::<SecretRef>(raw_unknown).is_err());

    // Sanitizer strips expanded invisible/bidi controls and parser enforces payload limits.
    let cleaned = sanitize_inert_text("ok\u{061C}\u{200B}\u{FEFF}\u{E0041}end", 64);
    assert_eq!(cleaned, "okend");
    assert!(matches!(
        parse_anthropic_compliance_page_with_limits(
            br#"{"data":[],"has_more":false}"#,
            "dev",
            "Anthropic",
            SaasParseLimits {
                max_payload_bytes: 8,
                max_events_per_page: 10,
            }
        ),
        Err(IntegrationError::MalformedPayload(_))
    ));

    // GRC identifier validation rejects delimiter injection.
    let bad_grc = GrcEvidenceInput {
        organization_id: "org:injected".into(),
        control_id: "CTRL-1".into(),
        framework: "SOC2".into(),
        control_title: "t".into(),
        summary: "s".into(),
        assurance_level: AssuranceLevel::Al3Contained,
        finding_count: 0,
        blocked_count: 0,
        evidence_digest: "abcd".into(),
        collected_at: ts(1_760_000_000),
        artifact_refs: Vec::new(),
    };
    assert!(matches!(
        build_grc_evidence_push(GrcTarget::Probo, &bad_grc),
        Err(IntegrationError::InvalidGrcInput(_))
    ));

    // Outbox enqueue is idempotent and enforces max_items.
    let t0 = ts(1_760_000_000);
    let mut queue = OutboxQueue::new(
        "dest",
        CircuitBreakerConfig {
            failure_threshold: 3,
            open_cooldown_secs: 60,
            half_open_success_threshold: 1,
        },
        OutboxLimits {
            max_items: 1,
            max_cursors: 8,
            dedup_ttl_ms: 60_000,
        },
    );
    let env = ExportEnvelope {
        grdr_export: "1".into(),
        stream: ExportStream::Finding,
        record_id: "f1".into(),
        revision: 1,
        dedup_key: "finding:f1:1".into(),
        emitted_at: t0,
        organisation: "org_1".into(),
        replay: false,
        record: json!({}),
    };
    let id = queue.enqueue(env.clone()).expect("first enqueue");
    queue
        .record_delivery(
            &id,
            DeliveryOutcome::Delivered {
                http_status: 200,
                bytes_sent: 0,
            },
            t0,
        )
        .expect("deliver");
    queue.enqueue(env.clone()).expect("idempotent re-enqueue");
    assert!(matches!(
        queue.terminal_state(&id),
        Some(OutboxItemState::Delivered { .. })
    ));
    assert!(queue.item(&id).is_none());
    assert!(
        queue
            .enqueue(ExportEnvelope {
                dedup_key: "finding:f2:1".into(),
                record_id: "f2".into(),
                ..env
            })
            .is_ok()
    );
}

#[test]
fn outbox_cursor_waits_for_pending_deliveries() {
    let mut queue = OutboxQueue::new(
        "webhook",
        CircuitBreakerConfig {
            failure_threshold: 3,
            open_cooldown_secs: 60,
            half_open_success_threshold: 1,
        },
        OutboxLimits {
            max_items: 4,
            max_cursors: 4,
            dedup_ttl_ms: 60_000,
        },
    );
    let now = ts(1_760_000_000);
    let stream = ExportStream::Finding;
    for id in ["first", "second", "third", "fourth"] {
        queue
            .enqueue(ExportEnvelope {
                grdr_export: "1".into(),
                stream,
                record_id: id.into(),
                revision: 1,
                dedup_key: id.into(),
                emitted_at: now,
                organisation: "org-local".into(),
                replay: false,
                record: json!({}),
            })
            .unwrap();
    }
    queue.record_delivered("fourth", now).unwrap();
    queue.record_delivered("second", now).unwrap();
    assert!(queue.cursor(stream).is_none());
    queue.record_delivered("first", now).unwrap();
    assert_eq!(queue.cursor(stream).unwrap().last_acked_sequence, 2);
    queue
        .record_dead_letter("third", "sink rejection".into(), now)
        .unwrap();
    assert_eq!(queue.cursor(stream).unwrap().last_acked_sequence, 4);
}

#[tokio::test]
async fn signed_webhook_receiver_verifies_the_wire_body_and_rotation_keys() {
    use axum::Router;
    use axum::body::Bytes;
    use axum::http::{HeaderMap, StatusCode};
    use axum::routing::post;
    use grdr_crypto::SigningKeypair;
    use grdr_export::signatures::{
        DEFAULT_WEBHOOK_TOLERANCE_SECS, WebhookSigningKey, verify_standard_webhook_ed25519,
        verify_standard_webhook_hmac,
    };
    use grdr_model::{ApprovalGrade, FindingClass};

    use crate::notifications::{
        ChatButtonPolicy, NotificationAlert, NotificationChannelKind, NotificationRoute,
        QuietHoursPolicy, dispatch_notification,
    };
    use crate::test_support::loopback_policy;

    let ed25519 = SigningKeypair::from_seed([8; 32]);
    let previous_ed25519 = SigningKeypair::from_seed([7; 32]);
    let hmac = b"current-notification-test-key";
    let previous_hmac = b"previous-notification-test-key";
    let (receive, mut requests) = tokio::sync::mpsc::unbounded_channel();
    let app = Router::new().route(
        "/hook",
        post(move |headers: HeaderMap, body: Bytes| async move {
            receive.send((headers, body)).expect("receiver");
            StatusCode::OK
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let url = format!("http://{}/hook", listener.local_addr().expect("address"));
    let server = tokio::spawn(async move { axum::serve(listener, app).await });
    let alert = NotificationAlert {
        alert_id: "alert-signature".to_owned(),
        finding_class: FindingClass::Threat,
        severity_label: "high".to_owned(),
        title: "Notification".to_owned(),
        untrusted_summary: "A notification about caf\u{e9}".to_owned(),
        console_url: String::new(),
        rule_id: "rule-1".to_owned(),
        rule_min_grade: ApprovalGrade::G0,
        author_principal_id: "author".to_owned(),
        created_at: Timestamp::UNIX_EPOCH,
    };
    let buttons = ChatButtonPolicy {
        buttons_enabled: false,
    };
    let quiet = QuietHoursPolicy {
        enabled: false,
        start_hour_utc: 0,
        end_hour_utc: 0,
        bypass_for_tamper: false,
    };
    let policy = loopback_policy();
    let route = NotificationRoute {
        channel: NotificationChannelKind::SignedWebhook,
        endpoint_url: &url,
        routing_key: None,
        webhook_signing_keys: &[],
        quiet_hours_recheck_secs: 300,
    };
    assert!(matches!(
        dispatch_notification(route, &alert, &buttons, &quiet, "Brand", &policy).await,
        Err(IntegrationError::WebhookSigning(_))
    ));
    assert!(requests.try_recv().is_err());

    let rotated_ed25519 = [
        WebhookSigningKey::Ed25519(&ed25519),
        WebhookSigningKey::Ed25519(&previous_ed25519),
    ];
    let rotated_hmac = [
        WebhookSigningKey::HmacSha256(hmac),
        WebhookSigningKey::HmacSha256(previous_hmac),
    ];
    for keys in [&rotated_ed25519, &rotated_hmac] {
        let route = NotificationRoute {
            webhook_signing_keys: keys,
            ..route
        };
        let outcome = dispatch_notification(route, &alert, &buttons, &quiet, "Brand", &policy)
            .await
            .expect("deliver");
        assert!(matches!(outcome, DeliveryOutcome::Delivered { .. }));
        let (headers, body) = requests.try_recv().expect("request reached receiver");
        let header = |name| headers.get(name).expect("header").to_str().expect("text");
        let id = header("webhook-id");
        assert_eq!(id, alert.alert_id);
        let timestamp = header("webhook-timestamp").parse().expect("timestamp");
        let signature = header("webhook-signature");
        assert_eq!(signature.split_whitespace().count(), keys.len());
        let body = std::str::from_utf8(&body).expect("JSON");
        assert_eq!(
            serde_json::from_str::<Value>(body).expect("payload")["alert_id"],
            id
        );
        let changed_body = format!("{body} ");
        let verify = |key, body| {
            let now = Timestamp::now().as_second();
            match key {
                WebhookSigningKey::Ed25519(key) => verify_standard_webhook_ed25519(
                    id,
                    timestamp,
                    signature,
                    body,
                    &key.public_key_bytes(),
                    now,
                    DEFAULT_WEBHOOK_TOLERANCE_SECS,
                ),
                WebhookSigningKey::HmacSha256(secret) => verify_standard_webhook_hmac(
                    id,
                    timestamp,
                    signature,
                    body,
                    secret,
                    now,
                    DEFAULT_WEBHOOK_TOLERANCE_SECS,
                ),
            }
        };
        for key in keys {
            assert!(verify(*key, body).is_ok());
            assert!(verify(*key, &changed_body).is_err());
        }
    }
    server.abort();
}

#[tokio::test]
async fn chat_sink_reaches_an_internal_range_only_once_the_organisation_allows_it() {
    use axum::Router;
    use axum::http::StatusCode;
    use axum::routing::post;
    use grdr_model::{ApprovalGrade, FindingClass};

    use crate::notifications::{
        ChatButtonPolicy, NotificationAlert, NotificationChannelKind, NotificationRoute,
        QuietHoursPolicy, dispatch_notification,
    };
    use crate::test_support::loopback_policy;

    let app = Router::new().route("/hook", post(|| async { StatusCode::OK }));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    let url = format!("http://{addr}/hook");
    let route = NotificationRoute {
        webhook_signing_keys: &[],
        channel: NotificationChannelKind::Slack,
        endpoint_url: &url,
        routing_key: None,
        quiet_hours_recheck_secs: 300,
    };
    let alert = NotificationAlert {
        alert_id: "al-onsite".to_owned(),
        finding_class: FindingClass::Threat,
        severity_label: "high".to_owned(),
        title: "On-site chat".to_owned(),
        untrusted_summary: "detail".to_owned(),
        console_url: String::new(),
        rule_id: "rule-1".to_owned(),
        rule_min_grade: ApprovalGrade::G0,
        author_principal_id: "author".to_owned(),
        created_at: Timestamp::UNIX_EPOCH,
    };
    let buttons = ChatButtonPolicy {
        buttons_enabled: false,
    };
    let quiet = QuietHoursPolicy {
        enabled: false,
        start_hour_utc: 0,
        end_hour_utc: 0,
        bypass_for_tamper: false,
    };
    let refused = dispatch_notification(route, &alert, &buttons, &quiet, "Brand", &strict_policy())
        .await
        .expect_err("internal range refused by default");
    assert!(matches!(refused, IntegrationError::EgressDenied(_)));
    let delivered =
        dispatch_notification(route, &alert, &buttons, &quiet, "Brand", &loopback_policy())
            .await
            .expect("allowed range delivers");
    assert!(matches!(delivered, DeliveryOutcome::Delivered { .. }));
}

#[test]
fn capture_ceiling_names_round_trip_and_unknown_names_are_refused() {
    for ceiling in [
        CaptureCeiling::Metadata,
        CaptureCeiling::RedactedArguments,
        CaptureCeiling::Content,
    ] {
        assert_eq!(ceiling.as_str().parse::<CaptureCeiling>(), Ok(ceiling));
        assert_eq!(
            serde_json::to_value(ceiling).expect("serialise"),
            serde_json::Value::String(ceiling.as_str().to_owned()),
            "serde names must match as_str"
        );
    }
    assert!("everything".parse::<CaptureCeiling>().is_err());
}
