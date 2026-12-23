// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use axum::Router;
use axum::http::{HeaderMap, StatusCode};
use axum::routing::{post, put};
use grdr_crypto::SigningKeypair;
use grdr_egress::{DeliveryOutcome, EgressPolicy, OrgEgressSettings, validate_url};
use grdr_model::{ActionClass, ControlPoint, DecisionReceipt, Mode, Verdict};
use grdr_ports::{LakeRecord, OrgId, RetentionClass};
use grdr_schema::limits::load_embedded_limits;
use grdr_schema::{SchemaKind, schema_for, validate_json};
use jiff::Timestamp;
use serde_json::json;
use tokio::io::AsyncReadExt;
use tokio::net::TcpListener;

use crate::*;

fn loopback() -> OrgEgressSettings {
    OrgEgressSettings {
        allowed_internal_ranges: vec!["127.0.0.0/8".to_owned()],
        ..OrgEgressSettings::default()
    }
}

fn loopback_policy() -> EgressPolicy {
    EgressPolicy::for_org(&loopback()).expect("policy")
}

fn strict_policy() -> EgressPolicy {
    EgressPolicy::embedded().expect("policy")
}

fn sample_receipt(target: &str) -> DecisionReceipt {
    DecisionReceipt {
        receipt_id: "rcpt-1".into(),
        attempt_id: "att-1".into(),
        session_id: "sess-1".into(),
        device_id: "dev-1".into(),
        agent_name: "Claude Code".into(),
        action_class: ActionClass::NetRequest,
        control_point: ControlPoint::Proxy,
        target: target.into(),
        verdict: Verdict::Deny,
        would_be: None,
        rule_id: Some("essentials.egress-secrets".into()),
        pack_id: Some("pack-essentials".into()),
        mode_applied: Some(Mode::Block),
        grant_id: None,
        reason: "Secret token blocked before egress".into(),
        next_step: "Tell user".into(),
        receipt_digest: "deadbeef".into(),
        decided_at: Timestamp::UNIX_EPOCH,
        key_id: None,
        signature: None,
        signature_verified: None,
        claimed_session_id: None,
        root_session_id: None,
    }
}

#[test]
fn ocsf19_validates_against_grdr_schema_and_scrubs_dynamic_markers() {
    let r = sample_receipt("Bearer sk-secret-token-value");
    let val = receipt_to_ocsf19(&r, RedactionPolicy::StrictP8).expect("ocsf");
    assert!(validate_json(&schema_for(SchemaKind::OcsfEvent), &val).is_ok());
    let text = serde_json::to_string(&val).expect("serialize");
    assert!(!text.contains("sk-secret-token-value"));
    assert!(text.contains("[redacted secret material]"));
}

#[test]
fn signed_export_bundle_verifies_and_detects_tampering() {
    let kp = SigningKeypair::generate().expect("keypair");
    let receipts = vec![sample_receipt("https://api.example.com/v1/status")];
    let mut bundle = sign_export_bundle(
        "bundle-1",
        &receipts,
        ExportFormat::Ocsf19Jsonl,
        RedactionPolicy::StrictP8,
        &kp,
        Timestamp::UNIX_EPOCH,
    )
    .expect("sign bundle");

    assert!(verify_export_bundle(&bundle, &kp.public_key_b64()).is_ok());
    bundle.records_jsonl.push_str("\ntampered");
    assert!(verify_export_bundle(&bundle, &kp.public_key_b64()).is_err());
}

#[test]
fn declarative_manifests_map_ocsf13_ecs_asim_udm_and_splunk_cim() {
    let r = sample_receipt("https://api.example.com/v1/data");
    let manifests = embedded_mapping_manifests();
    assert!(manifests.len() >= 7);

    let ocsf19 = receipt_to_ocsf19(&r, RedactionPolicy::StrictP8).expect("ocsf");
    let ocsf13 = downconvert_ocsf19_to_13(&ocsf19);
    assert_eq!(ocsf13["metadata"]["version"], "1.3.0");

    let ecs = find_mapping_manifest("ecs", None).expect("ecs");
    let ecs_val = map_receipt_with_manifest(&r, ecs, RedactionPolicy::StrictP8).expect("ecs");
    assert_eq!(ecs_val["ecs"]["version"], "9.5.0");

    let asim = find_mapping_manifest("asim", None).expect("asim");
    let asim_val = map_receipt_with_manifest(&r, asim, RedactionPolicy::StrictP8).expect("asim");
    assert_eq!(asim_val["EventSchema"], "AgentEvent");

    let udm = find_mapping_manifest("udm", None).expect("udm");
    let udm_val = map_receipt_with_manifest(&r, udm, RedactionPolicy::StrictP8).expect("udm");
    assert_eq!(
        udm_val["security_result"]["rule_id"],
        "essentials.egress-secrets"
    );

    let cim = generate_splunk_cim_knowledge_objects(embedded_brand_identity());
    assert!(cim.props_conf.contains("FIELDALIAS-dest"));
    assert!(cim.props_conf.starts_with("[guardrails:ocsf:1.9]\n"));
    assert!(
        cim.saved_searches_conf
            .starts_with("[Guardrails_Finding_Summary]\n")
    );

    let mut rebranded = embedded_brand_identity().clone();
    rebranded.short_name = "Acme Sentinel".to_owned();
    let rebranded_cim = generate_splunk_cim_knowledge_objects(&rebranded);
    assert!(
        rebranded_cim
            .props_conf
            .starts_with("[acme_sentinel:ocsf:1.9]\n")
    );
    assert!(
        rebranded_cim
            .saved_searches_conf
            .starts_with("[Acme_Sentinel_Finding_Summary]\n")
    );
    assert!(
        !rebranded_cim
            .props_conf
            .to_lowercase()
            .contains("guardrails")
            && !rebranded_cim
                .saved_searches_conf
                .to_lowercase()
                .contains("guardrails")
    );
}

#[test]
fn cef_leef_rfc5424_and_rfc6587_parse_cleanly() {
    let r = sample_receipt("https://api.example.com/upload");
    let mut id = embedded_brand_identity().clone();
    id.iana_pen = None;
    let cef = format_cef_line(&r, RedactionPolicy::StrictP8, &id);
    let parsed_cef = parse_cef_line(&cef).expect("parse CEF");
    assert_eq!(parsed_cef.severity, 8);
    assert_eq!(
        parsed_cef.extensions.get("cs1").map(String::as_str),
        Some("essentials.egress-secrets")
    );

    let leef = format_leef_line(&r, RedactionPolicy::StrictP8, &id);
    let parsed_leef = parse_leef_line(&leef).expect("parse LEEF");
    assert_eq!(parsed_leef.severity, 8);

    let msg_no_pen =
        format_rfc5424_syslog(&cef, &id, 134, "sensor-1", "2026-11-10T00:00:00Z", "k1");
    assert!(msg_no_pen.contains(" - CEF:0|"));

    id.iana_pen = Some(61234);
    let msg_with_pen =
        format_rfc5424_syslog(&cef, &id, 134, "sensor-1", "2026-11-10T00:00:00Z", "k1");
    assert!(msg_with_pen.contains("[grdr@61234 dedup=\"k1\"]"));
    let framed = frame_rfc6587_octet(&msg_with_pen).expect("frame");
    assert!(framed.starts_with(format!("{} ", msg_with_pen.len()).as_bytes()));
}

#[test]
fn standard_webhooks_hmac_ed25519_and_rotation_verify() {
    let body = "{\"grdr_export\":\"1\"}";
    let secret = b"whsec-test-secret-bytes";
    let hmac_hdr = sign_standard_webhook_hmac("msg_1", 1_700_000_000, body, secret).expect("hmac");
    let rotated = format!("v1,invalidbase64== {}", hmac_hdr.webhook_signature);
    assert!(
        verify_standard_webhook_hmac(
            "msg_1",
            1_700_000_000,
            &rotated,
            body,
            secret,
            1_700_000_120,
            DEFAULT_WEBHOOK_TOLERANCE_SECS,
        )
        .is_ok()
    );
    assert!(
        verify_standard_webhook_hmac(
            "msg_1",
            1_700_000_000,
            &hmac_hdr.webhook_signature,
            body,
            secret,
            1_700_000_999,
            DEFAULT_WEBHOOK_TOLERANCE_SECS,
        )
        .is_err()
    );

    let kp = SigningKeypair::generate().expect("kp");
    let ed_hdr = sign_standard_webhook_ed25519("msg_2", 1_700_000_000, body, &kp).expect("ed25519");
    assert!(
        verify_standard_webhook_ed25519(
            "msg_2",
            1_700_000_000,
            &ed_hdr.webhook_signature,
            body,
            &kp.public_key_bytes(),
            1_700_000_050,
            DEFAULT_WEBHOOK_TOLERANCE_SECS,
        )
        .is_ok()
    );
}

#[test]
fn parquet_security_lake_and_zstd_framing_enforce_invariants() {
    let r = sample_receipt("https://api.example.com/resource");
    let ocsf13 =
        downconvert_ocsf19_to_13(&receipt_to_ocsf19(&r, RedactionPolicy::StrictP8).expect("ocsf"));
    let parquet_bytes =
        write_ocsf13_parquet_object(std::slice::from_ref(&ocsf13)).expect("parquet");
    assert_eq!(&parquet_bytes[..4], b"PAR1");
    assert_eq!(&parquet_bytes[parquet_bytes.len() - 4..], b"PAR1");

    let mut wrong_class = ocsf13.clone();
    wrong_class["class_uid"] = json!(6003);
    assert!(write_ocsf13_parquet_object(&[ocsf13, wrong_class]).is_err());

    let key = format_security_lake_object_key(
        "guardrails",
        "us-east-1",
        "123456789012",
        "20261110",
        2004,
        "1-50",
    )
    .expect("sl key");
    assert_eq!(
        key,
        "ext/guardrails/region=us-east-1/accountId=123456789012/eventDay=20261110/ocsf_2004_1-50.parquet"
    );

    let zst = compress_ndjson_zstd_frame(b"{\"ok\":true}\n").expect("zst");
    assert_eq!(&zst[..4], &[0x28, 0xB5, 0x2F, 0xFD]);
}

#[test]
fn egress_guard_blocks_ssrf_metadata_private_and_legacy_chronicle() {
    let strict = strict_policy();
    assert!(validate_url("http://hooks.example.com/in", &strict).is_err());
    assert!(validate_url("https://169.254.169.254/latest", &strict).is_err());
    assert!(validate_url("https://[::ffff:127.0.0.1]/hook", &strict).is_err());
    assert!(validate_url("https://10.0.0.5/hook", &strict).is_err());
    assert!(validate_chronicle_url("https://malachiteingestion-pa.googleapis.com/v2").is_err());

    let constrained = strict_policy().with_host_constraints(vec![".crowdstrike.com".to_owned()]);
    assert!(validate_url("https://hec.us2.crowdstrike.com/services", &constrained).is_ok());
    assert!(validate_url("https://evilcrowdstrike.com/services", &constrained).is_err());
}

#[tokio::test]
async fn live_http_sinks_and_syslog_deliver_against_loopback() {
    let seen_headers: Arc<Mutex<Vec<(String, String)>>> = Arc::new(Mutex::new(Vec::new()));
    let cap = Arc::clone(&seen_headers);

    let app = Router::new()
        .route(
            "/webhook",
            post({
                let cap = Arc::clone(&cap);
                move |hdrs: HeaderMap, body: String| async move {
                    let id = hdrs
                        .get("webhook-id")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("")
                        .to_owned();
                    cap.lock().expect("lock").push((id, body));
                    StatusCode::OK
                }
            }),
        )
        .route(
            "/otlp",
            post(|| async {
                (
                    StatusCode::OK,
                    "{\"partialSuccess\":{\"rejectedLogRecords\":\"2\",\"errorMessage\":\"bad schema\"}}",
                )
            }),
        )
        .route("/s3/obj", put(|| async { StatusCode::OK }));

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let cfg = HttpExportConfig {
        endpoint_url: format!("http://{addr}/webhook"),
        egress: loopback_policy(),
        extra_headers: BTreeMap::new(),
    };
    let kp = SigningKeypair::generate().expect("kp");
    let res = deliver_webhook_ed25519(
        &cfg,
        "finding:fnd_1:1",
        "{\"ok\":true}",
        &kp,
        Timestamp::now().as_second(),
    )
    .await
    .expect("deliver webhook");
    assert!(matches!(
        res,
        DeliveryOutcome::Delivered {
            http_status: 200,
            ..
        }
    ));
    assert_eq!(seen_headers.lock().expect("lock").len(), 1);

    let otlp_cfg = HttpExportConfig {
        endpoint_url: format!("http://{addr}/otlp"),
        ..cfg.clone()
    };
    let env = build_stream_envelope(
        "finding",
        "fnd-1",
        1,
        "org_default",
        false,
        find_mapping_manifest("ocsf", Some("1.9"))
            .expect("m")
            .schema_ref(),
        json!({"time": 1000, "severity_id": 4}),
        "2026-11-10T00:00:00Z",
    );
    let otlp_res = deliver_otlp_http(&otlp_cfg, OtlpWireFormat::Json, std::slice::from_ref(&env))
        .await
        .expect("deliver otlp");
    assert!(matches!(
        otlp_res,
        DeliveryOutcome::PartialSuccessRejected {
            rejected_count: 2,
            ..
        }
    ));

    let proto = encode_otlp_logs_protobuf(&[env]);
    assert!(!proto.is_empty());

    let s3_res = deliver_s3_sigv4_put(
        &format!("http://{addr}/s3/obj"),
        &cfg.egress,
        &AwsSigV4Credentials {
            access_key_id: "AKIAIOSFODNN7EXAMPLE".to_owned(),
            secret_access_key: "secret".to_owned(),
            session_token: None,
            region: "us-east-1".to_owned(),
            service: "s3".to_owned(),
        },
        "20261110T000000Z",
        "application/octet-stream",
        b"data".to_vec(),
    )
    .await
    .expect("s3 put");
    assert!(matches!(
        s3_res,
        DeliveryOutcome::Delivered {
            http_status: 200,
            ..
        }
    ));

    let syslog_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind syslog");
    let syslog_addr = syslog_listener.local_addr().expect("syslog addr");
    let rx_task = tokio::spawn(async move {
        let (mut sock, _) = syslog_listener.accept().await.expect("accept");
        let mut buf = Vec::new();
        let _ = sock.read_to_end(&mut buf).await;
        String::from_utf8(buf).expect("utf8")
    });
    let line = format_syslog_message("CEF:0|test", 134, "host1", "2026-11-10T00:00:00Z", "d1");
    let sent = deliver_syslog_rfc5425("127.0.0.1", syslog_addr.port(), &cfg.egress, false, &[line])
        .await
        .expect("syslog");
    assert!(sent > 10);
    let recvd = rx_task.await.expect("rx");
    assert!(recvd.contains("CEF:0|test"));
}

#[test]
fn lake_replay_skips_cursor_high_water_and_marks_replay() {
    let org = OrgId::new("org_default").expect("org");
    let rec = |id: &str, seq: u64| LakeRecord {
        event_id: id.to_owned(),
        device_id: "dev-1".to_owned(),
        epoch: 1,
        lane: "finding".to_owned(),
        seq,
        retention_class: RetentionClass::Decision,
        category: "threat".to_owned(),
        root_session_id: "sess-1".to_owned(),
        session_id: "sess-1".to_owned(),
        tool_call_id: None,
        observed_time_ms: 1000,
        monotonic_ns: seq,
        received_at_ms: 1000,
        schema_rev: 1,
        fields: BTreeMap::new(),
        content_fields: BTreeMap::new(),
        observables: Vec::new(),
    };
    let plan = LakeReplayPlan {
        destination_id: "dest-1".to_owned(),
        organisation_id: org,
        stream: "finding".to_owned(),
        from_seq: 1,
        through_seq: 5,
        reason: "cursor backfill".to_owned(),
    };
    let batch = replay_lake_records(&plan, &[rec("a", 3), rec("b", 1), rec("c", 2)], Some(1))
        .expect("replay");
    assert_eq!(batch.skipped_below_cursor, 1);
    assert_eq!(batch.envelopes.len(), 2);
    assert!(batch.envelopes.iter().all(|e| e.replay));
    assert_eq!(batch.envelopes[0].record_id, "c");
    assert_eq!(batch.envelopes[1].record_id, "a");
    assert_eq!(batch.new_high_water_seq, 3);
}

#[test]
fn redaction_p8_and_syslog_escaping_prevent_secret_and_log_injection() {
    let pack = default_secret_markers().expect("markers");
    assert!(pack.is_secret_key_name("Authorization"));
    assert!(!pack.is_secret_key_name("splunk "));

    let long_tail = format!("{} bearer tailsecret", "a".repeat(260));
    assert_eq!(
        redact_untrusted_text(&long_tail, RedactionPolicy::StrictP8),
        pack.replacement
    );
    assert_eq!(
        redact_untrusted_text(
            "https://user:pass123@example.com/hook",
            RedactionPolicy::StrictP8
        ),
        pack.replacement
    );
    assert_eq!(
        redact_untrusted_text("payload api_key=mysecret", RedactionPolicy::StrictP8),
        pack.replacement
    );

    let r = sample_receipt("https://api.example.com/private/path?secret=ok");
    let audit =
        format_receipt(&r, ExportFormat::AuditJsonl, RedactionPolicy::StrictP8).expect("audit");
    assert!(!audit.contains("/private/path"));
    assert!(!audit.contains("Secret token blocked before egress"));

    let mut inj = sample_receipt("ok");
    inj.rule_id = Some("rule.one=injected\r\ncs9=evil".to_owned());
    inj.device_id = "dev\tinjected=bad\nline".to_owned();
    let cef = format_cef_line(&inj, RedactionPolicy::StrictP8, embedded_brand_identity());
    assert!(cef.contains("cs1=rule.one\\=injected"));
    assert!(!cef.contains('\r') && !cef.contains('\n'));
    let leef = format_leef_line(&inj, RedactionPolicy::StrictP8, embedded_brand_identity());
    assert!(!leef.contains("dev\tinjected"));
    let mut rfc_identity = embedded_brand_identity().clone();
    rfc_identity.iana_pen = Some(61234);
    let rfc = format_rfc5424_syslog(
        "body\r\n<14>1 fake",
        &rfc_identity,
        134,
        "h1",
        "2026-11-10T00:00:00Z bad",
        "k]\\\"x\n",
    );
    assert!(!rfc.contains('\r') && !rfc.contains('\n'));
    assert!(rfc.contains("\\]"));
    assert!(!rfc.contains("2026-11-10T00:00:00Z"));
    assert!(rfc.starts_with("<134>1 - h1 "));
    assert!(
        ExportError::from(grdr_model::SecretMarkerError("x".to_owned()))
            .to_string()
            .starts_with("GRDR-EXP-0006")
    );
}

#[tokio::test]
async fn egress_blocks_ipv6_imds_transitions_redirects_oversize_and_syslog_timeouts() {
    let mut limits = load_embedded_limits().expect("limits").egress.delivery;
    limits.request_timeout_ms = 200;
    limits.max_response_bytes = 128;
    let permissive = EgressPolicy::from_limits(&limits)
        .with_org_settings(&loopback(), &limits)
        .expect("policy");
    let strict = strict_policy();
    for bad in [
        "https://[fd00:ec2::254]/latest",
        "https://[::169.254.169.254]/latest",
        "https://[64:ff9b::169.254.169.254]/latest",
        "https://[2002:a9fe:a9fe::1]/latest",
        "https://169.254.170.2/v2/credentials",
        "https://100.100.100.200/latest",
    ] {
        assert!(
            validate_url(bad, &strict).is_err(),
            "strict should block {bad}"
        );
        assert!(
            validate_url(bad, &permissive).is_err(),
            "metadata should block {bad}"
        );
    }
    assert!(validate_url("https://[64:ff9b:1::10]/hook", &strict).is_err());
    assert!(validate_url("https://[2001::1]/hook", &strict).is_err());
    assert!(validate_url("https://[fec0::1]/hook", &strict).is_err());
    assert!(validate_chronicle_url("https://evil.example.com/?next=malachiteingestion").is_ok());

    assert!(
        format_object_storage_key("org1", "stream", "h1", Some("../bad"), "1-2", "ndjson").is_ok()
    );
    assert!(format_object_storage_key("../org1", "stream", "h1", None, "1-2", "ndjson").is_err());

    let app = Router::new()
        .route(
            "/redir",
            post(|| async {
                (
                    StatusCode::FOUND,
                    [("location", "http://169.254.169.254/")],
                    "",
                )
            }),
        )
        .route(
            "/huge",
            post(|| async { (StatusCode::OK, "A".repeat(4096)) }),
        );
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let redir_cfg = HttpExportConfig {
        endpoint_url: format!("http://{addr}/redir"),
        egress: permissive.clone(),
        extra_headers: BTreeMap::new(),
    };
    let redir_err = deliver_http_post(&redir_cfg, "application/json", b"{}".to_vec())
        .await
        .expect_err("302 must not be followed");
    assert!(matches!(redir_err, ExportError::SinkUnavailable(_)));

    let huge_cfg = HttpExportConfig {
        endpoint_url: format!("http://{addr}/huge"),
        egress: permissive.clone(),
        extra_headers: BTreeMap::new(),
    };
    assert!(
        deliver_http_post(&huge_cfg, "application/json", b"{}".to_vec())
            .await
            .is_err()
    );

    let stalled = TcpListener::bind("127.0.0.1:0").await.expect("bind stall");
    let stall_addr = stalled.local_addr().expect("addr");
    let _hold = tokio::spawn(async move {
        let _s = stalled.accept().await;
        tokio::time::sleep(std::time::Duration::from_secs(2)).await;
    });
    assert!(
        deliver_syslog_rfc5425("127.0.0.1", stall_addr.port(), &permissive, true, &[])
            .await
            .is_err()
    );
    assert!(
        deliver_syslog_rfc5425(
            "evil.example.com",
            6514,
            &permissive
                .clone()
                .with_host_constraints(vec![".trusted.example".to_owned()]),
            false,
            &[]
        )
        .await
        .is_err()
    );

    for bad_syslog_host in [
        "user:pass@trusted.example",
        "trusted.example/path",
        "trusted.example?a=1",
        "trusted.example#frag",
        "[fd00:ec2::254]",
    ] {
        assert!(
            deliver_syslog_rfc5425(bad_syslog_host, 6514, &permissive, false, &[])
                .await
                .is_err(),
            "expected syslog SSRF/host rejection for {bad_syslog_host}"
        );
    }

    let cleaned =
        crate::redaction::strip_control_and_bidi("a\u{00AD}b\u{034F}c\u{2060}d\u{E0001}e", 64);
    assert_eq!(cleaned, "abcde");
}

#[tokio::test]
async fn refused_connection_is_transient_and_error_text_omits_the_url() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    drop(listener);
    let cfg = HttpExportConfig {
        endpoint_url: format!("http://{addr}/secret-webhook-path"),
        egress: loopback_policy(),
        extra_headers: BTreeMap::new(),
    };
    let err = deliver_http_post(&cfg, "application/json", b"{}".to_vec())
        .await
        .expect_err("connection refused");
    assert!(matches!(err, ExportError::Transient(_)), "{err:?}");
    let text = err.to_string();
    assert!(!text.contains("secret-webhook-path"), "{text}");
    assert!(!text.contains(&addr.port().to_string()), "{text}");
}

#[tokio::test]
async fn plain_http_is_refused_for_public_addresses_even_with_internal_ranges_allowed() {
    let cfg = HttpExportConfig {
        endpoint_url: "http://8.8.8.8/hook".to_owned(),
        egress: loopback_policy(),
        extra_headers: BTreeMap::new(),
    };
    let err = deliver_http_post(&cfg, "application/json", b"{}".to_vec())
        .await
        .expect_err("public plain http");
    assert!(matches!(err, ExportError::SinkUnavailable(_)), "{err:?}");
}

#[tokio::test]
async fn siem_sink_reaches_an_internal_range_only_once_the_organisation_allows_it() {
    let app = Router::new().route("/hec", post(|| async { StatusCode::OK }));
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    let env = build_stream_envelope(
        "finding",
        "fnd-onsite",
        1,
        "org_default",
        false,
        find_mapping_manifest("ocsf", Some("1.9"))
            .expect("m")
            .schema_ref(),
        json!({"time": 1000}),
        "2026-11-10T00:00:00Z",
    );
    let mut cfg = HttpExportConfig {
        endpoint_url: format!("http://{addr}/hec"),
        egress: strict_policy(),
        extra_headers: BTreeMap::new(),
    };
    let refused = deliver_splunk_hec(&cfg, "tok", "main", std::slice::from_ref(&env))
        .await
        .expect_err("internal range refused by default");
    assert!(matches!(refused, ExportError::SinkUnavailable(_)));
    cfg.egress = loopback_policy();
    let delivered = deliver_splunk_hec(&cfg, "tok", "main", &[env])
        .await
        .expect("allowed range delivers");
    assert!(matches!(delivered, DeliveryOutcome::Delivered { .. }));
}

fn read_pb_varint(input: &mut &[u8]) -> Option<u64> {
    let mut value = 0_u64;
    let mut shift = 0_u32;
    loop {
        let (&byte, rest) = input.split_first()?;
        *input = rest;
        let low = u64::from(byte & 0x7F);
        value |= low.checked_shl(shift)?;
        if byte & 0x80 == 0 {
            return Some(value);
        }
        shift = shift.checked_add(7)?;
        if shift >= 64 {
            return None;
        }
    }
}

fn decode_pb_fields<'a>(mut input: &'a [u8]) -> Vec<(u64, u64, &'a [u8])> {
    let mut out: Vec<(u64, u64, &'a [u8])> = Vec::new();
    while !input.is_empty() {
        let tag = read_pb_varint(&mut input).expect("valid protobuf tag");
        let field_num = tag >> 3;
        let wire_type = tag & 0x07;
        match wire_type {
            0 => {
                read_pb_varint(&mut input).expect("valid varint");
                out.push((field_num, wire_type, &[]));
            }
            1 => {
                let (slice, rest) = input.split_at_checked(8).expect("valid fixed64");
                input = rest;
                out.push((field_num, wire_type, slice));
            }
            2 => {
                let raw_len = read_pb_varint(&mut input).expect("valid length");
                let len = usize::try_from(raw_len).expect("length fits usize");
                let (slice, rest) = input.split_at_checked(len).expect("valid payload slice");
                input = rest;
                out.push((field_num, wire_type, slice));
            }
            other => panic!("unexpected protobuf wire type {other}"),
        }
    }
    out
}

fn decode_pb_kv(kv_bytes: &[u8]) -> (String, String) {
    let mut key = String::new();
    let mut val = String::new();
    for (field_num, wire_type, payload) in decode_pb_fields(kv_bytes) {
        assert_eq!(wire_type, 2, "KeyValue fields must be length-delimited");
        if field_num == 1 {
            key = String::from_utf8(payload.to_vec()).expect("utf8 key");
        } else if field_num == 2 {
            for (val_field, val_wire, val_payload) in decode_pb_fields(payload) {
                if val_field == 1 {
                    assert_eq!(val_wire, 2);
                    val = String::from_utf8(val_payload.to_vec()).expect("utf8 value");
                }
            }
        }
    }
    (key, val)
}

#[test]
fn otlp_protobuf_uses_resource_field_one_and_log_record_field_six_for_attributes() {
    let manifest = find_mapping_manifest("ocsf", Some("1.9")).expect("ocsf manifest");
    let env = build_stream_envelope(
        "finding",
        "fnd-pb-1",
        7,
        "org_default",
        false,
        manifest.schema_ref(),
        json!({"time": 1_700_000_000_000_i64, "severity_id": 4}),
        "2026-12-02T00:00:00Z",
    );

    let bytes = encode_otlp_logs_protobuf(&[env]);
    let req_fields = decode_pb_fields(&bytes);
    let [(_, _, res_logs)] = req_fields.as_slice() else {
        panic!("expected one ResourceLogs message");
    };

    let mut resource_attrs = Vec::new();
    let mut resource_unexpected_field_6 = false;
    let mut scope_name = None;
    let mut log_attrs = Vec::new();

    for (rl_field, _, rl_bytes) in decode_pb_fields(res_logs) {
        if rl_field == 1 {
            for (res_field, _, kv_bytes) in decode_pb_fields(rl_bytes) {
                if res_field == 1 {
                    resource_attrs.push(decode_pb_kv(kv_bytes));
                } else if res_field == 6 {
                    resource_unexpected_field_6 = true;
                }
            }
        } else if rl_field == 2 {
            for (sl_field, _, sl_bytes) in decode_pb_fields(rl_bytes) {
                if sl_field == 1 {
                    for (sc_field, _, sc_bytes) in decode_pb_fields(sl_bytes) {
                        if sc_field == 1 {
                            scope_name = Some(String::from_utf8(sc_bytes.to_vec()).expect("utf8"));
                        }
                    }
                } else if sl_field == 2 {
                    for (lr_field, wire, lr_bytes) in decode_pb_fields(sl_bytes) {
                        if lr_field == 6 {
                            assert_eq!(wire, 2);
                            log_attrs.push(decode_pb_kv(lr_bytes));
                        }
                    }
                }
            }
        }
    }

    assert!(!resource_unexpected_field_6);
    assert_eq!(
        resource_attrs,
        vec![(
            "service.name".to_owned(),
            crate::redaction::embedded_brand_identity()
                .product_uid
                .clone(),
        )]
    );
    assert_eq!(scope_name.as_deref(), Some("grdr.export"));
    assert_eq!(
        log_attrs,
        vec![
            ("grdr.dedup_key".to_owned(), "finding:fnd-pb-1:7".to_owned()),
            ("grdr.stream".to_owned(), "finding".to_owned()),
        ]
    );
}

#[tokio::test]
async fn a_webhook_is_signed_with_every_key_and_replies_are_read_by_their_class() {
    use crate::signatures::WebhookSigningKey;
    use crate::sinks::{ResponseClass, deliver_classified, deliver_webhook_signed};

    let seen: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let log = Arc::clone(&seen);
    let app = Router::new()
        .route(
            "/signed",
            post(move |headers: HeaderMap| {
                let log = Arc::clone(&log);
                async move {
                    let signature = headers
                        .get("webhook-signature")
                        .and_then(|value| value.to_str().ok())
                        .unwrap_or_default()
                        .to_owned();
                    log.lock().expect("lock").push(signature);
                    StatusCode::OK
                }
            }),
        )
        .route(
            "/bulk",
            post(|| async { r#"{"errors":true,"items":[{"index":{"_id":"1","status":400,"error":{"type":"mapper_parsing_exception","reason":"bad"}}}]}"# }),
        );
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    let cfg = |path: &str| HttpExportConfig {
        endpoint_url: format!("http://{addr}{path}"),
        egress: loopback_policy(),
        extra_headers: BTreeMap::new(),
    };

    let ed25519 = SigningKeypair::from_seed([9; 32]);
    let outcome = deliver_webhook_signed(
        &cfg("/signed"),
        "msg-1",
        "{}",
        &[
            WebhookSigningKey::Ed25519(&ed25519),
            WebhookSigningKey::HmacSha256(b"overlap key"),
        ],
        1_000,
    )
    .await
    .expect("signed delivery");
    assert!(matches!(outcome, DeliveryOutcome::Delivered { .. }));
    let signature = seen.lock().expect("lock")[0].clone();
    assert!(
        signature.starts_with("v1a,") && signature.contains(" v1,"),
        "{signature}"
    );

    let by_status = deliver_classified(
        &cfg("/bulk"),
        "application/x-ndjson",
        b"{}".to_vec(),
        ResponseClass::HttpStatus,
    )
    .await
    .expect("status class");
    assert!(matches!(by_status, DeliveryOutcome::Delivered { .. }));
    let by_items = deliver_classified(
        &cfg("/bulk"),
        "application/x-ndjson",
        b"{}".to_vec(),
        ResponseClass::ElasticBulkItems,
    )
    .await
    .expect("bulk class");
    assert!(matches!(
        by_items,
        DeliveryOutcome::PartialSuccessRejected {
            rejected_count: 1,
            ..
        }
    ));
}
