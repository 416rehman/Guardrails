// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use grdr_integrations::mailer::{SmtpAuthMode, SmtpSmartHostConfig, SmtpTlsMode, TextDirection};
use grdr_integrations::manifest::SecretRef;
use grdr_integrations::outbox::ExportStream;
use grdr_model::FindingSeverity;
use serde_json::Value;

use super::support::*;
use crate::auth::DEFAULT_TENANT;
use crate::feed::FeedSubscription;
use crate::feed::record::{FeedEvent, changes_since};
use crate::feed::render::{envelope, render_for_destination};
use crate::feed::subscription::EmailPreferences;
use crate::store::StoreData;
use crate::store::outbox::dispatch::OutboxDispatchPayload;
use crate::store::outbox::sink_spec::{SinkSettings, SinkSpec};

fn events_of(data: &StoreData) -> Vec<FeedEvent> {
    changes_since(data, DEFAULT_TENANT, true, &Default::default())
        .expect("changes")
        .0
}

fn test_store() -> StoreData {
    StoreData {
        identity_vault_root: Some(std::sync::Arc::new(grdr_crypto::Zeroizing::new(
            [0x42; grdr_crypto::SECRET_KEY_LEN],
        ))),
        ..StoreData::default()
    }
}

#[test]
fn an_exported_record_keeps_its_ids_and_title_but_not_the_raw_target() {
    let mut data = StoreData::default();
    let ceiling = crate::store::operator_ceiling::OperatorCeiling::from_snapshot(
        &crate::store::OperatorConfigSnapshot {
            revision_id: "rev-1".to_owned(),
            version: 1,
            capture_level: "metadata-and-signals".to_owned(),
            privacy_profile: "standard".to_owned(),
            retention_preset: "default".to_owned(),
            hot_days: 30,
            activity_days: 90,
            decision_days: 396,
            audit_days: 396,
            otlp_enabled: false,
            release_channel: "stable".to_owned(),
            summary: String::new(),
        },
    );
    data.held_ceiling = crate::store::operator_ceiling::HeldCeiling::Current {
        version: 1,
        ceiling,
        digest: [0; 32],
    };
    crate::store::surfaces_comply_seed::ensure_compliance_seeded_for(
        &mut data,
        DEFAULT_TENANT,
        jiff::Timestamp::UNIX_EPOCH,
    );
    if let Some(c) = data.surfaces.compliance_by_org.get_mut(DEFAULT_TENANT) {
        c.capture_level = "metadata-and-signals".to_owned();
    }
    data.findings.push(finding("fnd_1", FindingSeverity::High));
    let events = events_of(&data);
    let envelope = envelope(DEFAULT_TENANT, &events[0]).expect("envelope");
    let text = serde_json::to_string(&envelope).expect("json");
    assert!(text.contains("fnd_1") && text.contains("Credential read"));
    assert!(!text.contains(".aws/credentials"), "{text}");
    assert_eq!(envelope.record["class_uid"], 2004);
    assert!(
        envelope.record["resources"][0]["name"]
            .as_str()
            .is_some_and(|t| t.starts_with("[redacted"))
    );
    assert_eq!(envelope.dedup_key, "finding:fnd_1:1");
}

#[test]
fn record_ids_from_devices_lose_control_characters_and_stay_bounded() {
    let mut data = test_store();
    let hostile = format!("rcpt\r\n<13>injected\u{202e}{}", "x".repeat(5_000));
    data.receipts.push(denied_receipt(&hostile));
    let events = events_of(&data);
    let id = &events[0].record_id;
    assert!(!id.contains(['\r', '\n', '\u{202e}']), "{id}");
    assert!(id.chars().count() <= 240, "{}", id.chars().count());
    assert!(!events[0].dedup_key().contains('\n'));
}

#[test]
fn observed_actions_a_policy_would_have_stopped_reach_the_decision_stream() {
    let mut data = test_store();
    let mut receipt = denied_receipt("rcpt_obs");
    receipt.verdict = grdr_model::Verdict::Allow;
    receipt.would_be = Some(grdr_model::Verdict::Deny);
    data.receipts.push(receipt);
    let mut plain_allow = denied_receipt("rcpt_plain");
    plain_allow.verdict = grdr_model::Verdict::Allow;
    data.receipts.push(plain_allow);
    let ids: Vec<String> = events_of(&data).into_iter().map(|e| e.record_id).collect();
    assert_eq!(ids, vec!["rcpt_obs".to_owned()]);
}

#[test]
fn every_sink_kind_gets_the_payload_shape_it_takes() {
    let mut data = test_store();
    data.receipts.push(denied_receipt("rcpt_1"));
    let events = events_of(&data);
    let refs: Vec<&FeedEvent> = events.iter().collect();
    let addr: std::net::SocketAddr = "127.0.0.1:9".parse().expect("addr");
    let secret = SecretRef {
        key: "tok".to_owned(),
        store: "env".to_owned(),
    };
    let render = |sink: SinkSpec| {
        let dest = destination("d", addr, sink, subscription(&[ExportStream::Decision]));
        render_for_destination(&dest, DEFAULT_TENANT, &refs, None, 100).expect("render")
    };

    for sink in [
        SinkSpec::webhook_ed25519(),
        SinkSpec::splunk_hec(secret.clone(), "main", false),
        SinkSpec::otlp_http_json(),
        SinkSpec::otlp_http_protobuf(),
    ] {
        let jobs = render(sink);
        let OutboxDispatchPayload::ExportEnvelopes { envelopes } = &jobs[0].payload else {
            panic!("expected envelopes");
        };
        assert_eq!(envelopes[0].dedup_key, "decision:rcpt_1:1");
        assert_eq!(envelopes[0].schema.dialect, "ocsf");
    }

    let bulk = render(SinkSpec::elastic_bulk("grdr-events"));
    let OutboxDispatchPayload::ElasticBulk { ndjson_body } = &bulk[0].payload else {
        panic!("expected a bulk body");
    };
    assert!(ndjson_body.contains("grdr-events") && ndjson_body.contains("rcpt_1"));

    let udm = render(SinkSpec::chronicle_udm(secret));
    let OutboxDispatchPayload::JsonBatch { body_json } = &udm[0].payload else {
        panic!("expected a UDM batch");
    };
    let parsed: Value = serde_json::from_str(body_json).expect("json");
    assert_eq!(parsed["entries"].as_array().map(Vec::len), Some(1));

    let syslog = render(SinkSpec::syslog_rfc5425(6514, true));
    let OutboxDispatchPayload::SyslogLines { rfc5424_lines } = &syslog[0].payload else {
        panic!("expected syslog lines");
    };
    assert!(rfc5424_lines[0].starts_with('<') && rfc5424_lines[0].contains("CEF:0|"));
    assert!(!rfc5424_lines[0].contains(".aws/credentials"));

    let leef = render(SinkSpec::of("syslog_leef").with_settings(SinkSettings {
        port: Some(6514),
        use_tls: Some(true),
        ..SinkSettings::default()
    }));
    let OutboxDispatchPayload::SyslogLines { rfc5424_lines } = &leef[0].payload else {
        panic!("expected syslog lines");
    };
    assert!(rfc5424_lines[0].contains("LEEF:2.0|") && !rfc5424_lines[0].contains("CEF:0|"));

    let sentinel = render(SinkSpec::of("sentinel_logs"));
    let OutboxDispatchPayload::JsonBatch { body_json } = &sentinel[0].payload else {
        panic!("expected Sentinel rows");
    };
    let rows: Value = serde_json::from_str(body_json).expect("json");
    assert_eq!(rows.as_array().map(Vec::len), Some(1));
}

#[test]
fn findings_and_ask_escalations_become_mail_in_the_recipients_language() {
    let mut data = StoreData::default();
    data.findings.push(finding("fnd_1", FindingSeverity::High));
    data.approvals.push(pending_approval("apr_1"));
    let events = events_of(&data);
    let refs: Vec<&FeedEvent> = events.iter().collect();
    let addr: std::net::SocketAddr = "127.0.0.1:9".parse().expect("addr");
    let smtp = SinkSpec::smtp_smart_host(SmtpSmartHostConfig {
        host: "smtp.example.test".to_owned(),
        port: 587,
        ehlo_domain: "grdr.example.test".to_owned(),
        tls: SmtpTlsMode::StartTls,
        auth: SmtpAuthMode::None,
        dkim_signing_enabled: false,
    });
    let mail_for = |locale: &str| {
        let mut feed: FeedSubscription =
            subscription(&[ExportStream::Finding, ExportStream::Approval]);
        feed.email = Some(EmailPreferences {
            from_addr: "alerts@example.test".to_owned(),
            to_addrs: vec!["oncall@example.test".to_owned()],
            locale: locale.to_owned(),
            finding_path: "/findings/{id}".to_owned(),
            approval_path: "/approvals/{id}".to_owned(),
        });
        let dest = destination("mail", addr, smtp.clone(), feed);
        dest.validate().expect("valid");
        render_for_destination(&dest, DEFAULT_TENANT, &refs, Some(CONSOLE_URL), 100)
            .expect("render")
    };

    let english = mail_for("en-US");
    assert_eq!(english.len(), 2);
    let OutboxDispatchPayload::EmailMessage { message } = &english[0].payload else {
        panic!("expected a mail");
    };
    assert_eq!(message.to_addrs, vec!["oncall@example.test".to_owned()]);
    assert!(
        message.rendered.subject.contains("Credential read"),
        "{}",
        message.rendered.subject
    );
    assert!(
        message
            .rendered
            .text_body
            .contains("console.example.test/findings/fnd_1")
    );
    assert!(english[0].dedup_key.starts_with("mail:finding:fnd_1:1"));

    let arabic = mail_for("ar");
    let OutboxDispatchPayload::EmailMessage { message } = &arabic[0].payload else {
        panic!("expected a mail");
    };
    assert_eq!(message.rendered.direction, TextDirection::Rtl);
}

#[test]
fn an_approval_alert_names_the_person_the_device_belongs_to_as_its_author() {
    let mut data = StoreData::default();
    data.devices.push(device("dev-1", None));
    data.devices.push(device("dev-2", None));
    data.device_owners.insert(
        "dev-1".to_owned(),
        crate::store::DeviceOwner {
            user_id: "dana@acme.example".to_owned(),
            bound_at: jiff::Timestamp::UNIX_EPOCH,
        },
    );
    let mut second = pending_approval("apr_2");
    second.device_id = "dev-2".to_owned();
    data.approvals.push(pending_approval("apr_1"));
    data.approvals.push(second);
    let events = events_of(&data);
    let author = |id: &str| {
        let event = events.iter().find(|e| e.record_id == id).expect("event");
        crate::feed::alert::alert_for(event, "/f/{id}", "/a/{id}", None)
            .expect("alert")
            .author_principal_id
    };
    assert_eq!(author("apr_1"), "dana@acme.example", "not the device id");
    assert_eq!(
        author("apr_2"),
        "",
        "an unowned device has no author to compare"
    );
}
