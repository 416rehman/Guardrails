// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::BTreeSet;

use grdr_export::redaction::RedactionPolicy;
use grdr_model::{
    ActionAttempt, ActionClass, AuditEntry, ControlPoint, DecisionReceipt, Finding, FindingClass,
    FindingLifecycle, FindingSeverity, IdentityMode, Mode, ProvenanceSource, SpanKind, Verdict,
};
use grdr_ports::{OrgId, SingleCtx};
use jiff::Timestamp;
use serde_json::Value;

use super::users::DirectoryUserRecord;
use super::{AppState, StorageBackend, StoreData};
use crate::feed::{changes_since, envelope};

const ORG_A: &str = "org-a";
const ORG_B: &str = "org-b";
const SECRET_NOTE: &str = "used Bearer sk-live-secret-token-value from /home/ada/.ssh/id_rsa";

fn attempt(tag: &str, user: &str, summary: &str) -> ActionAttempt {
    ActionAttempt {
        id: format!("att-{tag}"),
        session_id: format!("sess-{tag}"),
        device_id: format!("dev-{tag}"),
        device_name: format!("laptop-{tag}"),
        agent_name: "Claude Code".into(),
        action_class: ActionClass::Exec,
        control_point: ControlPoint::Hook,
        target: "cat /home/ada/.ssh/id_rsa".into(),
        summary: summary.into(),
        timestamp: Timestamp::UNIX_EPOCH,
        user_id: Some(user.into()),
        user_display: Some(format!("Person {user}")),
        turn_index: 0,
        span_id: None,
        parent_span_id: None,
        span_kind: SpanKind::default(),
        duration_ms: 0,
        provenance: ProvenanceSource::default(),
        secondary_actions: Vec::new(),
        skill_used: None,
        compaction: false,
        workload: None,
        attributes: Default::default(),
    }
}

fn receipt(tag: &str) -> DecisionReceipt {
    DecisionReceipt {
        receipt_id: format!("rcpt-{tag}"),
        attempt_id: format!("att-{tag}"),
        session_id: format!("sess-{tag}"),
        device_id: format!("dev-{tag}"),
        agent_name: "Claude Code".into(),
        action_class: ActionClass::Exec,
        control_point: ControlPoint::Hook,
        target: "cat /home/ada/.ssh/id_rsa".into(),
        verdict: Verdict::Deny,
        would_be: None,
        rule_id: Some("essentials.test".into()),
        pack_id: None,
        mode_applied: Some(Mode::Block),
        grant_id: None,
        reason: SECRET_NOTE.into(),
        next_step: "ask an admin".into(),
        receipt_digest: "digest".into(),
        decided_at: Timestamp::UNIX_EPOCH,
        key_id: None,
        signature: None,
        signature_verified: None,
        claimed_session_id: None,
        root_session_id: None,
    }
}

fn finding(tag: &str) -> Finding {
    Finding {
        id: format!("fnd-{tag}"),
        session_id: format!("sess-{tag}"),
        device_id: format!("dev-{tag}"),
        device_name: format!("laptop-{tag}"),
        agent_name: "Claude Code".into(),
        class: FindingClass::Threat,
        finding_class_other: None,
        severity: FindingSeverity::High,
        lifecycle: FindingLifecycle::Open,
        rule_id: None,
        title: "Credential read".into(),
        summary: SECRET_NOTE.into(),
        target: "/home/ada/.ssh/id_rsa".into(),
        detected_at: Timestamp::UNIX_EPOCH,
    }
}

fn audit_entry(tag: &str, org: &str) -> AuditEntry {
    AuditEntry {
        id: format!("aud-{tag}"),
        timestamp: Timestamp::UNIX_EPOCH,
        kind: "console.login".into(),
        actor: format!("admin-{tag}@example.test"),
        summary: "signed in".into(),
        target: "console".into(),
        org_id: Some(org.into()),
        policy_change: None,
    }
}

fn seed(data: &mut StoreData, tag: &str, org: &str) {
    let user = format!("usr-{tag}");
    data.respond
        .device_orgs
        .insert(format!("dev-{tag}"), org.into());
    data.attempts.push(attempt(tag, &user, SECRET_NOTE));
    data.receipts.push(receipt(tag));
    data.findings.push(finding(tag));
    data.audit.push(audit_entry(tag, org));
    data.user_directory.push(DirectoryUserRecord {
        id: user,
        display_name: format!("Person usr-{tag}"),
        email: format!("{tag}@example.test"),
        department: "Engineering".into(),
        idp_source: "oidc".into(),
        pseudonym_id: format!("prn_{tag}"),
    });
}

async fn state_with(seed_with: impl FnOnce(&mut StoreData)) -> AppState {
    let state = AppState::init(StorageBackend::Memory, true).expect("state");
    seed_with(&mut *state.inner.write().await);
    state
}

fn tenant(org: &str) -> SingleCtx {
    SingleCtx::new(OrgId::new(org).expect("org id"))
}

async fn download(state: &AppState, org: &str) -> Vec<Value> {
    state
        .org_ocsf_events(&tenant(org), org)
        .await
        .expect("ocsf download")
}

async fn stream_records(state: &AppState, org: &str) -> Vec<Value> {
    let guard = state.inner.read().await;
    changes_since(&guard, org, &BTreeSet::new())
        .0
        .iter()
        .map(|event| envelope(org, event).expect("envelope").record)
        .collect()
}

fn with_uid<'a>(events: &'a [Value], uid: &str) -> &'a Value {
    events
        .iter()
        .find(|event| event["metadata"]["uid"] == uid)
        .unwrap_or_else(|| panic!("no event `{uid}`"))
}

#[tokio::test]
async fn each_organisation_downloads_only_its_own_records() {
    let state = state_with(|data| {
        seed(data, "a", ORG_A);
        seed(data, "b", ORG_B);
    })
    .await;

    for (org, own, other) in [(ORG_A, "a", "b"), (ORG_B, "b", "a")] {
        let ocsf = serde_json::to_string(&download(&state, org).await).expect("json");
        let jsonl = state
            .org_audit_jsonl(&tenant(org), org)
            .await
            .expect("audit jsonl");
        for body in [&ocsf, &jsonl] {
            for kind in ["att", "rcpt", "fnd", "aud", "usr", "dev", "sess"] {
                assert!(
                    !body.contains(&format!("{kind}-{other}")),
                    "{org} sees {kind}-{other}"
                );
            }
        }
        for kind in ["rcpt", "fnd", "aud"] {
            assert!(
                ocsf.contains(&format!("{kind}-{own}")),
                "{org} lacks {kind}-{own}"
            );
        }
        assert!(jsonl.contains(&format!("rcpt-{own}")) && jsonl.contains(&format!("aud-{own}")));
    }
}

#[tokio::test]
async fn a_download_and_a_stream_write_the_same_bytes_for_the_same_receipt() {
    let state = state_with(|data| seed(data, "a", ORG_A)).await;
    let downloaded = download(&state, ORG_A).await;
    let streamed = stream_records(&state, ORG_A).await;

    for uid in ["rcpt-a", "fnd-a", "aud-a"] {
        let from_download = serde_json::to_string(with_uid(&downloaded, uid)).expect("json");
        let from_stream = serde_json::to_string(with_uid(&streamed, uid)).expect("json");
        assert_eq!(from_download, from_stream, "{uid}");
    }
}

#[tokio::test]
async fn a_download_and_a_stream_redact_a_secret_and_a_home_path_alike() {
    let state = state_with(|data| seed(data, "a", ORG_A)).await;
    let downloaded = serde_json::to_string(&download(&state, ORG_A).await).expect("json");
    let streamed = serde_json::to_string(&stream_records(&state, ORG_A).await).expect("json");
    let jsonl = state
        .org_audit_jsonl(&tenant(ORG_A), ORG_A)
        .await
        .expect("audit jsonl");

    for body in [&downloaded, &streamed, &jsonl] {
        assert!(!body.contains("sk-live"), "secret leaked: {body}");
        assert!(!body.contains("/home/ada"), "home path leaked: {body}");
    }
}

#[tokio::test]
async fn a_pseudonymous_organisation_shows_the_pseudonym_in_a_download_and_a_stream() {
    let state = state_with(|data| {
        seed(data, "a", ORG_A);
        data.privacy.identity_mode = IdentityMode::Pseudonymous;
    })
    .await;

    for events in [
        download(&state, ORG_A).await,
        stream_records(&state, ORG_A).await,
    ] {
        let event = with_uid(&events, "rcpt-a");
        assert_eq!(event["actor"]["user"]["uid"], "prn_a");
        let text = event.to_string();
        assert!(
            !text.contains("usr-a") && !text.contains("Person usr-a"),
            "{text}"
        );
    }
}

#[tokio::test]
async fn a_named_organisation_shows_the_person_in_a_download_and_a_stream() {
    let state = state_with(|data| seed(data, "a", ORG_A)).await;
    for events in [
        download(&state, ORG_A).await,
        stream_records(&state, ORG_A).await,
    ] {
        let user = &with_uid(&events, "rcpt-a")["actor"]["user"];
        assert_eq!(user["uid"], "usr-a");
        assert_eq!(user["name"], "Person usr-a");
    }
}

#[tokio::test]
async fn an_organisation_recording_metadata_only_exports_lengths_not_digests() {
    let state = state_with(|data| seed(data, "a", ORG_A)).await;
    let guard = state.inner.read().await;
    assert_eq!(
        super::export_download::export_redaction(&guard, ORG_A),
        RedactionPolicy::MetadataOnly
    );
    drop(guard);
    let text = serde_json::to_string(&download(&state, ORG_A).await).expect("json");
    assert!(!text.contains("sha256="), "{text}");
}
