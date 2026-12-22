// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::BTreeSet;

use grdr_export::redaction::RedactionPolicy;
use grdr_model::{
    ActionAttempt, ActionClass, ApprovalGrade, ApprovalRequest, ApprovalState, AuditEntry,
    ControlPoint, DecisionReceipt, Finding, FindingClass, FindingLifecycle, FindingSeverity,
    IdentityMode, Mode, PolicyAuditChange, PolicyAuditSource, PolicyRule, ProvenanceSource,
    RuleMatch, SpanKind, Verdict,
};
use grdr_ports::{OrgId, SingleCtx};
use jiff::Timestamp;
use serde_json::Value;

use super::surfaces_comply_seed::ensure_compliance_seeded_for;
use super::users::DirectoryUserRecord;
use super::{AppState, DeviceOwner, StorageBackend, StoreData};
use crate::feed::{changes_since, envelope};

const ORG_A: &str = "org-a";
const ORG_B: &str = "org-b";
const SECRET_TOKEN: &str = "Bearer sk-live-secret-token-value";
const SECRET_NOTE: &str = "used Bearer sk-live-secret-token-value from /home/ada/.ssh/id_rsa";

fn set_capture(data: &mut StoreData, org: &str, level: &str) {
    ensure_compliance_seeded_for(data, org, Timestamp::UNIX_EPOCH);
    if let Some(c) = data.surfaces.compliance_by_org.get_mut(org) {
        c.capture_level = level.to_owned();
    }
}

fn attempt(tag: &str, class: ActionClass, user: &str, summary: &str) -> ActionAttempt {
    ActionAttempt {
        id: format!("att-{tag}"),
        session_id: format!("sess-{tag}"),
        device_id: format!("dev-{tag}"),
        device_name: format!("laptop-{tag}"),
        agent_name: "Claude Code".into(),
        action_class: class,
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

fn receipt(tag: &str, receipt_id: &str, class: ActionClass) -> DecisionReceipt {
    DecisionReceipt {
        receipt_id: receipt_id.into(),
        attempt_id: format!("att-{tag}"),
        session_id: format!("sess-{tag}"),
        device_id: format!("dev-{tag}"),
        agent_name: "Claude Code".into(),
        action_class: class,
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

fn approval(tag: &str) -> ApprovalRequest {
    ApprovalRequest {
        id: format!("apr-{tag}"),
        receipt_id: format!("rcpt-{tag}"),
        session_id: format!("sess-{tag}"),
        device_id: format!("dev-{tag}"),
        device_name: format!("laptop-{tag}"),
        agent_name: "Claude Code".into(),
        action_class: ActionClass::Exec,
        target: "/home/ada/.ssh/id_rsa".into(),
        rule_id: "essentials.test".into(),
        rule_title: format!("Rule {SECRET_TOKEN} \x1b[31mred\x1b[0m"),
        required_grade: ApprovalGrade::G1,
        reason: SECRET_NOTE.into(),
        requested_at: Timestamp::UNIX_EPOCH,
        state: ApprovalState::Pending {
            expires_at: Timestamp::UNIX_EPOCH,
        },
    }
}

fn policy_change(tag: &str, approver: &str, cedar: &str) -> PolicyAuditChange {
    let rule = PolicyRule {
        id: format!("rule-{tag}"),
        title: format!("Rule {tag} {SECRET_TOKEN}"),
        description: format!("Desc {SECRET_TOKEN}"),
        mode: Mode::Block,
        min_grade: ApprovalGrade::G1,
        enabled: true,
        locked: false,
        matcher: RuleMatch {
            action_classes: vec![ActionClass::Exec],
            target_prefixes: vec![SECRET_TOKEN.into()],
            target_contains: vec![SECRET_TOKEN.into()],
            agents: Vec::new(),
        },
        hits: 0,
        would_ask_hits: 0,
        would_block_hits: 0,
        reason_template: format!("Reason {SECRET_TOKEN}"),
        cedar: Some(cedar.into()),
    };
    PolicyAuditChange {
        change_id: format!("chg-{tag}"),
        source: PolicyAuditSource::Console,
        source_ref: Some(SECRET_TOKEN.into()),
        approver: Some(approver.into()),
        pack_id: "pack-test".into(),
        revision_digest: None,
        before: Some(rule.clone()),
        after: Some(rule),
    }
}

fn audit_entry(tag: &str, org: &str, change: Option<PolicyAuditChange>) -> AuditEntry {
    AuditEntry {
        id: format!("aud-{tag}"),
        timestamp: Timestamp::UNIX_EPOCH,
        kind: "console.login".into(),
        actor: format!("admin-{tag}@example.test"),
        summary: "signed in".into(),
        target: "console".into(),
        org_id: Some(org.into()),
        policy_change: change.map(Box::new),
    }
}

fn seed(data: &mut StoreData, tag: &str, org: &str) {
    seed_with_class(data, tag, org, ActionClass::Exec, None);
}

fn seed_with_class(
    data: &mut StoreData,
    tag: &str,
    org: &str,
    class: ActionClass,
    change: Option<PolicyAuditChange>,
) {
    let user = format!("usr-{tag}");
    data.respond
        .device_orgs
        .insert(format!("dev-{tag}"), org.into());
    data.device_owners.insert(
        format!("dev-{tag}"),
        DeviceOwner {
            user_id: format!("owner-{tag}@example.test"),
            bound_at: Timestamp::UNIX_EPOCH,
        },
    );
    data.attempts.push(attempt(tag, class, &user, SECRET_NOTE));
    data.receipts
        .push(receipt(tag, &format!("rcpt-{tag}"), class));
    data.findings.push(finding(tag));
    data.approvals.push(approval(tag));
    data.audit.push(audit_entry(tag, org, change));
    data.user_directory.push(DirectoryUserRecord {
        id: user,
        display_name: format!("Person usr-{tag}"),
        email: format!("{tag}@example.test"),
        department: "Engineering".into(),
        idp_source: "oidc".into(),
        pseudonym_id: format!("prn_{tag}"),
    });
    data.user_directory.push(DirectoryUserRecord {
        id: format!("admin-{tag}"),
        display_name: format!("Admin {tag}"),
        email: format!("admin-{tag}@example.test"),
        department: "Security".into(),
        idp_source: "oidc".into(),
        pseudonym_id: format!("prn_admin_{tag}"),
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
    changes_since(&guard, org, false, &BTreeSet::new())
        .expect("changes")
        .0
        .iter()
        .map(|event| envelope(org, event).expect("envelope").record)
        .collect()
}

fn event_by_id<'a>(events: &'a [Value], event_id: &str) -> &'a Value {
    events
        .iter()
        .find(|event| event["metadata"]["uid"] == event_id)
        .unwrap_or_else(|| panic!("expected event missing from output"))
}

#[tokio::test]
async fn each_organisation_downloads_and_streams_only_its_own_records() {
    let state = state_with(|data| {
        seed(data, "a", ORG_A);
        seed(data, "b", ORG_B);
        data.privacy_by_org
            .entry(ORG_A.into())
            .or_default()
            .identity_mode = IdentityMode::Pseudonymous;
        set_capture(data, ORG_A, "metadata-only");
        set_capture(data, ORG_B, "metadata-and-signals");
    })
    .await;

    for (org, own, other) in [(ORG_A, "a", "b"), (ORG_B, "b", "a")] {
        let ocsf = serde_json::to_string(&download(&state, org).await).expect("json");
        let stream = serde_json::to_string(&stream_records(&state, org).await).expect("json");
        let jsonl = state
            .org_audit_jsonl(&tenant(org), org)
            .await
            .expect("audit jsonl");
        for body in [&ocsf, &stream, &jsonl] {
            for kind in [
                "att", "rcpt", "fnd", "apr", "aud", "usr", "dev", "sess", "owner", "admin",
            ] {
                assert!(
                    !body.contains(&format!("{kind}-{other}")),
                    "{org} sees {kind}-{other}"
                );
            }
        }
        for kind in ["rcpt", "fnd", "aud"] {
            assert!(
                ocsf.contains(&format!("{kind}-{own}")),
                "{org} download lacks {kind}-{own}"
            );
            assert!(
                stream.contains(&format!("{kind}-{own}")),
                "{org} stream lacks {kind}-{own}"
            );
        }
        assert!(stream.contains(&format!("apr-{own}")));
        assert!(
            jsonl.contains(&format!("rcpt-{own}"))
                && jsonl.contains(&format!("aud-{own}"))
                && jsonl.contains(&format!("fnd-{own}"))
                && jsonl.contains("\"record_type\":\"incident\""),
            "{jsonl}"
        );
    }

    let stream_a = serde_json::to_string(&stream_records(&state, ORG_A).await).expect("json");
    let stream_b = serde_json::to_string(&stream_records(&state, ORG_B).await).expect("json");
    assert!(!stream_a.contains("sha256="), "{stream_a}");
    assert!(stream_b.contains("sha256="), "{stream_b}");
}

#[tokio::test]
async fn a_download_and_a_stream_write_the_same_bytes_across_action_classes() {
    let state = state_with(|data| {
        set_capture(data, ORG_A, "metadata-and-signals");
        seed_with_class(data, "exec", ORG_A, ActionClass::Exec, None);
        seed_with_class(data, "file", ORG_A, ActionClass::FileWrite, None);
        seed_with_class(data, "conn", ORG_A, ActionClass::NetConnect, None);
        seed_with_class(data, "http", ORG_A, ActionClass::NetRequest, None);
    })
    .await;
    let downloaded = download(&state, ORG_A).await;
    let streamed = stream_records(&state, ORG_A).await;

    for tag in ["exec", "file", "conn", "http"] {
        for event_id in [
            format!("rcpt-{tag}"),
            format!("fnd-{tag}"),
            format!("aud-{tag}"),
        ] {
            let from_download =
                serde_json::to_string(event_by_id(&downloaded, &event_id)).expect("json");
            let from_stream =
                serde_json::to_string(event_by_id(&streamed, &event_id)).expect("json");
            assert_eq!(from_download, from_stream, "download and stream differ");
        }
    }
}

#[tokio::test]
async fn a_download_and_a_stream_redact_secrets_paths_approvals_and_policy_changes() {
    let state = state_with(|data| {
        set_capture(data, ORG_A, "metadata-and-signals");
        let chg = policy_change(
            "a",
            "admin-a@example.test",
            &format!("forbid (principal) // {SECRET_TOKEN}"),
        );
        seed_with_class(data, "a", ORG_A, ActionClass::Exec, Some(chg));
    })
    .await;
    let downloaded = serde_json::to_string(&download(&state, ORG_A).await).expect("json");
    let streamed = serde_json::to_string(&stream_records(&state, ORG_A).await).expect("json");
    let jsonl = state
        .org_audit_jsonl(&tenant(ORG_A), ORG_A)
        .await
        .expect("audit jsonl");

    for body in [&downloaded, &streamed, &jsonl] {
        assert!(!body.contains("sk-live"), "secret leaked: {body}");
        assert!(!body.contains("/home/ada"), "home path leaked: {body}");
        assert!(!body.contains("[31m"), "ANSI tail leaked: {body}");
    }
}

#[tokio::test]
async fn a_pseudonymous_organisation_masks_users_audit_actors_and_approvers() {
    let state = state_with(|data| {
        let chg = policy_change("a", "admin-a@example.test", "forbid (principal);");
        seed_with_class(data, "a", ORG_A, ActionClass::Exec, Some(chg));
        data.privacy.identity_mode = IdentityMode::Pseudonymous;
    })
    .await;

    let (expected_user, expected_admin) = {
        let guard = state.inner.read().await;
        let keys = super::identity_vault::org_vault_keys(&guard, ORG_A).expect("keys");
        (keys.pseudonym_for("usr-a"), keys.pseudonym_for("admin-a"))
    };
    for events in [
        download(&state, ORG_A).await,
        stream_records(&state, ORG_A).await,
    ] {
        let rcpt = event_by_id(&events, "rcpt-a");
        assert_eq!(rcpt["actor"]["user"]["uid"], expected_user);
        let aud = event_by_id(&events, "aud-a");
        assert_eq!(aud["actor"]["user"]["uid"], expected_admin);
        assert_eq!(aud["unmapped"]["policy_change"]["approver"], expected_admin);
        let text = aud.to_string();
        assert!(
            !text.contains("admin-a@example.test"),
            "audit actor email leaked"
        );
    }
    let jsonl = state
        .org_audit_jsonl(&tenant(ORG_A), ORG_A)
        .await
        .expect("audit jsonl");
    assert!(jsonl.contains(&expected_admin), "{jsonl}");
    assert!(!jsonl.contains("admin-a@example.test"), "{jsonl}");
}

#[tokio::test]
async fn a_named_organisation_shows_the_person_in_a_download_and_a_stream() {
    let state = state_with(|data| seed(data, "a", ORG_A)).await;
    for events in [
        download(&state, ORG_A).await,
        stream_records(&state, ORG_A).await,
    ] {
        let user = &event_by_id(&events, "rcpt-a")["actor"]["user"];
        assert_eq!(user["uid"], "usr-a");
        assert_eq!(user["name"], "Person usr-a");
    }
}

#[tokio::test]
async fn metadata_only_withholds_digests_and_cedar_across_download_stream_and_jsonl() {
    let state = state_with(|data| {
        let chg = policy_change("a", "admin-a@example.test", "forbid (\n  principal\n);");
        seed_with_class(data, "a", ORG_A, ActionClass::Exec, Some(chg));
    })
    .await;
    let guard = state.inner.read().await;
    assert_eq!(
        super::export_download::export_redaction(&guard, ORG_A),
        RedactionPolicy::MetadataOnly
    );
    drop(guard);
    let downloaded = serde_json::to_string(&download(&state, ORG_A).await).expect("json");
    let streamed = serde_json::to_string(&stream_records(&state, ORG_A).await).expect("json");
    let jsonl = state
        .org_audit_jsonl(&tenant(ORG_A), ORG_A)
        .await
        .expect("audit jsonl");
    for body in [&downloaded, &streamed, &jsonl] {
        assert!(!body.contains("sha256="), "{body}");
        assert!(!body.contains("forbid ("), "{body}");
    }
}

#[tokio::test]
async fn duplicate_attempt_keys_keep_every_receipt_in_downloads_and_streams() {
    let state = state_with(|data| {
        seed(data, "a", ORG_A);
        data.receipts
            .push(receipt("a", "rcpt-a-second", ActionClass::Exec));
    })
    .await;

    let downloaded = download(&state, ORG_A).await;
    let streamed = stream_records(&state, ORG_A).await;
    for event_id in ["rcpt-a", "rcpt-a-second"] {
        assert_eq!(
            event_by_id(&downloaded, event_id)["metadata"]["uid"],
            event_id
        );
        assert_eq!(
            event_by_id(&streamed, event_id)["metadata"]["uid"],
            event_id
        );
    }
}

#[tokio::test]
async fn foreign_directory_user_matching_pseudonymous_audit_emits_prn_masked() {
    let state = state_with(|data| {
        seed(data, "b", ORG_B);
        let chg = policy_change("a", "admin-b@example.test", "forbid (principal);");
        let mut entry = audit_entry("a", ORG_A, Some(chg));
        entry.actor = "admin-b@example.test".into();
        data.audit.push(entry);
        data.privacy_by_org
            .entry(ORG_A.into())
            .or_default()
            .identity_mode = IdentityMode::Pseudonymous;
    })
    .await;

    let (expected_actor, foreign_dir_pseudo) = {
        let guard = state.inner.read().await;
        let keys_a = super::identity_vault::org_vault_keys(&guard, ORG_A).expect("keys a");
        let keys_b = super::identity_vault::org_vault_keys(&guard, ORG_B).expect("keys b");
        (
            keys_a.pseudonym_for("admin-b@example.test"),
            keys_b.pseudonym_for("admin-b"),
        )
    };
    for events in [
        download(&state, ORG_A).await,
        stream_records(&state, ORG_A).await,
    ] {
        let aud = event_by_id(&events, "aud-a");
        assert_eq!(aud["actor"]["user"]["uid"], expected_actor);
        assert_eq!(aud["unmapped"]["policy_change"]["approver"], expected_actor);
        let text = aud.to_string();
        assert!(!text.contains("prn_admin_b"), "foreign pseudonym leaked");
        assert!(
            !text.contains(&foreign_dir_pseudo),
            "foreign vault pseudonym leaked"
        );
        assert!(
            !text.contains("admin-b@example.test"),
            "foreign email leaked"
        );
    }
    let jsonl = state
        .org_audit_jsonl(&tenant(ORG_A), ORG_A)
        .await
        .expect("audit jsonl");
    assert!(jsonl.contains(&expected_actor), "{jsonl}");
    assert!(!jsonl.contains("prn_admin_b"), "{jsonl}");
    assert!(!jsonl.contains(&foreign_dir_pseudo), "{jsonl}");
    assert!(!jsonl.contains("admin-b@example.test"), "{jsonl}");
}

#[tokio::test]
async fn masked_email_sentinel_never_matches_sealed_directory_users() {
    use super::identity_vault::{MASKED_EMAIL, org_vault_keys};
    use super::surfaces_exports::tenant_evidence_for_org;

    let state = state_with(|data| {
        seed(data, "a", ORG_A);
        seed(data, "b", ORG_B);
        for rec in &mut data.user_directory {
            rec.email = MASKED_EMAIL.into();
            rec.display_name = rec.pseudonym_id.clone();
        }
        data.user_directory.push(DirectoryUserRecord {
            id: "usr-unassigned".into(),
            display_name: "prn_unassigned".into(),
            email: MASKED_EMAIL.into(),
            department: "Legal".into(),
            idp_source: "oidc".into(),
            pseudonym_id: "prn_unassigned".into(),
        });
        data.identity_vault_subjects
            .entry(ORG_A.into())
            .or_default()
            .insert("usr-a".into(), "sealed-a".into());
        data.identity_vault_subjects
            .entry(ORG_A.into())
            .or_default()
            .insert("usr-unassigned".into(), "sealed-unassigned".into());
        data.identity_vault_subjects
            .entry(ORG_B.into())
            .or_default()
            .insert("usr-b".into(), "sealed-b".into());

        let foreign_chg = policy_change("b-mask", MASKED_EMAIL, "forbid (principal);");
        let mut foreign_entry = audit_entry("b-mask", ORG_B, Some(foreign_chg));
        foreign_entry.actor = MASKED_EMAIL.into();
        data.audit.push(foreign_entry);

        let own_chg = policy_change("a-mask", MASKED_EMAIL, "forbid (principal);");
        let mut own_entry = audit_entry("a-mask", ORG_A, Some(own_chg));
        own_entry.actor = MASKED_EMAIL.into();
        data.audit.push(own_entry);

        data.privacy_by_org
            .entry(ORG_A.into())
            .or_default()
            .identity_mode = IdentityMode::Pseudonymous;
    })
    .await;

    let (expected_sentinel_pseudo, user_a_pseudo) = {
        let guard = state.inner.read().await;
        let scoped_a = tenant_evidence_for_org(&guard, ORG_A, false);
        let dir_ids: BTreeSet<&str> = scoped_a
            .user_directory
            .iter()
            .map(|u| u.id.as_str())
            .collect();
        assert!(
            dir_ids.contains("usr-a"),
            "ORG_A sealed user dropped: {dir_ids:?}"
        );
        assert!(
            !dir_ids.contains("usr-b"),
            "ORG_B sealed user leaked: {dir_ids:?}"
        );
        assert!(
            !dir_ids.contains("usr-unassigned"),
            "unassigned sealed user pulled into ORG_A: {dir_ids:?}"
        );
        let subjects_a = scoped_a
            .identity_vault_subjects
            .get(ORG_A)
            .expect("ORG_A sealed subjects kept");
        assert!(subjects_a.contains_key("usr-a"));
        assert!(!subjects_a.contains_key("usr-unassigned"));
        assert!(!subjects_a.contains_key("usr-b"));

        let keys_a = org_vault_keys(&guard, ORG_A).expect("keys a");
        (
            keys_a.pseudonym_for(MASKED_EMAIL),
            keys_a.pseudonym_for("usr-a"),
        )
    };

    assert_ne!(expected_sentinel_pseudo, user_a_pseudo);
    for events in [
        download(&state, ORG_A).await,
        stream_records(&state, ORG_A).await,
    ] {
        let aud = event_by_id(&events, "aud-a-mask");
        assert_eq!(aud["actor"]["user"]["uid"], expected_sentinel_pseudo);
        assert_eq!(
            aud["unmapped"]["policy_change"]["approver"],
            expected_sentinel_pseudo
        );
        assert_ne!(aud["actor"]["user"]["uid"], user_a_pseudo);
        assert_ne!(aud["unmapped"]["policy_change"]["approver"], user_a_pseudo);
        let text = aud.to_string();
        assert!(!text.contains(MASKED_EMAIL), "masked email leaked: {text}");
    }
    let jsonl = state
        .org_audit_jsonl(&tenant(ORG_A), ORG_A)
        .await
        .expect("audit jsonl");
    assert!(jsonl.contains(&expected_sentinel_pseudo), "{jsonl}");
    assert!(!jsonl.contains(MASKED_EMAIL), "{jsonl}");
}

#[tokio::test]
async fn org_vault_keys_fails_closed_without_root_key() {
    let data = StoreData::default();
    let err = match super::identity_vault::org_vault_keys(&data, ORG_A) {
        Ok(_) => panic!("org_vault_keys must fail when identity_vault_root is None"),
        Err(err) => err,
    };
    assert_eq!(err.code, grdr_model::error::CODE_STORE_IO);
}
