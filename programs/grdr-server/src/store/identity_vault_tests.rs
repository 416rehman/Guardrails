// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use grdr_identity::VaultUnsealAuth;
use grdr_model::{
    ActionAttempt, ActionClass, AuditEntry, ControlPoint, Device, IdentityMode, PolicyAuditChange,
    PolicyAuditSource,
};
use grdr_proto::api::surfaces::{ApproveReidentificationRequest, RequestReidentificationRequest};
use jiff::{SignedDuration, Timestamp};

use super::export_download::{audit_jsonl, export_redaction, ocsf_events};
use super::identity_vault::{
    MASKED_EMAIL, open_directory_user_identity, org_vault_keys, seal_directory_user,
};
use super::users::{DirectoryUserRecord, UserDetailScope, build_user_profiles_for, mask_devices};
use super::{AppState, SERVER_ACTOR, StorageBackend};
use crate::auth::{AuthContext, AuthPlane, ConfirmAssertion, DEFAULT_TENANT, PrincipalKind};

fn auth_as(principal: &str, roles: &[&str]) -> AuthContext {
    AuthContext {
        principal_id: principal.into(),
        tenant_id: DEFAULT_TENANT.into(),
        plane: AuthPlane::Console,
        kind: PrincipalKind::Person,
        roles: roles.iter().map(ToString::to_string).collect(),
        token_scopes: None,
        sponsor: None,
        confirmation: ConfirmAssertion::StepUpVerified,
    }
}

fn sample_device(id: &str, user_id: &str, display: &str) -> Device {
    Device {
        id: id.into(),
        hostname: format!("{id}.local"),
        os: "linux".into(),
        arch: "x86_64".into(),
        install_profile: grdr_model::InstallProfile::User,
        daemon_version: "0.1.0".into(),
        online: true,
        hook_effective: true,
        agents: Vec::new(),
        mcp_servers: Vec::new(),
        artifacts: Vec::new(),
        user_id: Some(user_id.into()),
        user_display: Some(display.into()),
        last_seen: Timestamp::from_second(1_700_000_100).unwrap(),
        public_key: None,
        last_refusal: None,
    }
}

fn sample_attempt(id: &str, device_id: &str, user_id: &str, display: &str) -> ActionAttempt {
    ActionAttempt {
        id: id.into(),
        session_id: format!("ses-{id}"),
        device_id: device_id.into(),
        device_name: format!("{device_id}.local"),
        agent_name: "claude-code".into(),
        action_class: ActionClass::Exec,
        control_point: ControlPoint::Hook,
        target: "git status".into(),
        summary: "status check".into(),
        timestamp: Timestamp::from_second(1_700_000_200).unwrap(),
        user_id: Some(user_id.into()),
        user_display: Some(display.into()),
        ..Default::default()
    }
}

#[tokio::test]
async fn pseudonymous_mode_uses_vault_pseudonyms_across_users_devices_sessions_attempts_and_exports()
 {
    let state = AppState::init(StorageBackend::Memory, false).expect("state");
    {
        let mut guard = state.inner.write().await;
        guard.privacy.identity_mode = IdentityMode::Pseudonymous;
        guard
            .devices
            .push(sample_device("dev-obs", "usr_observed_9", "Observed Human"));
        guard.attempts.push(sample_attempt(
            "att-obs",
            "dev-obs",
            "usr_observed_9",
            "Observed Human",
        ));
        guard.audit.push(AuditEntry {
            policy_change: None,
            id: "aud-obs".into(),
            timestamp: Timestamp::from_second(1_700_000_300).unwrap(),
            kind: "policy.rule.updated".into(),
            actor: "usr_observed_9".into(),
            summary: "Rule updated".into(),
            target: "rule-1".into(),
            org_id: Some(DEFAULT_TENANT.into()),
        });
    }

    let expected_pseudo = {
        let guard = state.inner.read().await;
        org_vault_keys(&guard, DEFAULT_TENANT)
            .expect("vault keys")
            .pseudonym_for("usr_observed_9")
    };
    assert!(
        expected_pseudo.starts_with("prn_org_"),
        "expected org vault pseudonym, got {expected_pseudo}"
    );
    assert!(
        !expected_pseudo.contains("observed_9"),
        "pseudonym must not expose raw user id"
    );

    let users = state.users_for(DEFAULT_TENANT).await.expect("users");
    assert_eq!(users.len(), 1);
    assert_eq!(users[0].id, expected_pseudo);
    assert_eq!(users[0].display_name, expected_pseudo);
    assert_eq!(users[0].pseudonym_id, expected_pseudo);
    assert_eq!(users[0].email, MASKED_EMAIL);

    let raw_lookup = state
        .user_detail_for(
            DEFAULT_TENANT,
            "usr_observed_9",
            UserDetailScope::Console {
                principal_id: "investigator-1",
            },
        )
        .await;
    assert!(
        raw_lookup.is_err(),
        "pseudonymous mode must reject raw user_id lookups"
    );

    let detail = state
        .user_detail_for(
            DEFAULT_TENANT,
            &expected_pseudo,
            UserDetailScope::Console {
                principal_id: "investigator-1",
            },
        )
        .await
        .expect("detail by pseudonym");
    assert_eq!(detail.user.id, expected_pseudo);
    assert_eq!(detail.user.display_name, expected_pseudo);
    assert_eq!(
        detail.devices[0].user_id.as_deref(),
        Some(expected_pseudo.as_str())
    );
    assert_eq!(
        detail.devices[0].user_display.as_deref(),
        Some(expected_pseudo.as_str())
    );
    assert_eq!(
        detail.sessions[0].user_id.as_deref(),
        Some(expected_pseudo.as_str())
    );
    assert_eq!(
        detail.sessions[0].user_display.as_deref(),
        Some(expected_pseudo.as_str())
    );
    assert_eq!(
        detail.recent_attempts[0].user_id.as_deref(),
        Some(expected_pseudo.as_str())
    );
    assert_eq!(
        detail.recent_attempts[0].user_display.as_deref(),
        Some(expected_pseudo.as_str())
    );

    let mut devices = vec![sample_device("dev-obs", "usr_observed_9", "Observed Human")];
    let guard = state.inner.read().await;
    mask_devices(&mut devices, &guard, DEFAULT_TENANT).expect("mask devices");
    assert_eq!(
        devices[0].user_id.as_deref(),
        Some(expected_pseudo.as_str())
    );
    assert_eq!(
        devices[0].user_display.as_deref(),
        Some(expected_pseudo.as_str())
    );

    let redaction = export_redaction(&guard, DEFAULT_TENANT);
    let ocsf = ocsf_events(&guard, &guard.audit, DEFAULT_TENANT, redaction).expect("ocsf");
    assert_eq!(
        ocsf[0]["actor"]["user"]["uid"].as_str(),
        Some(expected_pseudo.as_str())
    );
    let jsonl = audit_jsonl(&guard, &[], &guard.audit, DEFAULT_TENANT, redaction).expect("jsonl");
    assert!(jsonl.contains(&expected_pseudo), "{jsonl}");
    assert!(!jsonl.contains("usr_observed_9"), "{jsonl}");
    assert!(!jsonl.contains("Observed Human"), "{jsonl}");
}

#[tokio::test]
async fn changing_org_vault_key_rotates_pseudonyms_without_changing_non_identity_fields() {
    let state = AppState::init(StorageBackend::Memory, false).expect("state");
    {
        let mut guard = state.inner.write().await;
        guard.privacy.identity_mode = IdentityMode::Pseudonymous;
        guard
            .devices
            .push(sample_device("dev-rot", "usr_rot_1", "Rotate User"));
        guard.attempts.push(sample_attempt(
            "att-rot",
            "dev-rot",
            "usr_rot_1",
            "Rotate User",
        ));
        guard
            .org_vault_keys
            .insert(DEFAULT_TENANT.into(), [0x11; 32]);
    }

    let first = {
        let guard = state.inner.read().await;
        build_user_profiles_for(&guard, DEFAULT_TENANT).expect("first profiles")
    };
    state
        .inner
        .write()
        .await
        .org_vault_keys
        .insert(DEFAULT_TENANT.into(), [0x22; 32]);
    let second = {
        let guard = state.inner.read().await;
        build_user_profiles_for(&guard, DEFAULT_TENANT).expect("second profiles")
    };

    assert_ne!(first[0].pseudonym_id, second[0].pseudonym_id);
    assert_eq!(first[0].device_ids, second[0].device_ids);
    assert_eq!(first[0].agent_names, second[0].agent_names);
    assert_eq!(first[0].session_count, second[0].session_count);
    assert_eq!(first[0].artifact_count, second[0].artifact_count);
    assert_eq!(first[0].last_active, second[0].last_active);
}

#[tokio::test]
async fn vault_seals_directory_identity_and_unseals_only_in_named_mode_or_scoped_reid() {
    let state = AppState::init(StorageBackend::Memory, false).expect("state");
    let raw = DirectoryUserRecord {
        id: "usr_vault_1".into(),
        display_name: "Ada Lovelace".into(),
        email: "ada@example.org".into(),
        department: "Research".into(),
        idp_source: "okta".into(),
        pseudonym_id: "prn_untrusted_override".into(),
    };
    let pseudo = {
        let mut guard = state.inner.write().await;
        guard.privacy.identity_mode = IdentityMode::Pseudonymous;
        let keys = org_vault_keys(&guard, DEFAULT_TENANT).expect("vault keys");
        let expected_pseudo = keys.pseudonym_for(&raw.id);
        let (masked, token) = seal_directory_user(&keys, DEFAULT_TENANT, &raw, None).expect("seal");
        assert_eq!(masked.pseudonym_id, expected_pseudo);
        assert_ne!(masked.pseudonym_id, "prn_untrusted_override");
        assert!(!masked.display_name.contains("Ada Lovelace"));
        assert_eq!(masked.email, MASKED_EMAIL);
        let denied = open_directory_user_identity(
            &keys,
            DEFAULT_TENANT,
            &masked.pseudonym_id,
            Some(&token),
            None,
        );
        assert!(
            denied.is_err(),
            "unseal must fail closed without typed authorization"
        );
        let empty_reid = open_directory_user_identity(
            &keys,
            DEFAULT_TENANT,
            &masked.pseudonym_id,
            Some(&token),
            Some(VaultUnsealAuth::ApprovedReidentification {
                request_id: "",
                requester_id: "investigator-1",
            }),
        );
        assert!(empty_reid.is_err(), "empty request_id must fail closed");
        let pseudo = masked.pseudonym_id.clone();
        guard
            .identity_vault_subjects
            .entry(DEFAULT_TENANT.into())
            .or_default()
            .insert(raw.id.clone(), token);
        guard.user_directory.push(masked);
        pseudo
    };

    let listed = state.users_for(DEFAULT_TENANT).await.expect("list");
    assert_eq!(listed[0].display_name, pseudo);
    assert_eq!(listed[0].email, MASKED_EMAIL);

    let before_reid = state
        .user_detail_for(
            DEFAULT_TENANT,
            &pseudo,
            UserDetailScope::Console {
                principal_id: "investigator-1",
            },
        )
        .await
        .expect("detail before reid");
    assert_eq!(before_reid.user.display_name, pseudo);
    assert_eq!(before_reid.user.email, MASKED_EMAIL);

    let req = state
        .request_reidentification(
            RequestReidentificationRequest {
                pseudonym_id: pseudo.clone(),
                reason: "Incident triage".into(),
                legal_basis: "works-council-charter".into(),
            },
            &auth_as("investigator-1", &["investigator"]),
        )
        .await
        .expect("request reid");
    state
        .inner
        .write()
        .await
        .compliance_mut(DEFAULT_TENANT)
        .expect("compliance seeded")
        .co_approver_group = vec!["owner-2".into()];
    state
        .approve_reidentification(
            ApproveReidentificationRequest {
                request_id: req.request_id.clone(),
                note: None,
            },
            &auth_as("po-1", &["privacy-officer"]),
        )
        .await
        .expect("first approval");
    let second = state
        .approve_reidentification(
            ApproveReidentificationRequest {
                request_id: req.request_id.clone(),
                note: None,
            },
            &auth_as("owner-2", &["owner"]),
        )
        .await
        .expect("second approval");
    assert_eq!(second.resolved_identity, None);
    let approved = state
        .approve_reidentification(
            ApproveReidentificationRequest {
                request_id: req.request_id.clone(),
                note: None,
            },
            &auth_as("owner-3", &["owner"]),
        )
        .await
        .expect("third approval");
    assert_eq!(
        approved.resolved_identity.as_deref(),
        Some("Ada Lovelace <ada@example.org>")
    );

    let requester_view = state
        .user_detail_for(
            DEFAULT_TENANT,
            &pseudo,
            UserDetailScope::Console {
                principal_id: "investigator-1",
            },
        )
        .await
        .expect("requester detail");
    assert_eq!(requester_view.user.display_name, "Ada Lovelace");
    assert_eq!(requester_view.user.email, "ada@example.org");
    assert_eq!(requester_view.user.id, pseudo);

    let other_caller = state
        .user_detail_for(
            DEFAULT_TENANT,
            &pseudo,
            UserDetailScope::Console {
                principal_id: "unrelated-viewer",
            },
        )
        .await
        .expect("unrelated detail");
    assert_eq!(other_caller.user.display_name, pseudo);
    assert_eq!(other_caller.user.email, MASKED_EMAIL);

    let mcp_view = state
        .user_detail_for(DEFAULT_TENANT, &pseudo, UserDetailScope::McpAgent)
        .await
        .expect("mcp detail");
    assert_eq!(mcp_view.user.display_name, pseudo);
    assert_eq!(mcp_view.user.email, MASKED_EMAIL);

    let still_masked_list = state.users_for(DEFAULT_TENANT).await.expect("list");
    assert_eq!(still_masked_list[0].display_name, pseudo);

    {
        let mut guard = state.inner.write().await;
        let expired_at = Timestamp::now()
            .checked_sub(SignedDuration::from_hours(48))
            .expect("expired timestamp")
            .to_string();
        let comp = guard.compliance_mut(DEFAULT_TENANT).expect("compliance");
        let rec = comp
            .reid_requests
            .iter_mut()
            .find(|r| r.request_id == req.request_id)
            .expect("reid record");
        rec.resolved_at = Some(expired_at);
    }
    let expired_view = state
        .user_detail_for(
            DEFAULT_TENANT,
            &pseudo,
            UserDetailScope::Console {
                principal_id: "investigator-1",
            },
        )
        .await
        .expect("expired detail");
    assert_eq!(expired_view.user.display_name, pseudo);
    assert_eq!(expired_view.user.email, MASKED_EMAIL);

    state.inner.write().await.privacy.identity_mode = IdentityMode::Named;
    let named = state
        .user_detail_for(
            DEFAULT_TENANT,
            "usr_vault_1",
            UserDetailScope::Console {
                principal_id: "unrelated-viewer",
            },
        )
        .await
        .expect("named detail");
    assert_eq!(named.user.id, "usr_vault_1");
    assert_eq!(named.user.display_name, "Ada Lovelace");
    assert_eq!(named.user.email, "ada@example.org");
}

#[tokio::test]
async fn exports_mask_non_system_actors_emails_and_policy_approvers() {
    let state = AppState::init(StorageBackend::Memory, false).expect("state");
    let mut guard = state.inner.write().await;
    guard.privacy.identity_mode = IdentityMode::Pseudonymous;
    guard.user_directory.push(DirectoryUserRecord {
        id: "usr_dir_1".into(),
        display_name: "Grace Hopper".into(),
        email: "Grace@Example.Org".into(),
        department: "Compilers".into(),
        idp_source: "okta".into(),
        pseudonym_id: String::new(),
    });
    let keys = org_vault_keys(&guard, DEFAULT_TENANT).expect("keys");
    let dir_pseudo = keys.pseudonym_for("usr_dir_1");
    let audit = vec![
        AuditEntry {
            id: "aud-email".into(),
            timestamp: Timestamp::from_second(1_700_000_400).unwrap(),
            kind: "policy.rule.approved".into(),
            actor: "grace@example.org".into(),
            summary: "Approved".into(),
            target: "rule-9".into(),
            org_id: Some(DEFAULT_TENANT.into()),
            policy_change: Some(Box::new(PolicyAuditChange {
                change_id: "chg-1".into(),
                source: PolicyAuditSource::Console,
                source_ref: None,
                approver: Some("approver@idp.example".into()),
                pack_id: "pack-1".into(),
                revision_digest: None,
                before: None,
                after: None,
            })),
        },
        AuditEntry {
            id: "aud-idp".into(),
            timestamp: Timestamp::from_second(1_700_000_401).unwrap(),
            kind: "auth.login".into(),
            actor: "okta|00u123456".into(),
            summary: "Signed in".into(),
            target: "console".into(),
            org_id: Some(DEFAULT_TENANT.into()),
            policy_change: None,
        },
        AuditEntry {
            id: "aud-sys".into(),
            timestamp: Timestamp::from_second(1_700_000_402).unwrap(),
            kind: "system.tick".into(),
            actor: "system".into(),
            summary: "Tick".into(),
            target: "clock".into(),
            org_id: Some(DEFAULT_TENANT.into()),
            policy_change: None,
        },
        AuditEntry {
            id: "aud-srv".into(),
            timestamp: Timestamp::from_second(1_700_000_403).unwrap(),
            kind: "server.boot".into(),
            actor: SERVER_ACTOR.into(),
            summary: "Boot".into(),
            target: "server".into(),
            org_id: Some(DEFAULT_TENANT.into()),
            policy_change: None,
        },
    ];
    let redaction = export_redaction(&guard, DEFAULT_TENANT);
    let ocsf = ocsf_events(&guard, &audit, DEFAULT_TENANT, redaction).expect("ocsf");
    let jsonl = audit_jsonl(&guard, &[], &audit, DEFAULT_TENANT, redaction).expect("jsonl");
    assert_eq!(
        ocsf[0]["actor"]["user"]["uid"].as_str(),
        Some(dir_pseudo.as_str())
    );
    assert!(jsonl.contains(&dir_pseudo), "{jsonl}");
    assert!(!jsonl.contains("grace@example.org"), "{jsonl}");
    assert!(!jsonl.contains("approver@idp.example"), "{jsonl}");
    assert!(!jsonl.contains("okta|00u123456"), "{jsonl}");
    assert!(jsonl.contains("\"actor\":\"system\""), "{jsonl}");
    assert!(
        jsonl.contains(&format!("\"actor\":\"{SERVER_ACTOR}\"")),
        "{jsonl}"
    );
    let ocsf_str = serde_json::to_string(&ocsf).expect("serialize ocsf");
    assert!(!ocsf_str.contains("grace@example.org"), "{ocsf_str}");
    assert!(!ocsf_str.contains("approver@idp.example"), "{ocsf_str}");
}

#[tokio::test]
async fn corrupted_sealed_token_and_epoch_change_without_cleartext_fail_closed() {
    let state = AppState::init(StorageBackend::Memory, false).expect("state");
    let raw = DirectoryUserRecord {
        id: "usr_corrupt_1".into(),
        display_name: "Alan Turing".into(),
        email: "alan@example.org".into(),
        department: "Crypto".into(),
        idp_source: "okta".into(),
        pseudonym_id: String::new(),
    };
    let mut guard = state.inner.write().await;
    guard.privacy.identity_mode = IdentityMode::Named;
    let keys = org_vault_keys(&guard, DEFAULT_TENANT).expect("keys");
    let (masked, token) = seal_directory_user(&keys, DEFAULT_TENANT, &raw, None).expect("seal");

    let updated_raw = DirectoryUserRecord {
        display_name: "Alan M. Turing".into(),
        email: "alan.turing@example.org".into(),
        ..raw.clone()
    };
    let (_masked2, resealed) =
        seal_directory_user(&keys, DEFAULT_TENANT, &updated_raw, Some(&token)).expect("reseal");
    assert_ne!(resealed, token, "updated identity must re-seal");
    let reopened = open_directory_user_identity(
        &keys,
        DEFAULT_TENANT,
        &masked.pseudonym_id,
        Some(&resealed),
        Some(VaultUnsealAuth::NamedMode),
    )
    .expect("reopen")
    .expect("some");
    assert_eq!(reopened.0, "Alan M. Turing");
    assert_eq!(reopened.1, "alan.turing@example.org");

    let wrong_pseudo = keys.pseudonym_for("usr_other_person");
    assert!(
        open_directory_user_identity(
            &keys,
            DEFAULT_TENANT,
            &wrong_pseudo,
            Some(&resealed),
            Some(VaultUnsealAuth::NamedMode),
        )
        .is_err(),
        "mismatched pseudonym AAD must fail closed"
    );

    guard.org_vault_epochs.insert(DEFAULT_TENANT.into(), 2);
    let next_keys = org_vault_keys(&guard, DEFAULT_TENANT).expect("epoch 2 keys");
    assert!(
        seal_directory_user(&next_keys, DEFAULT_TENANT, &masked, Some(&token)).is_err(),
        "epoch bump with masked-only record must fail loudly"
    );

    guard.org_vault_epochs.remove(DEFAULT_TENANT);
    guard.user_directory.push(masked);
    guard
        .identity_vault_subjects
        .entry(DEFAULT_TENANT.into())
        .or_default()
        .insert(raw.id.clone(), "corrupted-token".into());
    assert!(
        build_user_profiles_for(&guard, DEFAULT_TENANT).is_err(),
        "corrupted vault token must propagate error instead of falling back"
    );
}

#[tokio::test]
async fn persist_seals_per_owning_org_prunes_deleted_users_and_persists_epochs() {
    let dir = std::env::temp_dir().join(format!("grdr-vault-persist-{}", uuid::Uuid::now_v7()));
    let state = AppState::init(StorageBackend::Disk(dir.clone()), false).expect("disk state");
    let raw_b = DirectoryUserRecord {
        id: "usr_org_b".into(),
        display_name: "Org B User".into(),
        email: "b@orgb.example".into(),
        department: "Ops".into(),
        idp_source: "okta".into(),
        pseudonym_id: String::new(),
    };
    let (pseudo_b, token_b) = {
        let mut guard = state.inner.write().await;
        guard.org_vault_epochs.insert("org_b".into(), 3);
        guard
            .devices
            .push(sample_device("dev-org-b", "usr_org_b", "Org B User"));
        guard
            .respond
            .device_orgs
            .insert("dev-org-b".into(), "org_b".into());
        guard.user_directory.push(raw_b.clone());
        state.persist_store(&guard).expect("persist first");
        let keys_b = org_vault_keys(&guard, "org_b").expect("org_b keys");
        let keys_def = org_vault_keys(&guard, DEFAULT_TENANT).expect("default keys");
        assert_eq!(keys_b.epoch, 3);
        assert_ne!(
            keys_b.pseudonym_for(&raw_b.id),
            keys_def.pseudonym_for(&raw_b.id)
        );
        (keys_b.pseudonym_for(&raw_b.id), keys_b)
    };
    drop(token_b);
    drop(state);

    let reloaded = AppState::init(StorageBackend::Disk(dir.clone()), false).expect("reload");
    {
        let mut guard = reloaded.inner.write().await;
        assert_eq!(guard.org_vault_epochs.get("org_b"), Some(&3));
        assert!(
            guard
                .identity_vault_subjects
                .get("org_b")
                .and_then(|m| m.get("usr_org_b"))
                .is_some(),
            "org_b sealed token must be stored under org_b"
        );
        assert!(
            guard
                .identity_vault_subjects
                .get(DEFAULT_TENANT)
                .and_then(|m| m.get("usr_org_b"))
                .is_none(),
            "org_b user must not be sealed under default tenant"
        );
        let stored_b = guard
            .user_directory
            .iter()
            .find(|u| u.id == "usr_org_b")
            .expect("reloaded user");
        assert_eq!(stored_b.pseudonym_id, pseudo_b);
        assert_eq!(stored_b.email, MASKED_EMAIL);

        guard.user_directory.retain(|u| u.id != "usr_org_b");
        reloaded
            .persist_store(&guard)
            .expect("persist after delete");
    }
    drop(reloaded);

    let after_prune = AppState::init(StorageBackend::Disk(dir.clone()), false).expect("reload 2");
    assert!(
        after_prune
            .inner
            .read()
            .await
            .identity_vault_subjects
            .get("org_b")
            .and_then(|m| m.get("usr_org_b"))
            .is_none(),
        "removed user token must be pruned from identity_vault_subjects"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn query_ir_does_not_trust_display_name_prn_prefix_shortcut() {
    let state = AppState::init(StorageBackend::Memory, false).expect("state");
    {
        let mut guard = state.inner.write().await;
        guard.privacy.identity_mode = IdentityMode::Pseudonymous;
        let mut att = sample_attempt("att-spoof", "dev-spoof", "ignored", "ignored");
        att.user_id = None;
        att.user_display = Some("prn_spoofed_display".into());
        att.session_id = "ses-spoof".into();
        guard.attempts.push(att);
    }
    let tenant = grdr_ports::SingleCtx::new(grdr_ports::OrgId::new(DEFAULT_TENANT).expect("org"));
    let resp = state
        .org_query_sample(
            &tenant,
            grdr_model::QueryRequest {
                entity: "sessions".into(),
                columns: Vec::new(),
                limit: Some(10),
                filter_text: None,
            },
            false,
        )
        .await
        .expect("query sample");
    assert_eq!(resp.rows.len(), 1);
    let pseudo = match resp.rows[0].get("pseudonym_id") {
        Some(grdr_model::QueryCellValue::Text(s)) => s.as_str(),
        other => panic!("expected pseudonym_id text, got {other:?}"),
    };
    assert!(pseudo.starts_with("prn_org_"), "got {pseudo}");
    assert_ne!(pseudo, "prn_spoofed_display");
}
