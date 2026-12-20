// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use grdr_model::{ActionAttempt, ActionClass, AuditEntry, ControlPoint, Device, IdentityMode};
use grdr_proto::api::surfaces::{ApproveReidentificationRequest, RequestReidentificationRequest};
use jiff::Timestamp;

use super::identity_vault::{
    MASKED_EMAIL, open_directory_user_identity, org_vault_keys, seal_directory_user,
};
use super::users::{DirectoryUserRecord, build_user_profiles_for, mask_devices};
use super::{AppState, StorageBackend};
use crate::auth::{AuthContext, AuthPlane, ConfirmAssertion, DEFAULT_TENANT, PrincipalKind};
use crate::exports::{build_audit_jsonl, build_ocsf_events};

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
        org_vault_keys(&guard, DEFAULT_TENANT).pseudonym_for("usr_observed_9")
    };
    assert!(
        expected_pseudo.starts_with("prn_org_"),
        "expected org vault pseudonym, got {expected_pseudo}"
    );
    assert!(
        !expected_pseudo.contains("observed_9"),
        "pseudonym must not expose raw user id"
    );

    let users = state.users_for(DEFAULT_TENANT).await;
    assert_eq!(users.len(), 1);
    assert_eq!(users[0].id, expected_pseudo);
    assert_eq!(users[0].display_name, expected_pseudo);
    assert_eq!(users[0].pseudonym_id, expected_pseudo);
    assert_eq!(users[0].email, MASKED_EMAIL);

    let detail = state
        .user_detail_for(DEFAULT_TENANT, &expected_pseudo)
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
    mask_devices(&mut devices, &guard, DEFAULT_TENANT);
    assert_eq!(
        devices[0].user_id.as_deref(),
        Some(expected_pseudo.as_str())
    );
    assert_eq!(
        devices[0].user_display.as_deref(),
        Some(expected_pseudo.as_str())
    );

    let ocsf = build_ocsf_events(&guard, &guard.audit, DEFAULT_TENANT);
    assert_eq!(
        ocsf[0]
            .actor
            .as_ref()
            .and_then(|a| a.user.as_ref())
            .map(|u| u.uid.as_str()),
        Some(expected_pseudo.as_str())
    );
    let jsonl = build_audit_jsonl(&guard, &[], &guard.audit, DEFAULT_TENANT);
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
        build_user_profiles_for(&guard, DEFAULT_TENANT)
    };
    state
        .inner
        .write()
        .await
        .org_vault_keys
        .insert(DEFAULT_TENANT.into(), [0x22; 32]);
    let second = {
        let guard = state.inner.read().await;
        build_user_profiles_for(&guard, DEFAULT_TENANT)
    };

    assert_ne!(first[0].pseudonym_id, second[0].pseudonym_id);
    assert_eq!(first[0].device_ids, second[0].device_ids);
    assert_eq!(first[0].agent_names, second[0].agent_names);
    assert_eq!(first[0].session_count, second[0].session_count);
    assert_eq!(first[0].artifact_count, second[0].artifact_count);
    assert_eq!(first[0].last_active, second[0].last_active);
}

#[tokio::test]
async fn vault_seals_directory_identity_and_unseals_only_in_named_mode_or_approved_reid() {
    let state = AppState::init(StorageBackend::Memory, false).expect("state");
    let raw = DirectoryUserRecord {
        id: "usr_vault_1".into(),
        display_name: "Ada Lovelace".into(),
        email: "ada@example.org".into(),
        department: "Research".into(),
        idp_source: "okta".into(),
        pseudonym_id: String::new(),
    };
    let pseudo = {
        let mut guard = state.inner.write().await;
        guard.privacy.identity_mode = IdentityMode::Pseudonymous;
        let keys = org_vault_keys(&guard, DEFAULT_TENANT);
        let (masked, token) = seal_directory_user(&keys, DEFAULT_TENANT, &raw, None).expect("seal");
        assert!(!masked.display_name.contains("Ada Lovelace"));
        assert_eq!(masked.email, MASKED_EMAIL);
        let denied = open_directory_user_identity(
            &keys,
            DEFAULT_TENANT,
            &masked.pseudonym_id,
            Some(&token),
            false,
            false,
        );
        assert!(
            denied.is_err(),
            "unseal must fail closed without grant or named mode"
        );
        let pseudo = masked.pseudonym_id.clone();
        guard.identity_vault_subjects.insert(raw.id.clone(), token);
        guard.user_directory.push(masked);
        pseudo
    };

    let listed = state.users_for(DEFAULT_TENANT).await;
    assert_eq!(listed[0].display_name, pseudo);
    assert_eq!(listed[0].email, MASKED_EMAIL);

    let before_reid = state
        .user_detail_for(DEFAULT_TENANT, &pseudo)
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
    let approved = state
        .approve_reidentification(
            ApproveReidentificationRequest {
                request_id: req.request_id,
                note: None,
            },
            &auth_as("owner-2", &["owner"]),
        )
        .await
        .expect("second approval");
    assert_eq!(
        approved.resolved_identity.as_deref(),
        Some("Ada Lovelace <ada@example.org>")
    );

    let after_reid = state
        .user_detail_for(DEFAULT_TENANT, &pseudo)
        .await
        .expect("detail after reid");
    assert_eq!(after_reid.user.display_name, "Ada Lovelace");
    assert_eq!(after_reid.user.email, "ada@example.org");
    assert_eq!(after_reid.user.id, pseudo);

    let still_masked_list = state.users_for(DEFAULT_TENANT).await;
    assert_eq!(still_masked_list[0].display_name, pseudo);

    state.inner.write().await.privacy.identity_mode = IdentityMode::Named;
    let named = state
        .user_detail_for(DEFAULT_TENANT, "usr_vault_1")
        .await
        .expect("named detail");
    assert_eq!(named.user.id, "usr_vault_1");
    assert_eq!(named.user.display_name, "Ada Lovelace");
    assert_eq!(named.user.email, "ada@example.org");
}
