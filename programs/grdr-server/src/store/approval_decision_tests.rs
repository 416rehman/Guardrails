// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Approval proof grade, backup-eligibility, self-approval, unknown-rule, signing-failure,
//! and quorum tests (#581).

use grdr_crypto::CryptoError;
use grdr_model::error::{
    CODE_INVALID_INPUT, CODE_POLICY_DENIED, CODE_POLICY_STEP_UP, CODE_STORE_IO, CODE_UNAUTHORIZED,
};
use grdr_model::{
    ActionClass, ApprovalGrade, ApprovalRequest, ApprovalState, DecideApprovalInput, Device,
    GrantScope, InstallProfile, Mode, PolicyPack, PolicyRule, RuleMatch, SigningKeypairExt as _,
};
use jiff::Timestamp;

use crate::auth::{ApprovalProofMeta, AuthContext, DEFAULT_TENANT};

use super::decision_state::find_rule_metadata;
use super::state_types::DeviceOwner;
use super::{AppState, AuditActor, StorageBackend};

fn proof(grade: ApprovalGrade, backup_eligible: bool) -> ApprovalProofMeta {
    ApprovalProofMeta {
        proof_ref: format!("test:{grade:?}:{backup_eligible}"),
        proven_grade: grade,
        backup_eligible,
    }
}

fn decide_input(approve: bool) -> DecideApprovalInput {
    DecideApprovalInput {
        approve,
        scope: Some(GrantScope::Once),
        note: Some("reviewed".into()),
    }
}

fn pack_with_rule(id: &str, grade: ApprovalGrade, cedar: Option<&str>) -> PolicyPack {
    PolicyPack {
        id: "pack-581".into(),
        name: "Test 581".into(),
        description: "Approval tests".into(),
        version: "1.0.0".into(),
        channel: "stable".into(),
        rules: vec![PolicyRule {
            id: id.into(),
            title: "Test rule".into(),
            description: "Rule for #581".into(),
            mode: Mode::Ask,
            min_grade: grade,
            enabled: true,
            locked: false,
            matcher: RuleMatch {
                action_classes: vec![ActionClass::FileRead],
                target_prefixes: Vec::new(),
                target_contains: vec!["secret".into()],
                agents: Vec::new(),
            },
            hits: 0,
            would_ask_hits: 0,
            would_block_hits: 0,
            reason_template: "needs approval".into(),
            cedar: cedar.map(str::to_owned),
        }],
        declared_reads: Default::default(),
        key_id: None,
        signature: None,
    }
}

async fn seed_approval(
    state: &AppState,
    id: &str,
    rule_id: &str,
    required_grade: ApprovalGrade,
    install_profile: InstallProfile,
    owner: Option<&str>,
) {
    let now = Timestamp::now();
    let mut g = state.inner.write().await;
    g.devices.push(Device {
        id: "dev-581".into(),
        hostname: "ws-581".into(),
        os: "linux".into(),
        arch: "x86_64".into(),
        install_profile,
        daemon_version: "0.1.0".into(),
        online: true,
        hook_effective: true,
        agents: Vec::new(),
        mcp_servers: Vec::new(),
        artifacts: Vec::new(),
        user_id: owner.map(str::to_owned),
        user_display: None,
        last_seen: now,
        public_key: None,
        last_refusal: None,
    });
    if let Some(user_id) = owner {
        g.device_owners.insert(
            "dev-581".into(),
            DeviceOwner {
                user_id: user_id.to_owned(),
                bound_at: now,
            },
        );
    }
    g.approvals.insert(
        0,
        ApprovalRequest {
            id: id.into(),
            receipt_id: format!("rcpt-{id}"),
            session_id: "sess-581".into(),
            device_id: "dev-581".into(),
            device_name: "ws-581".into(),
            agent_name: "claude-code".into(),
            action_class: ActionClass::FileRead,
            target: "/tmp/secret".into(),
            rule_id: rule_id.into(),
            rule_title: "Test rule".into(),
            required_grade,
            reason: "needs approval".into(),
            requested_at: now,
            state: ApprovalState::Pending {
                expires_at: Timestamp::from_second(now.as_second().saturating_add(1800)).unwrap(),
            },
        },
    );
}

#[tokio::test]
async fn missing_or_lower_grade_proof_is_refused_and_proven_grade_is_stored() {
    let state = AppState::init(StorageBackend::Memory, false).unwrap();
    let pack = pack_with_rule("rule.g2", ApprovalGrade::G2, None);
    state.inner.write().await.packs.push(pack);
    seed_approval(
        &state,
        "apr-grade",
        "rule.g2",
        ApprovalGrade::G2,
        InstallProfile::Protected,
        Some("requester@acme.test"),
    )
    .await;

    let missing = state
        .decide_approval_inner(
            DEFAULT_TENANT,
            "apr-grade",
            decide_input(true),
            AuditActor::person("approver@acme.test"),
            None,
            None,
            |g| state.signing_key.sign_grant(g),
        )
        .await
        .unwrap_err();
    assert_eq!(missing.code, CODE_POLICY_STEP_UP);
    assert!(missing.message.contains("G2"), "{}", missing.message);

    let low = state
        .decide_approval_inner(
            DEFAULT_TENANT,
            "apr-grade",
            decide_input(true),
            AuditActor::person("approver@acme.test"),
            Some(proof(ApprovalGrade::G1, false)),
            None,
            |g| state.signing_key.sign_grant(g),
        )
        .await
        .unwrap_err();
    assert_eq!(low.code, CODE_POLICY_STEP_UP);
    assert!(low.message.contains("G2"), "{}", low.message);
    assert!(state.inner.read().await.grants.is_empty());

    let ok = state
        .decide_approval_inner(
            DEFAULT_TENANT,
            "apr-grade",
            decide_input(true),
            AuditActor::person("approver@acme.test"),
            Some(proof(ApprovalGrade::G3, false)),
            None,
            |g| state.signing_key.sign_grant(g),
        )
        .await
        .unwrap();
    assert!(matches!(ok.state, ApprovalState::Approved { .. }));
    let g = state.inner.read().await;
    assert_eq!(g.grants.len(), 1);
    assert_eq!(g.grants[0].grade, ApprovalGrade::G3);
}

#[tokio::test]
async fn backup_eligible_credential_is_refused_for_g2_and_above() {
    let state = AppState::init(StorageBackend::Memory, false).unwrap();
    state
        .inner
        .write()
        .await
        .packs
        .push(pack_with_rule("rule.g2", ApprovalGrade::G2, None));
    seed_approval(
        &state,
        "apr-backup",
        "rule.g2",
        ApprovalGrade::G2,
        InstallProfile::Protected,
        Some("requester@acme.test"),
    )
    .await;

    let err = state
        .decide_approval_inner(
            DEFAULT_TENANT,
            "apr-backup",
            decide_input(true),
            AuditActor::person("approver@acme.test"),
            Some(proof(ApprovalGrade::G3, true)),
            None,
            |g| state.signing_key.sign_grant(g),
        )
        .await
        .unwrap_err();
    assert_eq!(err.code, CODE_POLICY_STEP_UP);
    assert!(err.message.contains("G2"), "{}", err.message);
    assert!(err.message.contains("backup-eligible"), "{}", err.message);
    assert!(state.inner.read().await.grants.is_empty());
}

#[tokio::test]
async fn unknown_rule_defaults_to_g3_and_rejects_g1_and_g2() {
    assert_eq!(find_rule_metadata(&[], None).1, ApprovalGrade::G3);
    assert_eq!(
        find_rule_metadata(&[], Some("rule.unknown")).1,
        ApprovalGrade::G3
    );

    let state = AppState::init(StorageBackend::Memory, false).unwrap();
    seed_approval(
        &state,
        "apr-unknown",
        "rule.unknown",
        ApprovalGrade::G1,
        InstallProfile::Protected,
        Some("requester@acme.test"),
    )
    .await;

    for grade in [ApprovalGrade::G1, ApprovalGrade::G2] {
        let err = state
            .decide_approval_inner(
                DEFAULT_TENANT,
                "apr-unknown",
                decide_input(true),
                AuditActor::person("approver@acme.test"),
                Some(proof(grade, false)),
                None,
                |g| state.signing_key.sign_grant(g),
            )
            .await
            .unwrap_err();
        assert_eq!(err.code, CODE_POLICY_STEP_UP);
        assert!(err.message.contains("G3"), "{}", err.message);
    }

    let ok = state
        .decide_approval_inner(
            DEFAULT_TENANT,
            "apr-unknown",
            decide_input(true),
            AuditActor::person("approver@acme.test"),
            Some(proof(ApprovalGrade::G3, false)),
            None,
            |g| state.signing_key.sign_grant(g),
        )
        .await
        .unwrap();
    assert!(matches!(ok.state, ApprovalState::Approved { .. }));
    assert_eq!(state.inner.read().await.grants[0].grade, ApprovalGrade::G3);
}

#[tokio::test]
async fn self_approval_refused_except_user_profile_g0_self_rule() {
    let state = AppState::init(StorageBackend::Memory, false).unwrap();
    state
        .inner
        .write()
        .await
        .packs
        .push(pack_with_rule("rule.g1", ApprovalGrade::G1, None));
    seed_approval(
        &state,
        "apr-self",
        "rule.g1",
        ApprovalGrade::G1,
        InstallProfile::Protected,
        Some("alice@acme.test"),
    )
    .await;

    let self_err = state
        .decide_approval_inner(
            DEFAULT_TENANT,
            "apr-self",
            decide_input(true),
            AuditActor::person("alice@acme.test"),
            Some(proof(ApprovalGrade::G3, false)),
            None,
            |g| state.signing_key.sign_grant(g),
        )
        .await
        .unwrap_err();
    assert_eq!(self_err.code, CODE_POLICY_DENIED);
    assert!(state.inner.read().await.grants.is_empty());

    let other_ok = state
        .decide_approval_inner(
            DEFAULT_TENANT,
            "apr-self",
            decide_input(true),
            AuditActor::person("bob@acme.test"),
            Some(proof(ApprovalGrade::G1, false)),
            None,
            |g| state.signing_key.sign_grant(g),
        )
        .await
        .unwrap();
    assert!(matches!(other_ok.state, ApprovalState::Approved { .. }));

    let user_state = AppState::init(StorageBackend::Memory, false).unwrap();
    let self_cedar = r#"@id("rule.self.g0")
@title("Self G0")
@min_grade("G0")
@approver("self")
@max_mode("Ask")
forbid (principal, action == Grdr::Action::"file.read", resource) when { resource has path };"#;
    user_state.inner.write().await.packs.push(pack_with_rule(
        "rule.self.g0",
        ApprovalGrade::G0,
        Some(self_cedar),
    ));
    seed_approval(
        &user_state,
        "apr-user-self",
        "rule.self.g0",
        ApprovalGrade::G0,
        InstallProfile::User,
        Some("alice@acme.test"),
    )
    .await;
    let user_ok = user_state
        .decide_approval_inner(
            DEFAULT_TENANT,
            "apr-user-self",
            decide_input(true),
            AuditActor::person("alice@acme.test"),
            Some(proof(ApprovalGrade::G0, false)),
            None,
            |g| user_state.signing_key.sign_grant(g),
        )
        .await
        .unwrap();
    assert!(matches!(user_ok.state, ApprovalState::Approved { .. }));
}

#[tokio::test]
async fn signing_failure_returns_error_and_stores_no_grant() {
    let state = AppState::init(StorageBackend::Memory, false).unwrap();
    state
        .inner
        .write()
        .await
        .packs
        .push(pack_with_rule("rule.sign", ApprovalGrade::G1, None));
    seed_approval(
        &state,
        "apr-sign",
        "rule.sign",
        ApprovalGrade::G1,
        InstallProfile::Protected,
        Some("requester@acme.test"),
    )
    .await;

    let err = state
        .decide_approval_inner(
            DEFAULT_TENANT,
            "apr-sign",
            decide_input(true),
            AuditActor::person("approver@acme.test"),
            Some(proof(ApprovalGrade::G1, false)),
            None,
            |_| Err(CryptoError::InvalidSignature("injected failure".into())),
        )
        .await
        .unwrap_err();
    assert_eq!(err.code, CODE_STORE_IO);
    let g = state.inner.read().await;
    assert!(g.grants.is_empty());
    assert!(matches!(
        g.approvals[0].state,
        ApprovalState::Pending { .. }
    ));
}

#[tokio::test]
async fn quorum_rule_rejects_same_principal_twice_and_accepts_two_distinct_approvers() {
    let state = AppState::init(StorageBackend::Memory, false).unwrap();
    let quorum_cedar = r#"@id("rule.quorum")
@title("Quorum G2")
@min_grade("G2")
@approver("quorum")
@max_mode("Ask")
forbid (principal, action == Grdr::Action::"file.read", resource) when { resource has path };"#;
    state.inner.write().await.packs.push(pack_with_rule(
        "rule.quorum",
        ApprovalGrade::G2,
        Some(quorum_cedar),
    ));
    seed_approval(
        &state,
        "apr-quorum",
        "rule.quorum",
        ApprovalGrade::G2,
        InstallProfile::Protected,
        Some("requester@acme.test"),
    )
    .await;

    let first = state
        .decide_approval_inner(
            DEFAULT_TENANT,
            "apr-quorum",
            decide_input(true),
            AuditActor::person("alice@acme.test"),
            Some(proof(ApprovalGrade::G3, false)),
            None,
            |g| state.signing_key.sign_grant(g),
        )
        .await
        .unwrap();
    assert!(matches!(first.state, ApprovalState::Pending { .. }));
    assert!(state.inner.read().await.grants.is_empty());

    let dup = state
        .decide_approval_inner(
            DEFAULT_TENANT,
            "apr-quorum",
            decide_input(true),
            AuditActor::person("alice@acme.test"),
            Some(proof(ApprovalGrade::G3, false)),
            None,
            |g| state.signing_key.sign_grant(g),
        )
        .await
        .unwrap_err();
    assert_eq!(dup.code, CODE_INVALID_INPUT);
    assert!(state.inner.read().await.grants.is_empty());

    let second = state
        .decide_approval_inner(
            DEFAULT_TENANT,
            "apr-quorum",
            decide_input(true),
            AuditActor::person("bob@acme.test"),
            Some(proof(ApprovalGrade::G2, false)),
            None,
            |g| state.signing_key.sign_grant(g),
        )
        .await
        .unwrap();
    assert!(matches!(second.state, ApprovalState::Approved { .. }));
    let g = state.inner.read().await;
    assert_eq!(g.grants.len(), 1);
    assert_eq!(g.grants[0].grade, ApprovalGrade::G2);
    assert!(!g.approval_quorum_by_org.contains_key(DEFAULT_TENANT));
}

#[tokio::test]
async fn persist_failure_rolls_back_expiry_and_decision() {
    let state = AppState::init(StorageBackend::Memory, false).unwrap();
    state
        .inner
        .write()
        .await
        .packs
        .push(pack_with_rule("rule.persist", ApprovalGrade::G1, None));
    seed_approval(
        &state,
        "apr-persist",
        "rule.persist",
        ApprovalGrade::G1,
        InstallProfile::Protected,
        Some("requester@acme.test"),
    )
    .await;
    state
        .fail_persist
        .store(true, std::sync::atomic::Ordering::SeqCst);

    let err = state
        .decide_approval_inner(
            DEFAULT_TENANT,
            "apr-persist",
            decide_input(true),
            AuditActor::person("approver@acme.test"),
            Some(proof(ApprovalGrade::G1, false)),
            None,
            |g| state.signing_key.sign_grant(g),
        )
        .await
        .unwrap_err();
    assert_eq!(err.code, CODE_STORE_IO);
    {
        let g = state.inner.read().await;
        assert!(g.grants.is_empty());
        assert!(matches!(
            g.approvals[0].state,
            ApprovalState::Pending { .. }
        ));
    }

    {
        let mut g = state.inner.write().await;
        let past = Timestamp::from_second(Timestamp::now().as_second().saturating_sub(10)).unwrap();
        g.approvals[0].state = ApprovalState::Pending { expires_at: past };
        g.approval_quorum_by_org
            .entry(DEFAULT_TENANT.into())
            .or_default()
            .insert(
                "apr-persist".into(),
                vec![super::state_types::ApprovalQuorumVote {
                    principal_id: "alice@acme.test".into(),
                    proven_grade: ApprovalGrade::G2,
                    backup_eligible: false,
                }],
            );
    }
    let exp_err = state
        .decide_approval_inner(
            DEFAULT_TENANT,
            "apr-persist",
            decide_input(true),
            AuditActor::person("bob@acme.test"),
            Some(proof(ApprovalGrade::G2, false)),
            None,
            |g| state.signing_key.sign_grant(g),
        )
        .await
        .unwrap_err();
    assert_eq!(exp_err.code, CODE_STORE_IO);
    let g = state.inner.read().await;
    assert!(matches!(
        g.approvals[0].state,
        ApprovalState::Pending { .. }
    ));
    assert!(
        g.approval_quorum_by_org
            .get(DEFAULT_TENANT)
            .is_some_and(|m| m.contains_key("apr-persist"))
    );
}

#[tokio::test]
async fn quorum_persists_across_restart_isolates_orgs_and_revalidates_prior_votes() {
    let dir = std::env::temp_dir().join(format!(
        "grdr-server-quorum-{}",
        uuid::Uuid::now_v7().simple()
    ));
    let quorum_cedar = r#"@id("rule.quorum.disk")
@title("Quorum G1")
@min_grade("G1")
@approver("quorum")
@max_mode("Ask")
forbid (principal, action == Grdr::Action::"file.read", resource) when { resource has path };"#;
    let state = AppState::init(StorageBackend::Disk(dir.clone()), false).unwrap();
    state.inner.write().await.packs.push(pack_with_rule(
        "rule.quorum.disk",
        ApprovalGrade::G1,
        Some(quorum_cedar),
    ));
    seed_approval(
        &state,
        "apr-disk",
        "rule.quorum.disk",
        ApprovalGrade::G1,
        InstallProfile::Protected,
        Some("requester@acme.test"),
    )
    .await;
    state
        .decide_approval_inner(
            DEFAULT_TENANT,
            "apr-disk",
            decide_input(true),
            AuditActor::person("alice@acme.test"),
            Some(proof(ApprovalGrade::G1, false)),
            None,
            |g| state.signing_key.sign_grant(g),
        )
        .await
        .unwrap();
    drop(state);

    let reloaded = AppState::init(StorageBackend::Disk(dir.clone()), false).unwrap();
    {
        let mut g = reloaded.inner.write().await;
        g.packs.retain(|p| p.id != "pack-581");
        g.packs.push(pack_with_rule(
            "rule.quorum.disk",
            ApprovalGrade::G2,
            Some(quorum_cedar.replace("G1", "G2").as_str()),
        ));
    }
    assert!(
        reloaded
            .inner
            .read()
            .await
            .approval_quorum_by_org
            .get(DEFAULT_TENANT)
            .is_some_and(|m| m.contains_key("apr-disk"))
    );
    assert!(
        !reloaded
            .inner
            .read()
            .await
            .approval_quorum_by_org
            .contains_key("org-other")
    );
    let escalated = reloaded
        .decide_approval_inner(
            DEFAULT_TENANT,
            "apr-disk",
            decide_input(true),
            AuditActor::person("bob@acme.test"),
            Some(proof(ApprovalGrade::G2, false)),
            None,
            |g| reloaded.signing_key.sign_grant(g),
        )
        .await
        .unwrap_err();
    assert_eq!(escalated.code, CODE_POLICY_STEP_UP);
    assert!(escalated.message.contains("G2"), "{}", escalated.message);
    assert!(reloaded.inner.read().await.grants.is_empty());

    let upgraded = reloaded
        .decide_approval_inner(
            DEFAULT_TENANT,
            "apr-disk",
            decide_input(true),
            AuditActor::person("alice@acme.test"),
            Some(proof(ApprovalGrade::G2, false)),
            None,
            |g| reloaded.signing_key.sign_grant(g),
        )
        .await
        .unwrap();
    assert!(matches!(upgraded.state, ApprovalState::Pending { .. }));
    assert!(reloaded.inner.read().await.grants.is_empty());

    let completed = reloaded
        .decide_approval_inner(
            DEFAULT_TENANT,
            "apr-disk",
            decide_input(true),
            AuditActor::person("bob@acme.test"),
            Some(proof(ApprovalGrade::G2, false)),
            None,
            |g| reloaded.signing_key.sign_grant(g),
        )
        .await
        .unwrap();
    assert!(matches!(completed.state, ApprovalState::Approved { .. }));
    assert_eq!(
        reloaded.inner.read().await.grants[0].grade,
        ApprovalGrade::G2
    );

    let legacy: super::state_types::ApprovalQuorumVote =
        serde_json::from_str(r#"{"principal_id":"alice","proven_grade":"G2"}"#).unwrap();
    assert!(legacy.backup_eligible);

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn shared_mode_refuses_self_approval_and_uncompiled_rule_fails_closed_to_g3() {
    let state = AppState::init(StorageBackend::Memory, false).unwrap();
    let bad_pack = pack_with_rule("rule.bad", ApprovalGrade::G0, Some("not valid cedar {"));
    let policy =
        super::approval_policy::rule_approval_policy(&[bad_pack], "rule.bad", Timestamp::now());
    assert!(!policy.found);
    assert_eq!(policy.min_grade, ApprovalGrade::G3);

    let self_cedar = r#"@id("rule.self.shared")
@title("Self G0")
@min_grade("G0")
@approver("self")
@max_mode("Ask")
forbid (principal, action == Grdr::Action::"file.read", resource) when { resource has path };"#;
    state.inner.write().await.packs.push(pack_with_rule(
        "rule.self.shared",
        ApprovalGrade::G0,
        Some(self_cedar),
    ));
    seed_approval(
        &state,
        "apr-shared-self",
        "rule.self.shared",
        ApprovalGrade::G0,
        InstallProfile::User,
        Some("alice@acme.test"),
    )
    .await;
    let guard = state.inner.read().await;
    let self_policy = super::approval_policy::rule_approval_policy(
        guard.packs_for(DEFAULT_TENANT),
        "rule.self.shared",
        Timestamp::now(),
    );
    let err = super::approval_policy::check_self_approval(
        &guard,
        &guard.approvals[0],
        " alice@acme.test ",
        Some(" alice@acme.test "),
        ApprovalGrade::G0,
        &self_policy,
        false,
    )
    .unwrap_err();
    assert_eq!(err.code, CODE_POLICY_DENIED);
}

#[tokio::test]
async fn decide_approval_as_rejects_blank_principal_with_unauthorized() {
    let state = AppState::init(StorageBackend::Memory, false).unwrap();
    state
        .inner
        .write()
        .await
        .packs
        .push(pack_with_rule("rule.blank", ApprovalGrade::G1, None));
    seed_approval(
        &state,
        "apr-blank",
        "rule.blank",
        ApprovalGrade::G1,
        InstallProfile::User,
        Some("alice@acme.test"),
    )
    .await;

    for principal in ["   ", "\t"] {
        let auth = AuthContext::test_console(DEFAULT_TENANT, principal);
        let err = state
            .decide_approval_as("apr-blank", decide_input(false), &auth)
            .await
            .expect_err("blank principal must be rejected");
        assert_eq!(err.code, CODE_UNAUTHORIZED);
    }

    let guard = state.inner.read().await;
    assert!(guard.audit.is_empty());
    assert!(matches!(
        guard.approvals[0].state,
        ApprovalState::Pending { .. }
    ));
}
