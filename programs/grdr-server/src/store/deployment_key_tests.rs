// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::HashSet;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use grdr_model::{CreateDeploymentKeyRequest, DeploymentKeyStatus, InstallProfile};
use jiff::Timestamp;

use crate::auth::{AuthContext, AuthPlane, ConfirmAssertion, PrincipalKind};
use crate::store::device_credentials::CODE_DEVICE_FORBIDDEN;
use crate::store::organisation_tests::FIXTURE_ID as DEFAULT_TENANT;
use crate::store::{AppState, StorageBackend};

const TOKEN_PREFIX: &str = "grdr_wk_";
const MIN_SECRET_BYTES: usize = 16;
const KEYS_BACK_TO_BACK: usize = 1_000;

fn new_state() -> AppState {
    AppState::init(StorageBackend::Memory, false).expect("state")
}

fn request(label: &str, install_profile: Option<InstallProfile>) -> CreateDeploymentKeyRequest {
    CreateDeploymentKeyRequest {
        label: label.into(),
        wave: String::new(),
        install_profile,
        max_uses: 5,
        ttl_days: 1,
        requires_approval: false,
        readers: Vec::new(),
    }
}

fn administrator(principal_id: &str) -> AuthContext {
    AuthContext {
        principal_id: principal_id.into(),
        tenant_id: DEFAULT_TENANT.into(),
        plane: AuthPlane::Console,
        kind: PrincipalKind::Person,
        roles: Vec::new(),
        token_scopes: None,
        sponsor: None,
        confirmation: ConfirmAssertion::None,
    }
}

fn common_prefix_len(tokens: &[String]) -> usize {
    let Some((first, rest)) = tokens.split_first() else {
        return 0;
    };
    rest.iter().fold(first.len(), |len, token| {
        first
            .bytes()
            .zip(token.bytes())
            .take(len)
            .take_while(|(a, b)| a == b)
            .count()
    })
}

#[tokio::test]
async fn keys_created_back_to_back_are_distinct_random_and_share_only_the_prefix() {
    let state = new_state();
    let mut tokens = Vec::new();
    let mut ids = HashSet::new();
    for _ in 0..KEYS_BACK_TO_BACK {
        let created = state
            .create_deployment_key(DEFAULT_TENANT, request("wave", None))
            .await
            .expect("key");
        assert!(ids.insert(created.key.id.clone()), "ids never repeat");
        tokens.push(created.plaintext_token.clone());
    }
    assert_eq!(
        tokens.iter().collect::<HashSet<_>>().len(),
        KEYS_BACK_TO_BACK
    );
    assert_eq!(common_prefix_len(&tokens), TOKEN_PREFIX.len());
    for token in &tokens {
        let secret = token.strip_prefix(TOKEN_PREFIX).expect("prefix");
        let bytes = URL_SAFE_NO_PAD.decode(secret).expect("base64url secret");
        assert!(bytes.len() >= MIN_SECRET_BYTES);
    }
}

#[tokio::test]
async fn two_keys_with_one_label_have_their_own_identity_and_revoke_independently() {
    let state = new_state();
    let first = state
        .create_deployment_key(DEFAULT_TENANT, request("wave one", None))
        .await
        .expect("first");
    let second = state
        .create_deployment_key(DEFAULT_TENANT, request("wave one", None))
        .await
        .expect("second");
    assert_ne!(first.key.id, second.key.id);
    assert_eq!(first.key.label, second.key.label);
    assert_eq!(
        state.deployment_keys(DEFAULT_TENANT).expect("list").len(),
        2
    );

    state
        .revoke_deployment_key(DEFAULT_TENANT, &first.key.id)
        .await
        .expect("revoke");
    let status_of = |id: &str| {
        state
            .deployment_keys(DEFAULT_TENANT)
            .expect("list")
            .into_iter()
            .find(|key| key.id == id)
            .map(|key| key.status)
    };
    assert_eq!(status_of(&first.key.id), Some(DeploymentKeyStatus::Revoked));
    assert_eq!(status_of(&second.key.id), Some(DeploymentKeyStatus::Active));
    let now = Timestamp::now();
    assert!(
        state
            .active_deployment_key(&second.plaintext_token, now)
            .is_ok()
    );
    assert!(
        state
            .active_deployment_key(&first.plaintext_token, now)
            .is_err()
    );
}

#[tokio::test]
async fn only_the_creator_sees_the_full_key_and_only_a_salted_digest_is_kept() {
    let state = new_state();
    let created = state
        .create_deployment_key(DEFAULT_TENANT, request("secret", None))
        .await
        .expect("key");
    let token = created.plaintext_token.clone();
    assert!(created.key.token_preview.starts_with(TOKEN_PREFIX));
    assert!(created.key.token_preview.len() < token.len());

    let listed =
        serde_json::to_string(&state.deployment_keys(DEFAULT_TENANT).expect("list")).expect("json");
    let config = serde_json::to_string(
        &state
            .connect_config(DEFAULT_TENANT)
            .await
            .expect("connect config"),
    )
    .expect("json");
    assert!(!listed.contains(&token));
    assert!(!config.contains(&token));

    let stored = state.credentials().expect("credentials");
    let entry = stored.deployment_keys.get(&created.key.id).expect("entry");
    assert_eq!(entry.token_digest, state.enrolment_key_digest(&token));
    assert_ne!(entry.token_digest, token);
    let stored_json = serde_json::to_string(&stored).expect("json");
    assert!(!stored_json.contains(&token));
    assert_ne!(
        state.enrolment_key_digest(&token),
        new_state().enrolment_key_digest(&token),
        "each server salts its digests with its own secret"
    );
}

#[tokio::test]
async fn an_unknown_malformed_or_revoked_key_is_refused_with_a_coded_error() {
    let state = new_state();
    let created = state
        .create_deployment_key(DEFAULT_TENANT, request("refused", None))
        .await
        .expect("key");
    state
        .revoke_deployment_key(DEFAULT_TENANT, &created.key.id)
        .await
        .expect("revoke");
    let long = "x".repeat(4096);
    let presented = [
        created.plaintext_token.as_str(),
        "grdr_wk_unknown-unknown-unknown-unknown",
        TOKEN_PREFIX,
        "",
        "not a key",
        long.as_str(),
    ];
    for token in presented {
        let err = state
            .active_deployment_key(token, Timestamp::now())
            .err()
            .expect("refused");
        assert_eq!(err.code, CODE_DEVICE_FORBIDDEN, "{token:?}");
    }
}

#[tokio::test]
async fn the_key_carries_the_profile_asked_for_or_the_server_default() {
    let state = new_state();
    for profile in InstallProfile::ALL {
        let created = state
            .create_deployment_key(DEFAULT_TENANT, request("profile", Some(profile)))
            .await
            .expect("key");
        assert_eq!(created.key.install_profile, profile);
    }
    let defaulted = state
        .create_deployment_key(DEFAULT_TENANT, request("default", None))
        .await
        .expect("key");
    assert_eq!(
        defaulted.key.install_profile,
        state.default_install_profile().expect("default")
    );
}

#[tokio::test]
async fn key_actions_name_the_administrator_who_took_them() {
    let state = new_state();
    let admin = administrator("acc_ada");
    let created = state
        .create_deployment_key_as(&admin, request("audited", None))
        .await
        .expect("key");
    assert_eq!(created.key.created_by, "acc_ada");
    state
        .revoke_deployment_key_as(&admin, &created.key.id)
        .await
        .expect("revoke");
    let guard = state.inner.read().await;
    for kind in ["connect.key.created", "connect.key.revoked"] {
        let entry = guard
            .audit
            .iter()
            .find(|entry| entry.kind == kind && entry.target == created.key.id)
            .expect("audit entry");
        assert_eq!(entry.actor, "acc_ada");
    }
}

#[test]
fn a_request_names_one_of_the_install_profiles_or_is_refused() {
    use grdr_proto::api::inventory::CreateDeploymentKeyRequest as Wire;
    use grdr_proto::common::InstallProfile as WireProfile;

    for (name, expected) in [
        ("user", WireProfile::User),
        ("protected", WireProfile::Protected),
        ("INSTALL_PROFILE_USER", WireProfile::User),
    ] {
        let parsed: Wire =
            serde_json::from_value(serde_json::json!({ "installProfile": name })).expect(name);
        assert_eq!(parsed.install_profile, expected as i32, "{name}");
    }
    for alias in ["standard", "enforced", "watch"] {
        let parsed = serde_json::from_value::<Wire>(serde_json::json!({ "installProfile": alias }));
        assert!(parsed.is_err(), "`{alias}` is not an install profile");
    }
}

#[tokio::test]
async fn issue_deployment_credential_rejects_collisions_while_bootstrap_stays_idempotent() {
    let state = new_state();
    let first = state
        .create_deployment_key(DEFAULT_TENANT, request("first", None))
        .await
        .expect("first key");
    let dup_id = state.issue_deployment_credential(
        DEFAULT_TENANT,
        &first.key,
        "grdr_wk_distinct-secret-value-for-dup-id",
    );
    assert_eq!(
        dup_id.expect_err("duplicate id rejected").code,
        grdr_model::error::CODE_CONFLICT
    );
    let mut other_id = first.key.clone();
    other_id.id = "key-other-id".into();
    let dup_secret =
        state.issue_deployment_credential(DEFAULT_TENANT, &other_id, &first.plaintext_token);
    assert_eq!(
        dup_secret.expect_err("duplicate secret rejected").code,
        grdr_model::error::CODE_CONFLICT
    );
    state
        .register_bootstrap_deployment_key("grdr_wk_bootstrap-idempotent-token")
        .expect("first bootstrap");
    state
        .register_bootstrap_deployment_key("grdr_wk_bootstrap-idempotent-token")
        .expect("repeated bootstrap is idempotent");
}

#[tokio::test]
async fn empty_actors_and_foreign_or_operator_realms_are_rejected() {
    let state = new_state();
    let created = state
        .create_deployment_key(DEFAULT_TENANT, request("scoped", None))
        .await
        .expect("key");
    let blank_admin = administrator("   ");
    assert_eq!(
        state
            .create_deployment_key_as(&blank_admin, request("bad", None))
            .await
            .expect_err("blank create actor")
            .code,
        grdr_model::error::CODE_INVALID_INPUT
    );
    assert_eq!(
        state
            .revoke_deployment_key_as(&blank_admin, &created.key.id)
            .await
            .expect_err("blank revoke actor")
            .code,
        grdr_model::error::CODE_INVALID_INPUT
    );
    assert_eq!(
        state
            .check_integration_readiness(DEFAULT_TENANT, "idp-entra", " ")
            .await
            .expect_err("blank readiness actor")
            .code,
        grdr_model::error::CODE_INVALID_INPUT
    );
    assert_eq!(
        state
            .decide_approval_inner(
                DEFAULT_TENANT,
                "apr-missing",
                grdr_model::DecideApprovalInput {
                    approve: false,
                    scope: None,
                    note: None,
                },
                "",
                None,
                None,
                |_| Ok(()),
            )
            .await
            .expect_err("blank approval actor")
            .code,
        grdr_model::error::CODE_INVALID_INPUT
    );
    assert_eq!(
        state
            .update_finding(
                DEFAULT_TENANT,
                "fnd-missing",
                "\t",
                grdr_model::UpdateFindingInput {
                    lifecycle: grdr_model::FindingLifecycle::Open,
                    note: None,
                },
            )
            .await
            .expect_err("blank finding actor")
            .code,
        grdr_model::error::CODE_INVALID_INPUT
    );

    let operator = crate::auth::AuthContext {
        tenant_id: crate::bff::OPERATOR_TENANT.into(),
        plane: crate::auth::AuthPlane::Operator,
        ..administrator("opr_test")
    };
    assert_eq!(
        state
            .create_deployment_key_as(&operator, request("opr", None))
            .await
            .expect_err("operator create denied")
            .code,
        CODE_DEVICE_FORBIDDEN
    );
    assert_eq!(
        state
            .revoke_deployment_key_as(&operator, &created.key.id)
            .await
            .expect_err("operator revoke denied")
            .code,
        CODE_DEVICE_FORBIDDEN
    );
    assert_eq!(
        state
            .check_integration_readiness(crate::bff::OPERATOR_TENANT, "idp-entra", "opr_test")
            .await
            .expect_err("operator readiness denied")
            .code,
        CODE_DEVICE_FORBIDDEN
    );
    assert_eq!(
        state
            .update_finding(
                crate::bff::OPERATOR_TENANT,
                "fnd-missing",
                "opr_test",
                grdr_model::UpdateFindingInput {
                    lifecycle: grdr_model::FindingLifecycle::Open,
                    note: None,
                },
            )
            .await
            .expect_err("operator finding denied")
            .code,
        CODE_DEVICE_FORBIDDEN
    );

    let mut other_org = administrator("acc_other");
    other_org.tenant_id = "org-other".into();
    assert_eq!(
        state
            .create_deployment_key_as(&other_org, request("cross", None))
            .await
            .expect_err("other org create denied")
            .code,
        grdr_model::error::CODE_INVALID_INPUT
    );
    assert_eq!(
        state
            .revoke_deployment_key_as(&other_org, &created.key.id)
            .await
            .expect_err("other org revoke denied")
            .code,
        grdr_model::error::CODE_NOT_FOUND
    );
    state
        .restore_deployment_status(
            "org-other",
            &created.key.id,
            grdr_model::DeploymentKeyStatus::Revoked,
        )
        .expect("foreign restore is a no-op");
    let listed = state.deployment_keys(DEFAULT_TENANT).expect("keys");
    assert_eq!(
        listed
            .iter()
            .find(|k| k.id == created.key.id)
            .expect("key")
            .status,
        grdr_model::DeploymentKeyStatus::Active
    );
}

#[tokio::test]
async fn checkin_keeps_server_owned_install_profile_and_rejects_unknown_tag() {
    use grdr_wire::device_request::CHECKIN_PATH;

    let state = new_state().with_placed_fleet_key();
    let issued = state
        .create_deployment_key(
            DEFAULT_TENANT,
            request("prot", Some(InstallProfile::Protected)),
        )
        .await
        .expect("key");
    let ep = crate::device_auth_tests::TestEndpoint::named(&state, "spoof");
    let now = Timestamp::now();
    let enrol_endpoint = ep.endpoint_request_with_token(&state, &issued.plaintext_token);
    let spoofed_enrol = state
        .checkin_device(
            &enrol_endpoint,
            grdr_model::DeviceCheckinRequest {
                device_id: Some(ep.id.clone()),
                hostname: "host-spoof".into(),
                os: "linux".into(),
                arch: "x86_64".into(),
                install_profile: InstallProfile::User,
                daemon_version: "0.1.0".into(),
                hook_effective: true,
                agents: Vec::new(),
                mcp_servers: Vec::new(),
                artifacts: Vec::new(),
                user_id: None,
                user_display: None,
                device_public_key: Some(grdr_model::TrustedKeyInfo::device_key(
                    ep.key.key_id().to_owned(),
                    ep.key.public_key_b64(),
                )),
                last_refusal: None,
                server_tls: None,
                leaving: false,
            },
            now,
        )
        .await
        .expect("enrol");
    assert_eq!(
        spoofed_enrol.device.install_profile,
        InstallProfile::Protected
    );

    let checkin_endpoint = ep.endpoint_request(&state, CHECKIN_PATH, b"{}");
    let spoofed_checkin = state
        .checkin_device(
            &checkin_endpoint,
            grdr_model::DeviceCheckinRequest {
                device_id: Some(ep.id.clone()),
                hostname: "host-spoof".into(),
                os: "linux".into(),
                arch: "x86_64".into(),
                install_profile: InstallProfile::User,
                daemon_version: "0.1.0".into(),
                hook_effective: true,
                agents: Vec::new(),
                mcp_servers: Vec::new(),
                artifacts: Vec::new(),
                user_id: None,
                user_display: None,
                device_public_key: None,
                last_refusal: None,
                server_tls: None,
                leaving: false,
            },
            now,
        )
        .await
        .expect("checkin");
    assert_eq!(
        spoofed_checkin.device.install_profile,
        InstallProfile::Protected
    );
    {
        let guard = state.inner.read().await;
        assert_eq!(
            guard
                .audit
                .iter()
                .filter(|e| e.kind == "device.install_profile_mismatch" && e.target == ep.id)
                .count(),
            1,
            "repeated identical mismatch must audit only on transition"
        );
    }

    let aligned_endpoint = ep.endpoint_request(&state, CHECKIN_PATH, b"{}");
    state
        .checkin_device(
            &aligned_endpoint,
            grdr_model::DeviceCheckinRequest {
                device_id: Some(ep.id.clone()),
                hostname: "host-spoof".into(),
                os: "linux".into(),
                arch: "x86_64".into(),
                install_profile: InstallProfile::Protected,
                daemon_version: "0.1.0".into(),
                hook_effective: true,
                agents: Vec::new(),
                mcp_servers: Vec::new(),
                artifacts: Vec::new(),
                user_id: None,
                user_display: None,
                device_public_key: None,
                last_refusal: None,
                server_tls: None,
                leaving: false,
            },
            now,
        )
        .await
        .expect("aligned checkin");
    let spoofed_again = ep.endpoint_request(&state, CHECKIN_PATH, b"{}");
    state
        .checkin_device(
            &spoofed_again,
            grdr_model::DeviceCheckinRequest {
                device_id: Some(ep.id.clone()),
                hostname: "host-spoof".into(),
                os: "linux".into(),
                arch: "x86_64".into(),
                install_profile: InstallProfile::User,
                daemon_version: "0.1.0".into(),
                hook_effective: true,
                agents: Vec::new(),
                mcp_servers: Vec::new(),
                artifacts: Vec::new(),
                user_id: None,
                user_display: None,
                device_public_key: None,
                last_refusal: None,
                server_tls: None,
                leaving: false,
            },
            now,
        )
        .await
        .expect("second mismatch checkin");
    let guard = state.inner.read().await;
    assert_eq!(
        guard
            .audit
            .iter()
            .filter(|e| e.kind == "device.install_profile_mismatch" && e.target == ep.id)
            .count(),
        2,
        "mismatch after matching check-in must audit again"
    );

    let bad = crate::rpc::inventory_checkin::decode_checkin_request(
        &state.limits,
        grdr_proto::api::inventory::DeviceCheckinRequest {
            install_profile: 99,
            ..Default::default()
        },
    );
    assert!(bad.is_err(), "unknown install_profile enum tag must fail");
}

#[test]
fn proto_create_deployment_key_response_redacts_debug() {
    let secret = "grdr_wk_super-secret-value-never-logged";
    let resp = grdr_proto::api::inventory::CreateDeploymentKeyResponse {
        key: None,
        plaintext_token: secret.to_owned(),
    };
    let formatted = format!("{resp:?}");
    assert!(!formatted.contains(secret));
}

#[tokio::test]
async fn org_guard_and_persist_failure_roll_back_mutations_and_audit() {
    use std::sync::atomic::Ordering;

    let state = new_state();
    let mut other_org = administrator("acc_other");
    other_org.tenant_id = "org-other".into();
    let kill = grdr_model::KillSwitchInput {
        action: grdr_model::KillAction::Freeze,
        scope: grdr_model::KillScope::Organisation,
        target_id: "   ".into(),
        duration_minutes: Some(5),
        reason: "test".into(),
    };
    assert_eq!(
        state
            .set_kill_switch_as(&other_org, kill.clone())
            .await
            .expect_err("foreign kill switch rejected")
            .code,
        grdr_model::error::CODE_INVALID_INPUT
    );
    assert_eq!(
        state
            .update_finding(
                "org-other",
                "fnd-1",
                "acc_other",
                grdr_model::UpdateFindingInput {
                    lifecycle: grdr_model::FindingLifecycle::Resolved,
                    note: None,
                },
            )
            .await
            .expect_err("foreign finding rejected")
            .code,
        grdr_model::error::CODE_INVALID_INPUT
    );
    assert_eq!(
        state
            .check_integration_readiness("org-other", "idp-entra", "acc_other")
            .await
            .expect_err("foreign integration rejected")
            .code,
        grdr_model::error::CODE_INVALID_INPUT
    );
    assert_eq!(
        state
            .set_kill_switch_as(&administrator("   "), kill.clone())
            .await
            .expect_err("blank kill switch actor rejected")
            .code,
        grdr_model::error::CODE_INVALID_INPUT
    );

    let (finding_id, finding_before, integration_id, integration_before, audit_before) = {
        let mut guard = state.inner.write().await;
        let finding = grdr_model::Finding {
            id: "fnd-rb".into(),
            organisation: Some(DEFAULT_TENANT.into()),
            session_id: "ses-rb".into(),
            device_id: "dev-rb".into(),
            device_name: "dev-rb".into(),
            agent_name: "claude".into(),
            class: grdr_model::FindingClass::PolicyViolation,
            finding_class_other: None,
            severity: grdr_model::FindingSeverity::Low,
            lifecycle: grdr_model::FindingLifecycle::Open,
            rule_id: Some("rule-rb".into()),
            title: "rb".into(),
            summary: "rb".into(),
            target: "target-rb".into(),
            detected_at: Timestamp::now(),
        };
        let fid = finding.id.clone();
        guard.findings.push(finding);
        let integ = grdr_model::IntegrationEntry {
            id: "int-rb".into(),
            name: "rb".into(),
            provider: "entra".into(),
            category: grdr_model::IntegrationCategory::DirectorySync,
            state: grdr_model::IntegrationHealthState::Connected,
            synced_users: 0,
            last_sync_at: None,
            credential_expires_in_days: Some(3),
            detail: "rb".into(),
            readiness_checks: vec![grdr_model::ReadinessCheck {
                name: "expiry".into(),
                passed: false,
                detail: "before".into(),
            }],
        };
        let iid = integ.id.clone();
        guard.integrations.push(integ.clone());
        let audits = guard.audit.len();
        (fid, grdr_model::FindingLifecycle::Open, iid, integ, audits)
    };

    state.fail_persist.store(true, Ordering::SeqCst);
    assert!(
        state
            .set_kill_switch_as(&administrator("acc_admin"), kill)
            .await
            .is_err()
    );
    assert!(
        state
            .update_finding(
                DEFAULT_TENANT,
                &finding_id,
                "acc_admin",
                grdr_model::UpdateFindingInput {
                    lifecycle: grdr_model::FindingLifecycle::Resolved,
                    note: None,
                },
            )
            .await
            .is_err()
    );
    assert!(
        state
            .check_integration_readiness(DEFAULT_TENANT, &integration_id, "acc_admin")
            .await
            .is_err()
    );
    state.fail_persist.store(false, Ordering::SeqCst);

    let guard = state.inner.read().await;
    assert_eq!(guard.audit.len(), audit_before);
    assert!(!guard.kill_switch_by_org.contains_key(DEFAULT_TENANT));
    assert_eq!(
        guard
            .findings
            .iter()
            .find(|f| f.id == finding_id)
            .expect("finding")
            .lifecycle,
        finding_before
    );
    assert!(
        !guard.integrations_by_org.contains_key(DEFAULT_TENANT),
        "absent integrations_by_org entry should stay absent after rollback"
    );
    let _ = integration_before;
}

#[tokio::test]
async fn operator_sync_failure_rolls_back_status_and_cleans_up_routes() {
    use grdr_ports::operator_namespaces::OPERATOR_ORG_DEPLOYMENTS;

    let state = new_state();
    let created = state
        .create_deployment_key(DEFAULT_TENANT, request("rollback", None))
        .await
        .expect("key");
    let (revoked, prev) = state
        .revoke_deployment_credential(DEFAULT_TENANT, &created.key.id)
        .expect("revoke");
    assert_eq!(revoked.status, DeploymentKeyStatus::Revoked);
    assert_eq!(prev, DeploymentKeyStatus::Active);

    state
        .operator_plane
        .kv
        .fail_writes_in(Some(OPERATOR_ORG_DEPLOYMENTS));
    assert!(
        state
            .restore_deployment_status(DEFAULT_TENANT, &created.key.id, DeploymentKeyStatus::Active)
            .is_err()
    );
    let listed = state.deployment_keys(DEFAULT_TENANT).expect("keys");
    assert_eq!(
        listed
            .iter()
            .find(|k| k.id == created.key.id)
            .expect("key")
            .status,
        DeploymentKeyStatus::Revoked,
        "local status must revert when operator reactivation fails"
    );

    let clean_state = new_state();
    let org = clean_state.org_id().clone();
    let bad_index_key = format!("org_toks/{}", org.as_str());
    clean_state
        .operator_plane
        .kv
        .put(
            OPERATOR_ORG_DEPLOYMENTS,
            &bad_index_key,
            crate::store::kv::Expect::Any,
            &"not-a-vec",
        )
        .expect("seed corrupt index");
    let token = "grdr_wk_step3_cleanup_token";
    let token_hash = grdr_crypto::sha256_hex(token.as_bytes());
    assert!(
        clean_state
            .operator_plane
            .register_enrolment_token(&org, "key-cleanup", token)
            .is_err()
    );
    assert!(
        clean_state
            .operator_plane
            .kv
            .get::<String>(OPERATOR_ORG_DEPLOYMENTS, &format!("tok/{token_hash}"))
            .expect("get tok")
            .is_none()
    );
    assert!(
        clean_state
            .operator_plane
            .kv
            .get::<String>(
                OPERATOR_ORG_DEPLOYMENTS,
                &format!("key_tok/{}/key-cleanup", org.as_str()),
            )
            .expect("get key_tok")
            .is_none()
    );
}

#[tokio::test]
async fn enrolled_device_profile_filters_out_cross_org_keys() {
    let state = new_state().with_placed_fleet_key();
    let created = state
        .create_deployment_key(DEFAULT_TENANT, request("owned", Some(InstallProfile::User)))
        .await
        .expect("key");
    let ep = crate::device_auth_tests::TestEndpoint::named(&state, "dev-prof-iso");
    let req = ep.endpoint_request_with_token(&state, &created.plaintext_token);
    state
        .enrol_endpoint(
            &req.proof,
            &grdr_model::TrustedKeyInfo::device_key(
                ep.key.key_id().to_owned(),
                ep.key.public_key_b64(),
            ),
            &created.plaintext_token,
            false,
        )
        .expect("enrol");
    assert_eq!(
        state
            .enrolled_device_profile(&ep.id)
            .expect("profile lookup"),
        Some(InstallProfile::User)
    );
    state
        .update_credentials(|credentials| {
            credentials.devices.get_mut(&ep.id).expect("device").org_id = "org-other".into();
            Ok(())
        })
        .expect("reassign device org");
    assert_eq!(
        state
            .enrolled_device_profile(&ep.id)
            .expect("profile lookup"),
        None
    );
}
