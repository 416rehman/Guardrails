// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::HashSet;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use grdr_model::{CreateDeploymentKeyRequest, DeploymentKeyStatus, InstallProfile};
use jiff::Timestamp;

use crate::auth::{AuthContext, AuthPlane, ConfirmAssertion, DEFAULT_TENANT, PrincipalKind};
use crate::store::device_credentials::CODE_DEVICE_FORBIDDEN;
use crate::store::{AppState, AuditActor, StorageBackend};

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
        grdr_model::error::CODE_UNAUTHORIZED
    );
    assert_eq!(
        state
            .revoke_deployment_key_as(&blank_admin, &created.key.id)
            .await
            .expect_err("blank revoke actor")
            .code,
        grdr_model::error::CODE_UNAUTHORIZED
    );
    assert_eq!(
        state
            .check_integration_readiness(&blank_admin, "idp-entra")
            .await
            .expect_err("blank readiness actor")
            .code,
        grdr_model::error::CODE_UNAUTHORIZED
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
                AuditActor::person(""),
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
                "fnd-missing",
                grdr_model::UpdateFindingInput {
                    lifecycle: grdr_model::FindingLifecycle::Open,
                    note: None,
                },
                &blank_admin,
            )
            .await
            .expect_err("blank finding actor")
            .code,
        grdr_model::error::CODE_UNAUTHORIZED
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
            .check_integration_readiness(&operator, "idp-entra")
            .await
            .expect_err("operator readiness denied")
            .code,
        CODE_DEVICE_FORBIDDEN
    );
    assert_eq!(
        state
            .update_finding(
                "fnd-missing",
                grdr_model::UpdateFindingInput {
                    lifecycle: grdr_model::FindingLifecycle::Open,
                    note: None,
                },
                &operator,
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
                inventory_delta: None,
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
                inventory_delta: None,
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
                inventory_delta: None,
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
                inventory_delta: None,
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
async fn kill_switch_and_confirmed_audit_reject_operator_and_invalid_realms() {
    let state = new_state();
    let invalid_realms = [
        AuthContext {
            principal_id: "   ".into(),
            tenant_id: crate::bff::OPERATOR_TENANT.into(),
            plane: AuthPlane::Operator,
            ..administrator("opr_test")
        },
        AuthContext {
            principal_id: "   ".into(),
            tenant_id: String::new(),
            ..administrator("acc_empty_tenant")
        },
        AuthContext {
            principal_id: "   ".into(),
            tenant_id: "   ".into(),
            ..administrator("acc_blank_tenant")
        },
    ];

    for auth in &invalid_realms {
        let kill_err = state
            .set_kill_switch(
                auth,
                grdr_model::KillSwitchInput {
                    action: grdr_model::KillAction::Freeze,
                    scope: grdr_model::KillScope::Organisation,
                    target_id: "*".into(),
                    reason: "test".into(),
                    duration_minutes: Some(5),
                },
            )
            .await
            .expect_err("invalid realm kill switch must fail before actor check");
        assert_eq!(kill_err.code, CODE_DEVICE_FORBIDDEN);

        let audit_err = state
            .record_confirmed_action_audit(auth, "test.method", "note")
            .await
            .expect_err("invalid realm confirmed audit must fail before actor check");
        assert_eq!(audit_err.code, CODE_DEVICE_FORBIDDEN);
    }

    assert!(state.inner.read().await.audit.is_empty());
}
