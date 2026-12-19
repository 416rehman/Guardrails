// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::HashSet;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use grdr_model::{CreateDeploymentKeyRequest, DeploymentKeyStatus, InstallProfile};
use jiff::Timestamp;

use crate::auth::{AuthContext, AuthPlane, ConfirmAssertion, DEFAULT_TENANT, PrincipalKind};
use crate::store::device_credentials::CODE_DEVICE_FORBIDDEN;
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
