// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Service accounts end to end through the console router: a token acts with exactly the roles
//! its account holds, a change to those roles decides the next request, and a token that was
//! replaced, deleted or never minted for the organisation opens nothing.

use super::*;

const ACCOUNTS: &str = "/grdr.api.tenancy.v1alpha1.ServiceAccountService";
const ROLES: &str = "/grdr.api.tenancy.v1alpha1.RoleService/ListRoles";
const USERS_LIST: &str = "/grdr.api.tenancy.v1alpha1.UserService/ListUsers";
const AUDIT_ROLE: &str = "auditor";
const ADMIN_TOK: &str = SECOND_ADMIN_TOK;

struct Account {
    id: String,
    version: u64,
    token: String,
}

async fn create(app: &Router, roles: &[&str]) -> Account {
    let reply = call(
        app,
        ADMIN_TOK,
        &format!("{ACCOUNTS}/CreateServiceAccount"),
        json!({"name": "nightly export", "roles": roles}),
        &[],
    )
    .await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.body);
    Account {
        id: reply.body["account"]["id"].as_str().unwrap().to_owned(),
        version: reply.body["account"]["version"].as_u64().unwrap(),
        token: reply.body["plaintextToken"].as_str().unwrap().to_owned(),
    }
}

async fn set_roles(app: &Router, account: &Account, roles: &[&str]) -> Reply {
    call(
        app,
        ADMIN_TOK,
        &format!("{ACCOUNTS}/UpdateServiceAccount"),
        json!({"id": account.id, "name": "nightly export", "roles": roles, "version": account.version}),
        &[],
    )
    .await
}

#[tokio::test]
async fn a_granted_binding_allows_the_action_and_removing_it_denies_it() {
    let (_state, app) = app();
    let account = create(&app, &[AUDIT_ROLE]).await;
    assert!(
        account.token.starts_with("grdr_sk_"),
        "minted token must start with grdr_sk_"
    );

    let allowed = call(&app, &account.token, USERS_LIST, json!({}), &[]).await;
    assert_eq!(allowed.status, StatusCode::OK, "{}", allowed.body);
    let refused = call(
        &app,
        &account.token,
        PRIVACY_UPDATE,
        json!({"userRiskScoring": true}),
        &[],
    )
    .await;
    assert_eq!(refused.status, StatusCode::FORBIDDEN, "{}", refused.body);

    let swapped = set_roles(&app, &account, &["policy-contributor"]).await;
    assert_eq!(swapped.status, StatusCode::OK, "{}", swapped.body);
    let denied = call(&app, &account.token, USERS_LIST, json!({}), &[]).await;
    assert_eq!(denied.status, StatusCode::FORBIDDEN, "{}", denied.body);
}

#[tokio::test]
async fn a_service_account_cannot_widen_its_own_reach() {
    let (_state, app) = app();
    let account = create(&app, &[AUDIT_ROLE]).await;
    for path in ["CreateServiceAccount", "DeleteServiceAccount"] {
        let reply = call(
            &app,
            &account.token,
            &format!("{ACCOUNTS}/{path}"),
            json!({"name": "copy", "roles": [AUDIT_ROLE], "id": account.id}),
            &[],
        )
        .await;
        assert_eq!(
            reply.status,
            StatusCode::FORBIDDEN,
            "{path}: {}",
            reply.body
        );
    }
}

#[tokio::test]
async fn rotating_or_deleting_an_account_stops_its_old_token_at_once() {
    let (_state, app) = app();
    let account = create(&app, &[AUDIT_ROLE]).await;
    let rotated = call(
        &app,
        ADMIN_TOK,
        &format!("{ACCOUNTS}/RotateServiceAccountToken"),
        json!({"id": account.id, "version": account.version}),
        &[],
    )
    .await;
    assert_eq!(rotated.status, StatusCode::OK, "{}", rotated.body);
    let fresh = rotated.body["plaintextToken"].as_str().unwrap().to_owned();
    assert!(
        fresh != account.token,
        "rotated token must differ from previous token"
    );
    let old = call(&app, &account.token, USERS_LIST, json!({}), &[]).await;
    assert_eq!(old.status, StatusCode::UNAUTHORIZED, "{}", old.body);
    let new = call(&app, &fresh, USERS_LIST, json!({}), &[]).await;
    assert_eq!(new.status, StatusCode::OK, "{}", new.body);

    let deleted = call(
        &app,
        ADMIN_TOK,
        &format!("{ACCOUNTS}/DeleteServiceAccount"),
        json!({"id": account.id}),
        &[],
    )
    .await;
    assert_eq!(deleted.status, StatusCode::OK, "{}", deleted.body);
    let gone = call(&app, &fresh, USERS_LIST, json!({}), &[]).await;
    assert_eq!(gone.status, StatusCode::UNAUTHORIZED, "{}", gone.body);
}

#[tokio::test]
async fn only_a_caller_with_role_assign_in_the_organisation_manages_its_accounts() {
    let (_state, app) = app();
    let (_beta_state, beta_app) = beta_state_and_app(false);
    let account = create(&app, &[AUDIT_ROLE]).await;
    let create_path = format!("{ACCOUNTS}/CreateServiceAccount");
    let body = json!({"name": "x", "roles": [AUDIT_ROLE]});
    let responder = call(&app, ALPHA_RESPONDER_TOK, &create_path, body.clone(), &[]).await;
    assert_eq!(
        responder.status,
        StatusCode::FORBIDDEN,
        "{}",
        responder.body
    );

    let other_organisation = call(&app, BETA_TOK, &create_path, body, &[]).await;
    assert_eq!(
        other_organisation.status,
        StatusCode::FORBIDDEN,
        "{}",
        other_organisation.body
    );
    let listed = call(
        &beta_app,
        BETA_TOK,
        &format!("{ACCOUNTS}/ListServiceAccounts"),
        json!({}),
        &[],
    )
    .await;
    assert_eq!(listed.status, StatusCode::OK, "{}", listed.body);
    assert!(listed.body["accounts"].as_array().is_none_or(Vec::is_empty));
    let delete = format!("{ACCOUNTS}/DeleteServiceAccount");
    let foreign = call(&app, BETA_TOK, &delete, json!({"id": account.id}), &[]).await;
    assert_eq!(foreign.status, StatusCode::FORBIDDEN, "{}", foreign.body);
    let still = call(&app, &account.token, USERS_LIST, json!({}), &[]).await;
    assert_eq!(still.status, StatusCode::OK, "{}", still.body);
}

#[tokio::test]
async fn a_role_that_widens_or_is_not_held_needs_step_up_and_an_unknown_role_is_refused() {
    let (_state, app) = app();
    let create_path = format!("{ACCOUNTS}/CreateServiceAccount");
    for role in ["owner", "responder"] {
        let reply = call(
            &app,
            ADMIN_TOK,
            &create_path,
            json!({"name": "x", "roles": [role]}),
            &[],
        )
        .await;
        assert_eq!(
            reply.status,
            StatusCode::FORBIDDEN,
            "{role}: {}",
            reply.body
        );
    }
    let unknown = call(
        &app,
        ADMIN_TOK,
        &create_path,
        json!({"name": "x", "roles": ["no-such-role"]}),
        &[],
    )
    .await;
    assert_eq!(unknown.status, StatusCode::BAD_REQUEST, "{}", unknown.body);
    assert_eq!(reason(&unknown), "ACCOUNT_ROLE_UNKNOWN");
    let empty = call(
        &app,
        ADMIN_TOK,
        &create_path,
        json!({"name": "x", "roles": []}),
        &[],
    )
    .await;
    assert_eq!(reason(&empty), "ACCOUNT_ROLES_EMPTY");
}

#[tokio::test]
async fn a_token_lives_at_most_the_configured_days_and_the_organisation_holds_a_bounded_number() {
    let mut state = AppState::init(StorageBackend::Memory, false).unwrap();
    let mut limits = (*state.limits).clone();
    limits.server.tenancy.service_accounts_max = 1;
    state.limits = Arc::new(limits);
    let ttl_max = state.limits.server.tenancy.service_account_token_max_days;
    let app = app_with(state, 1024 * 1024);
    let path = format!("{ACCOUNTS}/CreateServiceAccount");
    let too_long = json!({"name": "x", "roles": [AUDIT_ROLE], "tokenTtlDays": ttl_max + 1});
    let refused = call(&app, ADMIN_TOK, &path, too_long, &[]).await;
    assert_eq!(reason(&refused), "ACCOUNT_TOKEN_TTL_TOO_LONG");
    create(&app, &[AUDIT_ROLE]).await;
    let second = call(
        &app,
        ADMIN_TOK,
        &path,
        json!({"name": "y", "roles": [AUDIT_ROLE]}),
        &[],
    )
    .await;
    assert_eq!(reason(&second), "SERVICE_ACCOUNT_LIMIT");
}

#[tokio::test]
async fn listing_roles_names_the_service_accounts_bound_to_each() {
    let (_state, app) = app();
    let account = create(&app, &[AUDIT_ROLE]).await;
    let listed = call(&app, ADMIN_TOK, ROLES, json!({}), &[]).await;
    assert_eq!(listed.status, StatusCode::OK, "{}", listed.body);
    let auditor = listed.body["roles"]
        .as_array()
        .unwrap()
        .iter()
        .find(|role| role["id"] == AUDIT_ROLE)
        .unwrap();
    assert!(
        auditor["boundPrincipals"]
            .as_array()
            .unwrap()
            .iter()
            .any(|id| *id == account.id)
    );
}

#[tokio::test]
async fn every_change_is_audited_without_the_token() {
    let (state, app) = app();
    let account = create(&app, &[AUDIT_ROLE]).await;
    set_roles(&app, &account, &["policy-contributor"]).await;
    let kinds = super::hardening::admin_kinds(&state);
    for kind in [
        "access.service_account.created",
        "access.service_account.updated",
    ] {
        assert!(kinds.contains(&kind.to_owned()), "{kinds:?}");
    }
    let store = state.inner.try_read().unwrap();
    assert!(
        state
            .audit_snapshot(&store)
            .unwrap()
            .iter()
            .all(|e| !e.summary.contains(&account.token) && !e.target.contains(&account.token))
    );
}

#[tokio::test]
async fn an_identity_provider_change_needs_the_manage_permission_the_account_holds() {
    let (_state, app) = app();
    let account = create(&app, &[AUDIT_ROLE]).await;
    let identity = "/grdr.api.identity.v1alpha1.IdentityService";
    let read = call(
        &app,
        &account.token,
        &format!("{identity}/ListTrustAnchors"),
        json!({}),
        &[],
    )
    .await;
    assert_eq!(read.status, StatusCode::OK, "{}", read.body);
    let register = call(
        &app,
        &account.token,
        &format!("{identity}/RegisterTrustAnchor"),
        json!({"kind": "workload_oidc", "issuer_url": "https://issuer.example.test"}),
        &[],
    )
    .await;
    assert_eq!(register.status, StatusCode::FORBIDDEN, "{}", register.body);
}

#[tokio::test]
async fn secret_bearing_rpcs_are_no_store_and_dedupe_without_storing_tokens() {
    let (state, app) = app();
    let create_path = format!("{ACCOUNTS}/CreateServiceAccount");
    let first = call(
        &app,
        ADMIN_TOK,
        &create_path,
        json!({"name": "ci", "roles": [AUDIT_ROLE]}),
        &[("idempotency-key", "svc-acct-create-key-1")],
    )
    .await;
    assert_eq!(first.status, StatusCode::OK, "{}", first.body);
    assert_eq!(first.headers[header::CACHE_CONTROL], "no-store");
    let first_id = first.body["account"]["id"].as_str().unwrap().to_owned();
    let first_ver = first.body["account"]["version"].as_u64().unwrap();
    let first_token = first.body["plaintextToken"].as_str().unwrap().to_owned();

    let second = call(
        &app,
        ADMIN_TOK,
        &create_path,
        json!({"name": "ci", "roles": [AUDIT_ROLE]}),
        &[("idempotency-key", "svc-acct-create-key-1")],
    )
    .await;
    assert_eq!(
        second.status,
        StatusCode::PRECONDITION_FAILED,
        "{}",
        second.body
    );
    assert_eq!(reason(&second), "IDEMPOTENCY_REPLAY_REDACTED");
    assert_eq!(second.headers[header::CACHE_CONTROL], "no-store");
    assert_eq!(
        crate::access::service_accounts::list(
            &state.kv,
            crate::store::organisation_tests::FIXTURE_ID
        )
        .unwrap()
        .len(),
        1
    );

    let rotate_path = format!("{ACCOUNTS}/RotateServiceAccountToken");
    let rot_first = call(
        &app,
        ADMIN_TOK,
        &rotate_path,
        json!({"id": first_id, "version": first_ver}),
        &[("idempotency-key", "svc-acct-rotate-key-1")],
    )
    .await;
    assert_eq!(rot_first.status, StatusCode::OK, "{}", rot_first.body);
    assert_eq!(rot_first.headers[header::CACHE_CONTROL], "no-store");
    let rot_token = rot_first.body["plaintextToken"]
        .as_str()
        .unwrap()
        .to_owned();

    let rot_second = call(
        &app,
        ADMIN_TOK,
        &rotate_path,
        json!({"id": first_id, "version": first_ver}),
        &[("idempotency-key", "svc-acct-rotate-key-1")],
    )
    .await;
    assert_eq!(
        rot_second.status,
        StatusCode::PRECONDITION_FAILED,
        "{}",
        rot_second.body
    );
    assert_eq!(reason(&rot_second), "IDEMPOTENCY_REPLAY_REDACTED");
    assert_eq!(rot_second.headers[header::CACHE_CONTROL], "no-store");

    let cached = state
        .kv
        .list::<Value>(crate::routes::rest::idempotency::NAMESPACE, "")
        .unwrap();
    assert_eq!(cached.len(), 2);
    for (_, entry) in cached {
        let raw = entry.value.to_string();
        assert_eq!(entry.value["state"], "completed_no_store");
        assert!(entry.value.get("body_b64").is_none());
        assert!(!raw.contains(&first_token));
        assert!(!raw.contains(&rot_token));
    }
}

#[tokio::test]
async fn runtime_service_account_cannot_use_step_up_key_registered_for_its_id() {
    use grdr_crypto::{SigningKeypair, sha256_digest};

    let state = AppState::init(StorageBackend::Memory, false).unwrap();
    let created = crate::access::service_accounts::create(
        &state,
        &crate::auth::AuthContext {
            principal_id: "setup".into(),
            tenant_id: crate::store::organisation_tests::FIXTURE_ID.into(),
            plane: AuthPlane::Console,
            kind: PrincipalKind::Person,
            roles: crate::access::builtin_roles_without_response(),
            token_scopes: None,
            sponsor: None,
            confirmation: ConfirmAssertion::StepUpVerified,
        },
        crate::access::service_accounts::AccountDraft {
            name: "bot".into(),
            roles: vec!["owner".into()],
            ttl_days: 0,
        },
    )
    .await
    .unwrap();
    let sa_id = created.account.value.id.clone();
    let sa_token = created.token.to_string();

    let sa_signer = SigningKeypair::from_seed(sha256_digest(b"runtime-sa"));
    let cfg_signer = SigningKeypair::from_seed(sha256_digest(b"cfg-approver"));
    let cfg_id = "acc_cfg_approver";
    let cfg_tok = "cfg-approver-token";
    let mut sec = security(1024 * 1024);
    sec.principal_tokens.insert(
        cfg_tok.into(),
        PrincipalIdentity {
            principal_id: cfg_id.into(),
            tenant_id: crate::store::organisation_tests::FIXTURE_ID.into(),
            plane: AuthPlane::Console,
            kind: PrincipalKind::Person,
            roles: vec!["owner".into()],
            assurance: ConfirmAssertion::None,
        },
    );
    sec.step_up_public_keys
        .insert(sa_id.clone(), sa_signer.public_key_b64());
    sec.step_up_public_keys
        .insert(cfg_id.into(), cfg_signer.public_key_b64());
    let app = routes::build_router_with_security(state.clone(), None, sec);

    let path = "/grdr.api.tenancy.v1alpha1.ServiceAccountService/CreateServiceAccount";
    let payload = json!({"name": "child", "roles": ["owner"]});
    let body_sha = grdr_crypto::sha256_hex(payload.to_string().as_bytes());
    let scope = crate::step_up::ProofScope {
        method: "POST",
        path,
        if_match: "",
        body_sha256: &body_sha,
    };

    let sa_ctx = crate::auth::AuthContext {
        principal_id: sa_id.clone(),
        tenant_id: crate::store::organisation_tests::FIXTURE_ID.into(),
        plane: AuthPlane::Console,
        kind: PrincipalKind::ServiceAccount,
        roles: vec!["owner".into()],
        token_scopes: None,
        sponsor: None,
        confirmation: ConfirmAssertion::None,
    };
    let sa_chal = crate::step_up::issue_challenge(&state.kv, 120, &sa_ctx).unwrap();
    let sa_sig = sa_signer.sign_bytes(
        crate::step_up::STEP_UP_DOMAIN,
        &crate::step_up::proof_payload(&sa_id, &sa_chal.challenge, scope),
    );
    let attempted = call(
        &app,
        &sa_token,
        path,
        payload.clone(),
        &[
            (crate::step_up::CHALLENGE_HEADER, &sa_chal.challenge),
            (crate::step_up::PROOF_HEADER, &sa_sig),
        ],
    )
    .await;
    assert_eq!(
        attempted.status,
        StatusCode::FORBIDDEN,
        "{}",
        attempted.body
    );
    assert_eq!(reason(&attempted), "STEP_UP_KEY_NOT_REGISTERED");

    let cfg_ctx = crate::auth::AuthContext {
        principal_id: cfg_id.into(),
        tenant_id: crate::store::organisation_tests::FIXTURE_ID.into(),
        plane: AuthPlane::Console,
        kind: PrincipalKind::Person,
        roles: vec!["owner".into()],
        token_scopes: None,
        sponsor: None,
        confirmation: ConfirmAssertion::None,
    };
    let cfg_chal = crate::step_up::issue_challenge(&state.kv, 120, &cfg_ctx).unwrap();
    let cfg_sig = cfg_signer.sign_bytes(
        crate::step_up::STEP_UP_DOMAIN,
        &crate::step_up::proof_payload(cfg_id, &cfg_chal.challenge, scope),
    );
    let allowed = call(
        &app,
        cfg_tok,
        path,
        payload,
        &[
            (crate::step_up::CHALLENGE_HEADER, &cfg_chal.challenge),
            (crate::step_up::PROOF_HEADER, &cfg_sig),
        ],
    )
    .await;
    assert_eq!(allowed.status, StatusCode::OK, "{}", allowed.body);
}

#[tokio::test]
async fn repeated_invalid_console_bearer_tokens_are_rate_limited() {
    let mut state = AppState::init(StorageBackend::Memory, false).unwrap();
    let mut limits = (*state.limits).clone();
    limits.server.rest.rate_limit_default_per_min = 2;
    limits.server.rest.rate_limit_burst = 2;
    state.limits = Arc::new(limits);
    let app = app_with(state, 1024 * 1024);

    let mut saw_429 = false;
    for i in 0..10 {
        let bad = format!("grdr_sk_invalid_probe_{i}");
        let reply = call(&app, &bad, USERS_LIST, json!({}), &[]).await;
        if reply.status == StatusCode::TOO_MANY_REQUESTS {
            saw_429 = true;
            break;
        }
        assert_eq!(reply.status, StatusCode::UNAUTHORIZED);
    }
    assert!(saw_429, "invalid console bearer probes must hit rate limit");
}
