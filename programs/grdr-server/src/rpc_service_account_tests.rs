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

    let other_organisation = call(&app, ALPHA_TOK, &create_path, body, &[]).await;
    assert_eq!(
        other_organisation.status,
        StatusCode::FORBIDDEN,
        "{}",
        other_organisation.body
    );
    let listed = call(
        &app,
        ALPHA_TOK,
        &format!("{ACCOUNTS}/ListServiceAccounts"),
        json!({}),
        &[],
    )
    .await;
    assert_eq!(listed.status, StatusCode::OK, "{}", listed.body);
    assert!(listed.body["accounts"].as_array().is_none_or(Vec::is_empty));
    let delete = format!("{ACCOUNTS}/DeleteServiceAccount");
    let foreign = call(&app, ALPHA_TOK, &delete, json!({"id": account.id}), &[]).await;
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
